#!/usr/bin/env python3
import ipaddress, json, os, sqlite3, subprocess, sys, time

DB_DIR = "/var/lib/warp-observer"
DB_PATH = os.path.join(DB_DIR, "observer.db")
TRACE_URL = "https://one.one.one.one/cdn-cgi/trace"
RETENTION = 30 * 86400
WINDOW = 20 * 60
PRODUCTS = ("GEMINI", "STUDIO", "CLI")
STATUSES = {"ok", "region", "unknown", "login"}


import hashlib, re
from typing import Any, Iterable, Optional

_HANG_TICK_1_RE = re.compile(r"\bhang_tick=1\b")
_JOURNAL_FILTER = "Watchdog reports hung daemon|Reconnecting on connection failure"


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _get_main_pid(service: str = "warp-svc", timeout: float = 5.0) -> Optional[int]:
    try:
        res = subprocess.run(
            ["systemctl", "show", service, "-p", "MainPID", "--value"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    raw = res.stdout.strip()
    if not raw.isdigit():
        return None
    pid = int(raw)
    return pid if pid > 0 else None


def _read_proc_mem_kib(pid: int) -> tuple[Optional[int], Optional[int]]:
    text = _read_text(f"/proc/{pid}/status")
    if text is None:
        return None, None
    rss_kib: Optional[int] = None
    swap_kib: Optional[int] = None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss_kib = int(parts[1])
        elif line.startswith("VmSwap:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                swap_kib = int(parts[1])
    return rss_kib, swap_kib


def _read_proc_stat(pid: int) -> Optional[tuple[int, int]]:
    text = _read_text(f"/proc/{pid}/stat")
    if text is None:
        return None
    rparen = text.rfind(")")
    if rparen == -1:
        return None
    rest = text[rparen + 2 :].split()
    if len(rest) < 20:
        return None
    try:
        utime = int(rest[11])
        stime = int(rest[12])
        start_ticks = int(rest[19])
    except ValueError:
        return None
    return utime + stime, start_ticks


def _read_sys_uptime_s() -> Optional[float]:
    text = _read_text("/proc/uptime")
    if text is None:
        return None
    first = text.split(maxsplit=1)[0] if text.strip() else ""
    try:
        return float(first)
    except ValueError:
        return None


def _make_proc_id(pid: int, start_ticks: int) -> str:
    boot_id = (_read_text("/proc/sys/kernel/random/boot_id") or "").strip()
    payload = f"{boot_id}:{pid}:{start_ticks}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def compute_cpu_pct(
    prev_health: Optional[dict[str, Any]],
    proc_id: Optional[str],
    cpu_ticks: Optional[int],
    mono_s: float,
    clk_tck: int,
) -> Optional[float]:
    if (
        prev_health is None
        or proc_id is None
        or cpu_ticks is None
        or clk_tck <= 0
    ):
        return None
    if prev_health.get("_proc_id") != proc_id:
        return None
    prev_ticks = prev_health.get("_cpu_ticks")
    prev_mono = prev_health.get("_mono_s")
    if not isinstance(prev_ticks, int) or not isinstance(prev_mono, (int, float)):
        return None
    dt = mono_s - float(prev_mono)
    if dt <= 0.0 or dt > 150.0:
        return None
    delta_ticks = cpu_ticks - prev_ticks
    if delta_ticks < 0:
        return None
    return round((delta_ticks / clk_tck) / dt * 100.0, 2)


def counts(lines: Iterable[str], start: int, end: int) -> dict[str, int]:
    hangs = 0
    warnings = 0
    reconnects = 0
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts_raw = entry.get("__REALTIME_TIMESTAMP")
        try:
            ts_us = int(ts_raw)
        except (TypeError, ValueError):
            continue
        if not (start <= ts_us < end):
            continue
        msg = entry.get("MESSAGE")
        if isinstance(msg, list):
            msg = bytes(msg).decode("utf8","replace")
        if isinstance(msg, str):
            msg = re.sub(r"\x1b\[[0-9;]*m", "", msg)
        if not isinstance(msg, str):
            continue
        if "Watchdog reports hung daemon" in msg:
            warnings += 1
            if _HANG_TICK_1_RE.search(msg):
                hangs += 1
        if "Reconnecting on connection failure" in msg:
            reconnects += 1
    return {
        "hangs": hangs,
        "warnings": warnings,
        "reconnects": reconnects,
    }


def _read_prev_sample(conn: sqlite3.Connection) -> tuple[Optional[int], Optional[dict[str, Any]]]:
    try:
        row = conn.execute(
            "SELECT ts, data FROM logs WHERE kind='sample' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
    except sqlite3.Error:
        return None, None
    if not row:
        return None, None
    prev_ts, data_raw = row[0], row[1]
    if not isinstance(prev_ts, int) or not isinstance(data_raw, str):
        return None, None
    try:
        parsed = json.loads(data_raw)
    except json.JSONDecodeError:
        return prev_ts, None
    health_obj = parsed.get("health") if isinstance(parsed, dict) else None
    return prev_ts, health_obj if isinstance(health_obj, dict) else None


def _query_journal_counts(
    prev_ts: Optional[int], ts: int, timeout: float = 5.0
) -> tuple[Optional[int], Optional[int], Optional[int]]:
    if prev_ts is None or prev_ts >= ts or ts-prev_ts > 150:
        return None, None, None
    try:
        res = subprocess.run(
            [
                "journalctl",
                "-b",
                "-u",
                "warp-svc",
                "--since",
                f"@{prev_ts}",
                "--until",
                f"@{ts}",
                "-o",
                "json",
                "--no-pager",
                "-g",
                _JOURNAL_FILTER,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None, None
    if res.returncode == 1 and not res.stdout.strip() and not res.stderr.strip():
        return 0, 0, 0
    if res.returncode != 0:
        return None, None, None
    c = counts(res.stdout.splitlines(), prev_ts * 1_000_000, ts * 1_000_000)
    return c["hangs"], c["warnings"], c["reconnects"]


def health(conn: sqlite3.Connection, ts: int) -> dict[str, Any]:
    prev_ts, prev_health = _read_prev_sample(conn)
    mono_s = time.monotonic()
    clk_tck = os.sysconf("SC_CLK_TCK")

    pid = _get_main_pid()
    rss_kib: Optional[int] = None
    swap_kib: Optional[int] = None
    cpu_ticks: Optional[int] = None
    proc_id: Optional[str] = None
    uptime_s: Optional[float] = None

    if pid is not None:
        rss_kib, swap_kib = _read_proc_mem_kib(pid)
        stat_vals = _read_proc_stat(pid)
        if stat_vals is not None:
            cpu_ticks, start_ticks = stat_vals
            proc_id = _make_proc_id(pid, start_ticks)
            sys_uptime = _read_sys_uptime_s()
            if sys_uptime is not None and clk_tck > 0:
                uptime_s = round(max(0.0, sys_uptime - (start_ticks / clk_tck)), 2)

    cpu_pct = compute_cpu_pct(prev_health, proc_id, cpu_ticks, mono_s, clk_tck)
    hangs, warnings, reconnects = _query_journal_counts(prev_ts, ts)

    return {
        "rss_kib": rss_kib,
        "swap_kib": swap_kib,
        "cpu_pct": cpu_pct,
        "uptime_s": uptime_s,
        "hangs": hangs,
        "warnings": warnings,
        "reconnects": reconnects,
        "_proc_id": proc_id,
        "_cpu_ticks": cpu_ticks,
        "_mono_s": mono_s,
    }


def health_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {"samples_total": len(rows)}

    for key in ("rss_kib", "swap_kib", "cpu_pct", "uptime_s"):
        vals = [
            r[key]
            for r in rows
            if isinstance(r, dict)
            and isinstance(r.get(key), (int, float))
            and not isinstance(r.get(key), bool)
        ]
        summary[f"{key}_last"] = rows[-1].get(key) if rows else None
        summary[f"{key}_peak"] = max(vals) if vals else None
        summary[f"{key}_valid"] = len(vals)

    for key in ("hangs", "warnings", "reconnects"):
        vals = [
            r[key]
            for r in rows
            if isinstance(r, dict)
            and isinstance(r.get(key), (int, float))
            and not isinstance(r.get(key), bool)
        ]
        summary[f"{key}_sum"] = sum(vals) if vals else None
        summary[f"{key}_valid"] = len(vals)

    return summary


def get_db():
    if os.geteuid() != 0:
        sys.exit("root required")
    os.umask(0o077)
    os.makedirs(DB_DIR, mode=0o700, exist_ok=True)
    os.chmod(DB_DIR, 0o700)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA secure_delete=ON")
    os.chmod(DB_PATH, 0o600)
    conn.execute("CREATE TABLE IF NOT EXISTS logs (ts INTEGER NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(kind, ts)")
    return conn


def write_log(conn, ts, kind, payload):
    conn.execute("DELETE FROM logs WHERE ts < ?", (ts - RETENTION,))
    conn.execute("INSERT INTO logs(ts, kind, data) VALUES (?, ?, ?)", (ts, kind, json.dumps(payload, separators=(",", ":"))))
    conn.commit()


def probe_family(fam):
    cmd = ["curl", "-q", "--resolve", "one.one.one.one:443:" + ("1.1.1.1" if fam == 4 else "[2606:4700:4700::1111]"), "-sS", "-m", "6", "--socks5", "127.0.0.1:40000", "--noproxy", "", TRACE_URL]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=7)
    except Exception:
        return {"status": "unknown"}
    kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    ip, warp, loc, colo = kv.get("ip", ""), kv.get("warp", ""), kv.get("loc", ""), kv.get("colo", "")
    try:
        valid_ip = ipaddress.ip_address(ip).version == fam
    except ValueError:
        valid_ip = False
    if valid_ip and warp in ("on", "plus") and loc and colo:
        return {"status": "ok", "ip": ip, "warp": warp, "loc": loc, "colo": colo}
    return {"status": "unknown"}


def active_route():
    try:
        out = subprocess.check_output(["python3", "/usr/local/sbin/google_route.py", "status"], stderr=subprocess.DEVNULL, text=True, timeout=5)
    except Exception:
        return "unknown"
    for tok in out.split():
        if tok in ("GD:4", "GD:6"):
            return tok.split(":")[1]
    return "unknown"


def cmd_sample(conn):
    ts = int(time.time())
    try:
        metrics = health(conn, ts)
    except Exception:
        metrics = {}
    payload = {"health":metrics, "route": active_route(), "v4": probe_family(4), "v6": probe_family(6)}
    try:
        raw = subprocess.run(["journalctl","-u","warp-svc","--since","20 minutes ago",
            "-g","state.*Connected","-n","1","-o","short-unix","--no-pager"],
            capture_output=True,text=True,timeout=3).stdout
        payload["connected_hint"] = int(float(raw.split()[0]))
    except Exception:
        payload["connected_hint"] = None
    write_log(conn, ts, "sample", payload)


def cmd_event(conn, args):
    if len(args) != 5 or args[0] not in ("4", "6") or args[1] not in ("prod", "isolated", "post") or any(a not in STATUSES for a in args[2:]):
        sys.exit("usage: event <4|6> <prod|isolated|post> <GEMINI> <STUDIO> <CLI>")
    ts = int(time.time())
    ver, stage = args[0], args[1]
    fkey = f"v{ver}"
    rows = conn.execute("SELECT ts, data FROM logs WHERE kind='sample' AND ts <= ? AND ts >= ? ORDER BY ts DESC", (ts, ts - 2 * WINDOW)).fetchall()
    cur_row = next((r for r in rows if ts - r[0] <= WINDOW), None)
    gd = "GD:unknown"
    if cur_row:
        cur = json.loads(cur_row[1]).get(fkey, {})
        prev_row = next((r for r in rows if r[0] < cur_row[0] and cur_row[0] - r[0] <= WINDOW and json.loads(r[1]).get(fkey, {}).get("status") == "ok"), None)
        if cur.get("status") == "ok" and prev_row:
            prev = json.loads(prev_row[1])[fkey]
            gd = "GD:changed" if (cur.get("ip") != prev.get("ip")) else "GD:stable"
    payload = {"sample_ts": cur_row[0] if cur_row else None, "ver": ver, "stage": stage, "statuses": dict(zip(PRODUCTS, args[2:])), "gd": gd, "loc": json.loads(cur_row[1]).get(fkey, {}).get("loc", "unknown") if cur_row else "unknown"}
    write_log(conn, ts, "event", payload)
    print(gd)


def cmd_report(conn):
    from collections import Counter
    metrics = []
    samples, events, previous = Counter(), Counter(), {}
    for ts,kind,raw in conn.execute("SELECT ts,kind,data FROM logs WHERE ts>=? ORDER BY ts", (int(time.time())-RETENTION,)):
        d=json.loads(raw)
        if kind=="sample":
            if isinstance(d.get("health"),dict):
                metrics.append(d["health"])
            for key in ("v4","v6"):
                ip=d[key].get("ip")
                samples[key+(".ok" if ip else ".unknown")]+=1
                last,old=previous.get(key,(0,None))
                if ip and old and ts-last<=WINDOW and old!=ip:
                    samples[key+".changes"]+=1
                previous[key]=(ts,ip)
        elif kind=="event":
            for product,status in d["statuses"].items():
                events[".".join(("v"+d["ver"],d["stage"],product,d["gd"][3:],status))]+=1
    print("GD:"+json.dumps({"samples":samples,"events":events,"health":health_summary(metrics)},sort_keys=True))


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: sample | event ... | report")
    conn = get_db()
    cmd = sys.argv[1]
    if cmd == "sample":
        cmd_sample(conn)
    elif cmd == "event":
        cmd_event(conn, sys.argv[2:])
    elif cmd == "report":
        cmd_report(conn)
    else:
        sys.exit("unknown command")


if __name__ == "__main__":
    main()
