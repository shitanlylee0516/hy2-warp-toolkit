#!/usr/bin/env python3
import ipaddress, json, os, sqlite3, subprocess, sys, time

DB_DIR = "/var/lib/warp-observer"
DB_PATH = os.path.join(DB_DIR, "observer.db")
TRACE_URL = "https://one.one.one.one/cdn-cgi/trace"
RETENTION = 30 * 86400
WINDOW = 20 * 60
PRODUCTS = ("GEMINI", "STUDIO", "CLI")
STATUSES = {"ok", "region", "unknown", "login"}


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
    payload = {"route": active_route(), "v4": probe_family(4), "v6": probe_family(6)}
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
    samples, events, previous = Counter(), Counter(), {}
    for ts,kind,raw in conn.execute("SELECT ts,kind,data FROM logs WHERE ts>=? ORDER BY ts", (int(time.time())-RETENTION,)):
        d=json.loads(raw)
        if kind=="sample":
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
    print("GD:"+json.dumps({"samples":samples,"events":events},sort_keys=True))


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
