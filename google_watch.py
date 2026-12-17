import os
import argparse
import json
import logging
if os.name == "nt":
    import msvcrt
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

def run_hidden(*args, **kwargs):
    return subprocess.run(*args, creationflags=subprocess.CREATE_NO_WINDOW, **kwargs)

REMOTE_SCRIPT = "/usr/local/sbin/google_route.py"
PROBE_BASE_PORT = 39420
COOLDOWN_SECONDS = 3 * 3600
POLL_TIMEOUT_SECONDS = 60
POLL_INTERVAL_SECONDS = 2
TUNNEL_WAIT_SECONDS = 15
CLI_TIMEOUT_SECONDS = 60


def classify(code: int, output: str) -> str:
    text = (output or "").strip()
    if code == 0 and text == "OK":
        return "ok"
    if (
        code != 0
        and "FAILED_PRECONDITION" in text
        and "User location is not supported for the API use" in text
    ):
        return "region"
    return "unknown"


def setup_logging(log_dir: Path) -> logging.Logger:
    logger = logging.getLogger("google_watch")
    logger.setLevel(logging.INFO)
    for handler in logger.handlers[:]:
        handler.close()
        logger.removeHandler(handler)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    fh = RotatingFileHandler(
        log_dir / "google_watch.log",
        maxBytes=1_048_576,
        backupCount=5,
        encoding="utf-8",
    )
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


class DirLock:
    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self.fp = None

    def __enter__(self):
        self.fp = open(self.lock_path, "a+b")
        try:
            msvcrt.locking(self.fp.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            self.fp.close()
            self.fp = None
            raise RuntimeError("Another google_watch instance holds the lock")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.fp is not None:
            try:
                self.fp.seek(0)
                msvcrt.locking(self.fp.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            self.fp.close()
            self.fp = None


def load_settings(path_str: str) -> tuple[Path, dict]:
    p = Path(path_str)
    if not p.is_absolute():
        raise ValueError("--settings must be an absolute path")
    data = json.loads(p.read_text(encoding="utf-8"))
    for key in ("profile", "bitvise", "agy", "model"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise ValueError(f"Missing or invalid setting: {key}")
    return p, data


def run_sexec(
    settings: dict,
    remote_args: str,
    expect_gd: bool = True,
    timeout: int = 30, script=REMOTE_SCRIPT,
) -> str:
    sexec = str(Path(settings["bitvise"]) / "sexec.exe")
    cmd = [
        sexec,
        f"-profile={settings['profile']}",
        "-unat=y",
        "-exitZero",
        f"-cmd=python3 {script} {remote_args}",
    ]
    res = run_hidden(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        shell=False,
    )
    if not expect_gd:
        return ""
    if res.returncode != 0:
        raise RuntimeError(f"sexec failed with exit code {res.returncode}")
    for line in reversed(res.stdout.splitlines()):
        if line.startswith("GD:"):
            return line[3:].strip()
    raise RuntimeError("Missing GD: result line from remote")


def get_status(settings: dict) -> int:
    val = run_sexec(settings, "status", expect_gd=True)
    if val not in ("4", "6"):
        raise RuntimeError(f"Unexpected remote status: {val}")
    return int(val)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_stnlc_socket(port: int, pid: int, timeout: float = TUNNEL_WAIT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    pattern = re.compile(rf"^\s*TCP\s+127\.0\.0\.1:{port}\s+\S+\s+LISTENING\s+{pid}\s*$", re.I)
    while time.monotonic() < deadline:
        res = run_hidden(
            ["netstat", "-ano", "-p", "TCP"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
        for line in reversed(res.stdout.splitlines()):
            if pattern.match(line):
                return
        time.sleep(0.25)
    raise RuntimeError(f"stnlc PID {pid} did not bind 127.0.0.1:{port} in time")


def run_model_test(settings, proxy_port=None):
    import products, studio_check
    log = logging.getLogger("google_watch")
    try:
        pages = products.web(proxy_port, int(settings["require_local_port"]))
    except Exception as exc:
        log.warning("Browser unavailable (%s). Close diagnostic Chrome and check installation.", type(exc).__name__)
        pages = ("unknown", "unknown")
    try:
        cli = run_cli(settings, proxy_port)
    except Exception:
        cli = "unknown"
    if "unknown" in (*pages,cli):
        log.info("Retry once: %s", [name for name,value in zip(("Gemini","AI-Studio","Antigravity"),(*pages,cli)) if value == "unknown"])
        time.sleep(1)
        g,a,cli = studio_check.retry_once(pages,cli,
            lambda names: products.web(proxy_port,int(settings["require_local_port"]),names),
            lambda: run_cli(settings,proxy_port))
        pages = (g,a)
    log.info("Gemini=%s AI-Studio=%s Antigravity=%s", *pages, cli)
    if settings.get("observer") is True and "_phase" in settings:
        try:
            ver, stage = settings["_phase"]
            statuses = (*pages, cli)
            if ver in (4,6) and all(x in ("ok","login","unknown","region") for x in statuses):
                result = run_sexec(settings, f"event {ver} {stage} " + " ".join(statuses),
                                   timeout=8, script="/usr/local/sbin/warp_observer.py")
                log.info("Recent WARP IPv%d sample comparison=%s", ver, result)
        except Exception:
            log.warning("Observer unavailable; continuing diagnosis")
    return products.combine((*pages, cli))


def run_cli(settings: dict, proxy_port: int | None = None) -> str:
    env = os.environ.copy()
    env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
    if proxy_port is None and settings.get("require_local_port"):
        proxy_port = int(settings["require_local_port"])
    if proxy_port is not None:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["ALL_PROXY"] = proxy_url
        env["NO_PROXY"] = "127.0.0.1,localhost,::1"
    cmd = [
        settings["agy"],
        "--model",
        settings["model"],
        "--effort",
        "low",
        "--mode",
        "plan",
        "--print-timeout",
        "40s",
        "--output-format",
        "text",
        "-p",
        "Reply only OK. No tools, no files.",
    ]
    with tempfile.TemporaryDirectory(prefix="gw_agy_") as tmpdir:
        try:
            with subprocess.Popen(cmd, cwd=tmpdir, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, encoding="utf-8",
                                  errors="replace", creationflags=subprocess.CREATE_NO_WINDOW) as proc:
                deadline = time.monotonic() + CLI_TIMEOUT_SECONDS
                observed = proxy_port is None
                try:
                    while time.monotonic() < deadline:
                        try:
                            out, err = proc.communicate(timeout=0.45 if not observed else max(1, deadline-time.monotonic()))
                            break
                        except subprocess.TimeoutExpired:
                            if not observed:
                                lines = run_hidden(["netstat", "-ano", "-p", "TCP"], capture_output=True,
                                                   text=True, errors="replace", timeout=5).stdout
                                observed = any(len(row) == 5 and row[2] == f"127.0.0.1:{proxy_port}"
                                               and row[3] == "ESTABLISHED" and row[4] == str(proc.pid)
                                               for row in map(str.split, lines.splitlines()))
                    else:
                        return "unknown"
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate()
                if not observed:
                    return "unknown"
                return classify(proc.returncode, out + "\n" + err)
        except subprocess.TimeoutExpired:
            return "unknown"


def probe_isolated(settings: dict, version: int, logger: logging.Logger) -> str:
    for attempt in range(2):
        try:
            return _isolated_attempt(settings, version, logger)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            logger.warning("IPv%d isolated channel unavailable (%s), attempt %d/2",version,type(error).__name__,attempt+1)
            if not attempt:
                time.sleep(2)
    return "unknown"


def _isolated_attempt(settings, version, logger):
    remote_port = PROBE_BASE_PORT + version
    local_port = find_free_port()
    stnlc = str(Path(settings["bitvise"]) / "stnlc.exe")
    proc = None
    probe_started = False
    try:
        ready = run_sexec(settings, f"probe {version}", expect_gd=True)
        if ready != "ready":
            raise RuntimeError(f"probe {version} did not return ready")
        probe_started = True
        proc = subprocess.Popen(
            [
                stnlc,
                f"-profile={settings['profile']}",
                "-unat=y",
                "-proxyFwding=n",
                "-ftpBridge=n",
                "-s2c=",
                "-s2cAccept=n",
                "-c2sAccept=n",
                f"-c2s=127.0.0.1,{local_port},127.0.0.1,{remote_port}",
            ],
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        wait_for_stnlc_socket(local_port, proc.pid)
        settings["_phase"] = (version, "isolated")
        result = run_model_test(settings, proxy_port=local_port)
        if proc.poll() is not None:
            result = "unknown"
        logger.info("Isolated probe IPv%d result=%s", version, result)
        return result
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if probe_started:
            try:
                run_sexec(settings, f"stop {version}", expect_gd=True)
            except Exception as exc:
                logger.warning("Failed to stop remote probe %d: %s", version, type(exc).__name__)


def cooldown_active(state_path: Path) -> bool:
    if not state_path.exists():
        return False
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        last_attempt = float(data.get("last_attempt", 0.0))
        return (time.time() - last_attempt) < COOLDOWN_SECONDS
    except Exception:
        return True


def record_attempt(state_path: Path) -> None:
    state_path.write_text(
        json.dumps({"last_attempt": time.time()}),
        encoding="utf-8",
    )


def apply_and_verify(settings: dict, target_v: int, logger: logging.Logger) -> int:
    token = secrets.token_hex(8)
    unit = f"google-route-apply-{token}"
    remote_cmd = (
        f"systemd-run --unit={unit} --collect "
        f"python3 {REMOTE_SCRIPT} apply {target_v} {token}"
    )
    sexec = str(Path(settings["bitvise"]) / "sexec.exe")
    run_hidden(
        [
            sexec,
            f"-profile={settings['profile']}",
            "-unat=y",
            f"-cmd={remote_cmd}",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        shell=False,
    )
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            if get_status(settings) == target_v:
                break
        except Exception:
            pass
        time.sleep(POLL_INTERVAL_SECONDS)
    else:
        logger.error("Timed out waiting for remote status IPv%d", target_v)
        try:
            run_sexec(settings, f"rollback {token}", expect_gd=True)
        except Exception as exc:
            logger.error("Rollback failed after poll timeout: %s", type(exc).__name__)
        return 1

    settings["_phase"] = (target_v, "post")
    prod_res = run_model_test(settings)
    logger.info("Post-apply production products result=%s", prod_res)
    if prod_res == "ok":
        conf = run_sexec(settings, f"confirm {token}", expect_gd=True)
        if conf != "confirmed":
            logger.error("Unexpected confirm response: %s", conf)
            return 1
        logger.info("Confirmed IPv%d", target_v)
        return 0

    try:
        run_sexec(settings, f"rollback {token}", expect_gd=True)
        logger.warning("Rolled back IPv%d due to prod result=%s", target_v, prod_res)
    except Exception as exc:
        logger.error("Rollback failed: %s", type(exc).__name__)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Google route watchdog")
    parser.add_argument("--settings", required=True, help="Absolute path to settings JSON")
    parser.add_argument(
        "--mode",
        choices=("auto", "diagnose", "status", "ipv4", "ipv6", "login", "report"),
        default="diagnose",
    )
    args = parser.parse_args(argv)

    settings_path, settings = load_settings(args.settings)
    logger = setup_logging(settings_path.parent)
    state_path = settings_path.parent / "google_watch_state.json"

    with DirLock(settings_path.parent / "google_watch.lock"):
        if args.mode in ("auto","ipv4","ipv6") and settings.get("require_local_port"):
            with socket.create_connection(("127.0.0.1", int(settings["require_local_port"])), timeout=3):
                pass
        if args.mode == "report":
            report = json.loads(run_sexec(settings,"report",script="/usr/local/sbin/warp_observer.py"))
            for group,counts in report.items():
                print(group, "(30 days)")
                for name,count in counts.items():
                    print(" ",name,count)
            return 0
        if args.mode == "login":
            import products
            chrome = next(Path(os.environ[k]) / "Google/Chrome/Application/chrome.exe"
                          for k in ("PROGRAMFILES","LOCALAPPDATA","PROGRAMFILES(X86)")
                          if k in os.environ and (Path(os.environ[k]) / "Google/Chrome/Application/chrome.exe").is_file())
            subprocess.Popen([str(chrome), "--no-first-run", "--disable-quic", "--disable-sync",
                              "--user-data-dir=" + str(Path(os.environ["LOCALAPPDATA"]) / "GoogleRouteBrowser"),
                              "--proxy-server=http://127.0.0.1:" + str(int(settings["require_local_port"])),
                              *products._URLS.values()])
            logger.info("Sign in to both sites, then close the diagnostic Chrome window.")
            return 0
        current_v = get_status(settings)
        logger.info("Current remote status=IPv%d", current_v)
        if args.mode == "status":
            return 0

        if args.mode in ("ipv4", "ipv6"):
            target = 4 if args.mode == "ipv4" else 6
            if target == current_v:
                logger.info("Already on target IPv%d; no switch needed.", target)
                return 0
            if probe_isolated(settings, target, logger) != "ok":
                logger.error("Isolated probe failed for manual target IPv%d.", target)
                return 1
            record_attempt(state_path)
            return apply_and_verify(settings, target, logger)
        if args.mode == "diagnose":
            r4 = probe_isolated(settings, 4, logger)
            r6 = probe_isolated(settings, 6, logger)
            logger.info("Diagnose summary: IPv4=%s IPv6=%s", r4, r6)
            return 0 if ("ok" in (r4, r6)) else 1

        settings["_phase"] = (current_v, "prod")
        prod_res = run_model_test(settings)
        logger.info("Production products result=%s", prod_res)
        if prod_res == "ok":
            return 0
        if not (prod_res == "region" or prod_res.startswith("region-")):
            logger.warning("Production result is %s; failing closed", prod_res)
            return 1

        if cooldown_active(state_path):
            logger.info("Cooldown active; skipping switch")
            return 1

        opposite_v = 6 if current_v == 4 else 4
        cur_iso = probe_isolated(settings, current_v, logger)
        if cur_iso != prod_res:
            logger.warning("Current isolated IPv%d=%s (expected region); aborting", current_v, cur_iso)
            return 1
        opp_iso = probe_isolated(settings, opposite_v, logger)
        if opp_iso != "ok":
            logger.warning("Opposite isolated IPv%d=%s (expected ok); aborting", opposite_v, opp_iso)
            return 1

        record_attempt(state_path)
        return apply_and_verify(settings, opposite_v, logger)


if __name__ == "__main__":
    try:
        result = main()
    except Exception as exc:
        logging.getLogger("google_watch").error("Stopped: %s", type(exc).__name__)
        result = 1
    raise SystemExit(result)
