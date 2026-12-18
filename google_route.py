import argparse, copy, fcntl, hashlib, json, os, re, shutil, subprocess, sys, time
from pathlib import Path

SB = "/etc/hy2-node/sing-box"
UNITS = ("hy2-tcp", "hy2-node")
LOCK = "/run/hy2-node.lock"
BK = Path("/var/backups/google-dual")
PEND = BK / "pending.json"
M = {"network": "tcp", "domain_suffix": ["google.com", "googleapis.com"]}

def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)

def run(cmd, check=True):
    return subprocess.run(cmd, check=check, text=True, capture_output=True)

def rjson(p):
    return json.loads(Path(p).read_text())

def w_atom(p, data, mode=0o600, uid=0, gid=0):
    p = Path(p)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chown(tmp, uid, gid)
        os.chmod(tmp, mode)
        os.replace(tmp, p)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def ordinary_google_rules():
    exclusions = [
        "gemini.google.com",
        "aistudio.google.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "www.google.com",
        "generativelanguage.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "aida.googleapis.com",
        "antigravity.google.com",
        "antigravity-pa.googleapis.com",
    ]
    base_rules = [
        {"network": "tcp"},
        {"domain_suffix": ["google.com", "googleapis.com"]},
        {"domain_suffix": list(exclusions), "invert": True},
    ]
    return [
        {
            "type": "logical",
            "mode": "and",
            "rules": [dict(r) for r in base_rules],
            "action": "resolve",
            "server": "security-local",
            "strategy": "prefer_ipv6",
        },
        {
            "type": "logical",
            "mode": "and",
            "rules": [dict(r) for r in base_rules] + [{"ip_cidr": ["0.0.0.0/0", "::/0"]}],
            "action": "route",
            "outbound": "warp-google",
        },
    ]


def match_m(r):
    return all(r.get(k) == v for k, v in M.items())

def cur_v(c):
    rules = c.get("route", {}).get("rules", [])
    hits = [i for i, r in enumerate(rules) if isinstance(r, dict) and match_m(r) and r.get("action") == "resolve" and r.get("server") == "security-local" and r.get("strategy") in ("ipv4_only", "ipv6_only")]
    if len(hits) != 1 or hits[0] + 2 >= len(rules):
        raise ValueError("invalid resolve rule")
    i = hits[0]
    r1, r2, r3 = rules[i], rules[i + 1], rules[i + 2]
    v = 4 if r1["strategy"] == "ipv4_only" else 6
    cidr = "0.0.0.0/0" if v == 4 else "::/0"
    ok_leg = r2 == dict(M, ip_cidr=[cidr], action="route", outbound="warp-google")
    ok_log = r2 == {"type": "logical", "mode": "and", "rules": [M, {"ip_cidr": [cidr]}], "action": "route", "outbound": "warp-google"}
    if not (ok_leg or ok_log) or r3 != dict(M, action="reject") or r1 != dict(M, action="resolve", server="security-local", strategy=f"ipv{v}_only"):
        raise ValueError("invalid google route sequence")
    return v, i

def convert(c, v):
    if v not in (4, 6) or isinstance(v, bool):
        raise ValueError("v must be 4 or 6")
    nc = copy.deepcopy(c)
    _, i = cur_v(nc)
    rules = nc["route"]["rules"]
    rules[i]["strategy"] = "ipv4_only" if v == 4 else "ipv6_only"
    cidr = "0.0.0.0/0" if v == 4 else "::/0"
    rules[i + 1] = {"type": "logical", "mode": "and", "rules": [copy.deepcopy(M), {"ip_cidr": [cidr]}], "action": "route", "outbound": "warp-google"}
    return nc

def lock_do(fn):
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fn()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

def cmd_status(_):
    vs = {cur_v(rjson(f"/etc/{u}/config.json"))[0] for u in UNITS}
    if len(vs) != 1:
        die("unit mismatch")
    print(f"GD:{vs.pop()}")

def cmd_probe(a):
    v = a.v
    c = convert(rjson("/etc/hy2-node/config.json"), v)
    _, i = cur_v(c)
    rules = c["route"]["rules"]
    kept = [r for r in rules if isinstance(r, dict) and (r.get("action") == "sniff" or (r.get("action") == "route-options" and r.get("override_address","").endswith((".google.com",".googleapis.com"))))]
    ordinary = ordinary_google_rules()
    if rules[i-len(ordinary):i] == ordinary:
        kept.extend(ordinary)
    kept.extend(rules[i:i + 3])
    kept.append({"action": "reject"})
    c["inbounds"] = [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 39420 + v}]
    c["route"]["rules"] = kept
    p = Path(f"/run/google-probe-{v}.json")
    w_atom(p, json.dumps(c, indent=2))
    run([SB, "check", "-c", str(p)])
    unit = f"google-probe-{v}"
    run(["systemctl", "stop", unit], check=False)
    run(["systemd-run", "--unit", unit, "--collect", "-p", "RuntimeMaxSec=150", SB, "run", "-c", str(p)])
    port = 39420 + v
    for _ in range(3):
        res = run(["curl", "-qfsS", "--noproxy", "", "-o", "/dev/null", "--max-time", "5", "-x", f"socks5h://127.0.0.1:{port}", "https://gemini.google.com/app"], check=False)
        if res.returncode == 0 and run(["systemctl", "is-active", unit], False).returncode == 0:
            print("GD:ready")
            return
        time.sleep(0.5)
    cmd_stop(a)
    die("probe failed")

def cmd_stop(a):
    run(["systemctl", "stop", f"google-probe-{a.v}"], check=False)
    Path(f"/run/google-probe-{a.v}.json").unlink(missing_ok=True)
    print("GD:stopped")

def chk_tok(t):
    if not re.fullmatch(r"[0-9a-f]{16}", t):
        die("bad token")

def restore(info):
    failed = False
    for u in UNITS:
        m = info[u]
        if Path(m["cfg"]).exists() and sha(m["cfg"]) == m["cand_sha"]:
            w_atom(m["cfg"], Path(m["bak"]).read_text(), m["mode"], m["uid"], m["gid"])
            failed |= run(["systemctl", "restart", u], check=False).returncode != 0
        elif not Path(m["cfg"]).exists() or sha(m["cfg"]) != sha(m["bak"]):
            failed = True
    if failed:
        die("rollback requires manual review")
    PEND.unlink(missing_ok=True)

def cmd_apply(a):
    chk_tok(a.token)
    if PEND.exists():
        die("pending")
    d = BK / a.token
    if d.exists():
        die("duplicate token")
    BK.mkdir(parents=True, exist_ok=True)
    os.chmod(BK, 0o700)
    d.mkdir(mode=0o700)
    info = {}
    for u in UNITS:
        cfg = Path(f"/etc/{u}/config.json")
        st = cfg.stat()
        raw = cfg.read_text()
        cv, _ = cur_v(json.loads(raw))
        if cv == a.v:
            die("already target")
        bak, cand = d / f"{u}.bak.json", d / f"{u}.cand.json"
        w_atom(bak, raw)
        w_atom(cand, json.dumps(convert(json.loads(raw), a.v), indent=2))
        run([SB, "check", "-c", str(cand)])
        info[u] = {"cfg": str(cfg), "bak": str(bak), "cand": str(cand), "cand_sha": sha(cand), "mode": st.st_mode & 0o777, "uid": st.st_uid, "gid": st.st_gid}
    run(["systemd-run", "--on-active=240s", "--unit", f"google-rb-{a.token}", sys.executable, os.path.abspath(__file__), "rollback", a.token])
    w_atom(PEND, json.dumps({"token": a.token, "units": info}))
    try:
        for u in UNITS:
            m = info[u]
            if sha(m["cfg"]) != sha(m["bak"]):
                raise RuntimeError("config drift")
            w_atom(m["cfg"], Path(m["cand"]).read_text(), m["mode"], m["uid"], m["gid"])
            run(["systemctl", "restart", u])
            if run(["systemctl", "is-active", u]).stdout.strip() != "active":
                raise RuntimeError(u)
    except Exception:
        restore(info)
        die("apply failed, rolled back")
    print("GD:applied")

def cmd_confirm(a):
    chk_tok(a.token)
    if not PEND.exists():
        die("not pending")
    p = rjson(PEND)
    if p["token"] != a.token:
        die("token mismatch")
    for u in UNITS:
        m = p["units"][u]
        if sha(m["cfg"]) != m["cand_sha"] or run(["systemctl", "is-active", u], check=False).stdout.strip() != "active":
            die("state mismatch")
    PEND.unlink()
    print("GD:confirmed")

def cmd_rollback(a):
    chk_tok(a.token)
    if PEND.exists():
        p = rjson(PEND)
        if p["token"] == a.token:
            restore(p["units"])
    print("GD:rolledback")

def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("status").set_defaults(fn=cmd_status)
    for n, f in (("probe", cmd_probe), ("stop", cmd_stop)):
        p = sp.add_parser(n)
        p.add_argument("v", type=int, choices=(4, 6))
        p.set_defaults(fn=f)
    pa = sp.add_parser("apply")
    pa.add_argument("v", type=int, choices=(4, 6))
    pa.add_argument("token")
    pa.set_defaults(fn=cmd_apply)
    for n, f in (("confirm", cmd_confirm), ("rollback", cmd_rollback)):
        p = sp.add_parser(n)
        p.add_argument("token")
        p.set_defaults(fn=f)
    args = ap.parse_args()
    os.umask(0o077)
    lock_do(lambda: args.fn(args))

if __name__ == "__main__":
    main()
