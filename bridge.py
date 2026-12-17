from contextlib import contextmanager
import re, select, socket, socketserver, threading

_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")
_GOOGLE = ("google.com", "googleapis.com")

def _is_google(host):
    h = host.lower()
    return any(h == d or h.endswith("." + d) for d in _GOOGLE)

def _read_head(sock):
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\r\n\r\n", 1)[0]

class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True

@contextmanager
def bridge(port, normal):
    seen, lock = set(), threading.Lock()
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            req = self.request
            req.settimeout(30)
            try:
                head = _read_head(req).decode("ascii", "strict")
                line = head.split("\r\n", 1)[0].split()
                if len(line) < 2 or line[0] != "CONNECT":
                    req.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                    return
                host, sep, p = line[1].rpartition(":")
                if not sep or p != "443" or not _HOST_RE.fullmatch(host):
                    req.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                up_port = port if _is_google(host) else normal
                with socket.create_connection(("127.0.0.1", up_port), 10) as up:
                    up.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii"))
                    status = _read_head(up).split(b"\r\n", 1)[0]
                    if b" 200 " not in status and not status.endswith(b" 200"):
                        req.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        return
                    with lock:
                        seen.add(host)
                    req.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    socks = [req, up]
                    while True:
                        r, _, _ = select.select(socks, [], [], 30)
                        if not r:
                            break
                        for s in r:
                            data = s.recv(65536)
                            if not data:
                                return
                            (up if s is req else req).sendall(data)
            except Exception:
                pass
    srv = _Server(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_address[1], seen
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
