import io, time
import json
import sqlite3
import unittest
from contextlib import redirect_stdout

import warp_observer as w


class TestWarpObserver(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE logs(ts INTEGER, kind TEXT, data TEXT)")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def _payload(self, ip="2001:db8::1", colo="ABC", status="ok", loc="US"):
        return {
            "v6": {
                "status": status,
                "ip": ip,
                "loc": loc,
                "colo": colo,
            }
        }

    def _run_cmd_event(self, args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            w.cmd_event(self.conn, args)
        return buf.getvalue().strip()

    def test_write_log_retention_30_days(self):
        now = 2_000_000_000
        old_ts = now - (30 * 86400 + 1)
        keep_ts = now - (30 * 86400 - 10)

        w.write_log(self.conn, old_ts, "sample", self._payload(ip="2001:db8::9"))
        w.write_log(self.conn, keep_ts, "sample", self._payload(ip="2001:db8::8"))
        w.write_log(self.conn, now, "sample", self._payload(ip="2001:db8::1"))

        rows = self.conn.execute("SELECT ts, kind, data FROM logs ORDER BY ts ASC").fetchall()
        self.assertEqual([r[0] for r in rows], [keep_ts, now])
        self.assertEqual(json.loads(rows[-1][2])["v6"]["ip"], "2001:db8::1")

    def test_cmd_event_changed(self):
        t0 = int(time.time()) - 1202
        w.write_log(self.conn, t0, "sample", self._payload(ip="2001:db8::1", colo="ABC"))
        w.write_log(self.conn, t0 + 900, "sample", self._payload(ip="2001:db8::2", colo="ABC"))

        out = self._run_cmd_event(["6", "prod", "ok", "region", "ok"])
        self.assertIn("GD:changed", out)

    def test_cmd_event_stable_ignores_colo_change(self):
        t0 = int(time.time()) - 1202
        w.write_log(self.conn, t0, "sample", self._payload(ip="2001:db8::1", colo="ABC"))
        w.write_log(self.conn, t0 + 900, "sample", self._payload(ip="2001:db8::1", colo="XYZ"))

        out = self._run_cmd_event(["6", "prod", "ok", "region", "ok"])
        self.assertIn("GD:stable", out)

    def test_cmd_event_stale_outside_20min_is_unknown(self):
        t0 = int(time.time()) - 1202
        w.write_log(self.conn, t0, "sample", self._payload(ip="2001:db8::1"))
        w.write_log(self.conn, t0 + 1201, "sample", self._payload(ip="2001:db8::2"))

        out = self._run_cmd_event(["6", "prod", "ok", "region", "ok"])
        self.assertIn("GD:unknown", out)

    def test_cmd_event_invalid_args_raises_system_exit(self):
        with self.assertRaises(SystemExit):
            w.cmd_event(self.conn, ["6", "prod"])


if __name__ == "__main__":
    unittest.main()
