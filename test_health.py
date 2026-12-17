import json
import sqlite3
import unittest

import warp_observer as w


class TestWarpObserverHealth(unittest.TestCase):
    def test_compute_cpu_pct(self):
        prev = {"_proc_id": "100:1", "_cpu_ticks": 1000, "_mono_s": 10.0}
        # 200 ticks over 1.0s at clk_tck=100 -> 200% (2 cores)
        self.assertAlmostEqual(
            w.compute_cpu_pct(prev, "100:1", 1200, 11.0, 100),
            200.0,
        )
        self.assertIsNone(w.compute_cpu_pct(None, "100:1", 1200, 11.0, 100))
        self.assertIsNone(w.compute_cpu_pct({}, "100:1", 1200, 11.0, 100))
        # pid change
        self.assertIsNone(w.compute_cpu_pct(prev, "101:1", 1200, 11.0, 100))
        # gap > 150s
        self.assertIsNone(w.compute_cpu_pct(prev, "100:1", 1200, 160.1, 100))

    def test_counts(self):
        def line(ts_s, msg):
            return json.dumps({
                "__REALTIME_TIMESTAMP": str(int(ts_s * 1_000_000)),
                "MESSAGE": msg,
            })

        lines = [
            line(9.0, "Watchdog reports hung daemon"),
            line(10.0, "Watchdog reports hung daemon; hang_tick=1"),
            line(11.0, "Watchdog reports hung daemon; hang_tick=10"),
            line(12.0, "WARN something"),
            line(13.0, "Reconnecting on connection failure"),
            line(20.0, "Watchdog reports hung daemon"),
        ]
        res = w.counts(lines, 10_000_000, 20_000_000)
        self.assertEqual(res["hangs"], 1)
        self.assertEqual(res["warnings"], 2)
        self.assertEqual(res["reconnects"], 1)

    def test_read_prev_sample(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE logs (ts INTEGER, kind TEXT, data TEXT)")
        health = {"rss_kib": 1024, "cpu_pct": 12.5}
        conn.execute(
            "INSERT INTO logs (ts, kind, data) VALUES (?, ?, ?)",
            (100, "sample", json.dumps({"health":health})),
        )
        conn.execute(
            "INSERT INTO logs (ts, kind, data) VALUES (?, ?, ?)",
            (200, "event", json.dumps({"msg": "later event"})),
        )
        ts, data = w._read_prev_sample(conn)
        self.assertEqual(ts, 100)
        self.assertEqual(data, health)

    def test_health_summary(self):
        rows = [
            {"rss_kib": 100, "cpu_pct": 10.0, "hangs": 1},
            {"rss_kib": 250, "cpu_pct": None, "hangs": 2},
        ]
        s = w.health_summary(rows)
        self.assertEqual(s["rss_kib_peak"], 250)
        self.assertIsNone(s["cpu_pct_last"])
        self.assertEqual(s["hangs_sum"], 3)

        rows_no_hangs = [{"rss_kib": 100, "cpu_pct": 5.0}]
        s2 = w.health_summary(rows_no_hangs)
        self.assertIsNone(s2["hangs_sum"])


if __name__ == "__main__":
    unittest.main()
