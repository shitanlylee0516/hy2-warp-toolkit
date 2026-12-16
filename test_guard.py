import argparse
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import google_route as g
from test_tcp import load


class TestGoogleRouteGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bk = self.root / "bk"
        self.pend = self.root / "pend"
        self.node_cfg = self.root / "hy2-node" / "config.json"
        self.tcp_cfg = self.root / "hy2-tcp" / "config.json"
        self.node_cfg.parent.mkdir(parents=True, exist_ok=True)
        self.tcp_cfg.parent.mkdir(parents=True, exist_ok=True)

        inst = load("install-hy2.sh")
        s = dict(
            domain="node.example.com",
            mode="domain",
            email="admin@example.com",
            port=443,
            password="test+/secret",
            token="a" * 48,
        )
        inst["ensure_tcp_state"](s)
        node_data, tcp_data = inst["config"](s), inst["tcp_config"](s)
        self.orig_node = (
            node_data if isinstance(node_data, str) else json.dumps(node_data)
        ).encode()
        self.orig_tcp = (
            tcp_data if isinstance(tcp_data, str) else json.dumps(tcp_data)
        ).encode()
        self.node_cfg.write_bytes(self.orig_node)
        self.tcp_cfg.write_bytes(self.orig_tcp)

        self.path_map = {
            "/etc/hy2-node/config.json": self.node_cfg,
            "/etc/hy2-tcp/config.json": self.tcp_cfg,
        }
        self.cmds = []
        self.ns = argparse.Namespace(v=6, token="1234567890abcdef")

    def tearDown(self):
        self.tmp.cleanup()

    def _fake_path(self, p):
        return self.path_map.get(str(p), Path(p))

    def _run_ok(self, cmd, check=True):
        self.cmds.append(list(cmd))
        return SimpleNamespace(stdout="active", returncode=0)

    def _run_ctx(self, run_fn=None):
        return patch.multiple(
            g,
            BK=self.bk,
            PEND=self.pend,
            Path=self._fake_path,
            run=run_fn or self._run_ok,
        )

    def test_apply_then_rollback_restores_exact_bytes(self):
        with self._run_ctx(), patch.object(g.os, "chown"):
            g.cmd_apply(self.ns)
            sched_idx = next(
                i
                for i, c in enumerate(self.cmds)
                if "systemd-run" in c and "--on-active=240s" in c
            )
            restart_idx = next(
                i for i, c in enumerate(self.cmds) if "restart" in c
            )
            self.assertLess(sched_idx, restart_idx)
            g.cmd_rollback(self.ns)

        self.assertEqual(self.node_cfg.read_bytes(), self.orig_node)
        self.assertEqual(self.tcp_cfg.read_bytes(), self.orig_tcp)

    def test_apply_confirm_then_rollback_keeps_v6(self):
        with self._run_ctx(), patch.object(g.os, "chown"):
            g.cmd_apply(self.ns)
            applied_node = self.node_cfg.read_bytes()
            applied_tcp = self.tcp_cfg.read_bytes()
            g.cmd_confirm(self.ns)
            g.cmd_rollback(self.ns)

        self.assertEqual(self.node_cfg.read_bytes(), applied_node)
        self.assertEqual(self.tcp_cfg.read_bytes(), applied_tcp)

    def test_second_restart_failure_restores_both(self):
        restarts = 0

        def fail_second_restart(cmd, check=True):
            nonlocal restarts
            self.cmds.append(list(cmd))
            if "restart" in cmd:
                restarts += 1
                if restarts == 2:
                    raise RuntimeError("injected restart failure")
            return SimpleNamespace(stdout="active", returncode=0)

        with self._run_ctx(fail_second_restart), patch.object(g.os, "chown"):
            with self.assertRaises(SystemExit):
                g.cmd_apply(self.ns)

        self.assertEqual(self.node_cfg.read_bytes(), self.orig_node)
        self.assertEqual(self.tcp_cfg.read_bytes(), self.orig_tcp)


if __name__ == "__main__":
    unittest.main()
