import contextlib
import json
import logging
import os
import tempfile
import unittest
from unittest.mock import patch

import google_watch as w


def _close_gw_handlers():
    logger = logging.getLogger("google_watch")
    for h in list(logger.handlers):
        h.close()
        logger.removeHandler(h)


class TestGoogleWatchOffline(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.settings_path = os.path.abspath(
            os.path.join(self.tmpdir.name, "settings.json")
        )
        self.settings = {
            "model": "placeholder-model",
            "agy": "placeholder-agy",
            "bitvise": "placeholder-bitvise",
            "profile": "placeholder-profile",
        }
        with open(self.settings_path, "w", encoding="utf-8") as f:
            json.dump(self.settings, f)

    def tearDown(self):
        _close_gw_handlers()
        self.tmpdir.cleanup()

    def test_manual_verified_only(self):
        with (patch.object(w, "DirLock", contextlib.nullcontext),
              patch.object(w, "get_status", return_value=6),
              patch.object(w, "probe_isolated", side_effect=["unknown","ok"]) as probe,
              patch.object(w, "apply_and_verify", return_value=0) as apply):
            args = ["--settings", self.settings_path, "--mode"]
            self.assertEqual(w.main(args+["ipv6"]), 0)
            probe.assert_not_called()
            self.assertEqual(w.main(args+["ipv4"]), 1)
            apply.assert_not_called()
            self.assertEqual(w.main(args+["ipv4"]), 0)
            self.assertEqual(apply.call_args.args[1], 4)

    def test_classify(self):
        self.assertEqual(w.classify(0, "OK"), "ok")
        self.assertEqual(
            w.classify(
                1,
                "FAILED_PRECONDITION User location is not supported for the API use.",
            ),
            "region",
        )
        self.assertEqual(w.classify(1, "RESOURCE_EXHAUSTED quota exceeded"), "unknown")

    def test_main_auto_switch_and_cooldown(self):
        cases = [
            ("region-1", "region-1", "ok", True),
            ("region-0", "region-1", "ok", False),
            ("region-2", "region-2", "unknown", False),
            ("region-01", "region-01", "ok", True),
            ("ok", "region", "ok", False),
            ("unknown", "region", "ok", False),
            ("region", "ok", "ok", False),
            ("region", "unknown", "ok", False),
            ("region", "region", "unknown", False),
            ("region", "region", "region", False),
            ("region", "region", "ok", True),
        ]
        for prod, iso6, iso4, expect_switch in cases:
            state = os.path.join(self.tmpdir.name, "google_watch_state.json")
            if os.path.exists(state):
                os.unlink(state)
            with self.subTest(prod=prod, iso6=iso6, iso4=iso4):
                with (
                    patch.object(w, "DirLock", contextlib.nullcontext),
                    patch.object(w, "get_status", return_value=6),
                    patch.object(w, "run_model_test", return_value=prod),
                    patch.object(
                        w,
                        "probe_isolated",
                        side_effect=lambda _s, v, _l: iso6 if v == 6 else iso4,
                    ),
                    patch.object(w, "apply_and_verify", return_value=0) as mock_apply,
                ):
                    w.main(["--settings", self.settings_path, "--mode", "auto"])
                    if expect_switch:
                        mock_apply.assert_called_once()
                        self.assertEqual(mock_apply.call_args[0][1], 4)
                    else:
                        mock_apply.assert_not_called()

        with (
            patch.object(w, "DirLock", contextlib.nullcontext),
            patch.object(w, "get_status", return_value=6),
            patch.object(w, "run_model_test", return_value="region"),
            patch.object(
                w,
                "probe_isolated",
                side_effect=lambda _s, v, _l: "region" if v == 6 else "ok",
            ),
            patch.object(w, "apply_and_verify", return_value=0) as mock_apply,
        ):
            w.main(["--settings", self.settings_path, "--mode", "auto"])
            w.main(["--settings", self.settings_path, "--mode", "auto"])
            mock_apply.assert_not_called()

    def test_apply_and_verify_rollback_and_ok(self):
        logger = logging.getLogger("google_watch")
        with (
            patch.object(w, "run_hidden") as mock_hidden,
            patch.object(w, "get_status", return_value=4),
            patch.object(w, "run_model_test", return_value="unknown"),
            patch.object(w, "run_sexec", return_value="confirmed") as mock_sexec,
        ):
            rc = w.apply_and_verify(self.settings, 4, logger)
            self.assertNotEqual(rc, 0)
            self.assertTrue(mock_hidden.called)
            self.assertTrue(mock_sexec.call_args.args[1].startswith("rollback "))

        with (
            patch.object(w, "run_hidden") as mock_hidden,
            patch.object(w, "get_status", return_value=4),
            patch.object(w, "run_model_test", return_value="ok"),
            patch.object(w, "run_sexec", return_value="confirmed") as mock_sexec,
        ):
            rc = w.apply_and_verify(self.settings, 4, logger)
            self.assertEqual(rc, 0)
            self.assertTrue(mock_hidden.called)
            self.assertTrue(mock_sexec.call_args.args[1].startswith("confirm "))


if __name__ == "__main__":
    unittest.main()
