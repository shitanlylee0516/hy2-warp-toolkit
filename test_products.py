import unittest
from unittest.mock import patch

import bridge
import google_watch
import products


class TestProducts(unittest.TestCase):
    def test_classify_region(self):
        self.assertEqual(
            products.classify("gemini", "User location is not supported for the API use"),
            "region",
        )
        self.assertEqual(
            products.classify("studio", "Gemini 目前不支持你所在的地区"),
            "region",
        )

    def test_classify_login(self):
        self.assertEqual(products.classify("gemini", "Sign in"), "login")
        self.assertEqual(products.classify("studio", "Sign in"), "login")

    def test_classify_ok_gemini(self):
        self.assertEqual(products.classify("gemini", "New chat Scheduled Ask Gemini", editor_ready=True), "ok")
        self.assertEqual(products.classify("gemini", "Ask Gemini"), "unknown")

    def test_rotating_gemini_prompts(self):
        for nav in ("New chat Scheduled", "发起新对话 已安排"):
            for hint in ("Ask Gemini", "问问 Gemini", "输入 @", "", "Try something new"):
                self.assertEqual(products.classify("gemini", nav + hint, editor_ready=True), "ok")
                self.assertEqual(products.classify("gemini", nav + hint), "unknown")
        for text, expected in [("New chat", "unknown"), ("登录", "login"),
                               ("Gemini 目前不支持你所在的地区", "region"),
                               ("Permission denied", "unknown")]:
            prefix = "" if text == "New chat" else "发起新对话 已安排\n"
            self.assertEqual(products.classify("gemini", prefix + text, editor_ready=True), expected)

    def test_classify_ok_studio(self):
        text = "Run settings gemini-4-test System instructions"
        self.assertEqual(products.classify("studio", text), "ok")
        self.assertEqual(products.classify("studio", "Run settings"), "unknown")
        self.assertEqual(products.classify("studio", text + "\nFailed to list models: User location is not supported for the API use."), "region")

    def test_classify_unknown(self):
        self.assertEqual(products.classify("gemini", "Loading..."), "unknown")
        self.assertEqual(products.classify("studio", ""), "unknown")

    def test_combine(self):
        self.assertEqual(products.combine(("ok", "region", "ok")), "region-1")
        self.assertEqual(products.combine(("ok", "ok", "ok")), "ok")
        self.assertEqual(products.combine(("ok", "login", "ok")), "unknown")
        self.assertEqual(products.combine(("ok", "unknown", "ok")), "unknown")
        self.assertEqual(products.combine(("login", "region", "ok")), "unknown")

    def test_bridge_is_google(self):
        self.assertTrue(bridge._is_google("google.com"))
        self.assertTrue(bridge._is_google("www.google.com"))
        self.assertTrue(bridge._is_google("googleapis.com"))
        self.assertTrue(bridge._is_google("generativelanguage.googleapis.com"))
        self.assertFalse(bridge._is_google("notgoogle.com"))
        self.assertFalse(bridge._is_google("google.com.evil.com"))
        self.assertFalse(bridge._is_google("example.com"))

    def test_run_model_test_region_1(self):
        with patch.object(google_watch, "run_cli", return_value="ok") as mock_cli, patch.object(
            products, "web", return_value=("ok", "region")
        ) as mock_web:
            result = google_watch.run_model_test({"require_local_port": 10808})
        self.assertEqual(result, "region-1")
        mock_cli.assert_called_once()
        mock_web.assert_called_once()


if __name__ == "__main__":
    unittest.main()
