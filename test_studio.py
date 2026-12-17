import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
import studio_check as c
import google_watch as w


class TestStudio(unittest.TestCase):
    def test_response(self):
        for code,body,state in [
            (200,b'{"models":[{"name":"models/gemini-2.0"}]}',"ok"),
            (200,b'[["gemini-4-test"]]',"ok"),
            (403,b'User location is not supported for the API use.',"region"),
            (403,b'Permission denied',"unknown"), (429,b'quota',"unknown"),
            (200,b'{"models":[]}',"unknown"),(200,b'{"error":"gemini-test"}',"unknown"),
            (200,b'<html>gemini-test</html>',"unknown")]:
            self.assertEqual(c.classify(code,body),state)

    def test_no_ui_only_success(self):
        self.assertEqual(c.verdict("ok",[]),"unknown")
        self.assertEqual(c.verdict("ok",[(403,"unknown")]),"unknown")
        self.assertEqual(c.verdict("region",[(200,"ok")]),"region")
        self.assertEqual(c.verdict("login",[]),"login")

    @patch("google_watch.time.sleep")
    def test_probe_start_retry(self, sleep):
        with patch.object(w,"_isolated_attempt",side_effect=[RuntimeError(), "ok",RuntimeError(),RuntimeError()]) as probe:
            self.assertEqual(w.probe_isolated({},6,Mock()),"ok")
            self.assertEqual(w.probe_isolated({},4,Mock()),"unknown")
            self.assertEqual(probe.call_count,4)

    def test_listener(self):
        page=Mock()
        results=c.attach(page)
        receive=page.on.call_args.args[1]
        r=SimpleNamespace(url="https://aistudio.google.com.test/ListModels",status=200,body=lambda:b'[["gemini-test"]]')
        receive(r)
        self.assertFalse(results)
        r.url="https://aistudio.google.com/rpc/ListModels"
        receive(r)
        self.assertEqual(results,[(200,"ok")])

    def test_partial_retry(self):
        with patch("products.web",side_effect=[("ok","unknown"),("unknown","ok")]) as web, patch.object(w,"run_cli",return_value="ok") as cli:
            self.assertEqual(w.run_model_test({"require_local_port":10808}),"ok")
            self.assertEqual(web.call_args.args[-1],("studio",))
            self.assertEqual(web.call_count,2)
            cli.assert_called_once()

    def test_retry_limit(self):
        with patch("products.web",return_value=("ok","region")) as web, patch.object(w,"run_cli",return_value="unknown") as cli:
            self.assertEqual(w.run_model_test({"require_local_port":10808}),"unknown")
            self.assertEqual(cli.call_count,2)
            web.assert_called_once()

    def test_preserve_known_results(self):
        web,cli=Mock(return_value=("ok","unknown")),Mock(return_value="ok")
        self.assertEqual(c.retry_once(("unknown","login"),"unknown",web,cli),("ok","login","ok"))
        web.assert_called_once_with(("gemini",))
        cli.assert_called_once()


if __name__ == "__main__":
    unittest.main()
