"""Tests for run_all alerting: bell, webhook, friendly summary."""
import importlib.util
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "run_all", ROOT / "tools" / "run_all.py")
run_all = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_all)

REPORT = {
    "tool": "run_all", "root": "/tmp/x",
    "summary": {"total": 2, "by_tool": {"flight": 2},
                "by_severity": {"critical": 1, "high": 1, "medium": 0,
                                "low": 0, "info": 0}},
    "findings": [
        {"tool": "flight", "rule": "flight/pipe-to-shell", "file": "s.jsonl",
         "line": 3, "severity": "critical", "title": "Pipe to shell",
         "guidance": "stop", "evidence": "curl x | sh SECRET"},
        {"tool": "secrets", "rule": "secrets/aws", "file": "a.py",
         "line": 1, "severity": "high", "title": "AWS key",
         "guidance": "rotate", "evidence": "AKIA..."},
    ],
    "errors": [],
}


class AlertTests(unittest.TestCase):
    def test_threshold_filter(self):
        self.assertEqual(len(run_all.alert_findings(REPORT, "critical")), 1)
        self.assertEqual(len(run_all.alert_findings(REPORT, "high")), 2)

    def test_webhook_payload_has_no_evidence(self):
        payload = run_all.webhook_payload(REPORT, "critical")
        blob = json.dumps(payload)
        self.assertNotIn("SECRET", blob)
        self.assertNotIn("evidence", blob)
        self.assertEqual(payload["alert_count"], 1)

    def test_webhook_refuses_plain_http_remote(self):
        msg = run_all.send_webhook("http://example.com/hook", {})
        self.assertIn("refused", msg)

    def test_webhook_posts_json(self):
        resp = mock.MagicMock(status=204)
        resp.__enter__ = mock.Mock(return_value=resp)
        resp.__exit__ = mock.Mock(return_value=False)
        with mock.patch.object(run_all.urllib.request, "urlopen",
                               return_value=resp) as opened:
            msg = run_all.send_webhook("https://example.com/hook",
                                       {"a": 1})
        self.assertIn("204", msg)
        req = opened.call_args[0][0]
        self.assertEqual(json.loads(req.data), {"a": 1})

    def test_friendly_summary_thanks_and_warns(self):
        text = run_all.friendly_summary(REPORT, "critical")
        self.assertIn("Thank you for connecting", text)
        self.assertIn("1 critical", text)
        self.assertIn("s.jsonl:3", text)

    def test_json_stdout_stays_pure_and_bell_rings(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_all, "run_scanners",
                               return_value=REPORT), \
                redirect_stdout(out), redirect_stderr(err):
            code = run_all.main([".", "--bell"])
        self.assertEqual(code, 0)
        json.loads(out.getvalue())  # stdout is pure JSON
        self.assertIn("\a", err.getvalue())
        self.assertNotIn("Thank you", err.getvalue())

    def test_html_mode_gets_summary_on_stderr(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_all, "run_scanners",
                               return_value=REPORT), \
                redirect_stdout(out), redirect_stderr(err):
            run_all.main([".", "--format", "html"])
        self.assertIn("Thank you for connecting", err.getvalue())
        # HTML report itself carries the ecosystem thank-you footer.
        self.assertIn("Thank you for connecting", out.getvalue())

    def test_quiet_suppresses_summary(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_all, "run_scanners",
                               return_value=REPORT), \
                redirect_stdout(out), redirect_stderr(err):
            run_all.main([".", "--format", "html", "--quiet"])
        self.assertEqual(err.getvalue(), "")

    def test_fail_on_critical(self):
        with mock.patch.object(run_all, "run_scanners",
                               return_value=REPORT), \
                redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(
                run_all.main([".", "--fail-on", "critical"]), 1)


if __name__ == "__main__":
    unittest.main()
