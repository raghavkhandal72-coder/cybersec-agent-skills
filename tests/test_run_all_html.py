"""Tests for run_all unified HTML report (--html / to_html)."""
import importlib.util
import io
import json
import tempfile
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
    "tool": "run_all", "root": "/tmp/<repo>",
    "summary": {"total": 3,
                "by_tool": {"secrets": 2, "injection": 1, "deps": 0},
                "by_severity": {"critical": 1, "high": 1, "medium": 1,
                                "low": 0, "info": 0}},
    "findings": [
        {"tool": "secrets", "rule": "secrets/aws", "file": "a.py",
         "line": 1, "severity": "critical",
         "title": "<script>alert(1)</script>", "guidance": "rotate & revoke",
         "evidence": "AKIA<EXAMPLE>"},
        {"tool": "secrets", "rule": "secrets/generic", "file": "b.py",
         "line": 2, "severity": "high", "title": "Hardcoded secret",
         "guidance": "use env", "evidence": "password = 'x'"},
        {"tool": "injection", "rule": "injection/override",
         "file": "prompt.md", "line": 3, "severity": "medium",
         "title": "Instruction override", "guidance": "review",
         "evidence": "<img src=x onerror=alert(1)>"},
    ],
    "errors": [{"tool": "deps", "error": "boom <b>"}],
}


class HtmlReportTests(unittest.TestCase):
    def test_cards_counts_match_summary(self):
        page = run_all.to_html(REPORT)
        self.assertIn('class="card total" data-count="3"', page)
        self.assertIn('class="card critical" data-count="1"', page)
        self.assertIn('class="card low" data-count="0"', page)
        # Per-skill sections with counts, incl. clean scanner.
        self.assertIn('data-tool="secrets" data-count="2"', page)
        self.assertIn('data-tool="injection" data-count="1"', page)
        self.assertIn('data-tool="deps" data-count="0"', page)
        self.assertIn("prompt-injection-guard", page)
        self.assertIn("No findings from this scanner", page)

    def test_everything_escaped_no_scripts_or_external_assets(self):
        page = run_all.to_html(REPORT)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&lt;img", page)
        self.assertIn("rotate &amp; revoke", page)
        self.assertIn("boom &lt;b&gt;", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("src=\"http", page)
        self.assertNotIn("href=\"http://", page)  # ecosystem https only

    def test_ecosystem_footer(self):
        page = run_all.to_html(REPORT)
        self.assertIn("Thank you for connecting", page)
        for repo in ("cybersec-agent-skills", "mcp-keepalive",
                     "pqc-ast", "agent-security-suite"):
            self.assertIn(f"github.com/raghavkhandal72-coder/{repo}", page)

    def test_html_flag_writes_file_json_stdout_pure_bell_rings(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sub" / "report.html"
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(run_all, "run_scanners",
                                   return_value=REPORT), \
                    redirect_stdout(out), redirect_stderr(err):
                code = run_all.main(
                    [".", "--only", "secrets,injection,deps",
                     "--html", str(target), "--bell"])
            self.assertEqual(code, 0)
            parsed = json.loads(out.getvalue())  # stdout pure JSON
            self.assertEqual(parsed["summary"]["total"], 3)
            self.assertIn("\a", err.getvalue())  # bell unchanged
            self.assertNotIn("Thank you", err.getvalue())
            page = target.read_text(encoding="utf-8")
            self.assertIn('data-count="3"', page)
            self.assertIn("Thank you for connecting", page)

    def test_html_flag_with_only_subset_live(self):
        # Real scanners, subset only: sections only for scanners run.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "r.html"
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = run_all.main(
                    [str(ROOT / "evals/vulnerable/leaked-secrets"),
                     "--only", "secrets", "--html", str(target)])
            self.assertEqual(code, 0)
            page = target.read_text(encoding="utf-8")
            self.assertIn('data-tool="secrets"', page)
            self.assertNotIn('data-tool="injection"', page)
            total = json.loads(out.getvalue())["summary"]["total"]
            self.assertIn(f'class="card total" data-count="{total}"', page)


if __name__ == "__main__":
    unittest.main()
