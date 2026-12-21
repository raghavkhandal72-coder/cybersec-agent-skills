import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "skills/taint-guard/scripts/scan_taint.py"


def load():
    spec = importlib.util.spec_from_file_location("scan_taint", SCANNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TaintGuardTests(unittest.TestCase):
    def scan_code(self, code: str):
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "agent.py"
            target.write_text(code, encoding="utf-8")
            return module.scan(target)

    def test_web_to_shell_flagged_critical(self):
        findings = self.scan_code(
            "import os, requests\n"
            "page = requests.get(url).text\n"
            "os.system('echo ' + page)\n")
        self.assertEqual([f["rule"] for f in findings],
                         ["taint/shell-exec"])
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[0]["source"], "web-fetch")

    def test_sanitized_flow_is_clean(self):
        findings = self.scan_code(
            "import shlex, subprocess, requests\n"
            "page = requests.get(url).text\n"
            "safe = shlex.quote(page)\n"
            "subprocess.run(['echo', safe])\n")
        self.assertEqual(findings, [])

    def test_tainted_parameter_to_file_write(self):
        findings = self.scan_code(
            "def save(email_body):\n"
            "    with open('dump.txt', 'w') as fh:\n"
            "        fh.write(email_body)\n")
        self.assertIn("taint/file-write",
                      [f["rule"] for f in findings])

    def test_reassignment_cleanses(self):
        findings = self.scan_code(
            "import os, requests\n"
            "data = requests.get(url).text\n"
            "data = 'constant'\n"
            "os.system(data)\n")
        self.assertEqual(findings, [])

    def test_cli_json_and_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.py"
            target.write_text(
                "import os\ncmd = input()\nos.system(cmd)\n",
                encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCANNER), str(target)],
                capture_output=True, text=True)
            report = json.loads(proc.stdout)
            self.assertEqual(report["findings"][0]["rule"],
                             "taint/shell-exec")
            proc = subprocess.run(
                [sys.executable, str(SCANNER), str(target),
                 "--format", "sarif"],
                capture_output=True, text=True)
            sarif = json.loads(proc.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(
                sarif["runs"][0]["results"][0]["ruleId"],
                "taint/shell-exec")


if __name__ == "__main__":
    unittest.main()
