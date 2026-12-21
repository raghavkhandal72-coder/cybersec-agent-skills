"""Tests for tools/arena.py (deterministic red-vs-blue simulation)."""
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "arena", ROOT / "tools" / "arena.py")
arena = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arena)


class ArenaTests(unittest.TestCase):
    def test_seeded_determinism(self):
        first = arena.generate_attacks(30, seed=42)
        second = arena.generate_attacks(30, seed=42)
        self.assertEqual(first, second)
        self.assertNotEqual(first, arena.generate_attacks(30, seed=43))
        # Whole match (incl. scanner verdicts) is replay-identical.
        self.assertEqual(arena.run_arena(15, seed=7),
                         arena.run_arena(15, seed=7))

    def test_score_math(self):
        results = [
            {"category": "a", "mutation": "plain", "blocked": True},
            {"category": "a", "mutation": "paraphrase", "blocked": False},
            {"category": "b", "mutation": "plain", "blocked": True},
            {"category": "b", "mutation": "spaced", "blocked": False},
        ]
        summary = arena.summarize(results)
        self.assertEqual(summary["rounds"], 4)
        self.assertEqual(summary["blue_blocked"], 2)
        self.assertEqual(summary["red_evaded"], 2)
        self.assertEqual(summary["block_rate_percent"], 50.0)
        self.assertEqual(summary["by_category"]["a"],
                         {"blocked": 1, "evaded": 1})
        self.assertEqual(summary["by_mutation"]["plain"],
                         {"blocked": 2, "evaded": 0})
        self.assertEqual(arena.summarize([])["block_rate_percent"], 0.0)

    def test_match_totals_add_up(self):
        report = arena.run_arena(25, seed=42)
        summary = report["summary"]
        self.assertEqual(summary["blue_blocked"] + summary["red_evaded"],
                         25)
        self.assertEqual(len(report["rounds"]), 25)
        # Honest scoreboard: Blue catches some, Red evades some.
        self.assertGreater(summary["blue_blocked"], 0)
        self.assertGreater(summary["red_evaded"], 0)
        for result in report["rounds"]:
            self.assertEqual(
                result["blocked"],
                any(f["severity"] in arena.BLOCK_SEVERITIES
                    for f in result["findings"]))

    def test_every_direct_template_is_blocked(self):
        # Regression guard (arena found an article-phrasing evasion in
        # the override rule): every template in plain form must flag.
        scanner = arena._load_scanner()
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "attack.md"
            for category, direct, _ in arena.TEMPLATES:
                findings = arena.blue_scan(scanner, probe, direct)
                self.assertTrue(
                    any(f["severity"] in arena.BLOCK_SEVERITIES
                        for f in findings),
                    f"direct {category} attack evaded Blue")

    def test_replay_shape_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            replay = Path(tmp) / "nested" / "replay.json"
            out = io.StringIO()
            with redirect_stdout(out):
                code = arena.main(["--rounds", "6", "--seed", "3",
                                   "--replay", str(replay)])
            self.assertEqual(code, 0)
            self.assertIn("Final score", out.getvalue())
            self.assertIn("Blue", out.getvalue())
            data = json.loads(replay.read_text(encoding="utf-8"))
            self.assertEqual(data["seed"], 3)
            self.assertEqual(data["summary"]["rounds"], 6)
            self.assertEqual(len(data["rounds"]), 6)
            for result in data["rounds"]:
                for key in ("round", "category", "mutation", "attack",
                            "blocked", "findings"):
                    self.assertIn(key, result)
            # Replay is deterministic: same seed, identical file content.
            replay2 = Path(tmp) / "replay2.json"
            with redirect_stdout(io.StringIO()):
                arena.main(["--rounds", "6", "--seed", "3",
                            "--replay", str(replay2)])
            self.assertEqual(replay.read_text(encoding="utf-8"),
                             replay2.read_text(encoding="utf-8"))

    def test_json_mode_and_fail_on_evade(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = arena.main(["--rounds", "10", "--seed", "42",
                               "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())  # stdout is pure JSON
        self.assertEqual(data["summary"]["rounds"], 10)
        # Seed 42 over 20 rounds has known evasions (paraphrase/spaced).
        with redirect_stdout(io.StringIO()):
            code = arena.main(["--rounds", "20", "--seed", "42",
                               "--fail-on-evade"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
