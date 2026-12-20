"""Cross-check the flag parser and the engine with local synthetic data."""
import json
from pathlib import Path
from subprocess import run
import unittest


@unittest.skipUnless(Path("build/agkor").is_file(), "run make all first")
class ScopeTests(unittest.TestCase):
    def test_cli_and_stream_agree(self):
        args = ["build/agkor", "--hourly", "--chains", "--from", "2026-01-02",
                "--through", "2026-01-02", "--platform", "windows"]
        path = Path("examples/midnight.jsonl")
        a = run([*args, "--", path, "1"], capture_output=True, check=True)
        b = run([*args, "-", "1"], input=path.read_bytes(), capture_output=True, check=True)
        self.assertEqual(a.stdout, b.stdout)
        self.assertEqual(json.loads(a.stdout)["events"], 2)
        self.assertEqual(json.loads(a.stdout)["chains"], [])

    def test_flags_reject_ambiguity(self):
        for flags in (["--platform"], ["--platform", "other"], ["--from", "2026-02-29"],
                      ["--through", "2026-01-01", "--through", "2026-01-02"]):
            result = run(["build/agkor", *flags], capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)

    def test_empty_window(self):
        data = run(["build/agkor", "--chains", "--from", "2030-01-01", "events.jsonl"],
                   capture_output=True, check=True)
        report = json.loads(data.stdout)
        self.assertEqual(report["events"], 0)
        self.assertEqual(report["scope"]["input_events"], 6)
        self.assertEqual(report["alerts"], [])
