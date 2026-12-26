import json
import unittest
from pathlib import Path

from agkor import analyze


def event(time, account="alpha", code=4625):
    return json.dumps(dict(time="2026-01-01T" + time, host="workstation",
                           platform="windows", account=account, event=code))


class AlertTests(unittest.TestCase):
    def test_sample_reports_source_without_names(self):
        lines = Path("events.jsonl").read_text().splitlines()
        result = analyze(lines, 3, 5)
        self.assertEqual([a["line"] for a in result["alerts"]], [4, 5, 6])
        self.assertNotIn("demo", json.dumps(result))

    def test_inclusive_boundary_with_mixed_offsets_and_reversed_input(self):
        lines = [event("13:05:00+03:00"), event("10:00:00Z")]
        self.assertEqual(analyze(lines, 2, 5)["alerts"][0]["line"], 1)
        lines[0] = event("13:05:01+03:00")
        self.assertFalse(analyze(lines, 2, 5)["alerts"])

    def test_accounts_and_success_reset(self):
        lines = [event("10:00Z"), event("10:01Z", "beta"),
                 event("10:02Z", code=4624), event("10:03Z")]
        self.assertFalse(analyze(lines, 2, 5)["alerts"])

    def test_missing_zone_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            analyze(["", event("10:00")], 2, 5)

    def test_malformed_jsonl_and_invalid_fields_rejected(self):
        bad_rows = [
            '"string"',
            "123",
            "true",
            "null",
            "[]",
            event("10:00:00Z") + " trailing",
            event("10:00:00Z", code=4625.0),
            event("10:00:00Z", code=True),
            '{"time":"2026-01-01T10:00:00Z","platform":"windows","host":"h","account":"a","event":4625,"x":NaN}',
            '{"time":"2026-01-01T10:00:00Z","platform":"windows","host":"h","account":"a","event":4625,"x":Infinity}',
            '{"time":"2026-01-01T10:00:00Z","platform":"windows","host":"   ","account":"a","event":4625}',
            '{"time":"2026-01-01T10:00:00Z","platform":"linux","host":"h","account":"a","event":4625}',
            '{"time":"2026-02-29T10:00:00Z","platform":"windows","host":"h","account":"a","event":4625}',
            '{"time":"2026-01-01T10:00:00Z"',
        ]
        for row in bad_rows:
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "line 2"):
                analyze(["", row], 1, 5)

    def test_empty_input_and_invalid_parameters(self):
        result = analyze(["", "   \n"], 1, 5, chains=True)
        self.assertEqual(result["events"], 0)
        self.assertEqual(result["counts"], {})
        self.assertEqual(result["alerts"], [])
        self.assertEqual(result["chains"], [])
        for threshold, minutes in [(0, 5), (-1, 5), (True, 5), (1, 0), (1, 1441), (1, True)]:
            with self.subTest(threshold=threshold, minutes=minutes), self.assertRaises(ValueError):
                analyze([], threshold, minutes)

    def test_cli_hides_missing_path_and_rejects_non_regular_files(self):
        import os
        import subprocess
        import sys
        from tempfile import TemporaryDirectory

        secret_path = "/no/such/secret-analyst-home/missing.jsonl"
        missing = subprocess.run([sys.executable, "agkor.py", secret_path], capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(missing.stdout, "")
        self.assertNotIn("secret-analyst-home", missing.stderr)

        directory = subprocess.run([sys.executable, "agkor.py", "."], capture_output=True, text=True)
        self.assertEqual(directory.returncode, 2)
        self.assertEqual(directory.stdout, "")
        self.assertIn("directory", directory.stderr.lower())

        if hasattr(os, "mkfifo"):
            with TemporaryDirectory() as folder:
                fifo = Path(folder) / "pipe.jsonl"
                os.mkfifo(fifo)
                fifo_res = subprocess.run(
                    [sys.executable, "agkor.py", str(fifo)], capture_output=True, text=True, timeout=3
                )
                self.assertEqual(fifo_res.returncode, 2)
                self.assertEqual(fifo_res.stdout, "")
                self.assertIn("Expected a regular file", fifo_res.stderr)
