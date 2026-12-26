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

    def test_empty_input_and_platform_mismatch_scope(self):
        empty = run(["build/agkor", "--hourly", "--chains", "--platform", "windows",
                     "--from", "2024-02-29", "--through", "2024-02-29", "-"],
                    input=b"\n   \n", capture_output=True, check=True)
        report = json.loads(empty.stdout)
        self.assertEqual(report["events"], 0)
        self.assertEqual(report["counts"], {})
        self.assertEqual(report["alerts"], [])
        self.assertEqual(report["hourly_utc"], {})
        self.assertEqual(report["chains"], [])
        self.assertEqual(report["scope"], {
            "platform": "windows", "from": "2024-02-29", "through": "2024-02-29", "input_events": 0
        })

        mismatch = run(["build/agkor", "--hourly", "--chains", "--platform", "linux",
                        "examples/midnight.jsonl", "1", "5"],
                       capture_output=True, check=True)
        m_report = json.loads(mismatch.stdout)
        self.assertEqual(m_report["events"], 0)
        self.assertEqual(m_report["scope"]["input_events"], 3)
        self.assertEqual(m_report["hourly_utc"], {})
        self.assertEqual(m_report["chains"], [])

    def test_boundary_utc_dates_cli(self):
        for date in ("0001-01-01", "2000-02-29", "2024-02-29", "9999-12-31"):
            ok = run(["build/agkor", "--from", date, "--through", date, "-"],
                     input=b"", capture_output=True, check=True)
            self.assertEqual(json.loads(ok.stdout)["events"], 0)
        for bad in ("0000-01-01", "1900-02-29", "2026-02-29", "+2026-01-01", "2026-01-01 "):
            res = run(["build/agkor", "--from", bad, "-"], input=b"", capture_output=True)
            self.assertEqual(res.returncode, 1)
            self.assertFalse(res.stdout)

    def test_cli_hardening_flags_non_utf8_and_non_regular_files(self):
        import os
        from tempfile import TemporaryDirectory

        help_res = run(["build/agkor", "--help"], capture_output=True, text=True)
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("Use agkor", help_res.stdout)

        for bad_args in (["-x"], ["--hourly", "--hourly"], ["events.jsonl", "0"],
                         ["events.jsonl", "3", "0"], ["events.jsonl", "3", "1441"],
                         ["events.jsonl", "3", "5", "extra"]):
            res = run(["build/agkor", *bad_args], capture_output=True)
            self.assertEqual(res.returncode, 1)
            self.assertFalse(res.stdout)

        non_utf8 = run(["build/agkor", b"no-such-file-\xff"], capture_output=True)
        self.assertEqual(non_utf8.returncode, 1)
        self.assertNotIn(b"panicked", non_utf8.stderr)
        self.assertFalse(non_utf8.stdout)

        dir_res = run(["build/agkor", "."], capture_output=True, text=True)
        self.assertEqual(dir_res.returncode, 1)
        self.assertIn("Expected a regular file", dir_res.stderr)
        self.assertEqual(dir_res.stdout, "")

        if hasattr(os, "mkfifo"):
            with TemporaryDirectory() as folder:
                fifo = Path(folder) / "pipe.jsonl"
                os.mkfifo(fifo)
                fifo_res = run(["build/agkor", str(fifo)], capture_output=True, text=True, timeout=3)
                self.assertEqual(fifo_res.returncode, 1)
                self.assertIn("Expected a regular file", fifo_res.stderr)
                self.assertEqual(fifo_res.stdout, "")
