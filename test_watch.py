from pathlib import Path
import unittest
import json
from watch import snapshot, changes


class WatchTest(unittest.TestCase):
    def test_replacement(self):
        report = snapshot(Path("events.jsonl"), 3, 5)
        empty = {"alerts": [], "counts": {}, "events": 0}
        delta = changes(empty, report)
        self.assertEqual(len(delta["added"]), 3)
        self.assertNotIn("demo", json.dumps(delta))
        self.assertEqual(changes(report, empty)["removed"], delta["added"])
        self.assertFalse(changes(report, report)["added"])

    def test_change_threshold(self):
        path = Path("events.jsonl")
        diff = changes(snapshot(path, 3, 5), snapshot(path, 4, 5))
        self.assertEqual(len(diff["removed"]), 2)

    def test_reject_replacement_during_analysis(self):
        from unittest.mock import patch
        from tempfile import TemporaryDirectory
        from agkor import analyze
        with TemporaryDirectory() as folder:
            path = Path(folder) / "export"
            path.write_bytes(Path("events.jsonl").read_bytes())

            def replace(*args):
                report = analyze(*args)
                other = path.with_name("replacement")
                other.write_bytes(path.read_bytes())
                other.replace(path)
                return report

            with patch("agkor.analyze", replace), self.assertRaisesRegex(ValueError, "changed"):
                snapshot(path, 3, 5)

    def test_limits_and_bom(self):
        from agkor import bounded_lines, MAX_LINE
        from io import BytesIO
        self.assertEqual(list(bounded_lines(BytesIO(b"\xef\xbb\xbf{}\n"))), ["{}\n"])
        with self.assertRaisesRegex(ValueError, "64 KiB"):
            list(bounded_lines(BytesIO(b" " * (MAX_LINE + 1))))

    @unittest.skipUnless(Path("build/agkor").is_file(), "make all first")
    def test_native_and_python_parity(self):
        import subprocess
        for threshold in (1, 3, 4):
            raw = subprocess.check_output(["build/agkor", "-", str(threshold)],
                                          input=Path("events.jsonl").read_bytes())
            self.assertEqual(json.loads(raw), snapshot(Path("events.jsonl"), threshold, 5))
