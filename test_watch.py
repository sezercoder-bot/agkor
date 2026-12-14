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
