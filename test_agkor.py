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
