"""Line-based correlation is opt-in and never discloses identity keys."""
import json
from pathlib import Path
import subprocess
import unittest

from agkor import analyze


def row(minute, event, account="person", host="test-pc"):
    return json.dumps(dict(platform="windows", account=account, host=host, event=event,
                           time=f"2026-01-01T12:{minute:02d}:00Z"))


class Chains(unittest.TestCase):
    def verify(self, rows, group=None):
        actual = analyze(rows, 2, 5, chains=True)
        self.assertNotIn('person', json.dumps(actual))
        self.assertNotIn('test-pc', json.dumps(actual))
        self.assertEqual(actual['chains'], [dict(failure_line=2, success_line=3, group_line=group)])
        if Path("build/agkor").exists():
            native = subprocess.check_output(["build/agkor", "--chains", "-", "2", "5"],
                                             input="\n".join(rows).encode())
            self.assertEqual(json.loads(native), actual)

    def test_isolation_and_boundary(self):
        flow = [row(0, 4625), row(1, 4625), row(2, 4624)]
        self.verify(flow + [row(3, 4732, "other"), row(4, 4732, host="other")])
        self.verify(flow + [row(8, 4732)])
        self.verify(flow + [row(7, 4732), row(6, 4732)], 5)
        self.verify(flow + [row(7, 4732)], 4)
        self.verify(flow + [row(3, 4624), row(4, 4732)])

    def test_default_contract_and_reset(self):
        flow = [row(0, 4625), row(1, 4625), row(2, 4624)]
        self.assertNotIn('chains', analyze(flow, 2, 5))
        self.assertEqual(len(analyze(flow + [row(3, 4625), row(4, 4625), row(5, 4624)],
                                     2, 5, True)['chains']), 2)
