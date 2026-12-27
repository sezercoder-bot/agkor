"""Comprehensive v2.0.0 tests: new detections, risk scoring, MITRE tags, exports, parity, privacy."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from agkor import VERSION, analyze, parse_work_hours, render_report, snapshot
from watch import changes

NATIVE = Path("build/agkor")


def normalize_ts(obj):
    """Normalize Python's 6-digit microseconds to Rust's 3-digit AutoSi milliseconds."""
    return json.loads(re.sub(r"(\.\d{3})000\+00:00", r"\1+00:00", json.dumps(obj)))


class V2DetectionAndScoringTests(unittest.TestCase):
    def test_default_schema_backward_compatible_with_v1_6(self):
        report = snapshot(Path("events.jsonl"), 3, 5)
        self.assertEqual(set(report.keys()), {"events", "counts", "alerts"})
        for alert in report["alerts"]:
            self.assertEqual(set(alert.keys()), {"time", "line", "platform", "reason"})

        chained = snapshot(Path("events.jsonl"), 3, 5, chains=True, hourly=True)
        self.assertEqual(
            set(chained.keys()),
            {"events", "counts", "alerts", "hourly_utc", "chains", "parameters"},
        )
        self.assertEqual(set(chained["parameters"].keys()), {"threshold", "minutes"})
        self.assertNotIn("risk", chained)
        self.assertNotIn("mitre", chained)

    def test_password_spray_dataset_and_privacy(self):
        report = snapshot(Path("examples/spray.jsonl"), 3, 5, chains=True, hourly=True, detect=True)
        self.assertEqual(report["events"], 8)
        self.assertEqual(report["risk"]["anomalies"]["password_sprays"], 1)
        reasons = [a["reason"] for a in report["alerts"]]
        self.assertEqual(reasons, ["password_spray", "group_change"])
        self.assertEqual(report["alerts"][0]["line"], 4)
        self.assertEqual(report["alerts"][0]["mitre"], ["T1110.003"])
        self.assertEqual(report["alerts"][0]["score"], 60)

        src = report["risk"]["sources"][0]
        self.assertEqual(src["id"], "src-1")
        self.assertEqual(src["kind"], "ip")
        self.assertEqual(src["distinct_targets"], 5)
        self.assertEqual(src["score"], 90)
        self.assertEqual(src["level"], "critical")
        self.assertIn("wide_password_spray", src["factors"])
        self.assertIn("spray_followed_by_success", src["factors"])

        acct = report["risk"]["accounts"][0]
        self.assertEqual(acct["score"], 80)
        self.assertIn("compromised_after_spray", acct["factors"])
        self.assertEqual(report["risk"]["overall_score"], 90)

        # Classic v1.6 mode does not emit password_spray
        classic = snapshot(Path("examples/spray.jsonl"), 3, 5)
        self.assertEqual([a["reason"] for a in classic["alerts"]], ["group_change"])
        self.assertNotIn("risk", classic)

        raw = json.dumps(report)
        for secret in ("ayse.k", "mehmet.t", "elif.d", "can.y", "deniz.s", "emre.b",
                       "corp-dc01", "edge-bastion", "198.51.100.42", "203.0.113.15"):
            self.assertNotIn(secret, raw)

    def test_offhours_weekend_and_impossible_travel_dataset(self):
        report = snapshot(Path("examples/offhours.jsonl"), 3, 5, chains=True, hourly=True, detect=True)
        self.assertEqual(report["events"], 9)
        anom = report["risk"]["anomalies"]
        self.assertEqual(anom["off_hours_events"], 9)
        self.assertEqual(anom["weekend_events"], 9)
        self.assertEqual(anom["multi_host_bursts"], 1)
        self.assertEqual(report["risk"]["overall_score"], 100)
        self.assertEqual(report["risk"]["level"], "critical")

        by_line = {a["line"]: a for a in report["alerts"]}
        self.assertEqual(by_line[1]["reason"], "off_hours_activity")
        self.assertEqual(by_line[1]["score"], 50)
        self.assertTrue(by_line[1]["off_hours"] and by_line[1]["weekend"])
        self.assertEqual(by_line[4]["reason"], "multi_host_burst")
        self.assertEqual(by_line[4]["score"], 100)
        self.assertEqual(by_line[4]["mitre"], ["T1021", "T1078"])
        self.assertEqual(report["risk"]["chains"][0]["score"], 100)
        self.assertEqual(report["risk"]["chains"][0]["mitre"], ["T1078", "T1098", "T1110"])

        mitre_ids = [m["id"] for m in report["mitre"]]
        self.assertEqual(mitre_ids, ["T1021", "T1078", "T1098", "T1110"])

        raw = json.dumps(report)
        for secret in ("ops-admin", "svc-sync", "night-batch", "edge-gw01", "eu-app01",
                       "us-db02", "batch-01", "TR-IST", "DE-FRA", "US-NYC", "198.51.100.77"):
            self.assertNotIn(secret, raw)

    def test_impossible_travel_same_host_and_host_fallback_spray(self):
        # Same VPN host, two distinct locations within 2 minutes
        travel = [
            json.dumps({"time": "2026-01-08T10:00:00Z", "platform": "linux", "host": "vpn-gw",
                        "account": "traveler", "location": "TR-IST", "event": "session_open"}),
            json.dumps({"time": "2026-01-08T10:02:00Z", "platform": "linux", "host": "vpn-gw",
                        "account": "traveler", "location": "US-NYC", "event": "session_open"}),
        ]
        res = analyze(travel, 3, 5, detect=True)
        self.assertEqual(len(res["alerts"]), 1)
        self.assertEqual(res["alerts"][0]["reason"], "multi_host_burst")
        self.assertEqual(res["alerts"][0]["score"], 80)
        self.assertEqual(res["alerts"][0]["mitre"], ["T1078"])

        # Host-fallback password spray (no source_ip) with custom threshold 2
        spray = [
            json.dumps({"time": "2026-01-08T10:00:00Z", "platform": "linux", "host": "ssh-01",
                        "account": "u1", "event": "auth_failed"}),
            json.dumps({"time": "2026-01-08T10:01:00Z", "platform": "linux", "host": "ssh-01",
                        "account": "u2", "event": "auth_failed"}),
        ]
        res2 = analyze(spray, 3, 5, detect=True, spray_threshold=2)
        self.assertEqual(res2["alerts"][0]["reason"], "password_spray")
        self.assertEqual(res2["risk"]["sources"][0]["kind"], "host")

    def test_work_hours_and_optional_field_validation(self):
        self.assertEqual(parse_work_hours("08-18"), (8, 18))
        self.assertEqual(parse_work_hours("00-24"), (0, 24))
        for bad in ("8-18", "18-08", "08-08", "08-25", "ab-cd"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_work_hours(bad)

        # Custom work hours: 10:00 UTC is off-hours when work_hours=(12, 20)
        row = json.dumps({"time": "2026-01-08T10:00:00Z", "platform": "windows", "host": "h",
                          "account": "a", "event": 4624})
        self.assertEqual(analyze([row], 3, 5, detect=True, work_hours=(8, 18))["alerts"], [])
        custom = analyze([row], 3, 5, detect=True, work_hours=(12, 20))
        self.assertEqual(custom["alerts"][0]["reason"], "off_hours_activity")
        self.assertEqual(custom["alerts"][0]["score"], 40)

        # Invalid source_ip / location values rejected
        for bad_row in (
            '{"time":"2026-01-08T10:00:00Z","platform":"windows","host":"h","account":"a","event":4625,"source_ip":""}',
            '{"time":"2026-01-08T10:00:00Z","platform":"windows","host":"h","account":"a","event":4625,"source_ip":123}',
            '{"time":"2026-01-08T10:00:00Z","platform":"windows","host":"h","account":"a","event":4625,"location":"   "}',
        ):
            with self.assertRaisesRegex(ValueError, "line 1"):
                analyze([bad_row], 3, 5)

    def test_deterministic_scoring_bounds(self):
        for path in ("events.jsonl", "examples/midnight.jsonl", "examples/spray.jsonl", "examples/offhours.jsonl"):
            r1 = snapshot(Path(path), 3, 5, chains=True, hourly=True, detect=True)
            r2 = snapshot(Path(path), 3, 5, chains=True, hourly=True, detect=True)
            self.assertEqual(r1, r2)
            self.assertTrue(0 <= r1["risk"]["overall_score"] <= 100)
            for alert in r1["alerts"]:
                self.assertTrue(0 <= alert["score"] <= 100)
            for item in r1["risk"]["chains"] + r1["risk"]["accounts"] + r1["risk"]["sources"]:
                self.assertTrue(0 <= item["score"] <= 100)

    def test_report_formats_markdown_html_sarif_and_no_pii(self):
        report = snapshot(Path("examples/offhours.jsonl"), 3, 5, chains=True, hourly=True, detect=True)
        secrets = ("ops-admin", "svc-sync", "night-batch", "edge-gw01", "eu-app01",
                   "us-db02", "TR-IST", "DE-FRA", "US-NYC", "198.51.100.77", "203.0.113.99")

        md = render_report(report, "markdown")
        self.assertIn(f"# AĞKOR Incident Report (v{VERSION})", md)
        self.assertIn("MITRE ATT&CK Coverage", md)
        self.assertIn("T1021", md)
        for s in secrets:
            self.assertNotIn(s, md)

        html_out = render_report(report, "html")
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertIn("<style>", html_out)
        self.assertNotIn("<script", html_out.lower())
        self.assertNotIn("http://", html_out)
        self.assertNotIn("https://", html_out)
        for s in secrets:
            self.assertNotIn(s, html_out)

        sarif_raw = render_report(report, "sarif")
        sarif = json.loads(sarif_raw)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "AGKOR")
        self.assertEqual(run["tool"]["driver"]["semanticVersion"], VERSION)
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {"AGKOR001", "AGKOR002", "AGKOR003", "AGKOR004", "AGKOR005", "AGKOR006"})
        self.assertEqual(len(run["results"]), len(report["alerts"]))
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertIn(res["level"], {"error", "warning", "note"})
            loc = res["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "events.jsonl")
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
        for s in secrets:
            self.assertNotIn(s, sarif_raw)

    def test_watch_v2_compatibility_and_detect_mode(self):
        # Default watch output keeps exact v1.6 contract
        default_out = subprocess.check_output(
            [sys.executable, "watch.py", "events.jsonl", "--once"], text=True
        )
        default_delta = json.loads(default_out)
        self.assertEqual(set(default_delta.keys()), {"events", "counts", "added", "removed"})

        # Watch --detect adds risk_score, risk_level, mitre without leaking PII
        v2_out = subprocess.check_output(
            [sys.executable, "watch.py", "examples/spray.jsonl", "--once", "--detect"], text=True
        )
        v2_delta = json.loads(v2_out)
        self.assertEqual(v2_delta["risk_score"], 90)
        self.assertEqual(v2_delta["risk_level"], "critical")
        self.assertTrue(any(m["id"] == "T1110.003" for m in v2_delta["mitre"]))
        self.assertNotIn("198.51.100.42", v2_out)
        self.assertNotIn("ayse.k", v2_out)

        # Direct changes() check
        rep = snapshot(Path("examples/spray.jsonl"), 3, 5, detect=True)
        d = changes({"alerts": []}, rep)
        self.assertEqual(d["risk_score"], 90)


@unittest.skipUnless(NATIVE.is_file(), "run make all first")
class NativeRustV2CliTests(unittest.TestCase):
    def test_rust_and_python_full_v2_parity(self):
        cases = [
            ("events.jsonl", 3, 5, []),
            ("examples/midnight.jsonl", 1, 5, []),
            ("examples/spray.jsonl", 3, 5, []),
            ("examples/offhours.jsonl", 3, 5, []),
            ("events.jsonl", 3, 5, ["--platform", "windows", "--from", "2026-01-01", "--through", "2026-01-01"]),
        ]
        for path, thr, mins, extra in cases:
            with self.subTest(path=path, extra=extra):
                for mode_r, mode_p in (
                    ([*extra, path, str(thr), str(mins)], [*extra, path, "--threshold", str(thr), "--minutes", str(mins)]),
                    (["--hourly", "--chains", "--detect", *extra, path, str(thr), str(mins)],
                     ["--hourly", "--chains", "--detect", *extra, path, "--threshold", str(thr), "--minutes", str(mins)]),
                    (["--hourly", "--chains", "--format", "sarif", *extra, path, str(thr), str(mins)],
                     ["--hourly", "--chains", "--format", "sarif", *extra, path, "--threshold", str(thr), "--minutes", str(mins)]),
                ):
                    rust_val = json.loads(subprocess.check_output([str(NATIVE), *mode_r]))
                    py_val = json.loads(subprocess.check_output([sys.executable, "agkor.py", *mode_p]))
                    if path == "examples/midnight.jsonl":
                        py_val = normalize_ts(py_val)
                    self.assertEqual(rust_val, py_val)

    def test_native_cli_exports_version_and_validation(self):
        ver_r = subprocess.check_output([str(NATIVE), "--version"], text=True).strip()
        ver_p = subprocess.check_output([sys.executable, "agkor.py", "--version"], text=True).strip()
        self.assertEqual(ver_r, f"agkor {VERSION}")
        self.assertEqual(ver_p, f"agkor {VERSION}")

        # Explicit --format json without --detect preserves v1.6 schema
        classic = json.loads(subprocess.check_output([str(NATIVE), "--format", "json", "events.jsonl"]))
        self.assertEqual(set(classic.keys()), {"events", "counts", "alerts"})

        # HTML & Markdown from native CLI never leak local temp path or identities
        with TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "top-secret-analyst-case.jsonl"
            secret_file.write_bytes(Path("examples/spray.jsonl").read_bytes())
            for fmt in ("markdown", "html", "sarif"):
                out = subprocess.check_output(
                    [str(NATIVE), "--hourly", "--chains", "--format", fmt, str(secret_file)],
                    text=True,
                )
                self.assertNotIn("top-secret-analyst-case", out)
                self.assertNotIn("198.51.100.42", out)
                self.assertNotIn("deniz.s", out)
                if fmt == "html":
                    self.assertIn("<!DOCTYPE html>", out)
                    self.assertNotIn("<script", out.lower())
                elif fmt == "sarif":
                    doc = json.loads(out)
                    self.assertEqual(doc["version"], "2.1.0")
                    self.assertEqual(
                        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                        "events.jsonl",
                    )

        # Invalid v2 CLI flags rejected cleanly
        for bad_flags in (
            ["--format", "xml"],
            ["--format"],
            ["--format", "json", "--format", "html"],
            ["--detect", "--detect"],
            ["--spray-threshold", "1"],
            ["--spray-threshold", "abc"],
            ["--multi-host-threshold", "1"],
            ["--work-hours", "18-08"],
            ["--work-hours", "bad"],
        ):
            res = subprocess.run([str(NATIVE), *bad_flags], capture_output=True)
            self.assertEqual(res.returncode, 1, f"expected failure for {bad_flags}")
            self.assertFalse(res.stdout)


if __name__ == "__main__":
    unittest.main()
