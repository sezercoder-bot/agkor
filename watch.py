"""Refresh AĞKOR's offline report when a local JSONL export changes."""
import argparse
import json
import stat
import sys
import time
from pathlib import Path

from agkor import parse_work_hours, signature as file_signature, snapshot


def changes(previous, current):
    def index(report):
        return {(a["line"], a["time"], a["platform"], a["reason"]): a
                for a in report["alerts"]}
    before, after = index(previous), index(current)
    delta = {"events": current["events"], "counts": current["counts"],
             "added": [v for k, v in after.items() if k not in before],
             "removed": [v for k, v in before.items() if k not in after]}
    if "risk" in current:
        delta["risk_score"] = current["risk"]["overall_score"]
        delta["risk_level"] = current["risk"]["level"]
        delta["mitre"] = current.get("mitre", [])
    return delta


def watch(
    path,
    threshold,
    minutes,
    interval,
    once,
    *,
    chains=False,
    detect=False,
    spray_threshold=3,
    multi_host_threshold=3,
    work_hours=(8, 18),
):
    previous = {"alerts": []}
    signature = None
    last_error = None
    while True:
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Expected a regular file")
            stamp = file_signature(info)
            if stamp != signature or last_error:
                current = snapshot(
                    path,
                    threshold,
                    minutes,
                    chains=chains,
                    detect=detect,
                    spray_threshold=spray_threshold,
                    multi_host_threshold=multi_host_threshold,
                    work_hours=work_hours,
                )
                print(json.dumps(changes(previous, current)), flush=True)
                previous, signature, last_error = current, stamp, None
        except (OSError, ValueError, OverflowError, RecursionError) as error:
            message = str(error) if type(error) is ValueError else "Unreadable export"
            if message != last_error:
                print(message, file=sys.stderr)
            last_error = message
            if once:
                return 1
        if once:
            return 0
        time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=int, default=3)
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--minutes", type=int, default=5)
    parser.add_argument("--chains", action="store_true")
    parser.add_argument("--detect", action="store_true", help="Include v2 detections, risk score, and MITRE ATT&CK tags")
    parser.add_argument("--spray-threshold", type=int, default=None)
    parser.add_argument("--multi-host-threshold", type=int, default=None)
    parser.add_argument("--work-hours", default=None)
    args = parser.parse_args()
    if not 1 <= args.interval <= 3600 or args.threshold < 1 or not 1 <= args.minutes <= 1440:
        parser.error("Use interval 1–3600 s, positive threshold and window 1–1440 min")
    try:
        work_hours = parse_work_hours(args.work_hours) if args.work_hours is not None else (8, 18)
        enable_detect = (
            args.detect
            or args.spray_threshold is not None
            or args.multi_host_threshold is not None
            or args.work_hours is not None
        )
        spray_threshold = args.spray_threshold if args.spray_threshold is not None else 3
        multi_host_threshold = args.multi_host_threshold if args.multi_host_threshold is not None else 3
        if spray_threshold < 2 or multi_host_threshold < 2:
            raise ValueError("Expected spray and multi-host thresholds >= 2")
        sys.exit(
            watch(
                args.file,
                args.threshold,
                args.minutes,
                args.interval,
                args.once,
                chains=args.chains,
                detect=enable_detect,
                spray_threshold=spray_threshold,
                multi_host_threshold=multi_host_threshold,
                work_hours=work_hours,
            )
        )
    except ValueError as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        pass
