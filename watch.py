"""Refresh AĞKOR's offline report when a local JSONL export changes."""
import argparse
import json
import stat
import sys
import time
from pathlib import Path

from agkor import signature as file_signature, snapshot


def changes(previous, current):
    def index(report):
        return {(a["line"], a["time"], a["platform"], a["reason"]): a
                for a in report["alerts"]}
    before, after = index(previous), index(current)
    return {"events": current["events"], "counts": current["counts"],
            "added": [v for k, v in after.items() if k not in before],
            "removed": [v for k, v in before.items() if k not in after]}


def watch(path, threshold, minutes, interval, once):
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
                current = snapshot(path, threshold, minutes)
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
    args = parser.parse_args()
    if not 1 <= args.interval <= 3600 or args.threshold < 1 or not 1 <= args.minutes <= 1440:
        parser.error("Use interval 1–3600 s, positive threshold and window 1–1440 min")
    try:
        sys.exit(watch(args.file, args.threshold, args.minutes, args.interval, args.once))
    except KeyboardInterrupt:
        pass
