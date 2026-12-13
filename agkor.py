"""Offline review of normalized Linux and Windows sign-in events."""
import argparse
import json
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

EVENTS = {
    "windows": {"4624": "success", "4625": "failure", "4732": "group_change"},
    "linux": {"session_open": "success", "auth_failed": "failure", "group_add": "group_change"},
}


def analyze(lines, threshold, minutes):
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            kind = EVENTS[row["platform"]][str(row["event"])]
            stamp = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError
            key = (row["platform"], row["host"], row["account"])
            if not all(isinstance(value, str) and value.strip() for value in key):
                raise ValueError
        except (ValueError, KeyError, AttributeError, TypeError) as error:
            raise ValueError(f"Invalid event on line {number}") from error
        records.append((stamp.astimezone(timezone.utc), number, key, kind))

    totals = Counter()
    history = defaultdict(deque)
    alerts = []
    for stamp, number, key, kind in sorted(records):
        totals[kind] += 1
        failures = history[key]
        while failures and stamp - failures[0] > timedelta(minutes=minutes):
            failures.popleft()
        if kind == "failure":
            failures.append(stamp)
            if len(failures) != threshold:
                continue
            reason = "repeated_failures"
        elif kind == "success":
            recent = len(failures)
            failures.clear()
            if recent < threshold:
                continue
            reason = "success_after_failures"
        else:
            reason = "group_change"
        alerts.append({"time": stamp.isoformat(), "line": number, "platform": key[0],
                       "reason": reason})
    return {"events": len(records), "counts": dict(totals), "alerts": alerts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=Path(__file__).with_name("events.jsonl"))
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--minutes", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440 or args.threshold < 1:
        parser.error("Use 1–1440 minutes and a positive threshold")
    try:
        with args.file.open(encoding="utf-8-sig") as source:
            print(json.dumps(analyze(source, args.threshold, args.minutes), indent=2))
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
