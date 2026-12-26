"""Offline review of normalized Linux and Windows sign-in events."""
import argparse
import json
import os
import stat
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

EVENTS = {
    "windows": {"4624": "success", "4625": "failure", "4732": "group_change"},
    "linux": {"session_open": "success", "auth_failed": "failure", "group_add": "group_change"},
}


MAX_BYTES = 16 * 1024 * 1024
MAX_LINE = 64 * 1024
MAX_EVENTS = 100_000


def signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def bounded_lines(stream):
    total = 0
    for number in range(1, MAX_BYTES + 2):
        raw = stream.readline(MAX_LINE + 1)
        if not raw:
            break
        total += len(raw)
        if total > MAX_BYTES:
            raise ValueError("Export exceeds 16 MiB")
        if len(raw) > MAX_LINE:
            raise ValueError(f"Line {number} exceeds 64 KiB")
        try:
            yield raw.decode("utf-8-sig" if number == 1 else "utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"Invalid UTF-8 on line {number}") from None


def snapshot(path, threshold, minutes, *, chains=False):
    with open(path, "rb", opener=lambda name, flags: os.open(
            name, flags | getattr(os, "O_NONBLOCK", 0))) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular file")
        before = signature(info)
        report = analyze(bounded_lines(stream), threshold, minutes, chains)
        if signature(os.fstat(stream.fileno())) != before or signature(path.stat()) != before:
            raise ValueError("Export changed during analysis")
        return report


def _reject_constant(_value):
    raise ValueError("Non-standard JSON constant")


def analyze(lines, threshold, minutes, chains=False):
    if (
        isinstance(threshold, bool)
        or isinstance(minutes, bool)
        or threshold < 1
        or not 1 <= minutes <= 1440
    ):
        raise ValueError("Use 1–1440 minutes and a positive threshold")
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if len(records) == MAX_EVENTS:
            raise ValueError("Export exceeds 100000 events")
        try:
            row = json.loads(line, parse_constant=_reject_constant)
            if not isinstance(row, dict):
                raise ValueError
            raw_event = row["event"]
            if isinstance(raw_event, bool) or not isinstance(raw_event, (str, int)):
                raise ValueError
            kind = EVENTS[row["platform"]][str(raw_event)]
            raw_time = row["time"]
            if not isinstance(raw_time, str):
                raise ValueError
            if raw_time.endswith("Z"):
                raw_time = raw_time[:-1] + "+00:00"
            stamp = datetime.fromisoformat(raw_time)
            if stamp.tzinfo is None:
                raise ValueError
            key = (row["platform"], row["host"], row["account"])
            if not all(isinstance(value, str) and value.strip() for value in key):
                raise ValueError
            stamp = stamp.astimezone(timezone.utc)
        except (ValueError, KeyError, AttributeError, TypeError, OverflowError, RecursionError) as error:
            raise ValueError(f"Invalid event on line {number}") from error
        records.append((stamp, number, key, kind))

    totals = Counter()
    history = defaultdict(deque)
    alerts = []
    crossings, pending, linked = {}, {}, []
    window = timedelta(minutes=minutes)
    for stamp, number, key, kind in sorted(records):
        totals[kind] += 1
        failures = history[key]
        while failures and stamp - failures[0] > window:
            failures.popleft()
        if kind == "failure":
            failures.append(stamp)
            if len(failures) != threshold:
                continue
            if chains:
                crossings[key] = (stamp, number)
            reason = "repeated_failures"
        elif kind == "success":
            recent = len(failures)
            failures.clear()
            pending.pop(key, None)
            crossing = crossings.pop(key, None)
            if recent < threshold:
                continue
            if crossing and stamp - crossing[0] <= window:
                pending[key] = (stamp, len(linked))
                linked.append({"failure_line": crossing[1], "success_line": number, "group_line": None})
            reason = "success_after_failures"
        else:
            login = pending.pop(key, None)
            if login and stamp - login[0] <= window:
                linked[login[1]]["group_line"] = number
            reason = "group_change"
        alerts.append({"time": stamp.isoformat(), "line": number, "platform": key[0],
                       "reason": reason})
    result = {"events": len(records), "counts": dict(totals), "alerts": alerts}
    if chains:
        result.update(chains=linked, parameters={"minutes": minutes, "threshold": threshold})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=Path(__file__).with_name("events.jsonl"))
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--minutes", type=int, default=5)
    parser.add_argument("--chains", action="store_true", help="Link related alert lines")
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440 or args.threshold < 1:
        parser.error("Use 1–1440 minutes and a positive threshold")
    try:
        print(json.dumps(snapshot(args.file, args.threshold, args.minutes, chains=args.chains), indent=2))
    except ValueError as error:
        parser.error(str(error))
    except OSError as error:
        parser.error(error.strerror or "Unreadable export")


if __name__ == "__main__":
    main()
