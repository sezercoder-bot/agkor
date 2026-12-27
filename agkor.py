"""Offline review of normalized Linux and Windows sign-in events."""
import argparse
import html as html_lib
import json
import os
import stat
import sys
from collections import Counter, defaultdict, deque
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

VERSION = "2.0.0"

EVENTS = {
    "windows": {"4624": "success", "4625": "failure", "4732": "group_change"},
    "linux": {"session_open": "success", "auth_failed": "failure", "group_add": "group_change"},
}

MITRE_CATALOG = {
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
}

RULE_META = {
    "repeated_failures": (
        "AGKOR001",
        "RepeatedSignInFailures",
        "Repeated sign-in failures crossed threshold",
        "An account accumulated failed sign-in attempts reaching the configured threshold within the analysis window.",
        "warning",
        ["security", "defensive", "MITRE:T1110"],
    ),
    "success_after_failures": (
        "AGKOR002",
        "SuccessAfterFailures",
        "Successful sign-in followed repeated failures",
        "A successful authentication occurred after repeated failures for the same identity within the analysis window.",
        "error",
        ["security", "defensive", "MITRE:T1110", "MITRE:T1078"],
    ),
    "group_change": (
        "AGKOR003",
        "GroupMembershipChange",
        "Privileged or group membership change recorded",
        "A Windows 4732 or Linux group_add event was recorded and should be reviewed for unauthorized privilege changes.",
        "warning",
        ["security", "defensive", "MITRE:T1098"],
    ),
    "password_spray": (
        "AGKOR004",
        "PasswordSprayDetected",
        "Password spraying pattern across multiple accounts",
        "Multiple distinct accounts failed authentication from the same source IP or host within the analysis window.",
        "error",
        ["security", "defensive", "MITRE:T1110.003"],
    ),
    "multi_host_burst": (
        "AGKOR005",
        "MultiHostOrImpossibleTravelBurst",
        "Rapid multi-host or impossible-travel burst",
        "The same account authenticated across multiple distinct hosts or distinct locations within the analysis window.",
        "error",
        ["security", "defensive", "MITRE:T1078", "MITRE:T1021"],
    ),
    "off_hours_activity": (
        "AGKOR006",
        "OffHoursSignInActivity",
        "Off-hours or weekend sign-in activity",
        "A successful authentication occurred outside configured UTC business hours or during a weekend.",
        "note",
        ["security", "defensive", "MITRE:T1078"],
    ),
}

REASON_LABELS = {
    "repeated_failures": "Repeated failures",
    "success_after_failures": "Success after failures",
    "group_change": "Group change",
    "password_spray": "Password spray",
    "multi_host_burst": "Multi-host / impossible-travel burst",
    "off_hours_activity": "Off-hours / weekend sign-in",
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


def parse_utc_date(text):
    if not isinstance(text, str) or len(text) != 10 or text.startswith("0000"):
        raise ValueError("Expected a UTC date in YYYY-MM-DD format")
    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        raise ValueError("Expected a UTC date in YYYY-MM-DD format") from None
    if parsed.isoformat() != text:
        raise ValueError("Expected a UTC date in YYYY-MM-DD format")
    return parsed


def parse_work_hours(text):
    if (
        not isinstance(text, str)
        or len(text) != 5
        or text[2] != "-"
        or not (text[:2].isascii() and text[:2].isdigit())
        or not (text[3:].isascii() and text[3:].isdigit())
    ):
        raise ValueError("Expected UTC work hours in HH-HH format (e.g. 08-18)")
    start, end = int(text[:2]), int(text[3:])
    if start >= end or end > 24:
        raise ValueError("Expected UTC work hours with 00 <= start < end <= 24")
    return (start, end)


def risk_level(score):
    if score <= 0:
        return "none"
    if score <= 29:
        return "low"
    if score <= 59:
        return "medium"
    if score <= 79:
        return "high"
    return "critical"


def snapshot(
    path,
    threshold,
    minutes,
    *,
    chains=False,
    hourly=False,
    platform=None,
    date_from=None,
    date_through=None,
    detect=False,
    spray_threshold=3,
    multi_host_threshold=3,
    work_hours=(8, 18),
):
    with open(path, "rb", opener=lambda name, flags: os.open(
            name, flags | getattr(os, "O_NONBLOCK", 0))) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular file")
        before = signature(info)
        kwargs = {}
        if hourly:
            kwargs["hourly"] = hourly
        if platform is not None:
            kwargs["platform"] = platform
        if date_from is not None:
            kwargs["date_from"] = date_from
        if date_through is not None:
            kwargs["date_through"] = date_through
        if detect:
            kwargs["detect"] = detect
        if spray_threshold != 3:
            kwargs["spray_threshold"] = spray_threshold
        if multi_host_threshold != 3:
            kwargs["multi_host_threshold"] = multi_host_threshold
        if work_hours != (8, 18):
            kwargs["work_hours"] = work_hours
        report = analyze(bounded_lines(stream), threshold, minutes, chains, **kwargs)
        if signature(os.fstat(stream.fileno())) != before or signature(path.stat()) != before:
            raise ValueError("Export changed during analysis")
        return report


def _reject_constant(_value):
    raise ValueError("Non-standard JSON constant")


def _optional_str(row, name):
    if name not in row:
        return None
    val = row[name]
    if not isinstance(val, str) or not val.strip():
        raise ValueError
    return val


def _burst_metrics(win):
    hosts = {(item[1], item[2]) for item in win}
    success_hosts = {(item[1], item[2]) for item in win if item[3] == "success"}
    locations = {item[4] for item in win if item[4] is not None}
    return len(hosts), len(success_hosts), len(locations)


def _is_burst(metrics, multi_host_threshold):
    distinct_hosts, distinct_success_hosts, distinct_locations = metrics
    return (
        distinct_locations >= 2
        or distinct_success_hosts >= 2
        or distinct_hosts >= multi_host_threshold
    )


def analyze(
    lines,
    threshold,
    minutes,
    chains=False,
    *,
    hourly=False,
    platform=None,
    date_from=None,
    date_through=None,
    detect=False,
    spray_threshold=3,
    multi_host_threshold=3,
    work_hours=(8, 18),
):
    if (
        isinstance(threshold, bool)
        or isinstance(minutes, bool)
        or threshold < 1
        or not 1 <= minutes <= 1440
    ):
        raise ValueError("Use 1–1440 minutes and a positive threshold")
    if (
        isinstance(spray_threshold, bool)
        or isinstance(multi_host_threshold, bool)
        or spray_threshold < 2
        or multi_host_threshold < 2
    ):
        raise ValueError("Expected spray and multi-host thresholds >= 2")
    if (
        not isinstance(work_hours, tuple)
        or len(work_hours) != 2
        or any(isinstance(v, bool) or not isinstance(v, int) for v in work_hours)
        or work_hours[0] < 0
        or work_hours[0] >= work_hours[1]
        or work_hours[1] > 24
    ):
        raise ValueError("Expected UTC work hours with 00 <= start < end <= 24")
    if platform not in (None, "linux", "windows"):
        raise ValueError("Expected linux or windows")
    from_day = parse_utc_date(date_from) if date_from is not None else None
    through_day = parse_utc_date(date_through) if date_through is not None else None
    if from_day is not None and through_day is not None and from_day > through_day:
        raise ValueError("Start date is after end date")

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
            source_ip = _optional_str(row, "source_ip")
            location = _optional_str(row, "location")
            stamp = stamp.astimezone(timezone.utc)
        except (ValueError, KeyError, AttributeError, TypeError, OverflowError, RecursionError) as error:
            raise ValueError(f"Invalid event on line {number}") from error
        records.append((stamp, number, key, kind, source_ip, location))

    input_events = len(records)
    filtered = []
    for rec in records:
        stamp, _num, key, _kind, _ip, _loc = rec
        day = stamp.date()
        if platform is not None and key[0] != platform:
            continue
        if from_day is not None and day < from_day:
            continue
        if through_day is not None and day > through_day:
            continue
        filtered.append(rec)

    filtered.sort(key=lambda r: (r[0], r[1]))

    totals = Counter()
    hours = defaultdict(Counter)
    history = defaultdict(deque)
    alerts = []
    crossings, pending, chain_records = {}, {}, []
    window = timedelta(minutes=minutes)
    track_chains = chains or detect
    work_start, work_end = work_hours

    # v2 structures
    account_stats = {}
    source_stats = {}
    spray_windows = {}
    sprayed_targets = defaultdict(dict)
    burst_windows = {}
    mitre_hits = {}
    off_hours_events = 0
    weekend_events = 0
    password_sprays = 0
    multi_host_bursts = 0
    max_alert_overall = 0

    def source_key_of(key, source_ip):
        if source_ip is not None:
            return ("ip", source_ip)
        return ("host", key[0], key[1])

    if detect:
        next_acct = 1
        next_src = 1
        for _stamp, _num, key, _kind, source_ip, _loc in filtered:
            if key[2] not in account_stats:
                account_stats[key[2]] = {
                    "seq": next_acct,
                    "alerts": 0,
                    "max_score": 0,
                    "lines": set(),
                    "reasons": set(),
                    "mitre": set(),
                    "off_hours_events": 0,
                    "weekend_events": 0,
                    "has_three_stage_chain": False,
                    "compromised_after_spray": False,
                    "has_impossible_travel": False,
                }
                next_acct += 1
            sk = source_key_of(key, source_ip)
            if sk not in source_stats:
                source_stats[sk] = {
                    "seq": next_src,
                    "kind": sk[0],
                    "alerts": 0,
                    "max_score": 0,
                    "lines": set(),
                    "reasons": set(),
                    "mitre": set(),
                    "distinct_accounts": set(),
                    "max_distinct_failed_accounts": 0,
                    "triggered_spray": False,
                    "spray_followed_by_success": False,
                }
                next_src += 1

    for stamp, number, key, kind, source_ip, location in filtered:
        if hourly:
            bucket = stamp.strftime("%Y-%m-%dT%H:00:00Z")
            hours[bucket][kind] += 1
        totals[kind] += 1

        is_off_hours = stamp.hour < work_start or stamp.hour >= work_end
        is_weekend = stamp.weekday() >= 5
        sk = source_key_of(key, source_ip) if detect else None

        if detect:
            if is_off_hours:
                off_hours_events += 1
                account_stats[key[2]]["off_hours_events"] += 1
            if is_weekend:
                weekend_events += 1
                account_stats[key[2]]["weekend_events"] += 1
            source_stats[sk]["distinct_accounts"].add(key[2])

        failures = history[key]
        while failures and stamp - failures[0] > window:
            failures.popleft()

        classic_alert = None
        if kind == "failure":
            failures.append(stamp)
            if len(failures) == threshold:
                if track_chains:
                    crossings[key] = (stamp, number, is_off_hours, is_weekend)
                classic_alert = ("repeated_failures", False)
        elif kind == "success":
            recent = len(failures)
            failures.clear()
            pending.pop(key, None)
            crossing = crossings.pop(key, None)
            if recent >= threshold:
                if crossing and stamp - crossing[0] <= window:
                    pending[key] = (stamp, len(chain_records))
                    chain_records.append({
                        "failure_line": crossing[1],
                        "success_line": number,
                        "group_line": None,
                        "failure_time": crossing[0],
                        "success_time": stamp,
                        "any_off_hours": crossing[2] or is_off_hours,
                        "any_weekend": crossing[3] or is_weekend,
                    })
                classic_alert = ("success_after_failures", False)
        else:
            linked_group = False
            login = pending.pop(key, None)
            if login and stamp - login[0] <= window:
                chain_records[login[1]]["group_line"] = number
                chain_records[login[1]]["any_off_hours"] |= is_off_hours
                chain_records[login[1]]["any_weekend"] |= is_weekend
                linked_group = True
                if detect:
                    account_stats[key[2]]["has_three_stage_chain"] = True
            classic_alert = ("group_change", linked_group)

        if not detect:
            if classic_alert is not None:
                alerts.append({
                    "time": stamp.isoformat(),
                    "line": number,
                    "platform": key[0],
                    "reason": classic_alert[0],
                })
            continue

        emitted = []
        if classic_alert is not None:
            reason, linked_group = classic_alert
            base = {
                "repeated_failures": 35,
                "success_after_failures": 70,
                "group_change": 45 + (15 if linked_group else 0),
            }[reason]
            score = min(100, base + (10 if is_off_hours else 0) + (10 if is_weekend else 0))
            techs = {
                "repeated_failures": ["T1110"],
                "success_after_failures": ["T1078", "T1110"],
                "group_change": ["T1098"],
            }[reason]
            emitted.append((reason, score, techs))

        # Rule 4: Password Spray detection
        if kind == "failure":
            if sk not in spray_windows:
                spray_windows[sk] = [deque(), False]
            swin, active = spray_windows[sk]
            while swin and stamp - swin[0][0] > window:
                swin.popleft()
            if len({acct for _, acct in swin}) < spray_threshold:
                active = False
            swin.append((stamp, key[2]))
            distinct_set = {acct for _, acct in swin}
            distinct_after = len(distinct_set)
            src_entry = source_stats[sk]
            if distinct_after > src_entry["max_distinct_failed_accounts"]:
                src_entry["max_distinct_failed_accounts"] = distinct_after
            if distinct_after >= spray_threshold:
                targets = sprayed_targets[sk]
                for acct in distinct_set:
                    targets[acct] = stamp
                if not active:
                    active = True
                    src_entry["triggered_spray"] = True
                    password_sprays += 1
                    score = min(100, 60 + (10 if is_off_hours else 0) + (10 if is_weekend else 0))
                    emitted.append(("password_spray", score, ["T1110.003"]))
            spray_windows[sk][1] = active
        elif kind == "success":
            spray_time = sprayed_targets.get(sk, {}).get(key[2])
            if spray_time is not None and stamp - spray_time <= window:
                src_entry = source_stats[sk]
                src_entry["spray_followed_by_success"] = True
                src_entry["lines"].add(number)
                acct_entry = account_stats[key[2]]
                acct_entry["compromised_after_spray"] = True
                acct_entry["lines"].add(number)

        # Rule 5: Rapid multi-host / impossible-travel burst
        emitted_burst = False
        if kind in ("success", "failure"):
            if key[2] not in burst_windows:
                burst_windows[key[2]] = [deque(), False]
            bwin, bactive = burst_windows[key[2]]
            while bwin and stamp - bwin[0][0] > window:
                bwin.popleft()
            if not _is_burst(_burst_metrics(bwin), multi_host_threshold):
                bactive = False
            bwin.append((stamp, key[0], key[1], kind, location))
            metrics = _burst_metrics(bwin)
            if not bactive and _is_burst(metrics, multi_host_threshold):
                bactive = True
                emitted_burst = True
                multi_host_bursts += 1
                impossible_travel = metrics[2] >= 2
                lateral_success = metrics[1] >= 2
                if impossible_travel:
                    account_stats[key[2]]["has_impossible_travel"] = True
                score = min(
                    100,
                    65
                    + (15 if impossible_travel else 0)
                    + (10 if is_off_hours else 0)
                    + (10 if is_weekend else 0),
                )
                techs = ["T1021", "T1078"] if lateral_success else ["T1078"]
                emitted.append(("multi_host_burst", score, techs))
            burst_windows[key[2]][1] = bactive

        # Rule 6: Off-hours / weekend standalone successful sign-in
        if (
            kind == "success"
            and (is_off_hours or is_weekend)
            and not (classic_alert and classic_alert[0] == "success_after_failures")
            and not emitted_burst
        ):
            score = min(100, 30 + (10 if is_off_hours else 0) + (10 if is_weekend else 0))
            emitted.append(("off_hours_activity", score, ["T1078"]))

        for reason, score, techs in emitted:
            if score > max_alert_overall:
                max_alert_overall = score
            acct_entry = account_stats[key[2]]
            acct_entry["alerts"] += 1
            acct_entry["max_score"] = max(acct_entry["max_score"], score)
            acct_entry["lines"].add(number)
            acct_entry["reasons"].add(reason)
            src_entry = source_stats[sk]
            src_entry["alerts"] += 1
            src_entry["max_score"] = max(src_entry["max_score"], score)
            src_entry["lines"].add(number)
            src_entry["reasons"].add(reason)
            for tech in techs:
                acct_entry["mitre"].add(tech)
                src_entry["mitre"].add(tech)
                if tech not in mitre_hits:
                    mitre_hits[tech] = [0, set()]
                mitre_hits[tech][0] += 1
                mitre_hits[tech][1].add(number)
            alerts.append({
                "time": stamp.isoformat(),
                "line": number,
                "platform": key[0],
                "reason": reason,
                "score": score,
                "severity": risk_level(score),
                "mitre": techs,
                "off_hours": is_off_hours,
                "weekend": is_weekend,
            })

    result = {"events": len(filtered), "counts": dict(sorted(totals.items())), "alerts": alerts}
    if hourly:
        result["hourly_utc"] = {
            bucket: dict(sorted(counts.items())) for bucket, counts in sorted(hours.items())
        }
    if chains:
        result["chains"] = [
            {
                "failure_line": c["failure_line"],
                "success_line": c["success_line"],
                "group_line": c["group_line"],
            }
            for c in chain_records
        ]

    if detect:
        overall = max_alert_overall
        risk_chains = []
        for idx, c in enumerate(chain_records, 1):
            score = 60
            factors = ["failure_to_success_chain"]
            techs = {"T1078", "T1110"}
            if c["group_line"] is not None:
                score += 20
                factors.append("post_login_group_change")
                techs.add("T1098")
            if c["any_off_hours"]:
                score += 10
                factors.append("off_hours")
            if c["any_weekend"]:
                score += 10
                factors.append("weekend")
            elapsed_ms = int((c["success_time"] - c["failure_time"]) / timedelta(milliseconds=1))
            if elapsed_ms <= 60_000:
                score += 5
                factors.append("rapid_takeover")
            score = min(100, score)
            overall = max(overall, score)
            risk_chains.append({
                "chain_id": idx,
                "failure_line": c["failure_line"],
                "success_line": c["success_line"],
                "group_line": c["group_line"],
                "score": score,
                "level": risk_level(score),
                "factors": factors,
                "mitre": sorted(techs),
            })

        scored_accounts = []
        for st in account_stats.values():
            score = st["max_score"]
            factors = sorted(st["reasons"])
            techs = set(st["mitre"])
            if st["has_three_stage_chain"]:
                score += 10
                factors.append("three_stage_chain")
            if len(st["reasons"]) >= 2:
                score += 5
                factors.append("multiple_alert_types")
            if st["compromised_after_spray"]:
                score = max(score, 70) + 10
                factors.append("compromised_after_spray")
                techs.update({"T1078", "T1110.003"})
            if st["has_impossible_travel"]:
                factors.append("impossible_travel")
            if st["off_hours_events"] > 0:
                factors.append("off_hours")
            if st["weekend_events"] > 0:
                factors.append("weekend")
            if st["off_hours_events"] > 0 and st["weekend_events"] > 0 and score > 0:
                score += 5
            score = min(100, score)
            if score == 0:
                continue
            overall = max(overall, score)
            scored_accounts.append((
                -score,
                st["seq"],
                {
                    "id": f"acct-{st['seq']}",
                    "score": score,
                    "level": risk_level(score),
                    "alerts": st["alerts"],
                    "lines": sorted(st["lines"]),
                    "off_hours_events": st["off_hours_events"],
                    "weekend_events": st["weekend_events"],
                    "factors": factors,
                    "mitre": sorted(techs),
                },
            ))
        scored_accounts.sort(key=lambda item: (item[0], item[1]))
        risk_accounts = [item[2] for item in scored_accounts]

        scored_sources = []
        for st in source_stats.values():
            score = st["max_score"]
            factors = sorted(st["reasons"])
            techs = set(st["mitre"])
            if st["triggered_spray"]:
                if st["max_distinct_failed_accounts"] >= 5:
                    score += 10
                    factors.append("wide_password_spray")
                elif st["max_distinct_failed_accounts"] >= 4:
                    score += 5
                    factors.append("elevated_password_spray")
            if st["spray_followed_by_success"]:
                score += 15
                factors.append("spray_followed_by_success")
                techs.update({"T1078", "T1110.003"})
            if len(st["reasons"]) >= 2:
                score += 5
                factors.append("multiple_alert_types")
            score = min(100, score)
            if score == 0:
                continue
            overall = max(overall, score)
            scored_sources.append((
                -score,
                st["seq"],
                {
                    "id": f"src-{st['seq']}",
                    "kind": st["kind"],
                    "score": score,
                    "level": risk_level(score),
                    "distinct_targets": len(st["distinct_accounts"]),
                    "alerts": st["alerts"],
                    "lines": sorted(st["lines"]),
                    "factors": factors,
                    "mitre": sorted(techs),
                },
            ))
        scored_sources.sort(key=lambda item: (item[0], item[1]))
        risk_sources = [item[2] for item in scored_sources]

        mitre_summary = []
        for tech_id in sorted(mitre_hits):
            name, tactic = MITRE_CATALOG.get(tech_id, ("Unknown Technique", "Discovery"))
            count, line_set = mitre_hits[tech_id]
            mitre_summary.append({
                "id": tech_id,
                "name": name,
                "tactic": tactic,
                "count": count,
                "lines": sorted(line_set),
            })

        result["risk"] = {
            "overall_score": overall,
            "level": risk_level(overall),
            "chains": risk_chains,
            "accounts": risk_accounts,
            "sources": risk_sources,
            "anomalies": {
                "off_hours_events": off_hours_events,
                "weekend_events": weekend_events,
                "password_sprays": password_sprays,
                "multi_host_bursts": multi_host_bursts,
            },
        }
        result["mitre"] = mitre_summary
        result["parameters"] = {
            "threshold": threshold,
            "minutes": minutes,
            "spray_threshold": spray_threshold,
            "multi_host_threshold": multi_host_threshold,
            "work_hours": f"{work_start:02d}-{work_end:02d}",
        }
    elif chains:
        result["parameters"] = {"minutes": minutes, "threshold": threshold}

    if platform is not None or from_day is not None or through_day is not None:
        result["scope"] = {
            "platform": platform,
            "from": from_day.isoformat() if from_day is not None else None,
            "through": through_day.isoformat() if through_day is not None else None,
            "input_events": input_events,
        }

    return result


def _timing_label(alert):
    off = bool(alert.get("off_hours", False))
    wknd = bool(alert.get("weekend", False))
    if off and wknd:
        return "off-hours, weekend"
    if off:
        return "off-hours"
    if wknd:
        return "weekend"
    return "business"


def build_sarif(report):
    rules = []
    for reason in (
        "repeated_failures",
        "success_after_failures",
        "group_change",
        "password_spray",
        "multi_host_burst",
        "off_hours_activity",
    ):
        rid, name, short, full, level, tags = RULE_META[reason]
        rules.append({
            "id": rid,
            "name": name,
            "shortDescription": {"text": short},
            "fullDescription": {"text": full},
            "defaultConfiguration": {"level": level},
            "properties": {"tags": tags},
        })

    results = []
    for alert in report.get("alerts", []):
        reason = alert.get("reason", "unknown")
        rid, _name, _short, _full, default_level, _tags = RULE_META.get(
            reason,
            ("AGKOR000", "SignInAnomaly", "Sign-in anomaly", "Sign-in anomaly", "warning", []),
        )
        score = int(alert.get("score", 0))
        if score >= 60:
            level = "error"
        elif score >= 30:
            level = "warning"
        elif score > 0:
            level = "note"
        else:
            level = default_level
        mitre_list = alert.get("mitre", [])
        mitre_text = ", ".join(mitre_list)
        line = max(1, int(alert.get("line", 1)))
        label = REASON_LABELS.get(reason, reason)
        msg = (
            f"{alert.get('platform', 'unknown')} {label} on line {line} at {alert.get('time', '')} "
            f"(risk {score}/100{f', MITRE: {mitre_text}' if mitre_text else ''})"
        )
        results.append({
            "ruleId": rid,
            "level": level,
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "events.jsonl"},
                    "region": {"startLine": line},
                }
            }],
            "properties": {
                "time": alert.get("time", ""),
                "platform": alert.get("platform", ""),
                "reason": reason,
                "riskScore": score,
                "severity": alert.get("severity", "medium"),
                "mitre": mitre_list,
                "offHours": bool(alert.get("off_hours", False)),
                "weekend": bool(alert.get("weekend", False)),
            },
        })

    risk = report.get("risk", {})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AGKOR",
                    "semanticVersion": VERSION,
                    "informationUri": "https://github.com/sezercoder-bot/agkor",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "overallRiskScore": risk.get("overall_score", 0),
                "riskLevel": risk.get("level", "none"),
                "events": report.get("events", 0),
                "counts": report.get("counts", {}),
                "mitre": report.get("mitre", []),
                "risk": risk,
            },
        }],
    }


def render_markdown(report):
    counts = report.get("counts", {})
    risk = report.get("risk", {})
    anomalies = risk.get("anomalies", {})
    alerts = report.get("alerts", [])
    chains = risk.get("chains", [])
    accounts = risk.get("accounts", [])
    sources = risk.get("sources", [])
    mitre = report.get("mitre", [])

    lines = [
        f"# AĞKOR Incident Report (v{VERSION})",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Overall Risk | **{risk.get('overall_score', 0)}/100** (`{risk.get('level', 'none')}`) |",
        f"| Events Analyzed | {report.get('events', 0)} |",
        f"| Failed Sign-ins | {counts.get('failure', 0)} |",
        f"| Successful Sign-ins | {counts.get('success', 0)} |",
        f"| Group Changes | {counts.get('group_change', 0)} |",
        f"| Total Alerts | {len(alerts)} |",
        f"| Correlated Chains | {len(chains)} |",
        f"| Password Sprays | {anomalies.get('password_sprays', 0)} |",
        f"| Multi-Host / Travel Bursts | {anomalies.get('multi_host_bursts', 0)} |",
        f"| Off-Hours / Weekend Events | {anomalies.get('off_hours_events', 0)} / {anomalies.get('weekend_events', 0)} |",
    ]
    if "scope" in report:
        sc = report["scope"]
        lines.append(
            f"| Scope | platform=`{sc.get('platform') or 'all'}`, dates=`{sc.get('from') or '*'}..{sc.get('through') or '*'}` "
            f"({report.get('events', 0)}/{sc.get('input_events', report.get('events', 0))} events) |"
        )
    lines.append("")

    if mitre:
        lines.extend([
            "## MITRE ATT&CK Coverage",
            "",
            "| Technique | Name | Tactic | Matches | Source Lines |",
            "| --- | --- | --- | ---: | --- |",
        ])
        for tech in mitre:
            ln = ", ".join(str(x) for x in tech.get("lines", []))
            lines.append(f"| `{tech['id']}` | {tech['name']} | {tech['tactic']} | {tech['count']} | {ln} |")
        lines.append("")

    if chains:
        lines.extend([
            "## Chain Risk Assessment",
            "",
            "| Chain | Score | Level | Lines (Fail → Login → Group) | Factors | MITRE |",
            "| --- | ---: | --- | --- | --- | --- |",
        ])
        for ch in chains:
            path = f"{ch['failure_line']} → {ch['success_line']}" + (
                f" → {ch['group_line']}" if ch.get("group_line") is not None else ""
            )
            lines.append(
                f"| #{ch['chain_id']} | {ch['score']}/100 | `{ch['level']}` | {path} | "
                f"{', '.join(ch.get('factors', []))} | {', '.join(ch.get('mitre', []))} |"
            )
        lines.append("")

    if accounts or sources:
        lines.extend(["## Anonymized Entity Risk Breakdown", ""])
        if accounts:
            lines.extend([
                "### Accounts (Anonymized)",
                "",
                "| Ref | Score | Level | Alerts | Off-Hours | Weekend | Lines | MITRE |",
                "| --- | ---: | --- | ---: | ---: | ---: | --- | --- |",
            ])
            for item in accounts:
                ln = ", ".join(str(x) for x in item.get("lines", []))
                lines.append(
                    f"| `{item['id']}` | {item['score']}/100 | `{item['level']}` | {item['alerts']} | "
                    f"{item['off_hours_events']} | {item['weekend_events']} | {ln} | {', '.join(item.get('mitre', []))} |"
                )
            lines.append("")
        if sources:
            lines.extend([
                "### Sources (Anonymized)",
                "",
                "| Ref | Kind | Score | Level | Targets | Alerts | Lines | MITRE |",
                "| --- | --- | ---: | --- | ---: | ---: | --- | --- |",
            ])
            for item in sources:
                ln = ", ".join(str(x) for x in item.get("lines", []))
                lines.append(
                    f"| `{item['id']}` | `{item['kind']}` | {item['score']}/100 | `{item['level']}` | "
                    f"{item['distinct_targets']} | {item['alerts']} | {ln} | {', '.join(item.get('mitre', []))} |"
                )
            lines.append("")

    lines.extend(["## Alerts", ""])
    if not alerts:
        lines.extend(["_No alerts triggered within the selected scope._", ""])
    else:
        lines.extend([
            "| Time (UTC) | Platform | Reason | Score | Severity | MITRE | Timing | Line |",
            "| --- | --- | --- | ---: | --- | --- | --- | ---: |",
        ])
        for alert in alerts:
            label = REASON_LABELS.get(alert["reason"], alert["reason"])
            lines.append(
                f"| `{alert['time']}` | {alert['platform']} | {label} | {alert.get('score', 0)} | "
                f"`{alert.get('severity', 'medium')}` | {', '.join(alert.get('mitre', []))} | "
                f"{_timing_label(alert)} | {alert['line']} |"
            )
        lines.append("")

    hours = report.get("hourly_utc", {})
    if hours:
        lines.extend([
            "## Hourly UTC Distribution",
            "",
            "| Hour (UTC) | Success | Failure | Group Change |",
            "| --- | ---: | ---: | ---: |",
        ])
        for bucket, bucket_counts in hours.items():
            lines.append(
                f"| `{bucket}` | {bucket_counts.get('success', 0)} | "
                f"{bucket_counts.get('failure', 0)} | {bucket_counts.get('group_change', 0)} |"
            )
        lines.append("")

    lines.append("---")
    lines.append(
        f"_Defensive offline correlation report generated by AĞKOR v{VERSION}. Findings are investigation leads "
        "and do not prove intent. Account names, host names, source IPs, and file paths remain strictly out of this report._"
    )
    return "\n".join(lines) + "\n"


def render_html(report):
    esc = lambda s: html_lib.escape(str(s), quote=True)
    counts = report.get("counts", {})
    risk = report.get("risk", {})
    anomalies = risk.get("anomalies", {})
    alerts = report.get("alerts", [])
    chains = risk.get("chains", [])
    accounts = risk.get("accounts", [])
    sources = risk.get("sources", [])
    mitre = report.get("mitre", [])
    overall = int(risk.get("overall_score", 0))
    level = risk.get("level", "none")
    bar_colors = {"critical": "#ff5c5c", "high": "#ff9994", "medium": "#f1c77e", "low": "#79ddc5"}
    bar_color = bar_colors.get(level, "#9aa6b8")
    tags_html = lambda items: "".join(f'<span class="tag">{esc(t)}</span>' for t in items)

    parts = [
        f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AĞKOR v{esc(VERSION)} Executive Incident Report</title>
<style>
:root{{--bg:#0f1218;--panel:#181e29;--panel2:#202736;--border:#2c3547;--text:#e6ebf3;--muted:#9aa6b8;--gold:#f1c77e}}
*{{box-sizing:border-box}}
body{{margin:0;padding:28px;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI","DejaVu Sans",sans-serif}}
.wrap{{max-width:1120px;margin:0 auto}}
header{{display:flex;align-items:center;justify-content:space-between;gap:16px;padding-bottom:18px;border-bottom:1px solid var(--border);margin-bottom:22px;flex-wrap:wrap}}
.brand{{display:flex;align-items:center;gap:12px}}
.logo{{width:42px;height:42px;border-radius:10px;background:var(--gold);color:#13161c;font:700 21px/42px sans-serif;text-align:center}}
h1{{margin:0;font-size:22px}} .sub{{color:var(--muted);font-size:13px}}
h2{{margin:26px 0 12px;font-size:16px;color:var(--gold)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px 16px}}
.card .k{{color:var(--muted);font-size:12px;text-transform:uppercase}} .card .v{{font-size:26px;font-weight:700;margin-top:4px}}
.meter{{height:8px;background:var(--panel2);border-radius:4px;overflow:hidden;margin-top:8px}} .meter>span{{display:block;height:100%}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase}}
.badge-critical{{background:rgba(255,92,92,.2);color:#ff8a8a;border:1px solid rgba(255,92,92,.45)}}
.badge-high{{background:rgba(255,153,148,.18);color:#ffaaa5;border:1px solid rgba(255,153,148,.4)}}
.badge-medium{{background:rgba(241,199,126,.18);color:#f4d08c;border:1px solid rgba(241,199,126,.4)}}
.badge-low{{background:rgba(121,221,197,.16);color:#8ce5cf;border:1px solid rgba(121,221,197,.35)}}
.badge-none{{background:rgba(154,166,184,.16);color:#b0bccd;border:1px solid rgba(154,166,184,.3)}}
.tag{{display:inline-block;padding:2px 7px;margin:1px 3px 1px 0;border-radius:6px;background:var(--panel2);border:1px solid var(--border);color:#cfd8e6;font:12px/1.3 monospace}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden;margin-bottom:16px}}
th,td{{padding:9px 11px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}}
th{{background:var(--panel2);color:#b6c2d3;font-size:12px;text-transform:uppercase}} tr:last-child td{{border-bottom:none}}
.num{{text-align:right}} .meta-row{{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:13px;margin:12px 0}}
footer{{margin-top:28px;padding-top:14px;border-top:1px solid var(--border);color:var(--muted);font-size:12px}}
@media print{{body{{background:#fff;color:#111}} .card,table{{background:#fff;border-color:#ccc}} th{{background:#f3f5f8;color:#222}} h2{{color:#333}}}}
</style>
</head>
<body><div class="wrap">
<header>
  <div class="brand"><div class="logo">A</div><div><h1>AĞKOR Executive Incident Report</h1><div class="sub">Offline defensive sign-in correlation · v{esc(VERSION)} · Privacy-preserving (no raw identities)</div></div></div>
  <div><span class="badge badge-{esc(level)}">Risk {overall}/100 · {esc(level)}</span></div>
</header>
<div class="cards">
  <div class="card"><div class="k">Overall Risk</div><div class="v" style="color:{bar_color}">{overall}/100</div><div class="meter"><span style="width:{overall}%;background:{bar_color}"></span></div></div>
  <div class="card"><div class="k">Events</div><div class="v">{int(report.get('events', 0))}</div></div>
  <div class="card"><div class="k">Failures</div><div class="v" style="color:#ffab98">{int(counts.get('failure', 0))}</div></div>
  <div class="card"><div class="k">Successes</div><div class="v" style="color:#79ddc5">{int(counts.get('success', 0))}</div></div>
  <div class="card"><div class="k">Group Changes</div><div class="v">{int(counts.get('group_change', 0))}</div></div>
  <div class="card"><div class="k">Alerts / Chains</div><div class="v" style="color:#f1c77e">{len(alerts)} / {len(chains)}</div></div>
</div>
<div class="meta-row">
  <span>Password sprays: <strong>{int(anomalies.get('password_sprays', 0))}</strong></span>
  <span>Multi-host / travel bursts: <strong>{int(anomalies.get('multi_host_bursts', 0))}</strong></span>
  <span>Off-hours events: <strong>{int(anomalies.get('off_hours_events', 0))}</strong></span>
  <span>Weekend events: <strong>{int(anomalies.get('weekend_events', 0))}</strong></span>
</div>"""
    ]

    if mitre:
        parts.append('<h2>MITRE ATT&amp;CK Techniques</h2><table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th class="num">Matches</th><th>Source Lines</th></tr></thead><tbody>')
        for tech in mitre:
            ln = esc(", ".join(str(x) for x in tech.get("lines", [])))
            parts.append(f'<tr><td><span class="tag">{esc(tech["id"])}</span></td><td>{esc(tech["name"])}</td><td>{esc(tech["tactic"])}</td><td class="num">{int(tech["count"])}</td><td>{ln}</td></tr>')
        parts.append("</tbody></table>")

    if chains:
        parts.append("<h2>Correlated Chains</h2><table><thead><tr><th>Chain</th><th>Score</th><th>Severity</th><th>Source Lines</th><th>Factors</th><th>MITRE</th></tr></thead><tbody>")
        for ch in chains:
            path = f"{ch['failure_line']} &rarr; {ch['success_line']}" + (
                f" &rarr; {ch['group_line']}" if ch.get("group_line") is not None else ""
            )
            parts.append(
                f'<tr><td>#{int(ch["chain_id"])}</td><td><strong>{int(ch["score"])}</strong></td>'
                f'<td><span class="badge badge-{esc(ch["level"])}">{esc(ch["level"])}</span></td>'
                f'<td>{path}</td><td>{esc(", ".join(ch.get("factors", [])))}</td><td>{tags_html(ch.get("mitre", []))}</td></tr>'
            )
        parts.append("</tbody></table>")

    if accounts:
        parts.append('<h2>Anonymized Account Risk</h2><table><thead><tr><th>Ref</th><th>Score</th><th>Severity</th><th class="num">Alerts</th><th class="num">Off-Hours</th><th class="num">Weekend</th><th>Lines</th><th>MITRE</th></tr></thead><tbody>')
        for item in accounts:
            ln = esc(", ".join(str(x) for x in item.get("lines", [])))
            parts.append(
                f'<tr><td><span class="tag">{esc(item["id"])}</span></td><td><strong>{int(item["score"])}</strong></td>'
                f'<td><span class="badge badge-{esc(item["level"])}">{esc(item["level"])}</span></td>'
                f'<td class="num">{int(item["alerts"])}</td><td class="num">{int(item["off_hours_events"])}</td>'
                f'<td class="num">{int(item["weekend_events"])}</td><td>{ln}</td><td>{tags_html(item.get("mitre", []))}</td></tr>'
            )
        parts.append("</tbody></table>")

    if sources:
        parts.append('<h2>Anonymized Source Risk</h2><table><thead><tr><th>Ref</th><th>Kind</th><th>Score</th><th>Severity</th><th class="num">Targets</th><th class="num">Alerts</th><th>Lines</th><th>MITRE</th></tr></thead><tbody>')
        for item in sources:
            ln = esc(", ".join(str(x) for x in item.get("lines", [])))
            parts.append(
                f'<tr><td><span class="tag">{esc(item["id"])}</span></td><td>{esc(item["kind"])}</td>'
                f'<td><strong>{int(item["score"])}</strong></td>'
                f'<td><span class="badge badge-{esc(item["level"])}">{esc(item["level"])}</span></td>'
                f'<td class="num">{int(item["distinct_targets"])}</td><td class="num">{int(item["alerts"])}</td>'
                f'<td>{ln}</td><td>{tags_html(item.get("mitre", []))}</td></tr>'
            )
        parts.append("</tbody></table>")

    parts.append("<h2>Alerts</h2>")
    if not alerts:
        parts.append('<p class="sub">No alerts triggered within the selected scope.</p>')
    else:
        parts.append('<table><thead><tr><th>Time (UTC)</th><th>Platform</th><th>Finding</th><th class="num">Score</th><th>Severity</th><th>MITRE</th><th>Timing</th><th class="num">Line</th></tr></thead><tbody>')
        for alert in alerts:
            sev = alert.get("severity", "medium")
            label = REASON_LABELS.get(alert["reason"], alert["reason"])
            parts.append(
                f'<tr><td><code>{esc(alert["time"])}</code></td><td>{esc(alert["platform"])}</td>'
                f'<td>{esc(label)}</td><td class="num">{int(alert.get("score", 0))}</td>'
                f'<td><span class="badge badge-{esc(sev)}">{esc(sev)}</span></td>'
                f'<td>{tags_html(alert.get("mitre", []))}</td><td>{esc(_timing_label(alert))}</td>'
                f'<td class="num">{int(alert["line"])}</td></tr>'
            )
        parts.append("</tbody></table>")

    hours = report.get("hourly_utc", {})
    if hours:
        max_total = max(
            1,
            max(
                int(c.get("success", 0)) + int(c.get("failure", 0)) + int(c.get("group_change", 0))
                for c in hours.values()
            ),
        )
        parts.append('<h2>Hourly UTC Activity</h2><table><thead><tr><th>Hour (UTC)</th><th>Volume</th><th class="num">Success</th><th class="num">Failure</th><th class="num">Group</th></tr></thead><tbody>')
        for bucket, bucket_counts in hours.items():
            s = int(bucket_counts.get("success", 0))
            f = int(bucket_counts.get("failure", 0))
            g = int(bucket_counts.get("group_change", 0))
            tot = s + f + g
            pct = (tot * 100) // max_total
            parts.append(
                f'<tr><td><code>{esc(bucket)}</code></td>'
                f'<td><div class="meter" style="margin:0"><span style="width:{pct}%;background:#f1c77e"></span></div> {tot}</td>'
                f'<td class="num">{s}</td><td class="num">{f}</td><td class="num">{g}</td></tr>'
            )
        parts.append("</tbody></table>")

    parts.append(
        f'<footer>Defensive offline correlation report generated by AĞKOR v{esc(VERSION)}. '
        "Findings are investigation leads and do not prove intent. Account names, host names, source IPs, and file paths are omitted by design.</footer>"
        "</div></body></html>\n"
    )
    return "\n".join(parts)


def render_report(report, fmt="json"):
    if fmt == "json":
        return json.dumps(report, indent=2)
    if fmt in ("markdown", "md"):
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "sarif":
        return json.dumps(build_sarif(report), indent=2)
    raise ValueError("Expected format json, markdown, html, or sarif")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=Path(__file__).with_name("events.jsonl"))
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--minutes", type=int, default=5)
    parser.add_argument("--hourly", action="store_true", help="Include UTC hourly activity counts")
    parser.add_argument("--chains", action="store_true", help="Link related alert lines")
    parser.add_argument("--platform", choices=["windows", "linux"], default=None)
    parser.add_argument("--from", dest="date_from", default=None, help="Inclusive UTC start date (YYYY-MM-DD)")
    parser.add_argument("--through", dest="date_through", default=None, help="Inclusive UTC end date (YYYY-MM-DD)")
    parser.add_argument("--detect", action="store_true", help="Enable v2 detections, risk scoring, and MITRE ATT&CK tags")
    parser.add_argument("--spray-threshold", type=int, default=None, help="Distinct failed accounts per source for spray detection (default: 3)")
    parser.add_argument("--multi-host-threshold", type=int, default=None, help="Distinct hosts per account for burst detection (default: 3)")
    parser.add_argument("--work-hours", default=None, help="UTC business hours HH-HH (default: 08-18)")
    parser.add_argument("--format", choices=["json", "markdown", "html", "sarif"], default="json")
    parser.add_argument("--version", action="version", version=f"agkor {VERSION}")
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440 or args.threshold < 1:
        parser.error("Use 1–1440 minutes and a positive threshold")
    try:
        work_hours = parse_work_hours(args.work_hours) if args.work_hours is not None else (8, 18)
        enable_detect = (
            args.detect
            or args.spray_threshold is not None
            or args.multi_host_threshold is not None
            or args.work_hours is not None
            or args.format != "json"
        )
        spray_threshold = args.spray_threshold if args.spray_threshold is not None else 3
        multi_host_threshold = args.multi_host_threshold if args.multi_host_threshold is not None else 3
        if str(args.file) == "-":
            report = analyze(
                bounded_lines(sys.stdin.buffer),
                args.threshold,
                args.minutes,
                chains=args.chains,
                hourly=args.hourly,
                platform=args.platform,
                date_from=args.date_from,
                date_through=args.date_through,
                detect=enable_detect,
                spray_threshold=spray_threshold,
                multi_host_threshold=multi_host_threshold,
                work_hours=work_hours,
            )
        else:
            report = snapshot(
                args.file,
                args.threshold,
                args.minutes,
                chains=args.chains,
                hourly=args.hourly,
                platform=args.platform,
                date_from=args.date_from,
                date_through=args.date_through,
                detect=enable_detect,
                spray_threshold=spray_threshold,
                multi_host_threshold=multi_host_threshold,
                work_hours=work_hours,
            )
        output = render_report(report, args.format)
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    except ValueError as error:
        parser.error(str(error))
    except OSError as error:
        parser.error(error.strerror or "Unreadable export")


if __name__ == "__main__":
    main()
