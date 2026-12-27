//! Correlate exported events. Identity strings stay in memory.
pub mod report;

use chrono::{DateTime, Datelike, Duration, NaiveDate, SecondsFormat, Timelike, Utc, Weekday};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufRead, Read};

pub const MAX_LINE: usize = 64 * 1024;
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EVENTS: usize = 100_000;

#[derive(Debug)]
struct Event {
    time: DateTime<Utc>,
    line: usize,
    key: [String; 3],
    kind: &'static str,
    source_ip: Option<String>,
    location: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SourceKey {
    Ip(String),
    Host(String, String),
}

impl SourceKey {
    fn from_event(e: &Event) -> Self {
        if let Some(ip) = &e.source_ip {
            Self::Ip(ip.clone())
        } else {
            Self::Host(e.key[0].clone(), e.key[1].clone())
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Ip(_) => "ip",
            Self::Host(_, _) => "host",
        }
    }
}

fn optional_field(obj: &Value, name: &str) -> Result<Option<String>, ()> {
    match obj.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(|s| Some(s.to_owned()))
            .ok_or(()),
    }
}

fn parse(line: usize, raw: &str) -> Option<Event> {
    let obj: Value = serde_json::from_str(raw).ok()?;
    let field = |name: &str| obj.get(name)?.as_str().filter(|s| !s.trim().is_empty());
    let key = [
        field("platform")?.to_owned(),
        field("host")?.to_owned(),
        field("account")?.to_owned(),
    ];
    let source_ip = optional_field(&obj, "source_ip").ok()?;
    let location = optional_field(&obj, "location").ok()?;
    let time = DateTime::parse_from_rfc3339(field("time")?)
        .ok()?
        .with_timezone(&Utc);
    let code = match obj.get("event")? {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let kind = match (key[0].as_str(), code.as_str()) {
        ("windows", "4624") | ("linux", "session_open") => "success",
        ("windows", "4625") | ("linux", "auth_failed") => "failure",
        ("windows", "4732") | ("linux", "group_add") => "group_change",
        _ => return None,
    };
    Some(Event {
        time,
        line,
        key,
        kind,
        source_ip,
        location,
    })
}

fn read_events(mut source: impl BufRead) -> Result<Vec<Event>, String> {
    let mut records = Vec::new();
    let mut total = 0;
    let mut raw = Vec::new();
    for line in 1usize.. {
        raw.clear();
        // Stop before a missing newline can force an unbounded allocation.
        let n = source
            .by_ref()
            .take((MAX_LINE + 1) as u64)
            .read_until(b'\n', &mut raw)
            .map_err(|_| "Cannot read export")?;
        if n == 0 {
            break;
        }
        total += n;
        if total > MAX_BYTES {
            return Err("Export exceeds 16 MiB".into());
        }
        if n > MAX_LINE {
            return Err(format!("Line {line} exceeds 64 KiB"));
        }
        let text =
            std::str::from_utf8(&raw).map_err(|_| format!("Invalid UTF-8 on line {line}"))?;
        let text = if line == 1 {
            text.strip_prefix('\u{feff}').unwrap_or(text)
        } else {
            text
        };
        if text.trim().is_empty() {
            continue;
        }
        if records.len() == MAX_EVENTS {
            return Err("Export exceeds 100000 events".into());
        }
        records.push(parse(line, text).ok_or_else(|| format!("Invalid event on line {line}"))?);
    }
    Ok(records)
}

/// Correlate a bounded, possibly unsorted JSONL snapshot. Reject the whole
/// snapshot on error so consumers never see misleading partial totals.
pub fn analyze(
    source: impl BufRead,
    threshold: usize,
    minutes: i64,
    hourly: bool,
) -> Result<Value, String> {
    analyze_with_chains(source, threshold, minutes, hourly, false)
}

/// An optional system and inclusive UTC calendar range. Validation applies
/// even if the input is empty. Existing callers get an unrestricted scope.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    platform: Option<String>,
    from: Option<NaiveDate>,
    through: Option<NaiveDate>,
}

impl Scope {
    pub fn new(
        platform: Option<&str>,
        from: Option<&str>,
        through: Option<&str>,
    ) -> Result<Self, String> {
        fn day(text: &str) -> Result<NaiveDate, String> {
            NaiveDate::parse_from_str(text, "%Y-%m-%d")
                .ok()
                .filter(|date| {
                    text.len() == 10 && !text.starts_with("0000") && date.to_string() == text
                })
                .ok_or_else(|| "Expected a UTC date in YYYY-MM-DD format".into())
        }
        if !matches!(platform, None | Some("linux" | "windows")) {
            return Err("Expected linux or windows".into());
        }
        let from = from.map(day).transpose()?;
        let through = through.map(day).transpose()?;
        if matches!((from, through), (Some(a), Some(b)) if a > b) {
            return Err("Start date is after end date".into());
        }
        Ok(Self {
            platform: platform.map(str::to_owned),
            from,
            through,
        })
    }

    fn includes(&self, e: &Event) -> bool {
        let day = e.time.date_naive();
        self.platform.as_ref().is_none_or(|p| p == &e.key[0])
            && self.from.is_none_or(|d| day >= d)
            && self.through.is_none_or(|d| day <= d)
    }

    fn is_restricted(&self) -> bool {
        self.platform.is_some() || self.from.is_some() || self.through.is_some()
    }
}

/// Full configuration for v2 correlation, defensive detections, risk scoring,
/// and MITRE ATT&CK tagging. Defaults preserve v1.6 JSON compatibility.
#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    pub threshold: usize,
    pub minutes: i64,
    pub hourly: bool,
    pub chains: bool,
    pub scope: Scope,
    pub detect: bool,
    pub spray_threshold: usize,
    pub multi_host_threshold: usize,
    pub work_start_hour: u32,
    pub work_end_hour: u32,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            threshold: 3,
            minutes: 5,
            hourly: false,
            chains: false,
            scope: Scope::default(),
            detect: false,
            spray_threshold: 3,
            multi_host_threshold: 3,
            work_start_hour: 8,
            work_end_hour: 18,
        }
    }
}

/// Parse UTC business hours formatted as `HH-HH` (e.g. `08-18`), where `00 <= start < end <= 24`.
pub fn parse_work_hours(text: &str) -> Result<(u32, u32), String> {
    let bytes = text.as_bytes();
    if bytes.len() != 5 || bytes[2] != b'-' || !bytes[0..2].iter().all(u8::is_ascii_digit)
        || !bytes[3..5].iter().all(u8::is_ascii_digit)
    {
        return Err("Expected UTC work hours in HH-HH format (e.g. 08-18)".into());
    }
    let start: u32 = text[0..2]
        .parse()
        .map_err(|_| "Expected UTC work hours in HH-HH format (e.g. 08-18)")?;
    let end: u32 = text[3..5]
        .parse()
        .map_err(|_| "Expected UTC work hours in HH-HH format (e.g. 08-18)")?;
    if start >= end || end > 24 {
        return Err("Expected UTC work hours with 00 <= start < end <= 24".into());
    }
    Ok((start, end))
}

/// Link alert lines without emitting host or account identifiers.
/// Each stage must follow the previous one within the configured window.
pub fn analyze_with_chains(
    source: impl BufRead,
    threshold: usize,
    minutes: i64,
    hourly: bool,
    link: bool,
) -> Result<Value, String> {
    analyze_scoped(source, threshold, minutes, hourly, link, &Scope::default())
}

/// Validate every input line first, then correlate only selected events.
/// Preserve original line numbers and never borrow a threshold from outside.
pub fn analyze_scoped(
    source: impl BufRead,
    threshold: usize,
    minutes: i64,
    hourly: bool,
    link: bool,
    scope: &Scope,
) -> Result<Value, String> {
    let options = AnalysisOptions {
        threshold,
        minutes,
        hourly,
        chains: link,
        scope: scope.clone(),
        ..AnalysisOptions::default()
    };
    analyze_with_options(source, &options)
}

fn risk_level(score: u8) -> &'static str {
    match score {
        0 => "none",
        1..=29 => "low",
        30..=59 => "medium",
        60..=79 => "high",
        _ => "critical",
    }
}

fn mitre_catalog(id: &str) -> (&'static str, &'static str) {
    match id {
        "T1021" => ("Remote Services", "Lateral Movement"),
        "T1078" => ("Valid Accounts", "Initial Access"),
        "T1098" => ("Account Manipulation", "Persistence"),
        "T1110" => ("Brute Force", "Credential Access"),
        "T1110.003" => ("Password Spraying", "Credential Access"),
        _ => ("Unknown Technique", "Discovery"),
    }
}

struct ChainRecord {
    failure_line: usize,
    success_line: usize,
    group_line: Option<usize>,
    failure_time: DateTime<Utc>,
    success_time: DateTime<Utc>,
    any_off_hours: bool,
    any_weekend: bool,
}

#[derive(Default)]
struct AccountStats {
    seq: usize,
    alerts_count: usize,
    max_alert_score: u8,
    lines: BTreeSet<usize>,
    reasons: BTreeSet<&'static str>,
    mitre: BTreeSet<&'static str>,
    off_hours_events: usize,
    weekend_events: usize,
    has_three_stage_chain: bool,
    compromised_after_spray: bool,
    has_impossible_travel: bool,
}

#[derive(Default)]
struct SourceStats {
    seq: usize,
    kind: &'static str,
    alerts_count: usize,
    max_alert_score: u8,
    lines: BTreeSet<usize>,
    reasons: BTreeSet<&'static str>,
    mitre: BTreeSet<&'static str>,
    distinct_accounts: HashSet<String>,
    max_distinct_failed_accounts: usize,
    triggered_spray: bool,
    spray_followed_by_success: bool,
}

struct BurstEntry<'a> {
    time: DateTime<Utc>,
    platform: &'a str,
    host: &'a str,
    kind: &'static str,
    location: Option<&'a str>,
}

struct BurstMetrics {
    distinct_hosts: usize,
    distinct_success_hosts: usize,
    distinct_locations: usize,
}

impl BurstMetrics {
    fn compute(window: &VecDeque<BurstEntry<'_>>) -> Self {
        let mut hosts = HashSet::new();
        let mut success_hosts = HashSet::new();
        let mut locations = HashSet::new();
        for item in window {
            hosts.insert((item.platform, item.host));
            if item.kind == "success" {
                success_hosts.insert((item.platform, item.host));
            }
            if let Some(loc) = item.location {
                locations.insert(loc);
            }
        }
        Self {
            distinct_hosts: hosts.len(),
            distinct_success_hosts: success_hosts.len(),
            distinct_locations: locations.len(),
        }
    }

    fn is_burst(&self, multi_host_threshold: usize) -> bool {
        self.distinct_locations >= 2
            || self.distinct_success_hosts >= 2
            || self.distinct_hosts >= multi_host_threshold
    }
}

/// Correlate events with optional v2 defensive detections, deterministic risk scoring,
/// and MITRE ATT&CK technique tagging. When `options.detect` is false, the emitted JSON
/// schema stays 100% backward-compatible with AĞKOR 1.5/1.6.
pub fn analyze_with_options(
    source: impl BufRead,
    options: &AnalysisOptions,
) -> Result<Value, String> {
    if options.threshold == 0 || !(1..=1440).contains(&options.minutes) {
        return Err("Expected threshold >= 1 and minutes in 1..1440".into());
    }
    if options.spray_threshold < 2 || options.multi_host_threshold < 2 {
        return Err("Expected spray and multi-host thresholds >= 2".into());
    }
    if options.work_start_hour >= options.work_end_hour || options.work_end_hour > 24 {
        return Err("Expected UTC work hours with 00 <= start < end <= 24".into());
    }

    let window = Duration::minutes(options.minutes);
    let mut records = read_events(source)?;
    let input_events = records.len();
    records.retain(|e| options.scope.includes(e));
    records.sort_unstable_by_key(|e| (e.time, e.line));

    let track_chains = options.chains || options.detect;
    let mut history: HashMap<&[String; 3], VecDeque<DateTime<Utc>>> = HashMap::new();
    let mut crossings: HashMap<&[String; 3], (DateTime<Utc>, usize, bool, bool)> = HashMap::new();
    let mut pending: HashMap<&[String; 3], (DateTime<Utc>, usize)> = HashMap::new();
    let mut chain_records: Vec<ChainRecord> = Vec::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut alerts: Vec<Value> = Vec::new();
    let mut hours: BTreeMap<String, BTreeMap<&str, usize>> = BTreeMap::new();

    // v2 state (only populated when options.detect == true)
    let mut account_stats: HashMap<String, AccountStats> = HashMap::new();
    let mut source_stats: HashMap<SourceKey, SourceStats> = HashMap::new();
    let mut next_acct_seq = 1usize;
    let mut next_src_seq = 1usize;
    type SprayWindow = (VecDeque<(DateTime<Utc>, String)>, bool);
    type BurstWindow<'a> = (VecDeque<BurstEntry<'a>>, bool);
    let mut spray_windows: HashMap<SourceKey, SprayWindow> = HashMap::new();
    let mut sprayed_targets: HashMap<SourceKey, HashMap<String, DateTime<Utc>>> = HashMap::new();
    let mut burst_windows: HashMap<&str, BurstWindow<'_>> = HashMap::new();
    let mut mitre_hits: BTreeMap<&'static str, (usize, BTreeSet<usize>)> = BTreeMap::new();
    let mut off_hours_events = 0usize;
    let mut weekend_events = 0usize;
    let mut password_sprays = 0usize;
    let mut multi_host_bursts = 0usize;
    let mut max_alert_overall = 0u8;

    if options.detect {
        for e in &records {
            account_stats.entry(e.key[2].clone()).or_insert_with(|| {
                let seq = next_acct_seq;
                next_acct_seq += 1;
                AccountStats {
                    seq,
                    ..AccountStats::default()
                }
            });
            let sk = SourceKey::from_event(e);
            let kind = sk.kind();
            source_stats.entry(sk).or_insert_with(|| {
                let seq = next_src_seq;
                next_src_seq += 1;
                SourceStats {
                    seq,
                    kind,
                    ..SourceStats::default()
                }
            });
        }
    }

    for e in &records {
        if options.hourly {
            let bucket = e.time.format("%Y-%m-%dT%H:00:00Z").to_string();
            *hours.entry(bucket).or_default().entry(e.kind).or_default() += 1;
        }
        *counts.entry(e.kind).or_insert(0) += 1;

        let hour = e.time.hour();
        let is_off_hours = hour < options.work_start_hour || hour >= options.work_end_hour;
        let is_weekend = matches!(e.time.weekday(), Weekday::Sat | Weekday::Sun);
        let sk = if options.detect {
            let sk = SourceKey::from_event(e);
            if is_off_hours {
                off_hours_events += 1;
                account_stats.get_mut(&e.key[2]).unwrap().off_hours_events += 1;
            }
            if is_weekend {
                weekend_events += 1;
                account_stats.get_mut(&e.key[2]).unwrap().weekend_events += 1;
            }
            source_stats
                .get_mut(&sk)
                .unwrap()
                .distinct_accounts
                .insert(e.key[2].clone());
            Some(sk)
        } else {
            None
        };

        let failures = history.entry(&e.key).or_default();
        while failures
            .front()
            .is_some_and(|old| e.time - *old > window)
        {
            failures.pop_front();
        }

        let mut classic_alert: Option<(&'static str, bool)> = None;
        match e.kind {
            "failure" => {
                failures.push_back(e.time);
                if failures.len() == options.threshold {
                    if track_chains {
                        crossings.insert(&e.key, (e.time, e.line, is_off_hours, is_weekend));
                    }
                    classic_alert = Some(("repeated_failures", false));
                }
            }
            "success" => {
                let recent = failures.len();
                failures.clear();
                pending.remove(&e.key);
                let crossing = crossings.remove(&e.key);
                if recent >= options.threshold {
                    if let Some((time, failure, fail_off, fail_wknd)) = crossing {
                        if e.time - time <= window {
                            pending.insert(&e.key, (e.time, chain_records.len()));
                            chain_records.push(ChainRecord {
                                failure_line: failure,
                                success_line: e.line,
                                group_line: None,
                                failure_time: time,
                                success_time: e.time,
                                any_off_hours: fail_off || is_off_hours,
                                any_weekend: fail_wknd || is_weekend,
                            });
                        }
                    }
                    classic_alert = Some(("success_after_failures", false));
                }
            }
            _ => {
                let mut linked_group = false;
                if let Some((time, index)) = pending.remove(&e.key) {
                    if e.time - time <= window {
                        chain_records[index].group_line = Some(e.line);
                        chain_records[index].any_off_hours |= is_off_hours;
                        chain_records[index].any_weekend |= is_weekend;
                        linked_group = true;
                        if options.detect {
                            account_stats.get_mut(&e.key[2]).unwrap().has_three_stage_chain = true;
                        }
                    }
                }
                classic_alert = Some(("group_change", linked_group));
            }
        }

        if !options.detect {
            if let Some((reason, _)) = classic_alert {
                alerts.push(json!({
                    "time": e.time.to_rfc3339_opts(SecondsFormat::AutoSi, false),
                    "line": e.line,
                    "platform": e.key[0],
                    "reason": reason
                }));
            }
            continue;
        }

        let sk = sk.as_ref().unwrap();
        let mut emitted_for_event: Vec<(&'static str, u8, Vec<&'static str>)> = Vec::new();

        if let Some((reason, linked_group)) = classic_alert {
            let base: u16 = match reason {
                "repeated_failures" => 35,
                "success_after_failures" => 70,
                "group_change" => 45 + if linked_group { 15 } else { 0 },
                _ => 30,
            };
            let score = (base
                + if is_off_hours { 10 } else { 0 }
                + if is_weekend { 10 } else { 0 })
            .min(100) as u8;
            let techs = match reason {
                "repeated_failures" => vec!["T1110"],
                "success_after_failures" => vec!["T1078", "T1110"],
                "group_change" => vec!["T1098"],
                _ => vec![],
            };
            emitted_for_event.push((reason, score, techs));
        }

        // Rule 4: Password Spray detection
        if e.kind == "failure" {
            let (win, active) = spray_windows.entry(sk.clone()).or_default();
            while win.front().is_some_and(|(old, _)| e.time - *old > window) {
                win.pop_front();
            }
            let distinct_before = win.iter().map(|(_, acct)| acct.as_str()).collect::<HashSet<_>>().len();
            if distinct_before < options.spray_threshold {
                *active = false;
            }
            win.push_back((e.time, e.key[2].clone()));
            let distinct_set: HashSet<&str> = win.iter().map(|(_, acct)| acct.as_str()).collect();
            let distinct_after = distinct_set.len();
            let src_entry = source_stats.get_mut(sk).unwrap();
            if distinct_after > src_entry.max_distinct_failed_accounts {
                src_entry.max_distinct_failed_accounts = distinct_after;
            }
            if distinct_after >= options.spray_threshold {
                let targets = sprayed_targets.entry(sk.clone()).or_default();
                for acct in distinct_set {
                    targets.insert(acct.to_owned(), e.time);
                }
                if !*active {
                    *active = true;
                    src_entry.triggered_spray = true;
                    password_sprays += 1;
                    let score = (60u16
                        + if is_off_hours { 10 } else { 0 }
                        + if is_weekend { 10 } else { 0 })
                    .min(100) as u8;
                    emitted_for_event.push(("password_spray", score, vec!["T1110.003"]));
                }
            }
        } else if e.kind == "success" {
            if let Some(spray_time) = sprayed_targets.get(sk).and_then(|m| m.get(&e.key[2])) {
                if e.time - *spray_time <= window {
                    let src_entry = source_stats.get_mut(sk).unwrap();
                    src_entry.spray_followed_by_success = true;
                    src_entry.lines.insert(e.line);
                    let acct_entry = account_stats.get_mut(&e.key[2]).unwrap();
                    acct_entry.compromised_after_spray = true;
                    acct_entry.lines.insert(e.line);
                }
            }
        }

        // Rule 5: Rapid multi-host / impossible-travel burst detection
        let mut emitted_burst = false;
        if matches!(e.kind, "success" | "failure") {
            let (win, active) = burst_windows.entry(e.key[2].as_str()).or_default();
            while win.front().is_some_and(|old| e.time - old.time > window) {
                win.pop_front();
            }
            if !BurstMetrics::compute(win).is_burst(options.multi_host_threshold) {
                *active = false;
            }
            win.push_back(BurstEntry {
                time: e.time,
                platform: e.key[0].as_str(),
                host: e.key[1].as_str(),
                kind: e.kind,
                location: e.location.as_deref(),
            });
            let metrics = BurstMetrics::compute(win);
            if !*active && metrics.is_burst(options.multi_host_threshold) {
                *active = true;
                emitted_burst = true;
                multi_host_bursts += 1;
                let impossible_travel = metrics.distinct_locations >= 2;
                let lateral_success = metrics.distinct_success_hosts >= 2;
                if impossible_travel {
                    account_stats.get_mut(&e.key[2]).unwrap().has_impossible_travel = true;
                }
                let score = (65u16
                    + if impossible_travel { 15 } else { 0 }
                    + if is_off_hours { 10 } else { 0 }
                    + if is_weekend { 10 } else { 0 })
                .min(100) as u8;
                let techs = if lateral_success {
                    vec!["T1021", "T1078"]
                } else {
                    vec!["T1078"]
                };
                emitted_for_event.push(("multi_host_burst", score, techs));
            }
        }

        // Rule 6: Off-hours / weekend standalone successful sign-in anomaly
        if e.kind == "success"
            && (is_off_hours || is_weekend)
            && !matches!(classic_alert, Some(("success_after_failures", _)))
            && !emitted_burst
        {
            let score = (30u16
                + if is_off_hours { 10 } else { 0 }
                + if is_weekend { 10 } else { 0 })
            .min(100) as u8;
            emitted_for_event.push(("off_hours_activity", score, vec!["T1078"]));
        }

        for (reason, score, techs) in emitted_for_event {
            if score > max_alert_overall {
                max_alert_overall = score;
            }
            let acct_entry = account_stats.get_mut(&e.key[2]).unwrap();
            acct_entry.alerts_count += 1;
            acct_entry.max_alert_score = acct_entry.max_alert_score.max(score);
            acct_entry.lines.insert(e.line);
            acct_entry.reasons.insert(reason);
            let src_entry = source_stats.get_mut(sk).unwrap();
            src_entry.alerts_count += 1;
            src_entry.max_alert_score = src_entry.max_alert_score.max(score);
            src_entry.lines.insert(e.line);
            src_entry.reasons.insert(reason);
            for &tech in &techs {
                acct_entry.mitre.insert(tech);
                src_entry.mitre.insert(tech);
                let hit = mitre_hits.entry(tech).or_insert_with(|| (0, BTreeSet::new()));
                hit.0 += 1;
                hit.1.insert(e.line);
            }
            alerts.push(json!({
                "time": e.time.to_rfc3339_opts(SecondsFormat::AutoSi, false),
                "line": e.line,
                "platform": e.key[0],
                "reason": reason,
                "score": score,
                "severity": risk_level(score),
                "mitre": techs,
                "off_hours": is_off_hours,
                "weekend": is_weekend
            }));
        }
    }

    let mut report = json!({
        "events": records.len(),
        "counts": counts,
        "alerts": alerts
    });

    if options.hourly {
        report["hourly_utc"] = json!(hours);
    }

    if options.chains {
        let chains_json: Vec<Value> = chain_records
            .iter()
            .map(|c| {
                json!({
                    "failure_line": c.failure_line,
                    "success_line": c.success_line,
                    "group_line": c.group_line
                })
            })
            .collect();
        report["chains"] = Value::Array(chains_json);
    }

    if options.detect {
        let mut overall = max_alert_overall;

        let mut risk_chains = Vec::with_capacity(chain_records.len());
        for (idx, c) in chain_records.iter().enumerate() {
            let mut score = 60u16;
            let mut factors = vec!["failure_to_success_chain"];
            let mut techs = BTreeSet::from(["T1078", "T1110"]);
            if c.group_line.is_some() {
                score += 20;
                factors.push("post_login_group_change");
                techs.insert("T1098");
            }
            if c.any_off_hours {
                score += 10;
                factors.push("off_hours");
            }
            if c.any_weekend {
                score += 10;
                factors.push("weekend");
            }
            if (c.success_time - c.failure_time).num_milliseconds() <= 60_000 {
                score += 5;
                factors.push("rapid_takeover");
            }
            let score = score.min(100) as u8;
            overall = overall.max(score);
            risk_chains.push(json!({
                "chain_id": idx + 1,
                "failure_line": c.failure_line,
                "success_line": c.success_line,
                "group_line": c.group_line,
                "score": score,
                "level": risk_level(score),
                "factors": factors,
                "mitre": techs.into_iter().collect::<Vec<_>>()
            }));
        }

        let mut scored_accounts: Vec<(u8, usize, Value)> = Vec::new();
        for mut st in account_stats.into_values() {
            let mut score = st.max_alert_score as u16;
            let mut factors: Vec<&'static str> = st.reasons.iter().copied().collect();
            if st.has_three_stage_chain {
                score += 10;
                factors.push("three_stage_chain");
            }
            if st.reasons.len() >= 2 {
                score += 5;
                factors.push("multiple_alert_types");
            }
            if st.compromised_after_spray {
                score = score.max(70) + 10;
                factors.push("compromised_after_spray");
                st.mitre.insert("T1078");
                st.mitre.insert("T1110.003");
            }
            if st.has_impossible_travel {
                factors.push("impossible_travel");
            }
            if st.off_hours_events > 0 {
                factors.push("off_hours");
            }
            if st.weekend_events > 0 {
                factors.push("weekend");
            }
            if st.off_hours_events > 0 && st.weekend_events > 0 && score > 0 {
                score += 5;
            }
            let score = score.min(100) as u8;
            if score == 0 {
                continue;
            }
            overall = overall.max(score);
            scored_accounts.push((
                score,
                st.seq,
                json!({
                    "id": format!("acct-{}", st.seq),
                    "score": score,
                    "level": risk_level(score),
                    "alerts": st.alerts_count,
                    "lines": st.lines.into_iter().collect::<Vec<_>>(),
                    "off_hours_events": st.off_hours_events,
                    "weekend_events": st.weekend_events,
                    "factors": factors,
                    "mitre": st.mitre.into_iter().collect::<Vec<_>>()
                }),
            ));
        }
        scored_accounts.sort_by_key(|(score, seq, _)| (Reverse(*score), *seq));
        let risk_accounts: Vec<Value> = scored_accounts.into_iter().map(|(_, _, v)| v).collect();

        let mut scored_sources: Vec<(u8, usize, Value)> = Vec::new();
        for mut st in source_stats.into_values() {
            let mut score = st.max_alert_score as u16;
            let mut factors: Vec<&'static str> = st.reasons.iter().copied().collect();
            if st.triggered_spray {
                if st.max_distinct_failed_accounts >= 5 {
                    score += 10;
                    factors.push("wide_password_spray");
                } else if st.max_distinct_failed_accounts >= 4 {
                    score += 5;
                    factors.push("elevated_password_spray");
                }
            }
            if st.spray_followed_by_success {
                score += 15;
                factors.push("spray_followed_by_success");
                st.mitre.insert("T1078");
                st.mitre.insert("T1110.003");
            }
            if st.reasons.len() >= 2 {
                score += 5;
                factors.push("multiple_alert_types");
            }
            let score = score.min(100) as u8;
            if score == 0 {
                continue;
            }
            overall = overall.max(score);
            scored_sources.push((
                score,
                st.seq,
                json!({
                    "id": format!("src-{}", st.seq),
                    "kind": st.kind,
                    "score": score,
                    "level": risk_level(score),
                    "distinct_targets": st.distinct_accounts.len(),
                    "alerts": st.alerts_count,
                    "lines": st.lines.into_iter().collect::<Vec<_>>(),
                    "factors": factors,
                    "mitre": st.mitre.into_iter().collect::<Vec<_>>()
                }),
            ));
        }
        scored_sources.sort_by_key(|(score, seq, _)| (Reverse(*score), *seq));
        let risk_sources: Vec<Value> = scored_sources.into_iter().map(|(_, _, v)| v).collect();

        let mitre_summary: Vec<Value> = mitre_hits
            .into_iter()
            .map(|(id, (count, lines))| {
                let (name, tactic) = mitre_catalog(id);
                json!({
                    "id": id,
                    "name": name,
                    "tactic": tactic,
                    "count": count,
                    "lines": lines.into_iter().collect::<Vec<_>>()
                })
            })
            .collect();

        report["risk"] = json!({
            "overall_score": overall,
            "level": risk_level(overall),
            "chains": risk_chains,
            "accounts": risk_accounts,
            "sources": risk_sources,
            "anomalies": {
                "off_hours_events": off_hours_events,
                "weekend_events": weekend_events,
                "password_sprays": password_sprays,
                "multi_host_bursts": multi_host_bursts
            }
        });
        report["mitre"] = Value::Array(mitre_summary);
        report["parameters"] = json!({
            "threshold": options.threshold,
            "minutes": options.minutes,
            "spray_threshold": options.spray_threshold,
            "multi_host_threshold": options.multi_host_threshold,
            "work_hours": format!("{:02}-{:02}", options.work_start_hour, options.work_end_hour)
        });
    } else if options.chains {
        report["parameters"] = json!({
            "threshold": options.threshold,
            "minutes": options.minutes
        });
    }

    if options.scope.is_restricted() {
        report["scope"] = json!({
            "platform": options.scope.platform,
            "from": options.scope.from.map(|d| d.to_string()),
            "through": options.scope.through.map(|d| d.to_string()),
            "input_events": input_events,
        });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{render_report, ReportFormat};

    #[test]
    fn validate_scope() {
        assert!(Scope::new(Some("other"), None, None).is_err());
        for day in ["2026-02-29", "2026-1-01", "0000-01-01", "not a date"] {
            assert!(Scope::new(None, Some(day), None).is_err());
        }
        assert!(Scope::new(None, Some("2026-01-02"), Some("2026-01-01")).is_err());
    }

    #[test]
    fn scoped_analysis_preserves_original_lines() {
        let sample = include_bytes!("../events.jsonl");
        let scope = Scope::new(Some("windows"), Some("2026-01-01"), Some("2026-01-01")).unwrap();
        let result = analyze_scoped(&sample[..], 3, 5, true, true, &scope).unwrap();
        assert_eq!(result["events"], 4);
        assert_eq!(result["scope"]["input_events"], 6);
        assert_eq!(result["chains"][0]["failure_line"], 4);
        assert_eq!(result["chains"][0]["success_line"], 5);
        assert_eq!(result["hourly_utc"]["2026-01-01T10:00:00Z"]["failure"], 3);
        assert!(!result.to_string().contains("demo"));
    }

    #[test]
    fn date_boundary_resets_history_and_respects_offsets() {
        let raw = include_str!("../examples/midnight.jsonl")
            .replace("2026-01-01T23:59:58.100Z", "2026-01-02T02:59:58.100+03:00");
        let scope = Scope::new(None, Some("2026-01-02"), None).unwrap();
        let result = analyze_scoped(raw.as_bytes(), 1, 5, true, true, &scope).unwrap();
        assert_eq!(result["events"], 2);
        assert_eq!(result["chains"], json!([]));
        assert_eq!(result["alerts"].as_array().unwrap().len(), 1);
        let first = Scope::new(None, None, Some("2026-01-01")).unwrap();
        let prev = analyze_scoped(raw.as_bytes(), 1, 5, true, true, &first).unwrap();
        assert_eq!(prev["events"], 1);
        assert_eq!(prev["alerts"][0]["line"], 2);
        assert!(
            analyze_scoped(format!("{raw}\n{{}}").as_bytes(), 1, 5, true, true, &scope).is_err()
        );
    }

    #[test]
    fn offset_buckets() {
        let raw = include_str!("../events.jsonl").replace("10:00:00Z", "12:00:00+03:00");
        let r = analyze(raw.as_bytes(), 3, 5, true).unwrap();
        assert_eq!(r["hourly_utc"]["2026-01-01T09:00:00Z"]["failure"], 1);
        assert_eq!(r["hourly_utc"]["2026-01-01T10:00:00Z"]["failure"], 3);
        assert!(!r.to_string().contains("demo"));
    }

    #[test]
    fn fixture() {
        let r = analyze(include_bytes!("../events.jsonl").as_slice(), 3, 5, false).unwrap();
        assert_eq!(r["alerts"][1]["reason"], "success_after_failures");
        assert_eq!(r["alerts"].as_array().unwrap().len(), 3);
        assert!(!r.to_string().contains("demo"));
    }

    #[test]
    fn window() {
        let row = |time: &str, account: &str| {
            json!({"time":format!("2026-01-01T{time}"),"platform":"linux","event":"auth_failed","host":"host","account":account})
        };
        let data = format!(
            "{}\n{}\n{}",
            row("13:05:00+03:00", "a"),
            row("10:00:00Z", "a"),
            row("10:03:00Z", "b")
        );
        assert_eq!(
            analyze(data.as_bytes(), 2, 5, false).unwrap()["alerts"][0]["line"],
            1
        );
        assert_eq!(
            analyze(data.as_bytes(), 2, 4, false).unwrap()["alerts"],
            json!([])
        );
    }

    #[test]
    fn bad_event() {
        assert_eq!(
            analyze(&b"\n{}"[..], 1, 5, false).unwrap_err(),
            "Invalid event on line 2"
        )
    }

    #[test]
    fn oversized_line_stops_early() {
        let bytes = vec![b' '; MAX_LINE * 2];
        let mut input = bytes.as_slice();
        assert_eq!(
            analyze(&mut input, 1, 5, false).unwrap_err(),
            "Line 1 exceeds 64 KiB"
        );
        assert_eq!(input.len(), MAX_LINE - 1);
    }

    #[test]
    fn reject_partial_or_invalid_exports() {
        let mut input = include_bytes!("../events.jsonl").to_vec();
        input.extend_from_slice(b"\n\xff");
        assert!(analyze(input.as_slice(), 1, 5, false)
            .unwrap_err()
            .contains("UTF-8"));
        let input = vec![b'\n'; 1024];
        assert_eq!(analyze(input.as_slice(), 1, 5, false).unwrap()["events"], 0);
    }

    #[test]
    fn chains_respect_identity_and_first_group_only() {
        let mut raw = include_str!("../events.jsonl").to_string();
        let report = analyze_with_chains(raw.as_bytes(), 3, 5, true, true).unwrap();
        assert_eq!(
            report["chains"],
            json!([{
                "failure_line": 4, "success_line": 5, "group_line": null
            }])
        );
        for minute in [9, 10] {
            raw.push_str(&format!(
                "{}\n",
                json!({
                    "time":format!("2026-01-01T10:{minute:02}:00Z"), "account":"demo",
                    "host":"lab","platform":"windows","event":4732
                })
            ));
        }
        let report = analyze_with_chains(raw.as_bytes(), 3, 5, false, true).unwrap();
        assert_eq!(report["chains"][0]["group_line"], 7);
        assert!(!report.to_string().contains("demo"));
        assert!(analyze(raw.as_bytes(), 3, 5, true)
            .unwrap()
            .get("chains")
            .is_none());
    }

    #[test]
    fn malformed_jsonl_variants_are_rejected_with_line_numbers() {
        let bad_lines = [
            "\"just a string\"",
            "123",
            "true",
            "null",
            "[]",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625} trailing",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625.0}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":true}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"linux\",\"host\":\"h\",\"account\":\"a\",\"event\":4625}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"   \",\"account\":\"a\",\"event\":4625}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"\",\"event\":4625}",
            "{\"time\":\"2026-01-01T10:00:00\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625}",
            "{\"time\":\"2026-02-29T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625,\"x\":NaN}",
            "{\"time\":\"2026-01-01T10:00:00Z\"",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625,\"source_ip\":\"   \"}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625,\"source_ip\":123}",
            "{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625,\"location\":\"\"}",
        ];
        for bad in bad_lines {
            let input = format!("\n{bad}\n");
            assert_eq!(
                analyze(input.as_bytes(), 1, 5, false).unwrap_err(),
                "Invalid event on line 2",
                "expected rejection for: {bad}"
            );
        }
        // Single UTF-8 BOM on line 1 is allowed; double BOM is rejected.
        let valid = b"{\"time\":\"2026-01-01T10:00:00Z\",\"platform\":\"windows\",\"host\":\"h\",\"account\":\"a\",\"event\":4625}\n";
        let mut single_bom = b"\xef\xbb\xbf".to_vec();
        single_bom.extend_from_slice(valid);
        assert_eq!(
            analyze(single_bom.as_slice(), 1, 5, false).unwrap()["events"],
            1
        );
        let mut double_bom = b"\xef\xbb\xbf\xef\xbb\xbf".to_vec();
        double_bom.extend_from_slice(valid);
        assert_eq!(
            analyze(double_bom.as_slice(), 1, 5, false).unwrap_err(),
            "Invalid event on line 1"
        );
    }

    #[test]
    fn boundary_utc_dates_and_leap_years() {
        for valid in ["0001-01-01", "2000-02-29", "2024-02-29", "9999-12-31"] {
            assert!(
                Scope::new(None, Some(valid), Some(valid)).is_ok(),
                "should accept {valid}"
            );
        }
        for invalid in [
            "0000-01-01",
            "1900-02-29",
            "2026-02-29",
            "+2026-01-01",
            "2026-01-01 ",
            " 2026-01-01",
            "2026-13-01",
        ] {
            assert!(
                Scope::new(None, Some(invalid), None).is_err(),
                "should reject {invalid}"
            );
            assert!(
                Scope::new(None, None, Some(invalid)).is_err(),
                "should reject {invalid}"
            );
        }
        let rows = format!(
            "{}\n{}\n{}\n",
            json!({"time":"2026-01-01T01:30:00+03:00","platform":"linux","host":"h","account":"a","event":"auth_failed"}),
            json!({"time":"2025-12-31T22:30:00-02:00","platform":"linux","host":"h","account":"a","event":"auth_failed"}),
            json!({"time":"2024-02-29T23:59:59.999Z","platform":"linux","host":"h","account":"a","event":"auth_failed"}),
        );
        let dec31 = Scope::new(None, Some("2025-12-31"), Some("2025-12-31")).unwrap();
        let r_dec31 = analyze_scoped(rows.as_bytes(), 1, 5, true, true, &dec31).unwrap();
        assert_eq!(r_dec31["events"], 1);
        assert_eq!(r_dec31["alerts"][0]["line"], 1);

        let jan01 = Scope::new(None, Some("2026-01-01"), Some("2026-01-01")).unwrap();
        let r_jan01 = analyze_scoped(rows.as_bytes(), 1, 5, true, true, &jan01).unwrap();
        assert_eq!(r_jan01["events"], 1);
        assert_eq!(r_jan01["alerts"][0]["line"], 2);

        let leap = Scope::new(None, Some("2024-02-29"), Some("2024-02-29")).unwrap();
        let r_leap = analyze_scoped(rows.as_bytes(), 1, 5, true, true, &leap).unwrap();
        assert_eq!(r_leap["events"], 1);
        assert_eq!(r_leap["alerts"][0]["line"], 3);
    }

    #[test]
    fn empty_scopes_and_zero_event_inputs() {
        let empty_scope =
            Scope::new(Some("linux"), Some("2026-01-01"), Some("2026-01-01")).unwrap();
        for empty_input in ["", "   \n\t\n"] {
            let report =
                analyze_scoped(empty_input.as_bytes(), 1, 5, true, true, &empty_scope).unwrap();
            assert_eq!(report["events"], 0);
            assert_eq!(report["counts"], json!({}));
            assert_eq!(report["alerts"], json!([]));
            assert_eq!(report["hourly_utc"], json!({}));
            assert_eq!(report["chains"], json!([]));
            assert_eq!(report["scope"]["input_events"], 0);
            assert_eq!(report["scope"]["platform"], "linux");
        }
        let win_only = include_bytes!("../examples/midnight.jsonl");
        let linux_only = Scope::new(Some("linux"), None, None).unwrap();
        let report = analyze_scoped(&win_only[..], 1, 5, true, true, &linux_only).unwrap();
        assert_eq!(report["events"], 0);
        assert_eq!(report["scope"]["input_events"], 3);
        assert_eq!(report["counts"], json!({}));
        assert_eq!(report["hourly_utc"], json!({}));
        assert_eq!(report["chains"], json!([]));
        assert_eq!(report["alerts"], json!([]));

        assert!(analyze_scoped(&b""[..], 0, 5, false, false, &Scope::default()).is_err());
        assert!(analyze_scoped(&b""[..], 1, 0, false, false, &Scope::default()).is_err());
        assert!(analyze_scoped(&b""[..], 1, 1441, false, false, &Scope::default()).is_err());
    }

    #[test]
    fn password_spray_detection_and_source_scoring() {
        let rows = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            json!({"time":"2026-01-08T09:10:00Z","platform":"windows","host":"dc01","account":"u1","source_ip":"198.51.100.42","event":4625}),
            json!({"time":"2026-01-08T09:10:20Z","platform":"windows","host":"dc01","account":"u2","source_ip":"198.51.100.42","event":4625}),
            json!({"time":"2026-01-08T09:10:40Z","platform":"windows","host":"dc01","account":"u3","source_ip":"198.51.100.42","event":4625}),
            json!({"time":"2026-01-08T09:11:00Z","platform":"windows","host":"dc01","account":"u4","source_ip":"198.51.100.42","event":4625}),
            json!({"time":"2026-01-08T09:11:20Z","platform":"windows","host":"dc01","account":"u5","source_ip":"198.51.100.42","event":4625}),
            json!({"time":"2026-01-08T09:12:00Z","platform":"windows","host":"dc01","account":"u5","source_ip":"198.51.100.42","event":4624}),
        );
        // Classic mode stays quiet (no single account hit threshold 3)
        let classic = analyze(rows.as_bytes(), 3, 5, false).unwrap();
        assert_eq!(classic["alerts"], json!([]));
        assert!(classic.get("risk").is_none());

        // v2 detect catches password spray + subsequent compromise without leaking IP/users
        let opts = AnalysisOptions {
            detect: true,
            chains: true,
            hourly: true,
            ..AnalysisOptions::default()
        };
        let report = analyze_with_options(rows.as_bytes(), &opts).unwrap();
        let serialized = report.to_string();
        for secret in ["198.51.100.42", "dc01", "u1", "u5"] {
            assert!(!serialized.contains(secret), "leaked {secret}");
        }
        assert_eq!(report["alerts"].as_array().unwrap().len(), 1);
        assert_eq!(report["alerts"][0]["reason"], "password_spray");
        assert_eq!(report["alerts"][0]["line"], 3);
        assert_eq!(report["alerts"][0]["mitre"], json!(["T1110.003"]));
        assert_eq!(report["risk"]["anomalies"]["password_sprays"], 1);
        assert_eq!(report["risk"]["sources"][0]["id"], "src-1");
        assert_eq!(report["risk"]["sources"][0]["kind"], "ip");
        assert_eq!(report["risk"]["sources"][0]["distinct_targets"], 5);
        assert_eq!(report["risk"]["sources"][0]["score"], 85);
        assert_eq!(report["risk"]["sources"][0]["level"], "critical");
        assert_eq!(report["risk"]["accounts"][0]["id"], "acct-5");
        assert_eq!(report["risk"]["accounts"][0]["score"], 80);
    }

    #[test]
    fn multi_host_burst_impossible_travel_and_offhours_scoring() {
        // 2026-01-03 is Saturday (weekend)
        let rows = format!(
            "{}\n{}\n",
            json!({"time":"2026-01-03T02:10:00Z","platform":"linux","host":"eu-gw","account":"ops","location":"DE-FRA","event":"session_open"}),
            json!({"time":"2026-01-03T02:12:00Z","platform":"linux","host":"us-gw","account":"ops","location":"US-NYC","event":"session_open"}),
        );
        let opts = AnalysisOptions {
            detect: true,
            chains: true,
            hourly: true,
            ..AnalysisOptions::default()
        };
        let report = analyze_with_options(rows.as_bytes(), &opts).unwrap();
        let alerts = report["alerts"].as_array().unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0]["reason"], "off_hours_activity");
        assert_eq!(alerts[0]["score"], 50);
        assert_eq!(alerts[0]["off_hours"], true);
        assert_eq!(alerts[0]["weekend"], true);
        assert_eq!(alerts[1]["reason"], "multi_host_burst");
        assert_eq!(alerts[1]["score"], 100);
        assert_eq!(alerts[1]["severity"], "critical");
        assert_eq!(alerts[1]["mitre"], json!(["T1021", "T1078"]));
        assert_eq!(report["risk"]["overall_score"], 100);
        assert_eq!(report["risk"]["anomalies"]["off_hours_events"], 2);
        assert_eq!(report["risk"]["anomalies"]["weekend_events"], 2);
        assert_eq!(report["risk"]["anomalies"]["multi_host_bursts"], 1);
        for fmt in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Html,
            ReportFormat::Sarif,
        ] {
            let rendered = render_report(&report, fmt);
            for secret in ["eu-gw", "us-gw", "ops", "DE-FRA", "US-NYC"] {
                assert!(!rendered.contains(secret), "format {fmt:?} leaked {secret}");
            }
        }
    }

    #[test]
    fn midnight_chain_scores_critical_with_mitre_tags() {
        let opts = AnalysisOptions {
            threshold: 1,
            minutes: 5,
            hourly: true,
            chains: true,
            detect: true,
            ..AnalysisOptions::default()
        };
        let report = analyze_with_options(include_bytes!("../examples/midnight.jsonl").as_slice(), &opts)
            .unwrap();
        assert_eq!(report["risk"]["chains"][0]["score"], 95);
        assert_eq!(report["risk"]["chains"][0]["level"], "critical");
        assert_eq!(
            report["risk"]["chains"][0]["mitre"],
            json!(["T1078", "T1098", "T1110"])
        );
        assert_eq!(report["risk"]["overall_score"], 95);
    }

    #[test]
    fn parse_work_hours_validation() {
        assert_eq!(parse_work_hours("08-18").unwrap(), (8, 18));
        assert_eq!(parse_work_hours("00-24").unwrap(), (0, 24));
        for bad in ["8-18", "18-08", "08-08", "08-25", "ab-cd", "08:18", "08-180"] {
            assert!(parse_work_hours(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn synthetic_spray_and_offhours_datasets_and_host_fallback() {
        let opts = AnalysisOptions {
            hourly: true,
            chains: true,
            detect: true,
            ..AnalysisOptions::default()
        };
        let spray =
            analyze_with_options(include_bytes!("../examples/spray.jsonl").as_slice(), &opts)
                .unwrap();
        assert_eq!(spray["risk"]["anomalies"]["password_sprays"], 1);
        assert_eq!(spray["risk"]["sources"][0]["kind"], "ip");
        assert_eq!(spray["risk"]["sources"][0]["score"], 90);
        for secret in ["ayse.k", "deniz.s", "corp-dc01", "198.51.100.42"] {
            assert!(!spray.to_string().contains(secret));
        }

        let offhours =
            analyze_with_options(include_bytes!("../examples/offhours.jsonl").as_slice(), &opts)
                .unwrap();
        assert_eq!(offhours["risk"]["anomalies"]["off_hours_events"], 9);
        assert_eq!(offhours["risk"]["anomalies"]["weekend_events"], 9);
        assert_eq!(offhours["risk"]["anomalies"]["multi_host_bursts"], 1);
        assert_eq!(offhours["risk"]["chains"][0]["score"], 100);
        assert_eq!(offhours["risk"]["overall_score"], 100);
        for secret in ["ops-admin", "svc-sync", "night-batch", "TR-IST", "US-NYC"] {
            assert!(!offhours.to_string().contains(secret));
        }

        // Host-fallback spray (no source_ip field) + second wave after window expiry.
        let host_spray = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            json!({"time":"2026-01-08T10:00:00Z","platform":"linux","host":"ssh-01","account":"a1","event":"auth_failed"}),
            json!({"time":"2026-01-08T10:01:00Z","platform":"linux","host":"ssh-01","account":"a2","event":"auth_failed"}),
            json!({"time":"2026-01-08T10:02:00Z","platform":"linux","host":"ssh-01","account":"a3","event":"auth_failed"}),
            json!({"time":"2026-01-08T10:15:00Z","platform":"linux","host":"ssh-01","account":"a4","event":"auth_failed"}),
            json!({"time":"2026-01-08T10:16:00Z","platform":"linux","host":"ssh-01","account":"a5","event":"auth_failed"}),
            json!({"time":"2026-01-08T10:17:00Z","platform":"linux","host":"ssh-01","account":"a6","event":"auth_failed"}),
        );
        let res = analyze_with_options(host_spray.as_bytes(), &opts).unwrap();
        assert_eq!(res["risk"]["anomalies"]["password_sprays"], 2);
        assert_eq!(res["risk"]["sources"][0]["kind"], "host");

        // Multi-host failure burst without location field.
        let fail_burst = format!(
            "{}\n{}\n{}\n",
            json!({"time":"2026-01-08T11:00:00Z","platform":"linux","host":"h1","account":"rover","event":"auth_failed"}),
            json!({"time":"2026-01-08T11:01:00Z","platform":"linux","host":"h2","account":"rover","event":"auth_failed"}),
            json!({"time":"2026-01-08T11:02:00Z","platform":"linux","host":"h3","account":"rover","event":"auth_failed"}),
        );
        let fb = analyze_with_options(fail_burst.as_bytes(), &opts).unwrap();
        assert_eq!(fb["alerts"][0]["reason"], "multi_host_burst");
        assert_eq!(fb["alerts"][0]["mitre"], json!(["T1078"]));

        // Invalid v2 options rejected.
        let bad_spray = AnalysisOptions {
            spray_threshold: 1,
            ..AnalysisOptions::default()
        };
        assert!(analyze_with_options(&b""[..], &bad_spray).is_err());
        let bad_host = AnalysisOptions {
            multi_host_threshold: 1,
            ..AnalysisOptions::default()
        };
        assert!(analyze_with_options(&b""[..], &bad_host).is_err());
        let bad_hours = AnalysisOptions {
            work_start_hour: 18,
            work_end_hour: 8,
            ..AnalysisOptions::default()
        };
        assert!(analyze_with_options(&b""[..], &bad_hours).is_err());
    }
}
