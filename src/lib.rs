//! Correlate exported events. Identity strings stay in memory.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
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
}

fn parse(line: usize, raw: &str) -> Option<Event> {
    let obj: Value = serde_json::from_str(raw).ok()?;
    let field = |name: &str| obj.get(name)?.as_str().filter(|s| !s.trim().is_empty());
    let key = [
        field("platform")?.to_owned(),
        field("host")?.to_owned(),
        field("account")?.to_owned(),
    ];
    let time = DateTime::parse_from_rfc3339(field("time")?)
        .ok()?
        .with_timezone(&Utc);
    let code = match &obj["event"] {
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
    })
}

fn read_events(mut source: impl BufRead) -> Result<Vec<Event>, String> {
    let mut records = Vec::new();
    let mut total = 0;
    let mut raw = Vec::new();
    for line in 1usize.. {
        raw.clear();
        // Stop before a missing newline can force an unbounded allocation.
        let n = source.by_ref().take((MAX_LINE + 1) as u64)
            .read_until(b'\n', &mut raw).map_err(|_| "Cannot read export")?;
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
        let text = std::str::from_utf8(&raw).map_err(|_| format!("Invalid UTF-8 on line {line}"))?;
        let text = if line == 1 { text.trim_start_matches('\u{feff}') } else { text };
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

/// Link alert lines without emitting host or account identifiers.
/// Each stage must follow the previous one within the configured window.
pub fn analyze_with_chains(
    source: impl BufRead,
    threshold: usize,
    minutes: i64,
    hourly: bool,
    link: bool,
) -> Result<Value, String> {
    if threshold == 0 || !(1..=1440).contains(&minutes) {
        return Err("Expected threshold >= 1 and minutes in 1..1440".into());
    }
    let window = Duration::minutes(minutes);
    let mut records = read_events(source)?;
    records.sort_unstable_by_key(|e| (e.time, e.line));
    let mut history = HashMap::new();
    let mut crossings = HashMap::new();
    let mut pending = HashMap::new();
    let mut chains: Vec<Value> = Vec::new();
    let mut counts = HashMap::new();
    let mut alerts = Vec::new();
    let mut hours = std::collections::BTreeMap::<String, HashMap<&str, usize>>::new();
    for e in &records {
        if hourly {
            let bucket = e.time.format("%Y-%m-%dT%H:00:00Z").to_string();
            *hours.entry(bucket).or_default().entry(e.kind).or_default() += 1;
        }
        *counts.entry(e.kind).or_insert(0usize) += 1;
        let failures = history.entry(&e.key).or_insert_with(VecDeque::new);
        while failures
            .front()
            .is_some_and(|old: &DateTime<Utc>| e.time - *old > window)
        {
            failures.pop_front();
        }
        let reason = match e.kind {
            "failure" => {
                failures.push_back(e.time);
                if failures.len() != threshold {
                    continue;
                }
                if link {
                    crossings.insert(&e.key, (e.time, e.line));
                }
                "repeated_failures"
            }
            "success" => {
                let recent = failures.len();
                failures.clear();
                pending.remove(&e.key);
                let crossing = crossings.remove(&e.key);
                if recent < threshold {
                    continue;
                }
                if let Some((time, failure)) = crossing {
                    if e.time - time <= window {
                        pending.insert(&e.key, (e.time, chains.len()));
                        chains.push(json!({
                            "failure_line": failure,
                            "success_line": e.line,
                            "group_line": null
                        }));
                    }
                }
                "success_after_failures"
            }
            _ => {
                if let Some((time, index)) = pending.remove(&e.key) {
                    if e.time - time <= window {
                        chains[index]["group_line"] = json!(e.line);
                    }
                }
                "group_change"
            }
        };
        alerts.push(json!({"time":e.time.to_rfc3339_opts(SecondsFormat::AutoSi,false),"line":e.line,"platform":e.key[0],"reason":reason}));
    }
    let mut report = json!({"events":records.len(),"counts":counts,"alerts":alerts});
    if hourly {
        report["hourly_utc"] = json!(hours);
    }
    if link {
        report["chains"] = Value::Array(chains);
        report["parameters"] = json!({"threshold": threshold, "minutes": minutes});
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let row = |time: &str, account: &str| json!({"time":format!("2026-01-01T{time}"),"platform":"linux","event":"auth_failed","host":"host","account":account});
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
        assert_eq!(analyze(&mut input, 1, 5, false).unwrap_err(), "Line 1 exceeds 64 KiB");
        assert_eq!(input.len(), MAX_LINE - 1);
    }

    #[test]
    fn reject_partial_or_invalid_exports() {
        let mut input = include_bytes!("../events.jsonl").to_vec();
        input.extend_from_slice(b"\n\xff");
        assert!(analyze(input.as_slice(), 1, 5, false).unwrap_err().contains("UTF-8"));
        let input = vec![b'\n'; 1024];
        assert_eq!(analyze(input.as_slice(), 1, 5, false).unwrap()["events"], 0);
    }

    #[test]
    fn chains_respect_identity_and_first_group_only() {
        let mut raw = include_str!("../events.jsonl").to_string();
        let report = analyze_with_chains(raw.as_bytes(), 3, 5, true, true).unwrap();
        assert_eq!(report["chains"], json!([{
            "failure_line": 4, "success_line": 5, "group_line": null
        }]));
        for minute in [9, 10] {
            raw.push_str(&format!("{}\n", json!({
                "time":format!("2026-01-01T10:{minute:02}:00Z"), "account":"demo",
                "host":"lab","platform":"windows","event":4732
            })));
        }
        let report = analyze_with_chains(raw.as_bytes(), 3, 5, false, true).unwrap();
        assert_eq!(report["chains"][0]["group_line"], 7);
        assert!(!report.to_string().contains("demo"));
        assert!(analyze(raw.as_bytes(), 3, 5, true).unwrap().get("chains").is_none());
    }
}
