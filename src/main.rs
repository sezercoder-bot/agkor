//! Correlate exported events. Identity strings stay in memory.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead};
use std::{env, fs::File, process::ExitCode};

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

fn analyze(
    source: impl BufRead,
    threshold: usize,
    minutes: i64,
    hourly: bool,
) -> Result<Value, String> {
    if threshold == 0 || !(1..=1440).contains(&minutes) {
        return Err("Expected threshold >= 1 and minutes in 1..1440".into());
    }
    let window = Duration::minutes(minutes);
    let mut records = Vec::new();
    for (idx, raw) in source.lines().enumerate() {
        let raw = raw.map_err(|e| e.to_string())?;
        let line = if idx == 0 {
            raw.trim_start_matches('\u{feff}')
        } else {
            &raw
        };
        if !line.trim().is_empty() {
            records.push(
                parse(idx + 1, line).ok_or_else(|| format!("Invalid event on line {}", idx + 1))?,
            )
        }
    }
    records.sort_unstable_by_key(|e| (e.time, e.line));
    let mut history = HashMap::new();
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
                "repeated_failures"
            }
            "success" => {
                let recent = failures.len();
                failures.clear();
                if recent < threshold {
                    continue;
                }
                "success_after_failures"
            }
            _ => "group_change",
        };
        alerts.push(json!({"time":e.time.to_rfc3339_opts(SecondsFormat::AutoSi,false),"line":e.line,"platform":e.key[0],"reason":reason}));
    }
    let mut report = json!({"events":records.len(),"counts":counts,"alerts":alerts});
    if hourly {
        report["hourly_utc"] = json!(hours);
    }
    Ok(report)
}
fn run() -> Result<Value, String> {
    let mut args: Vec<_> = env::args().skip(1).collect();
    let hourly = args.first().is_some_and(|v| v == "--hourly");
    if hourly {
        args.remove(0);
    }
    if args.len() > 3 {
        return Err("Use agkor [--hourly] [FILE [THRESHOLD [MINUTES]]]".into());
    }
    let path = args.first().map(String::as_str).unwrap_or("events.jsonl");
    let threshold = args
        .get(1)
        .map_or(Ok(3), |s| s.parse())
        .map_err(|_| "Invalid threshold")?;
    let minutes = args
        .get(2)
        .map_or(Ok(5), |s| s.parse())
        .map_err(|_| "Invalid minutes")?;
    if path == "-" {
        return analyze(io::stdin().lock(), threshold, minutes, hourly);
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    analyze(io::BufReader::new(file), threshold, minutes, hourly)
}
fn main() -> ExitCode {
    match run() {
        Ok(report) => {
            println!("{report:#}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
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
}
