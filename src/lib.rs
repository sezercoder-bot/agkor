//! Correlate exported events. Identity strings stay in memory.
use chrono::{DateTime, Duration, NaiveDate, SecondsFormat, Utc};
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
#[derive(Default)]
pub struct Scope {
    platform: Option<String>,
    from: Option<NaiveDate>,
    through: Option<NaiveDate>,
}

impl Scope {
    pub fn new(platform: Option<&str>, from: Option<&str>, through: Option<&str>) -> Result<Self, String> {
        fn day(text: &str) -> Result<NaiveDate, String> {
            NaiveDate::parse_from_str(text, "%Y-%m-%d")
                .ok()
                .filter(|date| text.len() == 10 && !text.starts_with("0000") && date.to_string() == text)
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
        Ok(Self { platform: platform.map(str::to_owned), from, through })
    }

    fn includes(&self, e: &Event) -> bool {
        let day = e.time.date_naive();
        self.platform.as_ref().is_none_or(|p| p == &e.key[0])
            && self.from.is_none_or(|d| day >= d)
            && self.through.is_none_or(|d| day <= d)
    }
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
    if threshold == 0 || !(1..=1440).contains(&minutes) {
        return Err("Expected threshold >= 1 and minutes in 1..1440".into());
    }
    let window = Duration::minutes(minutes);
    let mut records = read_events(source)?;
    let input_events = records.len();
    records.retain(|e| scope.includes(e));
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
    if scope.platform.is_some() || scope.from.is_some() || scope.through.is_some() {
        report["scope"] = json!({
            "platform": scope.platform,
            "from": scope.from.map(|d| d.to_string()),
            "through": scope.through.map(|d| d.to_string()),
            "input_events": input_events,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(analyze_scoped(format!("{raw}\n{{}}").as_bytes(), 1, 5, true, true, &scope).is_err());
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
        assert_eq!(analyze(single_bom.as_slice(), 1, 5, false).unwrap()["events"], 1);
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
            assert!(Scope::new(None, Some(valid), Some(valid)).is_ok(), "should accept {valid}");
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
            assert!(Scope::new(None, Some(invalid), None).is_err(), "should reject {invalid}");
            assert!(Scope::new(None, None, Some(invalid)).is_err(), "should reject {invalid}");
        }
        // Year-end rollover with timezone offsets crossing UTC midnight.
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
        let empty_scope = Scope::new(Some("linux"), Some("2026-01-01"), Some("2026-01-01")).unwrap();
        for empty_input in ["", "   \n\t\n"] {
            let report = analyze_scoped(empty_input.as_bytes(), 1, 5, true, true, &empty_scope).unwrap();
            assert_eq!(report["events"], 0);
            assert_eq!(report["counts"], json!({}));
            assert_eq!(report["alerts"], json!([]));
            assert_eq!(report["hourly_utc"], json!({}));
            assert_eq!(report["chains"], json!([]));
            assert_eq!(report["scope"]["input_events"], 0);
            assert_eq!(report["scope"]["platform"], "linux");
        }
        // Platform mismatch filters all events to zero while keeping input_events count.
        let win_only = include_bytes!("../examples/midnight.jsonl");
        let linux_only = Scope::new(Some("linux"), None, None).unwrap();
        let report = analyze_scoped(&win_only[..], 1, 5, true, true, &linux_only).unwrap();
        assert_eq!(report["events"], 0);
        assert_eq!(report["scope"]["input_events"], 3);
        assert_eq!(report["counts"], json!({}));
        assert_eq!(report["hourly_utc"], json!({}));
        assert_eq!(report["chains"], json!([]));
        assert_eq!(report["alerts"], json!([]));

        // Parameter validation still fails on empty input.
        assert!(analyze_scoped(&b""[..], 0, 5, false, false, &Scope::default()).is_err());
        assert!(analyze_scoped(&b""[..], 1, 0, false, false, &Scope::default()).is_err());
        assert!(analyze_scoped(&b""[..], 1, 1441, false, false, &Scope::default()).is_err());
    }
}
