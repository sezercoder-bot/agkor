//! Multi-format incident report rendering (JSON, Markdown, self-contained HTML, SARIF 2.1.0).
//! Never emits raw account names, host names, source IPs, or local file paths.
use serde_json::{json, Value};
use std::fmt::Write as _;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Markdown,
    Html,
    Sarif,
}

impl ReportFormat {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "html" => Ok(Self::Html),
            "sarif" => Ok(Self::Sarif),
            _ => Err("Expected format json, markdown, html, or sarif".into()),
        }
    }
}

pub fn render_report(report: &Value, format: ReportFormat) -> String {
    match format {
        ReportFormat::Json => format!("{report:#}"),
        ReportFormat::Markdown => render_markdown(report),
        ReportFormat::Html => render_html(report),
        ReportFormat::Sarif => format!("{:#}", build_sarif(report)),
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn rule_meta(reason: &str) -> (&'static str, &'static str, &'static str, &'static str, &'static str) {
    match reason {
        "repeated_failures" => (
            "AGKOR001",
            "RepeatedSignInFailures",
            "Repeated sign-in failures crossed threshold",
            "An account accumulated failed sign-in attempts reaching the configured threshold within the analysis window.",
            "warning",
        ),
        "success_after_failures" => (
            "AGKOR002",
            "SuccessAfterFailures",
            "Successful sign-in followed repeated failures",
            "A successful authentication occurred after repeated failures for the same identity within the analysis window.",
            "error",
        ),
        "group_change" => (
            "AGKOR003",
            "GroupMembershipChange",
            "Privileged or group membership change recorded",
            "A Windows 4732 or Linux group_add event was recorded and should be reviewed for unauthorized privilege changes.",
            "warning",
        ),
        "password_spray" => (
            "AGKOR004",
            "PasswordSprayDetected",
            "Password spraying pattern across multiple accounts",
            "Multiple distinct accounts failed authentication from the same source IP or host within the analysis window.",
            "error",
        ),
        "multi_host_burst" => (
            "AGKOR005",
            "MultiHostOrImpossibleTravelBurst",
            "Rapid multi-host or impossible-travel burst",
            "The same account authenticated across multiple distinct hosts or distinct locations within the analysis window.",
            "error",
        ),
        "off_hours_activity" => (
            "AGKOR006",
            "OffHoursSignInActivity",
            "Off-hours or weekend sign-in activity",
            "A successful authentication occurred outside configured UTC business hours or during a weekend.",
            "note",
        ),
        _ => (
            "AGKOR000",
            "SignInAnomaly",
            "Sign-in anomaly detected",
            "Anomalous sign-in activity detected during offline correlation.",
            "warning",
        ),
    }
}

fn sarif_level(score: u64, default_level: &str) -> &'static str {
    if score >= 60 {
        "error"
    } else if score >= 30 {
        "warning"
    } else if score > 0 {
        "note"
    } else {
        match default_level {
            "error" => "error",
            "note" => "note",
            _ => "warning",
        }
    }
}

fn reason_label(reason: &str) -> &str {
    match reason {
        "repeated_failures" => "Repeated failures",
        "success_after_failures" => "Success after failures",
        "group_change" => "Group change",
        "password_spray" => "Password spray",
        "multi_host_burst" => "Multi-host / impossible-travel burst",
        "off_hours_activity" => "Off-hours / weekend sign-in",
        other => other,
    }
}

fn join_strings(val: Option<&Value>, sep: &str) -> String {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(sep)
        })
        .unwrap_or_default()
}

fn join_u64s(val: Option<&Value>, sep: &str) -> String {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_u64)
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(sep)
        })
        .unwrap_or_default()
}

fn timing_flags(alert: &Value) -> String {
    let off = alert.get("off_hours").and_then(Value::as_bool).unwrap_or(false);
    let wknd = alert.get("weekend").and_then(Value::as_bool).unwrap_or(false);
    match (off, wknd) {
        (true, true) => "off-hours, weekend".into(),
        (true, false) => "off-hours".into(),
        (false, true) => "weekend".into(),
        (false, false) => "business".into(),
    }
}

pub fn build_sarif(report: &Value) -> Value {
    let all_rules: Vec<Value> = [
        ("repeated_failures", vec!["security", "defensive", "MITRE:T1110"]),
        ("success_after_failures", vec!["security", "defensive", "MITRE:T1110", "MITRE:T1078"]),
        ("group_change", vec!["security", "defensive", "MITRE:T1098"]),
        ("password_spray", vec!["security", "defensive", "MITRE:T1110.003"]),
        ("multi_host_burst", vec!["security", "defensive", "MITRE:T1078", "MITRE:T1021"]),
        ("off_hours_activity", vec!["security", "defensive", "MITRE:T1078"]),
    ]
    .into_iter()
    .map(|(reason, tags)| {
        let (id, name, short, full, level) = rule_meta(reason);
        json!({
            "id": id,
            "name": name,
            "shortDescription": { "text": short },
            "fullDescription": { "text": full },
            "defaultConfiguration": { "level": level },
            "properties": { "tags": tags }
        })
    })
    .collect();

    let alerts = report
        .get("alerts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let results: Vec<Value> = alerts
        .iter()
        .map(|alert| {
            let reason = alert.get("reason").and_then(Value::as_str).unwrap_or("unknown");
            let platform = alert.get("platform").and_then(Value::as_str).unwrap_or("unknown");
            let time = alert.get("time").and_then(Value::as_str).unwrap_or("");
            let line = alert.get("line").and_then(Value::as_u64).unwrap_or(1).max(1);
            let score = alert.get("score").and_then(Value::as_u64).unwrap_or(0);
            let severity = alert.get("severity").and_then(Value::as_str).unwrap_or("medium");
            let off_hours = alert.get("off_hours").and_then(Value::as_bool).unwrap_or(false);
            let weekend = alert.get("weekend").and_then(Value::as_bool).unwrap_or(false);
            let mitre = alert.get("mitre").cloned().unwrap_or_else(|| json!([]));
            let mitre_text = join_strings(alert.get("mitre"), ", ");
            let (rule_id, _, _, _, default_level) = rule_meta(reason);
            let level = sarif_level(score, default_level);
            let msg = if mitre_text.is_empty() {
                format!(
                    "{} {} on line {} at {} (risk {}/100)",
                    platform,
                    reason_label(reason),
                    line,
                    time,
                    score
                )
            } else {
                format!(
                    "{} {} on line {} at {} (risk {}/100, MITRE: {})",
                    platform,
                    reason_label(reason),
                    line,
                    time,
                    score,
                    mitre_text
                )
            };
            json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "events.jsonl" },
                        "region": { "startLine": line }
                    }
                }],
                "properties": {
                    "time": time,
                    "platform": platform,
                    "reason": reason,
                    "riskScore": score,
                    "severity": severity,
                    "mitre": mitre,
                    "offHours": off_hours,
                    "weekend": weekend
                }
            })
        })
        .collect();

    let overall_score = report
        .pointer("/risk/overall_score")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let risk_level = report
        .pointer("/risk/level")
        .and_then(Value::as_str)
        .unwrap_or("none");

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AGKOR",
                    "semanticVersion": VERSION,
                    "informationUri": "https://github.com/sezercoder-bot/agkor",
                    "rules": all_rules
                }
            },
            "results": results,
            "properties": {
                "overallRiskScore": overall_score,
                "riskLevel": risk_level,
                "events": report.get("events").cloned().unwrap_or_else(|| json!(0)),
                "counts": report.get("counts").cloned().unwrap_or_else(|| json!({})),
                "mitre": report.get("mitre").cloned().unwrap_or_else(|| json!([])),
                "risk": report.get("risk").cloned().unwrap_or_else(|| json!({}))
            }
        }]
    })
}

pub fn render_markdown(report: &Value) -> String {
    let mut out = String::new();
    let events = report.get("events").and_then(Value::as_u64).unwrap_or(0);
    let counts = report.get("counts");
    let failures = counts.and_then(|c| c.get("failure")).and_then(Value::as_u64).unwrap_or(0);
    let successes = counts.and_then(|c| c.get("success")).and_then(Value::as_u64).unwrap_or(0);
    let groups = counts.and_then(|c| c.get("group_change")).and_then(Value::as_u64).unwrap_or(0);
    let alerts = report.get("alerts").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let overall_score = report.pointer("/risk/overall_score").and_then(Value::as_u64).unwrap_or(0);
    let risk_level = report.pointer("/risk/level").and_then(Value::as_str).unwrap_or("none");
    let off_hours = report.pointer("/risk/anomalies/off_hours_events").and_then(Value::as_u64).unwrap_or(0);
    let weekend = report.pointer("/risk/anomalies/weekend_events").and_then(Value::as_u64).unwrap_or(0);
    let sprays = report.pointer("/risk/anomalies/password_sprays").and_then(Value::as_u64).unwrap_or(0);
    let bursts = report.pointer("/risk/anomalies/multi_host_bursts").and_then(Value::as_u64).unwrap_or(0);
    let risk_chains = report.pointer("/risk/chains").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let risk_accounts = report.pointer("/risk/accounts").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let risk_sources = report.pointer("/risk/sources").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let mitre = report.get("mitre").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    let _ = writeln!(out, "# AĞKOR Incident Report (v{VERSION})\n");
    let _ = writeln!(out, "## Executive Summary\n");
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Overall Risk | **{overall_score}/100** (`{risk_level}`) |");
    let _ = writeln!(out, "| Events Analyzed | {events} |");
    let _ = writeln!(out, "| Failed Sign-ins | {failures} |");
    let _ = writeln!(out, "| Successful Sign-ins | {successes} |");
    let _ = writeln!(out, "| Group Changes | {groups} |");
    let _ = writeln!(out, "| Total Alerts | {} |", alerts.len());
    let _ = writeln!(out, "| Correlated Chains | {} |", risk_chains.len());
    let _ = writeln!(out, "| Password Sprays | {sprays} |");
    let _ = writeln!(out, "| Multi-Host / Travel Bursts | {bursts} |");
    let _ = writeln!(out, "| Off-Hours / Weekend Events | {off_hours} / {weekend} |");
    if let Some(scope) = report.get("scope").and_then(Value::as_object) {
        let plat = scope.get("platform").and_then(Value::as_str).unwrap_or("all");
        let from = scope.get("from").and_then(Value::as_str).unwrap_or("*");
        let through = scope.get("through").and_then(Value::as_str).unwrap_or("*");
        let input_events = scope.get("input_events").and_then(Value::as_u64).unwrap_or(events);
        let _ = writeln!(out, "| Scope | platform=`{plat}`, dates=`{from}..{through}` ({events}/{input_events} events) |");
    }
    out.push('\n');

    if !mitre.is_empty() {
        let _ = writeln!(out, "## MITRE ATT&CK Coverage\n");
        let _ = writeln!(out, "| Technique | Name | Tactic | Matches | Source Lines |");
        let _ = writeln!(out, "| --- | --- | --- | ---: | --- |");
        for tech in mitre {
            let id = tech.get("id").and_then(Value::as_str).unwrap_or("");
            let name = tech.get("name").and_then(Value::as_str).unwrap_or("");
            let tactic = tech.get("tactic").and_then(Value::as_str).unwrap_or("");
            let count = tech.get("count").and_then(Value::as_u64).unwrap_or(0);
            let lines = join_u64s(tech.get("lines"), ", ");
            let _ = writeln!(out, "| `{id}` | {name} | {tactic} | {count} | {lines} |");
        }
        out.push('\n');
    }

    if !risk_chains.is_empty() {
        let _ = writeln!(out, "## Chain Risk Assessment\n");
        let _ = writeln!(out, "| Chain | Score | Level | Lines (Fail → Login → Group) | Factors | MITRE |");
        let _ = writeln!(out, "| --- | ---: | --- | --- | --- | --- |");
        for ch in risk_chains {
            let cid = ch.get("chain_id").and_then(Value::as_u64).unwrap_or(0);
            let score = ch.get("score").and_then(Value::as_u64).unwrap_or(0);
            let level = ch.get("level").and_then(Value::as_str).unwrap_or("none");
            let fl = ch.get("failure_line").and_then(Value::as_u64).unwrap_or(0);
            let sl = ch.get("success_line").and_then(Value::as_u64).unwrap_or(0);
            let line_path = match ch.get("group_line").and_then(Value::as_u64) {
                Some(gl) => format!("{fl} → {sl} → {gl}"),
                None => format!("{fl} → {sl}"),
            };
            let factors = join_strings(ch.get("factors"), ", ");
            let tech = join_strings(ch.get("mitre"), ", ");
            let _ = writeln!(out, "| #{cid} | {score}/100 | `{level}` | {line_path} | {factors} | {tech} |");
        }
        out.push('\n');
    }

    if !risk_accounts.is_empty() || !risk_sources.is_empty() {
        let _ = writeln!(out, "## Anonymized Entity Risk Breakdown\n");
        if !risk_accounts.is_empty() {
            let _ = writeln!(out, "### Accounts (Anonymized)\n");
            let _ = writeln!(out, "| Ref | Score | Level | Alerts | Off-Hours | Weekend | Lines | MITRE |");
            let _ = writeln!(out, "| --- | ---: | --- | ---: | ---: | ---: | --- | --- |");
            for item in risk_accounts {
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                let score = item.get("score").and_then(Value::as_u64).unwrap_or(0);
                let level = item.get("level").and_then(Value::as_str).unwrap_or("none");
                let al = item.get("alerts").and_then(Value::as_u64).unwrap_or(0);
                let oh = item.get("off_hours_events").and_then(Value::as_u64).unwrap_or(0);
                let wk = item.get("weekend_events").and_then(Value::as_u64).unwrap_or(0);
                let lines = join_u64s(item.get("lines"), ", ");
                let tech = join_strings(item.get("mitre"), ", ");
                let _ = writeln!(out, "| `{id}` | {score}/100 | `{level}` | {al} | {oh} | {wk} | {lines} | {tech} |");
            }
            out.push('\n');
        }
        if !risk_sources.is_empty() {
            let _ = writeln!(out, "### Sources (Anonymized)\n");
            let _ = writeln!(out, "| Ref | Kind | Score | Level | Targets | Alerts | Lines | MITRE |");
            let _ = writeln!(out, "| --- | --- | ---: | --- | ---: | ---: | --- | --- |");
            for item in risk_sources {
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
                let score = item.get("score").and_then(Value::as_u64).unwrap_or(0);
                let level = item.get("level").and_then(Value::as_str).unwrap_or("none");
                let targets = item.get("distinct_targets").and_then(Value::as_u64).unwrap_or(0);
                let al = item.get("alerts").and_then(Value::as_u64).unwrap_or(0);
                let lines = join_u64s(item.get("lines"), ", ");
                let tech = join_strings(item.get("mitre"), ", ");
                let _ = writeln!(out, "| `{id}` | `{kind}` | {score}/100 | `{level}` | {targets} | {al} | {lines} | {tech} |");
            }
            out.push('\n');
        }
    }

    let _ = writeln!(out, "## Alerts\n");
    if alerts.is_empty() {
        let _ = writeln!(out, "_No alerts triggered within the selected scope._\n");
    } else {
        let _ = writeln!(out, "| Time (UTC) | Platform | Reason | Score | Severity | MITRE | Timing | Line |");
        let _ = writeln!(out, "| --- | --- | --- | ---: | --- | --- | --- | ---: |");
        for alert in alerts {
            let time = alert.get("time").and_then(Value::as_str).unwrap_or("");
            let platform = alert.get("platform").and_then(Value::as_str).unwrap_or("");
            let reason = alert.get("reason").and_then(Value::as_str).unwrap_or("");
            let score = alert.get("score").and_then(Value::as_u64).unwrap_or(0);
            let sev = alert.get("severity").and_then(Value::as_str).unwrap_or("medium");
            let tech = join_strings(alert.get("mitre"), ", ");
            let timing = timing_flags(alert);
            let line = alert.get("line").and_then(Value::as_u64).unwrap_or(0);
            let _ = writeln!(out, "| `{time}` | {platform} | {} | {score} | `{sev}` | {tech} | {timing} | {line} |", reason_label(reason));
        }
        out.push('\n');
    }

    if let Some(hours) = report.get("hourly_utc").and_then(Value::as_object) {
        if !hours.is_empty() {
            let _ = writeln!(out, "## Hourly UTC Distribution\n");
            let _ = writeln!(out, "| Hour (UTC) | Success | Failure | Group Change |");
            let _ = writeln!(out, "| --- | ---: | ---: | ---: |");
            for (bucket, counts) in hours {
                let s = counts.get("success").and_then(Value::as_u64).unwrap_or(0);
                let f = counts.get("failure").and_then(Value::as_u64).unwrap_or(0);
                let g = counts.get("group_change").and_then(Value::as_u64).unwrap_or(0);
                let _ = writeln!(out, "| `{bucket}` | {s} | {f} | {g} |");
            }
            out.push('\n');
        }
    }

    let _ = writeln!(
        out,
        "---\n_Defensive offline correlation report generated by AĞKOR v{VERSION}. Findings are investigation leads and do not prove intent. Account names, host names, source IPs, and file paths remain strictly out of this report._"
    );
    out
}

fn badge_class(level: &str) -> &'static str {
    match level {
        "critical" => "badge-critical",
        "high" => "badge-high",
        "medium" => "badge-medium",
        "low" => "badge-low",
        _ => "badge-none",
    }
}

pub fn render_html(report: &Value) -> String {
    let events = report.get("events").and_then(Value::as_u64).unwrap_or(0);
    let counts = report.get("counts");
    let failures = counts.and_then(|c| c.get("failure")).and_then(Value::as_u64).unwrap_or(0);
    let successes = counts.and_then(|c| c.get("success")).and_then(Value::as_u64).unwrap_or(0);
    let groups = counts.and_then(|c| c.get("group_change")).and_then(Value::as_u64).unwrap_or(0);
    let alerts = report.get("alerts").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let overall_score = report.pointer("/risk/overall_score").and_then(Value::as_u64).unwrap_or(0);
    let risk_level = report.pointer("/risk/level").and_then(Value::as_str).unwrap_or("none");
    let off_hours = report.pointer("/risk/anomalies/off_hours_events").and_then(Value::as_u64).unwrap_or(0);
    let weekend = report.pointer("/risk/anomalies/weekend_events").and_then(Value::as_u64).unwrap_or(0);
    let sprays = report.pointer("/risk/anomalies/password_sprays").and_then(Value::as_u64).unwrap_or(0);
    let bursts = report.pointer("/risk/anomalies/multi_host_bursts").and_then(Value::as_u64).unwrap_or(0);
    let risk_chains = report.pointer("/risk/chains").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let risk_accounts = report.pointer("/risk/accounts").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let risk_sources = report.pointer("/risk/sources").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let mitre = report.get("mitre").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    let mut html = String::with_capacity(8192);
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AĞKOR v{ver} Executive Incident Report</title>
<style>
:root{{--bg:#0f1218;--panel:#181e29;--panel2:#202736;--border:#2c3547;--text:#e6ebf3;--muted:#9aa6b8;--gold:#f1c77e;--mint:#79ddc5;--coral:#ff9994;--crit:#ff5c5c}}
*{{box-sizing:border-box}}
body{{margin:0;padding:28px;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI","DejaVu Sans",sans-serif}}
.wrap{{max-width:1120px;margin:0 auto}}
header{{display:flex;align-items:center;justify-content:space-between;gap:16px;padding-bottom:18px;border-bottom:1px solid var(--border);margin-bottom:22px;flex-wrap:wrap}}
.brand{{display:flex;align-items:center;gap:12px}}
.logo{{width:42px;height:42px;border-radius:10px;background:var(--gold);color:#13161c;font:700 21px/42px sans-serif;text-align:center}}
h1{{margin:0;font-size:22px;letter-spacing:.5px}}
.sub{{color:var(--muted);font-size:13px}}
h2{{margin:26px 0 12px;font-size:16px;color:var(--gold);letter-spacing:.3px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px 16px}}
.card .k{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px}}
.card .v{{font-size:26px;font-weight:700;margin-top:4px}}
.meter{{height:8px;background:var(--panel2);border-radius:4px;overflow:hidden;margin-top:8px}}
.meter>span{{display:block;height:100%;border-radius:4px}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.4px}}
.badge-critical{{background:rgba(255,92,92,.2);color:#ff8a8a;border:1px solid rgba(255,92,92,.45)}}
.badge-high{{background:rgba(255,153,148,.18);color:#ffaaa5;border:1px solid rgba(255,153,148,.4)}}
.badge-medium{{background:rgba(241,199,126,.18);color:#f4d08c;border:1px solid rgba(241,199,126,.4)}}
.badge-low{{background:rgba(121,221,197,.16);color:#8ce5cf;border:1px solid rgba(121,221,197,.35)}}
.badge-none{{background:rgba(154,166,184,.16);color:#b0bccd;border:1px solid rgba(154,166,184,.3)}}
.tag{{display:inline-block;padding:2px 7px;margin:1px 3px 1px 0;border-radius:6px;background:var(--panel2);border:1px solid var(--border);color:#cfd8e6;font:12px/1.3 monospace}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden;margin-bottom:16px}}
th,td{{padding:9px 11px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}}
th{{background:var(--panel2);color:#b6c2d3;font-size:12px;text-transform:uppercase;letter-spacing:.4px}}
tr:last-child td{{border-bottom:none}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}
.bar-wrap{{display:flex;align-items:center;gap:8px}}
.bar{{flex:1;height:7px;background:var(--panel2);border-radius:4px;overflow:hidden;min-width:60px}}
.bar>span{{display:block;height:100%;background:var(--gold)}}
.meta-row{{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:13px;margin:12px 0}}
footer{{margin-top:28px;padding-top:14px;border-top:1px solid var(--border);color:var(--muted);font-size:12px}}
@media print{{body{{background:#fff;color:#111}} .card,table{{background:#fff;border-color:#ccc}} th{{background:#f3f5f8;color:#222}} h2{{color:#333}}}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="brand">
    <div class="logo">A</div>
    <div>
      <h1>AĞKOR Executive Incident Report</h1>
      <div class="sub">Offline defensive sign-in correlation · v{ver} · Privacy-preserving (no raw identities)</div>
    </div>
  </div>
  <div><span class="badge {lvl_cls}">Risk {score}/100 · {lvl}</span></div>
</header>
"#,
        ver = escape_html(VERSION),
        lvl_cls = badge_class(risk_level),
        score = overall_score,
        lvl = escape_html(risk_level),
    );

    let bar_color = match risk_level {
        "critical" => "#ff5c5c",
        "high" => "#ff9994",
        "medium" => "#f1c77e",
        "low" => "#79ddc5",
        _ => "#9aa6b8",
    };

    let _ = write!(
        html,
        r#"<div class="cards">
  <div class="card"><div class="k">Overall Risk</div><div class="v" style="color:{bar_color}">{overall_score}/100</div><div class="meter"><span style="width:{overall_score}%;background:{bar_color}"></span></div></div>
  <div class="card"><div class="k">Events</div><div class="v">{events}</div></div>
  <div class="card"><div class="k">Failures</div><div class="v" style="color:#ffab98">{failures}</div></div>
  <div class="card"><div class="k">Successes</div><div class="v" style="color:#79ddc5">{successes}</div></div>
  <div class="card"><div class="k">Group Changes</div><div class="v">{groups}</div></div>
  <div class="card"><div class="k">Alerts / Chains</div><div class="v" style="color:#f1c77e">{alerts_len} / {chains_len}</div></div>
</div>
<div class="meta-row">
  <span>Password sprays: <strong>{sprays}</strong></span>
  <span>Multi-host / travel bursts: <strong>{bursts}</strong></span>
  <span>Off-hours events: <strong>{off_hours}</strong></span>
  <span>Weekend events: <strong>{weekend}</strong></span>
</div>
"#,
        alerts_len = alerts.len(),
        chains_len = risk_chains.len(),
    );

    if !mitre.is_empty() {
        html.push_str("<h2>MITRE ATT&amp;CK Techniques</h2>\n<table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th class=\"num\">Matches</th><th>Source Lines</th></tr></thead><tbody>\n");
        for tech in mitre {
            let id = escape_html(tech.get("id").and_then(Value::as_str).unwrap_or(""));
            let name = escape_html(tech.get("name").and_then(Value::as_str).unwrap_or(""));
            let tactic = escape_html(tech.get("tactic").and_then(Value::as_str).unwrap_or(""));
            let count = tech.get("count").and_then(Value::as_u64).unwrap_or(0);
            let lines = escape_html(&join_u64s(tech.get("lines"), ", "));
            let _ = writeln!(html, "<tr><td><span class=\"tag\">{id}</span></td><td>{name}</td><td>{tactic}</td><td class=\"num\">{count}</td><td>{lines}</td></tr>");
        }
        html.push_str("</tbody></table>\n");
    }

    if !risk_chains.is_empty() {
        html.push_str("<h2>Correlated Chains</h2>\n<table><thead><tr><th>Chain</th><th>Score</th><th>Severity</th><th>Source Lines</th><th>Factors</th><th>MITRE</th></tr></thead><tbody>\n");
        for ch in risk_chains {
            let cid = ch.get("chain_id").and_then(Value::as_u64).unwrap_or(0);
            let score = ch.get("score").and_then(Value::as_u64).unwrap_or(0);
            let level = ch.get("level").and_then(Value::as_str).unwrap_or("none");
            let fl = ch.get("failure_line").and_then(Value::as_u64).unwrap_or(0);
            let sl = ch.get("success_line").and_then(Value::as_u64).unwrap_or(0);
            let path = match ch.get("group_line").and_then(Value::as_u64) {
                Some(gl) => format!("{fl} &rarr; {sl} &rarr; {gl}"),
                None => format!("{fl} &rarr; {sl}"),
            };
            let factors = escape_html(&join_strings(ch.get("factors"), ", "));
            let tags = render_html_tags(ch.get("mitre"));
            let _ = writeln!(
                html,
                "<tr><td>#{cid}</td><td><div class=\"bar-wrap\"><div class=\"bar\"><span style=\"width:{score}%\"></span></div><strong>{score}</strong></div></td><td><span class=\"badge {cls}\">{lvl}</span></td><td>{path}</td><td>{factors}</td><td>{tags}</td></tr>",
                cls = badge_class(level),
                lvl = escape_html(level),
            );
        }
        html.push_str("</tbody></table>\n");
    }

    if !risk_accounts.is_empty() {
        html.push_str("<h2>Anonymized Account Risk</h2>\n<table><thead><tr><th>Ref</th><th>Score</th><th>Severity</th><th class=\"num\">Alerts</th><th class=\"num\">Off-Hours</th><th class=\"num\">Weekend</th><th>Lines</th><th>MITRE</th></tr></thead><tbody>\n");
        for item in risk_accounts {
            let id = escape_html(item.get("id").and_then(Value::as_str).unwrap_or(""));
            let score = item.get("score").and_then(Value::as_u64).unwrap_or(0);
            let level = item.get("level").and_then(Value::as_str).unwrap_or("none");
            let al = item.get("alerts").and_then(Value::as_u64).unwrap_or(0);
            let oh = item.get("off_hours_events").and_then(Value::as_u64).unwrap_or(0);
            let wk = item.get("weekend_events").and_then(Value::as_u64).unwrap_or(0);
            let lines = escape_html(&join_u64s(item.get("lines"), ", "));
            let tags = render_html_tags(item.get("mitre"));
            let _ = writeln!(
                html,
                "<tr><td><span class=\"tag\">{id}</span></td><td><div class=\"bar-wrap\"><div class=\"bar\"><span style=\"width:{score}%\"></span></div><strong>{score}</strong></div></td><td><span class=\"badge {cls}\">{lvl}</span></td><td class=\"num\">{al}</td><td class=\"num\">{oh}</td><td class=\"num\">{wk}</td><td>{lines}</td><td>{tags}</td></tr>",
                cls = badge_class(level),
                lvl = escape_html(level),
            );
        }
        html.push_str("</tbody></table>\n");
    }

    if !risk_sources.is_empty() {
        html.push_str("<h2>Anonymized Source Risk</h2>\n<table><thead><tr><th>Ref</th><th>Kind</th><th>Score</th><th>Severity</th><th class=\"num\">Targets</th><th class=\"num\">Alerts</th><th>Lines</th><th>MITRE</th></tr></thead><tbody>\n");
        for item in risk_sources {
            let id = escape_html(item.get("id").and_then(Value::as_str).unwrap_or(""));
            let kind = escape_html(item.get("kind").and_then(Value::as_str).unwrap_or(""));
            let score = item.get("score").and_then(Value::as_u64).unwrap_or(0);
            let level = item.get("level").and_then(Value::as_str).unwrap_or("none");
            let targets = item.get("distinct_targets").and_then(Value::as_u64).unwrap_or(0);
            let al = item.get("alerts").and_then(Value::as_u64).unwrap_or(0);
            let lines = escape_html(&join_u64s(item.get("lines"), ", "));
            let tags = render_html_tags(item.get("mitre"));
            let _ = writeln!(
                html,
                "<tr><td><span class=\"tag\">{id}</span></td><td>{kind}</td><td><div class=\"bar-wrap\"><div class=\"bar\"><span style=\"width:{score}%\"></span></div><strong>{score}</strong></div></td><td><span class=\"badge {cls}\">{lvl}</span></td><td class=\"num\">{targets}</td><td class=\"num\">{al}</td><td>{lines}</td><td>{tags}</td></tr>",
                cls = badge_class(level),
                lvl = escape_html(level),
            );
        }
        html.push_str("</tbody></table>\n");
    }

    html.push_str("<h2>Alerts</h2>\n");
    if alerts.is_empty() {
        html.push_str("<p class=\"sub\">No alerts triggered within the selected scope.</p>\n");
    } else {
        html.push_str("<table><thead><tr><th>Time (UTC)</th><th>Platform</th><th>Finding</th><th class=\"num\">Score</th><th>Severity</th><th>MITRE</th><th>Timing</th><th class=\"num\">Line</th></tr></thead><tbody>\n");
        for alert in alerts {
            let time = escape_html(alert.get("time").and_then(Value::as_str).unwrap_or(""));
            let platform = escape_html(alert.get("platform").and_then(Value::as_str).unwrap_or(""));
            let reason = alert.get("reason").and_then(Value::as_str).unwrap_or("");
            let score = alert.get("score").and_then(Value::as_u64).unwrap_or(0);
            let sev = alert.get("severity").and_then(Value::as_str).unwrap_or("medium");
            let tags = render_html_tags(alert.get("mitre"));
            let timing = escape_html(&timing_flags(alert));
            let line = alert.get("line").and_then(Value::as_u64).unwrap_or(0);
            let _ = writeln!(
                html,
                "<tr><td><code>{time}</code></td><td>{platform}</td><td>{label}</td><td class=\"num\">{score}</td><td><span class=\"badge {cls}\">{sev_h}</span></td><td>{tags}</td><td>{timing}</td><td class=\"num\">{line}</td></tr>",
                label = escape_html(reason_label(reason)),
                cls = badge_class(sev),
                sev_h = escape_html(sev),
            );
        }
        html.push_str("</tbody></table>\n");
    }

    if let Some(hours) = report.get("hourly_utc").and_then(Value::as_object) {
        if !hours.is_empty() {
            let max_total = hours
                .values()
                .map(|c| {
                    c.get("success").and_then(Value::as_u64).unwrap_or(0)
                        + c.get("failure").and_then(Value::as_u64).unwrap_or(0)
                        + c.get("group_change").and_then(Value::as_u64).unwrap_or(0)
                })
                .max()
                .unwrap_or(1)
                .max(1);
            html.push_str("<h2>Hourly UTC Activity</h2>\n<table><thead><tr><th>Hour (UTC)</th><th>Volume</th><th class=\"num\">Success</th><th class=\"num\">Failure</th><th class=\"num\">Group</th></tr></thead><tbody>\n");
            for (bucket, counts) in hours {
                let s = counts.get("success").and_then(Value::as_u64).unwrap_or(0);
                let f = counts.get("failure").and_then(Value::as_u64).unwrap_or(0);
                let g = counts.get("group_change").and_then(Value::as_u64).unwrap_or(0);
                let tot = s + f + g;
                let pct = (tot * 100) / max_total;
                let _ = writeln!(
                    html,
                    "<tr><td><code>{b}</code></td><td><div class=\"bar-wrap\"><div class=\"bar\"><span style=\"width:{pct}%\"></span></div><span>{tot}</span></div></td><td class=\"num\">{s}</td><td class=\"num\">{f}</td><td class=\"num\">{g}</td></tr>",
                    b = escape_html(bucket),
                );
            }
            html.push_str("</tbody></table>\n");
        }
    }

    let _ = write!(
        html,
        r#"<footer>Defensive offline correlation report generated by AĞKOR v{ver}. Findings are investigation leads and do not prove intent. Account names, host names, source IPs, and file paths are omitted by design.</footer>
</div>
</body>
</html>
"#,
        ver = escape_html(VERSION),
    );
    html
}

fn render_html_tags(val: Option<&Value>) -> String {
    let Some(arr) = val.and_then(Value::as_array) else {
        return String::new();
    };
    let mut out = String::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            let _ = write!(out, "<span class=\"tag\">{}</span>", escape_html(s));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping_prevents_injection() {
        let escaped = escape_html("<script>\"alert\" & 'xss'</script>");
        assert_eq!(escaped, "&lt;script&gt;&quot;alert&quot; &amp; &#39;xss&#39;&lt;/script&gt;");
    }

    #[test]
    fn sarif_schema_has_required_fields() {
        let report = json!({
            "events": 2,
            "counts": {"failure": 1, "success": 1},
            "alerts": [{
                "time": "2026-01-01T10:00:00+00:00",
                "line": 2,
                "platform": "windows",
                "reason": "password_spray",
                "score": 70,
                "severity": "high",
                "mitre": ["T1110.003"],
                "off_hours": false,
                "weekend": false
            }],
            "risk": {
                "overall_score": 70,
                "level": "high",
                "chains": [],
                "accounts": [],
                "sources": [],
                "anomalies": {"off_hours_events": 0, "weekend_events": 0, "password_sprays": 1, "multi_host_bursts": 0}
            },
            "mitre": [{"id": "T1110.003", "name": "Password Spraying", "tactic": "Credential Access", "count": 1, "lines": [2]}]
        });
        let sarif = build_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "AGKOR");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "AGKOR004");
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            2
        );
    }
}
