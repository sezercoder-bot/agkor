//! CLI adapter for the offline correlation library.
use agkor::{analyze_scoped, Scope};
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::{env, fs, io, process::ExitCode};

const USAGE: &str = "Use agkor [--hourly] [--chains] [--platform linux|windows] [--from DATE] [--through DATE] [FILE [THRESHOLD [MINUTES]]]";

enum Action {
    Help,
    Report(Value),
}

fn run() -> Result<Action, String> {
    let mut args: Vec<OsString> = env::args_os().skip(1).collect();
    let (mut hourly, mut chains) = (false, false);
    let (mut platform, mut from, mut through) = (None, None, None);
    while let Some(option) = args.first() {
        let Some(flag) = option.to_str() else {
            break;
        };
        match flag {
            "-h" | "--help" => return Ok(Action::Help),
            "--hourly" if !hourly => hourly = true,
            "--chains" if !chains => chains = true,
            "--platform" | "--from" | "--through" => {
                let target = match flag {
                    "--platform" => &mut platform,
                    "--from" => &mut from,
                    _ => &mut through,
                };
                if target.is_some() || args.len() < 2 {
                    return Err("Repeated option or missing value".into());
                }
                let value = args
                    .remove(1)
                    .into_string()
                    .map_err(|_| "Invalid UTF-8 in option value")?;
                *target = Some(value);
            }
            "--" => {
                args.remove(0);
                break;
            }
            value if value.starts_with('-') && value != "-" => {
                return Err("Invalid or repeated flag".into());
            }
            _ => break,
        }
        args.remove(0);
    }
    let scope = Scope::new(platform.as_deref(), from.as_deref(), through.as_deref())?;
    if args.len() > 3 {
        return Err(USAGE.into());
    }
    let path = args
        .first()
        .map(OsString::as_os_str)
        .unwrap_or_else(|| OsStr::new("events.jsonl"));
    let threshold = args
        .get(1)
        .map_or(Ok(3), |s| {
            s.to_str()
                .ok_or(())
                .and_then(|v| v.parse().map_err(|_| ()))
        })
        .map_err(|_| "Invalid threshold")?;
    let minutes = args
        .get(2)
        .map_or(Ok(5), |s| {
            s.to_str()
                .ok_or(())
                .and_then(|v| v.parse().map_err(|_| ()))
        })
        .map_err(|_| "Invalid minutes")?;
    if path == OsStr::new("-") {
        return analyze_scoped(io::stdin().lock(), threshold, minutes, hourly, chains, &scope)
            .map(Action::Report);
    }
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Expected a regular file".into());
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Expected a regular file".into());
    }
    analyze_scoped(io::BufReader::new(file), threshold, minutes, hourly, chains, &scope)
        .map(Action::Report)
}
fn main() -> ExitCode {
    match run() {
        Ok(Action::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Action::Report(report)) => {
            println!("{report:#}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
