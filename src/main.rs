//! CLI adapter for the offline correlation library.
use agkor::report::{render_report, ReportFormat, VERSION};
use agkor::{analyze_with_options, parse_work_hours, AnalysisOptions, Scope};
use std::ffi::{OsStr, OsString};
use std::{env, fs, io, process::ExitCode};

const USAGE: &str = "Use agkor [--hourly] [--chains] [--detect] [--format json|markdown|html|sarif] [--spray-threshold N] [--multi-host-threshold N] [--work-hours HH-HH] [--platform linux|windows] [--from DATE] [--through DATE] [FILE [THRESHOLD [MINUTES]]]";

enum Action {
    Help,
    Version,
    Output(String),
}

fn take_value(args: &mut Vec<OsString>) -> Result<String, String> {
    if args.len() < 2 {
        return Err("Repeated option or missing value".into());
    }
    args.remove(1)
        .into_string()
        .map_err(|_| "Invalid UTF-8 in option value".into())
}

fn run() -> Result<Action, String> {
    let mut args: Vec<OsString> = env::args_os().skip(1).collect();
    let (mut hourly, mut chains, mut detect) = (false, false, false);
    let (mut platform, mut from, mut through) = (None, None, None);
    let mut format: Option<ReportFormat> = None;
    let mut spray_threshold: Option<usize> = None;
    let mut multi_host_threshold: Option<usize> = None;
    let mut work_hours: Option<(u32, u32)> = None;

    while let Some(option) = args.first() {
        let Some(flag) = option.to_str() else {
            break;
        };
        match flag {
            "-h" | "--help" => return Ok(Action::Help),
            "--version" => return Ok(Action::Version),
            "--hourly" if !hourly => hourly = true,
            "--chains" if !chains => chains = true,
            "--detect" if !detect => detect = true,
            "--platform" | "--from" | "--through" => {
                let target = match flag {
                    "--platform" => &mut platform,
                    "--from" => &mut from,
                    _ => &mut through,
                };
                if target.is_some() {
                    return Err("Repeated option or missing value".into());
                }
                *target = Some(take_value(&mut args)?);
            }
            "--format" => {
                if format.is_some() {
                    return Err("Repeated option or missing value".into());
                }
                let raw = take_value(&mut args)?;
                format = Some(ReportFormat::parse(&raw)?);
            }
            "--spray-threshold" => {
                if spray_threshold.is_some() {
                    return Err("Repeated option or missing value".into());
                }
                let raw = take_value(&mut args)?;
                let parsed: usize = raw.parse().map_err(|_| "Invalid spray threshold")?;
                spray_threshold = Some(parsed);
            }
            "--multi-host-threshold" => {
                if multi_host_threshold.is_some() {
                    return Err("Repeated option or missing value".into());
                }
                let raw = take_value(&mut args)?;
                let parsed: usize = raw.parse().map_err(|_| "Invalid multi-host threshold")?;
                multi_host_threshold = Some(parsed);
            }
            "--work-hours" => {
                if work_hours.is_some() {
                    return Err("Repeated option or missing value".into());
                }
                let raw = take_value(&mut args)?;
                work_hours = Some(parse_work_hours(&raw)?);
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

    let report_format = format.unwrap_or(ReportFormat::Json);
    let enable_detect = detect
        || spray_threshold.is_some()
        || multi_host_threshold.is_some()
        || work_hours.is_some()
        || report_format != ReportFormat::Json;
    let (work_start_hour, work_end_hour) = work_hours.unwrap_or((8, 18));

    let options = AnalysisOptions {
        threshold,
        minutes,
        hourly,
        chains,
        scope,
        detect: enable_detect,
        spray_threshold: spray_threshold.unwrap_or(3),
        multi_host_threshold: multi_host_threshold.unwrap_or(3),
        work_start_hour,
        work_end_hour,
    };

    let report = if path == OsStr::new("-") {
        analyze_with_options(io::stdin().lock(), &options)?
    } else {
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("Expected a regular file".into());
        }
        let file = fs::File::open(path).map_err(|e| e.to_string())?;
        if !file.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("Expected a regular file".into());
        }
        analyze_with_options(io::BufReader::new(file), &options)?
    };
    Ok(Action::Output(render_report(&report, report_format)))
}

fn main() -> ExitCode {
    match run() {
        Ok(Action::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Action::Version) => {
            println!("agkor {VERSION}");
            ExitCode::SUCCESS
        }
        Ok(Action::Output(text)) => {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
