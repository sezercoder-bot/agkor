//! CLI adapter for the offline correlation library.
use agkor::analyze;
use serde_json::Value;
use std::{env, fs::File, io, process::ExitCode};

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
