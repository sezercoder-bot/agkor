//! CLI adapter for the offline correlation library.
use agkor::analyze_with_chains;
use serde_json::Value;
use std::{env, fs::File, io, process::ExitCode};

fn run() -> Result<Value, String> {
    let mut args: Vec<_> = env::args().skip(1).collect();
    let (mut hourly, mut chains) = (false, false);
    while let Some(option) = args.first() {
        match option.as_str() {
            "--hourly" if !hourly => hourly = true,
            "--chains" if !chains => chains = true,
            "--" => {
                args.remove(0);
                break;
            }
            value if value.starts_with("--") => return Err("Invalid or repeated flag".into()),
            _ => break,
        }
        args.remove(0);
    }
    if args.len() > 3 {
        return Err("Use agkor [--hourly] [--chains] [FILE [THRESHOLD [MINUTES]]]".into());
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
        return analyze_with_chains(io::stdin().lock(), threshold, minutes, hourly, chains);
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    analyze_with_chains(io::BufReader::new(file), threshold, minutes, hourly, chains)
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
