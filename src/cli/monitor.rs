//! `wraith protect` — real-time protection.

use std::io::BufRead;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::core::config::ProtectionMode;
use crate::core::json::Json;
use crate::core::text;
use crate::core::time;
use crate::realtime::{Event, Realtime};

use super::args::Args;
use super::{CmdResult, Cli, Fail, EXIT_OK};

const FLAGS: &[&str] = &["forever"];
const OPTIONS: &[&str] = &["duration", "interval", "mode"];

pub fn run(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(FLAGS, OPTIONS).map_err(Fail::Usage)?;
    let mut cfg = cli.config();
    if let Some(m) = args.value("mode") {
        cfg.protection_mode = ProtectionMode::parse(m)
            .ok_or_else(|| Fail::usage(format!("unknown protection mode '{}' (monitor, quarantine or aggressive)", m)))?;
    }
    let duration = args.parse_value::<f64>("duration").map_err(Fail::Usage)?;
    let interval = args
        .parse_value::<f64>("interval")
        .map_err(Fail::Usage)?
        .unwrap_or(1.0)
        .clamp(0.05, 60.0);
    let forever = args.has("forever");

    let engine = cli.ctx.engine(&cfg);
    let rt = Realtime::with_data_dir(engine, cfg.clone(), &cli.ctx.data_dir, None);
    rt.set_protection_mode(cfg.protection_mode);
    rt.start().map_err(Fail::error)?;

    if !cli.json && !cli.quiet {
        let style = cli.style;
        cli.say(&format!("{} {} — real-time protection", style.bold(crate::PRODUCT), crate::VERSION));
        cli.say(&format!("Mode: {}", style.cyan(cfg.protection_mode.as_str())));
        if !cfg.watch_paths.is_empty() {
            cli.say(&format!("Watching: {}", cfg.watch_paths.join(", ")));
        }
        if duration.is_none() && !forever {
            cli.say("Press q then Enter to stop.");
        }
    }

    let started = time::now_unix();
    let stop = Arc::new(AtomicBool::new(false));
    if duration.is_none() && !forever {
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                match line {
                    Ok(l) => {
                        let l = l.trim().to_ascii_lowercase();
                        if l == "q" || l == "quit" || l == "exit" {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            // "q", end of input and a read error all mean "stop".
            flag.store(true, Ordering::Relaxed);
        });
    }

    let mut seq = 0u64;
    loop {
        for e in rt.events_since(seq) {
            seq = e.seq;
            print_event(cli, &e);
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(d) = duration {
            if (time::now_unix().saturating_sub(started) as f64) >= d {
                break;
            }
        }
        std::thread::sleep(Duration::from_secs_f64(interval));
    }
    rt.stop();
    for e in rt.events_since(seq) {
        print_event(cli, &e);
    }

    let stats = rt.stats();
    if cli.json {
        let mut j = stats.to_json();
        j.set("type", Json::str("stats"));
        let _ = writeln!(cli.out, "{}", j.to_string());
    } else if !cli.quiet {
        let style = cli.style;
        cli.say("");
        cli.say(&format!(
            "Stopped after {}.",
            time::format_duration(time::now_unix().saturating_sub(started) * 1000)
        ));
        cli.say(&format!(
            "  files scanned {} ({})   processes checked {}   connections seen {}",
            stats.files_scanned,
            text::format_bytes(stats.bytes_scanned),
            stats.processes_checked,
            stats.connections_seen
        ));
        let detections = if stats.detections > 0 { style.yellow(&stats.detections.to_string()) } else { stats.detections.to_string() };
        cli.say(&format!(
            "  detections {}   quarantined {}   terminated {}   blocked {}   errors {}",
            detections, stats.quarantined, stats.terminated, stats.blocked, stats.errors
        ));
    }
    Ok(EXIT_OK)
}

fn print_event(cli: &mut Cli, e: &Event) {
    if cli.json {
        let mut j = e.to_json();
        j.set("type", Json::str("event"));
        let _ = writeln!(cli.out, "{}", j.to_string());
        return;
    }
    let style = cli.style;
    let pid = e.pid.map(|p| format!("  pid {}", p)).unwrap_or_default();
    let action = match e.action.as_str() {
        "alerted" => style.yellow(&e.action),
        "quarantined" | "terminated" | "blocked" => style.red(&e.action),
        _ => style.dim(&e.action),
    };
    cli.say(&format!(
        "[{}] {:<8} {:<10} {}{}  {}",
        time::format_time(e.time),
        style.severity(e.severity),
        e.kind.as_str(),
        style.bold(&e.title),
        pid,
        action
    ));
    if !e.path.is_empty() {
        cli.say(&format!("      {}", e.path));
    }
    if !e.detail.is_empty() {
        cli.say(&format!("      {}", style.dim(&e.detail)));
    }
    if !e.findings.is_empty() {
        cli.say(&format!("      {}", style.cyan(&e.findings.join(", "))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Context;
    use std::path::PathBuf;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wraith-protect-{}-{}", tag, crate::core::rng::hex_id(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn protection_reports_a_dropped_file_and_stops() {
        let dir = temp("drop");
        let data = dir.join("data");
        let watched = dir.join("watched");
        std::fs::create_dir_all(&watched).unwrap();
        let mut cfg = crate::core::config::Config::default();
        cfg.protection_mode = crate::core::config::ProtectionMode::Monitor;
        cfg.watch_paths = vec![crate::core::fs::path_str(&watched)];
        cfg.sensor_process = false;
        cfg.sensor_network = false;
        cfg.sensor_persistence = false;
        std::fs::create_dir_all(&data).unwrap();
        cfg.save_to(&data.join("config.json")).unwrap();
        std::fs::write(watched.join("dropper.com"), crate::selftest::eicar()).unwrap();

        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let code = {
            let mut cli = Cli::new(Context::from_data_dir(&data), &mut out, &mut err);
            let args = Args::parse(["protect", "--json", "--duration", "3", "--interval", "0.1"].iter().map(|s| s.to_string())).unwrap();
            cli.dispatch(&args)
        };
        let text = String::from_utf8_lossy(&out).into_owned();
        assert_eq!(code, EXIT_OK);
        let events: Vec<Json> = text.lines().filter_map(|l| Json::parse(l).ok()).collect();
        let detection = events.iter().find(|e| e.get_str("detection") == Some("Wraith.SIG.EICAR"));
        assert!(detection.is_some(), "no EICAR event in:\n{}", text);
        assert_eq!(detection.unwrap().get_str("action"), Some("alerted"));
        assert!(events.iter().any(|e| e.get_str("type") == Some("stats")));
        // The file was only reported, not moved.
        assert!(watched.join("dropper.com").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_mode_is_a_usage_error() {
        let dir = temp("mode");
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let code = {
            let mut cli = Cli::new(Context::from_data_dir(&dir), &mut out, &mut err);
            let args = Args::parse(["protect", "--mode", "berserk"].iter().map(|s| s.to_string())).unwrap();
            cli.dispatch(&args)
        };
        assert_eq!(code, super::super::EXIT_USAGE);
        assert!(String::from_utf8_lossy(&err).contains("berserk"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
