//! Commands that look at the system or at Wraith itself: info, processes,
//! connections, autostart, selftest, log and hash.

use std::path::{Path, PathBuf};

use crate::core::fs as cfs;
use crate::core::hash;
use crate::core::json::Json;
use crate::core::log;
use crate::core::text;
use crate::core::time;
use crate::detect::rules;
use crate::scan::models::Verdict;
use crate::selftest::Expect;
use crate::sys::{autostart, info as sysinfo, net, process};

use super::args::Args;
use super::fmt;
use super::{CmdResult, Cli, Fail, EXIT_FAILED, EXIT_OK};

// ---------------------------------------------------------------------------
// info
// ---------------------------------------------------------------------------

pub fn info(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&[], &[]).map_err(Fail::Usage)?;
    let cfg = cli.config();
    let host = sysinfo::collect();
    let db = crate::scan::signatures::SignatureDb::load(&cli.ctx.rules_path);
    let st = db.stats();
    let intel = cli.ctx.intel();
    let vault = cli.ctx.vault(None).ok();
    let (vault_count, vault_size) = vault.as_ref().map(|v| (v.len(), v.total_size())).unwrap_or((0, 0));

    let sensors: Vec<&str> = [
        ("fs", cfg.sensor_fs),
        ("process", cfg.sensor_process),
        ("network", cfg.sensor_network),
        ("persistence", cfg.sensor_persistence),
    ]
    .iter()
    .filter(|(_, on)| *on)
    .map(|(n, _)| *n)
    .collect();

    if cli.json {
        let j = Json::obj(vec![
            ("product", Json::str(crate::PRODUCT)),
            ("version", Json::str(crate::VERSION)),
            ("tagline", Json::str(crate::TAGLINE)),
            ("host", host.to_json()),
            (
                "signatures",
                Json::obj(vec![
                    ("rules", Json::from(st.rules as u64)),
                    ("builtin_rules", Json::from(st.builtin_rules as u64)),
                    ("custom_rules", Json::from(st.custom_rules as u64)),
                    ("strings", Json::from(st.strings as u64)),
                    ("hashes", Json::from(st.hashes as u64)),
                ]),
            ),
            (
                "protection",
                Json::obj(vec![
                    ("realtime_enabled", Json::Bool(cfg.realtime_enabled)),
                    ("mode", Json::str(cfg.protection_mode.as_str())),
                    ("sensors", Json::from(sensors.clone())),
                    ("watch_paths", Json::from(cfg.watch_paths.clone())),
                ]),
            ),
            (
                "data",
                Json::obj(vec![
                    ("intel", Json::from(intel.len() as u64)),
                    ("quarantine_entries", Json::from(vault_count as u64)),
                    ("quarantine_bytes", Json::from(vault_size)),
                    ("data_dir", Json::str(cfs::path_str(&cli.ctx.data_dir))),
                    ("config", Json::str(cfs::path_str(&cli.ctx.config_path))),
                    ("vault", Json::str(cfs::path_str(&cli.ctx.vault_dir))),
                    ("log", Json::str(cfs::path_str(&cli.ctx.log_path))),
                    ("rules", Json::str(cfs::path_str(&cli.ctx.rules_path))),
                ]),
            ),
        ]);
        cli.emit_json(&j);
        return Ok(EXIT_OK);
    }

    let style = cli.style;
    cli.say(&format!("{} {} — {}", style.bold(crate::PRODUCT), crate::VERSION, crate::TAGLINE));
    cli.say("");
    cli.say(&style.bold("Host"));
    let pairs = vec![
        ("system".to_string(), format!("{} {} ({}) — {}", host.os, host.kernel, host.arch, host.hostname)),
        ("user".to_string(), format!("{}{}", host.username, if host.elevated { " (elevated)" } else { "" })),
        ("cpu".to_string(), format!("{} core{}, up {}", host.cpu_count, if host.cpu_count == 1 { "" } else { "s" }, time::format_uptime(host.uptime_secs))),
        ("memory".to_string(), format!("{} total, {} available", text::format_bytes(host.memory_total), text::format_bytes(host.memory_available))),
    ];
    let t = fmt::key_values(&pairs);
    cli.say(t.trim_end());
    cli.say("");
    cli.say(&style.bold("Engine"));
    let pairs = vec![
        ("signatures".to_string(), format!("{} rules ({} built-in, {} user), {} strings, {} hashes", st.rules, st.builtin_rules, st.custom_rules, st.strings, st.hashes)),
        ("scanning".to_string(), format!("archives {}, heuristics level {}, largest file {}", if cfg.scan_archives { "on" } else { "off" }, cfg.heuristics_level, text::format_bytes(cfg.max_file_size()))),
        ("threads".to_string(), cfg.scan_threads.to_string()),
    ];
    let t = fmt::key_values(&pairs);
    cli.say(t.trim_end());
    cli.say("");
    cli.say(&style.bold("Protection"));
    let pairs = vec![
        ("real-time".to_string(), if cfg.realtime_enabled { "enabled".into() } else { "disabled".to_string() }),
        ("mode".to_string(), format!("{} — {}", cfg.protection_mode.as_str(), cfg.protection_mode.description())),
        ("sensors".to_string(), if sensors.is_empty() { "none".to_string() } else { sensors.join(", ") }),
        ("watching".to_string(), if cfg.watch_paths.is_empty() { "nothing".to_string() } else { cfg.watch_paths.join(", ") }),
    ];
    let t = fmt::key_values(&pairs);
    cli.say(t.trim_end());
    cli.say("");
    cli.say(&style.bold("Data"));
    let pairs = vec![
        ("intel".to_string(), format!("{} indicator{}", intel.len(), if intel.len() == 1 { "" } else { "s" })),
        ("quarantine".to_string(), format!("{} entr{}, {}", vault_count, if vault_count == 1 { "y" } else { "ies" }, text::format_bytes(vault_size))),
        ("data dir".to_string(), cfs::path_str(&cli.ctx.data_dir)),
        ("config".to_string(), cfs::path_str(&cli.ctx.config_path)),
        ("vault".to_string(), cfs::path_str(&cli.ctx.vault_dir)),
        ("log".to_string(), cfs::path_str(&cli.ctx.log_path)),
        ("rules".to_string(), cfs::path_str(&cli.ctx.rules_path)),
    ];
    let t = fmt::key_values(&pairs);
    cli.say(t.trim_end());
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// processes
// ---------------------------------------------------------------------------

pub fn processes(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["all", "scan"], &[]).map_err(Fail::Usage)?;
    let cfg = cli.config();
    let engine = cli.ctx.engine(&cfg);
    let procs = process::list();
    let conns = net::connections();
    let scan = args.has("scan");
    let all = args.has("all");

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut items: Vec<Json> = Vec::new();
    for p in &procs {
        let own: Vec<net::Connection> = conns.iter().filter(|c| c.pid == Some(p.pid)).cloned().collect();
        let report = if scan && Path::new(p.path()).is_file() { Some(engine.scan_file_safe(Path::new(p.path()))) } else { None };
        let signals = rules::evaluate_now(p, &own, report.as_ref());
        if signals.is_empty() && !all {
            continue;
        }
        let top = signals.iter().max_by_key(|s| s.score);
        let score: u32 = signals.iter().map(|s| s.score).max().unwrap_or(0);
        if cli.json {
            items.push(Json::obj(vec![
                ("pid", Json::from(p.pid)),
                ("ppid", Json::from(p.ppid)),
                ("uid", Json::from(p.uid)),
                ("name", Json::str(p.name.clone())),
                ("path", Json::str(p.path().to_string())),
                ("command", Json::str(p.command())),
                ("score", Json::from(score)),
                ("verdict", report.as_ref().map(|r| Json::str(r.verdict.as_str())).unwrap_or(Json::Null)),
                ("detection", report.as_ref().and_then(|r| r.detection.clone()).map(Json::Str).unwrap_or(Json::Null)),
                ("signals", Json::Arr(signals.iter().map(|s| s.to_json()).collect())),
            ]));
        } else {
            let verdict = report.as_ref().map(|r| r.verdict).unwrap_or(Verdict::Clean);
            rows.push(vec![
                p.pid.to_string(),
                p.ppid.to_string(),
                p.uid.to_string(),
                fmt::clip(&p.name, 22),
                cli.style.verdict(verdict),
                score.to_string(),
                top.map(|s| s.id.clone()).unwrap_or_default(),
                fmt::clip(p.path(), 60),
            ]);
        }
    }
    if cli.json {
        cli.emit_json(&Json::obj(vec![("count", Json::from(items.len() as u64)), ("processes", Json::Arr(items))]));
        return Ok(EXIT_OK);
    }
    if rows.is_empty() {
        cli.say("No process raised a signal.");
        return Ok(EXIT_OK);
    }
    let t = fmt::table(&["PID", "PPID", "UID", "NAME", "VERDICT", "SCORE", "TOP SIGNAL", "PATH"], &rows);
    cli.say(t.trim_end());
    cli.say(&format!("{} of {} processes shown", rows.len(), procs.len()));
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// connections
// ---------------------------------------------------------------------------

pub fn connections(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["all"], &[]).map_err(Fail::Usage)?;
    let all = args.has("all");
    let names: std::collections::HashMap<u32, String> = process::list().into_iter().map(|p| (p.pid, p.name)).collect();
    let list: Vec<net::Connection> = net::connections().into_iter().filter(|c| all || c.is_external()).collect();
    if cli.json {
        let items: Vec<Json> = list
            .iter()
            .map(|c| {
                Json::obj(vec![
                    ("proto", Json::str(c.proto.as_str())),
                    ("local", Json::str(c.local())),
                    ("remote", Json::str(c.remote())),
                    ("state", Json::str(c.state.clone())),
                    ("pid", c.pid.map(|p| Json::from(p)).unwrap_or(Json::Null)),
                    ("process", c.pid.and_then(|p| names.get(&p)).map(|n| Json::str(n.clone())).unwrap_or(Json::Null)),
                ])
            })
            .collect();
        cli.emit_json(&Json::obj(vec![("count", Json::from(items.len() as u64)), ("connections", Json::Arr(items))]));
        return Ok(EXIT_OK);
    }
    if list.is_empty() {
        cli.say("No connections.");
        return Ok(EXIT_OK);
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|c| {
            vec![
                c.proto.as_str().to_string(),
                c.local(),
                c.remote(),
                c.state.clone(),
                c.pid.map(|p| p.to_string()).unwrap_or_default(),
                c.pid.and_then(|p| names.get(&p)).cloned().unwrap_or_default(),
            ]
        })
        .collect();
    let t = fmt::table(&["PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS"], &rows);
    cli.say(t.trim_end());
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// autostart
// ---------------------------------------------------------------------------

pub fn autostart(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["all"], &[]).map_err(Fail::Usage)?;
    let all = args.has("all");
    let entries: Vec<autostart::AutostartEntry> = autostart::entries().into_iter().filter(|e| all || e.suspicious).collect();
    if cli.json {
        let items: Vec<Json> = entries.iter().map(|e| e.to_json()).collect();
        cli.emit_json(&Json::obj(vec![("count", Json::from(items.len() as u64)), ("entries", Json::Arr(items))]));
        return Ok(EXIT_OK);
    }
    if entries.is_empty() {
        cli.say(if all { "No start-up entries found." } else { "No suspicious start-up entries." });
        return Ok(EXIT_OK);
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                e.kind.clone(),
                fmt::clip(&e.name, 28),
                e.user.clone(),
                if e.enabled { "yes".into() } else { "no".to_string() },
                if e.suspicious { cli.style.yellow("suspicious") } else { String::new() },
                fmt::clip(&e.command, 60),
            ]
        })
        .collect();
    let t = fmt::table(&["KIND", "NAME", "USER", "ON", "RISK", "COMMAND"], &rows);
    cli.say(t.trim_end());
    for e in entries.iter().filter(|e| e.suspicious) {
        cli.say(&format!("  {}: {}", e.name, e.reasons.join("; ")));
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// selftest
// ---------------------------------------------------------------------------

pub fn selftest(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["keep"], &[]).map_err(Fail::Usage)?;
    let (dir, created) = match args.word(1) {
        Some(d) => (PathBuf::from(d), false),
        None => (cli.ctx.data_dir.join(format!("selftest-{}", crate::core::rng::hex_id(6))), true),
    };
    let cfg = cli.config();
    let engine = cli.ctx.engine(&cfg);
    let samples = crate::selftest::generate_samples(&dir).map_err(|e| Fail::error(format!("cannot generate samples in {}: {}", dir.display(), e)))?;
    if !cli.quiet && !cli.json {
        cli.say(&format!("Generated {} samples in {}", samples.len(), dir.display()));
    }

    // Each sample is analysed as if it sat in a neutral directory. The
    // location heuristics would otherwise change the expected verdicts
    // depending on where the samples happened to be written.
    let neutral = if cfg!(windows) { "C:\\Program Files\\Wraith\\selftest" } else { "/opt/wraith/selftest" };
    let mut failures = 0;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut items: Vec<Json> = Vec::new();
    for s in &samples {
        let data = cfs::read_file(&s.path, 64 * 1024 * 1024)
            .map_err(|e| Fail::error(format!("cannot read {}: {}", s.path.display(), e)))?;
        let logical = PathBuf::from(format!("{}/{}", neutral, cfs::file_name(&s.path)));
        let r = engine.analyze(&data, &logical, 0);
        let expected = match s.expect {
            Expect::Malicious => Verdict::Malicious,
            Expect::Suspicious => Verdict::Suspicious,
            Expect::Clean => Verdict::Clean,
        };
        let mut problems: Vec<String> = Vec::new();
        if r.verdict != expected {
            problems.push(format!("expected {}, got {}", expected.as_str(), r.verdict.as_str()));
        }
        if s.expect == Expect::Clean && r.detection.is_some() {
            problems.push("clean file has a detection name".into());
        }
        if s.expect != Expect::Clean && !r.detection.as_deref().map_or(false, |d| d.starts_with("Wraith.")) {
            problems.push("no Wraith detection name".into());
        }
        if let Some(fam) = s.family.filter(|f| *f != "EICAR-Test") {
            if r.family.as_deref() != Some(fam) {
                problems.push(format!("expected family {}, got {:?}", fam, r.family));
            }
        }
        let ok = problems.is_empty();
        if !ok {
            failures += 1;
        }
        if cli.json {
            items.push(Json::obj(vec![
                ("sample", Json::str(cfs::file_name(&s.path))),
                ("description", Json::str(s.description)),
                ("expected", Json::str(expected.as_str())),
                ("verdict", Json::str(r.verdict.as_str())),
                ("detection", r.detection.clone().map(Json::Str).unwrap_or(Json::Null)),
                ("family", r.family.clone().map(Json::Str).unwrap_or(Json::Null)),
                ("score", Json::from(r.score)),
                ("ok", Json::Bool(ok)),
                ("problems", Json::from(problems)),
            ]));
        } else {
            rows.push(vec![
                cfs::file_name(&s.path),
                expected.as_str().to_string(),
                r.verdict.as_str().to_string(),
                r.detection.clone().unwrap_or_default(),
                if ok { cli.style.green("ok") } else { cli.style.red(&problems.join("; ")) },
            ]);
        }
    }
    if cli.json {
        cli.emit_json(&Json::obj(vec![
            ("samples", Json::from(samples.len() as u64)),
            ("failed", Json::from(failures as u64)),
            ("results", Json::Arr(items)),
        ]));
    } else {
        let t = fmt::table(&["SAMPLE", "EXPECTED", "GOT", "DETECTION", "RESULT"], &rows);
        cli.say(t.trim_end());
        cli.say(&format!("{} of {} samples behaved as expected", samples.len() - failures, samples.len()));
    }
    if created && !args.has("keep") {
        let _ = std::fs::remove_dir_all(&dir);
    } else if !cli.quiet && !cli.json {
        cli.say(&format!("Samples kept in {}", dir.display()));
    }
    Ok(if failures == 0 { EXIT_OK } else { EXIT_FAILED })
}

// ---------------------------------------------------------------------------
// log
// ---------------------------------------------------------------------------

pub fn log(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&[], &["level", "limit"]).map_err(Fail::Usage)?;
    let limit = args.parse_value::<usize>("limit").map_err(Fail::Usage)?.unwrap_or(50);
    let level = match args.value("level") {
        None => None,
        Some(l) => Some(log::Level::parse(l).ok_or_else(|| Fail::usage(format!("unknown log level '{}'", l)))?),
    };
    let body = match std::fs::read_to_string(&cli.ctx.log_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if cli.json {
                cli.emit_json(&Json::obj(vec![("lines", Json::Arr(Vec::new()))]));
            } else {
                cli.say("The log file is empty.");
            }
            return Ok(EXIT_OK);
        }
        Err(e) => return Err(Fail::error(format!("cannot read {}: {}", cli.ctx.log_path.display(), e))),
    };
    let tag = level.map(|l| format!("[{}]", l.as_str()));
    let lines: Vec<&str> = body.lines().filter(|l| tag.as_ref().map_or(true, |t| l.contains(t.as_str()))).collect();
    let start = lines.len().saturating_sub(limit);
    let shown = &lines[start..];
    if cli.json {
        let items: Vec<Json> = shown.iter().map(|l| Json::str(*l)).collect();
        cli.emit_json(&Json::obj(vec![("total", Json::from(lines.len() as u64)), ("lines", Json::Arr(items))]));
    } else {
        for l in shown {
            cli.say(l);
        }
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// hash
// ---------------------------------------------------------------------------

pub fn hash(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&[], &[]).map_err(Fail::Usage)?;
    let files = args.rest();
    if files.is_empty() {
        return Err(Fail::usage("hash needs at least one file"));
    }
    let mut failed = false;
    for f in files {
        let path = Path::new(f);
        match cfs::read_file(path, 1 << 30) {
            Ok(data) => {
                let d = hash::Digests::of(&data);
                if cli.json {
                    cli.emit_json(&Json::obj(vec![
                        ("path", Json::str(f.clone())),
                        ("size", Json::from(data.len() as u64)),
                        ("md5", Json::str(d.md5)),
                        ("sha1", Json::str(d.sha1)),
                        ("sha256", Json::str(d.sha256)),
                    ]));
                } else {
                    cli.say(&format!("{}  {}  {}  {}", d.md5, d.sha1, d.sha256, f));
                }
            }
            Err(e) => {
                cli.fail(&format!("{}: {}", f, e));
                failed = true;
            }
        }
    }
    Ok(if failed { super::EXIT_ERROR } else { EXIT_OK })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Context;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wraith-inspect-{}-{}", tag, crate::core::rng::hex_id(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run(ctx: Context, argv: &[&str]) -> (i32, String, String) {
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let code = {
            let mut cli = Cli::new(ctx, &mut out, &mut err);
            let args = Args::parse(argv.iter().map(|s| s.to_string())).unwrap();
            cli.dispatch(&args)
        };
        (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
    }

    #[test]
    fn info_reports_host_engine_and_paths() {
        let dir = temp("info");
        let (code, out, _) = run(Context::from_data_dir(&dir), &["info"]);
        assert_eq!(code, EXIT_OK);
        for section in ["Host", "Engine", "Protection", "Data", "config.json", "signatures"] {
            assert!(out.contains(section), "missing {}", section);
        }
        let (code, out, _) = run(Context::from_data_dir(&dir), &["info", "--json"]);
        assert_eq!(code, EXIT_OK);
        let j = Json::parse(&out).unwrap();
        assert_eq!(j.get_str("product"), Some("Wraith"));
        assert!(j.get("host").unwrap().get_str("os").is_some());
        assert!(j.get("signatures").unwrap().get_u64("rules").unwrap() > 10);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn processes_and_connections_run() {
        let dir = temp("procs");
        let ctx = Context::from_data_dir(&dir);
        let (code, out, _) = run(ctx.clone(), &["processes", "--json"]);
        assert_eq!(code, EXIT_OK);
        let j = Json::parse(&out).unwrap();
        assert!(j.get_u64("count").is_some());
        let (code, out, _) = run(ctx.clone(), &["processes"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("processes shown") || out.contains("No process raised"));
        let (code, out, _) = run(ctx.clone(), &["connections", "--json"]);
        assert_eq!(code, EXIT_OK);
        assert!(Json::parse(&out).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autostart_lists_entries() {
        let dir = temp("autostart");
        let (code, out, _) = run(Context::from_data_dir(&dir), &["autostart", "--all", "--json"]);
        assert_eq!(code, EXIT_OK);
        let j = Json::parse(&out).unwrap();
        assert!(j.get_array("entries").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selftest_passes_and_cleans_up() {
        let dir = temp("selftest");
        let (code, out, _) = run(Context::from_data_dir(&dir), &["selftest", "--json"]);
        assert_eq!(code, EXIT_OK, "{}", out);
        let j = Json::parse(&out).unwrap();
        assert_eq!(j.get_u64("failed"), Some(0));
        assert!(j.get_u64("samples").unwrap() >= 12);
        let results = j.get_array("results").unwrap();
        assert!(results.iter().any(|r| r.get_str("detection") == Some("Wraith.SIG.EICAR")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selftest_keeps_samples_in_a_named_directory() {
        let dir = temp("keep");
        let target = dir.join("data").join("samples");
        let (code, out, _) = run(Context::from_data_dir(&dir.join("data")), &["selftest", target.to_str().unwrap(), "--keep"]);
        assert_eq!(code, EXIT_OK, "{}", out);
        assert!(out.contains("Samples kept"));
        assert!(target.join("eicar.com").exists() || cfs::list_dir(&target).len() >= 12);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_prints_known_digests() {
        let dir = temp("hash");
        let f = dir.join("eicar.com");
        std::fs::write(&f, crate::selftest::eicar()).unwrap();
        let (code, out, _) = run(Context::from_data_dir(&dir), &["hash", f.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        assert!(out.contains("44d88612fea8a8f36de82e1278abb02f"));
        let (code, _, err) = run(Context::from_data_dir(&dir), &["hash", "/no/such/file"]);
        assert_eq!(code, super::super::EXIT_ERROR);
        assert!(err.contains("/no/such/file"));
        let (code, _, _) = run(Context::from_data_dir(&dir), &["hash"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_shows_the_tail_and_filters_by_level() {
        let dir = temp("log");
        let ctx = Context::from_data_dir(&dir);
        let (code, out, _) = run(ctx.clone(), &["log"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("empty"));
        std::fs::write(&ctx.log_path, "one [INFO] a: first\ntwo [WARN] b: second\nthree [ERROR] c: third\n").unwrap();
        let (code, out, _) = run(ctx.clone(), &["log", "--limit", "2"]);
        assert_eq!(code, EXIT_OK);
        assert!(!out.contains("first") && out.contains("second") && out.contains("third"));
        let (code, out, _) = run(ctx.clone(), &["log", "--level", "error"]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(out.lines().count(), 1);
        assert!(out.contains("third"));
        let (code, _, err) = run(ctx, &["log", "--level", "shout"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        assert!(err.contains("shout"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
