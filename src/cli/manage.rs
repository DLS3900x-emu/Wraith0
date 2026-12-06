//! Commands that manage Wraith's own data: quarantine, intel, allow-list,
//! configuration and signature rules.

use std::path::{Path, PathBuf};

use crate::core::config::{Config, ProtectionMode};
use crate::core::fs as cfs;
use crate::core::json::Json;
use crate::core::log;
use crate::core::text;
use crate::core::time;
use crate::intel::{Indicator, IndicatorKind};
use crate::quarantine::Vault;
use crate::scan::signatures::SignatureDb;

use super::args::Args;
use super::fmt;
use super::{CmdResult, Cli, Fail, EXIT_FAILED, EXIT_OK};

// ---------------------------------------------------------------------------
// quarantine
// ---------------------------------------------------------------------------

pub fn quarantine(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["yes"], &["passphrase"]).map_err(Fail::Usage)?;
    let action = args
        .word(1)
        .ok_or_else(|| Fail::usage("expected an action: list, restore, remove, clear or verify"))?
        .to_string();
    let mut vault = cli.ctx.vault(args.value("passphrase"))?;
    if vault.index_tampered && !cli.json {
        cli.warn("the vault index failed its integrity check; entries may have been altered");
    }
    match action.as_str() {
        "list" => {
            if cli.json {
                cli.emit_json(&vault.to_json());
                return Ok(EXIT_OK);
            }
            if vault.is_empty() {
                cli.say("The quarantine vault is empty.");
                return Ok(EXIT_OK);
            }
            let rows: Vec<Vec<String>> = vault
                .list()
                .iter()
                .map(|e| {
                    vec![
                        e.id.clone(),
                        time::format_unix(e.quarantined),
                        text::format_bytes(e.size),
                        e.detection.clone().unwrap_or_else(|| "-".into()),
                        e.path.clone(),
                    ]
                })
                .collect();
            let t = fmt::table(&["ID", "QUARANTINED", "SIZE", "DETECTION", "ORIGINAL PATH"], &rows);
            cli.say(t.trim_end());
            cli.say(&format!("{} entr{}, {}", vault.len(), if vault.len() == 1 { "y" } else { "ies" }, text::format_bytes(vault.total_size())));
            Ok(EXIT_OK)
        }
        "restore" => {
            let id = resolve_id(&vault, &args.require_tail(1, "an entry id")?[0])?;
            let dest = args.tail().get(1).map(PathBuf::from);
            let path = vault.restore(&id, dest.as_deref()).map_err(Fail::error)?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("restored", Json::str(id)), ("path", Json::str(cfs::path_str(&path)))]));
            } else {
                cli.say(&format!("Restored {} to {}", id, path.display()));
            }
            Ok(EXIT_OK)
        }
        "remove" => {
            let id = resolve_id(&vault, &args.require_tail(1, "an entry id")?[0])?;
            if !vault.remove(&id) {
                return Err(Fail::error(format!("no such entry: {}", id)));
            }
            if cli.json {
                cli.emit_json(&Json::obj(vec![("removed", Json::str(id))]));
            } else {
                cli.say(&format!("Removed {}", id));
            }
            Ok(EXIT_OK)
        }
        "clear" => {
            if !args.has("yes") {
                return Err(Fail::usage("clear deletes every quarantined file; pass --yes to confirm"));
            }
            let n = vault.clear();
            if cli.json {
                cli.emit_json(&Json::obj(vec![("removed", Json::from(n as u64))]));
            } else {
                cli.say(&format!("Removed {} entr{}", n, if n == 1 { "y" } else { "ies" }));
            }
            Ok(EXIT_OK)
        }
        "verify" => {
            let results = vault.verify();
            let bad = results.iter().filter(|(_, r)| r.is_err()).count();
            if cli.json {
                let list: Vec<Json> = results
                    .iter()
                    .map(|(id, r)| {
                        Json::obj(vec![
                            ("id", Json::str(id.clone())),
                            ("ok", Json::Bool(r.is_ok())),
                            ("error", r.as_ref().err().map(|e| Json::str(e.clone())).unwrap_or(Json::Null)),
                        ])
                    })
                    .collect();
                cli.emit_json(&Json::obj(vec![("checked", Json::from(results.len() as u64)), ("failed", Json::from(bad as u64)), ("entries", Json::Arr(list))]));
            } else {
                for (id, r) in &results {
                    match r {
                        Ok(()) => cli.say(&format!("{}  {}", id, cli.style.green("ok"))),
                        Err(e) => cli.say(&format!("{}  {}", id, cli.style.red(&format!("FAILED: {}", e)))),
                    }
                }
                cli.say(&format!("Checked {} object{}, {} failed", results.len(), if results.len() == 1 { "" } else { "s" }, bad));
            }
            Ok(if bad == 0 { EXIT_OK } else { EXIT_FAILED })
        }
        other => Err(Fail::usage(format!("unknown quarantine action '{}'", other))),
    }
}

/// Accept a full id, a unique prefix of one, or the SHA-256 of the file.
fn resolve_id(vault: &Vault, needle: &str) -> Result<String, Fail> {
    if let Some(e) = vault.get(needle) {
        return Ok(e.id.clone());
    }
    let lower = needle.to_ascii_lowercase();
    let matches: Vec<&str> = vault.list().iter().filter(|e| e.id.to_ascii_lowercase().starts_with(&lower)).map(|e| e.id.as_str()).collect();
    match matches.len() {
        1 => Ok(matches[0].to_string()),
        0 => Err(Fail::error(format!("no such entry: {}", needle))),
        n => Err(Fail::error(format!("'{}' matches {} entries; use the full id", needle, n))),
    }
}

// ---------------------------------------------------------------------------
// intel
// ---------------------------------------------------------------------------

pub fn intel(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["csv"], &["confidence", "days", "description", "kind", "limit", "source", "tag"])
        .map_err(Fail::Usage)?;
    let action = args
        .word(1)
        .ok_or_else(|| Fail::usage("expected an action: list, add, remove, import, export, search, prune or stats"))?
        .to_string();
    let mut db = cli.ctx.intel();
    let intel_path = cli.ctx.intel_path.clone();
    let save = move |db: &crate::intel::IntelDb| -> Result<(), Fail> {
        db.save(&intel_path).map_err(|e| Fail::error(format!("cannot save the intel database: {}", e)))
    };
    match action.as_str() {
        "list" => {
            let kind = parse_kind(args)?;
            let limit = args.parse_value::<usize>("limit").map_err(Fail::Usage)?.unwrap_or(50);
            let list: Vec<&Indicator> = db.indicators.iter().filter(|i| kind.map_or(true, |k| i.kind == k)).take(limit).collect();
            show_indicators(cli, &list, db.indicators.len());
            Ok(EXIT_OK)
        }
        "add" => {
            let words = args.require_tail(2, "a kind and a value")?;
            let kind = IndicatorKind::parse(&words[0])
                .ok_or_else(|| Fail::usage(format!("unknown indicator kind '{}'", words[0])))?;
            let confidence = args.parse_value::<u8>("confidence").map_err(Fail::Usage)?.unwrap_or(80).min(100);
            let source = args.value_or("source", "manual");
            let mut ind = Indicator::new(kind, words[1].clone(), &source, confidence);
            if let Some(d) = args.value("description") {
                ind = ind.describe(d);
            }
            for t in args.values("tag") {
                ind = ind.tag(t);
            }
            let is_new = db.add(ind);
            save(&db)?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("added", Json::Bool(is_new)), ("count", Json::from(db.len() as u64))]));
            } else {
                cli.say(&format!("{} {} {}", if is_new { "Added" } else { "Updated" }, words[0], words[1]));
            }
            Ok(EXIT_OK)
        }
        "remove" => {
            let value = args.require_tail(1, "a value")?[0].to_ascii_lowercase();
            let before = db.indicators.len();
            db.indicators.retain(|i| i.value.to_ascii_lowercase() != value);
            let removed = before - db.indicators.len();
            if removed == 0 {
                return Err(Fail::error(format!("no indicator with value '{}'", value)));
            }
            save(&db)?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("removed", Json::from(removed as u64))]));
            } else {
                cli.say(&format!("Removed {} indicator{}", removed, if removed == 1 { "" } else { "s" }));
            }
            Ok(EXIT_OK)
        }
        "import" => {
            let file = args.require_tail(1, "a file")?[0].clone();
            let n = db.import_file(Path::new(&file)).map_err(Fail::error)?;
            save(&db)?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("imported", Json::from(n as u64)), ("count", Json::from(db.len() as u64))]));
            } else {
                cli.say(&format!("Imported {} new indicator{} from {}", n, if n == 1 { "" } else { "s" }, file));
            }
            Ok(EXIT_OK)
        }
        "export" => {
            let body = if args.has("csv") { db.to_csv() } else { db.to_json().to_string_pretty() };
            match args.tail().first() {
                Some(file) => {
                    cfs::write_atomic(Path::new(file), body.as_bytes()).map_err(|e| Fail::error(format!("cannot write {}: {}", file, e)))?;
                    if !cli.json && !cli.quiet {
                        cli.say(&format!("Wrote {} indicator{} to {}", db.len(), if db.len() == 1 { "" } else { "s" }, file));
                    }
                }
                None => cli.say(body.trim_end()),
            }
            Ok(EXIT_OK)
        }
        "search" => {
            let term = args.require_tail(1, "a search term")?[0].clone();
            let found = db.search(&term);
            show_indicators(cli, &found, found.len());
            Ok(EXIT_OK)
        }
        "prune" => {
            let days = args.parse_value::<u64>("days").map_err(Fail::Usage)?.unwrap_or(365);
            let n = db.prune(days, time::now_unix());
            save(&db)?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("removed", Json::from(n as u64)), ("count", Json::from(db.len() as u64))]));
            } else {
                cli.say(&format!("Removed {} indicator{} older than {} days", n, if n == 1 { "" } else { "s" }, days));
            }
            Ok(EXIT_OK)
        }
        "stats" => {
            let counts = db.counts();
            if cli.json {
                let list: Vec<Json> = counts.iter().map(|(k, n)| Json::obj(vec![("kind", Json::str(k.as_str())), ("count", Json::from(*n as u64))])).collect();
                cli.emit_json(&Json::obj(vec![("total", Json::from(db.len() as u64)), ("kinds", Json::Arr(list))]));
            } else if counts.is_empty() {
                cli.say("The intel database is empty.");
            } else {
                let rows: Vec<Vec<String>> = counts.iter().map(|(k, n)| vec![k.as_str().to_string(), n.to_string()]).collect();
                let t = fmt::table(&["KIND", "COUNT"], &rows);
                cli.say(t.trim_end());
                cli.say(&format!("{} indicator{} in total", db.len(), if db.len() == 1 { "" } else { "s" }));
            }
            Ok(EXIT_OK)
        }
        other => Err(Fail::usage(format!("unknown intel action '{}'", other))),
    }
}

fn parse_kind(args: &Args) -> Result<Option<IndicatorKind>, Fail> {
    match args.value("kind") {
        None => Ok(None),
        Some(k) => IndicatorKind::parse(k).map(Some).ok_or_else(|| Fail::usage(format!("unknown indicator kind '{}'", k))),
    }
}

fn show_indicators(cli: &mut Cli, list: &[&Indicator], total: usize) {
    if cli.json {
        let items: Vec<Json> = list.iter().map(|i| i.to_json()).collect();
        cli.emit_json(&Json::obj(vec![("total", Json::from(total as u64)), ("indicators", Json::Arr(items))]));
        return;
    }
    if list.is_empty() {
        cli.say("No indicators.");
        return;
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|i| {
            vec![
                i.kind.as_str().to_string(),
                fmt::clip(&i.value, 60),
                i.confidence.to_string(),
                fmt::clip(&i.source, 24),
                time::format_date(i.last_seen),
                i.tags.join(", "),
            ]
        })
        .collect();
    let t = fmt::table(&["KIND", "VALUE", "CONF", "SOURCE", "LAST SEEN", "TAGS"], &rows);
    cli.say(t.trim_end());
    if total > list.len() {
        cli.say(&format!("… {} of {}", list.len(), total));
    }
}

// ---------------------------------------------------------------------------
// allow-list
// ---------------------------------------------------------------------------

pub fn allow(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&[], &[]).map_err(Fail::Usage)?;
    let action = args
        .word(1)
        .ok_or_else(|| Fail::usage("expected an action: list, add-hash, add-path or remove"))?
        .to_string();
    let mut list = cli.ctx.allowlist();
    let allow_path = cli.ctx.allowlist_path.clone();
    let save = move |l: &crate::intel::Allowlist| -> Result<(), Fail> {
        l.save(&allow_path).map_err(|e| Fail::error(format!("cannot save the allow-list: {}", e)))
    };
    match action.as_str() {
        "list" => {
            if cli.json {
                cli.emit_json(&list.to_json());
            } else if list.hashes.is_empty() && list.paths.is_empty() {
                cli.say("The allow-list is empty.");
            } else {
                let mut rows: Vec<Vec<String>> = list.hashes.iter().map(|h| vec!["hash".into(), h.clone()]).collect();
                rows.extend(list.paths.iter().map(|p| vec!["path".into(), p.clone()]));
                let t = fmt::table(&["TYPE", "VALUE"], &rows);
                cli.say(t.trim_end());
            }
            Ok(EXIT_OK)
        }
        "add-hash" => {
            let hash = args.require_tail(1, "a SHA-256 hash")?[0].clone();
            if !list.add_hash(&hash) {
                return Err(Fail::error("expected a 64-character SHA-256 hash that is not already allowed"));
            }
            save(&list)?;
            cli.say(&format!("Allowed hash {}", hash.to_ascii_lowercase()));
            Ok(EXIT_OK)
        }
        "add-path" => {
            let path = args.require_tail(1, "a path")?[0].clone();
            if !list.add_path(&path) {
                return Err(Fail::error("the path is empty or already allowed"));
            }
            save(&list)?;
            cli.say(&format!("Allowed path {}", path));
            Ok(EXIT_OK)
        }
        "remove" => {
            let value = args.require_tail(1, "a hash or path")?[0].clone();
            if !list.remove(&value) {
                return Err(Fail::error(format!("'{}' is not on the allow-list", value)));
            }
            save(&list)?;
            cli.say(&format!("Removed {}", value));
            Ok(EXIT_OK)
        }
        other => Err(Fail::usage(format!("unknown allow action '{}'", other))),
    }
}

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

/// Every setting, in the order they are shown.
pub fn setting_keys() -> &'static [&'static str] {
    &[
        "realtime_enabled",
        "protection_mode",
        "sensor_fs",
        "sensor_process",
        "sensor_network",
        "sensor_persistence",
        "sensor_memory",
        "watch_paths",
        "exclusions",
        "excluded_extensions",
        "scan_archives",
        "max_file_size_mb",
        "scan_threads",
        "heuristics_level",
        "kill_on_detect",
        "block_network_on_detect",
        "auto_remediate_persistence",
        "log_level",
        "start_minimized",
        "minimize_to_tray",
        "notifications",
        "ui_scale",
        "theme_accent",
        "scan_follow_symlinks",
    ]
}

pub fn get_setting(cfg: &Config, key: &str) -> Option<String> {
    Some(match key {
        "realtime_enabled" => cfg.realtime_enabled.to_string(),
        "protection_mode" => cfg.protection_mode.as_str().to_string(),
        "sensor_fs" => cfg.sensor_fs.to_string(),
        "sensor_process" => cfg.sensor_process.to_string(),
        "sensor_network" => cfg.sensor_network.to_string(),
        "sensor_persistence" => cfg.sensor_persistence.to_string(),
        "sensor_memory" => cfg.sensor_memory.to_string(),
        "watch_paths" => cfg.watch_paths.join(","),
        "exclusions" => cfg.exclusions.join(","),
        "excluded_extensions" => cfg.excluded_extensions.join(","),
        "scan_archives" => cfg.scan_archives.to_string(),
        "max_file_size_mb" => cfg.max_file_size_mb.to_string(),
        "scan_threads" => cfg.scan_threads.to_string(),
        "heuristics_level" => cfg.heuristics_level.to_string(),
        "kill_on_detect" => cfg.kill_on_detect.to_string(),
        "block_network_on_detect" => cfg.block_network_on_detect.to_string(),
        "auto_remediate_persistence" => cfg.auto_remediate_persistence.to_string(),
        "log_level" => cfg.log_level.clone(),
        "start_minimized" => cfg.start_minimized.to_string(),
        "minimize_to_tray" => cfg.minimize_to_tray.to_string(),
        "notifications" => cfg.notifications.to_string(),
        "ui_scale" => format!("{:.2}", cfg.ui_scale),
        "theme_accent" => cfg.theme_accent.clone(),
        "scan_follow_symlinks" => cfg.scan_follow_symlinks.to_string(),
        _ => return None,
    })
}

fn parse_bool(key: &str, value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("{}: '{}' is not a boolean (true or false)", key, value)),
    }
}

fn parse_list(value: &str) -> Vec<String> {
    value.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

pub fn set_setting(cfg: &mut Config, key: &str, value: &str) -> Result<(), String> {
    let bad = |what: &str| format!("{}: '{}' is not a valid {}", key, value, what);
    match key {
        "realtime_enabled" => cfg.realtime_enabled = parse_bool(key, value)?,
        "protection_mode" => {
            cfg.protection_mode = ProtectionMode::parse(value).ok_or_else(|| bad("protection mode (monitor, quarantine or aggressive)"))?
        }
        "sensor_fs" => cfg.sensor_fs = parse_bool(key, value)?,
        "sensor_process" => cfg.sensor_process = parse_bool(key, value)?,
        "sensor_network" => cfg.sensor_network = parse_bool(key, value)?,
        "sensor_persistence" => cfg.sensor_persistence = parse_bool(key, value)?,
        "sensor_memory" => cfg.sensor_memory = parse_bool(key, value)?,
        "watch_paths" => cfg.watch_paths = parse_list(value),
        "exclusions" => cfg.exclusions = parse_list(value),
        "excluded_extensions" => cfg.excluded_extensions = parse_list(value).into_iter().map(|e| e.trim_start_matches('.').to_ascii_lowercase()).collect(),
        "scan_archives" => cfg.scan_archives = parse_bool(key, value)?,
        "max_file_size_mb" => cfg.max_file_size_mb = value.parse().map_err(|_| bad("number of megabytes"))?,
        "scan_threads" => cfg.scan_threads = value.parse().map_err(|_| bad("number of threads"))?,
        "heuristics_level" => {
            let n: u8 = value.parse().map_err(|_| bad("level (0 to 3)"))?;
            if n > 3 {
                return Err(bad("level (0 to 3)"));
            }
            cfg.heuristics_level = n;
        }
        "kill_on_detect" => cfg.kill_on_detect = parse_bool(key, value)?,
        "block_network_on_detect" => cfg.block_network_on_detect = parse_bool(key, value)?,
        "auto_remediate_persistence" => cfg.auto_remediate_persistence = parse_bool(key, value)?,
        "log_level" => {
            log::Level::parse(value).ok_or_else(|| bad("log level (error, warn, info, debug or trace)"))?;
            cfg.log_level = value.to_ascii_lowercase();
        }
        "start_minimized" => cfg.start_minimized = parse_bool(key, value)?,
        "minimize_to_tray" => cfg.minimize_to_tray = parse_bool(key, value)?,
        "notifications" => cfg.notifications = parse_bool(key, value)?,
        "ui_scale" => {
            let s: f32 = value.parse().map_err(|_| bad("scale factor"))?;
            if !(0.5..=4.0).contains(&s) {
                return Err(format!("{}: the scale must be between 0.5 and 4.0", key));
            }
            cfg.ui_scale = s;
        }
        "theme_accent" => cfg.theme_accent = value.to_string(),
        "scan_follow_symlinks" => cfg.scan_follow_symlinks = parse_bool(key, value)?,
        _ => return Err(format!("unknown setting '{}'", key)),
    }
    Ok(())
}

pub fn config(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["yes"], &[]).map_err(Fail::Usage)?;
    let action = args
        .word(1)
        .ok_or_else(|| Fail::usage("expected an action: show, get, set, path or reset"))?
        .to_string();
    match action.as_str() {
        "show" => {
            let cfg = cli.config();
            if cli.json {
                cli.emit_json(&cfg.to_json());
            } else {
                let pairs: Vec<(String, String)> = setting_keys().iter().map(|k| (k.to_string(), get_setting(&cfg, k).unwrap_or_default())).collect();
                let t = fmt::key_values(&pairs);
                cli.say(t.trim_end());
            }
            Ok(EXIT_OK)
        }
        "get" => {
            let key = args.require_tail(1, "a setting name")?[0].clone();
            let cfg = cli.config();
            let value = get_setting(&cfg, &key).ok_or_else(|| Fail::usage(format!("unknown setting '{}'", key)))?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("key", Json::str(key)), ("value", Json::str(value))]));
            } else {
                cli.say(&value);
            }
            Ok(EXIT_OK)
        }
        "set" => {
            let words = args.require_tail(2, "a setting name and a value")?;
            let (key, value) = (words[0].clone(), words[1].clone());
            let mut cfg = cli.config();
            set_setting(&mut cfg, &key, &value).map_err(Fail::usage)?;
            cli.ctx.save_config(&cfg).map_err(Fail::error)?;
            if cli.json {
                cli.emit_json(&Json::obj(vec![("key", Json::str(key)), ("value", Json::str(value))]));
            } else {
                cli.say(&format!("{} = {}", key, get_setting(&cfg, &key).unwrap_or(value)));
            }
            Ok(EXIT_OK)
        }
        "path" => {
            cli.say(&cfs::path_str(&cli.ctx.config_path));
            Ok(EXIT_OK)
        }
        "reset" => {
            if !args.has("yes") {
                return Err(Fail::usage("reset replaces every setting; pass --yes to confirm"));
            }
            cli.ctx.save_config(&Config::default()).map_err(Fail::error)?;
            cli.say("Settings restored to their defaults.");
            Ok(EXIT_OK)
        }
        other => Err(Fail::usage(format!("unknown config action '{}'", other))),
    }
}

// ---------------------------------------------------------------------------
// signatures
// ---------------------------------------------------------------------------

fn load_rules(cli: &Cli) -> SignatureDb {
    SignatureDb::load(&cli.ctx.rules_path)
}

fn save_rules(cli: &Cli, db: &SignatureDb) -> Result<(), Fail> {
    db.save(&cli.ctx.rules_path).map_err(|e| Fail::error(format!("cannot save the signature database: {}", e)))
}

pub fn signatures(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&["custom"], &["limit"]).map_err(Fail::Usage)?;
    let action = args
        .word(1)
        .ok_or_else(|| Fail::usage("expected an action: list, stats, import, export, enable, disable or remove"))?
        .to_string();
    let mut db = load_rules(cli);
    match action.as_str() {
        "list" => {
            let custom_only = args.has("custom");
            let limit = args.parse_value::<usize>("limit").map_err(Fail::Usage)?.unwrap_or(100);
            let rules: Vec<&crate::scan::signatures::Rule> = db.rules.iter().filter(|r| !custom_only || !r.builtin).take(limit).collect();
            if cli.json {
                let items: Vec<Json> = rules.iter().map(|r| r.to_json()).collect();
                cli.emit_json(&Json::obj(vec![("total", Json::from(db.rules.len() as u64)), ("rules", Json::Arr(items))]));
            } else if rules.is_empty() {
                cli.say("No rules.");
            } else {
                let rows: Vec<Vec<String>> = rules
                    .iter()
                    .map(|r| {
                        vec![
                            r.id.clone(),
                            r.severity.as_str().to_string(),
                            r.score.to_string(),
                            if r.formats.is_empty() { "any".into() } else { r.formats.join(",") },
                            if r.enabled { String::new() } else { "disabled".into() },
                            fmt::clip(&r.name, 48),
                        ]
                    })
                    .collect();
                let t = fmt::table(&["ID", "SEVERITY", "SCORE", "FORMATS", "STATE", "NAME"], &rows);
                cli.say(t.trim_end());
                if db.rules.len() > rules.len() {
                    cli.say(&format!("… {} of {}", rules.len(), db.rules.len()));
                }
            }
            Ok(EXIT_OK)
        }
        "stats" => {
            let s = db.stats();
            if cli.json {
                cli.emit_json(&Json::obj(vec![
                    ("rules", Json::from(s.rules as u64)),
                    ("enabled_rules", Json::from(s.enabled_rules as u64)),
                    ("builtin_rules", Json::from(s.builtin_rules as u64)),
                    ("custom_rules", Json::from(s.custom_rules as u64)),
                    ("strings", Json::from(s.strings as u64)),
                    ("patterns", Json::from(s.patterns as u64)),
                    ("hashes", Json::from(s.hashes as u64)),
                ]));
            } else {
                let pairs = vec![
                    ("rules".to_string(), format!("{} ({} enabled)", s.rules, s.enabled_rules)),
                    ("built-in rules".to_string(), s.builtin_rules.to_string()),
                    ("user rules".to_string(), s.custom_rules.to_string()),
                    ("strings".to_string(), s.strings.to_string()),
                    ("patterns".to_string(), s.patterns.to_string()),
                    ("hashes".to_string(), s.hashes.to_string()),
                ];
                let t = fmt::key_values(&pairs);
                cli.say(t.trim_end());
            }
            Ok(EXIT_OK)
        }
        "import" => {
            let file = args.require_tail(1, "a file")?[0].clone();
            let text = std::fs::read_to_string(&file).map_err(|e| Fail::error(format!("cannot read {}: {}", file, e)))?;
            let n = db.import_json(&text).map_err(Fail::error)?;
            save_rules(cli, &db)?;
            cli.say(&format!("Imported {} rule{} from {}", n, if n == 1 { "" } else { "s" }, file));
            Ok(EXIT_OK)
        }
        "export" => {
            let body = db.to_json().to_string_pretty();
            match args.tail().first() {
                Some(file) => {
                    cfs::write_atomic(Path::new(file), body.as_bytes()).map_err(|e| Fail::error(format!("cannot write {}: {}", file, e)))?;
                    if !cli.quiet {
                        cli.say(&format!("Wrote the user signature database to {}", file));
                    }
                }
                None => cli.say(body.trim_end()),
            }
            Ok(EXIT_OK)
        }
        "enable" | "disable" => {
            let id = args.require_tail(1, "a rule id")?[0].clone();
            let on = action == "enable";
            if !db.set_enabled(&id, on) {
                return Err(Fail::error(format!("no such rule: {}", id)));
            }
            save_rules(cli, &db)?;
            cli.say(&format!("{} {}", if on { "Enabled" } else { "Disabled" }, id));
            Ok(EXIT_OK)
        }
        "remove" => {
            let id = args.require_tail(1, "a rule id")?[0].clone();
            match db.find_rule(&id) {
                None => Err(Fail::error(format!("no such rule: {}", id))),
                Some(r) if r.builtin => Err(Fail::error(format!("{} is a built-in rule; use 'signatures disable' instead", id))),
                Some(_) => {
                    db.remove_rule(&id);
                    save_rules(cli, &db)?;
                    cli.say(&format!("Removed {}", id));
                    Ok(EXIT_OK)
                }
            }
        }
        other => Err(Fail::usage(format!("unknown signatures action '{}'", other))),
    }
}

pub fn update(cli: &mut Cli, args: &Args) -> CmdResult {
    args.reject_unknown(&[], &[]).map_err(Fail::Usage)?;
    let file = args.require(1, "a signature update file")?[0].clone();
    let mut db = load_rules(cli);
    let n = crate::intel::update_signatures(&mut db, Path::new(&file)).map_err(Fail::error)?;
    save_rules(cli, &db)?;
    let s = db.stats();
    if cli.json {
        cli.emit_json(&Json::obj(vec![("imported", Json::from(n as u64)), ("rules", Json::from(s.rules as u64)), ("hashes", Json::from(s.hashes as u64))]));
    } else {
        cli.say(&format!("Imported {} rule{}; the database now has {} rules and {} hashes", n, if n == 1 { "" } else { "s" }, s.rules, s.hashes));
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Context;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wraith-manage-{}-{}", tag, crate::core::rng::hex_id(6)));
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

    fn vault_with_file(dir: &Path) -> (Context, String) {
        let ctx = Context::from_data_dir(&dir.join("data"));
        let sample = dir.join("sample.bin");
        std::fs::write(&sample, crate::selftest::eicar()).unwrap();
        let report = crate::scan::engine::Engine::builtin().scan_bytes(&crate::selftest::eicar(), "sample.bin");
        let mut vault = ctx.vault(None).unwrap();
        let id = vault.store(&sample, &report).unwrap();
        (ctx, id)
    }

    #[test]
    fn quarantine_list_restore_remove_clear() {
        let dir = temp("vault");
        let (ctx, id) = vault_with_file(&dir);
        let (code, out, _) = run(ctx.clone(), &["quarantine", "list"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains(&id) && out.contains("Wraith.SIG.EICAR"));

        let (code, out, _) = run(ctx.clone(), &["quarantine", "verify"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("ok"));

        let dest = dir.join("restored.bin");
        let (code, out, _) = run(ctx.clone(), &["quarantine", "restore", &id[..4], dest.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Restored"));
        assert_eq!(std::fs::read(&dest).unwrap(), crate::selftest::eicar());

        let (code, _, _) = run(ctx.clone(), &["quarantine", "clear"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        let (code, out, _) = run(ctx.clone(), &["quarantine", "clear", "--yes"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Removed 1"));
        assert!(ctx.vault(None).unwrap().is_empty());
        let (code, _, err) = run(ctx, &["quarantine", "remove", &id]);
        assert_eq!(code, super::super::EXIT_ERROR);
        assert!(err.contains("no such entry"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn intel_round_trip() {
        let dir = temp("intel");
        let ctx = Context::from_data_dir(&dir);
        let (code, out, _) = run(ctx.clone(), &["intel", "add", "domain", "c2.example.test", "--confidence", "90", "--tag", "test"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Added"));
        let (code, out, _) = run(ctx.clone(), &["intel", "list"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("c2.example.test") && out.contains("90"));
        let (_, out, _) = run(ctx.clone(), &["intel", "search", "example"]);
        assert!(out.contains("c2.example.test"));
        let (code, _, err) = run(ctx.clone(), &["intel", "add", "wormhole", "x"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        assert!(err.contains("wormhole"));

        let exported = dir.join("intel-export.json");
        let (code, _, _) = run(ctx.clone(), &["intel", "export", exported.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        let (code, out, _) = run(ctx.clone(), &["intel", "remove", "c2.example.test"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Removed 1"));
        let (code, out, _) = run(ctx.clone(), &["intel", "import", exported.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Imported 1"));
        let (code, out, _) = run(ctx.clone(), &["intel", "stats"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("domain"));
        let (_, out, _) = run(ctx.clone(), &["intel", "export", "--csv"]);
        assert!(out.starts_with("kind,value,confidence,source,tags,description"));
        let (code, _, _) = run(ctx, &["intel", "remove", "nothing.example"]);
        assert_eq!(code, super::super::EXIT_ERROR);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_list_round_trip() {
        let dir = temp("allow");
        let ctx = Context::from_data_dir(&dir);
        let hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let (code, o, e) = run(ctx.clone(), &["allow", "add-hash", hash]);
        assert_eq!(code, EXIT_OK, "out={} err={}", o, e);
        let (code, _, _) = run(ctx.clone(), &["allow", "add-path", "/opt/tools"]);
        assert_eq!(code, EXIT_OK);
        let (code, out, _) = run(ctx.clone(), &["allow", "list"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains(hash) && out.contains("/opt/tools"));
        let (code, _, err) = run(ctx.clone(), &["allow", "add-hash", "abc"]);
        assert_eq!(code, super::super::EXIT_ERROR);
        assert!(err.contains("64-character"));
        let (code, _, _) = run(ctx.clone(), &["allow", "remove", "/opt/tools"]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(ctx.allowlist().paths.len(), 0);
        assert_eq!(ctx.allowlist().hashes.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_get_set_and_reset() {
        let dir = temp("config");
        let ctx = Context::from_data_dir(&dir);
        let (code, out, _) = run(ctx.clone(), &["config", "set", "protection_mode", "aggressive"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("aggressive"));
        let (code, out, _) = run(ctx.clone(), &["config", "get", "protection_mode"]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(out.trim(), "aggressive");
        let (code, _, err) = run(ctx.clone(), &["config", "set", "protection_mode", "berserk"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        assert!(err.contains("berserk"));
        let (code, _, err) = run(ctx.clone(), &["config", "set", "nonsense", "1"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        assert!(err.contains("unknown setting"));
        run(ctx.clone(), &["config", "set", "excluded_extensions", ".TXT, .log"]);
        assert_eq!(ctx.load_config().0.excluded_extensions, vec!["txt".to_string(), "log".to_string()]);
        run(ctx.clone(), &["config", "set", "scan_threads", "3"]);
        assert_eq!(ctx.load_config().0.scan_threads, 3);
        let (code, out, _) = run(ctx.clone(), &["config", "show"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("scan_threads"));
        let (code, _, _) = run(ctx.clone(), &["config", "reset"]);
        assert_eq!(code, super::super::EXIT_USAGE);
        let (code, _, _) = run(ctx.clone(), &["config", "reset", "--yes"]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(ctx.load_config().0.protection_mode, Config::default().protection_mode);
        let (code, out, _) = run(ctx.clone(), &["config", "path"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.trim().ends_with("config.json"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_setting_can_be_read_back() {
        let cfg = Config::default();
        for key in setting_keys() {
            assert!(get_setting(&cfg, key).is_some(), "{}", key);
            assert!(set_setting(&mut cfg.clone(), key, &get_setting(&cfg, key).unwrap()).is_ok(), "{}", key);
        }
    }

    #[test]
    fn signature_rules_are_listed_and_toggled() {
        let dir = temp("rules");
        let ctx = Context::from_data_dir(&dir);
        let (code, out, _) = run(ctx.clone(), &["signatures", "stats"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("rules"));
        let (code, out, _) = run(ctx.clone(), &["signatures", "list", "--limit", "5"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("SIG.EICAR"));

        let custom = r#"[{"id":"CUSTOM.Test","name":"Test rule","score":60,
            "strings":[{"id":"a","text":"hello-world","nocase":true}],"condition":{"them":"any"}}]"#;
        let file = dir.join("custom.json");
        std::fs::write(&file, custom).unwrap();
        let (code, out, _) = run(ctx.clone(), &["signatures", "import", file.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Imported 1"));
        let (code, out, _) = run(ctx.clone(), &["signatures", "list", "--custom"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("CUSTOM.Test"));

        let (code, _, _) = run(ctx.clone(), &["signatures", "disable", "CUSTOM.Test"]);
        assert_eq!(code, EXIT_OK);
        assert!(SignatureDb::load(&ctx.rules_path).find_rule("CUSTOM.Test").unwrap().enabled == false);
        let (code, _, _) = run(ctx.clone(), &["signatures", "enable", "CUSTOM.Test"]);
        assert_eq!(code, EXIT_OK);
        assert!(SignatureDb::load(&ctx.rules_path).find_rule("CUSTOM.Test").unwrap().enabled);

        let (code, _, err) = run(ctx.clone(), &["signatures", "remove", "SIG.EICAR"]);
        assert_eq!(code, super::super::EXIT_ERROR);
        assert!(err.contains("built-in"));
        let (code, _, _) = run(ctx.clone(), &["signatures", "remove", "CUSTOM.Test"]);
        assert_eq!(code, EXIT_OK);
        assert!(SignatureDb::load(&ctx.rules_path).find_rule("CUSTOM.Test").is_none());

        // A rule file without the custom rule leaves the built-ins alone.
        let (code, _, _) = run(ctx.clone(), &["update", file.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert!(SignatureDb::load(&ctx.rules_path).find_rule("CUSTOM.Test").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
