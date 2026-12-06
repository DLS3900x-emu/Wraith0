//! Persistent user configuration.

use crate::core::json::Json;
use crate::core::platform;
use std::path::Path;

/// How Wraith reacts to a confirmed detection in real time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionMode {
    /// Alert only — nothing is touched.
    Monitor,
    /// Malicious files are moved to the quarantine vault.
    Quarantine,
    /// Quarantine plus process termination and network blocking.
    Aggressive,
}

impl ProtectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectionMode::Monitor => "monitor",
            ProtectionMode::Quarantine => "quarantine",
            ProtectionMode::Aggressive => "aggressive",
        }
    }

    pub fn parse(s: &str) -> Option<ProtectionMode> {
        match s.to_ascii_lowercase().as_str() {
            "monitor" | "detect" | "alert" => Some(ProtectionMode::Monitor),
            "quarantine" | "auto" => Some(ProtectionMode::Quarantine),
            "aggressive" | "block" | "paranoid" => Some(ProtectionMode::Aggressive),
            _ => None,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            ProtectionMode::Monitor => "Alert only. Nothing is moved, killed or blocked.",
            ProtectionMode::Quarantine => "Malicious files are isolated in the encrypted vault.",
            ProtectionMode::Aggressive => "Quarantine, terminate the owning process and block its C2.",
        }
    }
}

/// Everything the user can tune. Unknown keys in the file are preserved on
/// save so newer builds do not lose settings.
#[derive(Debug, Clone)]
pub struct Config {
    pub realtime_enabled: bool,
    pub protection_mode: ProtectionMode,
    pub sensor_fs: bool,
    pub sensor_process: bool,
    pub sensor_network: bool,
    pub sensor_persistence: bool,
    pub sensor_memory: bool,
    pub watch_paths: Vec<String>,
    pub exclusions: Vec<String>,
    pub excluded_extensions: Vec<String>,
    pub scan_archives: bool,
    pub max_file_size_mb: u64,
    pub scan_threads: usize,
    pub heuristics_level: u8,
    pub kill_on_detect: bool,
    pub block_network_on_detect: bool,
    pub auto_remediate_persistence: bool,
    pub log_level: String,
    pub start_minimized: bool,
    pub minimize_to_tray: bool,
    pub notifications: bool,
    pub ui_scale: f32,
    pub theme_accent: String,
    pub scan_follow_symlinks: bool,
    pub extra: Vec<(String, Json)>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            realtime_enabled: true,
            protection_mode: ProtectionMode::Quarantine,
            sensor_fs: true,
            sensor_process: true,
            sensor_network: true,
            sensor_persistence: true,
            sensor_memory: false,
            watch_paths: platform::default_watch_paths().iter().map(|p| p.to_string_lossy().into_owned()).collect(),
            exclusions: Vec::new(),
            excluded_extensions: Vec::new(),
            scan_archives: true,
            max_file_size_mb: 128,
            scan_threads: crate::core::threadpool::default_workers(),
            heuristics_level: 2,
            kill_on_detect: true,
            block_network_on_detect: false,
            auto_remediate_persistence: false,
            log_level: "info".into(),
            start_minimized: false,
            minimize_to_tray: true,
            notifications: true,
            ui_scale: 1.0,
            theme_accent: "teal".into(),
            scan_follow_symlinks: false,
            extra: Vec::new(),
        }
    }
}

impl Config {
    /// Load the configuration from disk, falling back to defaults.
    pub fn load() -> Config {
        let path = platform::config_file();
        match Config::load_from(&path) {
            Ok(c) => c,
            Err(e) => {
                if path.exists() {
                    crate::core::log::warn(format!("config: {} (using defaults)", e));
                }
                Config::default()
            }
        }
    }

    pub fn load_from(path: &Path) -> Result<Config, String> {
        let text = std::fs::read(path).map_err(|e| e.to_string())?;
        let json = Json::parse_bytes(&text)?;
        Ok(Config::from_json(&json))
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_to(&platform::config_file())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let text = self.to_json().to_string_pretty();
        crate::core::fs::write_atomic(path, text.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn from_json(j: &Json) -> Config {
        let mut c = Config::default();
        let known = [
            "realtime_enabled", "protection_mode", "sensor_fs", "sensor_process", "sensor_network",
            "sensor_persistence", "sensor_memory", "watch_paths", "exclusions", "excluded_extensions",
            "scan_archives", "max_file_size_mb", "scan_threads", "heuristics_level", "kill_on_detect",
            "block_network_on_detect", "auto_remediate_persistence", "log_level", "start_minimized",
            "minimize_to_tray", "notifications", "ui_scale", "theme_accent", "scan_follow_symlinks",
        ];
        if let Some(v) = j.get_bool("realtime_enabled") {
            c.realtime_enabled = v;
        }
        if let Some(v) = j.get_str("protection_mode").and_then(ProtectionMode::parse) {
            c.protection_mode = v;
        }
        if let Some(v) = j.get_bool("sensor_fs") {
            c.sensor_fs = v;
        }
        if let Some(v) = j.get_bool("sensor_process") {
            c.sensor_process = v;
        }
        if let Some(v) = j.get_bool("sensor_network") {
            c.sensor_network = v;
        }
        if let Some(v) = j.get_bool("sensor_persistence") {
            c.sensor_persistence = v;
        }
        if let Some(v) = j.get_bool("sensor_memory") {
            c.sensor_memory = v;
        }
        match j.get("watch_paths") {
            Some(Json::Arr(items)) => {
                c.watch_paths = items.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
            }
            Some(Json::Str(s)) => c.watch_paths = vec![s.clone()],
            _ => {}
        }
        if let Some(v) = j.get_array("exclusions") {
            c.exclusions = v.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        }
        if let Some(v) = j.get_array("excluded_extensions") {
            c.excluded_extensions =
                v.iter().filter_map(|x| x.as_str().map(|s| s.trim_start_matches('.').to_ascii_lowercase())).collect();
        }
        if let Some(v) = j.get_bool("scan_archives") {
            c.scan_archives = v;
        }
        if let Some(v) = j.get_u64("max_file_size_mb") {
            c.max_file_size_mb = v.clamp(1, 4096);
        }
        if let Some(v) = j.get_u64("scan_threads") {
            c.scan_threads = (v as usize).clamp(1, 64);
        }
        if let Some(v) = j.get_u64("heuristics_level") {
            c.heuristics_level = (v as u8).min(3);
        }
        if let Some(v) = j.get_bool("kill_on_detect") {
            c.kill_on_detect = v;
        }
        if let Some(v) = j.get_bool("block_network_on_detect") {
            c.block_network_on_detect = v;
        }
        if let Some(v) = j.get_bool("auto_remediate_persistence") {
            c.auto_remediate_persistence = v;
        }
        if let Some(v) = j.get_str("log_level") {
            c.log_level = v.to_string();
        }
        if let Some(v) = j.get_bool("start_minimized") {
            c.start_minimized = v;
        }
        if let Some(v) = j.get_bool("minimize_to_tray") {
            c.minimize_to_tray = v;
        }
        if let Some(v) = j.get_bool("notifications") {
            c.notifications = v;
        }
        if let Some(v) = j.get_f64("ui_scale") {
            c.ui_scale = (v as f32).clamp(0.75, 3.0);
        }
        if let Some(v) = j.get_str("theme_accent") {
            c.theme_accent = v.to_string();
        }
        if let Some(v) = j.get_bool("scan_follow_symlinks") {
            c.scan_follow_symlinks = v;
        }
        if let Some(pairs) = j.as_object() {
            for (k, v) in pairs {
                if !known.contains(&k.as_str()) {
                    c.extra.push((k.clone(), v.clone()));
                }
            }
        }
        c
    }

    pub fn to_json(&self) -> Json {
        let mut j = Json::obj(vec![
            ("realtime_enabled", Json::Bool(self.realtime_enabled)),
            ("protection_mode", Json::str(self.protection_mode.as_str())),
            ("sensor_fs", Json::Bool(self.sensor_fs)),
            ("sensor_process", Json::Bool(self.sensor_process)),
            ("sensor_network", Json::Bool(self.sensor_network)),
            ("sensor_persistence", Json::Bool(self.sensor_persistence)),
            ("sensor_memory", Json::Bool(self.sensor_memory)),
            ("watch_paths", Json::from(self.watch_paths.clone())),
            ("exclusions", Json::from(self.exclusions.clone())),
            ("excluded_extensions", Json::from(self.excluded_extensions.clone())),
            ("scan_archives", Json::Bool(self.scan_archives)),
            ("max_file_size_mb", Json::from(self.max_file_size_mb)),
            ("scan_threads", Json::from(self.scan_threads)),
            ("heuristics_level", Json::from(self.heuristics_level as u64)),
            ("kill_on_detect", Json::Bool(self.kill_on_detect)),
            ("block_network_on_detect", Json::Bool(self.block_network_on_detect)),
            ("auto_remediate_persistence", Json::Bool(self.auto_remediate_persistence)),
            ("log_level", Json::str(self.log_level.clone())),
            ("start_minimized", Json::Bool(self.start_minimized)),
            ("minimize_to_tray", Json::Bool(self.minimize_to_tray)),
            ("notifications", Json::Bool(self.notifications)),
            ("ui_scale", Json::from(self.ui_scale as f64)),
            ("theme_accent", Json::str(self.theme_accent.clone())),
            ("scan_follow_symlinks", Json::Bool(self.scan_follow_symlinks)),
        ]);
        for (k, v) in &self.extra {
            j.set(k, v.clone());
        }
        j
    }

    /// True when `path` is excluded by path prefix or exact match.
    pub fn is_excluded(&self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        self.exclusions.iter().any(|e| {
            let e = e.trim().to_ascii_lowercase();
            !e.is_empty() && (lower == e || lower.starts_with(&e) || (e.ends_with('*') && lower.starts_with(e.trim_end_matches('*'))))
        })
    }

    /// True when the file's extension is excluded.
    pub fn is_extension_excluded(&self, ext: &str) -> bool {
        self.excluded_extensions.iter().any(|e| e == ext)
    }

    /// Maximum file size in bytes.
    pub fn max_file_size(&self) -> u64 {
        self.max_file_size_mb.saturating_mul(1024 * 1024)
    }

    /// Apply the configured log level.
    pub fn apply_log_level(&self) {
        if let Some(l) = crate::core::log::Level::parse(&self.log_level) {
            crate::core::log::set_level(l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut c = Config::default();
        c.protection_mode = ProtectionMode::Aggressive;
        c.watch_paths = vec!["/tmp/a".into(), "/tmp/b".into()];
        c.exclusions = vec!["/opt/app".into()];
        c.max_file_size_mb = 42;
        c.heuristics_level = 3;
        c.ui_scale = 1.5;
        let text = c.to_json().to_string_pretty();
        let back = Config::from_json(&Json::parse(&text).unwrap());
        assert_eq!(back.protection_mode, ProtectionMode::Aggressive);
        assert_eq!(back.watch_paths, c.watch_paths);
        assert_eq!(back.exclusions, c.exclusions);
        assert_eq!(back.max_file_size_mb, 42);
        assert_eq!(back.heuristics_level, 3);
        assert_eq!(back.ui_scale, 1.5);
    }

    #[test]
    fn clamps_and_defaults() {
        let j = Json::parse(r#"{"max_file_size_mb": 999999, "scan_threads": 0, "heuristics_level": 9, "protection_mode": "weird"}"#).unwrap();
        let c = Config::from_json(&j);
        assert_eq!(c.max_file_size_mb, 4096);
        assert_eq!(c.scan_threads, 1);
        assert_eq!(c.heuristics_level, 3);
        assert_eq!(c.protection_mode, Config::default().protection_mode);
    }

    #[test]
    fn preserves_unknown_keys() {
        let j = Json::parse(r#"{"future_option": {"x": 1}}"#).unwrap();
        let c = Config::from_json(&j);
        assert_eq!(c.extra.len(), 1);
        assert!(c.to_json().get("future_option").is_some());
    }

    #[test]
    fn exclusion_matching() {
        let mut c = Config::default();
        c.exclusions = vec!["/opt/app".into(), "C:\\Games\\*".into()];
        assert!(c.is_excluded("/opt/app/bin/x"));
        assert!(c.is_excluded("/OPT/APP"));
        assert!(!c.is_excluded("/opt/other"));
        assert!(c.is_excluded("c:\\games\\foo.exe"));
        c.excluded_extensions = vec!["log".into()];
        assert!(c.is_extension_excluded("log"));
        assert!(!c.is_extension_excluded("exe"));
    }

    #[test]
    fn save_and_load_file() {
        let dir = std::env::temp_dir().join(format!("wraith-cfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("config.json");
        let mut c = Config::default();
        c.log_level = "debug".into();
        c.save_to(&p).unwrap();
        let back = Config::load_from(&p).unwrap();
        assert_eq!(back.log_level, "debug");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_paths_array() {
        let j = Json::parse(r#"{"watch_paths": ["/a", "/b"]}"#).unwrap();
        let c = Config::from_json(&j);
        assert_eq!(c.watch_paths, vec!["/a".to_string(), "/b".to_string()]);
    }
}
