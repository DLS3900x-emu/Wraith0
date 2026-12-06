//! Process-wide logging with an in-memory ring buffer the GUI can tail.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};

/// Log levels ordered by increasing verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s.to_ascii_lowercase().as_str() {
            "error" | "err" => Some(Level::Error),
            "warn" | "warning" => Some(Level::Warn),
            "info" => Some(Level::Info),
            "debug" => Some(Level::Debug),
            "trace" => Some(Level::Trace),
            _ => None,
        }
    }
}

/// A single log record.
#[derive(Debug, Clone)]
pub struct Entry {
    pub seq: u64,
    pub ts: u64,
    pub level: Level,
    pub target: String,
    pub msg: String,
}

struct State {
    level: Level,
    file: Option<File>,
    ring: VecDeque<Entry>,
    quiet: bool,
}

const RING_CAPACITY: usize = 4000;

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static SEQ: AtomicU64 = AtomicU64::new(1);

fn state() -> &'static Mutex<State> {
    STATE.get_or_init(|| {
        Mutex::new(State { level: Level::Info, file: None, ring: VecDeque::new(), quiet: false })
    })
}

/// Set the minimum level that is recorded.
pub fn set_level(level: Level) {
    if let Ok(mut s) = state().lock() {
        s.level = level;
    }
}

pub fn level() -> Level {
    state().lock().map(|s| s.level).unwrap_or(Level::Info)
}

/// Suppress console output (the GUI does this once it owns the terminal).
pub fn set_quiet(quiet: bool) {
    if let Ok(mut s) = state().lock() {
        s.quiet = quiet;
    }
}

/// Mirror log records into a file.
pub fn set_file(path: &std::path::Path) {
    if let Some(parent) = path.parent() {
        let _ = crate::core::fs::ensure_dir(parent);
    }
    if let Ok(f) = File::options().create(true).append(true).open(path) {
        if let Ok(mut s) = state().lock() {
            s.file = Some(f);
        }
    }
}

/// Write a record.
pub fn log(level: Level, target: &str, msg: impl Into<String>) {
    let msg = msg.into();
    let mut s = match state().lock() {
        Ok(s) => s,
        Err(_) => return,
    };
    if level > s.level {
        return;
    }
    let ts = crate::core::time::now_unix();
    let line = format!("{} [{}] {}: {}", crate::core::time::format_unix(ts), level.as_str(), target, msg);
    if !s.quiet {
        let _ = writeln!(std::io::stderr(), "{}", line);
    }
    if let Some(f) = s.file.as_mut() {
        let _ = writeln!(f, "{}", line);
    }
    let entry = Entry { seq: SEQ.fetch_add(1, Ordering::Relaxed), ts, level, target: target.to_string(), msg };
    if s.ring.len() >= RING_CAPACITY {
        s.ring.pop_front();
    }
    s.ring.push_back(entry);
}

pub fn error(msg: impl Into<String>) {
    log(Level::Error, "wraith", msg);
}
pub fn warn(msg: impl Into<String>) {
    log(Level::Warn, "wraith", msg);
}
pub fn info(msg: impl Into<String>) {
    log(Level::Info, "wraith", msg);
}
pub fn debug(msg: impl Into<String>) {
    log(Level::Debug, "wraith", msg);
}
pub fn trace(msg: impl Into<String>) {
    log(Level::Trace, "wraith", msg);
}

/// The most recent `n` records (oldest first).
pub fn recent(n: usize) -> Vec<Entry> {
    let s = match state().lock() {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let skip = s.ring.len().saturating_sub(n);
    s.ring.iter().skip(skip).cloned().collect()
}

/// All records with a sequence number greater than `seq`.
pub fn since(seq: u64) -> Vec<Entry> {
    let s = match state().lock() {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    s.ring.iter().filter(|e| e.seq > seq).cloned().collect()
}

/// Current sequence number (0 when nothing has been logged).
pub fn last_seq() -> u64 {
    SEQ.load(Ordering::Relaxed).saturating_sub(1)
}

/// Log with the calling module as target.
#[macro_export]
macro_rules! wlog {
    ($lvl:ident, $($arg:tt)*) => {
        $crate::core::log::log($crate::core::log::Level::$lvl, module_path!(), format!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_and_levels() {
        set_level(Level::Debug);
        set_quiet(true);
        let before = last_seq();
        log(Level::Info, "test", "hello");
        log(Level::Trace, "test", "should be dropped");
        let entries = since(before);
        assert!(entries.iter().any(|e| e.msg == "hello"));
        assert!(!entries.iter().any(|e| e.msg == "should be dropped"));
        assert!(entries.iter().all(|e| e.seq > before));
        set_level(Level::Info);
    }

    #[test]
    fn level_parsing() {
        assert_eq!(Level::parse("WARN"), Some(Level::Warn));
        assert_eq!(Level::parse("nope"), None);
        assert!(Level::Error < Level::Trace);
    }
}
