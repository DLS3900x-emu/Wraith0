//! File system change detection.
//!
//! A polling watcher is used on purpose: it needs no platform specific
//! bindings, works the same on every file system (including network shares)
//! and cannot be blinded by a kernel API the malware knows about. The cost is
//! a short delay, which is irrelevant for a scanner.

use crate::core::fs as cfs;
use crate::core::time;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Created,
    Modified,
    Deleted,
}

impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Change::Created => "created",
            Change::Modified => "modified",
            Change::Deleted => "deleted",
        }
    }
}

/// One observed change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub path: PathBuf,
    pub change: Change,
    pub time: u64,
    pub size: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: u64,
    size: u64,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(Stamp {
        // Nanosecond resolution so that quick rewrites of the same length
        // are still noticed.
        modified: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0),
        size: meta.len(),
    })
}

/// Watches a set of directory trees by diffing snapshots.
pub struct Poller {
    roots: Vec<PathBuf>,
    opts: cfs::WalkOptions,
    seen: HashMap<PathBuf, Stamp>,
    /// How many changes one poll may report.
    pub max_events: usize,
}

impl Poller {
    pub fn new(roots: Vec<PathBuf>, opts: cfs::WalkOptions) -> Poller {
        Poller { roots, opts, seen: HashMap::new(), max_events: 4096 }
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    fn snapshot(&self) -> HashMap<PathBuf, Stamp> {
        let mut map = HashMap::new();
        for root in &self.roots {
            match std::fs::metadata(root) {
                Ok(m) if m.is_dir() => cfs::walk(root, &self.opts, |p, meta, is_dir| {
                    if !is_dir && meta.is_file() {
                        if let Some(s) = stamp(p) {
                            map.insert(p.to_path_buf(), s);
                        }
                    }
                }),
                Ok(m) if m.is_file() => {
                    if let Some(s) = stamp(root) {
                        map.insert(root.clone(), s);
                    }
                }
                _ => {}
            }
        }
        map
    }

    /// Take the first snapshot without reporting anything.
    pub fn prime(&mut self) {
        self.seen = self.snapshot();
    }

    /// Number of files currently tracked.
    pub fn tracked(&self) -> usize {
        self.seen.len()
    }

    /// Compare the current state with the previous snapshot.
    pub fn poll(&mut self) -> Vec<Event> {
        let now = time::now_unix();
        let current = self.snapshot();
        let mut out = Vec::new();
        for (path, s) in &current {
            match self.seen.get(path) {
                None => out.push(Event { path: path.clone(), change: Change::Created, time: now, size: s.size }),
                Some(old) if old != s => {
                    out.push(Event { path: path.clone(), change: Change::Modified, time: now, size: s.size })
                }
                Some(_) => {}
            }
        }
        for path in self.seen.keys() {
            if !current.contains_key(path) {
                out.push(Event { path: path.clone(), change: Change::Deleted, time: now, size: 0 });
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out.truncate(self.max_events);
        self.seen = current;
        out
    }

    /// Poll until `stop` is set, sleeping `interval` between polls.
    pub fn run<F: FnMut(&Event)>(&mut self, interval: std::time::Duration, stop: &AtomicBool, mut f: F) {
        self.prime();
        while !stop.load(Ordering::Relaxed) {
            let mut slept = std::time::Duration::ZERO;
            while slept < interval && !stop.load(Ordering::Relaxed) {
                let step = std::time::Duration::from_millis(50);
                std::thread::sleep(step);
                slept += step;
            }
            for e in self.poll() {
                f(&e);
            }
        }
    }
}

/// Directories worth watching on this machine.
pub fn default_roots() -> Vec<PathBuf> {
    crate::core::platform::default_watch_paths()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::rng;

    fn temp(tag: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("wraith-watch-{}-{}", tag, rng::hex_id(6)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn detects_create_modify_delete() {
        let dir = temp("basic");
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.join("existing.txt"), b"one").unwrap();

        let mut p = Poller::new(vec![dir.clone()], cfs::WalkOptions::default());
        p.prime();
        assert_eq!(p.tracked(), 1);
        assert!(p.poll().is_empty());

        std::fs::write(sub.join("new.bin"), b"payload").unwrap();
        let ev = p.poll();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].change, Change::Created);
        assert_eq!(ev[0].path, sub.join("new.bin"));
        assert_eq!(ev[0].size, 7);
        assert!(ev[0].time > 0);
        assert!(p.poll().is_empty());

        std::fs::write(sub.join("new.bin"), b"longer payload").unwrap();
        let ev = p.poll();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].change, Change::Modified);

        std::fs::remove_file(sub.join("new.bin")).unwrap();
        let ev = p.poll();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].change, Change::Deleted);

        // Directories themselves are not events.
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        assert!(p.poll().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watches_single_files_and_missing_roots() {
        let dir = temp("single");
        let f = dir.join("a.txt");
        std::fs::write(&f, b"x").unwrap();
        let mut p = Poller::new(vec![f.clone(), dir.join("nope")], cfs::WalkOptions::default());
        p.prime();
        assert_eq!(p.tracked(), 1);
        std::fs::write(&f, b"xy").unwrap();
        let ev = p.poll();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].change, Change::Modified);
        assert_eq!(p.roots().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_stops_when_asked() {
        let dir = temp("run");
        let mut p = Poller::new(vec![dir.clone()], cfs::WalkOptions::default());
        let stop = AtomicBool::new(true);
        let mut seen = 0;
        // With `stop` already set the loop must return immediately.
        p.run(std::time::Duration::from_millis(50), &stop, |_| seen += 1);
        assert_eq!(seen, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_roots_exist_or_are_absent_without_panicking() {
        for r in default_roots() {
            let _ = std::fs::metadata(&r);
        }
    }
}
