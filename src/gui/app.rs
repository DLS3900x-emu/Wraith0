//! The application: what the window shows and what it does when the user
//! asks for something. Everything here is plain state and functions, so the
//! whole interface can be driven without a window (see the tests).

use super::canvas::{Canvas, Color, Rect};
use super::icons;
use super::input::{FrameInput, InputEvent, Key, Mods};
use super::pages;
use super::theme::{size, space, theme};
use super::ui::{FontId, Ui};
use crate::cli::Context;
use crate::core::config::{Config, ProtectionMode};
use crate::core::{fs as cfs, platform, text, threadpool, time};
use crate::quarantine::Entry;
use crate::realtime::{Event, Realtime, Stats};
use crate::scan::engine::Engine;
use crate::scan::models::{ScanReport, Severity, Verdict};
use crate::scan::signatures::{DbStats, SignatureDb};
use crate::sys::info::{self, SystemInfo};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Ids of the widgets that are not tied to one page.
pub const NAV: u64 = 0x0100;
pub const FIELD_CUSTOM: u64 = 0x0300;
pub const FIELD_EXCLUSION: u64 = 0x0301;
pub const FIELD_EXTENSION: u64 = 0x0302;

pub const DEFAULT_SIZE: (u32, u32) = (1180, 760);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Dashboard = 0,
    Scan = 1,
    Protection = 2,
    Quarantine = 3,
    Settings = 4,
    About = 5,
}

impl Page {
    pub const ALL: [Page; 6] = [Page::Dashboard, Page::Scan, Page::Protection, Page::Quarantine, Page::Settings, Page::About];

    /// The high bits of every widget id on this page.
    pub fn base(self) -> u64 {
        ((self as u64) + 1) << 32
    }

    pub fn title(self) -> &'static str {
        match self {
            Page::Dashboard => "Dashboard",
            Page::Scan => "Scan",
            Page::Protection => "Protection",
            Page::Quarantine => "Quarantine",
            Page::Settings => "Settings",
            Page::About => "About",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Page::Dashboard => "What Wraith is doing right now",
            Page::Scan => "Look for remote access trojans and other malware",
            Page::Protection => "Watch files, processes and the network in real time",
            Page::Quarantine => "Files held in the encrypted vault",
            Page::Settings => "How Wraith scans and what it does with what it finds",
            Page::About => "Version, paths and licences",
        }
    }

    pub fn icon(self) -> fn(&mut Canvas, f32, f32, f32, Color) {
        match self {
            Page::Dashboard => icons::grid,
            Page::Scan => icons::search,
            Page::Protection => icons::radar,
            Page::Quarantine => icons::lock,
            Page::Settings => icons::gear,
            Page::About => icons::info,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    pub until: Instant,
}

/// A single-line text input and its caret.
#[derive(Clone, Debug, Default)]
pub struct Field {
    pub text: String,
    /// Byte offset, always on a character boundary.
    pub cursor: usize,
}

impl Field {
    pub fn insert(&mut self, c: char) {
        if self.cursor > self.text.len() || !self.text.is_char_boundary(self.cursor) {
            self.cursor = self.text.len();
        }
        self.text.insert(self.cursor, c);
        self.cursor += c.len_utf8();
    }

    pub fn backspace(&mut self) {
        if let Some(c) = self.text[..self.cursor].chars().next_back() {
            self.cursor -= c.len_utf8();
            self.text.remove(self.cursor);
        }
    }

    pub fn delete(&mut self) {
        if let Some(c) = self.text[self.cursor..].chars().next() {
            self.text.replace_range(self.cursor..self.cursor + c.len_utf8(), "");
        }
    }

    pub fn left(&mut self) {
        if let Some(c) = self.text[..self.cursor].chars().next_back() {
            self.cursor -= c.len_utf8();
        }
    }

    pub fn right(&mut self) {
        if let Some(c) = self.text[self.cursor..].chars().next() {
            self.cursor += c.len_utf8();
        }
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.text.len();
    }

    pub fn take(&mut self) -> String {
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanKind {
    Quick,
    Full,
    Custom,
}

impl ScanKind {
    pub fn label(self) -> &'static str {
        match self {
            ScanKind::Quick => "Quick",
            ScanKind::Full => "Full",
            ScanKind::Custom => "Folder",
        }
    }
}

/// Numbers from a running scan, read without blocking the workers.
#[derive(Clone, Debug, Default)]
pub struct ScanProgress {
    pub collecting: bool,
    pub collected: usize,
    pub total: usize,
    pub done: usize,
    pub clean: usize,
    pub skipped: usize,
    pub errors: usize,
    pub bytes: u64,
    pub current: String,
    pub finished: bool,
    pub cancelled: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A scan running on worker threads. It walks the roots itself, so the
/// interface never waits for a directory listing to finish.
pub struct ScanJob {
    engine: Engine,
    roots: Vec<PathBuf>,
    config: Config,
    files: RwLock<Vec<PathBuf>>,
    collected: AtomicBool,
    collected_count: AtomicUsize,
    next: AtomicUsize,
    done: AtomicUsize,
    clean: AtomicUsize,
    skipped: AtomicUsize,
    errors: AtomicUsize,
    bytes: AtomicU64,
    cancel: AtomicBool,
    finished: AtomicBool,
    active: AtomicUsize,
    found: Mutex<Vec<ScanReport>>,
    current: Mutex<String>,
}

impl ScanJob {
    /// Start the walker and the workers. Failing to start a thread is an
    /// error, not a crash: the caller reports it and the scan does not run.
    pub fn start(engine: Engine, roots: Vec<PathBuf>, config: Config, workers: usize) -> Result<(Arc<ScanJob>, Vec<JoinHandle<()>>), String> {
        let workers = workers.clamp(1, 32);
        let job = Arc::new(ScanJob {
            engine,
            roots,
            config,
            files: RwLock::new(Vec::new()),
            collected: AtomicBool::new(false),
            collected_count: AtomicUsize::new(0),
            next: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            clean: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            active: AtomicUsize::new(workers + 1),
            found: Mutex::new(Vec::new()),
            current: Mutex::new(String::new()),
        });
        let mut handles = Vec::with_capacity(workers + 1);
        let spawned = (|| -> Result<(), String> {
            let j = Arc::clone(&job);
            let handle = std::thread::Builder::new()
                .name("wraith-scan-walk".into())
                .spawn(move || j.collect())
                .map_err(|e| format!("cannot start the file walker: {}", e))?;
            handles.push(handle);
            for i in 0..workers {
                let j = Arc::clone(&job);
                let handle = std::thread::Builder::new()
                    .name(format!("wraith-scan-{}", i))
                    .spawn(move || j.work())
                    .map_err(|e| format!("cannot start a scan worker: {}", e))?;
                handles.push(handle);
            }
            Ok(())
        })();
        if let Err(e) = spawned {
            job.cancel.store(true, Ordering::Release);
            job.finished.store(true, Ordering::Release);
            for h in handles {
                let _ = h.join();
            }
            return Err(e);
        }
        Ok((job, handles))
    }

    fn leave(&self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.finished.store(true, Ordering::Release);
        }
    }

    fn collect(&self) {
        let mut files = Vec::new();
        for root in &self.roots {
            walk_files(root, &self.config, &self.cancel, &mut files, &self.collected_count);
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
        }
        files.sort();
        files.dedup();
        if let Ok(mut slot) = self.files.write() {
            *slot = files;
        }
        self.collected.store(true, Ordering::Release);
        self.leave();
    }

    fn work(&self) {
        while !self.collected.load(Ordering::Acquire) {
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            let path = match self.files.read() {
                Ok(files) => match files.get(i) {
                    Some(p) => p.clone(),
                    None => break,
                },
                Err(_) => break,
            };
            *lock(&self.current) = cfs::path_str(&path);
            let r = self.engine.scan_file_safe(&path);
            self.bytes.fetch_add(r.size, Ordering::Relaxed);
            if r.skipped.is_some() {
                self.skipped.fetch_add(1, Ordering::Relaxed);
            } else {
                if r.verdict == Verdict::Clean {
                    self.clean.fetch_add(1, Ordering::Relaxed);
                }
                if !r.errors.is_empty() {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                }
                if r.verdict != Verdict::Clean {
                    lock(&self.found).push(r);
                }
            }
            self.done.fetch_add(1, Ordering::Relaxed);
        }
        self.leave();
    }

    pub fn progress(&self) -> ScanProgress {
        ScanProgress {
            collecting: !self.collected.load(Ordering::Acquire),
            collected: self.collected_count.load(Ordering::Relaxed),
            total: self.files.read().map(|f| f.len()).unwrap_or(0),
            done: self.done.load(Ordering::Relaxed),
            clean: self.clean.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            current: lock(&self.current).clone(),
            cancelled: self.cancel.load(Ordering::Relaxed),
            finished: self.finished.load(Ordering::Acquire),
        }
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn take_findings(&self) -> Vec<ScanReport> {
        std::mem::take(&mut *lock(&self.found))
    }
}

/// List every file under `root` that the configuration does not exclude,
/// honouring the cancel flag.
fn walk_files(root: &Path, config: &Config, cancel: &AtomicBool, out: &mut Vec<PathBuf>, counter: &AtomicUsize) {
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd.flatten() {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if ft.is_symlink() && !config.scan_follow_symlinks {
                continue;
            }
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let s = cfs::path_str(&path);
                let ext = cfs::extension(&path).to_ascii_lowercase();
                if config.is_excluded(&s) || config.is_extension_excluded(&ext) {
                    continue;
                }
                out.push(path);
                counter.fetch_add(1, Ordering::Relaxed);
                seen += 1;
                if seen >= 4_000_000 {
                    return;
                }
            }
        }
    }
}

pub struct ScanState {
    pub kind: ScanKind,
    pub custom: Field,
    pub job: Option<Arc<ScanJob>>,
    pub handles: Vec<JoinHandle<()>>,
    pub reports: Vec<ScanReport>,
    pub selected: Option<usize>,
    pub filter: usize,
    pub progress: ScanProgress,
    pub started_ms: u64,
    pub finished_ms: Option<u64>,
    pub list_scroll: f32,
    pub detail_scroll: f32,
    /// Set once a scan has run, so the dashboard can show its totals.
    pub last_total: usize,
    pub last_threats: usize,
    pub last_bytes: u64,
}

impl ScanState {
    fn new() -> ScanState {
        ScanState {
            kind: ScanKind::Quick,
            custom: Field::default(),
            job: None,
            handles: Vec::new(),
            reports: Vec::new(),
            selected: None,
            filter: 0,
            progress: ScanProgress::default(),
            started_ms: 0,
            finished_ms: None,
            list_scroll: 0.0,
            detail_scroll: 0.0,
            last_total: 0,
            last_threats: 0,
            last_bytes: 0,
        }
    }

    pub fn running(&self) -> bool {
        self.job.is_some()
    }

    /// Indices of the reports that pass the current filter.
    pub fn visible(&self) -> Vec<usize> {
        self.reports
            .iter()
            .enumerate()
            .filter(|(_, r)| match self.filter {
                1 => r.verdict == Verdict::Malicious,
                2 => r.verdict == Verdict::Suspicious,
                _ => true,
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn malicious(&self) -> usize {
        self.reports.iter().filter(|r| r.verdict == Verdict::Malicious).count()
    }

    pub fn suspicious(&self) -> usize {
        self.reports.iter().filter(|r| r.verdict == Verdict::Suspicious).count()
    }
}

pub struct App {
    pub page: Page,
    pub size: (u32, u32),
    pub scale: f32,
    pub quit: bool,
    pub dirty: bool,
    pub started: Instant,
    pub ctx: Context,
    pub config: Config,
    pub config_note: Option<String>,
    pub protection: Option<Arc<Realtime>>,
    pub stopping: Option<Arc<AtomicBool>>,
    pub restart_after_stop: bool,
    pub events: Vec<Event>,
    pub last_seq: u64,
    pub stats: Stats,
    pub events_scroll: f32,
    pub sys: SystemInfo,
    pub db: DbStats,
    pub scan: ScanState,
    pub vault: Vec<Entry>,
    pub vault_selected: Option<usize>,
    pub vault_scroll: f32,
    pub vault_total: u64,
    pub vault_tampered: bool,
    pub new_exclusion: Field,
    pub new_extension: Field,
    pub settings_dirty: bool,
    pub settings_scroll: f32,
    pub toast: Option<Toast>,
    pub regions: Vec<(u64, Rect)>,
    pub input: FrameInput,
    pub press: Option<u64>,
    pub focus: Option<u64>,
    last_poll: Instant,
    last_sys: Instant,
}

impl App {
    pub fn new() -> App {
        App::with_context(Context::default())
    }

    pub fn with_context(ctx: Context) -> App {
        let (config, config_note) = ctx.load_config();
        let db = SignatureDb::load(&ctx.rules_path).stats();
        let mut app = App {
            page: Page::Dashboard,
            size: DEFAULT_SIZE,
            scale: 1.0,
            quit: false,
            dirty: true,
            started: Instant::now(),
            ctx,
            config,
            config_note,
            protection: None,
            stopping: None,
            restart_after_stop: false,
            events: Vec::new(),
            last_seq: 0,
            stats: Stats::default(),
            events_scroll: 0.0,
            sys: info::collect(),
            db,
            scan: ScanState::new(),
            vault: Vec::new(),
            vault_selected: None,
            vault_scroll: 0.0,
            vault_total: 0,
            vault_tampered: false,
            new_exclusion: Field::default(),
            new_extension: Field::default(),
            settings_dirty: false,
            settings_scroll: 0.0,
            toast: None,
            regions: Vec::new(),
            input: FrameInput::default(),
            press: None,
            focus: None,
            last_poll: Instant::now(),
            last_sys: Instant::now(),
        };
        app.refresh_vault();
        app
    }

    pub fn logical_size(&self) -> (f32, f32) {
        (self.size.0 as f32 / self.scale, self.size.1 as f32 / self.scale)
    }

    // ---- events ---------------------------------------------------------

    pub fn handle(&mut self, e: &InputEvent) {
        match e {
            InputEvent::Resize { width, height, scale } => {
                self.size = (*width, *height);
                self.scale = if scale.is_finite() && *scale > 0.0 { *scale } else { 1.0 };
                self.dirty = true;
            }
            InputEvent::Close => self.quit = true,
            InputEvent::KeyDown { key, mods, .. } => {
                self.on_key(*key, *mods);
                self.dirty = true;
            }
            InputEvent::KeyUp { .. } | InputEvent::Focus(_) => {}
            other => {
                self.input.feed(other);
                self.dirty = true;
            }
        }
    }

    fn field_mut(&mut self, id: u64) -> Option<&mut Field> {
        match id {
            FIELD_CUSTOM => Some(&mut self.scan.custom),
            FIELD_EXCLUSION => Some(&mut self.new_exclusion),
            FIELD_EXTENSION => Some(&mut self.new_extension),
            _ => None,
        }
    }

    fn on_key(&mut self, key: Key, mods: Mods) {
        if FrameInput::cmd(mods) {
            match key {
                Key::Char('q') => self.quit = true,
                Key::Char(c @ '1'..='6') => self.set_page(Page::ALL[c as usize - '1' as usize]),
                _ => {}
            }
            return;
        }
        if let Some(id) = self.focus {
            if let Some(field) = self.field_mut(id) {
                match key {
                    Key::Char(c) => field.insert(c),
                    Key::Backspace => field.backspace(),
                    Key::Delete => field.delete(),
                    Key::Left => field.left(),
                    Key::Right => field.right(),
                    Key::Home => field.home(),
                    Key::End => field.end(),
                    Key::Escape => self.focus = None,
                    Key::Tab => {
                        self.focus = Some(match id {
                            FIELD_CUSTOM => FIELD_EXCLUSION,
                            FIELD_EXCLUSION => FIELD_EXTENSION,
                            _ => FIELD_CUSTOM,
                        });
                    }
                    Key::Enter => match id {
                        FIELD_CUSTOM => self.start_scan(ScanKind::Custom),
                        FIELD_EXCLUSION => self.add_exclusion(),
                        _ => self.add_extension(),
                    },
                    _ => {}
                }
                return;
            }
        }
        match key {
            Key::Escape => {
                if self.scan.running() {
                    self.cancel_scan();
                } else {
                    self.scan.selected = None;
                    self.vault_selected = None;
                }
            }
            Key::F(5) => {
                self.refresh_vault();
                self.sys = info::collect();
                self.db = SignatureDb::load(&self.ctx.rules_path).stats();
            }
            Key::Up | Key::Down => self.move_selection(key == Key::Down),
            _ => {}
        }
    }

    fn move_selection(&mut self, down: bool) {
        let step = if down { 1isize } else { -1 };
        match self.page {
            Page::Scan => {
                let visible = self.scan.visible();
                if visible.is_empty() {
                    return;
                }
                let pos = self.scan.selected.and_then(|s| visible.iter().position(|&i| i == s));
                let next = match pos {
                    Some(p) => (p as isize + step).clamp(0, visible.len() as isize - 1) as usize,
                    None => 0,
                };
                self.scan.selected = Some(visible[next]);
                self.scan.detail_scroll = 0.0;
            }
            Page::Quarantine => {
                if self.vault.is_empty() {
                    return;
                }
                let next = match self.vault_selected {
                    Some(p) => (p as isize + step).clamp(0, self.vault.len() as isize - 1) as usize,
                    None => 0,
                };
                self.vault_selected = Some(next);
            }
            _ => {}
        }
    }

    pub fn set_page(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            self.focus = None;
            self.dirty = true;
            if page == Page::Quarantine {
                self.refresh_vault();
            }
        }
    }

    pub fn toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        self.toast = Some(Toast { text: text.into(), kind, until: Instant::now() + Duration::from_secs(5) });
        self.dirty = true;
    }

    /// Background work: pull in scan results, protection events and the
    /// clock. Called every time round the event loop.
    pub fn update(&mut self) {
        self.poll_scan();
        let now = Instant::now();
        if now.duration_since(self.last_poll) >= Duration::from_millis(200) {
            self.last_poll = now;
            self.poll_protection();
            if let Some(t) = &self.toast {
                if now >= t.until {
                    self.toast = None;
                    self.dirty = true;
                }
            }
            if self.focus.is_some() || self.scan.running() {
                self.dirty = true;
            }
        }
        if now.duration_since(self.last_sys) >= Duration::from_secs(5) {
            self.last_sys = now;
            self.sys = info::collect();
            self.dirty = true;
        }
    }

    /// How long the event loop may sleep before the next `update`.
    pub fn next_wait_ms(&self) -> u32 {
        if self.scan.running() || self.protection.is_some() {
            30
        } else {
            200
        }
    }

    pub fn shutdown(&mut self) {
        if let Some(job) = self.scan.job.take() {
            job.cancel();
        }
        for h in self.scan.handles.drain(..) {
            let _ = h.join();
        }
        if let Some(rt) = self.protection.take() {
            rt.stop();
        }
    }

    // ---- protection -----------------------------------------------------

    pub fn protection_on(&self) -> bool {
        self.protection.is_some()
    }

    pub fn set_protection(&mut self, on: bool) {
        if on {
            if self.stopping.is_some() {
                self.toast("Protection is still stopping. Try again in a moment.", ToastKind::Warning);
                return;
            }
            if self.protection.is_some() {
                return;
            }
            let rt = Arc::new(Realtime::with_data_dir(
                self.ctx.engine(&self.config),
                self.config.clone(),
                &self.ctx.data_dir,
                Some(&self.ctx.vault_dir),
            ));
            match rt.start() {
                Ok(()) => {
                    self.last_seq = 0;
                    self.stats = rt.stats();
                    self.protection = Some(rt);
                    self.toast("Real-time protection started.", ToastKind::Success);
                }
                Err(e) => self.toast(format!("Cannot start protection: {}", e), ToastKind::Error),
            }
        } else if let Some(rt) = self.protection.take() {
            // Stopping waits for the sensors to finish their current pass;
            // that happens on another thread so the window stays live.
            let done = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&done);
            let spawned = std::thread::Builder::new()
                .name("wraith-stop".into())
                .spawn(move || {
                    rt.stop();
                    flag.store(true, Ordering::Release);
                });
            if spawned.is_ok() {
                self.stopping = Some(done);
            }
            self.toast("Real-time protection stopped.", ToastKind::Info);
        }
        self.dirty = true;
    }

    /// Restart protection so that changed sensors and watch folders apply.
    pub fn restart_protection(&mut self) {
        if self.protection.is_some() {
            self.restart_after_stop = true;
            self.set_protection(false);
        } else if self.stopping.is_some() {
            self.restart_after_stop = true;
        }
    }

    pub fn set_mode(&mut self, mode: ProtectionMode) {
        if self.config.protection_mode == mode {
            return;
        }
        self.config.protection_mode = mode;
        if let Some(rt) = &self.protection {
            rt.set_protection_mode(mode);
        }
        self.save_settings(false);
    }

    fn poll_protection(&mut self) {
        if let Some(done) = &self.stopping {
            if done.load(Ordering::Acquire) {
                self.stopping = None;
                self.dirty = true;
                if self.restart_after_stop {
                    self.restart_after_stop = false;
                    self.set_protection(true);
                }
            }
        }
        if let Some(rt) = &self.protection {
            let stats = rt.stats();
            if stats.files_scanned != self.stats.files_scanned || stats.detections != self.stats.detections {
                self.dirty = true;
            }
            self.stats = stats;
            let fresh = rt.events_since(self.last_seq);
            if !fresh.is_empty() {
                for e in fresh {
                    self.last_seq = self.last_seq.max(e.seq);
                    self.events.push(e);
                }
                if self.events.len() > 1500 {
                    let extra = self.events.len() - 1500;
                    self.events.drain(..extra);
                }
                self.dirty = true;
            }
        }
    }

    /// Detections worth showing on the dashboard.
    pub fn recent_detections(&self, n: usize) -> Vec<&Event> {
        self.events
            .iter()
            .rev()
            .filter(|e| e.severity >= Severity::Medium && e.kind != crate::realtime::EventKind::System)
            .take(n)
            .collect()
    }

    // ---- scanning -------------------------------------------------------

    pub fn start_scan(&mut self, kind: ScanKind) {
        if self.scan.running() {
            return;
        }
        let roots: Vec<PathBuf> = match kind {
            ScanKind::Quick => platform::quick_scan_paths(),
            ScanKind::Full => platform::full_scan_roots(),
            ScanKind::Custom => {
                let p = self.scan.custom.text.trim();
                if p.is_empty() {
                    self.toast("Enter the folder or file to scan.", ToastKind::Warning);
                    return;
                }
                let path = PathBuf::from(p);
                if !path.exists() {
                    self.toast(format!("{}: no such file or directory", p), ToastKind::Error);
                    return;
                }
                vec![path]
            }
        };
        let roots: Vec<PathBuf> = roots.into_iter().filter(|p| p.exists()).collect();
        if roots.is_empty() {
            self.toast("Nothing to scan on this system.", ToastKind::Warning);
            return;
        }
        let workers = if self.config.scan_threads > 0 { self.config.scan_threads } else { threadpool::default_workers() };
        let engine = self.ctx.engine(&self.config);
        let (job, handles) = match ScanJob::start(engine, roots, self.config.clone(), workers) {
            Ok(v) => v,
            Err(e) => {
                self.toast(e, ToastKind::Error);
                return;
            }
        };
        let custom = std::mem::take(&mut self.scan.custom);
        self.scan = ScanState::new();
        self.scan.kind = kind;
        self.scan.custom = custom;
        self.scan.job = Some(job);
        self.scan.handles = handles;
        self.scan.started_ms = time::now_unix_ms();
        self.page = Page::Scan;
        self.focus = None;
        self.dirty = true;
    }

    pub fn cancel_scan(&mut self) {
        if let Some(job) = &self.scan.job {
            job.cancel();
        }
    }

    fn poll_scan(&mut self) {
        let job = match &self.scan.job {
            Some(j) => Arc::clone(j),
            None => return,
        };
        let p = job.progress();
        let fresh = job.take_findings();
        let changed = !fresh.is_empty()
            || p.done != self.scan.progress.done
            || p.collected != self.scan.progress.collected
            || p.current != self.scan.progress.current
            || p.finished != self.scan.progress.finished;
        self.scan.reports.extend(fresh);
        self.scan.progress = p;
        if self.scan.progress.finished {
            for h in self.scan.handles.drain(..) {
                let _ = h.join();
            }
            self.scan.job = None;
            self.scan.finished_ms = Some(time::now_unix_ms());
            let selected = self.scan.selected.and_then(|i| self.scan.reports.get(i)).map(|r| r.path.clone());
            self.scan
                .reports
                .sort_by(|a, b| b.verdict.cmp(&a.verdict).then(b.score.cmp(&a.score)).then(a.path.cmp(&b.path)));
            self.scan.selected = selected.and_then(|path| self.scan.reports.iter().position(|r| r.path == path));
            let p = &self.scan.progress;
            self.scan.last_total = p.done + p.skipped;
            self.scan.last_threats = self.scan.reports.len();
            self.scan.last_bytes = p.bytes;
            let threats = self.scan.reports.len();
            let malicious = self.scan.malicious();
            if p.cancelled {
                self.toast(
                    format!("Scan cancelled after {} files. {} detection{} so far.", text::format_count(p.done as u64), threats, if threats == 1 { "" } else { "s" }),
                    ToastKind::Info,
                );
            } else if threats == 0 {
                self.toast(format!("Scan finished: {} files, nothing found.", text::format_count(p.done as u64)), ToastKind::Success);
            } else {
                self.toast(
                    format!("Scan finished: {} detection{} ({} malicious).", threats, if threats == 1 { "" } else { "s" }, malicious),
                    if malicious > 0 { ToastKind::Error } else { ToastKind::Warning },
                );
            }
            self.refresh_vault();
        }
        if changed {
            self.dirty = true;
        }
    }

    pub fn quarantine_report(&mut self, index: usize) {
        let report = match self.scan.reports.get(index) {
            Some(r) => r.clone(),
            None => return,
        };
        let mut vault = match self.ctx.vault(None) {
            Ok(v) => v,
            Err(e) => {
                self.toast(format!("Cannot open the vault: {}", e), ToastKind::Error);
                return;
            }
        };
        match vault.store(Path::new(&report.path), &report) {
            Ok(id) => {
                self.scan.reports.remove(index);
                self.scan.selected = None;
                self.toast(format!("Quarantined {} ({})", cfs::file_name(Path::new(&report.path)), id), ToastKind::Success);
                self.refresh_vault();
            }
            Err(e) => self.toast(format!("Cannot quarantine: {}", e), ToastKind::Error),
        }
    }

    pub fn quarantine_all(&mut self) {
        let targets: Vec<ScanReport> = self.scan.reports.iter().filter(|r| r.verdict == Verdict::Malicious).cloned().collect();
        if targets.is_empty() {
            self.toast("No malicious files to quarantine.", ToastKind::Info);
            return;
        }
        let mut vault = match self.ctx.vault(None) {
            Ok(v) => v,
            Err(e) => {
                self.toast(format!("Cannot open the vault: {}", e), ToastKind::Error);
                return;
            }
        };
        let mut done = Vec::new();
        let mut failed = 0;
        for r in &targets {
            match vault.store(Path::new(&r.path), r) {
                Ok(_) => done.push(r.path.clone()),
                Err(_) => failed += 1,
            }
        }
        self.scan.reports.retain(|r| !done.contains(&r.path));
        self.scan.selected = None;
        let msg = if failed == 0 {
            format!("Quarantined {} file{}.", done.len(), if done.len() == 1 { "" } else { "s" })
        } else {
            format!("Quarantined {} file{}; {} could not be moved.", done.len(), if done.len() == 1 { "" } else { "s" }, failed)
        };
        self.toast(msg, if failed == 0 { ToastKind::Success } else { ToastKind::Warning });
        self.refresh_vault();
    }

    pub fn allow_report(&mut self, index: usize) {
        let report = match self.scan.reports.get(index) {
            Some(r) => r.clone(),
            None => return,
        };
        let mut allow = self.ctx.allowlist();
        let added = allow.add_hash(&report.sha256);
        if let Err(e) = allow.save(&self.ctx.allowlist_path) {
            self.toast(format!("Cannot save the allow-list: {}", e), ToastKind::Error);
            return;
        }
        if let Some(rt) = &self.protection {
            rt.allow_hash(&report.sha256);
        }
        self.scan.reports.remove(index);
        self.scan.selected = None;
        self.toast(
            if added { format!("Allowed {} by its hash.", cfs::file_name(Path::new(&report.path))) } else { "That hash was already allowed.".to_string() },
            ToastKind::Info,
        );
    }

    pub fn export_report(&mut self) {
        let dir = self.ctx.data_dir.join("reports");
        if let Err(e) = cfs::ensure_dir(&dir) {
            self.toast(format!("Cannot create {}: {}", dir.display(), e), ToastKind::Error);
            return;
        }
        let name = format!("scan-{}.json", time::now_unix());
        let path = dir.join(&name);
        let reports: Vec<crate::core::json::Json> = self.scan.reports.iter().map(|r| r.to_json()).collect();
        let doc = crate::core::json::Json::obj(vec![
            ("generated", crate::core::json::Json::from(time::now_unix())),
            ("files_scanned", crate::core::json::Json::from(self.scan.progress.done as u64)),
            ("detections", crate::core::json::Json::from(self.scan.reports.len() as u64)),
            ("reports", crate::core::json::Json::arr(reports)),
        ]);
        match cfs::write_atomic(&path, doc.to_string_pretty().as_bytes()) {
            Ok(()) => self.toast(format!("Report written to {}", path.display()), ToastKind::Success),
            Err(e) => self.toast(format!("Cannot write the report: {}", e), ToastKind::Error),
        }
    }

    // ---- quarantine -----------------------------------------------------

    pub fn refresh_vault(&mut self) {
        match self.ctx.vault(None) {
            Ok(v) => {
                self.vault = v.list().to_vec();
                self.vault_total = v.total_size();
                self.vault_tampered = v.index_tampered;
            }
            Err(_) => {
                self.vault.clear();
                self.vault_total = 0;
            }
        }
        if let Some(i) = self.vault_selected {
            if i >= self.vault.len() {
                self.vault_selected = None;
            }
        }
        self.dirty = true;
    }

    pub fn restore_selected(&mut self) {
        let entry = match self.vault_selected.and_then(|i| self.vault.get(i)) {
            Some(e) => e.clone(),
            None => return,
        };
        let mut vault = match self.ctx.vault(None) {
            Ok(v) => v,
            Err(e) => {
                self.toast(format!("Cannot open the vault: {}", e), ToastKind::Error);
                return;
            }
        };
        match vault.restore(&entry.id, None) {
            Ok(p) => self.toast(format!("Restored to {}", p.display()), ToastKind::Success),
            Err(e) => self.toast(format!("Cannot restore: {}", e), ToastKind::Error),
        }
        self.refresh_vault();
    }

    pub fn delete_selected(&mut self) {
        let entry = match self.vault_selected.and_then(|i| self.vault.get(i)) {
            Some(e) => e.clone(),
            None => return,
        };
        let mut vault = match self.ctx.vault(None) {
            Ok(v) => v,
            Err(e) => {
                self.toast(format!("Cannot open the vault: {}", e), ToastKind::Error);
                return;
            }
        };
        if vault.remove(&entry.id) {
            self.toast(format!("Deleted {} from the vault.", entry.id), ToastKind::Info);
        } else {
            self.toast("That entry is no longer in the vault.", ToastKind::Warning);
        }
        self.vault_selected = None;
        self.refresh_vault();
    }

    pub fn verify_vault(&mut self) {
        let vault = match self.ctx.vault(None) {
            Ok(v) => v,
            Err(e) => {
                self.toast(format!("Cannot open the vault: {}", e), ToastKind::Error);
                return;
            }
        };
        let results = vault.verify();
        let bad = results.iter().filter(|(_, r)| r.is_err()).count();
        if results.is_empty() {
            self.toast("The vault is empty.", ToastKind::Info);
        } else if bad == 0 {
            self.toast(format!("All {} objects are intact.", results.len()), ToastKind::Success);
        } else {
            self.toast(format!("{} of {} objects failed verification.", bad, results.len()), ToastKind::Error);
        }
    }

    // ---- settings -------------------------------------------------------

    pub fn save_settings(&mut self, announce: bool) {
        match self.ctx.save_config(&self.config) {
            Ok(()) => {
                self.settings_dirty = false;
                if announce {
                    self.toast("Settings saved.", ToastKind::Success);
                }
            }
            Err(e) => self.toast(format!("Cannot save the settings: {}", e), ToastKind::Error),
        }
    }

    pub fn revert_settings(&mut self) {
        let (config, _) = self.ctx.load_config();
        self.config = config;
        self.settings_dirty = false;
        self.toast("Settings reverted to the saved values.", ToastKind::Info);
    }

    pub fn add_exclusion(&mut self) {
        let value = self.new_exclusion.take();
        let value = value.trim().to_string();
        if value.is_empty() {
            return;
        }
        if self.config.exclusions.iter().any(|e| e.eq_ignore_ascii_case(&value)) {
            self.toast("That path is already excluded.", ToastKind::Info);
            return;
        }
        self.config.exclusions.push(value);
        self.settings_dirty = true;
    }

    pub fn remove_exclusion(&mut self, index: usize) {
        if index < self.config.exclusions.len() {
            self.config.exclusions.remove(index);
            self.settings_dirty = true;
        }
    }

    pub fn add_extension(&mut self) {
        let value = self.new_extension.take();
        let value = value.trim().trim_start_matches('.').to_ascii_lowercase();
        if value.is_empty() {
            return;
        }
        if self.config.excluded_extensions.iter().any(|e| e.eq_ignore_ascii_case(&value)) {
            self.toast("That extension is already excluded.", ToastKind::Info);
            return;
        }
        self.config.excluded_extensions.push(value);
        self.settings_dirty = true;
    }

    pub fn remove_extension(&mut self, index: usize) {
        if index < self.config.excluded_extensions.len() {
            self.config.excluded_extensions.remove(index);
            self.settings_dirty = true;
        }
    }

    // ---- drawing --------------------------------------------------------

    pub fn draw(&mut self, cv: &mut Canvas) {
        let mut input = std::mem::take(&mut self.input);
        let last = std::mem::take(&mut self.regions);
        let mut press = self.press;
        let mut focus = self.focus;
        let now = self.started.elapsed().as_secs_f64();
        {
            let mut ui = Ui::begin(&mut *cv, &input, now, &last, &mut press, &mut focus);
            self.frame(&mut ui);
            let elsewhere = ui.clicked_elsewhere();
            let clicked = ui.click();
            self.regions = ui.end();
            if elsewhere {
                focus = None;
            }
            // A click is acted on while the frame is drawn, so parts of the
            // frame can already be out of date: draw once more.
            if clicked.is_some() {
                self.dirty = true;
            }
        }
        self.press = press;
        self.focus = focus;
        input.end_frame();
        self.input = input;
    }

    fn frame(&mut self, ui: &mut Ui) {
        let th = theme();
        let (w, h) = (ui.cv.width(), ui.cv.height());
        ui.cv.clear(th.bg);
        let side = Rect::new(0.0, 0.0, space::SIDEBAR, h);
        self.sidebar(ui, side);
        let main = Rect::new(space::SIDEBAR, 0.0, (w - space::SIDEBAR).max(0.0), h);
        let header = Rect::new(main.x, 0.0, main.w, space::HEADER);
        self.header(ui, header);
        let content = Rect::new(
            main.x + space::PAD,
            space::HEADER,
            (main.w - 2.0 * space::PAD).max(0.0),
            (h - space::HEADER - space::PAD).max(0.0),
        );
        match self.page {
            Page::Dashboard => pages::dashboard::draw(self, ui, content),
            Page::Scan => pages::scan::draw(self, ui, content),
            Page::Protection => pages::protect::draw(self, ui, content),
            Page::Quarantine => pages::quarantine::draw(self, ui, content),
            Page::Settings => pages::settings::draw(self, ui, content),
            Page::About => pages::about::draw(self, ui, content),
        }
        self.draw_toast(ui, main);
    }

    fn sidebar(&mut self, ui: &mut Ui, r: Rect) {
        let th = theme();
        ui.cv.fill_rect(r, th.sidebar);
        ui.cv.fill_rect(Rect::new(r.right() - 1.0, 0.0, 1.0, r.h), th.border);
        icons::shield(ui.cv, 34.0, 36.0, 30.0, th.accent.fade(0.18), th.accent);
        ui.text(FontId::Bold, 56.0, 38.0, "WRAITH", 18.0, th.text);
        ui.text(FontId::Medium, 56.0, 53.0, crate::TAGLINE, size::TINY, th.text_muted);

        // The click is handled before anything is drawn, so the page and
        // every navigation entry are drawn for the page it selects.
        if let Some(i) = (0..Page::ALL.len() as u64).find(|i| ui.clicked(NAV + i)) {
            self.set_page(Page::ALL[i as usize]);
        }

        let mut y = 88.0;
        for (i, page) in Page::ALL.iter().enumerate() {
            let item = Rect::new(12.0, y, r.w - 24.0, 40.0);
            let id = NAV + i as u64;
            ui.region(id, item);
            let selected = self.page == *page;
            if selected {
                ui.cv.fill_rrect(item, 8.0, th.surface_alt);
                ui.cv.fill_rrect(Rect::new(item.x, item.y + 9.0, 3.0, item.h - 18.0), 1.5, th.accent);
            } else if ui.hovered(id) {
                ui.cv.fill_rrect(item, 8.0, th.surface);
            }
            let c = if selected { th.accent } else { th.text_dim };
            page.icon()(ui.cv, item.x + 24.0, item.y + item.h * 0.5, 20.0, c);
            ui.text_v(FontId::Medium, Rect::new(item.x + 46.0, item.y, 120.0, item.h), page.title(), size::BODY, if selected { th.text } else { th.text_dim });
            // A count of what needs attention on the page.
            let badge = match page {
                Page::Scan if !self.scan.running() && self.scan.malicious() > 0 => Some((self.scan.malicious(), th.danger)),
                Page::Quarantine if !self.vault.is_empty() => Some((self.vault.len(), th.text_muted)),
                _ => None,
            };
            if let Some((n, color)) = badge {
                let text = text::format_count(n as u64);
                let bw = ui.text_w(FontId::SemiBold, &text, size::TINY) + 14.0;
                let br = Rect::new(item.right() - bw - 10.0, item.y + 10.0, bw, 20.0);
                ui.badge(br, &text, color);
            }
            y += 44.0;
        }

        // Status at the bottom.
        let sy = r.h - 78.0;
        if sy > y + 8.0 {
            ui.cv.fill_rect(Rect::new(16.0, sy, r.w - 32.0, 1.0), th.border);
            let (dot, label) = if self.protection_on() {
                (th.success, "Protection on")
            } else if self.stopping.is_some() {
                (th.warning, "Stopping…")
            } else {
                (th.text_muted, "Protection off")
            };
            let pulse = if self.protection_on() { 0.25 + 0.2 * (ui.now as f32 * 2.0).sin().abs() } else { 0.0 };
            if pulse > 0.0 {
                ui.dot(26.0, sy + 26.0, 8.0, th.success.fade(pulse));
            }
            ui.dot(26.0, sy + 26.0, 4.0, dot);
            ui.text(FontId::SemiBold, 40.0, sy + 30.0, label, size::SMALL, th.text);
            ui.text_fit(FontId::Mono, 20.0, sy + 52.0, &cfs::path_str(&self.ctx.data_dir), size::TINY, r.w - 40.0, th.text_muted);
            ui.text(FontId::Regular, 20.0, sy + 68.0, &format!("v{}", crate::VERSION), size::TINY, th.text_muted);
        }
    }

    fn header(&mut self, ui: &mut Ui, r: Rect) {
        let th = theme();
        let title = self.page.title();
        ui.text(FontId::Bold, r.x + space::PAD, 38.0, title, size::TITLE, th.text);
        ui.text(FontId::Regular, r.x + space::PAD, 58.0, self.page.subtitle(), size::SMALL, th.text_dim);
        let right = format!("{} signature rules", text::format_count(self.db.enabled_rules as u64));
        ui.text_right(FontId::Medium, r.right() - space::PAD, 38.0, &right, size::SMALL, th.text_muted);
        if let Some(note) = &self.config_note {
            ui.text_right(FontId::Regular, r.right() - space::PAD, 58.0, note, size::TINY, th.warning);
        }
    }

    fn draw_toast(&mut self, ui: &mut Ui, main: Rect) {
        let toast = match &self.toast {
            Some(t) => t.clone(),
            None => return,
        };
        let th = theme();
        let color = match toast.kind {
            ToastKind::Info => th.info,
            ToastKind::Success => th.success,
            ToastKind::Warning => th.warning,
            ToastKind::Error => th.danger,
        };
        let tw = (ui.text_w(FontId::Medium, &toast.text, size::BODY) + 44.0).min(main.w - 2.0 * space::PAD).max(200.0);
        let r = Rect::new(main.right() - space::PAD - tw, main.bottom() - space::PAD - 46.0, tw, 46.0);
        ui.cv.fill_rrect(Rect::new(r.x, r.y + 3.0, r.w, r.h), 9.0, Color::BLACK.fade(0.35));
        ui.cv.fill_rrect(r, 9.0, th.surface_alt);
        ui.cv.stroke_rrect(r, 9.0, 1.0, color.fade(0.55));
        ui.cv.fill_rrect(Rect::new(r.x + 12.0, r.y + 13.0, 4.0, r.h - 26.0), 2.0, color);
        ui.text_v_fit(FontId::Medium, Rect::new(r.x + 26.0, r.y, r.w - 38.0, r.h), &toast.text, size::BODY, th.text);
    }
}

impl Default for App {
    fn default() -> App {
        App::new()
    }
}

impl FrameInput {
    /// Forget what happened this frame; the pointer position and the state
    /// of the button stay.
    fn end_frame(&mut self) {
        self.pressed_at = None;
        self.released_at = None;
        self.right_click = None;
        self.wheel = 0.0;
        self.keys.clear();
        self.text.clear();
    }
}
