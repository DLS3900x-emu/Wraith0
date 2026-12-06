//! The scanning engine: ties typing, signatures, heuristics, configuration
//! extraction and archive unpacking into one [`ScanReport`] per object.
//!
//! ```no_run
//! use wraith::scan::engine::Engine;
//! use std::path::Path;
//!
//! let engine = Engine::builtin();
//! let report = engine.scan_file(Path::new("suspect.exe"));
//! println!("{}: {}", report.path, report.summary());
//! ```

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::core::json::Json;
use crate::core::{fs as cfs, hash, text, threadpool, time};
use crate::scan::archive;
use crate::scan::config_extract::{self, ConfigInput};
use crate::scan::heuristics::{self, HeuristicInput};
use crate::scan::models::{
    compute_score, detection_name, verdict_for, Category, FileKind, Finding, Ioc, ScanReport, Verdict,
};
use crate::scan::signatures::SignatureDb;
use crate::scan::{dotnet, elf, filetype, macho, pe};

/// Tunables for a scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Files larger than this are not read.
    pub max_file_size: u64,
    /// How deep nested archives are followed (0 = only the outer file).
    pub max_archive_depth: usize,
    pub archive_limits: archive::Limits,
    pub scan_archives: bool,
    pub heuristics: bool,
    pub extract_config: bool,
    /// Archive members with findings kept in the report.
    pub max_reported_members: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            max_file_size: 256 << 20,
            max_archive_depth: 6,
            archive_limits: archive::Limits::default(),
            scan_archives: true,
            heuristics: true,
            extract_config: true,
            max_reported_members: 64,
        }
    }
}

/// A configured scanner.
pub struct Engine {
    pub db: SignatureDb,
    pub options: ScanOptions,
}

/// Archive formats the engine can actually unpack.
fn unpackable(kind: FileKind) -> bool {
    matches!(
        kind,
        FileKind::Zip | FileKind::Jar | FileKind::Apk | FileKind::OfficeOpenXml | FileKind::Gzip | FileKind::Tar
    )
}

/// Sizes and SHA-256 digests of Wraith's own executables: the running
/// program and the binaries that sit beside it.
///
/// Wraith carries its indicators inside itself, so a plain content scan of
/// its own image finds them and reports ransomware. A file that is
/// byte-for-byte one of these is Wraith and is left alone; anything else
/// of the same size is hashed and scanned as usual.
fn own_executables() -> &'static [(u64, String)] {
    static OWN: OnceLock<Vec<(u64, String)>> = OnceLock::new();
    OWN.get_or_init(|| {
        let mut out: Vec<(u64, String)> = Vec::new();
        let Ok(exe) = std::env::current_exe() else {
            return out;
        };
        let mut candidates = vec![exe.clone()];
        // The Wraith executables beside this one, and in the two directories
        // above it: a Cargo `target/<profile>` folder and its `examples`.
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
            if let Some(up) = dir.parent() {
                dirs.push(up.to_path_buf());
                if let Some(up) = up.parent() {
                    dirs.push(up.to_path_buf());
                }
            }
        }
        for dir in &dirs {
            for name in ["wraith", "wraith.exe", "wraith-cli", "wraith-cli.exe"] {
                let p = dir.join(name);
                if p != exe {
                    candidates.push(p);
                }
            }
        }
        for p in candidates {
            let Ok(meta) = std::fs::metadata(&p) else { continue };
            if !meta.is_file() || meta.len() > 256 * 1024 * 1024 {
                continue;
            }
            if let Ok(d) = hash::Digests::of_file(&p, None) {
                let key = (meta.len(), d.sha256);
                if !out.contains(&key) {
                    out.push(key);
                }
            }
        }
        out
    })
}

/// Whether `data` is one of Wraith's own executables.
fn is_own_executable(data: &[u8]) -> bool {
    let len = data.len() as u64;
    let own = own_executables();
    if !own.iter().any(|(n, _)| *n == len) {
        return false;
    }
    let sha = hash::sha256_hex(data);
    own.iter().any(|(n, s)| *n == len && *s == sha)
}

fn failed(path: &Path, reason: &str, detail: String, started: u64) -> ScanReport {
    let mut r = ScanReport::default();
    r.path = cfs::path_str(path);
    r.skipped = Some(reason.to_string());
    r.errors.push(detail);
    r.scan_time_us = time::now_unix_us().saturating_sub(started);
    r
}

/// Keep the highest-confidence entry for every `(kind, value)` pair.
fn dedup_iocs(mut iocs: Vec<Ioc>) -> Vec<Ioc> {
    iocs.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.value.cmp(&b.value))
            .then_with(|| b.confidence.cmp(&a.confidence))
    });
    iocs.dedup_by(|a, b| a.kind == b.kind && a.value == b.value);
    iocs
}

impl Engine {
    pub fn new(db: SignatureDb) -> Engine {
        Engine { db, options: ScanOptions::default() }
    }

    /// The engine with the built-in signature database.
    pub fn builtin() -> Engine {
        Engine::new(SignatureDb::builtin())
    }

    /// The engine with a database read from disk (lenient: a broken file
    /// falls back to the built-in rules).
    pub fn with_db_file(path: &Path) -> Engine {
        Engine::new(SignatureDb::load(path))
    }

    pub fn with_options(mut self, options: ScanOptions) -> Engine {
        self.options = options;
        self
    }

    /// Analyse a buffer. `name` is the path the data came from; it drives the
    /// name and location heuristics.
    pub fn scan_bytes(&self, data: &[u8], name: &str) -> ScanReport {
        self.analyze(data, Path::new(name), 0)
    }

    /// Read and analyse one file.
    pub fn scan_file(&self, path: &Path) -> ScanReport {
        let started = time::now_unix_us();
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) => return failed(path, "unreadable", format!("cannot stat: {}", e), started),
        };
        if !meta.is_file() {
            return failed(path, "not a regular file", "not a regular file".into(), started);
        }
        let modified = cfs::modified_unix(&meta);
        if meta.len() > self.options.max_file_size {
            let mut r = failed(
                path,
                "too large",
                format!(
                    "file is {}, limit is {}",
                    text::format_bytes(meta.len()),
                    text::format_bytes(self.options.max_file_size)
                ),
                started,
            );
            r.size = meta.len();
            r.modified = modified;
            return r;
        }
        match cfs::read_file(path, self.options.max_file_size as usize) {
            Ok(data) => {
                if is_own_executable(&data) {
                    let mut r = ScanReport::default();
                    r.path = cfs::path_str(path);
                    r.size = meta.len();
                    r.modified = modified;
                    r.skipped = Some("Wraith's own executable".into());
                    r.scan_time_us = time::now_unix_us().saturating_sub(started);
                    return r;
                }
                let mut r = self.analyze(&data, path, 0);
                r.modified = modified;
                r.scan_time_us = time::now_unix_us().saturating_sub(started);
                r
            }
            Err(e) => failed(path, "unreadable", format!("cannot read: {}", e), started),
        }
    }

    /// Like [`Engine::scan_file`], but a panic in a parser becomes an error
    /// report instead of taking down the whole scan.
    pub fn scan_file_safe(&self, path: &Path) -> ScanReport {
        let started = time::now_unix_us();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.scan_file(path))) {
            Ok(r) => r,
            Err(p) => {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown".into());
                failed(path, "internal error", format!("internal error: {}", msg), started)
            }
        }
    }

    /// Scan many files on up to `workers` threads. Results keep the order of
    /// `files`; `progress` is called before each file.
    pub fn scan_files(&self, files: &[PathBuf], workers: usize, progress: &(dyn Fn(&Path) + Sync)) -> Vec<ScanReport> {
        threadpool::par_map(files.to_vec(), workers, |p| {
            progress(p);
            self.scan_file_safe(p)
        })
    }

    /// Walk `path` (file or directory) and scan everything found.
    pub fn scan_path(&self, path: &Path, workers: usize, progress: &(dyn Fn(&Path) + Sync)) -> Vec<ScanReport> {
        let files = collect_files(&[path.to_path_buf()], &cfs::WalkOptions::default());
        self.scan_files(&files, workers, progress)
    }

    /// The core analysis routine. `depth` is the archive nesting level.
    pub fn analyze(&self, data: &[u8], path: &Path, depth: usize) -> ScanReport {
        let started = time::now_unix_us();
        let mut r = ScanReport::default();
        r.path = cfs::path_str(path);
        r.size = data.len() as u64;

        let digests = hash::Digests::of(data);
        r.md5 = digests.md5;
        r.sha1 = digests.sha1;
        r.sha256 = digests.sha256;

        let ft = filetype::detect(data, path);
        r.kind = ft.kind;
        r.file_type = ft.description.clone();

        let pe = if ft.kind == FileKind::Pe { pe::parse(data) } else { None };
        let elf = if ft.kind == FileKind::Elf { elf::parse(data) } else { None };
        let macho = if ft.kind == FileKind::MachO { macho::parse(data) } else { None };
        let dn = pe
            .as_ref()
            .filter(|p| p.has_clr)
            .and_then(|p| dotnet::metadata_blob(p, data))
            .and_then(|m| dotnet::parse(&m));
        r.info = pe
            .as_ref()
            .map(|p| {
                let mut i = p.info.clone();
                i.is_dotnet = p.has_clr;
                i
            })
            .or_else(|| elf.as_ref().map(|e| e.info.clone()))
            .or_else(|| macho.as_ref().map(|m| m.info.clone()));

        let mut findings: Vec<Finding> = Vec::new();
        let mut iocs: Vec<Ioc> = Vec::new();
        let mut config = None;

        // 1. Known file hashes.
        if let Some(h) = self.db.lookup_hash(&r.sha256) {
            let id = h.name.strip_prefix("Wraith.").unwrap_or(&h.name).to_string();
            let mut f = Finding::new(&id, &h.name, 100, Category::Signature)
                .desc("The SHA-256 hash of this file is listed in the signature database.")
                .evidence(format!("sha256 {}", r.sha256));
            f.severity = h.severity;
            findings.push(f);
        }

        // 2. Pattern signatures.
        let hits = self.db.scan(data, ft.kind.signature_format(), data.len() as u64);
        findings.extend(self.db.findings(&hits));

        // 3. Heuristics.
        if self.options.heuristics {
            let h = heuristics::analyze(&HeuristicInput {
                data,
                path,
                kind: ft.kind,
                script: ft.script,
                pe: pe.as_ref(),
                elf: elf.as_ref(),
                macho: macho.as_ref(),
                dotnet: dn.as_ref(),
            });
            findings.extend(h.findings);
            iocs.extend(h.iocs);
            r.strings = h.strings;
        }
        if ft.extension_mismatch {
            findings.push(
                Finding::new("MASQ.EXTENSION_MISMATCH", "Extension does not match the content", 35, Category::Masquerading)
                    .desc("The file name promises a document or media file, but the content is something else.")
                    .evidence(format!("{} is {}", cfs::file_name(path), ft.description))
                    .mitre(&["T1036.005"]),
            );
        }

        // 4. RAT configuration extraction.
        if self.options.extract_config
            && data.len() >= 64
            && matches!(ft.kind, FileKind::Pe | FileKind::Elf | FileKind::MachO | FileKind::Data | FileKind::Unknown)
        {
            let managed = match (&pe, &dn) {
                (Some(p), Some(d)) => dotnet::managed_resources(data, p, d),
                _ => Vec::new(),
            };
            if let Some(cfg) = config_extract::extract(&ConfigInput {
                data,
                pe: pe.as_ref(),
                dotnet: dn.as_ref(),
                managed: &managed,
            }) {
                findings.push(config_extract::to_finding(&cfg));
                iocs.extend(cfg.iocs.iter().cloned());
                config = Some(cfg);
            }
        }

        // 5. Archive members.
        if self.options.scan_archives && unpackable(ft.kind) {
            if depth >= self.options.max_archive_depth {
                r.errors.push("archive nesting limit reached".into());
            } else {
                for m in archive::members(data, ft.kind, &self.options.archive_limits) {
                    let label = if m.name.is_empty() { format!("{}!", r.path) } else { format!("{}!{}", r.path, m.name) };
                    match m.data {
                        Ok(bytes) => {
                            let sub = self.analyze(&bytes, Path::new(&label), depth + 1);
                            if sub.verdict != Verdict::Clean || sub.skipped.is_some() || !sub.errors.is_empty() {
                                r.members.push(sub);
                            }
                        }
                        Err(e) => r.errors.push(format!("{}: {}", label, e)),
                    }
                }
                if r.members.len() > self.options.max_reported_members {
                    r.errors.push(format!(
                        "{} further members with findings were not reported",
                        r.members.len() - self.options.max_reported_members
                    ));
                    r.members.truncate(self.options.max_reported_members);
                }
            }
        }

        // The archive itself inherits the verdict of its worst member.
        let infected: Vec<&ScanReport> = r.members.iter().filter(|m| m.verdict == Verdict::Malicious).collect();
        if !infected.is_empty() {
            let mut f = Finding::new("ARCHIVE.INFECTED_MEMBER", "Archive contains malware", 100, Category::Archive)
                .desc("At least one member of this archive is detected as malicious.")
                .mitre(&["T1566.001", "T1204.002"]);
            for m in infected.iter().take(5) {
                f = f.evidence(format!("{}: {}", m.path, m.summary()));
            }
            if infected.len() > 5 {
                f = f.evidence(format!("and {} more", infected.len() - 5));
            }
            findings.push(f);
        }
        let suspicious: Vec<&ScanReport> = r.members.iter().filter(|m| m.verdict == Verdict::Suspicious).collect();
        if !suspicious.is_empty() {
            let mut f = Finding::new("ARCHIVE.SUSPICIOUS_MEMBER", "Archive contains suspicious files", 40, Category::Archive)
                .desc("At least one member of this archive is suspicious.")
                .mitre(&["T1566.001"]);
            for m in suspicious.iter().take(5) {
                f = f.evidence(format!("{}: {}", m.path, m.summary()));
            }
            findings.push(f);
        }

        // 6. Verdict.
        findings.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        // The same finding can come from several layers (hash and pattern
        // rule, for example); report it once.
        findings.dedup_by(|a, b| a.id == b.id);
        r.score = compute_score(&findings);
        r.verdict = verdict_for(r.score);
        let (mut detection, mut family) = detection_name(&findings, config.as_ref());
        if config.is_none() && !findings.iter().any(|f| f.category == Category::Signature) {
            if let Some(worst) = r.members.iter().filter(|m| m.verdict != Verdict::Clean).max_by_key(|m| (m.verdict, m.score)) {
                detection = worst.detection.clone();
                family = worst.family.clone();
            }
        }
        r.detection = detection;
        r.family = family;
        r.findings = findings;
        r.iocs = dedup_iocs(iocs);
        r.config = config;
        r.scan_time_us = time::now_unix_us().saturating_sub(started);
        r
    }
}

/// Expand files and directories into the list of files to scan.
pub fn collect_files(paths: &[PathBuf], opts: &cfs::WalkOptions) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        match std::fs::metadata(p) {
            Ok(m) if m.is_dir() => cfs::walk(p, opts, |path, meta, is_dir| {
                if !is_dir && meta.is_file() {
                    out.push(path.to_path_buf());
                }
            }),
            Ok(m) if m.is_file() => out.push(p.clone()),
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Totals for a completed scan.
#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub files: usize,
    pub clean: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub skipped: usize,
    pub errors: usize,
    pub bytes: u64,
    pub duration_ms: u64,
}

impl ScanSummary {
    pub fn of(reports: &[ScanReport]) -> ScanSummary {
        let mut s = ScanSummary { files: reports.len(), ..Default::default() };
        for r in reports {
            match r.verdict {
                Verdict::Clean => s.clean += 1,
                Verdict::Suspicious => s.suspicious += 1,
                Verdict::Malicious => s.malicious += 1,
            }
            if r.skipped.is_some() {
                s.skipped += 1;
            }
            if !r.errors.is_empty() {
                s.errors += 1;
            }
            s.bytes += r.size;
        }
        s
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("files", Json::from(self.files as u64)),
            ("clean", Json::from(self.clean as u64)),
            ("suspicious", Json::from(self.suspicious as u64)),
            ("malicious", Json::from(self.malicious as u64)),
            ("skipped", Json::from(self.skipped as u64)),
            ("errors", Json::from(self.errors as u64)),
            ("bytes", Json::from(self.bytes)),
            ("duration_ms", Json::from(self.duration_ms)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::models::IocKind;
    use crate::scan::testdata;
    use crate::selftest::{self, generate_samples, Expect, PeBuilder};

    fn temp_dir(tag: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("wraith-{}-{}", tag, crate::core::rng::hex_id(6)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A ZIP archive with a single stored (uncompressed) member.
    fn store_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let crc = hash::crc32(data);
        let n = name.as_bytes();
        let len = data.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(n.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(n);
        out.extend_from_slice(data);
        let cd_off = out.len();
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(n.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(n);
        let cd_size = out.len() - cd_off;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(cd_off as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn eicar_is_detected_by_hash_and_signature() {
        let e = Engine::builtin();
        let r = e.scan_bytes(&selftest::eicar(), "eicar.com");
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.detection.as_deref(), Some("Wraith.SIG.EICAR"));
        assert_eq!(r.sha256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
        assert_eq!(r.md5, "44d88612fea8a8f36de82e1278abb02f");
        assert!(r.findings.iter().any(|f| f.id == "SIG.EICAR"));
        // The report must survive a JSON round trip.
        let text = r.to_json().to_string();
        let back = Json::parse(&text).unwrap();
        assert_eq!(back.get_str("verdict"), Some("malicious"));
        assert_eq!(back.get_str("sha256"), Some(r.sha256.as_str()));
    }

    #[test]
    fn benign_input_is_clean() {
        let e = Engine::builtin();
        let r = e.scan_bytes(b"Hello, world.\nThis is a perfectly ordinary text file.\n", "notes.txt");
        assert_eq!(r.verdict, Verdict::Clean);
        assert!(r.findings.is_empty());
        assert!(r.detection.is_none());
        assert_eq!(r.kind, FileKind::Text);
        let empty = e.scan_bytes(b"", "empty.bin");
        assert_eq!(empty.kind, FileKind::Empty);
        assert_eq!(empty.verdict, Verdict::Clean);
    }

    #[test]
    fn generated_samples_get_the_expected_verdicts() {
        let dir = temp_dir("engine");
        let samples = generate_samples(&dir).unwrap();
        let e = Engine::builtin();
        for s in &samples {
            let r = e.scan_file(&s.path);
            let expected = match s.expect {
                Expect::Malicious => Verdict::Malicious,
                Expect::Suspicious => Verdict::Suspicious,
                Expect::Clean => Verdict::Clean,
            };
            let ids: Vec<&str> = r.findings.iter().map(|f| f.id.as_str()).collect();
            assert_eq!(r.verdict, expected, "{} ({}) score {} {:?}", s.path.display(), s.description, r.score, ids);
            match s.expect {
                Expect::Clean => assert!(r.detection.is_none()),
                _ => assert!(r.detection.as_deref().map_or(false, |d| d.starts_with("Wraith.")), "{:?}", s.path),
            }
            if let Some(fam) = s.family.filter(|f| *f != "EICAR-Test") {
                assert_eq!(r.family.as_deref(), Some(fam), "{:?}", s.path);
            }
        }
        let summary = ScanSummary::of(&e.scan_path(&dir, 4, &|_| {}));
        assert_eq!(summary.files, samples.len());
        assert_eq!(summary.clean + summary.suspicious + summary.malicious, samples.len());
        assert!(summary.malicious >= 8);
        assert!(summary.bytes > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rat_samples_expose_configuration() {
        let dir = temp_dir("cfg");
        let samples = generate_samples(&dir).unwrap();
        let e = Engine::builtin();
        for (name, family) in [("AsyncRAT_sim.exe", "AsyncRAT"), ("njRAT_sim.exe", "njRAT"), ("beacon_sim.dll", "CobaltStrike")] {
            let s = samples.iter().find(|s| cfs::file_name(&s.path) == name).unwrap();
            let r = e.scan_file(&s.path);
            let cfg = r.config.as_ref().unwrap_or_else(|| panic!("{} has no config", name));
            assert_eq!(cfg.family, family);
            assert!(
                r.iocs.iter().any(|i| matches!(i.kind, IocKind::Ip | IocKind::Domain) && i.confidence >= 90),
                "{} {:?}",
                name,
                r.iocs
            );
            assert!(r.findings.iter().any(|f| f.id.starts_with("CONFIG.")));
            assert!(r.info.as_ref().map_or(false, |i| !i.format.is_empty()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_members_are_scanned() {
        let e = Engine::builtin();
        let zip = store_zip("payload/eicar.com", &selftest::eicar());
        let r = e.scan_bytes(&zip, "bundle.zip");
        assert_eq!(r.kind, FileKind::Zip);
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.members.len(), 1);
        assert_eq!(r.members[0].path, "bundle.zip!payload/eicar.com");
        assert_eq!(r.members[0].detection.as_deref(), Some("Wraith.SIG.EICAR"));
        assert_eq!(r.detection.as_deref(), Some("Wraith.SIG.EICAR"));
        assert!(r.findings.iter().any(|f| f.id == "ARCHIVE.INFECTED_MEMBER"));
        assert_eq!(r.all_findings().len(), r.findings.len() + 1);
        assert!(r.members[0].scan_time_us > 0);

        // A clean member is not kept in the report.
        let clean = store_zip("readme.txt", b"nothing to see here, just text");
        let r = e.scan_bytes(&clean, "docs.zip");
        assert_eq!(r.verdict, Verdict::Clean);
        assert!(r.members.is_empty());

        // Archives can be switched off. A stored member is still visible in
        // the raw bytes, so the signature keeps working, but nothing is
        // unpacked.
        let off = Engine::builtin().with_options(ScanOptions { scan_archives: false, ..Default::default() });
        let r = off.scan_bytes(&zip, "bundle.zip");
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(r.members.is_empty());
        assert!(!r.findings.iter().any(|f| f.id == "ARCHIVE.INFECTED_MEMBER"));
        // A compressed member is invisible without unpacking.
        let gz = hash::unhex(testdata::GZIP).unwrap();
        let r = off.scan_bytes(&gz, "sample.gz");
        assert_eq!(r.verdict, Verdict::Clean);
        assert!(r.members.is_empty());
    }

    #[test]
    fn nested_archives_respect_the_depth_limit() {
        let inner = store_zip("eicar.com", &selftest::eicar());
        let outer = store_zip("inner.zip", &inner);
        let e = Engine::builtin();
        let r = e.scan_bytes(&outer, "outer.zip");
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.members.len(), 1);
        assert_eq!(r.members[0].members.len(), 1);
        assert_eq!(r.members[0].members[0].path, "outer.zip!inner.zip!eicar.com");

        // With a limit of one level the inner archive is not opened, but its
        // own bytes are still scanned: a stored member is visible in the raw
        // data, so the EICAR string is found there as well.
        let shallow = Engine::builtin().with_options(ScanOptions { max_archive_depth: 1, ..Default::default() });
        let r = shallow.scan_bytes(&outer, "outer.zip");
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.members.len(), 1);
        assert!(r.members[0].members.is_empty());
        assert!(r.members[0].errors.iter().any(|e| e.contains("nesting limit")));

        // The limit is visible on harmless archives too.
        let benign = store_zip("inner.zip", &store_zip("notes.txt", b"just some ordinary text"));
        let r = shallow.scan_bytes(&benign, "outer.zip");
        assert_eq!(r.verdict, Verdict::Clean);
        assert_eq!(r.members.len(), 1);
        assert!(r.members[0].errors.iter().any(|e| e.contains("nesting limit")));
        let r = e.scan_bytes(&benign, "outer.zip");
        assert!(r.members.is_empty());

        // A file that only looks like a ZIP is reported, not unpacked.
        let broken = b"PK\x03\x04 not really a zip";
        let r = e.scan_bytes(broken, "broken.zip");
        assert!(!r.errors.is_empty());
    }

    #[test]
    fn gzip_and_tar_members() {
        let e = Engine::builtin();
        let gz = hash::unhex(testdata::GZIP).unwrap();
        let plain = hash::unhex(testdata::GZIP_PLAIN).unwrap();
        let r = e.scan_bytes(&gz, "sample.gz");
        assert_eq!(r.kind, FileKind::Gzip);
        assert_eq!(r.members.len(), 1);
        assert_eq!(r.members[0].sha256, hash::sha256_hex(&plain));
        let tar = hash::unhex(testdata::TAR).unwrap();
        let r = e.scan_bytes(&tar, "sample.tar");
        assert_eq!(r.kind, FileKind::Tar);
        assert!(r.members.is_empty() || r.members.iter().all(|m| m.verdict != Verdict::Clean));
    }

    #[test]
    fn file_level_problems_are_reported() {
        let dir = temp_dir("files");
        let e = Engine::builtin();
        let missing = e.scan_file(&dir.join("does-not-exist.exe"));
        assert_eq!(missing.verdict, Verdict::Clean);
        assert_eq!(missing.skipped.as_deref(), Some("unreadable"));
        assert!(!missing.errors.is_empty());

        let big = dir.join("big.bin");
        std::fs::write(&big, vec![0u8; 5 << 20]).unwrap();
        let small = Engine::builtin().with_options(ScanOptions { max_file_size: 1 << 20, ..Default::default() });
        let r = small.scan_file(&big);
        assert_eq!(r.skipped.as_deref(), Some("too large"));
        assert_eq!(r.size, 5 << 20);
        let r = e.scan_file(&big);
        assert!(r.skipped.is_none());

        let r = e.scan_file(&dir);
        assert_eq!(r.skipped.as_deref(), Some("not a regular file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wraiths_own_executable_is_not_scanned() {
        // The test binary carries the same embedded indicators as the
        // shipped program, so scanning it would report ransomware.
        let e = Engine::builtin().with_options(ScanOptions { max_file_size: u64::MAX, ..Default::default() });
        let exe = std::env::current_exe().unwrap();
        let r = e.scan_file(&exe);
        assert_eq!(r.skipped.as_deref(), Some("Wraith's own executable"));
        assert_eq!(r.verdict, Verdict::Clean);
        assert!(r.errors.is_empty());
        assert!(r.findings.is_empty());

        let bytes = std::fs::read(&exe).unwrap();
        assert!(is_own_executable(&bytes));
        // A file that merely has the same size is not Wraith.
        assert!(!is_own_executable(&vec![0u8; bytes.len()]));
        assert!(!is_own_executable(b""));
    }

    #[test]
    fn extension_mismatch_is_flagged() {
        let e = Engine::builtin();
        let pe = PeBuilder::new().build();
        let r = e.scan_bytes(&pe, "invoice.pdf");
        assert!(r.findings.iter().any(|f| f.id == "MASQ.EXTENSION_MISMATCH"));
        let r = e.scan_bytes(&pe, "invoice.exe");
        assert!(!r.findings.iter().any(|f| f.id == "MASQ.EXTENSION_MISMATCH"));
    }

    #[test]
    fn parallel_scan_preserves_order() {
        let dir = temp_dir("par");
        let samples = generate_samples(&dir).unwrap();
        let e = Engine::builtin();
        let files: Vec<PathBuf> = samples.iter().map(|s| s.path.clone()).collect();
        let one = e.scan_files(&files, 1, &|_| {});
        let many = e.scan_files(&files, 4, &|_| {});
        assert_eq!(one.len(), many.len());
        for (a, b) in one.iter().zip(many.iter()) {
            assert_eq!(a.path, b.path);
            assert_eq!(a.sha256, b.sha256);
            assert_eq!(a.verdict, b.verdict);
        }
        let collected = collect_files(&[dir.clone(), files[0].clone()], &cfs::WalkOptions::default());
        assert_eq!(collected.len(), files.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn options_can_disable_layers() {
        let dir = temp_dir("opts");
        let samples = generate_samples(&dir).unwrap();
        let s = samples.iter().find(|s| cfs::file_name(&s.path) == "njRAT_sim.exe").unwrap();
        let data = std::fs::read(&s.path).unwrap();
        let plain = Engine::builtin()
            .with_options(ScanOptions { heuristics: false, extract_config: false, ..Default::default() })
            .scan_bytes(&data, "njRAT_sim.exe");
        assert!(plain.config.is_none());
        assert!(!plain.findings.iter().any(|f| f.category == Category::Config));
        // The signature alone still detects it.
        assert_eq!(plain.verdict, Verdict::Malicious);
        assert_eq!(plain.family.as_deref(), Some("njRAT"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn iocs_are_deduplicated() {
        let iocs = vec![
            Ioc::new(crate::scan::models::IocKind::Ip, "10.0.0.1", "a", 40),
            Ioc::new(crate::scan::models::IocKind::Ip, "10.0.0.1", "b", 90),
            Ioc::new(crate::scan::models::IocKind::Port, "4444", "c", 50),
        ];
        let out = dedup_iocs(iocs);
        assert_eq!(out.len(), 2);
        assert_eq!(out.iter().find(|i| i.value == "10.0.0.1").unwrap().confidence, 90);
    }
}
