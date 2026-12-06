//! Threat intelligence: indicators of compromise, allow-lists and signature
//! database updates.
//!
//! The indicator database is a local store. It can be filled from scan
//! reports (`harvest`), from files exported by other Wraith installations
//! (`import_json`) and from hand-written entries.

use std::collections::BTreeMap;
use std::path::Path;

use crate::core::json::Json;
use crate::core::{fs as cfs, log, platform, time};
use crate::scan::models::{IocKind, ScanReport, Severity, Verdict};
use crate::scan::signatures::SignatureDb;

/// What an indicator describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IndicatorKind {
    Hash,
    Ip,
    Domain,
    Url,
    Mutex,
    File,
    Registry,
    Port,
    Email,
    Other,
}

impl IndicatorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IndicatorKind::Hash => "hash",
            IndicatorKind::Ip => "ip",
            IndicatorKind::Domain => "domain",
            IndicatorKind::Url => "url",
            IndicatorKind::Mutex => "mutex",
            IndicatorKind::File => "file",
            IndicatorKind::Registry => "registry",
            IndicatorKind::Port => "port",
            IndicatorKind::Email => "email",
            IndicatorKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<IndicatorKind> {
        Some(match s.to_ascii_lowercase().as_str() {
            "hash" | "sha256" | "md5" => IndicatorKind::Hash,
            "ip" | "ipv4" | "ipv6" => IndicatorKind::Ip,
            "domain" | "host" => IndicatorKind::Domain,
            "url" => IndicatorKind::Url,
            "mutex" => IndicatorKind::Mutex,
            "file" | "path" => IndicatorKind::File,
            "registry" | "reg" => IndicatorKind::Registry,
            "port" => IndicatorKind::Port,
            "email" => IndicatorKind::Email,
            "other" => IndicatorKind::Other,
            _ => return None,
        })
    }

    pub fn from_ioc(k: IocKind) -> IndicatorKind {
        match k {
            IocKind::Hash => IndicatorKind::Hash,
            IocKind::Ip => IndicatorKind::Ip,
            IocKind::Domain => IndicatorKind::Domain,
            IocKind::Url => IndicatorKind::Url,
            IocKind::Mutex => IndicatorKind::Mutex,
            IocKind::File => IndicatorKind::File,
            IocKind::Registry => IndicatorKind::Registry,
            IocKind::Port => IndicatorKind::Port,
            IocKind::Email => IndicatorKind::Email,
            IocKind::Other => IndicatorKind::Other,
        }
    }
}

/// One indicator of compromise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
    /// Where the indicator came from, e.g. a scan or a feed name.
    pub source: String,
    /// 0-100.
    pub confidence: u8,
    pub first_seen: u64,
    pub last_seen: u64,
    pub tags: Vec<String>,
    pub description: String,
}

impl Indicator {
    pub fn new(kind: IndicatorKind, value: impl Into<String>, source: &str, confidence: u8) -> Indicator {
        let now = time::now_unix();
        Indicator {
            kind,
            value: value.into(),
            source: source.to_string(),
            confidence: confidence.min(100),
            first_seen: now,
            last_seen: now,
            tags: Vec::new(),
            description: String::new(),
        }
    }

    pub fn tag(mut self, tag: &str) -> Indicator {
        if !self.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
            self.tags.push(tag.to_string());
        }
        self
    }

    pub fn describe(mut self, text: &str) -> Indicator {
        self.description = text.to_string();
        self
    }

    fn key(&self) -> (IndicatorKind, String) {
        (self.kind, self.value.to_ascii_lowercase())
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("kind", Json::str(self.kind.as_str())),
            ("value", Json::str(self.value.clone())),
            ("source", Json::str(self.source.clone())),
            ("confidence", Json::from(self.confidence as u64)),
            ("first_seen", Json::from(self.first_seen)),
            ("last_seen", Json::from(self.last_seen)),
            ("tags", Json::from(self.tags.clone())),
            ("description", Json::str(self.description.clone())),
        ])
    }

    pub fn from_json(j: &Json) -> Option<Indicator> {
        let kind = IndicatorKind::parse(j.get_str("kind")?)?;
        let value = j.get_str("value")?.trim().to_string();
        if value.is_empty() {
            return None;
        }
        let now = time::now_unix();
        Some(Indicator {
            kind,
            value,
            source: j.get_str("source").unwrap_or("import").to_string(),
            confidence: j.get_u64("confidence").unwrap_or(50).min(100) as u8,
            first_seen: j.get_u64("first_seen").unwrap_or(now),
            last_seen: j.get_u64("last_seen").unwrap_or(now),
            tags: j.string_list("tags"),
            description: j.get_str("description").unwrap_or_default().to_string(),
        })
    }
}

/// A local indicator database.
#[derive(Debug, Clone, Default)]
pub struct IntelDb {
    pub version: u32,
    pub updated: u64,
    pub indicators: Vec<Indicator>,
}

impl IntelDb {
    pub fn new() -> IntelDb {
        IntelDb { version: 1, updated: time::now_unix(), indicators: Vec::new() }
    }

    /// Load from the default location; a missing or broken file yields an
    /// empty database.
    pub fn load_default() -> IntelDb {
        IntelDb::load(&platform::intel_file())
    }

    pub fn load(path: &Path) -> IntelDb {
        match std::fs::read(path) {
            Ok(bytes) => match Json::parse_bytes(&bytes) {
                Ok(j) => IntelDb::from_json(&j),
                Err(e) => {
                    log::error(format!("intel: {} is unreadable: {}", path.display(), e));
                    IntelDb::new()
                }
            },
            Err(_) => IntelDb::new(),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        cfs::write_atomic(path, self.to_json().to_string_pretty().as_bytes())
    }

    pub fn save_default(&self) -> std::io::Result<()> {
        self.save(&platform::intel_file())
    }

    pub fn len(&self) -> usize {
        self.indicators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.indicators.is_empty()
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("version", Json::from(self.version as u64)),
            ("updated", Json::from(self.updated)),
            ("indicators", Json::Arr(self.indicators.iter().map(|i| i.to_json()).collect())),
        ])
    }

    pub fn from_json(j: &Json) -> IntelDb {
        let mut db = IntelDb::new();
        db.version = j.get_u64("version").unwrap_or(1) as u32;
        db.updated = j.get_u64("updated").unwrap_or(db.updated);
        if let Some(arr) = j.get_array("indicators") {
            for item in arr {
                if let Some(i) = Indicator::from_json(item) {
                    db.add(i);
                }
            }
        }
        db
    }

    /// Add or merge an indicator. Returns true when it was new.
    pub fn add(&mut self, ind: Indicator) -> bool {
        self.updated = time::now_unix();
        if let Some(existing) = self.indicators.iter_mut().find(|e| e.key() == ind.key()) {
            existing.last_seen = existing.last_seen.max(ind.last_seen);
            existing.first_seen = existing.first_seen.min(ind.first_seen);
            existing.confidence = existing.confidence.max(ind.confidence);
            if existing.description.is_empty() {
                existing.description = ind.description.clone();
            }
            for t in &ind.tags {
                if !existing.tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    existing.tags.push(t.clone());
                }
            }
            if !existing.source.contains(&ind.source) {
                existing.source = format!("{}, {}", existing.source, ind.source);
            }
            false
        } else {
            self.indicators.push(ind);
            true
        }
    }

    /// Merge another database. Returns the number of new indicators.
    pub fn merge(&mut self, other: &IntelDb) -> usize {
        let mut n = 0;
        for i in &other.indicators {
            if self.add(i.clone()) {
                n += 1;
            }
        }
        n
    }

    /// Read a JSON document. Both a full database and a bare array of
    /// indicators are accepted.
    pub fn import_json(&mut self, text: &str) -> Result<usize, String> {
        let j = Json::parse(text)?;
        let items: &[Json] = match &j {
            Json::Arr(a) => a,
            _ => j.get_array("indicators").ok_or("no 'indicators' array in the document")?,
        };
        // Validate everything first so that a bad document changes nothing.
        let parsed: Vec<Indicator> = items
            .iter()
            .map(|item| Indicator::from_json(item).ok_or_else(|| "an indicator is missing its kind or value".to_string()))
            .collect::<Result<_, _>>()?;
        let mut n = 0;
        for ind in parsed {
            if self.add(ind) {
                n += 1;
            }
        }
        Ok(n)
    }

    pub fn import_file(&mut self, path: &Path) -> Result<usize, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        self.import_json(&text)
    }

    pub fn lookup(&self, kind: IndicatorKind, value: &str) -> Option<&Indicator> {
        let v = value.to_ascii_lowercase();
        self.indicators.iter().find(|i| i.kind == kind && i.value.to_ascii_lowercase() == v)
    }

    /// Indicators that match a scan report (its hashes, its IOCs and those
    /// of all archive members).
    pub fn match_report(&self, report: &ScanReport) -> Vec<&Indicator> {
        let mut out: Vec<&Indicator> = Vec::new();
        let mut consider = |hash: &str, iocs: &[crate::scan::models::Ioc]| {
            for kind in [IndicatorKind::Hash] {
                if let Some(i) = self.lookup(kind, hash) {
                    out.push(i);
                }
            }
            for ioc in iocs {
                let kind = IndicatorKind::from_ioc(ioc.kind);
                if matches!(kind, IndicatorKind::Ip | IndicatorKind::Domain) {
                    // An IP:port indicator also matches the bare address.
                    if let Some(i) = self.lookup(kind, &ioc.value).or_else(|| {
                        ioc.value.split_once(':').and_then(|(host, _)| self.lookup(kind, host))
                    }) {
                        out.push(i);
                        continue;
                    }
                }
                if let Some(i) = self.lookup(kind, &ioc.value) {
                    out.push(i);
                }
            }
        };
        consider(&report.sha256, &report.iocs);
        for m in &report.members {
            out.extend(self.match_report(m));
        }
        out.sort_by(|a, b| a.key().cmp(&b.key()));
        out.dedup_by(|a, b| a.key() == b.key());
        out
    }

    /// Turn a detection into indicators worth sharing.
    pub fn harvest(report: &ScanReport, source: &str) -> Vec<Indicator> {
        let mut out = Vec::new();
        if report.verdict == Verdict::Clean {
            return out;
        }
        let family = report.family.clone().unwrap_or_else(|| "unknown".into());
        let mut add_report = |r: &ScanReport| {
            if r.verdict == Verdict::Clean {
                return;
            }
            let fam = r.family.clone().unwrap_or_else(|| family.clone());
            if r.sha256.len() == 64 {
                out.push(
                    Indicator::new(IndicatorKind::Hash, r.sha256.clone(), source, 95)
                        .tag(&fam)
                        .describe(&format!("{} ({})", r.summary(), r.path)),
                );
            }
            for ioc in &r.iocs {
                // Low-confidence noise (paths, registry keys, ports) is not
                // worth sharing.
                if ioc.confidence < 60 || matches!(ioc.kind, IocKind::File | IocKind::Registry | IocKind::Port | IocKind::Other) {
                    continue;
                }
                out.push(Indicator::new(IndicatorKind::from_ioc(ioc.kind), ioc.value.clone(), source, ioc.confidence).tag(&fam));
            }
        };
        add_report(report);
        for m in &report.members {
            add_report(m);
        }
        out
    }

    /// Drop indicators not seen for `max_age_days`. Returns how many went.
    pub fn prune(&mut self, max_age_days: u64, now: u64) -> usize {
        let cutoff = now.saturating_sub(max_age_days.saturating_mul(86_400));
        let before = self.indicators.len();
        self.indicators.retain(|i| i.last_seen >= cutoff);
        before - self.indicators.len()
    }

    /// Number of indicators per kind.
    pub fn counts(&self) -> Vec<(IndicatorKind, usize)> {
        let mut m: BTreeMap<IndicatorKind, usize> = BTreeMap::new();
        for i in &self.indicators {
            *m.entry(i.kind).or_default() += 1;
        }
        m.into_iter().collect()
    }

    /// Case-insensitive substring search over value, tags and description.
    pub fn search(&self, query: &str) -> Vec<&Indicator> {
        let q = query.to_ascii_lowercase();
        self.indicators
            .iter()
            .filter(|i| {
                i.value.to_ascii_lowercase().contains(&q)
                    || i.description.to_ascii_lowercase().contains(&q)
                    || i.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// CSV export: `kind,value,confidence,source,tags,description`.
    pub fn to_csv(&self) -> String {
        let mut out = String::from("kind,value,confidence,source,tags,description\n");
        for i in &self.indicators {
            let field = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            out.push_str(&format!(
                "{},{},{},{},{},{}\n",
                i.kind.as_str(),
                field(&i.value),
                i.confidence,
                field(&i.source),
                field(&i.tags.join(";")),
                field(&i.description)
            ));
        }
        out
    }
}

/// Files and hashes that are never reported.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    pub hashes: Vec<String>,
    pub paths: Vec<String>,
    /// Subject names of trusted code signing certificates.
    pub signers: Vec<String>,
}

impl Allowlist {
    pub fn load(path: &Path) -> Allowlist {
        match std::fs::read(path) {
            Ok(bytes) => match Json::parse_bytes(&bytes) {
                Ok(j) => Allowlist::from_json(&j),
                Err(e) => {
                    log::error(format!("allowlist: {} is unreadable: {}", path.display(), e));
                    Allowlist::default()
                }
            },
            Err(_) => Allowlist::default(),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        cfs::write_atomic(path, self.to_json().to_string_pretty().as_bytes())
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("hashes", Json::from(self.hashes.clone())),
            ("paths", Json::from(self.paths.clone())),
            ("signers", Json::from(self.signers.clone())),
        ])
    }

    pub fn from_json(j: &Json) -> Allowlist {
        let list = |k: &str| j.string_list(k).into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        Allowlist { hashes: list("hashes"), paths: list("paths"), signers: list("signers") }
    }

    pub fn add_hash(&mut self, sha256: &str) -> bool {
        let h = sha256.trim().to_ascii_lowercase();
        if h.len() != 64 || self.hashes.iter().any(|x| *x == h) {
            return false;
        }
        self.hashes.push(h);
        true
    }

    pub fn add_path(&mut self, path: &str) -> bool {
        let p = path.trim().to_string();
        if p.is_empty() || self.paths.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
            return false;
        }
        self.paths.push(p);
        true
    }

    pub fn remove(&mut self, needle: &str) -> bool {
        let n = needle.trim().to_ascii_lowercase();
        let before = self.hashes.len() + self.paths.len();
        self.hashes.retain(|h| h.to_ascii_lowercase() != n);
        self.paths.retain(|p| p.to_ascii_lowercase() != n);
        self.hashes.len() + self.paths.len() != before
    }

    /// True when the file is allowed by hash or by path prefix.
    pub fn is_allowed(&self, path: &str, sha256: &str) -> bool {
        let h = sha256.to_ascii_lowercase();
        if !h.is_empty() && self.hashes.iter().any(|x| *x == h) {
            return true;
        }
        let p = path.to_ascii_lowercase().replace('\\', "/");
        self.paths.iter().any(|x| {
            let x = x.to_ascii_lowercase().replace('\\', "/");
            let x = x.trim_end_matches('*');
            !x.is_empty() && (p == x || p.starts_with(&format!("{}/", x.trim_end_matches('/'))) || p.starts_with(x))
        })
    }
}

/// Merge a signature database file into `db`. Returns the number of rules
/// that were added or replaced.
pub fn update_signatures(db: &mut SignatureDb, path: &Path) -> Result<usize, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let n = db.import_json(&text)?;
    db.updated = time::now_unix();
    Ok(n)
}

/// Severity helper for intel matches.
pub fn severity_of(indicators: &[&Indicator]) -> Severity {
    let top = indicators.iter().map(|i| i.confidence).max().unwrap_or(0);
    if top >= 90 {
        Severity::Critical
    } else if top >= 70 {
        Severity::High
    } else if top >= 40 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::engine::Engine;
    use crate::selftest;

    fn temp(tag: &str) -> std::path::PathBuf {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("wraith-intel-{}-{}", tag, crate::core::rng::hex_id(6)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn add_merges_duplicates() {
        let mut db = IntelDb::new();
        let a = Indicator::new(IndicatorKind::Ip, "203.0.113.9", "scan", 60).tag("njRAT");
        assert!(db.add(a.clone()));
        assert!(!db.add(Indicator::new(IndicatorKind::Ip, "203.0.113.9", "feed", 90).tag("c2")));
        assert_eq!(db.len(), 1);
        let i = db.lookup(IndicatorKind::Ip, "203.0.113.9").unwrap();
        assert_eq!(i.confidence, 90);
        assert_eq!(i.source, "scan, feed");
        assert_eq!(i.tags, vec!["njRAT", "c2"]);
        assert!(db.lookup(IndicatorKind::Domain, "203.0.113.9").is_none());
        // Kinds are case-insensitive on the wire.
        assert_eq!(IndicatorKind::parse("IP"), Some(IndicatorKind::Ip));
        assert_eq!(IndicatorKind::parse("nope"), None);
        assert_eq!(IndicatorKind::from_ioc(IocKind::Mutex), IndicatorKind::Mutex);
    }

    #[test]
    fn import_and_export() {
        let dir = temp("io");
        let mut db = IntelDb::new();
        let text = r#"{"indicators":[
            {"kind":"domain","value":"c2.example.test","source":"feed","confidence":80,"tags":["c2"]},
            {"kind":"hash","value":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","confidence":100},
            {"kind":"bogus","value":"x"},
            {"kind":"ip","value":""}
        ]}"#;
        // The strict importer rejects the whole document.
        assert!(db.import_json(text).is_err());
        assert!(db.is_empty());

        let good = r#"[{"kind":"domain","value":"c2.example.test","source":"feed","confidence":80,"tags":["c2"]},
            {"kind":"hash","value":"275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F","confidence":100}]"#;
        assert_eq!(db.import_json(good).unwrap(), 2);
        assert_eq!(db.import_json(good).unwrap(), 0);
        assert!(db.import_json("{}").is_err());
        assert!(db.import_json("not json").is_err());

        let path = dir.join("intel.json");
        db.save(&path).unwrap();
        let back = IntelDb::load(&path);
        assert_eq!(back.len(), 2);
        assert!(back.lookup(IndicatorKind::Hash, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").is_some());
        let csv = db.to_csv();
        assert!(csv.starts_with("kind,value,confidence"));
        assert!(csv.contains("c2.example.test"));
        assert_eq!(db.counts().len(), 2);
        assert_eq!(db.search("EXAMPLE").len(), 1);
        assert_eq!(IntelDb::load(&dir.join("missing.json")).len(), 0);
        std::fs::write(&path, b"{broken").unwrap();
        assert_eq!(IntelDb::load(&path).len(), 0);

        let mut other = IntelDb::new();
        other.add(Indicator::new(IndicatorKind::Url, "http://x/y", "s", 50));
        assert_eq!(db.merge(&other), 1);
        assert_eq!(db.merge(&other), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn harvest_and_match_reports() {
        let e = Engine::builtin();
        let report = e.scan_bytes(&selftest::eicar(), "eicar.com");
        let inds = IntelDb::harvest(&report, "unit-test");
        assert_eq!(inds.len(), 1);
        assert_eq!(inds[0].kind, IndicatorKind::Hash);

        // Clean files contribute nothing.
        let clean = e.scan_bytes(b"hello", "a.txt");
        assert!(IntelDb::harvest(&clean, "unit-test").is_empty());

        let dir = temp("match");
        let samples = selftest::generate_samples(&dir).unwrap();
        let nj = samples.iter().find(|s| cfs::file_name(&s.path) == "njRAT_sim.exe").unwrap();
        let report = e.scan_file(&nj.path);
        let mut db = IntelDb::new();
        for i in IntelDb::harvest(&report, "scan") {
            db.add(i);
        }
        assert!(db.lookup(IndicatorKind::Hash, &report.sha256).is_some());
        assert!(db.lookup(IndicatorKind::Ip, "192.0.2.10").is_some());
        let hits = db.match_report(&report);
        assert!(hits.len() >= 2);
        assert_eq!(severity_of(&hits), Severity::Critical);
        assert_eq!(severity_of(&[]), Severity::Low);
        // An unrelated report does not match.
        assert!(db.match_report(&clean).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_and_allowlist() {
        let mut db = IntelDb::new();
        let mut old = Indicator::new(IndicatorKind::Domain, "old.example", "s", 50);
        old.last_seen = 1_000;
        db.add(old);
        db.add(Indicator::new(IndicatorKind::Domain, "new.example", "s", 50));
        assert_eq!(db.prune(1, 1_000 + 2 * 86_400), 1);
        assert_eq!(db.len(), 1);

        let dir = temp("allow");
        let path = dir.join("allow.json");
        let mut al = Allowlist::default();
        assert!(al.add_hash("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        assert!(!al.add_hash("short"));
        assert!(!al.add_hash("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F"));
        assert!(al.add_path("/opt/myapp/"));
        assert!(!al.add_path("/opt/myapp/"));
        assert!(al.is_allowed("/anything", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        assert!(al.is_allowed("/opt/myapp/bin/x", ""));
        assert!(al.add_path("C:\\Tools\\"));
        assert!(al.is_allowed("c:\\tools\\x.exe", ""));
        assert!(!al.is_allowed("/opt/other/x", "abc"));
        al.save(&path).unwrap();
        let mut back = Allowlist::load(&path);
        assert_eq!(back.hashes.len(), 1);
        assert_eq!(back.paths.len(), 2);
        assert!(back.remove("/opt/myapp/"));
        assert!(!back.remove("/opt/myapp/"));
        assert!(back.remove("C:\\Tools\\"));
        std::fs::write(&path, b"nope").unwrap();
        assert!(Allowlist::load(&path).hashes.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signature_update() {
        let dir = temp("sig");
        let path = dir.join("rules.json");
        let text = r#"{"version":2,"updated":1,"rules":[{"id":"CUSTOM.TEST","name":"Test rule","severity":"high","score":80,
            "strings":[{"id":"a","text":"hello-world-marker"}],"condition":"a"}],"hashes":[],"disabled":[]}"#;
        std::fs::write(&path, text).unwrap();
        let mut db = SignatureDb::builtin();
        let before = db.rules.len();
        assert_eq!(update_signatures(&mut db, &path).unwrap(), 1);
        assert_eq!(db.rules.len(), before + 1);
        let hits = db.scan(b"xx hello-world-marker xx", None, 24);
        assert!(hits.iter().any(|h| db.rules[h.rule_index].id == "CUSTOM.TEST"));
        assert!(update_signatures(&mut db, &dir.join("nope.json")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
