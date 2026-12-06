//! Data model shared by the whole scanning engine.

use crate::core::json::Json;
use std::collections::BTreeMap;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }

    /// Severity implied by a score.
    pub fn from_score(score: u32) -> Severity {
        match score {
            90.. => Severity::Critical,
            60..=89 => Severity::High,
            35..=59 => Severity::Medium,
            15..=34 => Severity::Low,
            _ => Severity::Info,
        }
    }
}

/// The overall conclusion for a scanned object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
        }
    }

    pub fn parse(s: &str) -> Option<Verdict> {
        match s.to_ascii_lowercase().as_str() {
            "clean" | "ok" => Some(Verdict::Clean),
            "suspicious" | "susp" => Some(Verdict::Suspicious),
            "malicious" | "malware" | "detected" => Some(Verdict::Malicious),
            _ => None,
        }
    }

    pub fn is_bad(self) -> bool {
        self != Verdict::Clean
    }
}

/// What kind of thing a finding describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Signature,
    RatCapability,
    Injection,
    Keylogging,
    ScreenCapture,
    AudioVideo,
    CredentialAccess,
    Persistence,
    Evasion,
    Network,
    Obfuscation,
    Packing,
    Masquerading,
    Structural,
    Script,
    Archive,
    Config,
    Behavior,
    Memory,
    Privacy,
    Other,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Signature => "signature",
            Category::RatCapability => "rat-capability",
            Category::Injection => "injection",
            Category::Keylogging => "keylogging",
            Category::ScreenCapture => "screen-capture",
            Category::AudioVideo => "audio-video",
            Category::CredentialAccess => "credential-access",
            Category::Persistence => "persistence",
            Category::Evasion => "evasion",
            Category::Network => "network",
            Category::Obfuscation => "obfuscation",
            Category::Packing => "packing",
            Category::Masquerading => "masquerading",
            Category::Structural => "structural",
            Category::Script => "script",
            Category::Archive => "archive",
            Category::Config => "config",
            Category::Behavior => "behavior",
            Category::Memory => "memory",
            Category::Privacy => "privacy",
            Category::Other => "other",
        }
    }
}

/// One thing the engine noticed about an object.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Stable identifier, e.g. `HEUR.INJECT.REMOTE_THREAD`.
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    /// Contribution to the detection score.
    pub score: u32,
    pub category: Category,
    pub evidence: Vec<String>,
    /// MITRE ATT&CK technique ids.
    pub mitre: Vec<String>,
}

impl Finding {
    pub fn new(id: &str, title: &str, score: u32, category: Category) -> Finding {
        Finding {
            id: id.to_string(),
            title: title.to_string(),
            description: String::new(),
            severity: Severity::from_score(score),
            score,
            category,
            evidence: Vec::new(),
            mitre: Vec::new(),
        }
    }

    pub fn desc(mut self, text: &str) -> Finding {
        self.description = text.to_string();
        self
    }

    pub fn evidence(mut self, text: impl Into<String>) -> Finding {
        self.evidence.push(text.into());
        self
    }

    pub fn mitre(mut self, ids: &[&str]) -> Finding {
        self.mitre = ids.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::str(self.id.clone())),
            ("title", Json::str(self.title.clone())),
            ("description", Json::str(self.description.clone())),
            ("severity", Json::str(self.severity.as_str())),
            ("score", Json::from(self.score)),
            ("category", Json::str(self.category.as_str())),
            ("evidence", Json::from(self.evidence.clone())),
            ("mitre", Json::from(self.mitre.clone())),
        ])
    }
}

/// Kinds of indicators of compromise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IocKind {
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

impl IocKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IocKind::Hash => "hash",
            IocKind::Ip => "ip",
            IocKind::Domain => "domain",
            IocKind::Url => "url",
            IocKind::Mutex => "mutex",
            IocKind::File => "file",
            IocKind::Registry => "registry",
            IocKind::Port => "port",
            IocKind::Email => "email",
            IocKind::Other => "other",
        }
    }
}

/// An indicator of compromise harvested during analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ioc {
    pub kind: IocKind,
    pub value: String,
    pub context: String,
    /// 0-100
    pub confidence: u8,
}

impl Ioc {
    pub fn new(kind: IocKind, value: impl Into<String>, context: &str, confidence: u8) -> Ioc {
        Ioc { kind, value: value.into(), context: context.to_string(), confidence }
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("kind", Json::str(self.kind.as_str())),
            ("value", Json::str(self.value.clone())),
            ("context", Json::str(self.context.clone())),
            ("confidence", Json::from(self.confidence as u64)),
        ])
    }
}

/// A decrypted or parsed RAT configuration.
#[derive(Debug, Clone, Default)]
pub struct ExtractedConfig {
    pub family: String,
    /// 0-100
    pub confidence: u8,
    /// How the configuration was recovered (for the report).
    pub method: String,
    pub fields: Vec<(String, String)>,
    pub iocs: Vec<Ioc>,
}

impl ExtractedConfig {
    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.fields.push((key.to_string(), value.into()));
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("family", Json::str(self.family.clone())),
            ("confidence", Json::from(self.confidence as u64)),
            ("method", Json::str(self.method.clone())),
            (
                "fields",
                Json::Obj(self.fields.iter().map(|(k, v)| (k.clone(), Json::str(v.clone()))).collect()),
            ),
            ("iocs", Json::Arr(self.iocs.iter().map(|i| i.to_json()).collect())),
        ])
    }
}

/// Coarse classification of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    Pe,
    Elf,
    MachO,
    Zip,
    Jar,
    Apk,
    OfficeOpenXml,
    Ole,
    Rar,
    SevenZ,
    Gzip,
    Bzip2,
    Xz,
    Tar,
    Pdf,
    Rtf,
    Lnk,
    Cab,
    Iso,
    Image,
    Script,
    Text,
    Data,
    Empty,
    Unknown,
}

impl FileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Pe => "pe",
            FileKind::Elf => "elf",
            FileKind::MachO => "macho",
            FileKind::Zip => "zip",
            FileKind::Jar => "jar",
            FileKind::Apk => "apk",
            FileKind::OfficeOpenXml => "ooxml",
            FileKind::Ole => "ole",
            FileKind::Rar => "rar",
            FileKind::SevenZ => "7z",
            FileKind::Gzip => "gzip",
            FileKind::Bzip2 => "bzip2",
            FileKind::Xz => "xz",
            FileKind::Tar => "tar",
            FileKind::Pdf => "pdf",
            FileKind::Rtf => "rtf",
            FileKind::Lnk => "lnk",
            FileKind::Cab => "cab",
            FileKind::Iso => "iso",
            FileKind::Image => "image",
            FileKind::Script => "script",
            FileKind::Text => "text",
            FileKind::Data => "data",
            FileKind::Empty => "empty",
            FileKind::Unknown => "unknown",
        }
    }

    /// Formats the signature database can restrict rules to.
    pub fn signature_format(self) -> Option<&'static str> {
        match self {
            FileKind::Pe => Some("pe"),
            FileKind::Elf => Some("elf"),
            FileKind::MachO => Some("macho"),
            FileKind::Script => Some("script"),
            FileKind::Text => Some("text"),
            _ => None,
        }
    }

    pub fn is_binary_executable(self) -> bool {
        matches!(self, FileKind::Pe | FileKind::Elf | FileKind::MachO)
    }

    pub fn is_archive(self) -> bool {
        matches!(
            self,
            FileKind::Zip
                | FileKind::Jar
                | FileKind::Apk
                | FileKind::OfficeOpenXml
                | FileKind::Rar
                | FileKind::SevenZ
                | FileKind::Gzip
                | FileKind::Bzip2
                | FileKind::Xz
                | FileKind::Tar
                | FileKind::Cab
                | FileKind::Iso
                | FileKind::Ole
        )
    }
}

/// Section metadata for the report and GUI.
#[derive(Debug, Clone, Default)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub entropy: f64,
    pub flags: Vec<&'static str>,
}

/// Trust level of a binary's digital signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Signature present and valid.
    Trusted,
    /// No signature at all.
    Unsigned,
    /// Signature present but broken or untrusted.
    Invalid,
    /// Not checked (unsupported platform or format).
    Unknown,
}

impl Trust {
    pub fn as_str(self) -> &'static str {
        match self {
            Trust::Trusted => "trusted",
            Trust::Unsigned => "unsigned",
            Trust::Invalid => "invalid",
            Trust::Unknown => "unknown",
        }
    }
}

/// Format-independent view of a parsed executable.
#[derive(Debug, Clone, Default)]
pub struct BinaryInfo {
    pub format: String,
    pub arch: String,
    pub subsystem: String,
    pub compile_time: u64,
    pub entry_point: u64,
    pub image_base: u64,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub trust: Trust,
    pub imphash: String,
    pub sections: Vec<SectionInfo>,
    /// `dll!function` (PE), symbol names (ELF/Mach-O).
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    /// ELF DT_NEEDED / Mach-O dylibs.
    pub libraries: Vec<String>,
    pub resources: Vec<String>,
    pub notes: Vec<String>,
    pub overlay_size: u64,
    pub entropy: f64,
    pub packed: Option<String>,
}

impl Default for Trust {
    fn default() -> Self {
        Trust::Unknown
    }
}

impl BinaryInfo {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("format", Json::str(self.format.clone())),
            ("arch", Json::str(self.arch.clone())),
            ("subsystem", Json::str(self.subsystem.clone())),
            ("compile_time", Json::from(self.compile_time)),
            ("entry_point", Json::from(self.entry_point)),
            ("image_base", Json::from(self.image_base)),
            ("is_dll", Json::Bool(self.is_dll)),
            ("is_dotnet", Json::Bool(self.is_dotnet)),
            ("trust", Json::str(self.trust.as_str())),
            ("imphash", Json::str(self.imphash.clone())),
            (
                "sections",
                Json::Arr(
                    self.sections
                        .iter()
                        .map(|s| {
                            Json::obj(vec![
                                ("name", Json::str(s.name.clone())),
                                ("virtual_size", Json::from(s.virtual_size)),
                                ("raw_size", Json::from(s.raw_size)),
                                ("entropy", Json::from((s.entropy * 1000.0).round() / 1000.0)),
                                ("flags", Json::from(s.flags.iter().map(|f| f.to_string()).collect::<Vec<_>>())),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("imports", Json::from(self.imports.iter().take(400).cloned().collect::<Vec<_>>())),
            ("exports", Json::from(self.exports.iter().take(200).cloned().collect::<Vec<_>>())),
            ("libraries", Json::from(self.libraries.clone())),
            ("resources", Json::from(self.resources.clone())),
            ("notes", Json::from(self.notes.clone())),
            ("overlay_size", Json::from(self.overlay_size)),
            ("entropy", Json::from((self.entropy * 1000.0).round() / 1000.0)),
            ("packed", self.packed.clone().map(Json::Str).unwrap_or(Json::Null)),
        ])
    }
}

/// Everything the engine learned about one file (or archive member).
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub path: String,
    pub size: u64,
    pub modified: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub file_type: String,
    pub kind: FileKind,
    pub findings: Vec<Finding>,
    pub config: Option<ExtractedConfig>,
    pub iocs: Vec<Ioc>,
    pub info: Option<BinaryInfo>,
    /// A small sample of interesting strings for the report.
    pub strings: Vec<String>,
    pub score: u32,
    pub verdict: Verdict,
    pub detection: Option<String>,
    pub family: Option<String>,
    pub scan_time_us: u64,
    pub errors: Vec<String>,
    /// Why the file was not analysed (too large, excluded, …).
    pub skipped: Option<String>,
    /// Archive members that produced findings.
    pub members: Vec<ScanReport>,
}

impl Default for ScanReport {
    fn default() -> Self {
        ScanReport {
            path: String::new(),
            size: 0,
            modified: 0,
            md5: String::new(),
            sha1: String::new(),
            sha256: String::new(),
            file_type: String::new(),
            kind: FileKind::Unknown,
            findings: Vec::new(),
            config: None,
            iocs: Vec::new(),
            info: None,
            strings: Vec::new(),
            score: 0,
            verdict: Verdict::Clean,
            detection: None,
            family: None,
            scan_time_us: 0,
            errors: Vec::new(),
            skipped: None,
            members: Vec::new(),
        }
    }
}

impl ScanReport {
    pub fn is_clean(&self) -> bool {
        self.verdict == Verdict::Clean
    }

    /// Highest severity among findings.
    pub fn max_severity(&self) -> Severity {
        self.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info)
    }

    /// All findings, including those of archive members.
    pub fn all_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.findings.iter().collect();
        for m in &self.members {
            v.extend(m.all_findings());
        }
        v
    }

    /// All IOCs, including those from archive members.
    pub fn all_iocs(&self) -> Vec<&Ioc> {
        let mut v: Vec<&Ioc> = self.iocs.iter().collect();
        for m in &self.members {
            v.extend(m.all_iocs());
        }
        v
    }

    /// One-line summary for tables.
    pub fn summary(&self) -> String {
        match (&self.detection, self.family.as_deref()) {
            (Some(d), Some(f)) => format!("{} [{}]", d, f),
            (Some(d), None) => d.clone(),
            (None, _) => self.verdict.as_str().to_string(),
        }
    }

    pub fn to_json(&self) -> Json {
        let mut j = Json::obj(vec![
            ("path", Json::str(self.path.clone())),
            ("size", Json::from(self.size)),
            ("modified", Json::from(self.modified)),
            ("md5", Json::str(self.md5.clone())),
            ("sha1", Json::str(self.sha1.clone())),
            ("sha256", Json::str(self.sha256.clone())),
            ("file_type", Json::str(self.file_type.clone())),
            ("kind", Json::str(self.kind.as_str())),
            ("score", Json::from(self.score)),
            ("verdict", Json::str(self.verdict.as_str())),
            ("detection", self.detection.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("family", self.family.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("scan_time_us", Json::from(self.scan_time_us)),
            ("findings", Json::Arr(self.findings.iter().map(|f| f.to_json()).collect())),
            ("iocs", Json::Arr(self.iocs.iter().map(|i| i.to_json()).collect())),
            ("config", self.config.as_ref().map(|c| c.to_json()).unwrap_or(Json::Null)),
            ("info", self.info.as_ref().map(|i| i.to_json()).unwrap_or(Json::Null)),
            ("strings", Json::from(self.strings.clone())),
            ("errors", Json::from(self.errors.clone())),
            ("skipped", self.skipped.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("members", Json::Arr(self.members.iter().map(|m| m.to_json()).collect())),
        ]);
        j.set("max_severity", Json::str(self.max_severity().as_str()));
        j
    }
}

/// Score thresholds.
pub const SCORE_SUSPICIOUS: u32 = 40;
pub const SCORE_MALICIOUS: u32 = 100;

/// Aggregate findings into a score. Findings within one category have
/// diminishing returns so that a single noisy category cannot dominate, while
/// evidence from several independent categories adds up.
pub fn compute_score(findings: &[Finding]) -> u32 {
    let mut by_cat: BTreeMap<Category, Vec<u32>> = BTreeMap::new();
    for f in findings {
        by_cat.entry(f.category).or_default().push(f.score);
    }
    let mut total = 0.0f64;
    for (_, mut scores) in by_cat {
        scores.sort_unstable_by(|a, b| b.cmp(a));
        let mut weight = 1.0;
        for s in scores {
            total += s as f64 * weight;
            weight *= 0.5;
        }
    }
    total.round().min(300.0) as u32
}

/// Map a score to a verdict.
pub fn verdict_for(score: u32) -> Verdict {
    if score >= SCORE_MALICIOUS {
        Verdict::Malicious
    } else if score >= SCORE_SUSPICIOUS {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    }
}

/// Pick the detection name for a report.
pub fn detection_name(findings: &[Finding], config: Option<&ExtractedConfig>) -> (Option<String>, Option<String>) {
    if let Some(sig) = findings.iter().find(|f| f.category == Category::Signature) {
        let family = if sig.id.starts_with("SIG.") { None } else { Some(sig.id.split('.').nth(1).unwrap_or("").to_string()) };
        let name = match &family {
            Some(f) if !f.is_empty() => format!("Wraith.RAT.{}", f),
            _ => format!("Wraith.{}", sig.id),
        };
        return (Some(name), family.filter(|f| !f.is_empty()));
    }
    if let Some(cfg) = config {
        let name = format!("Wraith.RAT.{}.Config", cfg.family);
        return (Some(name), Some(cfg.family.clone()));
    }
    if let Some(top) = findings.iter().max_by_key(|f| f.score) {
        return (Some(format!("Wraith.Heur.{}", top.id)), None);
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &str, score: u32, cat: Category) -> Finding {
        Finding::new(id, id, score, cat)
    }

    #[test]
    fn severity_from_score() {
        assert_eq!(Severity::from_score(95), Severity::Critical);
        assert_eq!(Severity::from_score(60), Severity::High);
        assert_eq!(Severity::from_score(35), Severity::Medium);
        assert_eq!(Severity::from_score(15), Severity::Low);
        assert_eq!(Severity::from_score(3), Severity::Info);
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("x"), None);
    }

    #[test]
    fn score_diminishes_within_category() {
        let findings = vec![
            f("A", 50, Category::Injection),
            f("B", 50, Category::Injection),
            f("C", 50, Category::Injection),
        ];
        // 50 + 25 + 12.5 = 87.5 -> 88
        assert_eq!(compute_score(&findings), 88);
    }

    #[test]
    fn score_adds_across_categories() {
        let findings = vec![
            f("A", 50, Category::Injection),
            f("B", 30, Category::Network),
            f("C", 25, Category::Persistence),
        ];
        assert_eq!(compute_score(&findings), 105);
        assert_eq!(verdict_for(105), Verdict::Malicious);
        assert_eq!(verdict_for(40), Verdict::Suspicious);
        assert_eq!(verdict_for(39), Verdict::Clean);
    }

    #[test]
    fn detection_naming() {
        let sig = vec![f("RAT.AsyncRAT", 100, Category::Signature)];
        let (d, fam) = detection_name(&sig, None);
        assert_eq!(d.as_deref(), Some("Wraith.RAT.AsyncRAT"));
        assert_eq!(fam.as_deref(), Some("AsyncRAT"));

        let generic = vec![f("SIG.EICAR", 100, Category::Signature)];
        let (d, fam) = detection_name(&generic, None);
        assert_eq!(d.as_deref(), Some("Wraith.SIG.EICAR"));
        assert_eq!(fam, None);

        let heur = vec![f("INJECT.REMOTE_THREAD", 60, Category::Injection)];
        let (d, fam) = detection_name(&heur, None);
        assert_eq!(d.as_deref(), Some("Wraith.Heur.INJECT.REMOTE_THREAD"));
        assert_eq!(fam, None);

        let mut cfg = ExtractedConfig::default();
        cfg.family = "njRAT".into();
        let (d, fam) = detection_name(&[], Some(&cfg));
        assert_eq!(d.as_deref(), Some("Wraith.RAT.njRAT.Config"));
        assert_eq!(fam.as_deref(), Some("njRAT"));
        assert_eq!(detection_name(&[], None), (None, None));
    }

    #[test]
    fn report_json_has_core_fields() {
        let mut r = ScanReport::default();
        r.path = "/tmp/x".into();
        r.verdict = Verdict::Malicious;
        r.findings.push(f("RAT.njRAT", 100, Category::Signature));
        r.kind = FileKind::Pe;
        let j = r.to_json();
        assert_eq!(j.get_str("path"), Some("/tmp/x"));
        assert_eq!(j.get_str("verdict"), Some("malicious"));
        assert_eq!(j.get_str("kind"), Some("pe"));
        assert_eq!(j.get_array("findings").unwrap().len(), 1);
        assert_eq!(j.get_str("max_severity"), Some("critical"));
        // The report must round-trip through the JSON parser.
        let text = j.to_string();
        assert!(Json::parse(&text).is_ok());
    }

    #[test]
    fn config_helpers() {
        let mut c = ExtractedConfig::default();
        c.set("Host", "c2.example.test");
        c.set("Port", "8808");
        assert_eq!(c.get("host"), Some("c2.example.test"));
        assert_eq!(c.get("nope"), None);
    }
}
