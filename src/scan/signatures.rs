//! Signature database: hash signatures and YARA-style string rules.
//!
//! All literal strings of all rules are compiled into two Aho-Corasick
//! automata (case-sensitive and case-insensitive), so scanning a file costs
//! two passes regardless of how many rules exist. Rules can be extended at
//! runtime with JSON documents (`wraith rules import`).

use crate::core::hash::unhex;
use crate::core::json::Json;
use crate::core::pattern::AhoCorasick;
use crate::scan::models::{Category, Finding, Severity};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// One string a rule looks for.
#[derive(Debug, Clone)]
pub struct RuleString {
    pub id: String,
    /// Resolved bytes.
    pub value: Vec<u8>,
    /// Also match the UTF-16LE form.
    pub wide: bool,
    pub nocase: bool,
    /// Require the match to be surrounded by non-word bytes, so that "Ryuk"
    /// does not match inside "RYUKOVAYA" or "BitRAT" inside "bitrate".
    pub word: bool,
    pub source: String,
}

impl RuleString {
    pub fn text(id: &str, text: &str) -> RuleString {
        RuleString {
            id: id.to_string(),
            value: text.as_bytes().to_vec(),
            wide: false,
            nocase: false,
            word: false,
            source: text.to_string(),
        }
    }

    /// Parse a hex string such as `"4D 5A 90 00"` (no wildcards).
    pub fn hex(id: &str, hex: &str) -> Result<RuleString, String> {
        let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        let value = unhex(&compact).ok_or_else(|| format!("rule string '{}': invalid hex", id))?;
        if value.is_empty() {
            return Err(format!("rule string '{}': empty pattern", id));
        }
        Ok(RuleString { id: id.to_string(), value, wide: false, nocase: false, word: false, source: hex.to_string() })
    }

    pub fn nocase(mut self) -> RuleString {
        self.nocase = true;
        self
    }

    pub fn wide(mut self) -> RuleString {
        self.wide = true;
        self
    }

    pub fn word(mut self) -> RuleString {
        self.word = true;
        self
    }

    pub fn utf16(value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() * 2);
        for &b in value {
            out.push(b);
            out.push(0);
        }
        out
    }

    pub fn to_json(&self) -> Json {
        let is_text = std::str::from_utf8(&self.value).is_ok() && !self.source.contains(' ');
        let mut j = Json::obj(vec![("id", Json::str(self.id.clone()))]);
        if is_text {
            j.set("text", Json::str(String::from_utf8_lossy(&self.value).into_owned()));
        } else {
            j.set("hex", Json::str(crate::core::hash::hex(&self.value)));
        }
        if self.nocase {
            j.set("nocase", Json::Bool(true));
        }
        if self.wide {
            j.set("wide", Json::Bool(true));
        }
        if self.word {
            j.set("word", Json::Bool(true));
        }
        j
    }

    pub fn from_json(j: &Json) -> Result<RuleString, String> {
        let id = j.get_str("id").ok_or("rule string needs an 'id'")?.to_string();
        let mut s = if let Some(t) = j.get_str("text") {
            if t.is_empty() {
                return Err(format!("rule string '{}' is empty", id));
            }
            RuleString::text(&id, t)
        } else if let Some(h) = j.get_str("hex") {
            RuleString::hex(&id, h)?
        } else {
            return Err(format!("rule string '{}' needs 'text' or 'hex'", id));
        };
        if j.get_bool("nocase").unwrap_or(false) {
            s = s.nocase();
        }
        if j.get_bool("wide").unwrap_or(false) {
            s = s.wide();
        }
        if j.get_bool("word").unwrap_or(false) {
            s = s.word();
        }
        Ok(s)
    }
}

/// Rule condition tree.
#[derive(Debug, Clone)]
pub enum Cond {
    /// One named string.
    Str(String),
    All(Vec<Cond>),
    Any(Vec<Cond>),
    AtLeast(usize, Vec<Cond>),
    Not(Box<Cond>),
    /// Any string of the rule.
    Them,
    /// Every string of the rule.
    AllOfThem,
    /// At least `n` strings of the rule.
    NOfThem(usize),
}

impl Cond {
    pub fn ids(list: &[&str]) -> Vec<Cond> {
        list.iter().map(|s| Cond::Str((*s).to_string())).collect()
    }
    pub fn all(list: &[&str]) -> Cond {
        Cond::All(Cond::ids(list))
    }
    pub fn any(list: &[&str]) -> Cond {
        Cond::Any(Cond::ids(list))
    }
    pub fn n(n: usize, list: &[&str]) -> Cond {
        Cond::AtLeast(n, Cond::ids(list))
    }

    pub fn to_json(&self) -> Json {
        match self {
            Cond::Str(s) => Json::str(s.clone()),
            Cond::All(v) => Json::obj(vec![("all", Json::Arr(v.iter().map(|c| c.to_json()).collect()))]),
            Cond::Any(v) => Json::obj(vec![("any", Json::Arr(v.iter().map(|c| c.to_json()).collect()))]),
            Cond::AtLeast(n, v) => Json::obj(vec![
                ("n", Json::from(*n as u64)),
                ("of", Json::Arr(v.iter().map(|c| c.to_json()).collect())),
            ]),
            Cond::Not(c) => Json::obj(vec![("not", c.to_json())]),
            Cond::Them => Json::obj(vec![("them", Json::str("any"))]),
            Cond::AllOfThem => Json::obj(vec![("them", Json::str("all"))]),
            Cond::NOfThem(n) => Json::obj(vec![("them", Json::from(*n as u64))]),
        }
    }

    pub fn from_json(j: &Json) -> Result<Cond, String> {
        if let Some(s) = j.as_str() {
            return Ok(Cond::Str(s.to_string()));
        }
        let obj = j.as_object().ok_or("condition must be a string or object")?;
        for (k, v) in obj {
            match k.as_str() {
                "all" => return Ok(Cond::All(parse_cond_list(v)?)),
                "any" => return Ok(Cond::Any(parse_cond_list(v)?)),
                "of" => {
                    let n = j.get_u64("n").ok_or("condition 'of' needs 'n'")? as usize;
                    return Ok(Cond::AtLeast(n, parse_cond_list(v)?));
                }
                "not" => return Ok(Cond::Not(Box::new(Cond::from_json(v)?))),
                "them" => {
                    return Ok(match v {
                        Json::Str(s) if s == "all" => Cond::AllOfThem,
                        Json::Str(s) if s == "any" => Cond::Them,
                        Json::Num(n) => Cond::NOfThem(*n as usize),
                        _ => return Err("'them' must be \"all\", \"any\" or a number".into()),
                    })
                }
                _ => {}
            }
        }
        Err("unrecognised condition".into())
    }
}

fn parse_cond_list(j: &Json) -> Result<Vec<Cond>, String> {
    j.as_array().ok_or("condition list must be an array")?.iter().map(Cond::from_json).collect()
}

fn eval(c: &Cond, hit: &dyn Fn(&str) -> bool, all: &[RuleString]) -> bool {
    match c {
        Cond::Str(s) => hit(s),
        Cond::Them => all.iter().any(|s| hit(&s.id)),
        Cond::AllOfThem => all.iter().all(|s| hit(&s.id)),
        Cond::NOfThem(n) => all.iter().filter(|s| hit(&s.id)).count() >= *n,
        Cond::All(v) => v.iter().all(|x| eval(x, hit, all)),
        Cond::Any(v) => v.iter().any(|x| eval(x, hit, all)),
        Cond::AtLeast(n, v) => v.iter().filter(|x| eval(x, hit, all)).count() >= *n,
        Cond::Not(c) => !eval(c, hit, all),
    }
}

fn collect_ids(c: &Cond, out: &mut Vec<String>) {
    match c {
        Cond::Str(s) => out.push(s.clone()),
        Cond::All(v) | Cond::Any(v) | Cond::AtLeast(_, v) => v.iter().for_each(|x| collect_ids(x, out)),
        Cond::Not(c) => collect_ids(c, out),
        _ => {}
    }
}

/// A signature rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub family: Option<String>,
    pub description: String,
    pub severity: Severity,
    pub score: u32,
    /// Formats the rule applies to (`pe`, `elf`, `macho`, `script`, `text`);
    /// empty means any.
    pub formats: Vec<String>,
    pub strings: Vec<RuleString>,
    pub condition: Cond,
    pub mitre: Vec<String>,
    pub tags: Vec<String>,
    pub enabled: bool,
    pub min_size: u64,
    pub max_size: u64,
    /// True for rules shipped with the engine.
    pub builtin: bool,
}

impl Rule {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() {
            return Err("rule needs an id".into());
        }
        if self.strings.is_empty() {
            return Err(format!("rule '{}' has no strings", self.id));
        }
        let mut ids = HashSet::new();
        for s in &self.strings {
            if s.value.is_empty() {
                return Err(format!("rule '{}': string '{}' is empty", self.id, s.id));
            }
            if !ids.insert(s.id.clone()) {
                return Err(format!("rule '{}': duplicate string id '{}'", self.id, s.id));
            }
        }
        let mut referenced = Vec::new();
        collect_ids(&self.condition, &mut referenced);
        for r in referenced {
            if !ids.contains(&r) {
                return Err(format!("rule '{}': condition refers to unknown string '{}'", self.id, r));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::str(self.id.clone())),
            ("name", Json::str(self.name.clone())),
            ("family", self.family.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("description", Json::str(self.description.clone())),
            ("severity", Json::str(self.severity.as_str())),
            ("score", Json::from(self.score)),
            ("formats", Json::from(self.formats.clone())),
            ("mitre", Json::from(self.mitre.clone())),
            ("tags", Json::from(self.tags.clone())),
            ("enabled", Json::Bool(self.enabled)),
            ("min_size", Json::from(self.min_size)),
            ("max_size", Json::from(self.max_size)),
            ("strings", Json::Arr(self.strings.iter().map(|s| s.to_json()).collect())),
            ("condition", self.condition.to_json()),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Rule, String> {
        let id = j.get_str("id").ok_or("rule needs an 'id'")?.to_string();
        let strings = j
            .get_array("strings")
            .ok_or_else(|| format!("rule '{}' needs 'strings'", id))?
            .iter()
            .map(RuleString::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let score = j.get_u64("score").unwrap_or(100) as u32;
        let rule = Rule {
            name: j.get_str("name").unwrap_or(&id).to_string(),
            family: j.get_str("family").map(|s| s.to_string()),
            description: j.get_str("description").unwrap_or("").to_string(),
            severity: j.get_str("severity").and_then(Severity::parse).unwrap_or(Severity::from_score(score)),
            score,
            formats: j.string_list("formats"),
            condition: match j.get("condition") {
                Some(c) => Cond::from_json(c)?,
                None => Cond::Them,
            },
            mitre: j.string_list("mitre"),
            tags: j.string_list("tags"),
            enabled: j.get_bool("enabled").unwrap_or(true),
            min_size: j.get_u64("min_size").unwrap_or(0),
            max_size: j.get_u64("max_size").unwrap_or(0),
            strings,
            id,
            builtin: false,
        };
        rule.validate()?;
        Ok(rule)
    }
}

/// A known file hash.
#[derive(Debug, Clone)]
pub struct HashSignature {
    pub sha256: String,
    pub name: String,
    pub family: Option<String>,
    pub severity: Severity,
}

impl HashSignature {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("sha256", Json::str(self.sha256.clone())),
            ("name", Json::str(self.name.clone())),
            ("family", self.family.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("severity", Json::str(self.severity.as_str())),
        ])
    }
    pub fn from_json(j: &Json) -> Option<HashSignature> {
        let sha256 = j.get_str("sha256")?.to_ascii_lowercase();
        if sha256.len() != 64 || unhex(&sha256).is_none() {
            return None;
        }
        Some(HashSignature {
            name: j.get_str("name").unwrap_or("Wraith.Sig").to_string(),
            family: j.get_str("family").map(|s| s.to_string()),
            severity: j.get_str("severity").and_then(Severity::parse).unwrap_or(Severity::Critical),
            sha256,
        })
    }
}

/// A rule that matched.
#[derive(Debug, Clone)]
pub struct RuleHit {
    pub rule_index: usize,
    /// `(string id, end offset)` for the first occurrence of each matched
    /// string.
    pub strings: Vec<(String, usize)>,
}

/// One automaton pattern: which rule string it belongs to, how long it is
/// and whether the whole-word check applies.
#[derive(Clone, Copy)]
struct PatInfo {
    key: u64,
    len: usize,
    wide: bool,
    word: bool,
}

struct Compiled {
    sensitive: AhoCorasick,
    sensitive_map: Vec<PatInfo>,
    insensitive: AhoCorasick,
    insensitive_map: Vec<PatInfo>,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_word_unit(u: u16) -> bool {
    u >= 128 || is_word_byte(u as u8)
}

/// Whether the match `start..end` is not glued to word characters on either
/// side. In the wide form the surrounding bytes are read as UTF-16 units.
fn word_boundary_ok(data: &[u8], start: usize, end: usize, wide: bool) -> bool {
    if wide {
        let before = if start >= 2 { Some(u16::from_le_bytes([data[start - 2], data[start - 1]])) } else { None };
        let after = if end + 1 < data.len() { Some(u16::from_le_bytes([data[end], data[end + 1]])) } else { None };
        !before.map_or(false, is_word_unit) && !after.map_or(false, is_word_unit)
    } else {
        let before = start.checked_sub(1).and_then(|i| data.get(i)).copied();
        let after = data.get(end).copied();
        !before.map_or(false, is_word_byte) && !after.map_or(false, is_word_byte)
    }
}

/// The signature database.
pub struct SignatureDb {
    pub rules: Vec<Rule>,
    pub hashes: HashMap<String, HashSignature>,
    pub disabled: HashSet<String>,
    pub version: u32,
    pub updated: u64,
    compiled: Compiled,
}

/// Counts for the UI and `wraith rules stats`.
#[derive(Debug, Clone, Default)]
pub struct DbStats {
    pub rules: usize,
    pub enabled_rules: usize,
    pub builtin_rules: usize,
    pub custom_rules: usize,
    pub strings: usize,
    pub patterns: usize,
    pub hashes: usize,
}

impl SignatureDb {
    fn empty() -> SignatureDb {
        SignatureDb {
            rules: Vec::new(),
            hashes: HashMap::new(),
            disabled: HashSet::new(),
            version: 1,
            updated: 0,
            compiled: Compiled {
                sensitive: AhoCorasick::new(Vec::new()),
                sensitive_map: Vec::new(),
                insensitive: AhoCorasick::new(Vec::new()),
                insensitive_map: Vec::new(),
            },
        }
    }

    /// The database shipped with the engine.
    pub fn builtin() -> SignatureDb {
        let mut db = SignatureDb::empty();
        db.rules = builtin_rules();
        for h in builtin_hashes() {
            db.hashes.insert(h.sha256.clone(), h);
        }
        db.recompile();
        db
    }

    /// Built-in rules plus the user database at `path` (if it exists).
    pub fn load(path: &Path) -> SignatureDb {
        let mut db = SignatureDb::builtin();
        let Ok(text) = std::fs::read_to_string(path) else { return db };
        if let Ok(j) = Json::parse(&text) {
            if let Err(e) = apply_user_json(&mut db, &j, false) {
                crate::core::log::warn(&format!("signature database: {}", e));
            }
        }
        db.recompile();
        db
    }

    /// Add or replace rules from a JSON document (an array of rules, or an
    /// object with `rules`, `hashes` and `disabled`).
    pub fn import_json(&mut self, text: &str) -> Result<usize, String> {
        let j = Json::parse(text)?;
        let before = self.rules.len();
        apply_user_json(self, &j, true)?;
        self.recompile();
        Ok(self.rules.len().saturating_sub(before))
    }

    /// User-visible part of the database (custom rules, hashes, disabled ids).
    pub fn to_json(&self) -> Json {
        let custom: Vec<Json> = self.rules.iter().filter(|r| !r.builtin).map(|r| r.to_json()).collect();
        let mut hashes: Vec<Json> = self.hashes.values().map(|h| h.to_json()).collect();
        hashes.sort_by(|a, b| a.get_str("sha256").cmp(&b.get_str("sha256")));
        let mut disabled: Vec<String> = self.disabled.iter().cloned().collect();
        disabled.sort();
        Json::obj(vec![
            ("version", Json::from(self.version)),
            ("updated", Json::from(crate::core::time::now_unix())),
            ("rules", Json::Arr(custom)),
            ("hashes", Json::Arr(hashes)),
            ("disabled", Json::from(disabled)),
        ])
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            crate::core::fs::ensure_dir(parent)?;
        }
        crate::core::fs::write_atomic(path, self.to_json().to_string_pretty().as_bytes())
    }

    pub fn recompile(&mut self) {
        let mut sens: Vec<Vec<u8>> = Vec::new();
        let mut sens_map: Vec<PatInfo> = Vec::new();
        let mut ins: Vec<Vec<u8>> = Vec::new();
        let mut ins_map: Vec<PatInfo> = Vec::new();
        for (ri, rule) in self.rules.iter().enumerate() {
            for (si, s) in rule.strings.iter().enumerate() {
                let key = ((ri as u64) << 32) | si as u64;
                let mut forms = vec![(s.value.clone(), false)];
                if s.wide {
                    forms.push((RuleString::utf16(&s.value), true));
                }
                for (f, wide) in forms {
                    let info = PatInfo { key, len: f.len(), wide, word: s.word };
                    if s.nocase {
                        ins.push(f.iter().map(|b| b.to_ascii_lowercase()).collect());
                        ins_map.push(info);
                    } else {
                        sens.push(f);
                        sens_map.push(info);
                    }
                }
            }
        }
        self.compiled = Compiled {
            sensitive: AhoCorasick::new(sens),
            sensitive_map: sens_map,
            insensitive: AhoCorasick::new(ins),
            insensitive_map: ins_map,
        };
    }

    pub fn stats(&self) -> DbStats {
        let mut s = DbStats {
            rules: self.rules.len(),
            hashes: self.hashes.len(),
            ..Default::default()
        };
        for r in &self.rules {
            if r.builtin {
                s.builtin_rules += 1;
            } else {
                s.custom_rules += 1;
            }
            if r.enabled && !self.disabled.contains(&r.id) {
                s.enabled_rules += 1;
                s.strings += r.strings.len();
            }
        }
        s.patterns = self.compiled.sensitive.pattern_count() + self.compiled.insensitive.pattern_count();
        s
    }

    pub fn lookup_hash(&self, sha256: &str) -> Option<&HashSignature> {
        self.hashes.get(&sha256.to_ascii_lowercase())
    }

    /// Match all rules against `data`.
    pub fn scan(&self, data: &[u8], format: Option<&str>, size: u64) -> Vec<RuleHit> {
        let mut hits: HashMap<u64, usize> = HashMap::new();
        let record = |map: &[PatInfo], p: usize, end: usize, hits: &mut HashMap<u64, usize>| {
            if let Some(info) = map.get(p) {
                if info.word && !word_boundary_ok(data, end.saturating_sub(info.len), end, info.wide) {
                    return;
                }
                hits.entry(info.key).or_insert(end);
            }
        };
        self.compiled.sensitive.find_all(data, |p, e| record(&self.compiled.sensitive_map, p, e, &mut hits));
        self.compiled.insensitive.find_all_fold(data, |p, e| record(&self.compiled.insensitive_map, p, e, &mut hits));
        if hits.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (ri, rule) in self.rules.iter().enumerate() {
            if !rule.enabled || self.disabled.contains(&rule.id) {
                continue;
            }
            if !rule.formats.is_empty() {
                match format {
                    // `None` means the caller does not know the format, in
                    // which case every rule is tried.
                    Some(f) if !rule.formats.iter().any(|x| x == f) => continue,
                    _ => {}
                }
            }
            if rule.min_size > 0 && size < rule.min_size {
                continue;
            }
            if rule.max_size > 0 && size > rule.max_size {
                continue;
            }
            let hit = |id: &str| -> bool {
                rule.strings
                    .iter()
                    .position(|s| s.id == id)
                    .map(|si| hits.contains_key(&(((ri as u64) << 32) | si as u64)))
                    .unwrap_or(false)
            };
            if !eval(&rule.condition, &hit, &rule.strings) {
                continue;
            }
            let mut strings = Vec::new();
            for (si, s) in rule.strings.iter().enumerate() {
                if let Some(&end) = hits.get(&(((ri as u64) << 32) | si as u64)) {
                    strings.push((s.id.clone(), end.saturating_sub(s.value.len())));
                }
            }
            out.push(RuleHit { rule_index: ri, strings });
        }
        out
    }

    /// Turn rule hits into findings.
    pub fn findings(&self, hits: &[RuleHit]) -> Vec<Finding> {
        let mut out = Vec::new();
        for hit in hits {
            let Some(rule) = self.rules.get(hit.rule_index) else { continue };
            let mitre: Vec<&str> = rule.mitre.iter().map(|s| s.as_str()).collect();
            let mut f = Finding::new(&rule.id, &rule.name, rule.score, Category::Signature)
                .desc(&rule.description)
                .mitre(&mitre);
            f.severity = rule.severity;
            for (id, off) in &hit.strings {
                let text = rule.strings.iter().find(|s| &s.id == id).map(|s| s.source.clone()).unwrap_or_default();
                f = f.evidence(format!("\"{}\" at offset 0x{:x}", text, off));
            }
            out.push(f);
        }
        out
    }

    pub fn find_rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id.eq_ignore_ascii_case(id))
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        let Some(rule) = self.rules.iter_mut().find(|r| r.id.eq_ignore_ascii_case(id)) else { return false };
        let id = rule.id.clone();
        rule.enabled = enabled;
        if enabled {
            self.disabled.remove(&id);
        } else {
            self.disabled.insert(id);
        }
        true
    }

    pub fn remove_rule(&mut self, id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| !r.id.eq_ignore_ascii_case(id));
        let removed = self.rules.len() != before;
        if removed {
            self.recompile();
        }
        removed
    }
}

fn apply_user_json(db: &mut SignatureDb, j: &Json, strict: bool) -> Result<(), String> {
    let rules: &[Json] = match j {
        Json::Arr(a) => a,
        _ => j.get_array("rules").unwrap_or(&[]),
    };
    for r in rules {
        match Rule::from_json(r) {
            Ok(rule) => {
                db.rules.retain(|x| !x.id.eq_ignore_ascii_case(&rule.id));
                db.rules.push(rule);
            }
            Err(e) => {
                if strict {
                    return Err(e);
                }
                crate::core::log::warn(&format!("signature database: {}", e));
            }
        }
    }
    for h in j.get_array("hashes").unwrap_or(&[]) {
        if let Some(h) = HashSignature::from_json(h) {
            db.hashes.insert(h.sha256.clone(), h);
        }
    }
    for id in j.string_list("disabled") {
        if let Some(r) = db.rules.iter_mut().find(|r| r.id == id) {
            r.enabled = false;
        }
        db.disabled.insert(id);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Built-in content
// ---------------------------------------------------------------------------

fn s(id: &str, text: &str) -> RuleString {
    RuleString::text(id, text)
}

fn si(id: &str, text: &str) -> RuleString {
    RuleString::text(id, text).nocase()
}

/// A family name on its own: case-insensitive, but only as a whole word.
fn n(id: &str, text: &str) -> RuleString {
    RuleString::text(id, text).nocase().word()
}

fn sw(id: &str, text: &str) -> RuleString {
    RuleString::text(id, text).nocase().wide()
}

fn rat(id: &str, family: &str, description: &str, strings: Vec<RuleString>, condition: Cond) -> Rule {
    Rule {
        id: format!("RAT.{}", id),
        name: format!("{} remote access trojan", family),
        family: Some(family.to_string()),
        description: description.to_string(),
        severity: Severity::Critical,
        score: 100,
        formats: Vec::new(),
        strings,
        condition,
        mitre: vec!["T1219".into(), "T1059".into(), "T1547".into(), "T1055".into(), "T1056".into(), "T1071".into()],
        tags: vec!["rat".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    }
}

fn malware(id: &str, name: &str, description: &str, strings: Vec<RuleString>, condition: Cond, score: u32) -> Rule {
    Rule {
        id: format!("MAL.{}", id),
        name: name.to_string(),
        family: None,
        description: description.to_string(),
        severity: Severity::from_score(score),
        score,
        formats: Vec::new(),
        strings,
        condition,
        mitre: Vec::new(),
        tags: vec!["malware".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    }
}

fn builtin_hashes() -> Vec<HashSignature> {
    vec![HashSignature {
        sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
        name: "Wraith.SIG.EICAR".into(),
        family: Some("EICAR-Test".into()),
        severity: Severity::Critical,
    }]
}

fn builtin_rules() -> Vec<Rule> {
    let mut r = Vec::new();

    r.push(Rule {
        id: "SIG.EICAR".into(),
        name: "EICAR anti-malware test file".into(),
        family: Some("EICAR-Test".into()),
        description: "The EICAR standard anti-virus test file. Harmless, used to verify that the engine works.".into(),
        severity: Severity::Critical,
        score: 100,
        formats: Vec::new(),
        strings: vec![s("eicar", "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")],
        condition: Cond::Them,
        mitre: Vec::new(),
        tags: vec!["test".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    });

    // ---- .NET commodity RATs ----------------------------------------------
    r.push(rat(
        "AsyncRAT",
        "AsyncRAT",
        "AsyncRAT is an open-source .NET remote access trojan widely used by commodity threat actors.",
        vec![
            sw("client", "AsyncClient"),
            sw("family", "AsyncRAT"),
            sw("mutex", "AsyncMutex_"),
            sw("abort", "ABORTEXIT"),
            sw("shell", "DoShellExecute"),
            s("up", "DoUploadFile"),
            s("down", "DoDownloadFile"),
            s("plugin", "DoPlugin"),
            s("packet", "HandlePacket"),
            s("info", "SendInfo"),
            s("aes", "Aes256"),
            s("sig", "ServerSignature"),
        ],
        Cond::Any(vec![
            Cond::any(&["client", "family", "mutex"]),
            Cond::all(&["abort", "shell"]),
            Cond::n(3, &["up", "down", "plugin", "packet", "info", "aes", "sig"]),
        ]),
    ));
    r.push(rat(
        "Quasar",
        "QuasarRAT",
        "Quasar is an open-source .NET remote access trojan.",
        vec![
            sw("client", "Quasar.Client"),
            sw("family", "QuasarRAT"),
            sw("algo", "Quasar.Client.Algorithm"),
            s("keylog", "GetKeylogger"),
            s("pass", "GetPasswordRecovery"),
            s("desktop", "GetDesktop"),
            s("down", "DoDownloadFile"),
            s("up", "DoUploadFile"),
            s("shell", "DoShellExecute"),
            s("reg", "GetRegistryValue"),
        ],
        Cond::Any(vec![
            Cond::any(&["client", "family", "algo"]),
            Cond::n(3, &["keylog", "pass", "desktop", "down", "up", "shell", "reg"]),
        ]),
    ));
    r.push(rat(
        "DcRAT",
        "DcRAT",
        "DcRAT is a .NET remote access trojan with plugin support.",
        vec![n("a", "DcRat"), n("b", "DcRAT"), s("c", "DC RAT"), n("d", "dcrat")],
        Cond::Them,
    ));
    r.push(rat(
        "VenomRAT",
        "VenomRAT",
        "VenomRAT is a .NET remote access trojan derived from AsyncRAT and Quasar.",
        vec![n("a", "VenomRAT"), s("b", "Venom RAT"), n("c", "VenomClient"), si("d", "Venom_Client")],
        Cond::Them,
    ));
    r.push(rat(
        "XWorm",
        "XWorm",
        "XWorm is a .NET remote access trojan distributed through phishing and USB worms.",
        vec![n("a", "XWormV5"), n("b", "XWormV4"), n("c", "XWormV3"), n("d", "XWorm"), si("e", "Xworm_")],
        Cond::Them,
    ));
    r.push(rat(
        "LimeRAT",
        "LimeRAT",
        "LimeRAT is a .NET remote access trojan with cryptomining and ransomware features.",
        vec![n("a", "LimeRAT"), n("b", "Lime-RAT"), n("c", "LimeRAT-Builder")],
        Cond::Them,
    ));
    r.push(rat(
        "BitRAT",
        "BitRAT",
        "BitRAT is a .NET remote access trojan sold as a commercial tool.",
        vec![n("a", "BitRAT"), si("b", "BitRAT_Client")],
        Cond::Them,
    ));
    r.push(rat(
        "Orcus",
        "Orcus",
        "Orcus is a modular .NET remote access trojan.",
        vec![
            s("a", "Orcus.Client"),
            s("b", "Orcus.Shared"),
            s("c", "Orcus.Plugins"),
            s("d", "OrcusRAT"),
            s("e", "Orcus.Utilities"),
        ],
        Cond::Them,
    ));
    r.push(rat(
        "NanoCore",
        "NanoCore",
        "NanoCore is a .NET remote access trojan with a plugin architecture.",
        vec![n("a", "NanoCore"), n("b", "ClientPluginHost"), n("c", "PluginCommand"), s("d", "NanoCore.Client")],
        Cond::Any(vec![Cond::any(&["a", "d"]), Cond::all(&["b", "c"])]),
    ));

    // ---- Native RATs -------------------------------------------------------
    r.push(rat(
        "njRAT",
        "njRAT",
        "njRAT (Bladabindi) is a long-running remote access trojan spread through phishing and USB drives.",
        vec![
            n("family", "njRAT"),
            s("im", "im523"),
            s("pipe", "|'|'|"),
            s("arrow", "[<==]"),
            s("fw", "netsh firewall add allowedprogram"),
        ],
        Cond::Any(vec![
            Cond::any(&["family", "im"]),
            Cond::all(&["pipe", "arrow"]),
            Cond::all(&["pipe", "fw"]),
        ]),
    ));
    r.push(rat(
        "Remcos",
        "Remcos",
        "Remcos is a commercial remote administration tool that is heavily abused as a trojan.",
        vec![
            s("vendor", "Breaking-Security"),
            si("mutex", "Remcos_Mutex"),
            si("prefix", "remcos_"),
            si("ver", "Remcos v"),
            n("name", "Remcos"),
            n("res", "SETTINGS"),
            n("kl", "keylogger"),
        ],
        Cond::Any(vec![Cond::any(&["vendor", "mutex", "prefix", "ver"]), Cond::all(&["name", "res", "kl"])]),
    ));
    r.push(rat(
        "CobaltStrike",
        "CobaltStrike",
        "Cobalt Strike is a commercial adversary simulation framework; its beacon implant is a full-featured backdoor.",
        vec![
            s("dll", "beacon.dll"),
            s("fmt", "%s as %s\\%s: %d"),
            s("x64", "beacon.x64.dll"),
            s("x86", "beacon.x86.dll"),
        ],
        Cond::Any(vec![Cond::all(&["dll", "fmt"]), Cond::any(&["x64", "x86"])]),
    ));
    r.push(rat(
        "Gh0st",
        "Gh0st",
        "Gh0st RAT is a remote access trojan family whose variants are identified by a five-byte protocol tag.",
        vec![s("a", "Gh0stUpdate"), n("b", "Gh0st"), s("c", "LURK0"), n("d", "PCRat"), n("e", "Spidern")],
        Cond::Them,
    ));
    r.push(rat(
        "DarkComet",
        "DarkComet",
        "DarkComet is a remote access trojan with keylogging and DDoS features.",
        vec![s("a", "KCMDDC"), n("b", "DarkComet"), s("c", "DCDATA"), s("d", "DC_MUTEX-"), si("e", "DarkComet.exe")],
        Cond::Them,
    ));
    r.push(rat(
        "PoisonIvy",
        "PoisonIvy",
        "Poison Ivy is a remote access trojan used in targeted intrusions.",
        vec![n("a", "PoisonIvy"), n("b", "Poison Ivy"), n("c", "PIVY"), n("d", "poisonivy")],
        Cond::Them,
    ));
    r.push(rat(
        "NetWire",
        "NetWire",
        "NetWire is a multi-platform remote access trojan.",
        vec![n("a", "NetWiredRC"), n("b", "NetWireRC"), n("c", "NetWire")],
        Cond::Them,
    ));
    r.push(rat(
        "ImminentMonitor",
        "ImminentMonitor",
        "Imminent Monitor is a commercial remote administration tool abused as a trojan.",
        vec![n("a", "ImminentMonitor"), n("b", "Imminent Monitor")],
        Cond::Them,
    ));
    r.push(rat(
        "Warzone",
        "WarzoneRAT",
        "Warzone RAT (AV-Continuum) is a remote access trojan with a credential stealer.",
        vec![n("a", "WARZONE RAT"), n("b", "WarzoneRAT"), n("c", "Warzone Client")],
        Cond::Them,
    ));
    r.push(rat(
        "XtremeRAT",
        "XtremeRAT",
        "XtremeRAT is a remote access trojan spread through spear-phishing.",
        vec![n("a", "XtremeRAT"), n("b", "Xtreme RAT")],
        Cond::Them,
    ));
    r.push(rat(
        "CyberGate",
        "CyberGate",
        "CyberGate is a remote access trojan with a builder and plugin system.",
        vec![n("a", "CyberGate"), n("b", "CyberGateRAT")],
        Cond::Them,
    ));
    r.push(rat(
        "BlackShades",
        "BlackShades",
        "BlackShades is a remote access trojan with webcam and keylogging features.",
        vec![n("a", "BlackShades"), n("b", "bshades")],
        Cond::Them,
    ));
    r.push(rat(
        "SpyNet",
        "SpyNet",
        "Spy-Net is a remote access trojan with a graphical builder.",
        vec![n("a", "SpyNet"), n("b", "Spy-Net")],
        Cond::Them,
    ));
    r.push(rat(
        "Turkojan",
        "Turkojan",
        "Turkojan is a remote access trojan with keylogging and webcam capture.",
        vec![n("a", "Turkojan"), n("b", "TurkojanRAT")],
        Cond::Them,
    ));

    // ---- APT implants ------------------------------------------------------
    r.push(rat(
        "PlugX",
        "PlugX",
        "PlugX is a modular backdoor used by several China-nexus threat groups.",
        vec![n("a", "Zxshell"), s("b", "GULP"), s("c", "boot.ldr"), s("d", "RasTls"), n("e", "PlugX")],
        Cond::Them,
    ));
    r.push(rat(
        "ShadowPad",
        "ShadowPad",
        "ShadowPad is a modular backdoor used in supply-chain intrusions.",
        vec![n("a", "ShadowPad"), s("b", "tprotobuf")],
        Cond::Them,
    ));
    r.push(rat("HTran", "HTran", "HTran is a port-forwarding tool used by threat actors for lateral movement.", vec![n("a", "HTran"), si("b", "htran.exe")], Cond::Them));

    // ---- Other malware families --------------------------------------------
    r.push(malware(
        "AgentTesla",
        "Agent Tesla info stealer",
        "Agent Tesla is a .NET information stealer that also gives remote access.",
        vec![n("a", "AgentTesla"), n("b", "Agent Tesla")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "RedLine",
        "RedLine Stealer",
        "RedLine is an information stealer that harvests browser and crypto-wallet credentials.",
        vec![n("a", "RedLineStealer"), s("b", "RedLine Stealer"), s("c", "RedLine.Communication")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "FormBook",
        "FormBook / XLoader",
        "FormBook (XLoader) is a form-grabber and info stealer with remote access features.",
        vec![n("a", "FormBook"), n("b", "XLoader")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "LokiBot",
        "LokiBot",
        "LokiBot is a credential stealer and backdoor.",
        vec![n("a", "LokiBot"), n("b", "Loki PWS")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "WannaCry",
        "WannaCry ransomware",
        "WannaCry is a self-propagating ransomware worm.",
        vec![n("a", "WannaCry"), s("b", "@WanaDecryptor@.exe"), si("c", "tasksche.exe"), s("d", "WANACRY!")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "LockBit",
        "LockBit ransomware",
        "LockBit is a ransomware-as-a-service operation.",
        vec![n("a", "LockBit"), s("b", "restore-my-files.txt"), si("c", ".lockbit")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "REvil",
        "REvil / Sodinokibi ransomware",
        "REvil (Sodinokibi) is a ransomware-as-a-service operation.",
        vec![n("a", "Sodinokibi"), s("b", "expand_readme.txt"), n("c", "REvil")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "Ryuk",
        "Ryuk ransomware",
        "Ryuk is a ransomware family deployed after TrickBot or Emotet infections.",
        vec![s("a", "RyukReadMe.txt"), n("b", "Ryuk")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "BlackCat",
        "BlackCat / ALPHV ransomware",
        "BlackCat (ALPHV) is a Rust-based ransomware-as-a-service operation.",
        vec![s("a", "---==ACCESS YOUR DATA==---"), n("b", "ALPHV"), n("c", "BlackCat")],
        Cond::Them,
        100,
    ));
    r.push(malware(
        "Locky",
        "Locky ransomware",
        "Locky is a ransomware family spread through malicious macro documents.",
        vec![s("a", ".locky"), s("b", "_Locky_recover_instructions.txt"), n("c", "Locky")],
        Cond::Them,
        100,
    ));

    // ---- Script patterns ----------------------------------------------------
    r.push(Rule {
        id: "SIG.Script.ReverseShell".into(),
        name: "Reverse shell one-liner".into(),
        family: None,
        description: "A script opens an interactive shell connected back to a remote host.".into(),
        severity: Severity::High,
        score: 80,
        formats: vec!["script".into(), "text".into()],
        strings: vec![
            s("devtcp", "/dev/tcp/"),
            s("bashi", "bash -i >&"),
            si("nce", "nc -e /bin/sh"),
            si("nce2", "ncat -e /bin/sh"),
            si("socat", "socat exec:"),
        ],
        condition: Cond::Them,
        mitre: vec!["T1059".into(), "T1071".into()],
        tags: vec!["script".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    });
    r.push(Rule {
        id: "SIG.Script.EncodedPowerShell".into(),
        name: "Encoded PowerShell command".into(),
        family: None,
        description: "PowerShell is invoked with a base64 encoded command, a common way to hide malicious scripts.".into(),
        severity: Severity::High,
        score: 70,
        formats: vec!["script".into(), "text".into()],
        strings: vec![
            si("ps", "powershell"),
            si("pwsh", "pwsh"),
            si("enc", " -enc"),
            si("ec", " -ec "),
            si("e", " -e "),
            si("hidden", "hidden"),
            si("b64", "frombase64string"),
        ],
        condition: Cond::Any(vec![
            Cond::all(&["ps", "enc"]),
            Cond::all(&["pwsh", "enc"]),
            Cond::all(&["ps", "ec"]),
            Cond::all(&["ps", "e", "hidden"]),
            Cond::all(&["b64", "hidden"]),
        ]),
        mitre: vec!["T1059.001".into(), "T1027".into()],
        tags: vec!["script".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    });
    r.push(Rule {
        id: "SIG.Script.DownloadCradle".into(),
        name: "Script download cradle".into(),
        family: None,
        description: "A script downloads and executes remote code in one expression.".into(),
        severity: Severity::High,
        score: 70,
        formats: vec!["script".into(), "text".into()],
        strings: vec![
            si("iex", "iex"),
            si("invoke", "invoke-expression"),
            si("dl", "downloadstring"),
            si("dl2", "downloaddata"),
            si("wc", "net.webclient"),
            si("wr", "webrequest"),
            si("curl", "curl "),
            si("wget", "wget "),
            si("psh", "| sh"),
            si("psh2", "|sh"),
            si("pbash", "| bash"),
            si("pbash2", "|bash"),
        ],
        condition: Cond::Any(vec![
            Cond::all(&["iex", "dl"]),
            Cond::all(&["invoke", "dl"]),
            Cond::all(&["wc", "iex"]),
            Cond::all(&["wr", "iex"]),
            Cond::all(&["curl", "psh"]),
            Cond::all(&["curl", "psh2"]),
            Cond::all(&["curl", "pbash"]),
            Cond::all(&["curl", "pbash2"]),
            Cond::all(&["wget", "psh"]),
            Cond::all(&["wget", "psh2"]),
            Cond::all(&["wget", "pbash"]),
            Cond::all(&["wget", "pbash2"]),
        ]),
        mitre: vec!["T1059".into(), "T1105".into()],
        tags: vec!["script".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    });
    r.push(Rule {
        id: "SIG.Script.LOLBinDownload".into(),
        name: "Living-off-the-land downloader".into(),
        family: None,
        description: "A trusted system binary is abused to download a remote payload.".into(),
        severity: Severity::High,
        score: 70,
        formats: vec!["script".into(), "text".into()],
        strings: vec![
            si("certutil", "certutil"),
            si("urlcache", "-urlcache"),
            si("bits", "bitsadmin"),
            si("transfer", "/transfer"),
            si("mshta", "mshta"),
            si("http", "http"),
            si("rundll", "rundll32"),
            si("js", "javascript:"),
        ],
        condition: Cond::Any(vec![
            Cond::all(&["certutil", "urlcache"]),
            Cond::all(&["bits", "transfer"]),
            Cond::all(&["mshta", "http"]),
            Cond::all(&["rundll", "js"]),
        ]),
        mitre: vec!["T1105".into(), "T1218".into()],
        tags: vec!["script".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    });
    r.push(Rule {
        id: "SIG.Script.ShadowCopyDelete".into(),
        name: "Shadow copy deletion".into(),
        family: None,
        description: "The script deletes volume shadow copies to prevent recovery, a hallmark of ransomware.".into(),
        severity: Severity::Critical,
        score: 90,
        formats: vec!["script".into(), "text".into()],
        strings: vec![
            si("vss", "vssadmin"),
            si("del", "delete shadows"),
            si("wmic", "wmic"),
            si("shadow", "shadowcopy delete"),
            si("bcd", "bcdedit"),
            si("rec", "recoveryenabled no"),
        ],
        condition: Cond::Any(vec![Cond::all(&["vss", "del"]), Cond::all(&["wmic", "shadow"]), Cond::all(&["bcd", "rec"])]),
        mitre: vec!["T1490".into()],
        tags: vec!["script".into(), "ransomware".into()],
        enabled: true,
        min_size: 0,
        max_size: 0,
        builtin: true,
    });

    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_are_valid() {
        let db = SignatureDb::builtin();
        assert!(db.rules.len() >= 35);
        for r in &db.rules {
            r.validate().unwrap_or_else(|e| panic!("{}", e));
        }
        let st = db.stats();
        assert_eq!(st.builtin_rules, db.rules.len());
        assert!(st.patterns >= st.strings);
        assert_eq!(st.hashes, 1);
    }

    #[test]
    fn eicar_is_detected() {
        let db = SignatureDb::builtin();
        let hits = db.scan(&crate::selftest::eicar(), None, 68);
        assert_eq!(hits.len(), 1);
        assert_eq!(db.rules[hits[0].rule_index].id, "SIG.EICAR");
        assert_eq!(db.lookup_hash("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").unwrap().name, "Wraith.SIG.EICAR");
        assert!(db.lookup_hash("0000000000000000000000000000000000000000000000000000000000000000").is_none());
    }

    #[test]
    fn families_match_their_markers() {
        let db = SignatureDb::builtin();
        let cases: &[(&str, &[&str])] = &[
            ("RAT.AsyncRAT", &["AsyncClient", "anything"]),
            ("RAT.AsyncRAT", &["ABORTEXIT", "DoShellExecute"]),
            ("RAT.AsyncRAT", &["DoUploadFile", "DoDownloadFile", "DoPlugin"]),
            ("RAT.Quasar", &["Quasar.Client"]),
            ("RAT.njRAT", &["im523|'|'|"]),
            ("RAT.njRAT", &["|'|'|", "[<==]"]),
            ("RAT.Remcos", &["Breaking-Security"]),
            ("RAT.CobaltStrike", &["beacon.dll", "%s as %s\\%s: %d"]),
            ("RAT.Gh0st", &["Gh0stUpdate"]),
            ("RAT.DarkComet", &["KCMDDC"]),
            ("RAT.XWorm", &["XWormV5"]),
            ("RAT.PlugX", &["Zxshell"]),
            ("MAL.WannaCry", &["@WanaDecryptor@.exe"]),
        ];
        for (id, parts) in cases {
            let data = parts.concat();
            let hits = db.scan(data.as_bytes(), None, data.len() as u64);
            let ids: Vec<&str> = hits.iter().map(|h| db.rules[h.rule_index].id.as_str()).collect();
            assert!(ids.contains(id), "{} not in {:?}", id, ids);
        }
    }

    #[test]
    fn wide_and_nocase_strings() {
        let db = SignatureDb::builtin();
        let mut wide = Vec::new();
        for b in b"AsyncClient" {
            wide.push(*b);
            wide.push(0);
        }
        let hits = db.scan(&wide, None, wide.len() as u64);
        assert!(hits.iter().any(|h| db.rules[h.rule_index].id == "RAT.AsyncRAT"));
        let hits = db.scan(b"XWORMV5", None, 7);
        assert!(hits.iter().any(|h| db.rules[h.rule_index].id == "RAT.XWorm"));
    }

    #[test]
    fn benign_data_does_not_match() {
        let db = SignatureDb::builtin();
        let data = b"The quick brown fox jumps over the lazy dog. Nothing to see here, move along.";
        assert!(db.scan(data, None, data.len() as u64).is_empty());
        assert!(db.scan(b"", None, 0).is_empty());
    }

    #[test]
    fn format_and_size_filters() {
        let db = SignatureDb::builtin();
        let data = b"powershell -enc SQBFAFgA";
        // The script rules do not apply to executables.
        assert!(db.scan(data, Some("pe"), data.len() as u64).is_empty());
        assert!(db.scan(data, Some("script"), data.len() as u64).iter().any(|h| db.rules[h.rule_index].id == "SIG.Script.EncodedPowerShell"));
        assert!(db.scan(data, None, data.len() as u64).iter().any(|h| db.rules[h.rule_index].id == "SIG.Script.EncodedPowerShell"));
        let mut db2 = SignatureDb::builtin();
        let rule = db2.rules.iter_mut().find(|r| r.id == "SIG.Script.EncodedPowerShell").unwrap();
        rule.max_size = 10;
        db2.recompile();
        assert!(db2.scan(data, Some("script"), data.len() as u64).is_empty());
    }

    #[test]
    fn condition_evaluation() {
        let strings = vec![s("a", "alpha"), s("b", "beta"), s("c", "gamma")];
        let hit = |id: &str| id != "c";
        assert!(eval(&Cond::Str("a".into()), &hit, &strings));
        assert!(!eval(&Cond::Str("c".into()), &hit, &strings));
        assert!(eval(&Cond::AllOfThem, &hit, &strings) == false);
        assert!(eval(&Cond::Them, &hit, &strings));
        assert!(eval(&Cond::NOfThem(2), &hit, &strings));
        assert!(!eval(&Cond::NOfThem(3), &hit, &strings));
        assert!(eval(&Cond::Not(Box::new(Cond::Str("c".into()))), &hit, &strings));
        assert!(eval(&Cond::AtLeast(1, Cond::ids(&["c", "a"])), &hit, &strings));
        assert!(!eval(&Cond::All(Cond::ids(&["c", "a"])), &hit, &strings));
    }

    #[test]
    fn rule_json_roundtrip() {
        let db = SignatureDb::builtin();
        for rule in db.rules.iter().take(8) {
            let text = rule.to_json().to_string();
            let back = Rule::from_json(&Json::parse(&text).unwrap()).unwrap();
            assert_eq!(back.id, rule.id);
            assert_eq!(back.strings.len(), rule.strings.len());
            assert_eq!(back.formats, rule.formats);
            assert_eq!(back.score, rule.score);
            // The round-tripped rule must behave identically.
            let mut db2 = SignatureDb::empty();
            db2.rules.push(back);
            db2.recompile();
            // Surrounded by separators, as the string would be in a real file.
            let sample = format!("x {} y", rule.strings[0].source);
            assert!(!db2.scan(sample.as_bytes(), None, sample.len() as u64).is_empty());
        }
    }

    #[test]
    fn family_names_match_only_as_whole_words() {
        let db = SignatureDb::builtin();
        let ids = |data: &[u8]| -> Vec<String> {
            db.scan(data, None, data.len() as u64).iter().map(|h| db.rules[h.rule_index].id.clone()).collect()
        };
        // Names that are substrings of ordinary words or of other names.
        let noise = b"RYUKOVAYA bitrate Dcrates/core hTransfer REVILEYEDFACEFACT";
        assert!(ids(noise).is_empty(), "{:?}", ids(noise));
        assert!(ids(b"payload (Ryuk) sample").contains(&"MAL.Ryuk".to_string()));
        assert!(ids(b"the BitRAT_Client class").contains(&"RAT.BitRAT".to_string()));
        assert!(ids(b"a DcRAT.exe b").contains(&"RAT.DcRAT".to_string()));
        // The flag survives a JSON round trip.
        let json = r#"[{"id":"T.Word","name":"word","score":50,
            "strings":[{"id":"a","text":"Beacon","nocase":true,"wide":true,"word":true}],"condition":{"them":"any"}}]"#;
        let mut db2 = SignatureDb::empty();
        assert_eq!(db2.import_json(json).unwrap(), 1);
        assert!(db2.rules[0].strings[0].word);
        assert!(db2.rules[0].strings[0].to_json().get_bool("word").unwrap_or(false));
        assert!(db2.scan(b"xx BeaconXxx xx", None, 15).is_empty());
        assert_eq!(db2.scan(b"xx Beacon xx", None, 12).len(), 1);
        // Wide form: the neighbouring unit decides.
        let wide = |t: &str| -> Vec<u8> { t.bytes().flat_map(|b| [b, 0]).collect() };
        assert!(db2.scan(&wide("(Beacon)"), None, 16).len() == 1);
        assert!(db2.scan(&wide("XBeaconX"), None, 16).is_empty());
    }

    #[test]
    fn custom_rules_and_persistence() {
        let dir = std::env::temp_dir().join(format!("wraith-sig-{}", crate::core::rng::hex_id(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("signatures.json");
        let mut db = SignatureDb::builtin();
        let before = db.rules.len();
        let doc = r#"{"rules":[{"id":"CUSTOM.Test","name":"Test rule","score":60,
            "strings":[{"id":"a","text":"hello-world","nocase":true},{"id":"b","text":"second"}],
            "condition":{"all":["a","b"]}}],
            "hashes":[{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Wraith.Test"}]}"#;
        assert_eq!(db.import_json(doc).unwrap(), 1);
        assert_eq!(db.rules.len(), before + 1);
        assert_eq!(db.scan(b"x Hello-World second y", None, 22).len(), 1);
        assert!(db.lookup_hash("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_some());
        db.set_enabled("CUSTOM.Test", false);
        assert!(db.scan(b"hello-world second", None, 18).is_empty());
        db.set_enabled("CUSTOM.Test", true);
        db.save(&path).unwrap();
        let loaded = SignatureDb::load(&path);
        assert!(loaded.find_rule("CUSTOM.Test").is_some());
        assert!(loaded.find_rule("RAT.AsyncRAT").is_some());
        assert_eq!(loaded.scan(b"hello-world second", None, 18).len(), 1);
        // Importing again replaces rather than duplicates.
        assert_eq!(loaded.clone_rules().len(), before + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    impl SignatureDb {
        fn clone_rules(&self) -> Vec<Rule> {
            self.rules.clone()
        }
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let mut db = SignatureDb::builtin();
        // Unknown string in condition.
        assert!(db.import_json(r#"[{"id":"X","strings":[{"id":"a","text":"x"}],"condition":"b"}]"#).is_err());
        // No strings.
        assert!(db.import_json(r#"[{"id":"X","strings":[]}]"#).is_err());
        // Bad hex.
        assert!(db.import_json(r#"[{"id":"X","strings":[{"id":"a","hex":"zz"}]}]"#).is_err());
        // Not JSON.
        assert!(db.import_json("nope").is_err());
        // A rule whose id collides with a built-in replaces it.
        let mut db2 = SignatureDb::builtin();
        let n = db2.rules.len();
        db2.import_json(r#"[{"id":"SIG.EICAR","strings":[{"id":"a","text":"replaced"}],"condition":{"them":"all"}}]"#).unwrap();
        assert_eq!(db2.rules.len(), n);
        assert!(db2.scan(&crate::selftest::eicar(), None, 68).is_empty());
        assert!(db2.remove_rule("sig.eicar"));
        assert_eq!(db2.rules.len(), n - 1);
    }

    #[test]
    fn findings_carry_evidence() {
        let db = SignatureDb::builtin();
        let hits = db.scan(&crate::selftest::eicar(), None, 68);
        let f = db.findings(&hits);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].category, Category::Signature);
        assert_eq!(f[0].score, 100);
        assert!(f[0].evidence[0].contains("offset 0x0"));
    }

    #[test]
    fn hex_string_rules() {
        let mut db = SignatureDb::empty();
        db.rules.push(Rule {
            id: "HEX.Test".into(),
            name: "hex".into(),
            family: None,
            description: String::new(),
            severity: Severity::High,
            score: 50,
            formats: Vec::new(),
            strings: vec![RuleString::hex("h", "DE AD BE EF").unwrap()],
            condition: Cond::Them,
            mitre: Vec::new(),
            tags: Vec::new(),
            enabled: true,
            min_size: 0,
            max_size: 0,
            builtin: false,
        });
        db.recompile();
        assert_eq!(db.scan(&[0, 0xDE, 0xAD, 0xBE, 0xEF, 0], None, 6).len(), 1);
        assert_eq!(db.scan(&[0xDE, 0xAD, 0xBE, 0xEE], None, 4).len(), 0);
    }
}
