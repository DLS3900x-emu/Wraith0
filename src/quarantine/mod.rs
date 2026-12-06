//! The quarantine vault.
//!
//! Detected files are copied into an encrypted container, the original is
//! removed, and a signed index records where the file came from and why it
//! was quarantined. Nothing in the vault can execute, and the contents cannot
//! be read without the master secret.
//!
//! ```no_run
//! use wraith::quarantine::Vault;
//! use std::path::Path;
//!
//! let mut vault = Vault::open(Path::new("/var/lib/wraith/quarantine")).unwrap();
//! for entry in vault.list() {
//!     println!("{}  {}", entry.id, entry.path);
//! }
//! ```

pub mod container;

use std::io;
use std::path::{Path, PathBuf};

use crate::core::json::Json;
use crate::core::{crypto, fs as cfs, hash, log, rng, time};
use crate::scan::models::ScanReport;

pub use container::Sealed;

const KEY_FILE: &str = "master.key";
const INDEX_FILE: &str = "index.json";
const OBJECT_DIR: &str = "objects";
const INDEX_CONTEXT: &[u8] = b"wraith-quarantine-index-v1";
const PASSPHRASE_SALT: &[u8] = b"wraith-quarantine-passphrase-v1";
const PASSPHRASE_ITERATIONS: u32 = 200_000;

/// One quarantined file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    /// Where the file was when it was quarantined.
    pub path: String,
    pub size: u64,
    pub md5: String,
    pub sha256: String,
    pub detection: Option<String>,
    pub family: Option<String>,
    pub severity: String,
    pub quarantined: u64,
    pub restored: Option<u64>,
    /// Name of the object inside the vault.
    pub file: String,
}

impl Entry {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::str(self.id.clone())),
            ("path", Json::str(self.path.clone())),
            ("size", Json::from(self.size)),
            ("md5", Json::str(self.md5.clone())),
            ("sha256", Json::str(self.sha256.clone())),
            ("detection", self.detection.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("family", self.family.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("severity", Json::str(self.severity.clone())),
            ("quarantined", Json::from(self.quarantined)),
            ("restored", self.restored.map(Json::from).unwrap_or(Json::Null)),
            ("file", Json::str(self.file.clone())),
        ])
    }

    pub fn from_json(j: &Json) -> Option<Entry> {
        Some(Entry {
            id: j.get_str("id")?.to_string(),
            path: j.get_str("path").unwrap_or_default().to_string(),
            size: j.get_u64("size").unwrap_or(0),
            md5: j.get_str("md5").unwrap_or_default().to_string(),
            sha256: j.get_str("sha256").unwrap_or_default().to_string(),
            detection: j.get_str("detection").map(|s| s.to_string()),
            family: j.get_str("family").map(|s| s.to_string()),
            severity: j.get_str("severity").unwrap_or("high").to_string(),
            quarantined: j.get_u64("quarantined").unwrap_or(0),
            restored: j.get_u64("restored"),
            file: j.get_str("file").unwrap_or_default().to_string(),
        })
    }
}

/// An open vault.
pub struct Vault {
    dir: PathBuf,
    master: Vec<u8>,
    entries: Vec<Entry>,
    /// The index on disk did not match its authentication tag.
    pub index_tampered: bool,
}

fn set_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        let mut perms = match std::fs::metadata(path) {
            Ok(m) => m.permissions(),
            Err(_) => return,
        };
        perms.set_readonly(true);
        let _ = std::fs::set_permissions(path, perms);
    }
}

fn entries_json(entries: &[Entry]) -> Json {
    Json::Arr(entries.iter().map(|e| e.to_json()).collect())
}

fn index_tag(master: &[u8], entries: &[Entry]) -> String {
    let text = entries_json(entries).to_string();
    let mut buf = INDEX_CONTEXT.to_vec();
    buf.extend_from_slice(text.as_bytes());
    hash::hex(&crypto::hmac_sha256(master, &buf))
}

impl Vault {
    /// Open (or create) a vault protected by a random key file.
    pub fn open(dir: &Path) -> io::Result<Vault> {
        cfs::ensure_dir(dir)?;
        cfs::ensure_dir(&dir.join(OBJECT_DIR))?;
        let key_path = dir.join(KEY_FILE);
        let master = match std::fs::read(&key_path) {
            Ok(k) if k.len() >= 32 => k,
            Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "master.key is too short")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = rng::bytes(32);
                cfs::write_atomic(&key_path, &key)?;
                set_private(&key_path);
                log::warn(format!(
                    "quarantine: created a new master key at {}. Back it up: without it quarantined files cannot be restored.",
                    key_path.display()
                ));
                key
            }
            Err(e) => return Err(e),
        };
        Ok(Vault::with_master(dir, master))
    }

    /// Open (or create) a vault protected by a passphrase.
    pub fn open_with_passphrase(dir: &Path, passphrase: &str) -> io::Result<Vault> {
        if passphrase.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "passphrase must not be empty"));
        }
        cfs::ensure_dir(dir)?;
        cfs::ensure_dir(&dir.join(OBJECT_DIR))?;
        let master = crypto::pbkdf2_hmac_sha256(passphrase.as_bytes(), PASSPHRASE_SALT, PASSPHRASE_ITERATIONS, 32);
        Ok(Vault::with_master(dir, master))
    }

    fn with_master(dir: &Path, master: Vec<u8>) -> Vault {
        let mut v = Vault { dir: dir.to_path_buf(), master, entries: Vec::new(), index_tampered: false };
        v.load_index();
        v
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join(INDEX_FILE)
    }

    fn object_path(&self, file: &str) -> PathBuf {
        self.dir.join(OBJECT_DIR).join(file)
    }

    fn load_index(&mut self) {
        let text = match std::fs::read(self.index_path()) {
            Ok(t) => t,
            Err(_) => return,
        };
        let j = match Json::parse_bytes(&text) {
            Ok(j) => j,
            Err(e) => {
                log::error(format!("quarantine: index is unreadable: {}", e));
                self.index_tampered = true;
                return;
            }
        };
        let entries: Vec<Entry> = j.get_array("entries").map(|a| a.iter().filter_map(Entry::from_json).collect()).unwrap_or_default();
        let expect = index_tag(&self.master, &entries);
        if j.get_str("mac") != Some(expect.as_str()) {
            log::error("quarantine: index authentication tag mismatch; the index was modified outside Wraith");
            self.index_tampered = true;
        }
        self.entries = entries;
    }

    fn save_index(&self) -> Result<(), String> {
        let j = Json::obj(vec![
            ("version", Json::from(1u64)),
            ("mac", Json::str(index_tag(&self.master, &self.entries))),
            ("entries", entries_json(&self.entries)),
        ]);
        cfs::write_atomic(&self.index_path(), j.to_string_pretty().as_bytes()).map_err(|e| e.to_string())?;
        set_private(&self.index_path());
        Ok(())
    }

    pub fn list(&self) -> &[Entry] {
        &self.entries
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id.eq_ignore_ascii_case(id) || e.sha256.eq_ignore_ascii_case(id))
    }

    /// Number of objects in the vault.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total size of the original files.
    pub fn total_size(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }

    /// Encrypt `data` into the vault and return the new entry id.
    pub fn store_bytes(&mut self, original: &str, data: &[u8], detection: Option<&str>, family: Option<&str>) -> Result<String, String> {
        let id = rng::hex_id(8);
        let file = format!("{}.wq", id);
        let sealed = Sealed::seal(&self.master, data)?;
        cfs::write_atomic(&self.object_path(&file), &sealed.encode()).map_err(|e| format!("cannot write object: {}", e))?;
        set_private(&self.object_path(&file));
        let d = hash::Digests::of(data);
        let entry = Entry {
            id: id.clone(),
            path: original.to_string(),
            size: data.len() as u64,
            md5: d.md5,
            sha256: d.sha256,
            detection: detection.map(|s| s.to_string()),
            family: family.map(|s| s.to_string()),
            severity: "critical".into(),
            quarantined: time::now_unix(),
            restored: None,
            file,
        };
        self.entries.push(entry);
        if let Err(e) = self.save_index() {
            self.entries.pop();
            let _ = cfs::remove_file_quiet(&self.object_path(&format!("{}.wq", id)));
            return Err(e);
        }
        Ok(id)
    }

    /// Quarantine the file at `path`: encrypt it into the vault and remove
    /// the original.
    pub fn store(&mut self, path: &Path, report: &ScanReport) -> Result<String, String> {
        let data = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        let id = self.store_bytes(
            &cfs::path_str(path),
            &data,
            report.detection.as_deref(),
            report.family.as_deref(),
        )?;
        if let Err(e) = std::fs::remove_file(path) {
            // Keep the vault consistent: the object is useless without its
            // original, so undo the whole operation.
            self.remove(&id);
            return Err(format!("cannot remove {}: {}", path.display(), e));
        }
        log::info(format!("quarantine: stored {} as {}", path.display(), id));
        Ok(id)
    }

    /// Decrypt an object.
    pub fn decrypt(&self, id: &str) -> Result<Vec<u8>, String> {
        let entry = self.get(id).ok_or_else(|| format!("no such entry: {}", id))?.clone();
        let bytes = std::fs::read(self.object_path(&entry.file)).map_err(|e| format!("cannot read object: {}", e))?;
        let sealed = Sealed::decode(&bytes)?;
        let data = sealed.open(&self.master)?;
        if hash::sha256_hex(&data) != entry.sha256 {
            return Err("decrypted data does not match the recorded hash".into());
        }
        Ok(data)
    }

    /// Put a file back. With `dest` the content is written there, otherwise
    /// to the original location. The object stays in the vault until it is
    /// removed explicitly.
    pub fn restore(&mut self, id: &str, dest: Option<&Path>) -> Result<PathBuf, String> {
        let data = self.decrypt(id)?;
        let entry = self.get(id).ok_or_else(|| format!("no such entry: {}", id))?.clone();
        let target = match dest {
            Some(p) => p.to_path_buf(),
            None => PathBuf::from(&entry.path),
        };
        cfs::write_atomic(&target, &data).map_err(|e| format!("cannot write {}: {}", target.display(), e))?;
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == entry.id) {
            e.restored = Some(time::now_unix());
        }
        self.save_index()?;
        log::info(format!("quarantine: restored {} to {}", entry.id, target.display()));
        Ok(target)
    }

    /// Delete an object from the vault.
    pub fn remove(&mut self, id: &str) -> bool {
        let Some(pos) = self.entries.iter().position(|e| e.id.eq_ignore_ascii_case(id)) else { return false };
        let entry = self.entries.remove(pos);
        cfs::remove_file_quiet(&self.object_path(&entry.file));
        let _ = self.save_index();
        true
    }

    /// Empty the vault. Returns how many objects were deleted.
    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        for e in std::mem::take(&mut self.entries) {
            cfs::remove_file_quiet(&self.object_path(&e.file));
        }
        let _ = self.save_index();
        n
    }

    /// Check every object: container integrity and recorded hash.
    pub fn verify(&self) -> Vec<(String, Result<(), String>)> {
        self.entries
            .iter()
            .map(|e| {
                let r = self.decrypt(&e.id).map(|_| ());
                (e.id.clone(), r)
            })
            .collect()
    }

    /// Objects that no longer have a file on disk.
    pub fn orphans(&self) -> Vec<String> {
        self.entries.iter().filter(|e| !self.object_path(&e.file).exists()).map(|e| e.id.clone()).collect()
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("dir", Json::str(cfs::path_str(&self.dir))),
            ("count", Json::from(self.entries.len() as u64)),
            ("total_size", Json::from(self.total_size())),
            ("index_tampered", Json::Bool(self.index_tampered)),
            ("entries", entries_json(&self.entries)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::engine::Engine;

    fn temp(tag: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("wraith-vault-{}-{}", tag, rng::hex_id(6)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn store_restore_remove() {
        let dir = temp("basic");
        let mut vault = Vault::open(&dir).unwrap();
        assert!(vault.is_empty());
        assert!(dir.join(KEY_FILE).exists());

        let sample = dir.join("bad.exe");
        let payload = b"MZ fake malware payload \x00\x01\x02".to_vec();
        std::fs::write(&sample, &payload).unwrap();
        let report = Engine::builtin().scan_file(&sample);

        let id = vault.store(&sample, &report).unwrap();
        assert!(!sample.exists(), "the original must be removed");
        assert_eq!(vault.len(), 1);
        let e = vault.get(&id).unwrap().clone();
        assert_eq!(e.path, cfs::path_str(&sample));
        assert_eq!(e.size, payload.len() as u64);
        assert_eq!(e.sha256, hash::sha256_hex(&payload));
        assert!(e.quarantined > 0);

        // The object on disk must not contain the plaintext.
        let raw = std::fs::read(vault.object_path(&e.file)).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"fake "));
        assert_eq!(&raw[..4], container::MAGIC);

        assert_eq!(vault.decrypt(&id).unwrap(), payload);
        assert_eq!(vault.verify().len(), 1);
        assert!(vault.verify()[0].1.is_ok());

        // Reopening keeps the entries.
        let mut vault = Vault::open(&dir).unwrap();
        assert!(!vault.index_tampered);
        assert_eq!(vault.len(), 1);

        let out = dir.join("restored.exe");
        vault.restore(&id, Some(&out)).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), payload);
        assert!(vault.get(&id).unwrap().restored.is_some());
        assert_eq!(vault.len(), 1, "restoring must not delete the object");
        vault.restore(&id, None).unwrap();
        assert_eq!(std::fs::read(&sample).unwrap(), payload);

        assert!(vault.remove(&id));
        assert!(vault.is_empty());
        assert!(!vault.object_path(&e.file).exists());
        assert!(!vault.remove(&id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn index_tampering_is_detected() {
        let dir = temp("tamper");
        let mut vault = Vault::open(&dir).unwrap();
        vault.store_bytes("/tmp/x", b"hello", Some("Wraith.Test"), None).unwrap();
        let index = dir.join(INDEX_FILE);
        let text = std::fs::read_to_string(&index).unwrap();
        let edited = text.replace("/tmp/x", "/etc/passwd");
        std::fs::write(&index, edited).unwrap();
        let vault = Vault::open(&dir).unwrap();
        assert!(vault.index_tampered);
        assert_eq!(vault.list()[0].path, "/etc/passwd", "the entry is still listed so it can be inspected");

        // A broken index does not panic.
        std::fs::write(&index, b"{not json").unwrap();
        let vault = Vault::open(&dir).unwrap();
        assert!(vault.index_tampered);
        assert!(vault.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn object_tampering_is_detected() {
        let dir = temp("obj");
        let mut vault = Vault::open(&dir).unwrap();
        let id = vault.store_bytes("/tmp/y", b"payload bytes", None, None).unwrap();
        let obj = vault.object_path(&format!("{}.wq", id));
        let mut raw = std::fs::read(&obj).unwrap();
        let n = raw.len();
        raw[n - 40] ^= 0x40;
        std::fs::write(&obj, raw).unwrap();
        assert!(vault.decrypt(&id).is_err());
        assert!(vault.verify()[0].1.is_err());
        // Deleting the object is reported as an orphan.
        std::fs::remove_file(&obj).unwrap();
        assert_eq!(vault.orphans(), vec![id.clone()]);
        assert!(vault.decrypt(&id).is_err());
        assert!(vault.restore(&id, None).is_err());
        assert!(vault.decrypt("nope").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn passphrase_vault() {
        let dir = temp("pass");
        let mut vault = Vault::open_with_passphrase(&dir, "correct horse").unwrap();
        let id = vault.store_bytes("/tmp/z", b"secret", None, None).unwrap();
        let vault2 = Vault::open_with_passphrase(&dir, "correct horse").unwrap();
        assert_eq!(vault2.decrypt(&id).unwrap(), b"secret");
        let wrong = Vault::open_with_passphrase(&dir, "wrong horse");
        // The index tag differs, so the mismatch is reported.
        assert!(wrong.unwrap().index_tampered);
        assert!(Vault::open_with_passphrase(&dir, "").is_err());
        assert_eq!(vault.clear(), 1);
        assert!(vault.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_reports_unreadable_files() {
        let dir = temp("missing");
        let mut vault = Vault::open(&dir).unwrap();
        let r = Engine::builtin().scan_bytes(b"x", "x");
        assert!(vault.store(&dir.join("nope"), &r).is_err());
        assert!(vault.is_empty());
        let j = vault.to_json();
        assert_eq!(j.get_u64("count"), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entry_json_round_trip() {
        let e = Entry {
            id: "abc".into(),
            path: "/tmp/a".into(),
            size: 12,
            md5: "m".into(),
            sha256: "s".into(),
            detection: Some("Wraith.RAT.njRAT".into()),
            family: Some("njRAT".into()),
            severity: "critical".into(),
            quarantined: 42,
            restored: None,
            file: "abc.wq".into(),
        };
        assert_eq!(Entry::from_json(&e.to_json()).unwrap(), e);
        assert!(Entry::from_json(&Json::obj(vec![])).is_none());
    }
}
