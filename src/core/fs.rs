//! Filesystem helpers: bounded walking, safe reads, atomic writes.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Options for [`walk`].
#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_depth: usize,
    pub follow_symlinks: bool,
    pub max_entries: usize,
    /// Directory names (lower-case) that are never descended into.
    pub skip_dirs: Vec<String>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions { max_depth: 64, follow_symlinks: false, max_entries: 2_000_000, skip_dirs: Vec::new() }
    }
}

/// Depth-first walk calling `f(path, metadata, is_dir)` for every entry.
/// Errors on individual entries are ignored so a single unreadable file
/// cannot abort a scan.
pub fn walk<F: FnMut(&Path, &fs::Metadata, bool)>(root: &Path, opts: &WalkOptions, mut f: F) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut count = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if count >= opts.max_entries {
                return;
            }
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            let is_symlink = ft.is_symlink();
            if is_symlink && !opts.follow_symlinks {
                continue;
            }
            let meta = if is_symlink {
                match fs::metadata(&path) {
                    Ok(m) => m,
                    Err(_) => continue,
                }
            } else {
                match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                }
            };
            let is_dir = meta.is_dir();
            count += 1;
            f(&path, &meta, is_dir);
            if is_dir && depth < opts.max_depth {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if opts.skip_dirs.iter().any(|s| *s == name) {
                    continue;
                }
                stack.push((path, depth + 1));
            }
        }
    }
}

/// Read at most `max_bytes` from a file.
pub fn read_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Read a (possibly non-UTF-8) text file, capped at `max_bytes`.
pub fn read_text(path: &Path, max_bytes: usize) -> io::Result<String> {
    let data = read_file(path, max_bytes)?;
    Ok(crate::core::strings::bytes_to_text(&data))
}

/// Create a directory (and parents) if needed.
pub fn ensure_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        Ok(())
    } else {
        fs::create_dir_all(path)
    }
}

/// Write a file atomically: write a sibling temporary file, flush it and
/// rename over the destination.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.flush()?;
        let _ = f.sync_all();
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Modification time as UNIX seconds (0 when unavailable).
pub fn modified_unix(meta: &fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// Creation time as UNIX seconds, falling back to the modification time.
pub fn created_unix(meta: &fs::Metadata) -> u64 {
    meta.created().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or_else(|| modified_unix(meta))
}

/// Stable-ish identity for a file (device:inode on Unix).
pub fn file_identity(meta: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        String::new()
    }
}

/// The last component of a path, treating both `/` and `\` as separators so
/// that Windows paths are handled correctly on every platform.
pub fn base_name(path: &Path) -> String {
    let s = path_str(path);
    let s = s.trim_end_matches(['/', '\\']);
    match s.rsplit_once(['/', '\\']) {
        Some((_, name)) => name.to_string(),
        None => s.to_string(),
    }
}

/// File name extension in lower case, without the dot.
pub fn extension(path: &Path) -> String {
    let name = base_name(path);
    match name.rsplit_once('.') {
        // A leading dot marks a hidden file, not an extension.
        Some((stem, ext)) if !stem.is_empty() && !ext.contains(['/', '\\']) => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// File name as a lossy string.
pub fn file_name(path: &Path) -> String {
    base_name(path)
}

/// Path as a lossy string.
pub fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Lower-case extension list of files Windows treats as executable.
pub const WINDOWS_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "msi", "msp", "hta", "jar", "pif", "cpl", "ocx", "drv", "lnk", "url", "reg", "scf", "inf", "chm", "wll",
    "xll", "xlam", "xla", "docm", "xlsm", "pptm", "dotm", "iso", "img", "vhd", "vhdx",
];

/// Does this file look executable on the current platform?
pub fn is_executable(meta: &fs::Metadata, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = path;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        WINDOWS_EXECUTABLE_EXTENSIONS.contains(&extension(path).as_str())
    }
}

/// Lexically normalise a path (resolve `.` and `..`, no symlink traversal).
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Remove a file, ignoring "not found".
pub fn remove_file_quiet(path: &Path) {
    let _ = fs::remove_file(path);
}

/// True when a path is hidden by name convention (`.` prefix) or attribute.
pub fn is_hidden(path: &Path) -> bool {
    let name = file_name(path);
    if name.starts_with('.') {
        return true;
    }
    #[cfg(windows)]
    {
        if let Ok(meta) = fs::metadata(path) {
            use std::os::windows::fs::MetadataExt;
            return meta.file_attributes() & 0x2 != 0;
        }
    }
    false
}

/// List the direct children of a directory sorted by name.
pub fn list_dir(path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match fs::read_dir(path) {
        Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    };
    out.sort();
    out
}

/// Total size of a directory tree (best effort, capped by `max_entries`).
pub fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    walk(path, &WalkOptions::default(), |_, meta, is_dir| {
        if !is_dir {
            total += meta.len();
        }
    });
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("wraith-fs-test-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn walk_visits_everything() {
        let root = tmp("walk");
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::write(root.join("top.txt"), b"1").unwrap();
        fs::write(root.join("a/x.txt"), b"22").unwrap();
        fs::write(root.join("a/b/c/y.bin"), b"333").unwrap();
        let mut files = Vec::new();
        let mut dirs = 0;
        walk(&root, &WalkOptions::default(), |p, _, is_dir| {
            if is_dir {
                dirs += 1;
            } else {
                files.push(file_name(p));
            }
        });
        files.sort();
        assert_eq!(files, vec!["top.txt", "x.txt", "y.bin"]);
        assert_eq!(dirs, 3);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn walk_respects_depth_and_skip() {
        let root = tmp("depth");
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::write(root.join("a/b/c/deep.txt"), b"x").unwrap();
        fs::write(root.join("a/keep.txt"), b"x").unwrap();
        let mut files = Vec::new();
        let opts = WalkOptions { max_depth: 1, ..Default::default() };
        walk(&root, &opts, |p, _, is_dir| {
            if !is_dir {
                files.push(file_name(p));
            }
        });
        assert_eq!(files, vec!["keep.txt"]);

        let mut files = Vec::new();
        let opts = WalkOptions { skip_dirs: vec!["b".into()], ..Default::default() };
        walk(&root, &opts, |p, _, is_dir| {
            if !is_dir {
                files.push(file_name(p));
            }
        });
        assert_eq!(files, vec!["keep.txt"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_write_and_read() {
        let root = tmp("atomic");
        let p = root.join("sub/file.json");
        write_atomic(&p, b"{\"a\":1}").unwrap();
        assert_eq!(read_file(&p, 100).unwrap(), b"{\"a\":1}");
        assert_eq!(read_file(&p, 3).unwrap(), b"{\"a");
        write_atomic(&p, b"new").unwrap();
        assert_eq!(read_text(&p, 100).unwrap(), "new");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize(Path::new("/a/b/../c/./d")), PathBuf::from("/a/c/d"));
        assert_eq!(normalize(Path::new("a/../../b")), PathBuf::from("../b"));
        assert_eq!(normalize(Path::new("./")), PathBuf::from("."));
    }

    #[test]
    fn extensions() {
        assert_eq!(extension(Path::new("C:\\x\\Evil.EXE")), "exe");
        assert_eq!(extension(Path::new("/tmp/noext")), "");
        assert_eq!(file_name(Path::new("/tmp/a/b.txt")), "b.txt");
    }
}
