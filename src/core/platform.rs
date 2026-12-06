//! Platform detection, well-known locations and OS specific conventions.

use std::path::PathBuf;

/// Operating systems Wraith knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
    MacOs,
    Other,
}

/// The operating system this build targets.
pub const OS: Os = if cfg!(target_os = "linux") {
    Os::Linux
} else if cfg!(windows) {
    Os::Windows
} else if cfg!(target_os = "macos") {
    Os::MacOs
} else {
    Os::Other
};

pub fn os_name() -> &'static str {
    match OS {
        Os::Linux => "linux",
        Os::Windows => "windows",
        Os::MacOs => "macos",
        Os::Other => "other",
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// The user's home directory.
pub fn home_dir() -> PathBuf {
    if let Some(h) = env("WRAITH_HOME_DIR").or_else(|| env("HOME")).or_else(|| env("USERPROFILE")) {
        return PathBuf::from(h);
    }
    PathBuf::from(if cfg!(windows) { "C:\\Users\\Default" } else { "/" })
}

/// Where Wraith keeps its state (config, quarantine, logs, intel).
/// `WRAITH_HOME` overrides the default, which also makes tests hermetic.
pub fn data_dir() -> PathBuf {
    if let Some(h) = env("WRAITH_HOME") {
        return PathBuf::from(h);
    }
    match OS {
        Os::Windows => {
            let base = env("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home_dir().join("AppData").join("Roaming"));
            base.join("Wraith")
        }
        Os::MacOs => home_dir().join("Library").join("Application Support").join("Wraith"),
        _ => match env("XDG_DATA_HOME") {
            Some(x) => PathBuf::from(x).join("wraith"),
            None => home_dir().join(".wraith"),
        },
    }
}

pub fn config_file() -> PathBuf {
    data_dir().join("config.json")
}
pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}
pub fn log_file() -> PathBuf {
    data_dir().join("wraith.log")
}
pub fn intel_file() -> PathBuf {
    data_dir().join("intel.json")
}
pub fn custom_rules_file() -> PathBuf {
    data_dir().join("signatures.custom.json")
}

pub fn temp_dir() -> PathBuf {
    std::env::temp_dir()
}

pub fn username() -> String {
    env("USER").or_else(|| env("USERNAME")).unwrap_or_else(|| "unknown".into())
}

#[cfg(unix)]
extern "C" {
    fn gethostname(name: *mut core::ffi::c_char, len: usize) -> i32;
    fn geteuid() -> u32;
}

pub fn hostname() -> String {
    #[cfg(unix)]
    unsafe {
        use std::ffi::CStr;
        let mut buf = [0u8; 256];
        if gethostname(buf.as_mut_ptr() as *mut core::ffi::c_char, buf.len()) == 0 {
            if let Ok(s) = CStr::from_bytes_until_nul(&buf) {
                let s = s.to_string_lossy().into_owned();
                if !s.is_empty() {
                    return s;
                }
            }
        }
    }
    env("COMPUTERNAME").or_else(|| env("HOSTNAME")).unwrap_or_else(|| "localhost".into())
}

/// Is the current process running with administrative privileges?
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    unsafe {
        geteuid() == 0
    }
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;
        type Handle = *mut c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> Handle;
            fn CloseHandle(h: Handle) -> i32;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
            fn GetTokenInformation(
                token: Handle,
                class: u32,
                info: *mut c_void,
                len: u32,
                ret_len: *mut u32,
            ) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION: u32 = 20;
        let mut token: Handle = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            &mut ret,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

fn existing(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        if p.exists() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Directories that the real-time file sensor watches by default: every
/// location a RAT is realistically dropped into or persists from.
pub fn default_watch_paths() -> Vec<PathBuf> {
    let home = home_dir();
    let mut v: Vec<PathBuf> = Vec::new();
    match OS {
        Os::Windows => {
            v.push(home.clone());
            for k in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PUBLIC"] {
                if let Some(p) = env(k) {
                    v.push(PathBuf::from(p));
                }
            }
            v.push(home.join("AppData").join("Roaming").join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("Startup"));
            v.push(PathBuf::from("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"));
            v.extend(removable_drives());
        }
        Os::MacOs => {
            v.push(home.clone());
            v.push(PathBuf::from("/tmp"));
            v.push(PathBuf::from("/private/tmp"));
            v.push(PathBuf::from("/var/tmp"));
            v.push(PathBuf::from("/Users/Shared"));
            v.push(PathBuf::from("/Volumes"));
            v.push(PathBuf::from("/Library/LaunchAgents"));
            v.push(PathBuf::from("/Library/LaunchDaemons"));
            v.push(home.join("Library").join("LaunchAgents"));
            v.push(PathBuf::from("/Applications"));
        }
        _ => {
            v.push(home.clone());
            v.push(PathBuf::from("/tmp"));
            v.push(PathBuf::from("/var/tmp"));
            v.push(PathBuf::from("/dev/shm"));
            v.push(PathBuf::from("/usr/local/bin"));
            v.push(PathBuf::from("/etc/cron.d"));
            v.push(PathBuf::from("/etc/systemd/system"));
            v.push(home.join(".config").join("autostart"));
            v.push(PathBuf::from("/var/www"));
            v.push(PathBuf::from("/opt"));
            v.push(PathBuf::from("/srv"));
            v.push(PathBuf::from("/media"));
            v.push(PathBuf::from("/mnt"));
            v.push(PathBuf::from("/run/media"));
        }
    }
    existing(v)
}

/// Locations a "quick scan" covers: drop points, persistence and user data.
pub fn quick_scan_paths() -> Vec<PathBuf> {
    let home = home_dir();
    let mut v: Vec<PathBuf> = Vec::new();
    match OS {
        Os::Windows => {
            for k in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PUBLIC", "USERPROFILE"] {
                if let Some(p) = env(k) {
                    v.push(PathBuf::from(p));
                }
            }
            v.push(home.join("Downloads"));
            v.push(home.join("Desktop"));
            v.push(home.join("Documents"));
            v.push(home.join("AppData").join("Roaming").join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("Startup"));
            v.push(PathBuf::from("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"));
            v.push(PathBuf::from("C:\\Windows\\Temp"));
            v.push(PathBuf::from("C:\\Windows\\System32\\Tasks"));
            v.extend(removable_drives());
        }
        Os::MacOs => {
            v.push(home.join("Downloads"));
            v.push(home.join("Desktop"));
            v.push(home.join("Library").join("LaunchAgents"));
            v.push(PathBuf::from("/Library/LaunchAgents"));
            v.push(PathBuf::from("/Library/LaunchDaemons"));
            v.push(PathBuf::from("/tmp"));
            v.push(PathBuf::from("/var/tmp"));
            v.push(PathBuf::from("/Users/Shared"));
            v.push(PathBuf::from("/Volumes"));
        }
        _ => {
            v.push(PathBuf::from("/tmp"));
            v.push(PathBuf::from("/var/tmp"));
            v.push(PathBuf::from("/dev/shm"));
            v.push(home.join("Downloads"));
            v.push(home.join("Desktop"));
            v.push(home.join(".config").join("autostart"));
            v.push(home.join(".config").join("systemd"));
            v.push(PathBuf::from("/etc/cron.d"));
            v.push(PathBuf::from("/etc/systemd/system"));
            v.push(PathBuf::from("/usr/local/bin"));
            v.push(PathBuf::from("/var/www"));
            v.push(PathBuf::from("/media"));
            v.push(PathBuf::from("/mnt"));
        }
    }
    existing(v)
}

/// Root directories for a full scan.
pub fn full_scan_roots() -> Vec<PathBuf> {
    match OS {
        Os::Windows => all_drives(),
        Os::MacOs => existing(vec![PathBuf::from("/")]),
        _ => existing(vec![PathBuf::from("/")]),
    }
}

/// All logical drives on Windows (including removable media).
pub fn all_drives() -> Vec<PathBuf> {
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLogicalDrives() -> u32;
        }
        let mask = GetLogicalDrives();
        let mut out = Vec::new();
        for i in 0..26 {
            if mask & (1 << i) != 0 {
                let letter = (b'A' + i as u8) as char;
                let p = PathBuf::from(format!("{}:\\", letter));
                if p.exists() {
                    out.push(p);
                }
            }
        }
        return out;
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

/// Removable drives (USB sticks and the like) on Windows.
pub fn removable_drives() -> Vec<PathBuf> {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLogicalDrives() -> u32;
            fn GetDriveTypeW(root: *const u16) -> u32;
        }
        const DRIVE_REMOVABLE: u32 = 2;
        let mask = GetLogicalDrives();
        let mut out = Vec::new();
        for i in 0..26 {
            if mask & (1 << i) != 0 {
                let letter = (b'A' + i as u8) as char;
                let root: Vec<u16> = std::ffi::OsStr::new(&format!("{}:\\", letter)).encode_wide().collect();
                if GetDriveTypeW(root.as_ptr()) == DRIVE_REMOVABLE {
                    out.push(PathBuf::from(format!("{}:\\", letter)));
                }
            }
        }
        return out;
    }
    #[cfg(not(windows))]
    {
        existing(vec![PathBuf::from("/media"), PathBuf::from("/mnt"), PathBuf::from("/run/media"), PathBuf::from("/Volumes")])
    }
}

/// Windows system process names — a process with one of these names running
/// from anywhere but the system directory is masquerading.
pub const WINDOWS_SYSTEM_PROCESSES: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "explorer.exe", "smss.exe",
    "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe",
    "regsvr32.exe", "mshta.exe", "sihost.exe", "fontdrvhost.exe", "dwm.exe", "winlogon.exe", "lsm.exe",
    "searchindexer.exe", "wmiprvse.exe", "wudfhost.exe", "audiodg.exe", "runtimebroker.exe", "taskmgr.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "wsmprovhost.exe", "msiexec.exe", "wuauclt.exe", "lsaiso.exe",
    "smartscreen.exe", "sppsvc.exe", "gpsvc.exe", "mpssvc.exe", "nissrv.exe", "eventlog.exe", "plugplay.exe",
    "powercfg.exe", "userinit.exe", "wlanext.exe", "bfe.exe", "cryptsvc.exe", "dhcp.exe", "dns.exe",
];

/// Substrings that mark a path as a drop location (lower-case, OS specific).
pub fn suspicious_path_markers() -> &'static [&'static str] {
    match OS {
        Os::Windows => &[
            "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp", "\\downloads\\", "\\users\\public",
            "\\public\\", "\\programdata\\", "\\recycler\\", "\\$recycle.bin\\", "\\windows\\tasks\\",
            "\\appdata\\roaming\\", "\\appdata\\local\\", "\\perflogs\\", "\\windows\\temp\\",
        ],
        Os::MacOs => &[
            "/tmp/", "/private/tmp/", "/var/tmp/", "/users/shared/", "/volumes/", "/private/var/folders/",
            "/library/application support/", "/.cache/", "/downloads/",
        ],
        _ => &[
            "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/var/www/", "/media/", "/mnt/",
            "/.cache/", "/downloads/", "/dev/", "/proc/", "/sys/fs/",
        ],
    }
}

/// Extensions that are never worth scanning in the real-time sensor because
/// they cannot execute and are typically huge or irrelevant.
pub const REALTIME_SKIP_EXTENSIONS: &[&str] = &[
    "log", "tmp", "bak", "swp", "lock", "part", "crdownload", "db", "db-journal", "sqlite", "sqlite3",
    "dat", "idx", "pack", "idx", "bin", "iso", "vmdk", "vdi", "qcow2", "raw", "img", "dmg", "tiff",
    "bmp", "png", "jpg", "jpeg", "gif", "webp", "ico", "svg", "mp3", "mp4", "mkv", "avi", "mov", "wav",
    "flac", "ogg", "ttf", "otf", "woff", "woff2", "eot", "pdf", "docx", "xlsx", "pptx", "odt", "ods",
    "txt", "md", "csv", "json", "xml", "yaml", "yml", "toml", "ini", "cfg", "conf", "cache", "pyc",
    "class", "o", "obj", "pdb", "ilk", "map", "dSYM", "rlib", "rmeta", "wasm",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_override() {
        // The override is read on every call so tests can relocate state.
        let p = std::env::temp_dir().join("wraith-platform-test");
        std::env::set_var("WRAITH_HOME", &p);
        assert_eq!(data_dir(), p);
        assert_eq!(config_file(), p.join("config.json"));
        std::env::remove_var("WRAITH_HOME");
        assert_ne!(data_dir(), p);
    }

    #[test]
    fn basics() {
        assert!(!os_name().is_empty());
        assert!(!username().is_empty());
        assert!(!hostname().is_empty());
        assert!(!home_dir().as_os_str().is_empty());
        assert!(!full_scan_roots().is_empty());
        assert!(!WINDOWS_SYSTEM_PROCESSES.is_empty());
        assert!(!suspicious_path_markers().is_empty());
    }
}
