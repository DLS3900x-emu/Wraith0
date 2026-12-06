//! Process enumeration and control.
//!
//! Linux reads `/proc`, Windows uses the Toolhelp snapshot API, macOS shells
//! out to `ps`. Only the standard library and a handful of direct system
//! calls are used.

use crate::core::platform;
use std::path::Path;

/// One running process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    /// Full path of the executable when it can be determined.
    pub exe: String,
    pub cmdline: Vec<String>,
    pub uid: u32,
    /// Start time in UNIX seconds (0 when unknown).
    pub start_time: u64,
}

impl Process {
    /// The command line as one string.
    pub fn command(&self) -> String {
        self.cmdline.join(" ")
    }

    /// Best guess at the executable path.
    pub fn path(&self) -> &str {
        if self.exe.is_empty() {
            &self.name
        } else {
            &self.exe
        }
    }
}

pub fn self_pid() -> u32 {
    std::process::id()
}

/// All processes visible to this user.
pub fn list() -> Vec<Process> {
    #[cfg(target_os = "linux")]
    {
        linux::list()
    }
    #[cfg(windows)]
    {
        windows::list()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        unix_ps::list()
    }
}

pub fn get(pid: u32) -> Option<Process> {
    list().into_iter().find(|p| p.pid == pid)
}

/// Ask a process to terminate (SIGTERM on Unix, `TerminateProcess` on
/// Windows).
pub fn kill(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == self_pid() {
        return Err("refusing to signal this process".into());
    }
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let rc = unsafe { kill(pid as i32, 15) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("kill({}) failed: {}", pid, std::io::Error::last_os_error()))
        }
    }
    #[cfg(windows)]
    {
        windows::kill(pid)
    }
}

/// Is the process still running?
pub fn is_alive(pid: u32) -> bool {
    get(pid).is_some()
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub mod linux {
    use super::Process;
    use std::path::Path;

    fn boot_time() -> u64 {
        std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("btime "))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(0)
    }

    /// Parse the contents of `/proc/<pid>/stat`.
    pub fn parse_stat(text: &str, boot: u64) -> Option<(String, u32, u64)> {
        let open = text.find('(')?;
        let close = text.rfind(')')?;
        if close < open {
            return None;
        }
        let name = text[open + 1..close].to_string();
        let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
        // rest[0] is the state, rest[1] the parent, rest[19] the start time
        // in clock ticks since boot.
        let ppid: u32 = rest.get(1)?.parse().ok()?;
        let ticks: u64 = rest.get(19).and_then(|v| v.parse().ok()).unwrap_or(0);
        Some((name, ppid, boot + ticks / 100))
    }

    fn read_process(dir: &Path, pid: u32, boot: u64) -> Option<Process> {
        let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
        let (name, ppid, start_time) = parse_stat(&stat, boot)?;
        let cmdline = std::fs::read(dir.join("cmdline"))
            .map(|b| {
                b.split(|c| *c == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let exe = std::fs::read_link(dir.join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let uid = std::fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse().ok())
            })
            .unwrap_or(0);
        Some(Process { pid, ppid, name, exe, cmdline, uid, start_time })
    }

    pub fn list() -> Vec<Process> {
        let boot = boot_time();
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir("/proc") else { return out };
        for entry in rd.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            if let Some(p) = read_process(&entry.path(), pid, boot) {
                out.push(p);
            }
        }
        out.sort_by_key(|p| p.pid);
        out
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub mod windows {
    use super::Process;
    use std::ffi::c_void;

    type Handle = *mut c_void;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
        fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> Handle;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
        fn QueryFullProcessImageNameW(h_process: Handle, dw_flags: u32, lp_exe_name: *mut u16, lpdw_size: *mut u32) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    fn wide_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn image_path(pid: u32) -> String {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok != 0 {
                wide_to_string(&buf[..len as usize])
            } else {
                String::new()
            }
        }
    }

    pub fn list() -> Vec<Process> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut more = Process32FirstW(snap, &mut entry);
            while more != 0 {
                let name = wide_to_string(&entry.sz_exe_file);
                let pid = entry.th32_process_id;
                out.push(Process {
                    pid,
                    ppid: entry.th32_parent_process_id,
                    exe: image_path(pid),
                    name,
                    cmdline: Vec::new(),
                    uid: 0,
                    start_time: 0,
                });
                more = Process32NextW(snap, &mut entry);
            }
            CloseHandle(snap);
        }
        out.sort_by_key(|p| p.pid);
        out
    }

    pub fn kill(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return Err(format!("cannot open process {}: {}", pid, std::io::Error::last_os_error()));
            }
            let ok = TerminateProcess(h, 1);
            CloseHandle(h);
            if ok != 0 {
                Ok(())
            } else {
                Err(format!("cannot terminate {}: {}", pid, std::io::Error::last_os_error()))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// macOS and other Unix systems
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "linux", windows)))]
pub mod unix_ps {
    use super::Process;
    use std::process::Command;

    pub fn list() -> Vec<Process> {
        let out = Command::new("ps").args(["-axo", "pid=,ppid=,uid=,comm="]).output();
        let Ok(out) = out else { return Vec::new() };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut v: Vec<Process> = text
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let pid: u32 = f.next()?.parse().ok()?;
                let ppid: u32 = f.next()?.parse().ok()?;
                let uid: u32 = f.next()?.parse().ok()?;
                let exe: String = f.collect::<Vec<_>>().join(" ");
                let name = exe.rsplit('/').next().unwrap_or("").to_string();
                Some(Process { pid, ppid, name, exe, cmdline: Vec::new(), uid, start_time: 0 })
            })
            .collect();
        for p in v.iter_mut() {
            if let Ok(o) = Command::new("ps").args(["-p", &p.pid.to_string(), "-o", "args="]).output() {
                let s = String::from_utf8_lossy(&o.stdout);
                p.cmdline = s.split_whitespace().map(|x| x.to_string()).collect();
            }
        }
        v.sort_by_key(|p| p.pid);
        v
    }
}

/// The executable path of a process as a `Path`, or `None` when unknown.
pub fn exe_path(p: &Process) -> Option<&Path> {
    if p.exe.is_empty() {
        None
    } else {
        Some(Path::new(&p.exe))
    }
}

/// Processes whose executable lives in a location that is unusual for
/// installed software.
pub fn in_transient_location(p: &Process) -> bool {
    let path = p.path().to_ascii_lowercase().replace('\\', "/");
    crate::scan::heuristics::is_suspicious_location(&path)
}

/// The parent of a process, when it is still running.
pub fn parent_of<'a>(p: &Process, all: &'a [Process]) -> Option<&'a Process> {
    all.iter().find(|x| x.pid == p.ppid)
}

/// Name of the current platform, for logs.
pub fn platform_name() -> &'static str {
    platform::os_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_itself() {
        let me = self_pid();
        let all = list();
        assert!(!all.is_empty());
        let p = all.iter().find(|p| p.pid == me).expect("own process is listed");
        assert!(!p.name.is_empty());
        assert!(p.ppid > 0 || p.pid == 1);
        assert_eq!(get(me).unwrap().pid, me);
        assert!(is_alive(me));
        assert!(!is_alive(u32::MAX));
        assert_eq!(p.command(), p.cmdline.join(" "));
        assert!(!p.path().is_empty());
    }

    #[test]
    fn refuses_to_kill_itself() {
        assert!(kill(self_pid()).is_err());
        assert!(kill(0).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_parsing_handles_odd_names() {
        let stat = "1234 (my (odd) name) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 123 456 789 1 2 3";
        let (name, ppid, start) = linux::parse_stat(stat, 1_000_000).unwrap();
        assert_eq!(name, "my (odd) name");
        assert_eq!(ppid, 1);
        assert_eq!(start, 1_000_000 + 987_654 / 100);
        assert!(linux::parse_stat("garbage", 0).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn processes_have_command_lines() {
        let me = get(self_pid()).unwrap();
        assert!(!me.cmdline.is_empty());
        assert!(me.exe.contains("wraith") || me.exe.contains("cargo") || !me.exe.is_empty());
    }

    #[test]
    fn parent_lookup() {
        let all = list();
        let me = all.iter().find(|p| p.pid == self_pid()).unwrap();
        if me.ppid != 0 {
            assert!(parent_of(me, &all).is_some() || !is_alive(me.ppid));
        }
        assert!(exe_path(&Process::default()).is_none());
    }
}
