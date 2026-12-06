//! Facts about the machine Wraith is running on.

use crate::core::json::Json;
use crate::core::platform;

/// A snapshot of the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemInfo {
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub hostname: String,
    pub username: String,
    pub home: String,
    pub data_dir: String,
    pub cpu_count: usize,
    pub uptime_secs: u64,
    pub memory_total: u64,
    pub memory_available: u64,
    pub elevated: bool,
    pub wraith_version: String,
}

impl SystemInfo {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("os", Json::str(self.os.clone())),
            ("kernel", Json::str(self.kernel.clone())),
            ("arch", Json::str(self.arch.clone())),
            ("hostname", Json::str(self.hostname.clone())),
            ("username", Json::str(self.username.clone())),
            ("home", Json::str(self.home.clone())),
            ("data_dir", Json::str(self.data_dir.clone())),
            ("cpu_count", Json::from(self.cpu_count as u64)),
            ("uptime_secs", Json::from(self.uptime_secs)),
            ("memory_total", Json::from(self.memory_total)),
            ("memory_available", Json::from(self.memory_available)),
            ("elevated", Json::Bool(self.elevated)),
            ("wraith_version", Json::str(self.wraith_version.clone())),
        ])
    }
}

#[allow(dead_code)] // only used on Linux
fn first_line(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// Seconds since the machine booted.
pub fn uptime_secs() -> u64 {
    #[cfg(target_os = "linux")]
    {
        first_line("/proc/uptime")
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
            .map(|v| v as u64)
            .unwrap_or(0)
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetTickCount64() -> u64;
        }
        unsafe { GetTickCount64() / 1000 }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        std::process::Command::new("sysctl")
            .args(["-n", "kern.boottime"])
            .output()
            .ok()
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout).to_string();
                let sec = s.split("sec = ").nth(1)?.split(',').next()?.trim().parse::<u64>().ok()?;
                Some(crate::core::time::now_unix().saturating_sub(sec))
            })
            .unwrap_or(0)
    }
}

/// `(total, available)` physical memory in bytes.
pub fn memory() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let kb = |key: &str| -> u64 {
            text.lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let total = kb("MemTotal:") * 1024;
        let avail = if kb("MemAvailable:") > 0 { kb("MemAvailable:") * 1024 } else { kb("MemFree:") * 1024 };
        (total, avail)
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        unsafe {
            let mut s: MemoryStatusEx = std::mem::zeroed();
            s.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut s) != 0 {
                (s.ull_total_phys, s.ull_avail_phys)
            } else {
                (0, 0)
            }
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let out = std::process::Command::new("sysctl").args(["-n", "hw.memsize"]).output().ok();
        let total = out
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
            .unwrap_or(0);
        (total, 0)
    }
}

fn kernel_version() -> String {
    #[cfg(target_os = "linux")]
    {
        first_line("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::env::consts::OS.to_string()
    }
}

pub fn collect() -> SystemInfo {
    let (memory_total, memory_available) = memory();
    SystemInfo {
        os: platform::os_name().to_string(),
        kernel: kernel_version(),
        arch: std::env::consts::ARCH.to_string(),
        hostname: platform::hostname(),
        username: platform::username(),
        home: platform::home_dir().to_string_lossy().into_owned(),
        data_dir: platform::data_dir().to_string_lossy().into_owned(),
        cpu_count: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        uptime_secs: uptime_secs(),
        memory_total,
        memory_available,
        elevated: platform::is_elevated(),
        wraith_version: crate::VERSION.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_without_panicking() {
        let i = collect();
        assert!(!i.os.is_empty());
        assert!(!i.arch.is_empty());
        assert!(!i.hostname.is_empty());
        assert!(i.cpu_count >= 1);
        assert_eq!(i.wraith_version, crate::VERSION);
        let j = i.to_json();
        assert_eq!(j.get_str("os"), Some(i.os.as_str()));
        assert_eq!(j.get_u64("cpu_count"), Some(i.cpu_count as u64));
        // On Linux the memory figures come from /proc.
        if cfg!(target_os = "linux") {
            assert!(i.memory_total > 0);
            assert!(i.memory_available <= i.memory_total);
        }
    }
}
