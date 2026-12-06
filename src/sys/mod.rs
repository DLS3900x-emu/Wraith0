//! Operating system integration: processes, sockets, start-up entries, file
//! watching and host information.
//!
//! Everything here is read-only unless a function says otherwise (`kill`).
//! Platform specific code is isolated in small private modules so that the
//! rest of the crate can stay portable.

pub mod autostart;
pub mod info;
pub mod net;
pub mod process;
pub mod watch;

pub use info::{SystemInfo, collect as system_info};
pub use net::{Connection, Proto};
pub use process::Process;
pub use watch::{Change, Event, Poller};

/// A one-line description of the host, for report headers.
pub fn host_summary() -> String {
    let i = info::collect();
    format!("{} {} ({}) — {}", i.os, i.kernel, i.arch, i.hostname)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_summary_is_readable() {
        let s = host_summary();
        assert!(s.contains(std::env::consts::ARCH));
        assert!(s.contains("—"));
    }
}
