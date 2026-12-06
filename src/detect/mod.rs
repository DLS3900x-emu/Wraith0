//! Behavioural detection: rules for running processes, beaconing analysis
//! and incident correlation.
//!
//! The flow is `observations → signals → incidents`:
//!
//! ```text
//! sys::process + sys::net + scan reports
//!        │
//!        ├─ rules::evaluate_host ──► Vec<Signal>
//!        └─ beacon::analyze ───────► Vec<Beacon>
//!                    │
//!                    └─ incident::correlate ──► Vec<Incident>
//! ```

pub mod beacon;
pub mod incident;
pub mod rules;

pub use beacon::{Beacon, ConnEvent};
pub use incident::Incident;
pub use rules::{Signal, evaluate_host};

use crate::core::json::Json;

/// A complete behavioural assessment of the host.
#[derive(Debug, Clone, Default)]
pub struct Assessment {
    pub signals: Vec<Signal>,
    pub beacons: Vec<Beacon>,
    pub incidents: Vec<Incident>,
}

impl Assessment {
    pub fn is_empty(&self) -> bool {
        self.signals.is_empty() && self.beacons.is_empty()
    }

    pub fn max_severity(&self) -> crate::scan::models::Severity {
        self.incidents
            .iter()
            .map(|i| i.severity)
            .max()
            .unwrap_or(crate::scan::models::Severity::Info)
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("signals", Json::Arr(self.signals.iter().map(|s| s.to_json()).collect())),
            ("beacons", Json::Arr(self.beacons.iter().map(|b| b.to_json()).collect())),
            ("incidents", Json::Arr(self.incidents.iter().map(|i| i.to_json()).collect())),
        ])
    }
}

/// Run the rules and correlation over a set of observations.
pub fn assess(
    processes: &[crate::sys::process::Process],
    connections: &[crate::sys::net::Connection],
    reports: &std::collections::HashMap<String, crate::scan::models::ScanReport>,
    intel: Option<&crate::intel::IntelDb>,
    history: &[ConnEvent],
) -> Assessment {
    let now = crate::core::time::now_unix();
    let signals = rules::evaluate_host(processes, connections, reports, intel, now);
    let beacons = beacon::analyze(history, 6);
    let incidents = incident::correlate(&signals);
    Assessment { signals, beacons, incidents }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::net::Connection;
    use crate::sys::process::Process;

    #[test]
    fn empty_assessment() {
        let a = assess(&[], &[], &Default::default(), None, &[]);
        assert!(a.is_empty());
        assert_eq!(a.max_severity(), crate::scan::models::Severity::Info);
        let j = a.to_json();
        assert_eq!(j.get_array("incidents").unwrap().len(), 0);
    }

    #[test]
    fn full_assessment() {
        let p = Process {
            pid: 5,
            ppid: 1,
            name: "bash".into(),
            exe: "/tmp/bash".into(),
            cmdline: vec!["bash".into(), "-i".into()],
            uid: 1000,
            start_time: 0,
        };
        let c = Connection {
            proto: crate::sys::net::Proto::Tcp,
            local_addr: "10.0.0.1".into(),
            local_port: 1234,
            remote_addr: "8.8.8.8".into(),
            remote_port: 443,
            state: "ESTABLISHED".into(),
            pid: Some(5),
            inode: 0,
        };
        let history: Vec<ConnEvent> = (0..30).map(|i| ConnEvent { time: i * 60, remote: "8.8.8.8:443".into(), bytes: 0 }).collect();
        let a = assess(&[p], &[c], &Default::default(), None, &history);
        assert!(!a.is_empty());
        assert!(a.signals.iter().any(|s| s.id == "PROC.REVERSE_SHELL"));
        assert_eq!(a.beacons.len(), 1);
        assert!(a.beacons[0].score >= 90);
        assert!(!a.incidents.is_empty());
        assert!(a.max_severity() >= crate::scan::models::Severity::High);
    }
}
