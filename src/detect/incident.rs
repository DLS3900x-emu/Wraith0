//! Correlating signals into incidents.

use crate::core::json::Json;
use crate::core::{rng, text, time};
use crate::detect::rules::Signal;
use crate::scan::models::Severity;

/// A group of signals that belong together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub score: u32,
    /// 0-100.
    pub confidence: u8,
    pub summary: String,
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub signals: Vec<Signal>,
    pub mitre: Vec<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub recommendations: Vec<String>,
}

impl Incident {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::str(self.id.clone())),
            ("title", Json::str(self.title.clone())),
            ("severity", Json::str(self.severity.as_str())),
            ("score", Json::from(self.score)),
            ("confidence", Json::from(self.confidence as u64)),
            ("summary", Json::str(self.summary.clone())),
            ("pid", self.pid.map(Json::from).unwrap_or(Json::Null)),
            ("process", self.process.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("signals", Json::Arr(self.signals.iter().map(|s| s.to_json()).collect())),
            ("mitre", Json::from(self.mitre.clone())),
            ("first_seen", Json::from(self.first_seen)),
            ("last_seen", Json::from(self.last_seen)),
            ("recommendations", Json::from(self.recommendations.clone())),
        ])
    }
}

fn severity_for(score: u32) -> Severity {
    if score >= 100 {
        Severity::Critical
    } else if score >= 60 {
        Severity::High
    } else if score >= 35 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn recommendations_for(ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if ids.iter().any(|i| i == "PROC.MALICIOUS_FILE" || i == "PROC.SUSPICIOUS_FILE") {
        out.push("Quarantine the executable and terminate the process.".to_string());
    }
    if ids.iter().any(|i| i == "PROC.REVERSE_SHELL" || i == "PROC.WEBSHELL" || i == "PROC.DOWNLOAD_EXEC") {
        out.push("Terminate the process and block the remote address at the firewall.".to_string());
    }
    if ids.iter().any(|i| i == "PROC.INTEL_MATCH") {
        out.push("Block the matched indicator and hunt for other hosts that contacted it.".to_string());
    }
    if ids.iter().any(|i| i == "PROC.MASQUERADE" || i == "PROC.NAME_MISMATCH" || i == "PROC.DELETED_BINARY") {
        out.push("Inspect the binary origin; a legitimate update may have been replaced.".to_string());
    }
    out.push("Run a full system scan and review start-up entries for persistence.".to_string());
    out
}

fn build(title: String, pid: Option<u32>, process: Option<String>, signals: Vec<Signal>) -> Incident {
    let mut scores: Vec<u32> = signals.iter().map(|s| s.score).collect();
    scores.sort_unstable_by(|a, b| b.cmp(a));
    // The strongest signal counts fully, each further one adds less.
    let mut total = 0.0f64;
    let mut w = 1.0;
    for s in &scores {
        total += *s as f64 * w;
        w *= 0.6;
    }
    let score = total.round().min(300.0) as u32;
    let top = scores.first().copied().unwrap_or(0);
    let confidence = (40 + 10 * signals.len() as u32 + top / 5).min(100) as u8;
    let mut mitre: Vec<String> = Vec::new();
    for s in &signals {
        for m in &s.mitre {
            if !mitre.contains(m) {
                mitre.push(m.clone());
            }
        }
    }
    let ids: Vec<String> = signals.iter().map(|s| s.id.clone()).collect();
    let first_seen = signals.iter().map(|s| s.time).min().unwrap_or(0);
    let last_seen = signals.iter().map(|s| s.time).max().unwrap_or(0);
    let summary = signals
        .iter()
        .take(4)
        .map(|s| format!("{}: {}", s.title, text::truncate(&s.detail, 120)))
        .collect::<Vec<_>>()
        .join("; ");
    Incident {
        id: rng::hex_id(6),
        title,
        severity: severity_for(score),
        score,
        confidence,
        summary,
        pid,
        process,
        signals,
        mitre,
        first_seen,
        last_seen,
        recommendations: recommendations_for(&ids),
    }
}

/// Group signals by process. Signals without a pid become one host incident
/// when they are not purely informational.
pub fn correlate(signals: &[Signal]) -> Vec<Incident> {
    use std::collections::BTreeMap;
    let mut by_pid: BTreeMap<u32, Vec<Signal>> = BTreeMap::new();
    let mut host: Vec<Signal> = Vec::new();
    for s in signals {
        // Listening on a port is normal for servers.
        if s.id == "PROC.LISTENING_PORT" && s.score <= 10 {
            continue;
        }
        match s.pid {
            Some(pid) => by_pid.entry(pid).or_default().push(s.clone()),
            None => host.push(s.clone()),
        }
    }
    let mut out = Vec::new();
    for (pid, sigs) in by_pid {
        let top = sigs.iter().max_by_key(|s| s.score).unwrap();
        let title = match top.id.as_str() {
            "PROC.MALICIOUS_FILE" => format!("Malicious process: {} (pid {})", top.process, pid),
            "PROC.REVERSE_SHELL" | "PROC.WEBSHELL" => format!("Remote shell: {} (pid {})", top.process, pid),
            "PROC.INTEL_MATCH" => format!("Contact with known malicious infrastructure: {} (pid {})", top.process, pid),
            _ => format!("Suspicious process: {} (pid {})", top.process, pid),
        };
        out.push(build(title, Some(pid), Some(top.process.clone()), sigs));
    }
    if !host.is_empty() {
        let top = host.iter().max_by_key(|s| s.score).unwrap().clone();
        out.push(build(format!("Host activity: {}", top.title), None, None, host));
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.title.cmp(&b.title)));
    out
}

/// Signals in chronological order.
pub fn timeline(signals: &[Signal]) -> Vec<Signal> {
    let mut v = signals.to_vec();
    v.sort_by_key(|s| (s.time, s.pid.unwrap_or(0)));
    v
}

/// Build incidents from a fresh set of signals.
pub fn correlate_now(signals: &[Signal]) -> Vec<Incident> {
    let _ = time::now_unix();
    correlate(signals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(id: &str, score: u32, pid: Option<u32>, process: &str, t: u64) -> Signal {
        Signal {
            id: id.into(),
            title: id.into(),
            detail: format!("{} detail", id),
            severity: Severity::from_score(score),
            score,
            mitre: vec!["T1059".into()],
            pid,
            process: process.into(),
            path: format!("/tmp/{}", process),
            time: t,
        }
    }

    #[test]
    fn groups_by_process_and_scores() {
        let signals = vec![
            sig("PROC.MALICIOUS_FILE", 100, Some(10), "njrat", 100),
            sig("PROC.EXTERNAL_CONNECTIONS", 30, Some(10), "njrat", 110),
            sig("PROC.REVERSE_SHELL", 80, Some(20), "bash", 105),
            sig("PROC.LISTENING_PORT", 10, Some(30), "nginx", 106),
        ];
        let inc = correlate(&signals);
        assert_eq!(inc.len(), 2, "the informational listener is dropped");
        assert_eq!(inc[0].pid, Some(10));
        // 100 + 30 * 0.6 = 118
        assert_eq!(inc[0].score, 118);
        assert_eq!(inc[0].severity, Severity::Critical);
        assert!(inc[0].title.contains("njrat"));
        assert!(inc[0].confidence >= 80);
        assert_eq!(inc[0].first_seen, 100);
        assert_eq!(inc[0].last_seen, 110);
        assert!(inc[0].recommendations[0].contains("Quarantine"));
        assert_eq!(inc[0].mitre, vec!["T1059"]);
        assert_eq!(inc[1].pid, Some(20));
        assert!(inc[1].title.contains("Remote shell"));
        let j = inc[0].to_json();
        assert_eq!(j.get_str("severity"), Some("critical"));
        assert_eq!(j.get_array("signals").unwrap().len(), 2);
    }

    #[test]
    fn host_signals_are_grouped() {
        let signals = vec![sig("HOST.SOMETHING", 50, None, "", 1), sig("HOST.OTHER", 20, None, "", 2)];
        let inc = correlate(&signals);
        assert_eq!(inc.len(), 1);
        assert!(inc[0].pid.is_none());
        assert!(inc[0].title.starts_with("Host activity"));
        assert_eq!(inc[0].score, 62);
        assert!(correlate(&[]).is_empty());
    }

    #[test]
    fn timeline_is_sorted() {
        let signals = vec![sig("B", 10, Some(2), "b", 30), sig("A", 10, Some(1), "a", 10), sig("C", 10, Some(1), "a", 20)];
        let t = timeline(&signals);
        assert_eq!(t.iter().map(|s| s.time).collect::<Vec<_>>(), vec![10, 20, 30]);
        assert!(!correlate_now(&signals).is_empty());
    }

    #[test]
    fn ids_are_unique() {
        let signals = vec![sig("PROC.MALICIOUS_FILE", 100, Some(1), "a", 1), sig("PROC.MALICIOUS_FILE", 100, Some(2), "b", 1)];
        let inc = correlate(&signals);
        assert_ne!(inc[0].id, inc[1].id);
        assert_eq!(inc[0].id.len(), 12);
    }
}
