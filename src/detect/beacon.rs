//! Beaconing analysis: finds command-and-control callbacks that repeat at a
//! regular interval, which is how most RATs keep in touch with their server.

use crate::sys::net::Connection;

/// One observed connection (or poll) to a remote endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnEvent {
    /// UNIX seconds.
    pub time: u64,
    /// `host:port`.
    pub remote: String,
    pub bytes: u64,
}

/// The result for one remote endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct Beacon {
    pub remote: String,
    pub count: usize,
    /// Median gap between connections in seconds.
    pub interval: f64,
    /// Relative deviation from the median, 0 (perfect) to 1.
    pub jitter: f64,
    /// 0 (random) to 1 (clockwork).
    pub regularity: f64,
    /// 0-100.
    pub score: u32,
    pub first_seen: u64,
    pub last_seen: u64,
    pub total_bytes: u64,
    pub verdict: &'static str,
}

impl Beacon {
    pub fn to_json(&self) -> crate::core::json::Json {
        use crate::core::json::Json;
        Json::obj(vec![
            ("remote", Json::str(self.remote.clone())),
            ("count", Json::from(self.count as u64)),
            ("interval", Json::from((self.interval * 10.0).round() / 10.0)),
            ("jitter", Json::from((self.jitter * 1000.0).round() / 1000.0)),
            ("regularity", Json::from((self.regularity * 1000.0).round() / 1000.0)),
            ("score", Json::from(self.score)),
            ("first_seen", Json::from(self.first_seen)),
            ("last_seen", Json::from(self.last_seen)),
            ("total_bytes", Json::from(self.total_bytes)),
            ("verdict", Json::str(self.verdict)),
        ])
    }
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

/// Group events by endpoint and score the periodicity of each group.
/// Endpoints with fewer than `min_count` events are ignored.
pub fn analyze(events: &[ConnEvent], min_count: usize) -> Vec<Beacon> {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<&str, Vec<&ConnEvent>> = BTreeMap::new();
    for e in events {
        groups.entry(e.remote.as_str()).or_default().push(e);
    }
    let mut out = Vec::new();
    for (remote, mut evs) in groups {
        if evs.len() < min_count.max(3) {
            continue;
        }
        evs.sort_by_key(|e| e.time);
        let gaps: Vec<f64> = evs.windows(2).map(|w| w[1].time.saturating_sub(w[0].time) as f64).collect();
        let mut g = gaps.clone();
        let m = median(&mut g);
        if !(0.5..=86_400.0).contains(&m) {
            continue;
        }
        let mut dev: Vec<f64> = gaps.iter().map(|x| (x - m).abs()).collect();
        let mad = median(&mut dev);
        let jitter = (mad / m).min(1.0);
        let in_band = gaps.iter().filter(|x| (**x - m).abs() <= m * 0.25).count() as f64 / gaps.len() as f64;
        let regularity = (0.5 * (1.0 - jitter) + 0.5 * in_band).clamp(0.0, 1.0);
        let count_factor = ((evs.len() as f64) / 20.0).sqrt().min(1.0);
        let speed_factor = if m <= 3600.0 { 1.0 } else { 0.75 };
        let score = (100.0 * regularity * count_factor * speed_factor).round().clamp(0.0, 100.0) as u32;
        let verdict = if score >= 70 {
            "beaconing"
        } else if score >= 45 {
            "suspected"
        } else {
            "irregular"
        };
        out.push(Beacon {
            remote: remote.to_string(),
            count: evs.len(),
            interval: m,
            jitter,
            regularity,
            score,
            first_seen: evs.first().map(|e| e.time).unwrap_or(0),
            last_seen: evs.last().map(|e| e.time).unwrap_or(0),
            total_bytes: evs.iter().map(|e| e.bytes).sum(),
            verdict,
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.remote.cmp(&b.remote)));
    out
}

/// Turn one snapshot of sockets into events (one per distinct remote
/// endpoint), which is what the real-time sensor feeds into [`analyze`].
pub fn from_connections(time: u64, conns: &[Connection]) -> Vec<ConnEvent> {
    let mut seen = std::collections::BTreeSet::new();
    for c in conns {
        if c.state != "ESTABLISHED" || c.remote_port == 0 {
            continue;
        }
        seen.insert(c.remote());
    }
    seen.into_iter().map(|remote| ConnEvent { time, remote, bytes: 0 }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::net::Proto;

    fn ev(remote: &str, times: &[u64]) -> Vec<ConnEvent> {
        times.iter().map(|t| ConnEvent { time: *t, remote: remote.into(), bytes: 100 }).collect()
    }

    #[test]
    fn perfect_beacon_scores_high() {
        let times: Vec<u64> = (0..30).map(|i| 1_000 + i * 60).collect();
        let b = analyze(&ev("c2.example.test:443", &times), 5);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].count, 30);
        assert_eq!(b[0].interval, 60.0);
        assert!(b[0].jitter < 0.01);
        assert!(b[0].regularity > 0.95);
        assert!(b[0].score >= 90, "score {}", b[0].score);
        assert_eq!(b[0].verdict, "beaconing");
        assert_eq!(b[0].first_seen, 1_000);
        assert_eq!(b[0].last_seen, 1_000 + 29 * 60);
        assert_eq!(b[0].total_bytes, 3_000);
        let j = b[0].to_json();
        assert_eq!(j.get_str("verdict"), Some("beaconing"));
    }

    #[test]
    fn jittered_beacon_still_stands_out() {
        // Cobalt Strike style: 60 s sleep with 20 % jitter.
        let mut times = vec![0u64];
        let mut t = 0u64;
        let offsets = [0i64, 9, -8, 5, -11, 7, -3, 12, -6, 2, -9, 6];
        for i in 0..24 {
            t = (t as i64 + 60 + offsets[i % offsets.len()]) as u64;
            times.push(t);
        }
        let b = analyze(&ev("1.2.3.4:8443", &times), 5);
        assert_eq!(b.len(), 1);
        assert!(b[0].jitter > 0.05 && b[0].jitter < 0.35, "jitter {}", b[0].jitter);
        assert!(b[0].score >= 45, "score {}", b[0].score);
    }

    #[test]
    fn random_traffic_is_not_a_beacon() {
        let times = [0u64, 13, 400, 401, 402, 900, 5000, 5001, 20_000, 20_005, 60_000, 60_001];
        let b = analyze(&ev("8.8.8.8:53", &times), 5);
        if let Some(b) = b.first() {
            assert!(b.score < 45, "score {}", b.score);
        }
    }

    #[test]
    fn short_and_long_series_are_filtered() {
        assert!(analyze(&ev("x:1", &[0, 60, 120]), 5).is_empty());
        assert!(analyze(&ev("x:1", &[0, 60, 120, 180, 240]), 8).is_empty());
        // Sub-second hammering is not a beacon.
        assert!(analyze(&ev("x:1", &[0, 0, 0, 0, 0, 0, 0]), 5).is_empty());
        // One connection a week is too slow to matter.
        assert!(analyze(&ev("x:1", &[0, 700_000, 1_400_000, 2_100_000, 2_800_000]), 5).is_empty());
        assert!(analyze(&[], 5).is_empty());
    }

    #[test]
    fn endpoints_are_ranked() {
        let mut all = ev("slow:1", &[0, 600, 1200, 1800, 2400, 3000]);
        let fast: Vec<u64> = (0..40).map(|i| i * 30).collect();
        all.extend(ev("fast:2", &fast));
        let b = analyze(&all, 5);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].remote, "fast:2");
        assert!(b[0].score >= b[1].score);
    }

    #[test]
    fn snapshots_become_events() {
        let conns = vec![
            Connection {
                proto: Proto::Tcp,
                local_addr: "10.0.0.1".into(),
                local_port: 1,
                remote_addr: "1.2.3.4".into(),
                remote_port: 443,
                state: "ESTABLISHED".into(),
                pid: Some(7),
                inode: 0,
            },
            Connection {
                proto: Proto::Tcp,
                local_addr: "10.0.0.1".into(),
                local_port: 2,
                remote_addr: "1.2.3.4".into(),
                remote_port: 443,
                state: "ESTABLISHED".into(),
                pid: Some(8),
                inode: 0,
            },
            Connection {
                proto: Proto::Tcp,
                local_addr: "0.0.0.0".into(),
                local_port: 22,
                remote_addr: "0.0.0.0".into(),
                remote_port: 0,
                state: "LISTEN".into(),
                pid: Some(1),
                inode: 0,
            },
        ];
        let evs = from_connections(100, &conns);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].remote, "1.2.3.4:443");
        assert_eq!(evs[0].time, 100);
    }
}
