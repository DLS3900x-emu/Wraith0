//! Time helpers: UNIX timestamps, civil calendar conversion and formatting.
//!
//! All timestamps used by Wraith are UTC UNIX seconds. The GUI renders local
//! time by adding the offset reported by the operating system where it can.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the UNIX epoch.
pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Milliseconds since the UNIX epoch.
pub fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Microseconds since the UNIX epoch (used for unique identifiers).
pub fn now_unix_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0)
}

/// Broken-down civil time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 0 = Sunday … 6 = Saturday
    pub weekday: u32,
}

/// Convert a UNIX timestamp to civil (UTC) time using Howard Hinnant's
/// `civil_from_days` algorithm.
pub fn civil_from_unix(ts: u64) -> Civil {
    let secs = ts as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let weekday = (days + 4).rem_euclid(7);
    Civil {
        year: year as i32,
        month: m as u32,
        day: d as u32,
        hour: (rem / 3600) as u32,
        minute: ((rem % 3600) / 60) as u32,
        second: (rem % 60) as u32,
        weekday: weekday as u32,
    }
}

/// Convert civil time back to a UNIX timestamp (inverse of [`civil_from_unix`]).
pub fn unix_from_civil(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u64 {
    let y = if month <= 2 { year as i64 - 1 } else { year as i64 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let d = day as i64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64).max(0) as u64
}

/// `YYYY-MM-DD HH:MM:SS`
pub fn format_unix(ts: u64) -> String {
    let c = civil_from_unix(ts);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    )
}

/// `YYYY-MM-DD`
pub fn format_date(ts: u64) -> String {
    let c = civil_from_unix(ts);
    format!("{:04}-{:02}-{:02}", c.year, c.month, c.day)
}

/// `HH:MM:SS`
pub fn format_time(ts: u64) -> String {
    let c = civil_from_unix(ts);
    format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second)
}

/// "just now", "4m ago", "3h ago", "2d ago"
pub fn format_relative(ts: u64) -> String {
    let now = now_unix();
    if ts > now {
        return "in the future".into();
    }
    let d = now - ts;
    if d < 5 {
        "just now".into()
    } else if d < 60 {
        format!("{}s ago", d)
    } else if d < 3600 {
        format!("{}m ago", d / 60)
    } else if d < 86_400 {
        format!("{}h ago", d / 3600)
    } else if d < 86_400 * 30 {
        format!("{}d ago", d / 86_400)
    } else {
        format_date(ts)
    }
}

/// Compact duration: `850ms`, `3.4s`, `2m 05s`, `1h 12m`
pub fn format_duration(ms: u64) -> String {
    if ms < 1000 {
        format!("{}ms", ms)
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else if ms < 3_600_000 {
        format!("{}m {:02}s", ms / 60_000, (ms % 60_000) / 1000)
    } else {
        format!("{}h {:02}m", ms / 3_600_000, (ms % 3_600_000) / 60_000)
    }
}

/// Up-time style duration without seconds for long spans.
pub fn format_uptime(secs: u64) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{}d {}h", d, h)
    } else if h > 0 {
        format!("{}h {}m", h, m)
    } else {
        format!("{}m", m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(format_unix(0), "1970-01-01 00:00:00");
        assert_eq!(format_unix(1_000_000_000), "2001-09-09 01:46:40");
        assert_eq!(format_unix(1_767_225_600), "2026-01-01 00:00:00");
        let c = civil_from_unix(1_767_225_600);
        assert_eq!((c.year, c.month, c.day, c.weekday), (2026, 1, 1, 4)); // a Thursday
        assert_eq!(format_unix(1_234_567_890), "2009-02-13 23:31:30");
    }

    #[test]
    fn civil_roundtrip() {
        for ts in [0u64, 1, 86_399, 86_400, 951_782_400, 1_700_000_000, 2_000_000_000, 4_102_444_800] {
            let c = civil_from_unix(ts);
            assert_eq!(unix_from_civil(c.year, c.month, c.day, c.hour, c.minute, c.second), ts);
        }
    }

    #[test]
    fn durations() {
        assert_eq!(format_duration(850), "850ms");
        assert_eq!(format_duration(3400), "3.4s");
        assert_eq!(format_duration(125_000), "2m 05s");
        assert_eq!(format_duration(4_320_000), "1h 12m");
        assert_eq!(format_uptime(90), "1m");
        assert_eq!(format_uptime(3_661), "1h 1m");
        assert_eq!(format_uptime(90_000), "1d 1h");
    }

    #[test]
    fn relative() {
        let now = now_unix();
        assert_eq!(format_relative(now), "just now");
        assert_eq!(format_relative(now - 30), "30s ago");
        assert_eq!(format_relative(now - 600), "10m ago");
        assert_eq!(format_relative(now - 7200), "2h ago");
        assert_eq!(format_relative(now - 3 * 86_400), "3d ago");
    }
}
