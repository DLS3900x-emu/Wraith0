//! Terminal output: colours, tables and key/value lists.

use crate::scan::models::{Severity, Verdict};

/// ANSI styling that degrades to plain text when colour is off.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub color: bool,
}

impl Style {
    pub fn plain() -> Style {
        Style { color: false }
    }

    pub fn new(color: bool) -> Style {
        Style { color }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{}m{}\x1b[0m", code, s)
        } else {
            s.to_string()
        }
    }

    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }

    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }

    pub fn red(&self, s: &str) -> String {
        self.paint("31", s)
    }

    pub fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }

    pub fn yellow(&self, s: &str) -> String {
        self.paint("33", s)
    }

    pub fn blue(&self, s: &str) -> String {
        self.paint("34", s)
    }

    pub fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }

    /// A severity label such as `CRITICAL`, coloured by level.
    pub fn severity(&self, s: Severity) -> String {
        let label = s.as_str().to_ascii_uppercase();
        match s {
            Severity::Critical => self.paint("1;31", &label),
            Severity::High => self.red(&label),
            Severity::Medium => self.yellow(&label),
            Severity::Low => self.cyan(&label),
            Severity::Info => self.dim(&label),
        }
    }

    pub fn verdict(&self, v: Verdict) -> String {
        let label = v.as_str().to_ascii_uppercase();
        match v {
            Verdict::Malicious => self.paint("1;31", &label),
            Verdict::Suspicious => self.yellow(&label),
            Verdict::Clean => self.green(&label),
        }
    }
}

/// Width of a string in terminal cells: characters, ignoring ANSI escapes.
pub fn width(s: &str) -> usize {
    let mut w = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            w += 1;
        }
    }
    w
}

fn pad(s: &str, w: usize) -> String {
    let mut out = s.to_string();
    for _ in width(s)..w {
        out.push(' ');
    }
    out
}

/// A left-aligned table with a header and a rule under it.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| width(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max(width(cell));
        }
    }
    let mut out = String::new();
    let line = |cells: &[String]| -> String {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                s.push_str(c.trim_end());
            } else {
                s.push_str(&pad(c, widths[i]));
                s.push_str("  ");
            }
        }
        s
    };
    let head: Vec<String> = headers.iter().map(|h| h.to_string()).collect();
    out.push_str(&line(&head));
    out.push('\n');
    let rule: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push_str(&line(&rule));
    out.push('\n');
    for row in rows {
        out.push_str(&line(row));
        out.push('\n');
    }
    out
}

/// `key: value` lines with aligned keys.
pub fn key_values(pairs: &[(String, String)]) -> String {
    let w = pairs.iter().map(|(k, _)| width(k)).max().unwrap_or(0);
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(&format!("{}  {}\n", pad(k, w), v));
    }
    out
}

/// Cut a string to `max` characters, adding an ellipsis when it was cut.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    if max <= 1 {
        return "…".into();
    }
    let kept: String = s.chars().take(max - 1).collect();
    format!("{}…", kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_style_adds_nothing() {
        let s = Style::plain();
        assert_eq!(s.red("x"), "x");
        assert_eq!(s.severity(Severity::Critical), "CRITICAL");
        assert_eq!(s.verdict(Verdict::Clean), "CLEAN");
    }

    #[test]
    fn colour_wraps_and_width_ignores_it() {
        let s = Style::new(true);
        let painted = s.red("abc");
        assert!(painted.starts_with("\x1b[31m") && painted.ends_with("\x1b[0m"));
        assert_eq!(width(&painted), 3);
        assert_eq!(width("héllo"), 5);
    }

    #[test]
    fn table_aligns_columns() {
        let rows = vec![
            vec!["a".to_string(), "long value".to_string()],
            vec!["bbb".to_string(), "x".to_string()],
        ];
        let t = table(&["ID", "VALUE"], &rows);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[1].starts_with("---  ----------"));
        assert!(lines[2].starts_with("a    long value"));
        assert!(lines[3].starts_with("bbb  x"));
        // Every data row ends without trailing padding.
        assert!(lines.iter().all(|l| l == &l.trim_end()));
    }

    #[test]
    fn key_values_line_up() {
        let out = key_values(&[("a".into(), "1".into()), ("long".into(), "2".into())]);
        assert_eq!(out, "a     1\nlong  2\n");
    }

    #[test]
    fn clip_keeps_short_strings() {
        assert_eq!(clip("abc", 5), "abc");
        assert_eq!(clip("abcdef", 4), "abc…");
        assert_eq!(clip("abc", 1), "…");
    }
}
