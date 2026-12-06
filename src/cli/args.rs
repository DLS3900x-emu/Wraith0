//! Command line parsing.
//!
//! The parser is deliberately small: long options (`--name`, `--name value`,
//! `--name=value`), clustered short flags (`-rq`), `--` to end option parsing
//! and positional words. Options that take a value are listed in
//! [`VALUE_OPTIONS`]; everything else is a flag.

use std::collections::BTreeMap;
use std::str::FromStr;

/// Options that consume the next word (or an `=value` suffix).
pub const VALUE_OPTIONS: &[&str] = &[
    "confidence",
    "data-dir",
    "days",
    "depth",
    "description",
    "dest",
    "duration",
    "exclude",
    "interval",
    "kind",
    "level",
    "limit",
    "max-size",
    "mode",
    "output",
    "passphrase",
    "source",
    "tag",
    "threads",
];

/// Options accepted by every command.
pub const GLOBAL_FLAGS: &[&str] = &["help", "json", "no-color", "quiet", "verbose"];
pub const GLOBAL_OPTIONS: &[&str] = &["data-dir"];

fn short_name(c: char) -> Option<&'static str> {
    Some(match c {
        'a' => "all",
        'h' => "help",
        'j' => "json",
        'k' => "keep",
        'n' => "no-color",
        'o' => "output",
        'q' => "quiet",
        'r' => "recursive",
        'v' => "verbose",
        'V' => "version",
        'y' => "yes",
        _ => return None,
    })
}

/// Parsed command line.
#[derive(Debug, Default, Clone)]
pub struct Args {
    pub positionals: Vec<String>,
    pub flags: BTreeMap<String, bool>,
    pub options: BTreeMap<String, Vec<String>>,
}

impl Args {
    pub fn parse<I: IntoIterator<Item = String>>(input: I) -> Result<Args, String> {
        let mut args = Args::default();
        let mut iter = input.into_iter();
        let mut options_done = false;
        while let Some(token) = iter.next() {
            if options_done {
                args.positionals.push(token);
                continue;
            }
            if token == "--" {
                options_done = true;
                continue;
            }
            if let Some(rest) = token.strip_prefix("--") {
                let (name, inline) = match rest.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (rest, None),
                };
                if name.is_empty() {
                    return Err("empty option name".into());
                }
                if VALUE_OPTIONS.contains(&name) {
                    let value = match inline {
                        Some(v) => v,
                        None => iter.next().ok_or_else(|| format!("option --{} needs a value", name))?,
                    };
                    args.options.entry(name.to_string()).or_default().push(value);
                } else {
                    if inline.is_some() {
                        return Err(format!("option --{} does not take a value", name));
                    }
                    args.flags.insert(name.to_string(), true);
                }
                continue;
            }
            // "-" alone and negative numbers are words, not options.
            let is_option = token.len() > 1 && token.starts_with('-') && !token[1..].starts_with(|c: char| c.is_ascii_digit());
            if is_option {
                let chars: Vec<char> = token[1..].chars().collect();
                for (i, &c) in chars.iter().enumerate() {
                    let name = short_name(c).ok_or_else(|| format!("unknown option -{}", c))?;
                    if VALUE_OPTIONS.contains(&name) {
                        // The rest of the cluster is the value, if there is
                        // any; otherwise the next word is.
                        let rest: String = chars[i + 1..].iter().collect();
                        let value = if rest.is_empty() {
                            iter.next().ok_or_else(|| format!("option -{} needs a value", c))?
                        } else {
                            rest
                        };
                        args.options.entry(name.to_string()).or_default().push(value);
                        break;
                    }
                    args.flags.insert(name.to_string(), true);
                }
                continue;
            }
            args.positionals.push(token);
        }
        Ok(args)
    }

    pub fn has(&self, name: &str) -> bool {
        self.flags.get(name).copied().unwrap_or(false)
    }

    /// The last value given for `name`.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.options.get(name).and_then(|v| v.last()).map(|s| s.as_str())
    }

    pub fn values(&self, name: &str) -> &[String] {
        self.options.get(name).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn value_or(&self, name: &str, default: &str) -> String {
        self.value(name).unwrap_or(default).to_string()
    }

    pub fn parse_value<T: FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        match self.value(name) {
            None => Ok(None),
            Some(v) => v.parse::<T>().map(Some).map_err(|_| format!("option --{}: '{}' is not a valid value", name, v)),
        }
    }

    /// The positional words without the command name.
    pub fn rest(&self) -> &[String] {
        if self.positionals.is_empty() {
            &[]
        } else {
            &self.positionals[1..]
        }
    }

    pub fn word(&self, index: usize) -> Option<&str> {
        self.positionals.get(index).map(|s| s.as_str())
    }

    /// The first `n` words after the command, or a usage error.
    pub fn require(&self, n: usize, what: &str) -> Result<&[String], String> {
        let rest = self.rest();
        if rest.len() < n {
            Err(format!("expected {}", what))
        } else {
            Ok(&rest[..n])
        }
    }

    /// The words after the command and its action, e.g. the id in
    /// `quarantine restore <id>`.
    pub fn tail(&self) -> &[String] {
        let rest = self.rest();
        if rest.is_empty() {
            &[]
        } else {
            &rest[1..]
        }
    }

    /// The first `n` words after the action, or a usage error.
    pub fn require_tail(&self, n: usize, what: &str) -> Result<&[String], String> {
        let tail = self.tail();
        if tail.len() < n {
            Err(format!("expected {}", what))
        } else {
            Ok(&tail[..n])
        }
    }

    /// Reject flags and options the command does not understand.
    pub fn reject_unknown(&self, flags: &[&str], options: &[&str]) -> Result<(), String> {
        for f in self.flags.keys() {
            if !GLOBAL_FLAGS.contains(&f.as_str()) && !flags.contains(&f.as_str()) {
                return Err(format!("unknown option --{}", f));
            }
        }
        for o in self.options.keys() {
            if !GLOBAL_OPTIONS.contains(&o.as_str()) && !options.contains(&o.as_str()) {
                return Err(format!("unknown option --{}", o));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Args {
        Args::parse(s.split_whitespace().map(|x| x.to_string())).unwrap()
    }

    #[test]
    fn words_flags_and_options() {
        let a = p("scan -r --json --threads 4 --depth=3 report.txt");
        assert_eq!(a.word(0), Some("scan"));
        assert_eq!(a.rest(), &["report.txt".to_string()]);
        assert!(a.has("recursive"));
        assert!(a.has("json"));
        assert_eq!(a.value("threads"), Some("4"));
        assert_eq!(a.parse_value::<usize>("depth").unwrap(), Some(3));
        assert_eq!(a.parse_value::<usize>("limit").unwrap(), None);
        assert!(p("scan --threads many").parse_value::<usize>("threads").is_err());
    }

    #[test]
    fn clusters_and_attached_values() {
        let a = p("-rqjo out.json x");
        assert!(a.has("recursive") && a.has("quiet") && a.has("json"));
        assert_eq!(a.value("output"), Some("out.json"));
        assert_eq!(a.positionals, vec!["x".to_string()]);
        let b = p("-o out.json -o other.json");
        assert_eq!(b.values("output"), &["out.json".to_string(), "other.json".to_string()]);
        assert_eq!(b.value("output"), Some("other.json"));
    }

    #[test]
    fn double_dash_ends_options() {
        let a = p("scan -- --json -x");
        assert!(!a.has("json"));
        assert_eq!(a.rest(), &["--json".to_string(), "-x".to_string()]);
    }

    #[test]
    fn errors_are_reported() {
        assert!(Args::parse(["--threads".to_string()]).is_err());
        assert!(Args::parse(["--json=1".to_string()]).is_err());
        assert!(Args::parse(["-z".to_string()]).is_err());
        assert!(Args::parse(["--".to_string(), "-z".to_string()]).is_ok());
    }

    #[test]
    fn a_lone_dash_and_numbers_are_words() {
        let a = p("hash - -5");
        assert_eq!(a.rest(), &["-".to_string(), "-5".to_string()]);
    }

    #[test]
    fn unknown_options_are_rejected_per_command() {
        let a = p("scan --threads 2 --frob");
        let e = a.reject_unknown(&["recursive"], &["threads"]).unwrap_err();
        assert!(e.contains("--frob"));
        let b = p("scan --threads 2 --recursive");
        assert!(b.reject_unknown(&["recursive", "frob"], &["threads"]).is_ok());
        assert!(b.reject_unknown(&["recursive"], &["threads", "data-dir"]).is_ok());
        assert!(b.reject_unknown(&["recursive", "frob"], &["threads", "data-dir"]).is_ok());
        assert!(b.reject_unknown(&["recursive"], &["threads"]).is_ok());
        assert!(b.reject_unknown(&[], &["threads"]).is_err());
    }

    #[test]
    fn require_checks_the_argument_count() {
        let a = p("restore abc");
        assert!(a.require(2, "an id and a destination").is_err());
        assert_eq!(a.require(1, "an id").unwrap()[0], "abc");
        let b = p("quarantine restore abc /tmp/x");
        assert_eq!(b.tail(), &["abc".to_string(), "/tmp/x".to_string()]);
        assert!(b.require_tail(3, "three things").is_err());
        let c = p("quarantine");
        assert!(c.tail().is_empty());
    }
}
