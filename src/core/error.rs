//! A tiny error type used across the engine.

use std::fmt;

/// A plain string-backed error. Wraith never needs rich error taxonomies; the
/// message is what ends up in logs, reports and the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub msg: String,
}

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Error { msg: msg.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::new(e.to_string())
    }
}

impl From<String> for Error {
    fn from(e: String) -> Self {
        Error { msg: e }
    }
}

impl From<&str> for Error {
    fn from(e: &str) -> Self {
        Error::new(e)
    }
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Build an `Err` with a formatted message.
pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::new(msg))
}
