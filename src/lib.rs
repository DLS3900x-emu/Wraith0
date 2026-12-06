//! Wraith — a RAT-focused antivirus engine.
//!
//! The crate is split into a small number of layers:
//!
//! * [`core`]      — dependency-free building blocks (JSON, hashing, crypto, patterns, …)
//! * [`scan`]      — static analysis: format parsers, signatures, heuristics, config extraction
//! * [`sys`]       — operating system integration: processes, sockets, autostart, file watching
//! * [`detect`]    — behavioural rules, beaconing analysis and incident correlation
//! * [`realtime`]  — the real-time protection engine that ties sensors and responses together
//! * [`quarantine`]— the encrypted quarantine vault
//! * [`intel`]     — indicators of compromise and signature database management
//! * [`cli`]       — command line interface
//! * [`gui`]       — a software-rendered desktop GUI (no toolkit dependencies)
//!
//! Everything is implemented with the Rust standard library only.

pub mod core;
pub mod scan;
pub mod sys;
pub mod detect;
pub mod realtime;
pub mod quarantine;
pub mod intel;
pub mod cli;
pub mod gui;
pub mod selftest;

/// Product name shown in the UI and reports.
pub const PRODUCT: &str = "Wraith";
/// Product version (kept in sync with `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Short marketing-style tagline.
pub const TAGLINE: &str = "Remote Access Trojan hunter";
