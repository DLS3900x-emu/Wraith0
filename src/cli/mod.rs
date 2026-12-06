//! Command line interface.
//!
//! [`run`] is the entry point used by both binaries. Every command returns an
//! exit code; see [`EXIT_OK`] and friends.

pub mod args;
pub mod fmt;
mod inspect;
mod manage;
mod monitor;
mod scan;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::core::config::Config;
use crate::core::json::Json;
use crate::core::{log, platform};
use crate::intel::{Allowlist, IntelDb};
use crate::quarantine::Vault;
use crate::scan::engine::{Engine, ScanOptions};
use args::Args;
use fmt::Style;

/// Nothing was found.
pub const EXIT_OK: i32 = 0;
/// At least one malicious object.
pub const EXIT_MALICIOUS: i32 = 1;
/// Suspicious objects only.
pub const EXIT_SUSPICIOUS: i32 = 2;
/// The command could not run.
pub const EXIT_ERROR: i32 = 3;
/// The self-test found a mismatch.
pub const EXIT_FAILED: i32 = 4;
/// The command line was wrong.
pub const EXIT_USAGE: i32 = 64;

/// Why a command gave up.
#[derive(Debug)]
pub enum Fail {
    /// The user has to fix the command line.
    Usage(String),
    /// Something went wrong at run time.
    Error(String),
}

impl Fail {
    pub fn error(msg: impl Into<String>) -> Fail {
        Fail::Error(msg.into())
    }

    pub fn usage(msg: impl Into<String>) -> Fail {
        Fail::Usage(msg.into())
    }
}

impl From<String> for Fail {
    fn from(s: String) -> Fail {
        Fail::Error(s)
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Fail {
        Fail::Error(e.to_string())
    }
}

pub type CmdResult = Result<i32, Fail>;

/// Where Wraith keeps its files. The layout mirrors
/// [`crate::core::platform`], so a custom directory is a complete,
/// self-contained installation.
#[derive(Debug, Clone)]
pub struct Context {
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub vault_dir: PathBuf,
    pub log_path: PathBuf,
    pub intel_path: PathBuf,
    pub rules_path: PathBuf,
    pub allowlist_path: PathBuf,
}

impl Context {
    pub fn from_data_dir(dir: &Path) -> Context {
        Context {
            data_dir: dir.to_path_buf(),
            config_path: dir.join("config.json"),
            vault_dir: dir.join("quarantine"),
            log_path: dir.join("wraith.log"),
            intel_path: dir.join("intel.json"),
            rules_path: dir.join("signatures.custom.json"),
            allowlist_path: dir.join("allowlist.json"),
        }
    }

    pub fn default() -> Context {
        Context::from_data_dir(&platform::data_dir())
    }

    /// The configuration, or the defaults when there is none.
    pub fn load_config(&self) -> (Config, Option<String>) {
        if !self.config_path.exists() {
            return (Config::default(), None);
        }
        match Config::load_from(&self.config_path) {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(format!("{}: {} (using defaults)", self.config_path.display(), e))),
        }
    }

    pub fn save_config(&self, cfg: &Config) -> Result<(), String> {
        cfg.save_to(&self.config_path)
    }

    /// A scanning engine with the user's signature rules and the limits from
    /// the configuration.
    pub fn engine(&self, cfg: &Config) -> Engine {
        Engine::with_db_file(&self.rules_path).with_options(ScanOptions {
            max_file_size: cfg.max_file_size(),
            scan_archives: cfg.scan_archives,
            ..ScanOptions::default()
        })
    }

    pub fn vault(&self, passphrase: Option<&str>) -> Result<Vault, String> {
        let dir = &self.vault_dir;
        match passphrase {
            Some(p) => Vault::open_with_passphrase(dir, p).map_err(|e| format!("cannot open the vault: {}", e)),
            None => Vault::open(dir).map_err(|e| format!("cannot open the vault: {}", e)),
        }
    }

    pub fn intel(&self) -> IntelDb {
        IntelDb::load(&self.intel_path)
    }

    pub fn allowlist(&self) -> Allowlist {
        Allowlist::load(&self.allowlist_path)
    }
}

/// One invocation: where files live and where output goes.
pub struct Cli<'a> {
    pub ctx: Context,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    pub style: Style,
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
    /// Whether a long scan may draw progress on standard error.
    pub progress: bool,
}

impl<'a> Cli<'a> {
    pub fn new(ctx: Context, out: &'a mut dyn Write, err: &'a mut dyn Write) -> Cli<'a> {
        Cli { ctx, out, err, style: Style::plain(), json: false, quiet: false, verbose: false, progress: false }
    }

    pub fn say(&mut self, line: &str) {
        let _ = writeln!(self.out, "{}", line);
    }

    pub fn warn(&mut self, line: &str) {
        let _ = writeln!(self.err, "{} {}", self.style.yellow("warning:"), line);
    }

    pub fn fail(&mut self, line: &str) {
        let _ = writeln!(self.err, "{} {}", self.style.red("error:"), line);
    }

    pub fn emit_json(&mut self, j: &Json) {
        let _ = writeln!(self.out, "{}", j.to_string_pretty());
    }

    /// The configuration, reporting a broken file once.
    pub fn config(&mut self) -> Config {
        let (cfg, warning) = self.ctx.load_config();
        if let Some(w) = warning {
            self.warn(&w);
        }
        cfg
    }

    /// Run the command named by the first word.
    pub fn dispatch(&mut self, args: &Args) -> i32 {
        self.json |= args.has("json");
        self.quiet |= args.has("quiet");
        self.verbose |= args.has("verbose");
        if args.has("version") {
            self.say(&format!("{} {}", crate::PRODUCT, crate::VERSION));
            return EXIT_OK;
        }
        let name = match args.word(0) {
            Some(n) => n,
            None => {
                let _ = write!(self.err, "{}", usage());
                return EXIT_USAGE;
            }
        };
        if args.has("version") || name == "version" {
            self.say(&format!("{} {}", crate::PRODUCT, crate::VERSION));
            return EXIT_OK;
        }
        if name == "help" || (args.has("help") && args.rest().is_empty()) {
            let topic = if name == "help" { args.word(1) } else { Some(name) };
            match topic {
                Some(t) => match command_help(t) {
                    Some(text) => {
                        let _ = write!(self.out, "{}", text);
                        EXIT_OK
                    }
                    None => {
                        let _ = write!(self.err, "{}", usage());
                        EXIT_USAGE
                    }
                },
                None => {
                    let _ = write!(self.out, "{}", usage());
                    EXIT_OK
                }
            }
        } else if args.has("help") {
            match command_help(name) {
                Some(text) => {
                    let _ = write!(self.out, "{}", text);
                }
                None => {
                    let _ = write!(self.err, "{}", usage());
                }
            }
            EXIT_OK
        } else {
            let result = match name {
                "scan" => scan::run(self, args),
                "protect" | "monitor" => monitor::run(self, args),
                "quarantine" | "vault" => manage::quarantine(self, args),
                "intel" => manage::intel(self, args),
                "allow" | "allowlist" => manage::allow(self, args),
                "signatures" | "rules" => manage::signatures(self, args),
                "update" => manage::update(self, args),
                "config" => manage::config(self, args),
                "info" => inspect::info(self, args),
                "processes" | "ps" => inspect::processes(self, args),
                "connections" | "net" => inspect::connections(self, args),
                "autostart" => inspect::autostart(self, args),
                "selftest" => inspect::selftest(self, args),
                "log" => inspect::log(self, args),
                "hash" => inspect::hash(self, args),
                other => {
                    let _ = writeln!(self.err, "{} unknown command '{}'", self.style.red("error:"), other);
                    let _ = write!(self.err, "{}", usage());
                    return EXIT_USAGE;
                }
            };
            match result {
                Ok(code) => code,
                Err(Fail::Usage(msg)) => {
                    let _ = writeln!(self.err, "{} {}", self.style.red("usage:"), msg);
                    let _ = writeln!(self.err, "Try 'wraith help {}'.", name);
                    EXIT_USAGE
                }
                Err(Fail::Error(msg)) => {
                    self.fail(&msg);
                    EXIT_ERROR
                }
            }
        }
    }
}

/// Parse `argv` (without the program name) and run the command.
pub fn run(argv: &[String]) -> i32 {
    let args = match Args::parse(argv.iter().cloned()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("usage: {}", e);
            eprint!("{}", usage());
            return EXIT_USAGE;
        }
    };
    let data_dir = args.value("data-dir").map(PathBuf::from).unwrap_or_else(platform::data_dir);
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let color = !args.has("no-color")
        && std::env::var_os("NO_COLOR").is_none()
        && stdout.is_terminal()
        && std::env::var_os("TERM").map_or(true, |t| t != "dumb");
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let mut cli = Cli::new(Context::from_data_dir(&data_dir), &mut out, &mut err);
    cli.style = Style::new(color);
    cli.json = args.has("json");
    cli.quiet = args.has("quiet");
    cli.verbose = args.has("verbose");
    cli.progress = !cli.quiet && !cli.json && stderr.is_terminal();

    // The command prints its own results; the log goes to the file only.
    log::set_quiet(true);
    log::set_file(&cli.ctx.log_path);
    let (cfg, _) = cli.ctx.load_config();
    cfg.apply_log_level();
    if cli.verbose {
        log::set_level(log::Level::Debug);
    }
    cli.dispatch(&args)
}

pub fn usage() -> String {
    format!(
        "\
{PRODUCT} {VERSION} — {TAGLINE}

USAGE
    wraith <command> [options]

COMMANDS
    scan <path>...          Scan files and directories
    protect                 Run real-time protection (alias: monitor)
    quarantine <action>     Manage the encrypted quarantine vault
    intel <action>          Manage indicators of compromise
    allow <action>          Manage the allow-list
    signatures <action>     Manage signature rules (alias: rules)
    update <file>           Import a signature update file
    config <action>         Show and change settings
    info                    Host, engine and path information
    processes               List running processes and their risk signals
    connections             List network connections
    autostart               List start-up entries
    selftest                Generate test samples and verify the engine
    log                     Show the log file
    hash <file>...          Print file digests
    help [command]          Show help for a command
    version                 Print the version

GLOBAL OPTIONS
    -j, --json              Machine-readable output
    -q, --quiet             Only print results
    -v, --verbose           More detail
        --no-color          Disable colours
        --data-dir <dir>    Use <dir> instead of the default data directory
    -h, --help              Show help

EXIT CODES
    0  nothing found         1  malicious          2  suspicious only
    3  error                 4  self-test failed   64 usage error

Run 'wraith help <command>' for details.
",
        PRODUCT = crate::PRODUCT,
        VERSION = crate::VERSION,
        TAGLINE = crate::TAGLINE
    )
}

/// Help for one command, or `None` when there is no such command.
pub fn command_help(name: &str) -> Option<&'static str> {
    Some(match name {
        "scan" => {
            "\
USAGE
    wraith scan <path>... [options]

Scan files and directories. Directories are walked recursively.

OPTIONS
    -r, --recursive         Walk directories (default; --no-recursive disables)
        --quarantine        Move malicious files into the quarantine vault
        --harvest           Add indicators from malicious files to the intel database
    -a, --all               Also list clean files
        --summary-only      Print only the summary line
        --no-archives       Do not look inside archives
        --no-heuristics     Signatures and hashes only
        --follow-symlinks   Follow symbolic links while walking
        --threads <n>       Worker threads (default: from the configuration)
        --depth <n>         How deep nested archives are followed
        --max-size <mb>     Skip files larger than this
        --exclude <path>    Skip this path (may be repeated)
        --output <file>     Write the full JSON report to a file

EXIT CODES
    0 clean, 1 malicious found, 2 suspicious found, 3 error
"
        }
        "protect" | "monitor" => {
            "\
USAGE
    wraith protect [options]

Run real-time protection: file system, process, network and start-up
sensors. Events are printed as they happen.

OPTIONS
        --mode <mode>       monitor, quarantine or aggressive
        --duration <secs>   Stop after this many seconds
        --interval <secs>   How often events are printed (default 1)
        --forever           Ignore standard input and run until killed

Without --duration or --forever, protection stops when 'q' is typed or
standard input reaches its end. Ctrl-C always stops it.

PROTECTION MODES
    monitor      Alert only
    quarantine   Alert and move malicious files into the vault
    aggressive   Quarantine, terminate the processes involved and block
                 the addresses they talked to
"
        }
        "quarantine" | "vault" => {
            "\
USAGE
    wraith quarantine <action> [options]

ACTIONS
    list                    List quarantined files
    restore <id> [dest]     Put a file back (default: its original path)
    remove <id>             Delete one entry
    clear                   Delete every entry (needs --yes)
    verify                  Check that every object still decrypts

OPTIONS
        --passphrase <text> Unlock the vault with a passphrase
"
        }
        "intel" => {
            "\
USAGE
    wraith intel <action> [options]

ACTIONS
    list                    List indicators
    add <kind> <value>      Add an indicator
    remove <value>          Remove every indicator with this value
    import <file>           Merge indicators from a JSON file
    export [file]           Write the database as JSON (--csv for CSV)
    search <term>           Find indicators by value, tag or description
    prune                   Drop indicators older than --days (default 365)
    stats                   Counts per kind

OPTIONS
        --kind <kind>       ip, domain, url, hash, mutex, file, registry, port, email
        --confidence <n>    0-100 (default 80)
        --source <text>     Where the indicator came from (default: manual)
        --description <text>
        --tag <text>        May be repeated
        --limit <n>         Maximum rows to list (default 50)
        --days <n>
        --csv
"
        }
        "allow" | "allowlist" => {
            "\
USAGE
    wraith allow <action> [options]

ACTIONS
    list                    Show the allow-list
    add-hash <sha256>       Never report a file with this hash
    add-path <path>         Never report files under this path
    remove <value>          Remove a hash or a path
"
        }
        "signatures" | "rules" => {
            "\
USAGE
    wraith signatures <action> [options]

ACTIONS
    list                    List rules (--custom for user rules only)
    stats                   Counts of rules, strings and hashes
    import <file>           Add or replace rules from a JSON file
    export [file]           Write the user database as JSON
    enable <id>             Enable a rule
    disable <id>            Disable a rule
    remove <id>             Remove a user rule

OPTIONS
        --limit <n>         Maximum rows to list (default 100)
"
        }
        "update" => {
            "\
USAGE
    wraith update <file>

Import a signature update (a JSON document with rules, hashes and
disabled ids) into the user signature database.
"
        }
        "config" => {
            "\
USAGE
    wraith config <action> [options]

ACTIONS
    show                    Print every setting
    get <key>               Print one setting
    set <key> <value>       Change a setting (lists are comma-separated)
    path                    Print the configuration file path
    reset                   Restore the defaults (needs --yes)

SETTINGS
    realtime_enabled, protection_mode, sensor_fs, sensor_process,
    sensor_network, sensor_persistence, sensor_memory, watch_paths,
    exclusions, excluded_extensions, scan_archives, max_file_size_mb,
    scan_threads, heuristics_level, kill_on_detect,
    block_network_on_detect, auto_remediate_persistence, log_level,
    start_minimized, minimize_to_tray, notifications, ui_scale,
    theme_accent, scan_follow_symlinks
"
        }
        "info" => {
            "\
USAGE
    wraith info

Print the version, the host, the signature database, the protection
settings and the paths Wraith uses.
"
        }
        "processes" | "ps" => {
            "\
USAGE
    wraith processes [options]

List running processes with the risk signals the behavioural rules
raise for them.

OPTIONS
    -a, --all               Include processes without signals
        --scan              Also scan each executable and show its verdict
"
        }
        "connections" | "net" => {
            "\
USAGE
    wraith connections [options]

List network connections.

OPTIONS
    -a, --all               Include loopback and local connections
"
        }
        "autostart" => {
            "\
USAGE
    wraith autostart [options]

List start-up entries (services, scheduled jobs, registry Run keys,
shell profiles and similar).

OPTIONS
    -a, --all               Include entries that look normal
"
        }
        "selftest" => {
            "\
USAGE
    wraith selftest [dir] [options]

Generate the built-in test samples in <dir> (a temporary directory by
default), scan them and compare every verdict with what is expected.

OPTIONS
    -k, --keep              Keep the generated files

EXIT CODES
    0 every verdict matched, 4 a mismatch, 3 error
"
        }
        "log" => {
            "\
USAGE
    wraith log [options]

Show the end of the log file.

OPTIONS
        --limit <n>         Number of lines (default 50)
        --level <level>     error, warn, info, debug or trace
"
        }
        "hash" => {
            "\
USAGE
    wraith hash <file>...

Print the MD5, SHA-1 and SHA-256 digests of each file.
"
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wraith-cli-{}-{}", tag, crate::core::rng::hex_id(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_args(ctx: Context, argv: &[&str]) -> (i32, String, String) {
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let code = {
            let mut cli = Cli::new(ctx, &mut out, &mut err);
            let args = Args::parse(argv.iter().map(|s| s.to_string())).unwrap();
            cli.dispatch(&args)
        };
        (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
    }

    #[test]
    fn context_mirrors_the_platform_layout() {
        let c = Context::from_data_dir(Path::new("/data"));
        assert_eq!(c.config_path, PathBuf::from("/data/config.json"));
        assert_eq!(c.vault_dir, PathBuf::from("/data/quarantine"));
        assert_eq!(c.intel_path, PathBuf::from("/data/intel.json"));
        assert_eq!(c.rules_path, PathBuf::from("/data/signatures.custom.json"));
        assert_eq!(c.allowlist_path, PathBuf::from("/data/allowlist.json"));
        assert_eq!(c.log_path, PathBuf::from("/data/wraith.log"));
    }

    #[test]
    fn no_command_prints_usage() {
        let dir = temp("usage");
        let (code, out, err) = run_args(Context::from_data_dir(&dir), &[]);
        assert_eq!(code, EXIT_USAGE);
        assert!(out.is_empty());
        assert!(err.contains("USAGE"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_command_is_a_usage_error() {
        let dir = temp("unknown");
        let (code, _, err) = run_args(Context::from_data_dir(&dir), &["frobnicate"]);
        assert_eq!(code, EXIT_USAGE);
        assert!(err.contains("unknown command 'frobnicate'"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn help_lists_every_command() {
        let dir = temp("help");
        let (code, out, _) = run_args(Context::from_data_dir(&dir), &["help"]);
        assert_eq!(code, EXIT_OK);
        for cmd in ["scan", "protect", "quarantine", "intel", "allow", "signatures", "update", "config", "info", "processes", "connections", "autostart", "selftest", "log", "hash"] {
            assert!(out.contains(cmd), "missing {}", cmd);
            assert!(command_help(cmd).is_some(), "no help for {}", cmd);
        }
        let (code, out, _) = run_args(Context::from_data_dir(&dir), &["scan", "--help"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("--quarantine"));
        let (code, _, err) = run_args(Context::from_data_dir(&dir), &["help", "nope"]);
        assert_eq!(code, EXIT_USAGE);
        assert!(err.contains("USAGE"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_is_printed() {
        let dir = temp("version");
        let (code, out, _) = run_args(Context::from_data_dir(&dir), &["version"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains(crate::VERSION));
        let (code, out, _) = run_args(Context::from_data_dir(&dir), &["--version"]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains(crate::PRODUCT));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn usage_errors_and_runtime_errors_differ() {
        let dir = temp("errors");
        let (code, _, err) = run_args(Context::from_data_dir(&dir), &["scan"]);
        assert_eq!(code, EXIT_USAGE);
        assert!(err.contains("usage:"));
        let (code, _, err) = run_args(Context::from_data_dir(&dir), &["scan", "/no/such/path"]);
        assert_eq!(code, EXIT_ERROR);
        assert!(err.contains("error:"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
