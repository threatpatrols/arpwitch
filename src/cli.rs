use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgGroup, Parser};

use crate::engine::DEFAULT_DEDUP_WINDOW;
use crate::exec::{DEFAULT_EXEC_CONCURRENCY, DEFAULT_EXEC_MAX_RUNTIME};

pub const DEFAULT_DATAFILE: &str = "arpwitch.dat";
pub const NMAP_EXEC_TEMPLATE: &str = "nmap -n -T4 -Pn -oX arpwitch-nmap-{IP}-{ts}.xml {IP}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectMode {
    New,
    All,
    Nil,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFlagNotice {
    pub old_flag: String,
    pub guidance: &'static str,
}

/// Detect legacy v0.3.x CLI flags and return clear migration guidance instead of failing cryptically.
pub fn detect_legacy_flags<I, T>(itr: I) -> Vec<LegacyFlagNotice>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut notices = Vec::new();
    for arg in itr.into_iter().skip(1) {
        let os: OsString = arg.into();
        let Some(raw) = os.to_str() else {
            continue;
        };
        if raw == "--" {
            break;
        }
        // Match either exact flag or `--flag=value` form.
        let flag = raw.split_once('=').map(|(k, _)| k).unwrap_or(raw);
        let guidance = match flag {
            "-req" | "--new-request" => Some("replaced by `--request-new`"),
            "-noreq" | "--no-request" => Some("replaced by `--request-none`"),
            "-allreq" | "--all-request" => Some("replaced by `--request-all`"),
            "-rep" | "--new-reply" => Some("replaced by `--reply-new`"),
            "-norep" | "--no-reply" => Some("replaced by `--reply-none`"),
            "-allrep" | "--all-reply" => Some("replaced by `--reply-all`"),
            "-n" | "--nmap" => Some("replaced by `--exec-nmap`"),
            "-u" | "--user" => Some("replaced by `--exec-user <user>`"),
            "-i" | "--interval" => Some(
                "removed in v1.0.0; arpwitch now streams packets and auto-flushes the datafile automatically",
            ),
            _ => None,
        };
        if let Some(msg) = guidance {
            notices.push(LegacyFlagNotice {
                old_flag: flag.to_string(),
                guidance: msg,
            });
        }
    }
    notices
}

#[derive(Debug, Parser)]
#[command(
    name = "arpwitch",
    about = "A modern arpwatch replacement with JSON formatted outputs, ARP anomaly detection, and non-blocking event command execution.",
    after_help = concat!("arpwitch v", env!("CARGO_PKG_VERSION")),
    disable_version_flag = true,
    group(
        ArgGroup::new("request_select")
            .args(["request_new", "request_none", "request_all"])
            .multiple(false)
    ),
    group(
        ArgGroup::new("reply_select")
            .args(["reply_new", "reply_none", "reply_all"])
            .multiple(false)
    ),
    group(
        ArgGroup::new("exec_mode")
            .args(["exec", "exec_nmap"])
            .multiple(false)
    )
)]
pub struct CliArgs {
    /// Path to the JSON datafile where ARP observations are stored.
    #[arg(
        short = 'f',
        long = "datafile",
        default_value = DEFAULT_DATAFILE,
        value_name = "datafile",
        help_heading = "Datafile & capture arguments"
    )]
    pub datafile: PathBuf,

    /// Network interface(s) to sniff on; repeatable (default: all active interfaces).
    #[arg(
        short = 'I',
        long = "interface",
        value_name = "iface",
        help_heading = "Datafile & capture arguments"
    )]
    pub interfaces: Vec<String>,

    /// Deduplication window in milliseconds for identical ARP frames (0 disables).
    #[arg(
        long = "dedup-ms",
        default_value_t = DEFAULT_DEDUP_WINDOW.as_millis() as u64,
        value_name = "ms",
        help_heading = "Datafile & capture arguments"
    )]
    pub dedup_ms: u64,

    /// Ignore RFC 5227 ARP probes with sender IP 0.0.0.0.
    #[arg(long = "ignore-probes", help_heading = "Datafile & capture arguments")]
    pub ignore_probes: bool,

    /// External IEEE OUI file (oui.csv, oui.txt, or TSV) replacing the built-in OUI database.
    #[arg(
        long = "oui-file",
        value_name = "path",
        help_heading = "Datafile & capture arguments"
    )]
    pub oui_file: Option<PathBuf>,

    /// Select ARP request events for new ip/hw addresses or MAC changes (DEFAULT).
    #[arg(long = "request-new", help_heading = "ARP request selection")]
    pub request_new: bool,

    /// Ignore all ARP request packet events.
    #[arg(long = "request-none", help_heading = "ARP request selection")]
    pub request_none: bool,

    /// Select all ARP request packet events regardless of prior observation.
    #[arg(long = "request-all", help_heading = "ARP request selection")]
    pub request_all: bool,

    /// Select ARP reply events for new ip/hw addresses or MAC changes (DEFAULT).
    #[arg(long = "reply-new", help_heading = "ARP reply selection")]
    pub reply_new: bool,

    /// Ignore all ARP reply packet events.
    #[arg(long = "reply-none", help_heading = "ARP reply selection")]
    pub reply_none: bool,

    /// Select all ARP reply packet events regardless of prior observation.
    #[arg(long = "reply-all", help_heading = "ARP reply selection")]
    pub reply_all: bool,

    /// Command to exec asynchronously on selected ARP events ({IP}, {HW}, {DST_IP}, {DST_HW}, {OP}, {TRIGGER}, {TS}, {ts}, {IFACE}, {VENDOR}).
    #[arg(
        short = 'e',
        long = "exec",
        value_name = "command",
        help_heading = "ARP event command execution"
    )]
    pub exec: Option<String>,

    /// Convenience --exec that runs nmap against the IPv4 target with XML output.
    #[arg(long = "exec-nmap", help_heading = "ARP event command execution")]
    pub exec_nmap: bool,

    /// User to exec commands with (via sudo -u <user>); defaults to the current user.
    #[arg(
        long = "exec-user",
        value_name = "user",
        help_heading = "ARP event command execution"
    )]
    pub exec_user: Option<String>,

    /// Max runtime in seconds for each --exec subprocess before SIGTERM/SIGKILL.
    #[arg(
        long = "exec-timeout",
        default_value_t = DEFAULT_EXEC_MAX_RUNTIME.as_secs(),
        value_name = "seconds",
        help_heading = "ARP event command execution"
    )]
    pub exec_timeout: u64,

    /// Max concurrent background --exec workers.
    #[arg(
        long = "exec-concurrency",
        default_value_t = DEFAULT_EXEC_CONCURRENCY,
        value_name = "count",
        help_heading = "ARP event command execution"
    )]
    pub exec_concurrency: usize,

    /// Per-host cooldown in seconds between --exec runs (0 disables).
    #[arg(
        long = "exec-cooldown",
        default_value_t = 0,
        value_name = "seconds",
        help_heading = "ARP event command execution"
    )]
    pub exec_cooldown: u64,

    /// Query the datafile by IPv4, MAC, CIDR (e.g. 192.168.1.0/24), vendor substring, or "all".
    #[arg(
        short = 'q',
        long = "query",
        value_name = "query",
        help_heading = "Run-mode arguments"
    )]
    pub query: Option<String>,

    /// Print summary statistics for the datafile as JSON and exit.
    #[arg(short = 's', long = "stats", help_heading = "Run-mode arguments")]
    pub stats: bool,

    /// Dump the active OUI database as sorted `HEX6<TAB>Vendor` TSV to stdout and exit.
    #[arg(long = "oui-dump", help_heading = "Run-mode arguments")]
    pub oui_dump: bool,

    /// Return the arpwitch version as JSON and exit.
    #[arg(short = 'v', long = "version", help_heading = "Run-mode arguments")]
    pub version: bool,

    /// Supply one witch to <stdout> and exit.
    #[arg(short = 'w', long = "witch", help_heading = "Run-mode arguments")]
    pub witch: bool,

    /// Debug messages to stderr.
    #[arg(short = 'd', long = "debug", help_heading = "Run-mode arguments")]
    pub debug: bool,
}

impl CliArgs {
    pub fn request_select(&self) -> SelectMode {
        if self.request_none {
            SelectMode::Nil
        } else if self.request_all {
            SelectMode::All
        } else {
            SelectMode::New
        }
    }

    pub fn reply_select(&self) -> SelectMode {
        if self.reply_none {
            SelectMode::Nil
        } else if self.reply_all {
            SelectMode::All
        } else {
            SelectMode::New
        }
    }

    pub fn effective_exec(&self) -> Option<String> {
        if self.exec_nmap {
            Some(NMAP_EXEC_TEMPLATE.to_string())
        } else {
            self.exec.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_modern_flags_parse_cleanly() {
        let default_args = CliArgs::parse_from(["arpwitch"]);
        assert_eq!(default_args.datafile, PathBuf::from(DEFAULT_DATAFILE));
        assert_eq!(default_args.request_select(), SelectMode::New);
        assert_eq!(default_args.reply_select(), SelectMode::New);

        let args = CliArgs::parse_from([
            "arpwitch",
            "-I",
            "eth0",
            "-I",
            "eth1",
            "--request-all",
            "--reply-none",
            "--exec-nmap",
            "--exec-user",
            "nobody",
            "--exec-concurrency",
            "8",
            "--exec-cooldown",
            "60",
            "--ignore-probes",
            "-d",
        ]);
        assert_eq!(args.interfaces, vec!["eth0", "eth1"]);
        assert_eq!(args.request_select(), SelectMode::All);
        assert_eq!(args.reply_select(), SelectMode::Nil);
        assert_eq!(args.effective_exec().as_deref(), Some(NMAP_EXEC_TEMPLATE));
        assert_eq!(args.exec_user.as_deref(), Some("nobody"));
        assert_eq!(args.exec_concurrency, 8);
        assert_eq!(args.exec_cooldown, 60);
        assert!(args.ignore_probes);
        assert!(args.debug);
    }

    #[test]
    fn detects_legacy_flags_with_migration_guidance() {
        let notices = detect_legacy_flags([
            "arpwitch",
            "-allreq",
            "--no-reply",
            "--nmap",
            "-u",
            "nobody",
            "--interval=15",
        ]);
        assert_eq!(notices.len(), 5);
        assert_eq!(notices[0].old_flag, "-allreq");
        assert!(notices[0].guidance.contains("--request-all"));
        assert_eq!(notices[1].old_flag, "--no-reply");
        assert!(notices[1].guidance.contains("--reply-none"));
        assert_eq!(notices[2].old_flag, "--nmap");
        assert!(notices[2].guidance.contains("--exec-nmap"));
        assert_eq!(notices[3].old_flag, "-u");
        assert!(notices[3].guidance.contains("--exec-user"));
        assert_eq!(notices[4].old_flag, "--interval");
        assert!(notices[4].guidance.contains("removed"));
    }
}
