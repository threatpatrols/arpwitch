use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgGroup, Parser};

pub const DEFAULT_SAVE_INTERVAL_SECS: u64 = 30;
pub const NMAP_EXEC_TEMPLATE: &str = "nmap -n -T4 -Pn -oX arpwitch-nmap-{IP}-{ts}.xml {IP}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectMode {
    New,
    All,
    Nil,
}

#[derive(Debug, Parser)]
#[command(
    name = "arpwitch",
    about = "A modern arpwatch replacement with JSON formatted outputs and easy options to execute commands when network changes are observed.",
    after_help = concat!("arpwitch v", env!("CARGO_PKG_VERSION")),
    disable_version_flag = true,
    group(
        ArgGroup::new("request_select")
            .args(["new_request", "no_request", "all_request"])
            .multiple(false)
    ),
    group(
        ArgGroup::new("reply_select")
            .args(["new_reply", "no_reply", "all_reply"])
            .multiple(false)
    ),
    group(
        ArgGroup::new("exec_mode")
            .args(["exec", "nmap"])
            .multiple(false)
    )
)]
pub struct CliArgs {
    /// The arpwitch datafile where ARP event data is stored as a JSON formatted file (REQUIRED for sniff/query).
    #[arg(short = 'f', long = "datafile", value_name = "datafile", help_heading = "Datafile arguments")]
    pub datafile: Option<PathBuf>,

    /// Interval seconds between writing to the datafile.
    #[arg(
        short = 'i',
        long = "interval",
        default_value_t = DEFAULT_SAVE_INTERVAL_SECS,
        value_name = "seconds",
        help_heading = "Datafile arguments"
    )]
    pub interval: u64,

    /// Network interface to sniff on (default: all active interfaces).
    #[arg(long = "interface", value_name = "iface", help_heading = "Datafile arguments")]
    pub interface: Option<String>,

    /// Select ARP request packet events that include new ip/hw addresses not yet observed (DEFAULT).
    #[arg(long = "new-request", help_heading = "ARP request selection")]
    pub new_request: bool,

    /// Ignore all ARP request packet events.
    #[arg(long = "no-request", help_heading = "ARP request selection")]
    pub no_request: bool,

    /// Select all ARP request packet events regardless if addresses have been previously observed.
    #[arg(long = "all-request", help_heading = "ARP request selection")]
    pub all_request: bool,

    /// Select only reply packet events that include new ip/hw addresses not yet observed (DEFAULT).
    #[arg(long = "new-reply", help_heading = "ARP reply selection")]
    pub new_reply: bool,

    /// Ignore all ARP reply packet events.
    #[arg(long = "no-reply", help_heading = "ARP reply selection")]
    pub no_reply: bool,

    /// Select all ARP reply packet events regardless if the addresses have been previously observed.
    #[arg(long = "all-reply", help_heading = "ARP reply selection")]
    pub all_reply: bool,

    /// Command line to exec on selected ARP events ({IP}, {HW}, {TS}, {ts} substitutions).
    #[arg(short = 'e', long = "exec", value_name = "command", help_heading = "ARP event command execution")]
    pub exec: Option<String>,

    /// Convenience --exec that runs nmap against the IPv4 target with XML output.
    #[arg(short = 'n', long = "nmap", help_heading = "ARP event command execution")]
    pub nmap: bool,

    /// User to exec commands with (via sudo -u <user>); defaults to the current user.
    #[arg(short = 'u', long = "user", value_name = "user", help_heading = "ARP event command execution")]
    pub user: Option<String>,

    /// Query the <datafile> for an IPv4 or HW address and return JSON results and exit.
    #[arg(short = 'q', long = "query", value_name = "address", help_heading = "Run-mode arguments")]
    pub query: Option<String>,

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
    /// Parse CLI arguments while preserving legacy single-dash aliases (`-req`, `-noreq`, `-allreq`,
    /// `-rep`, `-norep`, `-allrep`) from the Python `argparse` CLI.
    pub fn parse_compat<I, T>(itr: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        let normalized = normalize_legacy_flags(itr);
        Self::parse_from(normalized)
    }

    pub fn request_select(&self) -> SelectMode {
        if self.no_request {
            SelectMode::Nil
        } else if self.all_request {
            SelectMode::All
        } else {
            SelectMode::New
        }
    }

    pub fn reply_select(&self) -> SelectMode {
        if self.no_reply {
            SelectMode::Nil
        } else if self.all_reply {
            SelectMode::All
        } else {
            SelectMode::New
        }
    }

    pub fn effective_exec(&self) -> Option<String> {
        if self.nmap {
            Some(NMAP_EXEC_TEMPLATE.to_string())
        } else {
            self.exec.clone()
        }
    }
}

pub fn normalize_legacy_flags<I, T>(itr: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    itr.into_iter()
        .map(|arg| {
            let os: OsString = arg.into();
            match os.to_str() {
                Some("-req") => OsString::from("--new-request"),
                Some("-noreq") => OsString::from("--no-request"),
                Some("-allreq") => OsString::from("--all-request"),
                Some("-rep") => OsString::from("--new-reply"),
                Some("-norep") => OsString::from("--no-reply"),
                Some("-allrep") => OsString::from("--all-reply"),
                _ => os,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_single_dash_flags_parse_cleanly() {
        let args = CliArgs::parse_compat([
            "arpwitch",
            "-f",
            "/tmp/arpwitch.dat",
            "-allreq",
            "-norep",
            "-n",
            "-d",
        ]);
        assert_eq!(args.request_select(), SelectMode::All);
        assert_eq!(args.reply_select(), SelectMode::Nil);
        assert_eq!(args.effective_exec().as_deref(), Some(NMAP_EXEC_TEMPLATE));
        assert!(args.debug);
    }
}
