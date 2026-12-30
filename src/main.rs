use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::CommandFactory;

use arpwitch::cli::CliArgs;
use arpwitch::datafile::{SessionData, VERSION};
use arpwitch::engine::{run_sniffer, SniffConfig};
use arpwitch::error::ArpWitchError;
use arpwitch::logger::{self, LogLevel};
use arpwitch::oui::OuiDatabase;
use arpwitch::sniffer::open_native_sniffer;
use arpwitch::witch::WITCH_ART;

fn main() -> ExitCode {
    let args = CliArgs::parse_compat(std::env::args_os());

    logger::init(if args.debug {
        LogLevel::Debug
    } else {
        LogLevel::Info
    });
    logger::debug(format!("arpwitch v{VERSION}"));

    if args.version {
        let out = serde_json::to_string_pretty(&serde_json::json!({ "version": VERSION }))
            .expect("json serialize");
        println!("{out}");
        return ExitCode::SUCCESS;
    }

    if args.witch {
        println!("{WITCH_ART}");
        return ExitCode::SUCCESS;
    }

    if let (Some(query), Some(datafile)) = (&args.query, &args.datafile) {
        match SessionData::read(datafile) {
            Ok(data) => {
                let result = data.query(query);
                let out = serde_json::to_string_pretty(&result).expect("json serialize");
                println!("{out}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("\narpwitch v{VERSION}\nERROR: {err}\n");
                return ExitCode::from(9);
            }
        }
    }

    let Some(datafile) = &args.datafile else {
        let mut cmd = CliArgs::command();
        let _ = cmd.print_help();
        println!();
        return ExitCode::SUCCESS;
    };

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop_flag = Arc::clone(&stop);
        let _ = ctrlc::set_handler(move || {
            let _ = writeln!(io::stderr(), "SIGINT/SIGTERM received, exiting.");
            stop_flag.store(true, Ordering::SeqCst);
        });
    }

    let mut sniffer = match open_native_sniffer(args.interface.as_deref()) {
        Ok(s) => s,
        Err(ArpWitchError::PermissionDenied(msg)) => {
            logger::critical(msg);
            return ExitCode::from(1);
        }
        Err(err) => {
            eprintln!("\narpwitch v{VERSION}\nERROR: {err}\n");
            return ExitCode::from(9);
        }
    };

    let oui = OuiDatabase::load_embedded();
    let config = SniffConfig {
        save_interval: Duration::from_secs(args.interval),
        request_select: args.request_select(),
        reply_select: args.reply_select(),
        exec_template: args.effective_exec(),
        exec_user: args.user.clone(),
        ..SniffConfig::default()
    };

    let mut stdout = io::stdout();
    match run_sniffer(datafile, &config, sniffer.as_mut(), &oui, &stop, &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(ArpWitchError::PermissionDenied(msg)) => {
            logger::critical(msg);
            ExitCode::from(1)
        }
        Err(ArpWitchError::InvalidExecTemplate(msg)) => {
            logger::critical(msg);
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("\narpwitch v{VERSION}\nERROR: {err}\n");
            ExitCode::from(9)
        }
    }
}
