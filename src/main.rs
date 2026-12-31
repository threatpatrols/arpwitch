use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

use arpwitch::cli::{detect_legacy_flags, CliArgs};
use arpwitch::datafile::{SessionData, VERSION};
use arpwitch::engine::{run_sniffer, SniffConfig};
use arpwitch::error::ArpWitchError;
use arpwitch::exec::validate_exec_template;
use arpwitch::logger::{self, LogLevel};
use arpwitch::oui::OuiDatabase;
use arpwitch::sniffer::open_native_sniffer;
use arpwitch::witch::WITCH_ART;

fn main() -> ExitCode {
    let raw_args: Vec<_> = std::env::args_os().collect();
    let legacy = detect_legacy_flags(&raw_args);
    if !legacy.is_empty() {
        eprintln!("arpwitch v{VERSION} — CLI flags changed in v1.0.0:");
        for notice in legacy {
            eprintln!("  `{}` -> {}", notice.old_flag, notice.guidance);
        }
        eprintln!("\nRun `arpwitch --help` for the full v1.0.0 CLI reference.");
        return ExitCode::from(2);
    }

    let args = CliArgs::parse_from(raw_args);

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

    if args.oui_dump {
        let oui = match OuiDatabase::load(args.oui_file.as_deref()) {
            Ok(db) => db,
            Err(err) => {
                eprintln!("\narpwitch v{VERSION}\nERROR: failed to load OUI database: {err}\n");
                return ExitCode::from(9);
            }
        };
        let mut stdout = io::stdout().lock();
        if let Err(err) = oui.write_tsv(&mut stdout) {
            if err.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("\narpwitch v{VERSION}\nERROR: {err}\n");
                return ExitCode::from(9);
            }
        }
        return ExitCode::SUCCESS;
    }

    if args.stats {
        return match SessionData::read(&args.datafile) {
            Ok(data) => {
                let out = serde_json::to_string_pretty(&data.stats()).expect("json serialize");
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("\narpwitch v{VERSION}\nERROR: {err}\n");
                ExitCode::from(9)
            }
        };
    }

    if let Some(query) = &args.query {
        return match SessionData::read(&args.datafile) {
            Ok(data) => {
                let result = data.query(query);
                let out = serde_json::to_string_pretty(&result).expect("json serialize");
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("\narpwitch v{VERSION}\nERROR: {err}\n");
                ExitCode::from(9)
            }
        };
    }

    let exec_template = args.effective_exec();
    if let Some(template) = &exec_template {
        if let Err(err) = validate_exec_template(template) {
            logger::critical(err.to_string());
            return ExitCode::from(1);
        }
    }

    let oui = match OuiDatabase::load(args.oui_file.as_deref()) {
        Ok(db) => db,
        Err(err) => {
            eprintln!("\narpwitch v{VERSION}\nERROR: failed to load OUI database: {err}\n");
            return ExitCode::from(9);
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop_flag = Arc::clone(&stop);
        let _ = ctrlc::set_handler(move || {
            let _ = writeln!(io::stderr(), "SIGINT/SIGTERM received, exiting.");
            stop_flag.store(true, Ordering::SeqCst);
        });
    }

    let mut sniffer = match open_native_sniffer(&args.interfaces) {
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

    let config = SniffConfig {
        request_select: args.request_select(),
        reply_select: args.reply_select(),
        exec_template,
        exec_user: args.exec_user.clone(),
        exec_timeout: Duration::from_secs(args.exec_timeout),
        exec_concurrency: args.exec_concurrency,
        exec_cooldown: Duration::from_secs(args.exec_cooldown),
        dedup_window: Duration::from_millis(args.dedup_ms),
        ignore_probes: args.ignore_probes,
    };

    let mut stdout = io::stdout();
    match run_sniffer(
        &args.datafile,
        &config,
        sniffer.as_mut(),
        &oui,
        &stop,
        &mut stdout,
    ) {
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
