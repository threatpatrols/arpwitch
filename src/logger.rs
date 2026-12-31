use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, Ordering};

use jiff::ZonedDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Debug = 10,
    Info = 20,
    Warning = 30,
    Error = 40,
    Critical = 50,
}

static CURRENT_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn init(level: LogLevel) {
    CURRENT_LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn enabled(level: LogLevel) -> bool {
    (level as u8) >= CURRENT_LEVEL.load(Ordering::Relaxed)
}

pub fn log(level: LogLevel, message: &str) {
    if !enabled(level) {
        return;
    }

    let ts = ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S %Z%z");
    let color_line = "\x1b[90m";
    let color_reset = "\x1b[0m";
    let (level_str, level_color) = match level {
        LogLevel::Critical => ("CRITICAL", "\x1b[41m"),
        LogLevel::Error => ("ERROR", "\x1b[31m"),
        LogLevel::Warning => ("WARNING", "\x1b[33m"),
        LogLevel::Info => ("INFO", "\x1b[36m"),
        LogLevel::Debug => ("DEBUG", "\x1b[37m"),
    };

    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "{color_line}{ts} - {level_color}{level_str}{color_line} - {message}{color_reset}"
    );
}

pub fn debug(msg: impl AsRef<str>) {
    log(LogLevel::Debug, msg.as_ref());
}

pub fn info(msg: impl AsRef<str>) {
    log(LogLevel::Info, msg.as_ref());
}

pub fn warning(msg: impl AsRef<str>) {
    log(LogLevel::Warning, msg.as_ref());
}

pub fn error(msg: impl AsRef<str>) {
    log(LogLevel::Error, msg.as_ref());
}

pub fn critical(msg: impl AsRef<str>) {
    log(LogLevel::Critical, msg.as_ref());
}
