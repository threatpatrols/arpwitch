use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::datafile::short_timestamp;
use crate::error::{ArpWitchError, Result};
use crate::logger;

pub const DEFAULT_EXEC_MAX_RUNTIME: Duration = Duration::from_secs(30);
pub const DEFAULT_EXEC_CONCURRENCY: usize = 4;
const EXEC_QUEUE_CAPACITY: usize = 64;

#[derive(Debug, Clone)]
pub struct ExecContext {
    pub ip: String,
    pub hw: String,
    pub dst_ip: String,
    pub dst_hw: String,
    pub op: String,
    pub trigger: String,
    pub ts_utc: String,
    pub vendor: Option<String>,
    pub iface: Option<String>,
}

/// Validate a command template up front at startup so invalid `{KEY}` placeholders fail fast.
pub fn validate_exec_template(template: &str) -> Result<()> {
    let dummy = ExecContext {
        ip: "127.0.0.1".to_string(),
        hw: "00:00:00:00:00:00".to_string(),
        dst_ip: "127.0.0.1".to_string(),
        dst_hw: "00:00:00:00:00:00".to_string(),
        op: "request".to_string(),
        trigger: "new_ip_request".to_string(),
        ts_utc: "2026-01-01T00:00:00+00:00".to_string(),
        vendor: Some("Vendor".to_string()),
        iface: Some("eth0".to_string()),
    };
    render_exec_command(template, &dummy).map(|_| ())
}

fn shell_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Expand `{IP}`, `{HW}`, `{TS}`, `{ts}`, `{OP}`, `{TRIGGER}`, `{DST_IP}`, `{DST_HW}`,
/// `{IFACE}`, and `{VENDOR}` placeholders.
pub fn render_exec_command(template: &str, ctx: &ExecContext) -> Result<String> {
    let ts_short = short_timestamp(&ctx.ts_utc);
    let mut out = String::with_capacity(template.len() + 48);
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Pass through shell variable expansions `${...}` untouched.
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = template[i + 2..].find('}') {
                out.push_str(&template[i..i + 2 + rel_end + 1]);
                i += rel_end + 3;
                continue;
            }
        }
        if bytes[i] == b'{' {
            if let Some(rel_end) = template[i + 1..].find('}') {
                let key = &template[i + 1..i + 1 + rel_end];
                match key {
                    "IP" => out.push_str(&ctx.ip),
                    "HW" => out.push_str(&ctx.hw),
                    "DST_IP" => out.push_str(&ctx.dst_ip),
                    "DST_HW" => out.push_str(&ctx.dst_hw),
                    "OP" => out.push_str(&ctx.op),
                    "TRIGGER" => out.push_str(&ctx.trigger),
                    "TS" => out.push_str(&ctx.ts_utc),
                    "ts" => out.push_str(&ts_short),
                    "IFACE" => out.push_str(ctx.iface.as_deref().unwrap_or("")),
                    "VENDOR" => {
                        out.push_str(&shell_escape(ctx.vendor.as_deref().unwrap_or("unknown")))
                    }
                    other => {
                        return Err(ArpWitchError::InvalidExecTemplate(format!("{{{other}}}")));
                    }
                }
                i += rel_end + 2;
                continue;
            }
        }
        let ch = template[i..].chars().next().expect("valid utf-8");
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

struct ExecJob {
    command_line: String,
    ctx: ExecContext,
}

/// Non-blocking, bounded background worker pool for `--exec` commands so packet capture
/// is never stalled by slow external commands (like `nmap`).
pub struct ExecPool {
    template: String,
    cooldown: Duration,
    last_fired: HashMap<String, Instant>,
    tx: Option<SyncSender<ExecJob>>,
    workers: Vec<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
}

impl ExecPool {
    pub fn start(
        template: String,
        as_user: Option<String>,
        concurrency: usize,
        timeout: Duration,
        cooldown: Duration,
    ) -> Result<Self> {
        validate_exec_template(&template)?;
        let worker_count = concurrency.max(1);
        let (tx, rx) = mpsc::sync_channel::<ExecJob>(EXEC_QUEUE_CAPACITY);
        let shared_rx = Arc::new(Mutex::new(rx));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(worker_count);

        for idx in 0..worker_count {
            let rx = Arc::clone(&shared_rx);
            let cancel_flag = Arc::clone(&cancel);
            let user = as_user.clone();
            let handle = thread::Builder::new()
                .name(format!("arpwitch-exec-{idx}"))
                .spawn(move || {
                    while !cancel_flag.load(Ordering::Relaxed) {
                        let job = {
                            let guard = match rx.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            match guard.recv() {
                                Ok(j) => j,
                                Err(_) => break,
                            }
                        };
                        run_single_job(&job, user.as_deref(), timeout, &cancel_flag);
                    }
                })?;
            workers.push(handle);
        }

        Ok(Self {
            template,
            cooldown,
            last_fired: HashMap::new(),
            tx: Some(tx),
            workers,
            cancel,
        })
    }

    /// Enqueue a command without blocking the sniffer loop. Respects per-host cooldown and
    /// drops with a warning if the bounded queue is full.
    pub fn submit(&mut self, ctx: ExecContext) -> Result<bool> {
        if !self.cooldown.is_zero() {
            let key = format!("{}:{}", ctx.ip, ctx.hw);
            let now = Instant::now();
            if let Some(prev) = self.last_fired.get(&key) {
                if now.duration_since(*prev) < self.cooldown {
                    logger::debug(format!(
                        "exec skipped due to cooldown ({}s) for {}",
                        self.cooldown.as_secs(),
                        key
                    ));
                    return Ok(false);
                }
            }
            self.last_fired.insert(key, now);
            if self.last_fired.len() > 10_000 {
                let cd = self.cooldown;
                self.last_fired.retain(|_, ts| now.duration_since(*ts) < cd);
            }
        }

        let command_line = render_exec_command(&self.template, &ctx)?;
        let Some(tx) = &self.tx else {
            return Ok(false);
        };

        match tx.try_send(ExecJob { command_line, ctx }) {
            Ok(()) => Ok(true),
            Err(TrySendError::Full(_)) => {
                logger::warning("exec queue full; dropping event command");
                Ok(false)
            }
            Err(TrySendError::Disconnected(_)) => Ok(false),
        }
    }

    /// Stop accepting new jobs, optionally cancel in-flight jobs, and join all worker threads.
    pub fn shutdown(mut self, cancel_running: bool) {
        if cancel_running {
            self.cancel.store(true, Ordering::SeqCst);
        }
        self.tx.take();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn run_single_job(
    job: &ExecJob,
    as_user: Option<&str>,
    timeout: Duration,
    cancel: &AtomicBool,
) {
    let full_cmd = match as_user {
        Some(user) => format!("sudo -u {user} {}", job.command_line),
        None => job.command_line.clone(),
    };

    logger::debug(format!("exec start: \"{full_cmd}\""));

    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(&full_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if logger::enabled(logger::LogLevel::Debug) {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .env("ARPWITCH_IP", &job.ctx.ip)
        .env("ARPWITCH_HW", &job.ctx.hw)
        .env("ARPWITCH_DST_IP", &job.ctx.dst_ip)
        .env("ARPWITCH_DST_HW", &job.ctx.dst_hw)
        .env("ARPWITCH_OP", &job.ctx.op)
        .env("ARPWITCH_TRIGGER", &job.ctx.trigger)
        .env("ARPWITCH_TS", &job.ctx.ts_utc)
        .env("ARPWITCH_TS_SHORT", short_timestamp(&job.ctx.ts_utc))
        .env(
            "ARPWITCH_VENDOR",
            job.ctx.vendor.as_deref().unwrap_or(""),
        )
        .env("ARPWITCH_IFACE", job.ctx.iface.as_deref().unwrap_or(""));

    // Place child in its own process group so timeouts cleanly kill the entire subtree.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            logger::error(format!("failed to spawn exec command: {err}"));
            return;
        }
    };

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    let code = status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string());
                    logger::warning(format!("exec exited with status {code}: \"{full_cmd}\""));
                    if let Some(mut err_pipe) = child.stderr.take() {
                        let mut snippet = String::new();
                        let _ = std::io::Read::read_to_string(&mut err_pipe, &mut snippet);
                        let trimmed = snippet.trim();
                        if !trimmed.is_empty() {
                            logger::debug(format!("exec stderr: {trimmed}"));
                        }
                    }
                } else {
                    logger::debug(format!(
                        "exec finished in {}ms: \"{full_cmd}\"",
                        start.elapsed().as_millis()
                    ));
                }
                return;
            }
            Ok(None) => {
                if start.elapsed() >= timeout || cancel.load(Ordering::Relaxed) {
                    let pid = child.id() as libc::pid_t;
                    logger::warning(format!(
                        "terminating timed-out/cancelled exec process group (pgid={pid})"
                    ));
                    unsafe {
                        libc::kill(-pid, libc::SIGTERM);
                    }
                    let grace = Instant::now();
                    while grace.elapsed() < Duration::from_millis(500) {
                        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                logger::warning(format!("error waiting for exec child: {err}"));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> ExecContext {
        ExecContext {
            ip: "192.168.1.10".to_string(),
            hw: "aa:bb:cc:dd:ee:ff".to_string(),
            dst_ip: "192.168.1.1".to_string(),
            dst_hw: "11:22:33:44:55:66".to_string(),
            op: "request".to_string(),
            trigger: "new_ip_request".to_string(),
            ts_utc: "2026-12-30T15:00:00+00:00".to_string(),
            vendor: Some("O'Reilly Net, Inc.".to_string()),
            iface: Some("eth0".to_string()),
        }
    }

    #[test]
    fn renders_all_placeholders_and_escapes_vendor() {
        let cmd = render_exec_command(
            "echo {IP} {HW} {OP} {TRIGGER} {IFACE} {ts} {VENDOR}",
            &sample_ctx(),
        )
        .unwrap();
        assert_eq!(
            cmd,
            "echo 192.168.1.10 aa:bb:cc:dd:ee:ff request new_ip_request eth0 20261230Z150000 'O'\\''Reilly Net, Inc.'"
        );

        let err = validate_exec_template("echo {UNKNOWN}");
        assert!(matches!(err, Err(ArpWitchError::InvalidExecTemplate(_))));
    }

    #[test]
    fn pool_runs_concurrently_enforces_timeout_and_cooldown() {
        let mut pool = ExecPool::start(
            "sleep 30".to_string(),
            None,
            2,
            Duration::from_millis(150),
            Duration::from_secs(60),
        )
        .unwrap();

        let start = Instant::now();
        assert!(pool.submit(sample_ctx()).unwrap());
        // Second submit for same host within cooldown is suppressed
        assert!(!pool.submit(sample_ctx()).unwrap());
        pool.shutdown(false);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
