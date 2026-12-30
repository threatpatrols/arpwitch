use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::datafile::{short_timestamp, utc_timestamp};
use crate::error::{ArpWitchError, Result};
use crate::logger;

pub const DEFAULT_EXEC_MAX_RUNTIME: Duration = Duration::from_secs(30);

/// Validate and expand `{IP}`, `{HW}`, `{TS}`, `{ts}` placeholders in an `--exec` template.
pub fn render_exec_command(template: &str, ip: &str, hw: &str, ts_utc: &str) -> Result<String> {
    let ts_short = short_timestamp(ts_utc);
    let mut out = String::with_capacity(template.len() + 32);
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(rel_end) = template[i + 1..].find('}') {
                let key = &template[i + 1..i + 1 + rel_end];
                match key {
                    "IP" => out.push_str(ip),
                    "HW" => out.push_str(hw),
                    "TS" => out.push_str(ts_utc),
                    "ts" => out.push_str(&ts_short),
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

pub struct ExecBatch {
    children: Vec<Child>,
}

impl Default for ExecBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecBatch {
    pub fn new() -> Self {
        Self {
            children: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.children.is_empty()
    }

    pub fn spawn(
        &mut self,
        template: &str,
        ip: &str,
        hw: &str,
        as_user: Option<&str>,
    ) -> Result<()> {
        let ts_utc = utc_timestamp();
        let command_line = render_exec_command(template, ip, hw, &ts_utc)?;
        self.spawn_raw(&command_line, as_user)
    }

    pub fn spawn_raw(&mut self, command_line: &str, as_user: Option<&str>) -> Result<()> {
        let full_cmd = match as_user {
            Some(user) => format!("sudo -u {user} {command_line}"),
            None => command_line.to_string(),
        };

        logger::debug(format!("ArpWitch.command_exec(command_line=\"{full_cmd}\")"));

        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(&full_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // Place child in its own process group so timeouts can cleanly terminate the entire subtree.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn()?;
        self.children.push(child);
        Ok(())
    }

    pub fn wait_all(&mut self, max_wait: Duration, stop: &AtomicBool) {
        if self.children.is_empty() {
            return;
        }
        logger::debug(format!(
            "ArpWitch.async_command_exec_threads_wait(wait_max={})",
            max_wait.as_secs()
        ));

        let start = Instant::now();
        while !self.children.is_empty()
            && start.elapsed() < max_wait
            && !stop.load(Ordering::Relaxed)
        {
            let mut i = 0;
            while i < self.children.len() {
                match self.children[i].try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            logger::warning("exec child returned with a non-zero returncode");
                        }
                        self.children.swap_remove(i);
                    }
                    Ok(None) => i += 1,
                    Err(err) => {
                        logger::warning(format!("error waiting for exec child: {err}"));
                        self.children.swap_remove(i);
                    }
                }
            }
            if !self.children.is_empty() {
                thread::sleep(Duration::from_millis(50));
            }
        }

        // Terminate any still-running process groups cleanly.
        for child in &mut self.children {
            let pid = child.id() as libc::pid_t;
            logger::warning(format!("ArpWitch.terminate_process(pid={pid})"));
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
        }

        if !self.children.is_empty() {
            let grace = Instant::now();
            while !self.children.is_empty() && grace.elapsed() < Duration::from_millis(500) {
                let mut i = 0;
                while i < self.children.len() {
                    if matches!(self.children[i].try_wait(), Ok(Some(_)) | Err(_)) {
                        self.children.swap_remove(i);
                    } else {
                        i += 1;
                    }
                }
                if !self.children.is_empty() {
                    thread::sleep(Duration::from_millis(25));
                }
            }
            for child in &mut self.children {
                let pid = child.id() as libc::pid_t;
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                let _ = child.wait();
            }
            self.children.clear();
        }

        logger::debug("ArpWitch.async_command_exec_threads_wait() - done");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_placeholders_and_rejects_unknown() {
        let cmd = render_exec_command(
            "nmap -oX arpwitch-{IP}-{HW}-{ts}.xml {IP} # {TS}",
            "192.168.1.10",
            "aa:bb:cc:dd:ee:ff",
            "2026-12-30T15:00:00+00:00",
        )
        .unwrap();
        assert_eq!(
            cmd,
            "nmap -oX arpwitch-192.168.1.10-aa:bb:cc:dd:ee:ff-20261230Z150000.xml 192.168.1.10 # 2026-12-30T15:00:00+00:00"
        );

        let err = render_exec_command("echo {BAD}", "1.2.3.4", "00:11:22:33:44:55", "t");
        assert!(matches!(err, Err(ArpWitchError::InvalidExecTemplate(_))));
    }

    #[test]
    fn terminates_timed_out_child_process_group() {
        let mut batch = ExecBatch::new();
        let stop = AtomicBool::new(false);
        batch.spawn_raw("sleep 30", None).unwrap();
        let start = Instant::now();
        batch.wait_all(Duration::from_millis(150), &stop);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(batch.is_empty());
    }
}
