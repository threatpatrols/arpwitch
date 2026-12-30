use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::cli::SelectMode;
use crate::datafile::{utc_timestamp, AddressObservation, SessionData};
use crate::error::Result;
use crate::exec::{ExecBatch, DEFAULT_EXEC_MAX_RUNTIME};
use crate::logger;
use crate::oui::OuiDatabase;
use crate::packet::{ArpOp, ArpPacket};
use crate::sniffer::{PacketSource, DEFAULT_SNIFF_BATCH_SIZE, DEFAULT_SNIFF_BATCH_TIMEOUT};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AddressEvent {
    pub addr: String,
    pub new: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PacketEvent {
    pub op: ArpOp,
    pub ip: AddressEvent,
    pub hw: AddressEvent,
    pub trigger: &'static str,
}

#[derive(Debug, Clone)]
pub struct SniffConfig {
    pub save_interval: Duration,
    pub request_select: SelectMode,
    pub reply_select: SelectMode,
    pub exec_template: Option<String>,
    pub exec_user: Option<String>,
    pub batch_size: usize,
    pub batch_timeout: Duration,
    pub exec_max_runtime: Duration,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            save_interval: Duration::from_secs(30),
            request_select: SelectMode::New,
            reply_select: SelectMode::New,
            exec_template: None,
            exec_user: None,
            batch_size: DEFAULT_SNIFF_BATCH_SIZE,
            batch_timeout: DEFAULT_SNIFF_BATCH_TIMEOUT,
            exec_max_runtime: DEFAULT_EXEC_MAX_RUNTIME,
        }
    }
}

/// Update `session` with `packet` and return whether it triggered an event under the selection rules.
pub fn process_packet(
    packet: &ArpPacket,
    session: &mut SessionData,
    oui: &OuiDatabase,
    request_select: SelectMode,
    reply_select: SelectMode,
    now: &str,
) -> Option<PacketEvent> {
    let hw_addr = &packet.src.hw;
    let ip_addr = &packet.src.ip;
    let hw_vendor = oui.lookup(hw_addr).map(ToOwned::to_owned);

    let ip_is_new = !session.ip.contains_key(ip_addr);
    let ip_hw_map = session.ip.entry(ip_addr.clone()).or_default();
    let ip_obs = ip_hw_map
        .entry(hw_addr.clone())
        .or_insert_with(|| AddressObservation {
            count: 0,
            ts_first: now.to_string(),
            ts_last: now.to_string(),
            hw_vendor: hw_vendor.clone(),
        });
    ip_obs.count += 1;
    ip_obs.ts_last = now.to_string();
    ip_obs.hw_vendor = hw_vendor.clone();

    let hw_is_new = !session.hw.contains_key(hw_addr);
    let hw_ip_map = session.hw.entry(hw_addr.clone()).or_default();
    let hw_obs = hw_ip_map
        .entry(ip_addr.clone())
        .or_insert_with(|| AddressObservation {
            count: 0,
            ts_first: now.to_string(),
            ts_last: now.to_string(),
            hw_vendor: hw_vendor.clone(),
        });
    hw_obs.count += 1;
    hw_obs.ts_last = now.to_string();
    hw_obs.hw_vendor = hw_vendor;

    let trigger = match packet.op {
        ArpOp::Request => match request_select {
            SelectMode::All => Some("all_request"),
            SelectMode::New if ip_is_new => Some("new_ip_request"),
            SelectMode::New if hw_is_new => Some("new_hw_request"),
            _ => None,
        },
        ArpOp::Reply => match reply_select {
            SelectMode::All => Some("all_reply"),
            SelectMode::New if ip_is_new => Some("new_ip_reply"),
            SelectMode::New if hw_is_new => Some("new_hw_reply"),
            _ => None,
        },
    }?;

    Some(PacketEvent {
        op: packet.op,
        ip: AddressEvent {
            addr: ip_addr.clone(),
            new: ip_is_new,
        },
        hw: AddressEvent {
            addr: hw_addr.clone(),
            new: hw_is_new,
        },
        trigger,
    })
}

pub fn run_sniffer<W: Write>(
    datafile: &Path,
    config: &SniffConfig,
    sniffer: &mut dyn PacketSource,
    oui: &OuiDatabase,
    stop: &AtomicBool,
    out: &mut W,
) -> Result<()> {
    logger::debug(format!(
        "do_sniffer(datafile={}, save_interval={}s, request_select={:?}, reply_select={:?}, exec={:?}, exec_user={:?})",
        datafile.display(),
        config.save_interval.as_secs(),
        config.request_select,
        config.reply_select,
        config.exec_template,
        config.exec_user
    ));

    let mut session = SessionData::read(datafile)?;
    session.meta.starts += 1;
    let mut last_save = Instant::now();
    let mut saved_total_count = session.meta.hw_count + session.meta.ip_count;

    while !stop.load(Ordering::Relaxed) {
        let batch = sniffer.sniff_batch(config.batch_size, config.batch_timeout, stop)?;
        let mut exec_batch = ExecBatch::new();

        for pkt in &batch {
            let now = utc_timestamp();
            if let Some(event) = process_packet(
                pkt,
                &mut session,
                oui,
                config.request_select,
                config.reply_select,
                &now,
            ) {
                let line = serde_json::to_string(&event)?;
                writeln!(out, "{line}")?;
                out.flush()?;

                if let Some(template) = &config.exec_template {
                    exec_batch.spawn(
                        template,
                        &event.ip.addr,
                        &event.hw.addr,
                        config.exec_user.as_deref(),
                    )?;
                }
            }
        }

        if !exec_batch.is_empty() {
            exec_batch.wait_all(config.exec_max_runtime, stop);
        }

        session.meta.ts_last = utc_timestamp();
        session.meta.hw_count = session.hw.len();
        session.meta.ip_count = session.ip.len();
        let current_total = session.meta.hw_count + session.meta.ip_count;

        if last_save.elapsed() >= config.save_interval && current_total != saved_total_count {
            session.write(datafile)?;
            last_save = Instant::now();
            saved_total_count = current_total;
        }
    }

    // Flush unsaved changes on clean shutdown (SIGINT/SIGTERM).
    session.meta.ts_last = utc_timestamp();
    session.meta.hw_count = session.hw.len();
    session.meta.ip_count = session.ip.len();
    let current_total = session.meta.hw_count + session.meta.ip_count;
    if current_total != saved_total_count || !datafile.exists() {
        session.write(datafile)?;
    }

    Ok(())
}
