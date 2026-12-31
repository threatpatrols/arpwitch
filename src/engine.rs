use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::cidr::CidrFilter;
use crate::cli::{ExecTriggerFilter, SelectMode};
use crate::datafile::{utc_timestamp, AddressObservation, SessionData};
use crate::error::Result;
use crate::exec::{ExecContext, ExecPool, DEFAULT_EXEC_CONCURRENCY, DEFAULT_EXEC_MAX_RUNTIME};
use crate::logger;
use crate::oui::OuiDatabase;
use crate::packet::{ArpEndpoint, ArpOp, ArpPacket, Protocol};
use crate::sniffer::{NextPacket, PacketSource};

pub const DEFAULT_DEDUP_WINDOW: Duration = Duration::from_millis(250);
const POLL_SLICE: Duration = Duration::from_millis(250);
const FLUSH_DEBOUNCE: Duration = Duration::from_secs(2);
const FLUSH_MAX_AGE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IpEvent {
    pub addr: String,
    pub new: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HwEvent {
    pub addr: String,
    pub new: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MacChangeAlert {
    pub previous_hw: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PacketEvent {
    pub ts: String,
    pub protocol: Protocol,
    pub op: ArpOp,
    pub ip: IpEvent,
    pub hw: HwEvent,
    pub dst: ArpEndpoint,
    pub trigger: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    #[serde(skip_serializing_if = "is_false")]
    pub gratuitous: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub probe: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_change: Option<MacChangeAlert>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone)]
pub struct SniffConfig {
    pub request_select: SelectMode,
    pub reply_select: SelectMode,
    pub cidr_filter: CidrFilter,
    pub exec_template: Option<String>,
    pub exec_on: Vec<ExecTriggerFilter>,
    pub exec_user: Option<String>,
    pub exec_timeout: Duration,
    pub exec_concurrency: usize,
    pub exec_cooldown: Duration,
    pub dedup_window: Duration,
    pub ignore_probes: bool,
    pub oui_file: Option<PathBuf>,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            request_select: SelectMode::New,
            reply_select: SelectMode::New,
            cidr_filter: CidrFilter::default(),
            exec_template: None,
            exec_on: Vec::new(),
            exec_user: None,
            exec_timeout: DEFAULT_EXEC_MAX_RUNTIME,
            exec_concurrency: DEFAULT_EXEC_CONCURRENCY,
            exec_cooldown: Duration::ZERO,
            dedup_window: DEFAULT_DEDUP_WINDOW,
            ignore_probes: false,
            oui_file: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    protocol: Protocol,
    op: ArpOp,
    src_ip: String,
    src_hw: String,
    dst_ip: String,
    dst_hw: String,
}

impl DedupKey {
    fn from_packet(pkt: &ArpPacket) -> Self {
        Self {
            protocol: pkt.protocol,
            op: pkt.op,
            src_ip: pkt.src.ip.clone(),
            src_hw: pkt.src.hw.clone(),
            dst_ip: pkt.dst.ip.clone(),
            dst_hw: pkt.dst.hw.clone(),
        }
    }
}

/// Update `session` with `packet` and return an enriched `PacketEvent` if the packet matches
/// the configured selection rules (including ARP/NDP MAC-change / flip-flop detection).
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
    let is_probe = packet.is_probe();
    let is_gratuitous = packet.is_gratuitous();

    let mac_change = if !is_probe {
        session.ip.get(ip_addr).and_then(|known_hws| {
            if !known_hws.is_empty() && !known_hws.contains_key(hw_addr) {
                Some(MacChangeAlert {
                    previous_hw: known_hws.keys().cloned().collect(),
                })
            } else {
                None
            }
        })
    } else {
        None
    };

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
    hw_obs.hw_vendor = hw_vendor.clone();

    let trigger = match packet.op {
        ArpOp::Request => match request_select {
            SelectMode::All => Some("all_request"),
            SelectMode::New if ip_is_new => Some("new_ip_request"),
            SelectMode::New if mac_change.is_some() => Some("mac_change_request"),
            SelectMode::New if hw_is_new => Some("new_hw_request"),
            _ => None,
        },
        ArpOp::Reply => match reply_select {
            SelectMode::All => Some("all_reply"),
            SelectMode::New if ip_is_new => Some("new_ip_reply"),
            SelectMode::New if mac_change.is_some() => Some("mac_change_reply"),
            SelectMode::New if hw_is_new => Some("new_hw_reply"),
            _ => None,
        },
    }?;

    Some(PacketEvent {
        ts: now.to_string(),
        protocol: packet.protocol,
        op: packet.op,
        ip: IpEvent {
            addr: ip_addr.clone(),
            new: ip_is_new,
        },
        hw: HwEvent {
            addr: hw_addr.clone(),
            new: hw_is_new,
            vendor: hw_vendor,
        },
        dst: packet.dst.clone(),
        trigger,
        iface: packet.iface.clone(),
        vlan: packet.vlan,
        gratuitous: is_gratuitous,
        probe: is_probe,
        mac_change,
    })
}

pub fn run_sniffer<W: Write>(
    datafile: &Path,
    config: &SniffConfig,
    sniffer: &mut dyn PacketSource,
    oui: &mut OuiDatabase,
    stop: &AtomicBool,
    reload: &AtomicBool,
    out: &mut W,
) -> Result<()> {
    logger::debug(format!(
        "run_sniffer(datafile={}, request={:?}, reply={:?}, exec={:?}, exec_on={:?}, concurrency={}, timeout={}s, cooldown={}s, dedup={}ms)",
        datafile.display(),
        config.request_select,
        config.reply_select,
        config.exec_template,
        config.exec_on,
        config.exec_concurrency,
        config.exec_timeout.as_secs(),
        config.exec_cooldown.as_secs(),
        config.dedup_window.as_millis()
    ));

    let mut exec_pool = match &config.exec_template {
        Some(template) => Some(ExecPool::start(
            template.clone(),
            config.exec_user.clone(),
            config.exec_concurrency,
            config.exec_timeout,
            config.exec_cooldown,
        )?),
        None => None,
    };

    let mut session = SessionData::read(datafile)?;
    session.meta.starts += 1;
    let mut dirty_since: Option<Instant> = Some(Instant::now());
    let mut last_dirty: Option<Instant> = Some(Instant::now());
    let mut dedup_cache: HashMap<DedupKey, Instant> = HashMap::new();

    while !stop.load(Ordering::Relaxed) {
        // SIGHUP: immediately flush datafile and reload --oui-file without interrupting capture.
        if reload.swap(false, Ordering::SeqCst) {
            logger::info("SIGHUP received: flushing datafile and reloading OUI database");
            session.meta.ts_last = utc_timestamp();
            session.meta.hw_count = session.hw.len();
            session.meta.ip_count = session.ip.len();
            if let Err(err) = session.write(datafile) {
                logger::error(format!("SIGHUP datafile flush failed: {err}"));
            } else {
                dirty_since = None;
                last_dirty = None;
            }
            if let Some(oui_path) = &config.oui_file {
                match OuiDatabase::load(Some(oui_path)) {
                    Ok(reloaded) => {
                        logger::info(format!(
                            "reloaded {} OUI entries from {}",
                            reloaded.len(),
                            oui_path.display()
                        ));
                        *oui = reloaded;
                    }
                    Err(err) => {
                        logger::error(format!(
                            "SIGHUP failed to reload OUI file {}: {err}",
                            oui_path.display()
                        ));
                    }
                }
            }
        }

        match sniffer.next_packet(POLL_SLICE, stop)? {
            NextPacket::Packet(pkt) => {
                if config.ignore_probes && pkt.is_probe() {
                    continue;
                }
                if !config.cidr_filter.allows(&pkt.src.ip) {
                    continue;
                }

                if !config.dedup_window.is_zero() {
                    let now_inst = Instant::now();
                    let key = DedupKey::from_packet(&pkt);
                    if let Some(prev) = dedup_cache.get(&key) {
                        if now_inst.duration_since(*prev) < config.dedup_window {
                            continue;
                        }
                    }
                    dedup_cache.insert(key, now_inst);
                    if dedup_cache.len() > 4_096 {
                        let win = config.dedup_window;
                        dedup_cache.retain(|_, ts| now_inst.duration_since(*ts) < win);
                    }
                }

                let now = utc_timestamp();
                let event = process_packet(
                    &pkt,
                    &mut session,
                    oui,
                    config.request_select,
                    config.reply_select,
                    &now,
                );
                let mark = Instant::now();
                dirty_since.get_or_insert(mark);
                last_dirty = Some(mark);

                if let Some(event) = event {
                    let line = serde_json::to_string(&event)?;
                    if let Err(err) = writeln!(out, "{line}").and_then(|()| out.flush()) {
                        if err.kind() == io::ErrorKind::BrokenPipe {
                            logger::debug("stdout closed (BrokenPipe), exiting cleanly");
                            break;
                        }
                        return Err(err.into());
                    }

                    if let Some(pool) = exec_pool.as_mut() {
                        if ExecTriggerFilter::matches_trigger(&config.exec_on, event.trigger) {
                            let ctx = ExecContext {
                                protocol: event.protocol.as_str().to_string(),
                                ip: event.ip.addr.clone(),
                                hw: event.hw.addr.clone(),
                                dst_ip: event.dst.ip.clone(),
                                dst_hw: event.dst.hw.clone(),
                                op: event.op.as_str().to_string(),
                                trigger: event.trigger.to_string(),
                                ts_utc: event.ts.clone(),
                                vendor: event.hw.vendor.clone(),
                                iface: event.iface.clone(),
                            };
                            pool.submit(ctx)?;
                        }
                    }
                }
            }
            NextPacket::Timeout => {}
            NextPacket::Eof => break,
        }

        if let (Some(first_dirty), Some(recent_dirty)) = (dirty_since, last_dirty) {
            if recent_dirty.elapsed() >= FLUSH_DEBOUNCE || first_dirty.elapsed() >= FLUSH_MAX_AGE {
                session.meta.ts_last = utc_timestamp();
                session.meta.hw_count = session.hw.len();
                session.meta.ip_count = session.ip.len();
                session.write(datafile)?;
                dirty_since = None;
                last_dirty = None;
            }
        }
    }

    if let Some(pool) = exec_pool {
        pool.shutdown(stop.load(Ordering::Relaxed));
    }

    if dirty_since.is_some() || !datafile.exists() {
        session.meta.ts_last = utc_timestamp();
        session.meta.hw_count = session.hw.len();
        session.meta.ip_count = session.ip.len();
        session.write(datafile)?;
    }

    Ok(())
}
