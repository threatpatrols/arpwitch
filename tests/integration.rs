use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use arpwitch::cidr::CidrFilter;
use arpwitch::cli::{ExecTriggerFilter, SelectMode};
use arpwitch::datafile::{format_query_table, SessionData};
use arpwitch::engine::{run_sniffer, SniffConfig};
use arpwitch::error::Result;
use arpwitch::oui::OuiDatabase;
use arpwitch::packet::{ArpEndpoint, ArpOp, ArpPacket, Protocol};
use arpwitch::sniffer::{NextPacket, PacketSource};

struct StreamPacketSource {
    packets: VecDeque<ArpPacket>,
}

impl PacketSource for StreamPacketSource {
    fn next_packet(&mut self, _timeout: Duration, _stop: &AtomicBool) -> Result<NextPacket> {
        match self.packets.pop_front() {
            Some(pkt) => Ok(NextPacket::Packet(pkt)),
            None => Ok(NextPacket::Eof),
        }
    }
}

fn pkt(proto: Protocol, op: ArpOp, src_ip: &str, src_hw: &str, dst_ip: &str) -> ArpPacket {
    ArpPacket {
        protocol: proto,
        op,
        src: ArpEndpoint {
            hw: src_hw.to_string(),
            ip: src_ip.to_string(),
        },
        dst: ArpEndpoint {
            hw: "00:00:00:00:00:00".to_string(),
            ip: dst_ip.to_string(),
        },
        iface: Some("eth0".to_string()),
        vlan: None,
    }
}

#[test]
fn end_to_end_streaming_anomaly_detection_exec_on_cidr_and_ndp() {
    let dir = tempfile::tempdir().unwrap();
    let datafile = dir.path().join("arpwitch.dat");
    let marker_file = dir.path().join("exec_ran.txt");

    let mut source = StreamPacketSource {
        packets: VecDeque::from([
            // 1. Excluded subnet -> dropped by --cidr-exclude
            pkt(
                Protocol::Arp,
                ArpOp::Request,
                "172.17.0.2",
                "02:42:ac:11:00:02",
                "172.17.0.1",
            ),
            // 2. New host A -> triggers new_ip_request (stdout only; exec-on filters to mac_change)
            pkt(
                Protocol::Arp,
                ArpOp::Request,
                "192.168.1.10",
                "00:22:72:00:00:01",
                "192.168.1.1",
            ),
            // 3. Immediate duplicate -> suppressed by dedup window
            pkt(
                Protocol::Arp,
                ArpOp::Request,
                "192.168.1.10",
                "00:22:72:00:00:01",
                "192.168.1.1",
            ),
            // 4. New host B -> triggers new_ip_request
            pkt(
                Protocol::Arp,
                ArpOp::Request,
                "192.168.1.20",
                "00:d0:ef:11:22:33",
                "192.168.1.1",
            ),
            // 5. ARP spoof / MAC change: known MAC B now claims known IP A -> triggers mac_change_reply AND fires --exec!
            pkt(
                Protocol::Arp,
                ArpOp::Reply,
                "192.168.1.10",
                "00:d0:ef:11:22:33",
                "192.168.1.10",
            ),
            // 6. IPv6 NDP Neighbor Advertisement -> triggers new_ip_reply with protocol=ndp
            pkt(
                Protocol::Ndp,
                ArpOp::Reply,
                "fe80::1",
                "00:22:72:00:00:01",
                "fe80::1",
            ),
        ]),
    };

    let mut oui = OuiDatabase::load_embedded();
    let stop = AtomicBool::new(false);
    let reload = AtomicBool::new(false);
    let cidr_filter = CidrFilter::from_strings(
        &["192.168.1.0/24".to_string(), "fe80::/10".to_string()],
        &["172.17.0.0/16".to_string()],
    )
    .unwrap();

    let config = SniffConfig {
        request_select: SelectMode::New,
        reply_select: SelectMode::New,
        cidr_filter,
        exec_template: Some(format!(
            "echo \"${{ARPWITCH_PROTOCOL}} ${{ARPWITCH_TRIGGER}} {{IP}} {{HW}}\" >> {}",
            marker_file.display()
        )),
        exec_on: vec![ExecTriggerFilter::MacChange],
        exec_user: None,
        exec_timeout: Duration::from_secs(5),
        exec_concurrency: 2,
        exec_cooldown: Duration::ZERO,
        dedup_window: Duration::from_millis(500),
        ignore_probes: false,
        oui_file: None,
    };

    let mut output = Vec::new();
    run_sniffer(
        &datafile,
        &config,
        &mut source,
        &mut oui,
        &stop,
        &reload,
        &mut output,
    )
    .unwrap();

    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<serde_json::Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // 4 events emitted: host A, host B, mac_change on A, and IPv6 NDP fe80::1 (172.17.0.2 & dup skipped)
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["protocol"], "arp");
    assert_eq!(lines[0]["trigger"], "new_ip_request");
    assert_eq!(lines[2]["trigger"], "mac_change_reply");
    assert_eq!(
        lines[2]["mac_change"]["previous_hw"],
        serde_json::json!(["00:22:72:00:00:01"])
    );
    assert_eq!(lines[3]["protocol"], "ndp");
    assert_eq!(lines[3]["ip"]["addr"], "fe80::1");

    // Verify --exec-on mac_change fired ONLY for the MAC-change event
    let exec_out = std::fs::read_to_string(&marker_file).unwrap();
    let exec_lines: Vec<&str> = exec_out.lines().collect();
    assert_eq!(exec_lines.len(), 1);
    assert_eq!(
        exec_lines[0],
        "arp mac_change_reply 192.168.1.10 00:d0:ef:11:22:33"
    );

    // Verify datafile persistence, stats, IPv4/IPv6 CIDR queries, and table formatting
    let loaded = SessionData::read(&datafile).unwrap();
    assert_eq!(loaded.stats().ip_count, 3);
    assert_eq!(
        loaded.query("192.168.1.0/24")["ip"]
            .as_object()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        loaded.query("fe80::/10")["ip"].as_object().unwrap().len(),
        1
    );
    let table = format_query_table(&loaded.query("fe80::1"));
    assert!(table.contains("fe80::1"));
}

#[test]
fn sighup_reloads_oui_file_and_flushes_datafile() {
    let dir = tempfile::tempdir().unwrap();
    let datafile = dir.path().join("sighup.dat");
    let oui_path = dir.path().join("custom.oui");
    std::fs::write(&oui_path, "AABBCC\tUpdated Vendor Corp\n").unwrap();

    let mut source = StreamPacketSource {
        packets: VecDeque::from([pkt(
            Protocol::Arp,
            ArpOp::Request,
            "10.0.0.5",
            "aa:bb:cc:01:02:03",
            "10.0.0.1",
        )]),
    };

    let mut oui = OuiDatabase::from_text("AABBCC\tOld Vendor");
    let stop = AtomicBool::new(false);
    // Pre-trigger SIGHUP before the loop reads the packet
    let reload = AtomicBool::new(true);
    let config = SniffConfig {
        oui_file: Some(oui_path),
        dedup_window: Duration::ZERO,
        ..SniffConfig::default()
    };

    let mut output = Vec::new();
    run_sniffer(
        &datafile,
        &config,
        &mut source,
        &mut oui,
        &stop,
        &reload,
        &mut output,
    )
    .unwrap();

    let out_str = String::from_utf8(output).unwrap();
    let event: serde_json::Value = serde_json::from_str(out_str.trim()).unwrap();
    assert_eq!(event["hw"]["vendor"], "Updated Vendor Corp");
    assert!(!reload.load(std::sync::atomic::Ordering::Relaxed));
}

#[test]
fn ignore_probes_filters_zero_ip_arp_and_ipv6_dad_probes() {
    let dir = tempfile::tempdir().unwrap();
    let datafile = dir.path().join("probes.dat");

    let mut source = StreamPacketSource {
        packets: VecDeque::from([
            pkt(
                Protocol::Arp,
                ArpOp::Request,
                "0.0.0.0",
                "00:22:72:aa:bb:cc",
                "192.168.1.50",
            ),
            pkt(
                Protocol::Ndp,
                ArpOp::Request,
                "::",
                "00:22:72:aa:bb:cc",
                "fe80::50",
            ),
            pkt(
                Protocol::Arp,
                ArpOp::Request,
                "192.168.1.50",
                "00:22:72:aa:bb:cc",
                "192.168.1.1",
            ),
        ]),
    };

    let mut oui = OuiDatabase::load_embedded();
    let stop = AtomicBool::new(false);
    let reload = AtomicBool::new(false);
    let config = SniffConfig {
        ignore_probes: true,
        dedup_window: Duration::ZERO,
        ..SniffConfig::default()
    };

    let mut output = Vec::new();
    run_sniffer(
        &datafile,
        &config,
        &mut source,
        &mut oui,
        &stop,
        &reload,
        &mut output,
    )
    .unwrap();

    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<serde_json::Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["ip"]["addr"], "192.168.1.50");
}
