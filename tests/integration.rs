use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use arpwitch::cli::SelectMode;
use arpwitch::datafile::SessionData;
use arpwitch::engine::{run_sniffer, SniffConfig};
use arpwitch::error::Result;
use arpwitch::oui::OuiDatabase;
use arpwitch::packet::{ArpEndpoint, ArpOp, ArpPacket};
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

fn arp(op: ArpOp, src_ip: &str, src_hw: &str, dst_ip: &str) -> ArpPacket {
    ArpPacket {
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
fn end_to_end_streaming_anomaly_detection_exec_pool_and_queries() {
    let dir = tempfile::tempdir().unwrap();
    let datafile = dir.path().join("arpwitch.dat");
    let marker_file = dir.path().join("exec_ran.txt");

    let mut source = StreamPacketSource {
        packets: VecDeque::from([
            // 1. New host A -> triggers new_ip_request
            arp(ArpOp::Request, "192.168.1.10", "00:22:72:00:00:01", "192.168.1.1"),
            // 2. Immediate duplicate -> suppressed by dedup window
            arp(ArpOp::Request, "192.168.1.10", "00:22:72:00:00:01", "192.168.1.1"),
            // 3. New host B -> triggers new_ip_request
            arp(ArpOp::Request, "192.168.1.20", "00:d0:ef:11:22:33", "192.168.1.1"),
            // 4. ARP spoof / MAC change: known MAC B now claims known IP A!
            //    Previously missed by SelectMode::New because both IP A and MAC B were already known;
            //    now caught as `mac_change_reply` with `previous_hw`!
            arp(ArpOp::Reply, "192.168.1.10", "00:d0:ef:11:22:33", "192.168.1.10"),
        ]),
    };

    let oui = OuiDatabase::load_embedded();
    let stop = AtomicBool::new(false);
    let config = SniffConfig {
        request_select: SelectMode::New,
        reply_select: SelectMode::New,
        exec_template: Some(format!(
            "echo \"${{ARPWITCH_TRIGGER}} {{IP}} {{HW}}\" >> {}",
            marker_file.display()
        )),
        exec_user: None,
        exec_timeout: Duration::from_secs(5),
        exec_concurrency: 2,
        exec_cooldown: Duration::ZERO,
        dedup_window: Duration::from_millis(500),
        ignore_probes: false,
    };

    let mut output = Vec::new();
    run_sniffer(&datafile, &config, &mut source, &oui, &stop, &mut output).unwrap();

    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<serde_json::Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["trigger"], "new_ip_request");
    assert_eq!(lines[0]["iface"], "eth0");
    assert!(lines[0]["hw"]["vendor"]
        .as_str()
        .unwrap()
        .contains("American Micro-Fuel"));

    assert_eq!(lines[1]["trigger"], "new_ip_request");
    assert_eq!(lines[1]["ip"]["addr"], "192.168.1.20");

    // Verify MAC-change / flip-flop alert & gratuitous flag
    assert_eq!(lines[2]["trigger"], "mac_change_reply");
    assert_eq!(lines[2]["gratuitous"], true);
    assert_eq!(
        lines[2]["mac_change"]["previous_hw"],
        serde_json::json!(["00:22:72:00:00:01"])
    );

    // Verify background exec worker pool ran all 3 commands with ARPWITCH_* env vars
    let exec_out = std::fs::read_to_string(&marker_file).unwrap();
    assert!(exec_out.contains("new_ip_request 192.168.1.10 00:22:72:00:00:01"));
    assert!(exec_out.contains("new_ip_request 192.168.1.20 00:d0:ef:11:22:33"));
    assert!(exec_out.contains("mac_change_reply 192.168.1.10 00:d0:ef:11:22:33"));

    // Verify datafile persistence, stats, and CIDR/vendor queries
    let loaded = SessionData::read(&datafile).unwrap();
    let stats = loaded.stats();
    assert_eq!(stats.starts, 1);
    assert_eq!(stats.ip_count, 2);
    assert_eq!(stats.hw_count, 2);
    assert_eq!(stats.multi_hw_ips, 1);
    assert_eq!(stats.multi_ip_hws, 1);

    // CIDR query matches both 192.168.1.10 and 192.168.1.20
    let cidr = loaded.query("192.168.1.0/24");
    assert_eq!(cidr["ip"].as_object().unwrap().len(), 2);

    // Vendor substring query matches IGT
    let vendor = loaded.query("igt");
    assert!(vendor["hw"]["00:d0:ef:11:22:33"].is_object());
}

#[test]
fn ignore_probes_filters_zero_ip_arp_probes() {
    let dir = tempfile::tempdir().unwrap();
    let datafile = dir.path().join("probes.dat");

    let mut source = StreamPacketSource {
        packets: VecDeque::from([
            arp(ArpOp::Request, "0.0.0.0", "00:22:72:aa:bb:cc", "192.168.1.50"),
            arp(ArpOp::Request, "192.168.1.50", "00:22:72:aa:bb:cc", "192.168.1.1"),
        ]),
    };

    let oui = OuiDatabase::load_embedded();
    let stop = AtomicBool::new(false);
    let config = SniffConfig {
        ignore_probes: true,
        dedup_window: Duration::ZERO,
        ..SniffConfig::default()
    };

    let mut output = Vec::new();
    run_sniffer(&datafile, &config, &mut source, &oui, &stop, &mut output).unwrap();

    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<serde_json::Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["ip"]["addr"], "192.168.1.50");
}
