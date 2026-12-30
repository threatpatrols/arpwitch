use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arpwitch::cli::SelectMode;
use arpwitch::datafile::SessionData;
use arpwitch::engine::{run_sniffer, SniffConfig};
use arpwitch::error::Result;
use arpwitch::oui::OuiDatabase;
use arpwitch::packet::{ArpEndpoint, ArpOp, ArpPacket};
use arpwitch::sniffer::PacketSource;

struct MockPacketSource {
    batches: VecDeque<Vec<ArpPacket>>,
}

impl PacketSource for MockPacketSource {
    fn sniff_batch(
        &mut self,
        _max_packets: usize,
        _timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<Vec<ArpPacket>> {
        match self.batches.pop_front() {
            Some(batch) => Ok(batch),
            None => {
                stop.store(true, Ordering::SeqCst);
                Ok(Vec::new())
            }
        }
    }
}

fn arp(op: ArpOp, ip: &str, hw: &str) -> ArpPacket {
    ArpPacket {
        op,
        src: ArpEndpoint {
            hw: hw.to_string(),
            ip: ip.to_string(),
        },
        dst: ArpEndpoint {
            hw: "00:00:00:00:00:00".to_string(),
            ip: "192.168.1.254".to_string(),
        },
    }
}

#[test]
fn end_to_end_sniff_filter_persist_and_query() {
    let dir = tempfile::tempdir().unwrap();
    let datafile = dir.path().join("arpwitch.dat");
    let marker_file = dir.path().join("exec_ran.txt");

    let mut source = MockPacketSource {
        batches: VecDeque::from([vec![
            // First time seeing 192.168.1.10 / 00:22:72:00:00:01 -> triggers new_ip_request
            arp(ArpOp::Request, "192.168.1.10", "00:22:72:00:00:01"),
            // Duplicate -> should NOT trigger under SelectMode::New
            arp(ArpOp::Request, "192.168.1.10", "00:22:72:00:00:01"),
            // Same IP, new MAC -> triggers new_hw_reply
            arp(ArpOp::Reply, "192.168.1.10", "00:d0:ef:11:22:33"),
        ]]),
    };

    let oui = OuiDatabase::load_embedded();
    let stop = AtomicBool::new(false);
    let config = SniffConfig {
        save_interval: Duration::from_secs(0),
        request_select: SelectMode::New,
        reply_select: SelectMode::New,
        exec_template: Some(format!(
            "echo '{{IP}} {{HW}}' >> {}",
            marker_file.display()
        )),
        exec_user: None,
        batch_size: 16,
        batch_timeout: Duration::from_millis(50),
        exec_max_runtime: Duration::from_secs(5),
    };

    let mut output = Vec::new();
    run_sniffer(&datafile, &config, &mut source, &oui, &stop, &mut output).unwrap();

    // Verify NDJSON stdout events
    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<serde_json::Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["op"], "request");
    assert_eq!(lines[0]["trigger"], "new_ip_request");
    assert_eq!(lines[0]["ip"]["new"], true);
    assert_eq!(lines[0]["hw"]["new"], true);

    assert_eq!(lines[1]["op"], "reply");
    assert_eq!(lines[1]["trigger"], "new_hw_reply");
    assert_eq!(lines[1]["ip"]["new"], false);
    assert_eq!(lines[1]["hw"]["new"], true);

    // Verify --exec ran for both triggered events
    let exec_out = std::fs::read_to_string(&marker_file).unwrap();
    assert!(exec_out.contains("192.168.1.10 00:22:72:00:00:01"));
    assert!(exec_out.contains("192.168.1.10 00:d0:ef:11:22:33"));

    // Verify persisted datafile & query API
    let loaded = SessionData::read(&datafile).unwrap();
    assert_eq!(loaded.meta.starts, 1);
    assert_eq!(loaded.meta.ip_count, 1);
    assert_eq!(loaded.meta.hw_count, 2);

    let ip_query = loaded.query("192.168.1.10");
    assert_eq!(
        ip_query["ip"]["192.168.1.10"]["00:22:72:00:00:01"]["count"],
        2
    );
    assert!(ip_query["ip"]["192.168.1.10"]["00:22:72:00:00:01"]["hw_vendor"]
        .as_str()
        .unwrap()
        .contains("American Micro-Fuel"));

    // Query by MAC with dash separators and uppercase
    let hw_query = loaded.query("00-D0-EF-11-22-33");
    assert_eq!(
        hw_query["hw"]["00:d0:ef:11:22:33"]["192.168.1.10"]["count"],
        1
    );
    assert_eq!(
        hw_query["hw"]["00:d0:ef:11:22:33"]["192.168.1.10"]["hw_vendor"],
        "IGT"
    );

    // Query missing address returns empty JSON object
    assert_eq!(loaded.query("10.0.0.1"), serde_json::json!({}));
}
