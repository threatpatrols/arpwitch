use serde::Serialize;

pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_8021Q: u16 = 0x8100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ArpOp {
    Request,
    Reply,
}

impl ArpOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            ArpOp::Request => "request",
            ArpOp::Reply => "reply",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ArpEndpoint {
    pub hw: String,
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    pub op: ArpOp,
    pub src: ArpEndpoint,
    pub dst: ArpEndpoint,
    pub iface: Option<String>,
    pub vlan: Option<u16>,
}

impl ArpPacket {
    /// RFC 5227 ARP Probe: sender IP is `0.0.0.0` (used for Duplicate Address Detection).
    pub fn is_probe(&self) -> bool {
        self.src.ip == "0.0.0.0"
    }

    /// Gratuitous ARP: sender IP equals target IP (announcing or updating an IP->MAC mapping).
    pub fn is_gratuitous(&self) -> bool {
        !self.is_probe() && self.src.ip == self.dst.ip
    }
}

/// Parse a raw Ethernet II frame (with optional 802.1Q VLAN tag) carrying an IPv4-over-Ethernet
/// ARP request or reply. Returns `None` for non-ARP frames or non-request/reply ARP ops.
pub fn parse_ethernet_arp(frame: &[u8], iface: Option<String>) -> Option<ArpPacket> {
    if frame.len() < 14 {
        return None;
    }

    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    let mut vlan = None;

    // Handle single 802.1Q VLAN tag
    if ethertype == ETH_P_8021Q {
        if frame.len() < 18 {
            return None;
        }
        let tci = u16::from_be_bytes([frame[14], frame[15]]);
        vlan = Some(tci & 0x0fff);
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        offset = 18;
    }

    if ethertype != ETH_P_ARP {
        return None;
    }

    let arp = frame.get(offset..offset + 28)?;
    let htype = u16::from_be_bytes([arp[0], arp[1]]);
    let ptype = u16::from_be_bytes([arp[2], arp[3]]);
    let hlen = arp[4];
    let plen = arp[5];
    let oper = u16::from_be_bytes([arp[6], arp[7]]);

    // Ethernet (1), IPv4 (0x0800), 6-byte MAC, 4-byte IPv4
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }

    let op = match oper {
        1 => ArpOp::Request,
        2 => ArpOp::Reply,
        _ => return None,
    };

    let src = ArpEndpoint {
        hw: format_mac(&arp[8..14]),
        ip: format_ipv4(&arp[14..18]),
    };
    let dst = ArpEndpoint {
        hw: format_mac(&arp[18..24]),
        ip: format_ipv4(&arp[24..28]),
    };

    Some(ArpPacket {
        op,
        src,
        dst,
        iface,
        vlan,
    })
}

pub fn format_mac(bytes: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub fn format_ipv4(bytes: &[u8]) -> String {
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_arp_frame(op: u16, vlan: Option<u16>, spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        frame.extend_from_slice(&[0xcc, 0x32, 0xe5, 0x00, 0x00, 0x01]);
        if let Some(vid) = vlan {
            frame.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&ETH_P_ARP.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(6);
        frame.push(4);
        frame.extend_from_slice(&op.to_be_bytes());
        frame.extend_from_slice(&[0xcc, 0x32, 0xe5, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&spa);
        frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&tpa);
        frame
    }

    #[test]
    fn parses_standard_arp_request() {
        let frame = sample_arp_frame(1, None, [192, 168, 1, 1], [192, 168, 1, 254]);
        let pkt = parse_ethernet_arp(&frame, Some("eth0".to_string())).expect("valid ARP request");
        assert_eq!(pkt.op, ArpOp::Request);
        assert_eq!(pkt.src.hw, "cc:32:e5:00:00:01");
        assert_eq!(pkt.src.ip, "192.168.1.1");
        assert_eq!(pkt.dst.ip, "192.168.1.254");
        assert_eq!(pkt.iface.as_deref(), Some("eth0"));
        assert_eq!(pkt.vlan, None);
        assert!(!pkt.is_probe());
        assert!(!pkt.is_gratuitous());
    }

    #[test]
    fn parses_vlan_tagged_gratuitous_and_probe_frames() {
        let garp = sample_arp_frame(2, Some(42), [10, 0, 0, 5], [10, 0, 0, 5]);
        let pkt = parse_ethernet_arp(&garp, None).expect("valid VLAN GARP");
        assert_eq!(pkt.op, ArpOp::Reply);
        assert_eq!(pkt.vlan, Some(42));
        assert!(pkt.is_gratuitous());
        assert!(!pkt.is_probe());

        let probe = sample_arp_frame(1, None, [0, 0, 0, 0], [10, 0, 0, 5]);
        let pkt = parse_ethernet_arp(&probe, None).expect("valid ARP probe");
        assert!(pkt.is_probe());
        assert!(!pkt.is_gratuitous());
    }

    #[test]
    fn rejects_non_arp_or_truncated_frames() {
        assert!(parse_ethernet_arp(&[0u8; 10], None).is_none());
        let mut frame = sample_arp_frame(1, None, [192, 168, 1, 1], [192, 168, 1, 2]);
        frame[12] = 0x08;
        frame[13] = 0x00;
        assert!(parse_ethernet_arp(&frame, None).is_none());
    }
}
