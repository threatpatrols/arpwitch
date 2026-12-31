use serde::Serialize;

use crate::cidr::format_ipv6;

pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const ETH_P_8021Q: u16 = 0x8100;

const IPPROTO_ICMPV6: u8 = 58;
const ICMPV6_NEIGHBOR_SOLICITATION: u8 = 135;
const ICMPV6_NEIGHBOR_ADVERTISEMENT: u8 = 136;
const NDP_OPT_SOURCE_LLA: u8 = 1;
const NDP_OPT_TARGET_LLA: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Arp,
    Ndp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Arp => "arp",
            Protocol::Ndp => "ndp",
        }
    }
}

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
    pub protocol: Protocol,
    pub op: ArpOp,
    pub src: ArpEndpoint,
    pub dst: ArpEndpoint,
    pub iface: Option<String>,
    pub vlan: Option<u16>,
}

impl ArpPacket {
    /// RFC 5227 ARP Probe (`0.0.0.0`) or IPv6 DAD Neighbor Solicitation (`::`).
    pub fn is_probe(&self) -> bool {
        self.src.ip == "0.0.0.0" || self.src.ip == "::"
    }

    /// Gratuitous ARP (`src.ip == dst.ip`) or unsolicited IPv6 Neighbor Advertisement.
    pub fn is_gratuitous(&self) -> bool {
        !self.is_probe() && self.src.ip == self.dst.ip
    }
}

/// Parse a raw Ethernet II frame (with optional 802.1Q VLAN tag) carrying either:
/// - IPv4-over-Ethernet ARP (`0x0806`), or
/// - IPv6 ICMPv6 Neighbor Solicitation / Neighbor Advertisement (`0x86DD`, when `include_ndp` is true).
pub fn parse_ethernet_frame(
    frame: &[u8],
    iface: Option<String>,
    include_ndp: bool,
) -> Option<ArpPacket> {
    if frame.len() < 14 {
        return None;
    }

    let eth_src_mac = &frame[6..12];
    let eth_dst_mac = &frame[0..6];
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

    match ethertype {
        ETH_P_ARP => parse_arp_payload(frame.get(offset..)?, iface, vlan),
        ETH_P_IPV6 if include_ndp => {
            parse_ipv6_ndp_payload(frame.get(offset..)?, eth_src_mac, eth_dst_mac, iface, vlan)
        }
        _ => None,
    }
}

/// Parse a raw Ethernet II ARP frame (convenience wrapper).
pub fn parse_ethernet_arp(frame: &[u8], iface: Option<String>) -> Option<ArpPacket> {
    parse_ethernet_frame(frame, iface, false)
}

fn parse_arp_payload(
    payload: &[u8],
    iface: Option<String>,
    vlan: Option<u16>,
) -> Option<ArpPacket> {
    let arp = payload.get(..28)?;
    let htype = u16::from_be_bytes([arp[0], arp[1]]);
    let ptype = u16::from_be_bytes([arp[2], arp[3]]);
    let hlen = arp[4];
    let plen = arp[5];
    let oper = u16::from_be_bytes([arp[6], arp[7]]);

    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }

    let op = match oper {
        1 => ArpOp::Request,
        2 => ArpOp::Reply,
        _ => return None,
    };

    Some(ArpPacket {
        protocol: Protocol::Arp,
        op,
        src: ArpEndpoint {
            hw: format_mac(&arp[8..14]),
            ip: format_ipv4(&arp[14..18]),
        },
        dst: ArpEndpoint {
            hw: format_mac(&arp[18..24]),
            ip: format_ipv4(&arp[24..28]),
        },
        iface,
        vlan,
    })
}

/// Parse an IPv6 packet carrying ICMPv6 Neighbor Solicitation (135) or Neighbor Advertisement (136).
fn parse_ipv6_ndp_payload(
    payload: &[u8],
    eth_src_mac: &[u8],
    eth_dst_mac: &[u8],
    iface: Option<String>,
    vlan: Option<u16>,
) -> Option<ArpPacket> {
    if payload.len() < 40 + 24 {
        return None;
    }
    let version = payload[0] >> 4;
    if version != 6 {
        return None;
    }
    let next_header = payload[6];
    if next_header != IPPROTO_ICMPV6 {
        return None;
    }

    let ipv6_src = format_ipv6(&payload[8..24]);
    let ipv6_dst = format_ipv6(&payload[24..40]);
    let icmp = &payload[40..];
    let icmp_type = icmp[0];
    let icmp_code = icmp[1];
    if icmp_code != 0 {
        return None;
    }

    let (op, opt_type) = match icmp_type {
        ICMPV6_NEIGHBOR_SOLICITATION => (ArpOp::Request, NDP_OPT_SOURCE_LLA),
        ICMPV6_NEIGHBOR_ADVERTISEMENT => (ArpOp::Reply, NDP_OPT_TARGET_LLA),
        _ => return None,
    };

    let target_ip = format_ipv6(&icmp[8..24]);
    // Extract SLLAO/TLLAO MAC from NDP options if present; fall back to Ethernet source MAC.
    let lla_mac = find_ndp_lla_option(&icmp[24..], opt_type).unwrap_or(eth_src_mac);

    let (src_ip, dst_ip) = match op {
        // NS: sender is IPv6 src (or :: for DAD), target is the queried IPv6 address.
        ArpOp::Request => (ipv6_src, target_ip),
        // NA: announced address is target_ip; if dst is all-nodes multicast (ff02::1), treat as gratuitous.
        ArpOp::Reply => {
            let dst = if ipv6_dst == "ff02::1" {
                target_ip.clone()
            } else {
                ipv6_dst
            };
            (target_ip, dst)
        }
    };

    Some(ArpPacket {
        protocol: Protocol::Ndp,
        op,
        src: ArpEndpoint {
            hw: format_mac(lla_mac),
            ip: src_ip,
        },
        dst: ArpEndpoint {
            hw: format_mac(eth_dst_mac),
            ip: dst_ip,
        },
        iface,
        vlan,
    })
}

fn find_ndp_lla_option(mut opts: &[u8], wanted_type: u8) -> Option<&[u8]> {
    while opts.len() >= 8 {
        let opt_type = opts[0];
        let opt_len_units = opts[1] as usize;
        if opt_len_units == 0 {
            break;
        }
        let byte_len = opt_len_units * 8;
        if opts.len() < byte_len {
            break;
        }
        if opt_type == wanted_type && byte_len >= 8 {
            return Some(&opts[2..8]);
        }
        opts = &opts[byte_len..];
    }
    None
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

    fn sample_ndp_na_frame() -> Vec<u8> {
        let mut frame = Vec::new();
        // Ethernet header: dst multicast, src MAC, EtherType IPv6
        frame.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&[0x00, 0x22, 0x72, 0xaa, 0xbb, 0xcc]);
        frame.extend_from_slice(&ETH_P_IPV6.to_be_bytes());
        // IPv6 header (40 bytes)
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version 6
        frame.extend_from_slice(&32u16.to_be_bytes()); // payload len
        frame.push(IPPROTO_ICMPV6); // next header
        frame.push(255); // hop limit
                         // src fe80::1
        frame.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // dst ff02::1 (all-nodes multicast)
        frame.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // ICMPv6 Neighbor Advertisement (24 bytes + 8-byte TLLAO option)
        frame.push(ICMPV6_NEIGHBOR_ADVERTISEMENT);
        frame.push(0); // code
        frame.extend_from_slice(&[0, 0]); // checksum
        frame.extend_from_slice(&[0x20, 0, 0, 0]); // flags
                                                   // target fe80::1
        frame.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // TLLAO option (type=2, len=1 (8 bytes), mac)
        frame.push(NDP_OPT_TARGET_LLA);
        frame.push(1);
        frame.extend_from_slice(&[0x00, 0x22, 0x72, 0xaa, 0xbb, 0xcc]);
        frame
    }

    #[test]
    fn parses_standard_arp_request() {
        let frame = sample_arp_frame(1, None, [192, 168, 1, 1], [192, 168, 1, 254]);
        let pkt = parse_ethernet_arp(&frame, Some("eth0".to_string())).expect("valid ARP request");
        assert_eq!(pkt.protocol, Protocol::Arp);
        assert_eq!(pkt.op, ArpOp::Request);
        assert_eq!(pkt.src.hw, "cc:32:e5:00:00:01");
        assert_eq!(pkt.src.ip, "192.168.1.1");
        assert_eq!(pkt.dst.ip, "192.168.1.254");
        assert_eq!(pkt.iface.as_deref(), Some("eth0"));
    }

    #[test]
    fn parses_vlan_tagged_gratuitous_and_probe_frames() {
        let garp = sample_arp_frame(2, Some(42), [10, 0, 0, 5], [10, 0, 0, 5]);
        let pkt = parse_ethernet_arp(&garp, None).expect("valid VLAN GARP");
        assert_eq!(pkt.vlan, Some(42));
        assert!(pkt.is_gratuitous());

        let probe = sample_arp_frame(1, None, [0, 0, 0, 0], [10, 0, 0, 5]);
        let pkt = parse_ethernet_arp(&probe, None).expect("valid ARP probe");
        assert!(pkt.is_probe());
    }

    #[test]
    fn parses_ipv6_ndp_neighbor_advertisement_when_enabled() {
        let frame = sample_ndp_na_frame();
        assert!(parse_ethernet_frame(&frame, None, false).is_none());
        let pkt =
            parse_ethernet_frame(&frame, Some("eth0".to_string()), true).expect("valid NDP NA");
        assert_eq!(pkt.protocol, Protocol::Ndp);
        assert_eq!(pkt.op, ArpOp::Reply);
        assert_eq!(pkt.src.ip, "fe80::1");
        assert_eq!(pkt.src.hw, "00:22:72:aa:bb:cc");
        assert!(pkt.is_gratuitous());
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
