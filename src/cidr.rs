use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::{ArpWitchError, Result};

/// An IPv4 or IPv6 CIDR network prefix (e.g. `192.168.1.0/24` or `fe80::/10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpNet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpNet::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (IpNet::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }

    pub fn contains_str(&self, ip_str: &str) -> bool {
        ip_str
            .parse::<IpAddr>()
            .map(|ip| self.contains(ip))
            .unwrap_or(false)
    }
}

impl FromStr for IpNet {
    type Err = ArpWitchError;

    fn from_str(s: &str) -> Result<Self> {
        let (addr_str, prefix_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| ArpWitchError::Other(format!("invalid CIDR '{s}': missing '/'")))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| ArpWitchError::Other(format!("invalid CIDR prefix in '{s}'")))?;
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| ArpWitchError::Other(format!("invalid IP address in CIDR '{s}'")))?;

        match addr {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ArpWitchError::Other(format!(
                        "IPv4 CIDR prefix out of range (0..=32): '{s}'"
                    )));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
                };
                Ok(IpNet::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ArpWitchError::Other(format!(
                        "IPv6 CIDR prefix out of range (0..=128): '{s}'"
                    )));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX.checked_shl(128 - prefix).unwrap_or(0)
                };
                Ok(IpNet::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }
}

/// Include/exclude CIDR filter for observed source IPs.
#[derive(Debug, Clone, Default)]
pub struct CidrFilter {
    pub include: Vec<IpNet>,
    pub exclude: Vec<IpNet>,
}

impl CidrFilter {
    pub fn from_strings(include: &[String], exclude: &[String]) -> Result<Self> {
        let mut inc = Vec::with_capacity(include.len());
        for s in include {
            inc.push(s.parse()?);
        }
        let mut exc = Vec::with_capacity(exclude.len());
        for s in exclude {
            exc.push(s.parse()?);
        }
        Ok(Self {
            include: inc,
            exclude: exc,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// Returns `true` if `ip_str` passes the include/exclude CIDR rules.
    pub fn allows(&self, ip_str: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return false;
        };
        if !self.include.is_empty() && !self.include.iter().any(|net| net.contains(ip)) {
            return false;
        }
        if self.exclude.iter().any(|net| net.contains(ip)) {
            return false;
        }
        true
    }
}

pub fn format_ipv6(bytes: &[u8]) -> String {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&bytes[..16]);
    Ipv6Addr::from(octets).to_string()
}

pub fn is_unspecified_ip(ip_str: &str) -> bool {
    ip_str == Ipv4Addr::UNSPECIFIED.to_string() || ip_str == Ipv6Addr::UNSPECIFIED.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_cidrs_and_filters_correctly() {
        let filter = CidrFilter::from_strings(
            &["192.168.0.0/16".to_string(), "fe80::/10".to_string()],
            &["192.168.99.0/24".to_string()],
        )
        .unwrap();

        assert!(filter.allows("192.168.1.5"));
        assert!(!filter.allows("192.168.99.5"));
        assert!(!filter.allows("10.0.0.1"));
        assert!(filter.allows("fe80::1"));
        assert!(!filter.allows("2001:db8::1"));
    }
}
