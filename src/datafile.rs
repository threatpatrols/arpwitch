use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::logger;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn utc_timestamp() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}

pub fn short_timestamp(ts: &str) -> String {
    ts.replace("+00:00", "")
        .replace(':', "")
        .replace('-', "")
        .replace('T', "Z")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetaData {
    pub arpwitch: String,
    pub starts: u64,
    pub ts_first: String,
    pub ts_last: String,
    pub hw_count: usize,
    pub ip_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddressObservation {
    pub count: u64,
    pub ts_first: String,
    pub ts_last: String,
    pub hw_vendor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionData {
    pub meta: MetaData,
    #[serde(default)]
    pub ip: BTreeMap<String, BTreeMap<String, AddressObservation>>,
    #[serde(default)]
    pub hw: BTreeMap<String, BTreeMap<String, AddressObservation>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DatafileStats {
    pub arpwitch: String,
    pub starts: u64,
    pub ts_first: String,
    pub ts_last: String,
    pub ip_count: usize,
    pub hw_count: usize,
    pub total_observations: u64,
    pub multi_hw_ips: usize,
    pub multi_ip_hws: usize,
}

impl SessionData {
    pub fn new(now: &str) -> Self {
        Self {
            meta: MetaData {
                arpwitch: VERSION.to_string(),
                starts: 0,
                ts_first: now.to_string(),
                ts_last: now.to_string(),
                hw_count: 0,
                ip_count: 0,
            },
            ip: BTreeMap::new(),
            hw: BTreeMap::new(),
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        logger::debug(format!("ArpWitchDataFile.read(filename={})", path.display()));
        let data = if path.is_file() {
            let content = fs::read_to_string(path)?;
            let parsed: SessionData = serde_json::from_str(&content)?;
            logger::debug("ArpWitchDataFile.read() - data file loaded");
            parsed
        } else {
            logger::warning("ArpWitchDataFile.read() - no existing data file found");
            Self::new(&utc_timestamp())
        };

        logger::debug(format!("arpwitch: {}", data.meta.arpwitch));
        logger::debug(format!("starts: {}", data.meta.starts));
        logger::debug(format!("ts_first: {}", data.meta.ts_first));
        logger::debug(format!("ts_last: {}", data.meta.ts_last));
        logger::debug(format!("hw_count: {}", data.meta.hw_count));
        logger::debug(format!("ip_count: {}", data.meta.ip_count));

        Ok(data)
    }

    /// Atomically write the datafile as JSON (write temp file in same directory, sync, then rename).
    pub fn write(&self, path: &Path) -> Result<()> {
        logger::debug(format!(
            "ArpWitchDataFile.write(filename={}, data=<data>)",
            path.display()
        ));

        let serialized = serde_json::to_string(self)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("arpwitch.dat");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

        {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;

        logger::debug("ArpWitchDataFile.write() - datafile written");
        Ok(())
    }

    pub fn stats(&self) -> DatafileStats {
        let total_observations: u64 = self
            .ip
            .values()
            .flat_map(|m| m.values())
            .map(|o| o.count)
            .sum();
        let multi_hw_ips = self.ip.values().filter(|m| m.len() > 1).count();
        let multi_ip_hws = self.hw.values().filter(|m| m.len() > 1).count();
        DatafileStats {
            arpwitch: self.meta.arpwitch.clone(),
            starts: self.meta.starts,
            ts_first: self.meta.ts_first.clone(),
            ts_last: self.meta.ts_last.clone(),
            ip_count: self.ip.len(),
            hw_count: self.hw.len(),
            total_observations,
            multi_hw_ips,
            multi_ip_hws,
        }
    }

    /// Query the datafile by:
    /// - `"all"` -> entire datafile
    /// - exact MAC address (normalizing `-` to `:`) -> `{"hw": {mac: ...}}`
    /// - exact IPv4 address -> `{"ip": {ip: ...}}`
    /// - IPv4 CIDR block (`192.168.1.0/24`) -> `{"ip": {matching...}}`
    /// - case-insensitive vendor substring -> `{"hw": {matching...}}`
    pub fn query(&self, raw_query: &str) -> serde_json::Value {
        let trimmed = raw_query.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}));
        }

        // CIDR query (e.g. 192.168.1.0/24)
        if let Some((net_ip, mask)) = parse_ipv4_cidr(trimmed) {
            let mut matches = serde_json::Map::new();
            for (ip_str, entry) in &self.ip {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    if (u32::from(ip) & mask) == (u32::from(net_ip) & mask) {
                        matches.insert(
                            ip_str.clone(),
                            serde_json::to_value(entry).unwrap_or(serde_json::Value::Null),
                        );
                    }
                }
            }
            return if matches.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::json!({ "ip": matches })
            };
        }

        let address = trimmed.replace('-', ":").to_ascii_lowercase();
        if address.split(':').count() == 6 {
            if let Some(entry) = self.hw.get(&address) {
                let mut inner = serde_json::Map::new();
                inner.insert(
                    address,
                    serde_json::to_value(entry).unwrap_or(serde_json::Value::Null),
                );
                let mut outer = serde_json::Map::new();
                outer.insert("hw".to_string(), serde_json::Value::Object(inner));
                return serde_json::Value::Object(outer);
            }
            return serde_json::json!({});
        }

        if trimmed.parse::<Ipv4Addr>().is_ok() {
            if let Some(entry) = self.ip.get(&address) {
                let mut inner = serde_json::Map::new();
                inner.insert(
                    address,
                    serde_json::to_value(entry).unwrap_or(serde_json::Value::Null),
                );
                let mut outer = serde_json::Map::new();
                outer.insert("ip".to_string(), serde_json::Value::Object(inner));
                return serde_json::Value::Object(outer);
            }
            return serde_json::json!({});
        }

        // Fallback: case-insensitive vendor substring match
        let needle = trimmed.to_ascii_lowercase();
        if !needle.is_empty() {
            let mut matches = serde_json::Map::new();
            for (hw_str, ip_map) in &self.hw {
                let vendor_hit = ip_map.values().any(|obs| {
                    obs.hw_vendor
                        .as_deref()
                        .map(|v| v.to_ascii_lowercase().contains(&needle))
                        .unwrap_or(false)
                });
                if vendor_hit {
                    matches.insert(
                        hw_str.clone(),
                        serde_json::to_value(ip_map).unwrap_or(serde_json::Value::Null),
                    );
                }
            }
            if !matches.is_empty() {
                return serde_json::json!({ "hw": matches });
            }
        }

        serde_json::json!({})
    }
}

fn parse_ipv4_cidr(s: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip_part, prefix_part) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_part.parse().ok()?;
    let prefix: u32 = prefix_part.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
    };
    Some((ip, mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_legacy_python_v03_datafile_and_supports_cidr_and_vendor_queries() {
        let legacy_json = r#"{
            "meta": {
                "arpwitch": "0.3.10",
                "starts": 2,
                "ts_first": "2020-02-29T21:18:28+00:00",
                "ts_last": "2020-02-29T21:19:57+00:00",
                "hw_count": 1,
                "ip_count": 1
            },
            "ip": {
                "192.168.1.1": {
                    "cc:32:e5:00:00:00": {
                        "count": 5,
                        "ts_first": "2020-02-29T21:18:28+00:00",
                        "ts_last": "2020-02-29T21:19:57+00:00",
                        "hw_vendor": "TP-LINK TECHNOLOGIES CO.,LTD."
                    }
                }
            },
            "hw": {
                "cc:32:e5:00:00:00": {
                    "192.168.1.1": {
                        "count": 5,
                        "ts_first": "2020-02-29T21:18:28+00:00",
                        "ts_last": "2020-02-29T21:19:57+00:00",
                        "hw_vendor": "TP-LINK TECHNOLOGIES CO.,LTD."
                    }
                }
            }
        }"#;

        let data: SessionData = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(data.stats().total_observations, 5);
        assert_eq!(data.query("192.168.1.0/24")["ip"]["192.168.1.1"]["cc:32:e5:00:00:00"]["count"], 5);
        assert_eq!(data.query("10.0.0.0/8"), serde_json::json!({}));
        assert!(data.query("tp-link")["hw"]["cc:32:e5:00:00:00"].is_object());
    }
}
