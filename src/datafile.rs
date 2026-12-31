use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::cidr::IpNet;
use crate::error::Result;
use crate::logger;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn utc_timestamp() -> String {
    Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string()
}

pub fn short_timestamp(ts: &str) -> String {
    ts.replace("+00:00", "")
        .replace([':', '-'], "")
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

impl DatafileStats {
    pub fn format_table(&self) -> String {
        format!(
            "FIELD               VALUE\n\
             arpwitch            {}\n\
             starts              {}\n\
             ts_first            {}\n\
             ts_last             {}\n\
             ip_count            {}\n\
             hw_count            {}\n\
             total_observations  {}\n\
             multi_hw_ips        {}\n\
             multi_ip_hws        {}",
            self.arpwitch,
            self.starts,
            self.ts_first,
            self.ts_last,
            self.ip_count,
            self.hw_count,
            self.total_observations,
            self.multi_hw_ips,
            self.multi_ip_hws,
        )
    }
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
        logger::debug(format!(
            "ArpWitchDataFile.read(filename={})",
            path.display()
        ));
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
    /// - IPv4 or IPv6 CIDR block (`192.168.1.0/24`, `fe80::/10`) -> `{"ip": {matching...}}`
    /// - exact MAC address (normalizing `-` to `:`) -> `{"hw": {mac: ...}}`
    /// - exact IPv4 or IPv6 address -> `{"ip": {ip: ...}}`
    /// - case-insensitive vendor substring -> `{"hw": {matching...}}`
    pub fn query(&self, raw_query: &str) -> serde_json::Value {
        let trimmed = raw_query.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}));
        }

        // CIDR query (IPv4 or IPv6)
        if let Ok(net) = trimmed.parse::<IpNet>() {
            let mut matches = serde_json::Map::new();
            for (ip_str, entry) in &self.ip {
                if net.contains_str(ip_str) {
                    matches.insert(
                        ip_str.clone(),
                        serde_json::to_value(entry).unwrap_or(serde_json::Value::Null),
                    );
                }
            }
            return if matches.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::json!({ "ip": matches })
            };
        }

        // Exact IPv4 or IPv6 address (check before MAC since IPv6 contains `:`)
        if let Ok(parsed_ip) = trimmed.parse::<IpAddr>() {
            let canonical = parsed_ip.to_string();
            if let Some(entry) = self.ip.get(&canonical).or_else(|| self.ip.get(trimmed)) {
                let mut inner = serde_json::Map::new();
                inner.insert(
                    canonical,
                    serde_json::to_value(entry).unwrap_or(serde_json::Value::Null),
                );
                let mut outer = serde_json::Map::new();
                outer.insert("ip".to_string(), serde_json::Value::Object(inner));
                return serde_json::Value::Object(outer);
            }
            return serde_json::json!({});
        }

        // Exact MAC address (6 hex octets separated by `:` or `-`)
        let address = trimmed.replace('-', ":").to_ascii_lowercase();
        if is_mac_address(&address) {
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

fn is_mac_address(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Render a `SessionData::query` JSON result as an aligned human-readable table.
pub fn format_query_table(result: &serde_json::Value) -> String {
    let mut rows: Vec<(String, String, u64, String, String, String)> = Vec::new();

    if let Some(ip_obj) = result.get("ip").and_then(|v| v.as_object()) {
        for (ip, hw_map) in ip_obj {
            if let Some(hw_obj) = hw_map.as_object() {
                for (hw, obs) in hw_obj {
                    rows.push(extract_row(ip, hw, obs));
                }
            }
        }
    } else if let Some(hw_obj) = result.get("hw").and_then(|v| v.as_object()) {
        for (hw, ip_map) in hw_obj {
            if let Some(ip_obj) = ip_map.as_object() {
                for (ip, obs) in ip_obj {
                    rows.push(extract_row(ip, hw, obs));
                }
            }
        }
    }

    if rows.is_empty() {
        return "(no matching entries)".to_string();
    }

    let ip_w = rows.iter().map(|r| r.0.len()).max().unwrap_or(2).max(2);
    let hw_w = rows.iter().map(|r| r.1.len()).max().unwrap_or(3).max(3);
    let cnt_w = rows
        .iter()
        .map(|r| r.2.to_string().len())
        .max()
        .unwrap_or(5)
        .max(5);
    let ts_w = 25usize;

    let mut out = format!(
        "{:<ip_w$}  {:<hw_w$}  {:>cnt_w$}  {:<ts_w$}  {:<ts_w$}  VENDOR\n",
        "IP", "MAC", "COUNT", "FIRST_SEEN", "LAST_SEEN"
    );
    for (ip, hw, count, first, last, vendor) in rows {
        out.push_str(&format!(
            "{ip:<ip_w$}  {hw:<hw_w$}  {count:>cnt_w$}  {first:<ts_w$}  {last:<ts_w$}  {vendor}\n"
        ));
    }
    out.trim_end_matches('\n').to_string()
}

fn extract_row(
    ip: &str,
    hw: &str,
    obs: &serde_json::Value,
) -> (String, String, u64, String, String, String) {
    let count = obs.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
    let first = obs
        .get("ts_first")
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string();
    let last = obs
        .get("ts_last")
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string();
    let vendor = obs
        .get("hw_vendor")
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string();
    (ip.to_string(), hw.to_string(), count, first, last, vendor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_legacy_python_v03_datafile_and_supports_cidr_vendor_and_table_output() {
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
        let stats = data.stats();
        assert_eq!(stats.total_observations, 5);
        assert!(stats.format_table().contains("total_observations"));

        let cidr_res = data.query("192.168.1.0/24");
        assert_eq!(
            cidr_res["ip"]["192.168.1.1"]["cc:32:e5:00:00:00"]["count"],
            5
        );
        let table = format_query_table(&cidr_res);
        assert!(table.contains("192.168.1.1"));
        assert!(table.contains("TP-LINK"));

        assert_eq!(data.query("10.0.0.0/8"), serde_json::json!({}));
        assert!(data.query("tp-link")["hw"]["cc:32:e5:00:00:00"].is_object());
    }
}
