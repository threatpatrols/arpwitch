use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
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
    pub ip: BTreeMap<String, BTreeMap<String, AddressObservation>>,
    pub hw: BTreeMap<String, BTreeMap<String, AddressObservation>>,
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

    /// Atomically write the datafile as JSON (write temp file in same directory, then rename).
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

    /// Query the datafile for a MAC address (normalizing `-` to `:`) or IPv4 address.
    pub fn query(&self, raw_query: &str) -> serde_json::Value {
        let address = raw_query.replace('-', ":").to_ascii_lowercase();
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
        } else if let Some(entry) = self.ip.get(&address) {
            let mut inner = serde_json::Map::new();
            inner.insert(
                address,
                serde_json::to_value(entry).unwrap_or(serde_json::Value::Null),
            );
            let mut outer = serde_json::Map::new();
            outer.insert("ip".to_string(), serde_json::Value::Object(inner));
            return serde_json::Value::Object(outer);
        }
        serde_json::json!({})
    }
}
