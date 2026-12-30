use std::collections::HashMap;
use std::io::Read;

use flate2::read::GzDecoder;

const EMBEDDED_OUI_GZ: &[u8] = include_bytes!("../data/oui.tsv.gz");

pub struct OuiDatabase {
    entries: HashMap<String, String>,
}

impl OuiDatabase {
    /// Load the embedded compressed IEEE OUI database.
    pub fn load_embedded() -> Self {
        let mut decoder = GzDecoder::new(EMBEDDED_OUI_GZ);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .expect("embedded OUI gzip data must be valid");
        Self::from_tsv(&text)
    }

    pub fn from_tsv(tsv: &str) -> Self {
        let mut entries = HashMap::with_capacity(33_000);
        for line in tsv.lines() {
            if let Some((prefix, vendor)) = line.split_once('\t') {
                let key = prefix.trim().to_ascii_uppercase();
                let val = vendor.trim();
                if key.len() == 6 && !val.is_empty() {
                    entries.insert(key, val.to_string());
                }
            }
        }
        Self { entries }
    }

    /// Look up the vendor name for a MAC address (accepts `:` or `-` separators or bare hex).
    pub fn lookup(&self, mac: &str) -> Option<&str> {
        let hex: String = mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(6)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if hex.len() != 6 {
            return None;
        }
        self.entries.get(&hex).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_oui_loads_and_resolves_known_vendors() {
        let db = OuiDatabase::load_embedded();
        assert!(db.len() > 30_000);
        // 00:22:72 -> American Micro-Fuel Device Corp.
        assert!(db.lookup("00:22:72:aa:bb:cc").is_some());
        assert_eq!(
            db.lookup("00-22-72-11-22-33"),
            db.lookup("00:22:72:aa:bb:cc")
        );
        assert_eq!(db.lookup("002272AABBCC"), db.lookup("00:22:72:aa:bb:cc"));
        assert!(db.lookup("not-a-mac").is_none());
    }
}
