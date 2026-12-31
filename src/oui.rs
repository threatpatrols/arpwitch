use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use flate2::read::GzDecoder;

use crate::error::Result;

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
        Self::from_text(&text)
    }

    /// Load the OUI database: if `path` is provided, completely replaces (overwrites) the built-in
    /// database with entries parsed from `path` (supports TSV `HEX6\tVendor`, IEEE `oui.csv`,
    /// and IEEE `oui.txt` `(hex)` lines). Otherwise loads the built-in embedded database.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(p) => {
                let content = fs::read_to_string(p)?;
                Ok(Self::from_text(&content))
            }
            None => Ok(Self::load_embedded()),
        }
    }

    pub fn from_text(text: &str) -> Self {
        let mut entries = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Format 1: TSV (`002272\tVendor Name`)
            if let Some((prefix, vendor)) = line.split_once('\t') {
                if let Some(key) = normalize_oui_prefix(prefix) {
                    let val = vendor.trim();
                    if !val.is_empty() {
                        entries.insert(key, val.to_string());
                        continue;
                    }
                }
            }
            // Format 2: IEEE oui.csv (`MA-L,002272,"Cisco Systems, Inc",...`)
            if line.starts_with("MA-L,") || line.starts_with("MA-M,") || line.starts_with("MA-S,") {
                if let Some((prefix, vendor)) = parse_ieee_csv_line(line) {
                    entries.insert(prefix, vendor);
                    continue;
                }
            }
            // Format 3: IEEE oui.txt (`00-22-72   (hex)		Vendor Name`)
            if let Some((left, right)) = line.split_once("(hex)") {
                if let Some(key) = normalize_oui_prefix(left) {
                    let val = right.trim();
                    if !val.is_empty() {
                        entries.insert(key, val.to_string());
                    }
                }
            }
        }
        Self { entries }
    }

    /// Write the database sorted by 6-char hex prefix as `HEX6\tVendor\n` TSV
    /// (directly reusable with `--oui-file`).
    pub fn write_tsv<W: Write>(&self, out: &mut W) -> io::Result<()> {
        let mut pairs: Vec<(&String, &String)> = self.entries.iter().collect();
        pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for (prefix, vendor) in pairs {
            writeln!(out, "{prefix}\t{vendor}")?;
        }
        out.flush()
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

fn normalize_oui_prefix(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() == 6 {
        Some(hex)
    } else {
        None
    }
}

fn parse_ieee_csv_line(line: &str) -> Option<(String, String)> {
    let rest = line.split_once(',')?.1;
    let (prefix_raw, after_prefix) = rest.split_once(',')?;
    let prefix = normalize_oui_prefix(prefix_raw)?;
    let vendor = if let Some(quoted) = after_prefix.strip_prefix('"') {
        let end = quoted.find('"')?;
        quoted[..end].trim().to_string()
    } else {
        after_prefix
            .split_once(',')
            .map(|(v, _)| v)
            .unwrap_or(after_prefix)
            .trim()
            .to_string()
    };
    if vendor.is_empty() {
        None
    } else {
        Some((prefix, vendor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_oui_loads_resolves_and_dumps_tsv() {
        let db = OuiDatabase::load_embedded();
        assert!(db.len() > 30_000);
        assert!(db.lookup("00:22:72:aa:bb:cc").is_some());
        assert_eq!(
            db.lookup("00-22-72-11-22-33"),
            db.lookup("00:22:72:aa:bb:cc")
        );
        assert_eq!(db.lookup("002272AABBCC"), db.lookup("00:22:72:aa:bb:cc"));
        assert!(db.lookup("not-a-mac").is_none());

        let mut buf = Vec::new();
        db.write_tsv(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("002272\t"));
    }

    #[test]
    fn external_oui_file_replaces_builtin_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom.oui");
        fs::write(
            &path,
            "AABBCC\tCustom TSV Corp\nMA-L,112233,\"Quoted, Vendor Inc\",Addr\n44-55-66   (hex)\tTxt Vendor\n",
        )
        .unwrap();

        let db = OuiDatabase::load(Some(&path)).unwrap();
        assert_eq!(db.len(), 3);
        assert_eq!(db.lookup("aa:bb:cc:01:02:03"), Some("Custom TSV Corp"));
        assert_eq!(db.lookup("11:22:33:01:02:03"), Some("Quoted, Vendor Inc"));
        assert_eq!(db.lookup("44:55:66:01:02:03"), Some("Txt Vendor"));
        // Built-in entry 002272 must NOT be present because --oui-file overwrites.
        assert_eq!(db.lookup("00:22:72:aa:bb:cc"), None);
    }
}
