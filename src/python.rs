use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use pyo3::exceptions::{PyPermissionError, PyRuntimeError, PyStopIteration, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList};

use crate::app::run_cli;
use crate::cidr::CidrFilter;
use crate::cli::{SelectMode, DEFAULT_DATAFILE};
use crate::datafile::{format_query_table, utc_timestamp, SessionData, VERSION};
use crate::engine::process_packet;
use crate::error::ArpWitchError;
use crate::oui::OuiDatabase as RustOuiDatabase;
use crate::packet::parse_ethernet_frame as rust_parse_ethernet_frame;
use crate::sniffer::{open_native_sniffer, NextPacket, PacketSource};

fn map_err(err: ArpWitchError) -> PyErr {
    match err {
        ArpWitchError::PermissionDenied(msg) => PyPermissionError::new_err(msg),
        ArpWitchError::InvalidExecTemplate(msg) => PyValueError::new_err(msg),
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

fn json_to_py(py: Python<'_>, value: &serde_json::Value) -> PyResult<PyObject> {
    match value {
        serde_json::Value::Null => Ok(py.None()),
        serde_json::Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any().unbind()),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Ok(py.None())
            }
        }
        serde_json::Value::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        serde_json::Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_to_py(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        serde_json::Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

fn parse_select_mode(s: &str) -> PyResult<SelectMode> {
    match s.to_ascii_lowercase().as_str() {
        "new" => Ok(SelectMode::New),
        "all" => Ok(SelectMode::All),
        "none" | "nil" => Ok(SelectMode::Nil),
        other => Err(PyValueError::new_err(format!(
            "invalid select mode '{other}': expected 'new', 'all', or 'none'"
        ))),
    }
}

/// Offline IEEE OUI vendor lookup table backed by Rust.
#[pyclass(name = "OuiDatabase")]
pub struct PyOuiDatabase {
    inner: RustOuiDatabase,
}

#[pymethods]
impl PyOuiDatabase {
    /// Load the embedded 32,500+ entry IEEE OUI database, or replace it with `path`
    /// (supports TSV `HEX6<TAB>Vendor`, IEEE `oui.csv`, and IEEE `oui.txt`).
    #[new]
    #[pyo3(signature = (path=None))]
    fn new(path: Option<&str>) -> PyResult<Self> {
        let inner = RustOuiDatabase::load(path.map(Path::new)).map_err(map_err)?;
        Ok(Self { inner })
    }

    /// Look up the manufacturer for a MAC address (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-...`, or hex).
    fn lookup(&self, mac: &str) -> Option<String> {
        self.inner.lookup(mac).map(ToOwned::to_owned)
    }

    /// Dump the entire OUI database as sorted `HEX6<TAB>Vendor` TSV text.
    fn dump_tsv(&self) -> PyResult<String> {
        let mut buf = Vec::new();
        self.inner
            .write_tsv(&mut buf)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        String::from_utf8(buf).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}

/// Reader and query engine for `arpwitch.dat` JSON datafiles.
#[pyclass(name = "Datafile")]
pub struct PyDatafile {
    path: PathBuf,
    data: SessionData,
}

#[pymethods]
impl PyDatafile {
    #[new]
    #[pyo3(signature = (path=DEFAULT_DATAFILE))]
    fn new(path: &str) -> PyResult<Self> {
        let path_buf = PathBuf::from(path);
        let data = SessionData::read(&path_buf).map_err(map_err)?;
        Ok(Self {
            path: path_buf,
            data,
        })
    }

    /// Re-read the datafile from disk.
    fn reload(&mut self) -> PyResult<()> {
        self.data = SessionData::read(&self.path).map_err(map_err)?;
        Ok(())
    }

    /// Query by exact IPv4/IPv6, MAC, CIDR (`192.168.1.0/24`, `fe80::/10`), vendor substring, or `"all"`.
    fn query(&self, py: Python<'_>, query: &str) -> PyResult<PyObject> {
        let val = self.data.query(query);
        json_to_py(py, &val)
    }

    /// Query and format the result as an aligned human-readable table.
    fn query_table(&self, query: &str) -> String {
        let val = self.data.query(query);
        format_query_table(&val)
    }

    /// Return summary statistics for the datafile as a dict.
    fn stats(&self, py: Python<'_>) -> PyResult<PyObject> {
        let val = serde_json::to_value(self.data.stats())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        json_to_py(py, &val)
    }

    /// Return summary statistics formatted as an aligned table.
    fn stats_table(&self) -> String {
        self.data.stats().format_table()
    }
}

/// Parse a raw Ethernet II frame (with optional 802.1Q VLAN tag) carrying ARP or IPv6 NDP.
#[pyfunction]
#[pyo3(signature = (frame, ndp=false, iface=None))]
fn parse_ethernet_frame(
    py: Python<'_>,
    frame: &[u8],
    ndp: bool,
    iface: Option<String>,
) -> PyResult<PyObject> {
    let Some(pkt) = rust_parse_ethernet_frame(frame, iface, ndp) else {
        return Ok(py.None());
    };
    let val = serde_json::json!({
        "protocol": pkt.protocol.as_str(),
        "op": pkt.op.as_str(),
        "src": { "ip": pkt.src.ip, "hw": pkt.src.hw },
        "dst": { "ip": pkt.dst.ip, "hw": pkt.dst.hw },
        "iface": pkt.iface,
        "vlan": pkt.vlan,
        "gratuitous": pkt.is_gratuitous(),
        "probe": pkt.is_probe(),
    });
    json_to_py(py, &val)
}

struct SnifferState {
    source: Box<dyn PacketSource + Send>,
    session: SessionData,
    oui: RustOuiDatabase,
    cidr_filter: CidrFilter,
    ignore_probes: bool,
    request_select: SelectMode,
    reply_select: SelectMode,
}

/// Real-time native ARP/NDP sniffer iterator (no Scapy or libpcap required).
#[pyclass(name = "Sniffer")]
pub struct PySniffer {
    state: Mutex<SnifferState>,
    stop: AtomicBool,
}

#[pymethods]
impl PySniffer {
    #[new]
    #[pyo3(signature = (
        interfaces=None,
        ndp=false,
        oui_file=None,
        cidr_include=None,
        cidr_exclude=None,
        ignore_probes=false,
        request_select="new",
        reply_select="new"
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        interfaces: Option<Vec<String>>,
        ndp: bool,
        oui_file: Option<&str>,
        cidr_include: Option<Vec<String>>,
        cidr_exclude: Option<Vec<String>>,
        ignore_probes: bool,
        request_select: &str,
        reply_select: &str,
    ) -> PyResult<Self> {
        let req_mode = parse_select_mode(request_select)?;
        let rep_mode = parse_select_mode(reply_select)?;
        let cidr_filter = CidrFilter::from_strings(
            &cidr_include.unwrap_or_default(),
            &cidr_exclude.unwrap_or_default(),
        )
        .map_err(map_err)?;
        let oui = RustOuiDatabase::load(oui_file.map(Path::new)).map_err(map_err)?;
        let source = open_native_sniffer(&interfaces.unwrap_or_default(), ndp).map_err(map_err)?;
        let session = SessionData::new(&utc_timestamp());

        Ok(Self {
            state: Mutex::new(SnifferState {
                source,
                session,
                oui,
                cidr_filter,
                ignore_probes,
                request_select: req_mode,
                reply_select: rep_mode,
            }),
            stop: AtomicBool::new(false),
        })
    }

    /// Signal the sniffer to stop capturing.
    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Wait up to `timeout_ms` for the next triggered ARP/NDP event dict, or return `None` on timeout.
    #[pyo3(signature = (timeout_ms=1000))]
    fn next_event(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<PyObject> {
        let timeout = Duration::from_millis(timeout_ms);
        let event_json: Option<serde_json::Value> = py
            .allow_threads(|| -> Result<_, ArpWitchError> {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| ArpWitchError::Other("sniffer lock poisoned".to_string()))?;
                let deadline = std::time::Instant::now() + timeout;

                while !self.stop.load(Ordering::Relaxed) {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Ok(None);
                    }
                    let slice = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(100));
                    match st.source.next_packet(slice, &self.stop)? {
                        NextPacket::Packet(pkt) => {
                            if st.ignore_probes && pkt.is_probe() {
                                continue;
                            }
                            if !st.cidr_filter.allows(&pkt.src.ip) {
                                continue;
                            }
                            let ts = utc_timestamp();
                            let req = st.request_select;
                            let rep = st.reply_select;
                            let SnifferState {
                                ref mut session,
                                ref oui,
                                ..
                            } = *st;
                            if let Some(ev) = process_packet(&pkt, session, oui, req, rep, &ts) {
                                return Ok(Some(serde_json::to_value(ev)?));
                            }
                        }
                        NextPacket::Timeout => {}
                        NextPacket::Eof => return Ok(None),
                    }
                }
                Ok(None)
            })
            .map_err(map_err)?;

        py.check_signals()?;
        match event_json {
            Some(val) => json_to_py(py, &val),
            None => Ok(py.None()),
        }
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&self, py: Python<'_>) -> PyResult<PyObject> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err(PyStopIteration::new_err(()));
            }
            let ev = self.next_event(py, 250)?;
            if !ev.is_none(py) {
                return Ok(ev);
            }
        }
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    fn __exit__(
        &self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) {
        self.stop();
    }
}

/// Run the native Rust `arpwitch` CLI with the provided `argv` list and return the exit code.
#[pyfunction]
#[pyo3(signature = (argv=None))]
fn cli_main(py: Python<'_>, argv: Option<Vec<String>>) -> u8 {
    let args: Vec<OsString> = match argv {
        Some(v) => v.into_iter().map(OsString::from).collect(),
        None => std::env::args_os().collect(),
    };
    py.allow_threads(|| run_cli(args))
}

#[pymodule]
fn _arpwitch(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", VERSION)?;
    m.add_class::<PyOuiDatabase>()?;
    m.add_class::<PyDatafile>()?;
    m.add_class::<PySniffer>()?;
    m.add_function(wrap_pyfunction!(parse_ethernet_frame, m)?)?;
    m.add_function(wrap_pyfunction!(cli_main, m)?)?;
    Ok(())
}
