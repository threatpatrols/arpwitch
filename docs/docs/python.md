# Python Library

`arpwitch` ships native Rust Python wheels on [GitHub Releases](https://github.com/threatpatrols/arpwitch/releases) built with [PyO3](https://pyo3.rs) and [maturin](https://www.maturin.rs) (`abi3-py39` - a single wheel per platform works on Python 3.9 through 3.13+).

Installing the Python package gives you **both**:

1. The full `arpwitch` CLI binary (`arpwitch --help`), with zero Python/Scapy runtime overhead.
2. The `import arpwitch` Python module exposing fast Rust-backed OUI lookups, datafile querying, raw ARP/NDP frame parsing, and live ARP/NDP event streaming.

## Installation

Install the prebuilt `v1.0.2` wheel for your platform from GitHub Releases:

```shell
# Linux x86_64
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl

# Linux aarch64
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-manylinux2014_aarch64.manylinux_2_17_aarch64.whl

# macOS Apple Silicon (arm64)
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-macosx_11_0_arm64.whl

# macOS Intel (x86_64)
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-macosx_10_12_x86_64.whl
```

!!! note "PyPI Package Status"
    PyPI currently serves the legacy `v0.3.10` Python/Scapy release. Install from the GitHub Releases wheel URLs above (or build locally with `maturin`) to get `v1.0.2`.

### Building Locally from Source

```shell
uv tool run maturin develop --release --features python
```

---

## Examples

### 1. Offline IEEE OUI Vendor Lookup

Replaces `ouilookup` with the embedded 32,500+ entry Rust OUI table (no network access required):

```python
import arpwitch

oui = arpwitch.OuiDatabase()
print(f"Loaded {len(oui)} OUI prefixes")

print(oui.lookup("00:22:72:aa:bb:cc"))  # "American Micro-Fuel Device Corp."
print(oui.lookup("00-d0-ef-11-22-33"))  # "IGT"
print(oui.lookup("002272AABBCC"))       # "American Micro-Fuel Device Corp."
```

You can also replace the built-in table with a custom TSV, IEEE `oui.csv`, or IEEE `oui.txt` file, or dump the built-in table:

```python
custom_oui = arpwitch.OuiDatabase(path="/etc/arpwitch/custom-oui.tsv")
tsv_text = custom_oui.dump_tsv()
```

### 2. Querying & Summarizing `arpwitch.dat`

Query saved datafiles by exact IPv4/IPv6, MAC address, IPv4/IPv6 CIDR block, vendor substring, or `"all"`:

```python
import arpwitch

df = arpwitch.Datafile("arpwitch.dat")

# Summary statistics as a dict or formatted table
print(df.stats())
print(df.stats_table())

# Query by subnet CIDR (IPv4 or IPv6)
lan_hosts = df.query("192.168.1.0/24")
v6_hosts = df.query("fe80::/10")

# Case-insensitive vendor substring search
tplink = df.query("tp-link")

# Human-readable table output
print(df.query_table("192.168.1.0/24"))

# Re-read from disk after updates
df.reload()
```

### 3. Parsing Raw Ethernet ARP & IPv6 NDP Frames (Without Scapy)

Parse raw Ethernet II frames (including optional 802.1Q VLAN tags) directly from bytes:

```python
import arpwitch

# Minimal 42-byte Ethernet II + ARP request frame
frame = bytes.fromhex(
    "ffffffffffff"      # dst MAC (broadcast)
    "cc32e5000001"      # src MAC
    "0806"              # EtherType: ARP
    "0001"              # htype: Ethernet
    "0800"              # ptype: IPv4
    "0604"              # hlen=6, plen=4
    "0001"              # op: request
    "cc32e5000001"      # sender MAC
    "c0a80101"          # sender IP: 192.168.1.1
    "000000000000"      # target MAC
    "c0a801fe"          # target IP: 192.168.1.254
)

pkt = arpwitch.parse_ethernet_frame(frame, ndp=False, iface="eth0")
print(pkt)
# {
#   'protocol': 'arp',
#   'op': 'request',
#   'src': {'ip': '192.168.1.1', 'hw': 'cc:32:e5:00:00:01'},
#   'dst': {'ip': '192.168.1.254', 'hw': '00:00:00:00:00:00'},
#   'iface': 'eth0',
#   'vlan': None,
#   'gratuitous': False,
#   'probe': False,
# }
```

Pass `ndp=True` to also parse IPv6 ICMPv6 Neighbor Solicitation and Neighbor Advertisement frames.

### 4. Real-Time ARP / NDP Streaming & Spoofing Alerts in Python

Stream live ARP and IPv6 NDP events directly into Python scripts, SIEM forwarders, or alert pipelines (releases the GIL while waiting for packets, so `Ctrl-C` and other threads stay responsive):

```python
import arpwitch

with arpwitch.Sniffer(
    interfaces=["eth0"],
    ndp=True,
    cidr_exclude=["172.17.0.0/16", "169.254.0.0/16"],
    ignore_probes=True,
) as sniffer:
    for event in sniffer:
        if event["trigger"].startswith("mac_change_"):
            prev = ", ".join(event["mac_change"]["previous_hw"])
            print(
                f"ALERT: {event['ip']['addr']} changed MAC from [{prev}] "
                f"to {event['hw']['addr']} ({event['hw'].get('vendor')})"
            )
        else:
            print(
                f"[{event['protocol']}] {event['trigger']}: "
                f"{event['ip']['addr']} -> {event['hw']['addr']}"
            )
```

For non-blocking polling loops, call `sniffer.next_event(timeout_ms=500)` which returns an event `dict` or `None` on timeout, or call `sniffer.stop()` to shut down capture cleanly outside a `with` block.

Additional `Sniffer` keyword arguments include `oui_file` (custom OUI file path), `cidr_include` (list of IPv4/IPv6 CIDRs to include), `request_select` (`"new"`, `"all"`, or `"none"`), and `reply_select` (`"new"`, `"all"`, or `"none"`). The module also exports `arpwitch.__version__` and `arpwitch.cli_main(argv)` for programmatic CLI invocation.

!!! note "Capture Privileges"
    Opening `arpwitch.Sniffer` requires `root` / `CAP_NET_RAW` on Linux or `/dev/bpf*` read access on macOS. `OuiDatabase`, `Datafile`, and `parse_ethernet_frame` work unprivileged.
