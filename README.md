# arpwitch

[![Build Tests](https://github.com/threatpatrols/arpwitch/actions/workflows/ci.yml/badge.svg)](https://github.com/threatpatrols/arpwitch/actions/workflows/ci.yml)
![License](https://img.shields.io/github/license/threatpatrols/arpwitch.svg)

A modern `arpwatch` replacement written in Rust with real-time NDJSON output, ARP anomaly detection, and non-blocking event command execution. Supports **Linux** (`AF_PACKET` raw sockets) and **macOS** (`/dev/bpf*` capture) with zero external C library dependencies.

## Features
* **True real-time streaming capture** on **Linux** (`AF_PACKET`) and **macOS** (`/dev/bpf*`) - no Scapy, no `libpcap`, no 2-second batch lag
* **Non-blocking `--exec` worker pool** - slow commands (such as `nmap`) run in bounded background workers (`--exec-concurrency`, `--exec-timeout`, `--exec-cooldown`) with process-group (`SIGTERM`→`SIGKILL`) cleanup, so packet capture never stalls
* **ARP anomaly detection** - detects new IPs, new MACs, and **MAC changes / flip-flops** (`mac_change` with `previous_hw` for ARP spoofing / NIC swaps), plus gratuitous ARP, RFC 5227 probe (`--ignore-probes`), and 802.1Q VLAN metadata
* **Frame deduplication** (`--dedup-ms`) to suppress duplicate frames on bridged / multi-interface hosts
* **Rich `--exec` substitutions & env vars** - `{IP}`, `{HW}`, `{DST_IP}`, `{DST_HW}`, `{OP}`, `{TRIGGER}`, `{TS}`, `{ts}`, `{IFACE}`, `{VENDOR}` (shell-escaped) plus `ARPWITCH_*` environment variables
* **Embedded IEEE OUI database** (32,500+ entries) - inspectable with `--oui-dump` and replaceable via `--oui-file` (`oui.csv`, `oui.txt`, or TSV)
* **Automatic debounced JSON persistence** - defaults to `./arpwitch.dat`, writes atomically, flushes on `SIGINT`/`SIGTERM`, and supports `--stats` and `--query` by IP, MAC, CIDR (`192.168.1.0/24`), vendor substring, or `all` (reads legacy v0.3.x datafiles seamlessly)

## Documentation, Examples & `systemd` Recipes

Full documentation is published at **[threatpatrols.github.io/arpwitch](https://threatpatrols.github.io/arpwitch/)**:

### Turnkey `systemd` Alerting Recipes
Copy-pasteable, hardened non-root (`DynamicUser=yes` + `CAP_NET_RAW`) setups:
* **[Email Alerts (`systemd`)](https://threatpatrols.github.io/arpwitch/recipes/email-alerts-systemd/)** - formatted email alerts on new hosts or ARP spoofing / MAC changes with cooldown protection
* **[Slack Alerts (`systemd`)](https://threatpatrols.github.io/arpwitch/recipes/slack-alerts-systemd/)** - real-time Slack Incoming Webhook alerts with `0600` secret `EnvironmentFile`
* **[Multi-Action Dispatcher (`systemd`)](https://threatpatrols.github.io/arpwitch/recipes/multi-action-dispatcher/)** - route `new_ip_*` to `nmap` XML scans and `mac_change_*` to syslog + email + Slack

### Examples & Reference
* **[Watcher Examples](https://threatpatrols.github.io/arpwitch/examples/watcher-examples/)** - `jq` pipelines, multi-interface + IPv6 `--ndp`, `--cidr-include`/`--cidr-exclude`, `--exec-nmap`, `--exec-on`
* **[Systemd Examples](https://threatpatrols.github.io/arpwitch/examples/systemd-examples/)** - non-root unit file, `journalctl` JSON streaming, `SIGHUP` live reloads, drop-in overrides
* **[Other Command Examples](https://threatpatrols.github.io/arpwitch/examples/other-command-examples/)** - `--query`, `--format table`, `--stats`, `--oui-dump`, custom `--oui-file`, `--completions`
* **[Python Library](https://threatpatrols.github.io/arpwitch/python/)** - `pip install arpwitch` for both the CLI and native Rust `import arpwitch` bindings (`OuiDatabase`, `Datafile`, `parse_ethernet_frame`, `Sniffer`)

## Command Line Usage
Start sniffing immediately using `./arpwitch.dat`:
```shell
sudo arpwitch | jq .
```

Run `nmap` on newly observed hosts without stalling ARP capture:
```shell
sudo arpwitch --exec-nmap --exec-concurrency 4 --exec-cooldown 300 --datafile /tmp/arpwitch.dat | jq .
```

Watch specific interfaces and ignore `0.0.0.0` ARP probes:
```shell
sudo arpwitch -I eth0 -I eth1 --ignore-probes --request-all --reply-new
```

Dump the built-in OUI database or replace it with a custom file:
```shell
arpwitch --oui-dump > custom-oui.tsv
sudo arpwitch --oui-file custom-oui.tsv
```

Query a saved datafile by IPv4, MAC, CIDR block, vendor, or view summary stats:
```shell
arpwitch -q 192.168.1.0/24
arpwitch -f /tmp/arpwitch.dat -q tp-link --format table
arpwitch --stats --format table
```

## Build & Installation
```shell
cargo build --release
```

The compiled binary is written to `target/release/arpwitch`.

### Privileges
Sniffing ARP packets requires packet-capture privileges:
- **Linux:** run with `sudo`, or grant `CAP_NET_RAW` directly to the binary:
  ```shell
  sudo setcap cap_net_raw+ep target/release/arpwitch
  ```
- **macOS:** run with `sudo` (or ensure your user has read access to `/dev/bpf*`).

## Migrating from v0.3.x (Legacy Python) to v1.0.0 (Rust)
Starting with **`v1.0.0`**, `arpwitch` was rewritten from Python (`v0.1.x`–`v0.3.10`, previously built on `scapy`, `psutil`, and `ouilookup`) into **Rust** - eliminating Python and `libpcap` runtime dependencies while adding native PyO3/maturin Python bindings (`import arpwitch`).

- The original Python codebase (formerly `master`) is preserved on the [`legacy-python`](https://github.com/threatpatrols/arpwitch/tree/legacy-python) branch for historical reference.
- Existing `v0.3.x` JSON datafiles (`arpwitch.dat`) remain readable by `v1.0.0`.
- Passing any legacy `v0.3.x` CLI flag prints a migration message and exits with status `2`:

| Legacy v0.3.x Flag | v1.0.0 Replacement |
|---|---|
| `-req` / `--new-request` | `--request-new` |
| `-noreq` / `--no-request` | `--request-none` |
| `-allreq` / `--all-request` | `--request-all` |
| `-rep` / `--new-reply` | `--reply-new` |
| `-norep` / `--no-reply` | `--reply-none` |
| `-allrep` / `--all-reply` | `--reply-all` |
| `-n` / `--nmap` | `--exec-nmap` |
| `-u` / `--user` | `--exec-user` |
| `-i` / `--interval` | *(removed - automatic debounced flushing)* |

## Project
* GitHub - [github.com/threatpatrols/arpwitch](https://github.com/threatpatrols/arpwitch)
* Documentation - [threatpatrols.github.io/arpwitch](https://threatpatrols.github.io/arpwitch/)

---
Copyright &copy; 2021-2026 Nicholas de Jong, Threat Patrols Pty Ltd
