# arpwitch

[![Build Tests](https://github.com/verbnetworks/arpwitch/actions/workflows/build-tests.yml/badge.svg)](https://github.com/verbnetworks/arpwitch/actions/workflows/build-tests.yml)
![License](https://img.shields.io/github/license/verbnetworks/arpwitch.svg)

A modern `arpwatch` replacement written in Rust with JSON formatted outputs and easy options to exec commands when network changes are observed. Supports **Linux** (`AF_PACKET` raw sockets) and **macOS** (`/dev/bpf*` capture) with zero external C library dependencies.

Includes a convenience `--exec` definition (`--nmap`) to invoke `nmap` when new network addresses are observed.

## Features
* Native ARP packet capture on **Linux** (`AF_PACKET`) and **macOS** (`/dev/bpf*`) — no `libpcap` or Python runtime required
* Filter ARP events based on new addresses only, all ARP events, or disabled per request/reply
* Easy to define `--exec` actions on ARP events (`{IP}`, `{HW}`, `{TS}`, `{ts}` substitutions) with automatic process-group timeout cleanup
* Quick-to-use `--nmap` action to invoke `nmap` against newly observed hosts
* Embedded IEEE OUI database (32,500+ entries) for offline hardware manufacturer resolution
* Atomic JSON datafile writes with flush-on-exit (`SIGINT`/`SIGTERM`) and `--query` lookups
* Colored logging to `stderr` while keeping `stdout` clean JSON for piping to `jq`

## Build & Installation
```shell
cargo build --release
```

The compiled binary is written to `target/release/arpwitch`.

### Privileges
Sniffing ARP packets requires elevated packet-capture privileges:
- **Linux:** run with `sudo`, or grant `CAP_NET_RAW` directly to the binary:
  ```shell
  sudo setcap cap_net_raw+ep target/release/arpwitch
  ```
- **macOS:** run with `sudo` (or ensure your user has read access to `/dev/bpf*`).

## Command Line Usage
Use `arpwitch` to `nmap` all new hosts on the network:
```shell
sudo arpwitch --nmap --datafile /tmp/arpwitch.dat
```

Query a saved datafile by IPv4 or MAC address:
```shell
arpwitch --datafile /tmp/arpwitch.dat --query 192.168.1.1
```

Bind to a specific network interface (defaults to all active interfaces):
```shell
sudo arpwitch --interface eth0 --datafile /tmp/arpwitch.dat
```

## Project
* GitHub - [github.com/verbnetworks/arpwitch](https://github.com/verbnetworks/arpwitch)

---
Copyright &copy; 2021 Nicholas de Jong
