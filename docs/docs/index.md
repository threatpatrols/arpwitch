# Arpwitch

**Arpwitch** is a modern `arpwatch` replacement written in Rust. It ships as a single, zero-dependency native binary for **Linux** (static `musl`, `AF_PACKET` raw sockets) and **macOS** (`/dev/bpf*`) with real-time NDJSON output, ARP/NDP anomaly detection, offline IEEE OUI vendor resolution, non-blocking event command execution, and native Python bindings.

!!! info "v1.0.0 Rust Rewrite & Legacy Python Branch"
    `arpwitch` `v0.2.0`-`v0.3.10` (and earlier `v2018.2`) were implemented in Python using `scapy`. Starting in **`v1.0.0`**, `arpwitch` was completely rewritten in Rust while keeping compatibility with existing `v0.3.x` JSON datafiles and providing native PyO3 Python wheels (see [Python Library](python.md)). The original Python implementation (formerly `master`) is preserved on the [`legacy-python`](https://github.com/threatpatrols/arpwitch/tree/legacy-python) branch for historical reference.

## Why Arpwitch

- **Zero runtime dependencies** - no Python, no Scapy, no `libpcap`. Linux releases are statically linked `musl` binaries (~1.5 MB).
- **Real-time streaming capture** - packets are emitted to `stdout` as NDJSON immediately upon arrival, never stalled by batch intervals or slow subprocesses.
- **Non-blocking `--exec` worker pool** - run `nmap` or custom scripts concurrently in bounded background workers with per-host cooldowns and `SIGTERM`->`SIGKILL` process-group timeouts.
- **ARP & IPv6 NDP security visibility** - detects new hosts (`new_ip_*`, `new_hw_*`) and **MAC changes / flip-flops** (`mac_change_*` with `previous_hw` for ARP spoofing or NIC swaps), optional IPv6 ICMPv6 Neighbor Discovery (`--ndp`), frame deduplication (`--dedup-ms`), gratuitous ARP, RFC 5227 probes, and 802.1Q VLAN tags.
- **Embedded offline OUI database** - 32,500+ IEEE OUI prefixes compiled directly into the binary, inspectable via `--oui-dump` and replaceable via `--oui-file`.
- **Signed & attested releases** - every release ships with `.deb`, `.rpm`, `.tar.gz`, raw binaries, a CycloneDX SBOM (`sbom.cdx.json`), GitHub build provenance & SBOM attestations, and Cosign keyless OIDC signatures (`SHA256SUMS.sigstore.json`).

## Production `systemd` Recipes

Ready-to-deploy, non-root (`CAP_NET_RAW`) `systemd` setups you can copy and run in minutes:

- **[Email Alerts (`systemd`)](recipes/email-alerts-systemd.md)** - receive formatted email alerts on new hosts or ARP spoofing / MAC changes with per-host cooldowns.
- **[Slack Alerts (`systemd`)](recipes/slack-alerts-systemd.md)** - post real-time ARP/NDP alerts to a Slack Incoming Webhook with secrets stored in a `0600` `EnvironmentFile`.
- **[Multi-Action Dispatcher (`systemd`)](recipes/multi-action-dispatcher.md)** - automatically run `nmap` XML scans on new hosts **and** fire syslog + email + Slack alerts on MAC changes from a single service.

## Examples & Guides

- **[Watcher Examples](examples/watcher-examples.md)** - `jq` streaming, multi-interface + IPv6 `--ndp`, `--cidr-include`/`--cidr-exclude`, `--exec-nmap`, and `--exec-on`.
- **[Systemd Examples](examples/systemd-examples.md)** - hardened non-root service unit, `journalctl` streaming, `SIGHUP` reloads, and drop-in overrides.
- **[Other Command Examples](examples/other-command-examples.md)** - `--query` (IP/MAC/CIDR/vendor), `--format table`, `--stats`, `--oui-dump`, custom `--oui-file`, and shell completions.
- **[Python Library](python.md)** - native `import arpwitch` bindings (`OuiDatabase`, `Datafile`, `parse_ethernet_frame`, live `Sniffer`).
- **[Security & Verification](security.md)** - threat model, least-privilege `CAP_NET_RAW` capture, and Cosign / SBOM / attestation verification.

## Quick Start

```shell
# Start sniffing immediately (persists automatically to ./arpwitch.dat)
sudo arpwitch | jq .

# Run nmap against new hosts without stalling ARP capture
sudo arpwitch --exec-nmap --exec-concurrency 4 --exec-cooldown 300 | jq .

# Query observations by IP, MAC, CIDR, vendor, or view summary stats
arpwitch -q 192.168.1.0/24
arpwitch --stats
```

---

Maintained by Threat Patrols Pty Ltd at [github.com/threatpatrols/arpwitch](https://github.com/threatpatrols/arpwitch).
