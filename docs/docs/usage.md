# CLI & Events

## Command-Line Reference

| Flag | Default | Description |
|---|---|---|
| `-f, --datafile <path>` | `arpwitch.dat` | Path to the JSON datafile where ARP/NDP observations are stored. |
| `-I, --interface <iface>` | *(all active)* | Network interface(s) to sniff on (repeatable). |
| `--ndp` | `false` | Also capture IPv6 ICMPv6 Neighbor Discovery (NS/NA) alongside ARP. |
| `--cidr-include <cidr>` | *(all)* | Only process source IPs matching these IPv4/IPv6 CIDR(s) (repeatable). |
| `--cidr-exclude <cidr>` | *(none)* | Ignore source IPs matching these IPv4/IPv6 CIDR(s) (repeatable). |
| `--dedup-ms <ms>` | `250` | Deduplication window in milliseconds for identical frames (`0` disables). |
| `--ignore-probes` | `false` | Ignore RFC 5227 ARP probes (`0.0.0.0`) and IPv6 DAD probes (`::`). |
| `--oui-file <path>` | *(built-in)* | External IEEE OUI file (`oui.csv`, `oui.txt`, or TSV) **replacing** the built-in OUI database. |
| `--request-new` | *(default)* | Select ARP/NDP request/solicitation events for new IP/HW addresses or MAC changes. |
| `--request-none` | - | Ignore all ARP/NDP request/solicitation events. |
| `--request-all` | - | Select all ARP/NDP request/solicitation events. |
| `--reply-new` | *(default)* | Select ARP/NDP reply/advertisement events for new IP/HW addresses or MAC changes. |
| `--reply-none` | - | Ignore all ARP/NDP reply/advertisement events. |
| `--reply-all` | - | Select all ARP/NDP reply/advertisement events. |
| `-e, --exec <cmd>` | - | Command to run asynchronously in the background worker pool on selected events. |
| `--exec-nmap` | - | Built-in `--exec` preset running `nmap -n -T4 -Pn -oX arpwitch-nmap-{IP}-{ts}.xml {IP}`. |
| `--exec-on <triggers>` | `all` | Fire `--exec` only on matching trigger categories (`all`, `new_ip`, `new_hw`, `mac_change`; comma-separated or repeatable). |
| `--exec-user <user>` | *(current)* | Run `--exec` commands via `sudo -u <user>`. |
| `--exec-timeout <secs>` | `30` | Max runtime per `--exec` subprocess before `SIGTERM`->`SIGKILL` on its process group. |
| `--exec-concurrency <n>` | `4` | Max concurrent background `--exec` workers. |
| `--exec-cooldown <secs>` | `0` | Per-host (`IP:HW`) cooldown in seconds between `--exec` runs. |
| `-q, --query <query>` | - | Query datafile by exact IPv4/IPv6, MAC, CIDR (`192.168.1.0/24`, `fe80::/10`), vendor substring, or `all`. |
| `-s, --stats` | - | Print datafile summary statistics and exit. |
| `--format <json\|table>` | `json` | Output format for `--query` and `--stats` (`json` or `table`). |
| `--oui-dump` | - | Dump the active OUI database as sorted `HEX6<TAB>Vendor` TSV to `stdout` and exit. |
| `--completions <shell>` | - | Generate shell completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`) and exit. |
| `-v, --version` | - | Print version JSON and exit. |
| `-w, --witch` | - | Print ASCII witch to `stdout` and exit. |
| `-d, --debug` | `false` | Emit verbose colored logs to `stderr`. |

## NDJSON Event Schema

Each triggered ARP/NDP event is written as a single compact JSON line to `stdout` (logs always go to `stderr`):

```json
{
  "ts": "2026-12-31T00:00:00+00:00",
  "protocol": "arp",
  "op": "reply",
  "ip": { "addr": "192.168.1.10", "new": false },
  "hw": { "addr": "00:d0:ef:11:22:33", "new": false, "vendor": "IGT" },
  "dst": { "hw": "00:00:00:00:00:00", "ip": "192.168.1.10" },
  "trigger": "mac_change_reply",
  "iface": "eth0",
  "gratuitous": true,
  "mac_change": {
    "previous_hw": ["00:22:72:00:00:01"]
  }
}
```

Optional fields omitted when not applicable: `hw.vendor`, `iface`, `vlan` (802.1Q VLAN ID), `gratuitous` (`true` only), `probe` (`true` only), and `mac_change`.

### Trigger Values

- `new_ip_request` / `new_ip_reply` - first time this IP address (IPv4 or IPv6) has been observed.
- `mac_change_request` / `mac_change_reply` - an already-known IP address is now claimed by a different MAC address (potential ARP spoofing or NIC swap).
- `new_hw_request` / `new_hw_reply` - first time this MAC address has been observed.
- `all_request` / `all_reply` - emitted when `--request-all` or `--reply-all` is active.

## `--exec` Placeholders & Environment Variables

Placeholders supported in `--exec` templates (shell `${VAR}` expressions are preserved untouched):

| Placeholder | Environment Variable | Value |
|---|---|---|
| `{IP}` | `ARPWITCH_IP` | Source IPv4/IPv6 address |
| `{HW}` | `ARPWITCH_HW` | Source MAC address (`aa:bb:cc:dd:ee:ff`) |
| `{DST_IP}` | `ARPWITCH_DST_IP` | Target IPv4/IPv6 address |
| `{DST_HW}` | `ARPWITCH_DST_HW` | Target MAC address |
| `{PROTO}` | `ARPWITCH_PROTOCOL` | Protocol (`arp` or `ndp`) |
| `{OP}` | `ARPWITCH_OP` | `request` or `reply` |
| `{TRIGGER}` | `ARPWITCH_TRIGGER` | Trigger name (e.g. `new_ip_request`, `mac_change_reply`) |
| `{TS}` | `ARPWITCH_TS` | UTC RFC 3339 timestamp |
| `{ts}` | `ARPWITCH_TS_SHORT` | Compact UTC timestamp (`20261231Z000000`) |
| `{IFACE}` | `ARPWITCH_IFACE` | Interface name (if known) |
| `{VENDOR}` | `ARPWITCH_VENDOR` | OUI vendor name (shell-escaped; `{VENDOR}` substitutes `'unknown'` when unknown, while `ARPWITCH_VENDOR` is `""`) |

## Signals & Exit Codes

- **`SIGHUP`**: Immediately flushes the datafile to disk and reloads `--oui-file` if configured.
- **`SIGINT` / `SIGTERM`**: Gracefully stops capture, drains pending writes, and flushes the datafile before exiting.

| Exit Code | Meaning |
|---|---|
| `0` | Normal exit (or graceful `SIGINT`/`SIGTERM` shutdown) |
| `1` | Packet-capture permission error (`CAP_NET_RAW` / `/dev/bpf*`) or invalid `--exec` template |
| `2` | CLI usage error, legacy v0.3.x flag detected, or invalid CIDR filter |
| `9` | Datafile or runtime I/O error |

## Migrating from v0.3.x to v1.0.0

Legacy v0.3.x flags are automatically detected and print migration instructions before exiting with code `2`:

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
