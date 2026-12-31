# Examples

Focused command-line examples organized by task:

- **[Watcher Examples](examples/watcher-examples.md)** - real-time ARP/NDP capture, `jq` streaming, `--exec-nmap`, interface selection, CIDR filtering, and `--exec-on` triggers.
- **[Systemd Examples](examples/systemd-examples.md)** - running `arpwitch` as a hardened non-root `systemd` service with `CAP_NET_RAW`, `SIGHUP` reloads, and `journalctl` inspection.
- **[Other Command Examples](examples/other-command-examples.md)** - querying `arpwitch.dat` (IP, MAC, CIDR, vendor, table format), `--stats`, custom OUI files, `--oui-dump`, and shell completions.

Looking for complete, copy-pasteable end-to-end setups (like **Email alerts** or **Slack alerts** running under `systemd`)? See **[Recipes](recipes.md)**.
