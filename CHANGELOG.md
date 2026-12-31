## 1.0.0 (2026-12-31)

* **breaking**:
    * Full Rust rewrite with native Linux (`AF_PACKET`) and macOS (`/dev/bpf*`) capture — zero Python, Scapy, or `libpcap` runtime dependencies
    * Redesigned CLI flags (`--request-new`/`--request-none`/`--request-all`, `--reply-new`/`--reply-none`/`--reply-all`, `--exec-nmap`, `--exec-user`); legacy v0.3.x flags emit clear migration guidance
    * Default datafile `./arpwitch.dat` in CWD and automatic debounced atomic flushing (removed `--interval`)
* **features**:
    * Real-time streaming capture and non-blocking bounded `--exec` worker pool (`--exec-on`, `--exec-concurrency`, `--exec-timeout`, `--exec-cooldown`, `ARPWITCH_*` env vars)
    * ARP MAC-change / flip-flop detection (`mac_change_*` with `previous_hw`), gratuitous ARP, 802.1Q VLAN, and RFC 5227 / IPv6 DAD probe filtering (`--ignore-probes`)
    * Optional IPv6 ICMPv6 Neighbor Discovery (`--ndp`), `--cidr-include`/`--cidr-exclude`, `SIGHUP` flush & OUI reload, `--format table`, `--stats`, `--completions`, `--oui-dump`, and `--oui-file` replacement
    * Native PyO3/maturin Python bindings (`import arpwitch`) and `arpwitch` console script (`abi3-py39`)
    * Signed & attested releases (`.deb`, `.rpm`, `.tar.gz`, Linux static `musl` & macOS binaries, Python wheels, CycloneDX SBOM, GitHub attestations, Sigstore Cosign) and Zensical docs site

## 0.3.7 (2021-02-01)

* __general__
    * **feature**: Adds feature to cleanly exit on SIGINT

## 0.3.6 (2020-12-17)

* __general__
    * **fix**: Fixes documentation links

## 0.3.5 (2020-12-17)

* __general__
    * **fix**: Update documentation

## 0.3.3 (2020-12-15)

* __general__
    * **fix**: Fixes .gitignore that was preventing .yml files from being comitted

## 0.3.1 (2020-12-15)

* __general__
    * **feature**: Rearrange project structure

