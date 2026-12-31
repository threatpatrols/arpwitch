# Changelog

All notable changes to `arpwitch` are documented here and in [CHANGELOG.md](https://github.com/threatpatrols/arpwitch/blob/main/CHANGELOG.md).

---

## 1.0.2 (2026-12-31)

- **docs**:
    - Fix invalid 8-character OUI prefix example (`DEADBEEF` -> `02DEAD`) in `other-command-examples.md`
    - Add missing `protocol` field, optional `vlan`/`probe` notes, `{PROTO}` / `ARPWITCH_PROTOCOL` placeholder documentation, and IPv6 NDP coverage in `usage.md` and `README.md`
    - Update Python installation docs (`install.md`, `python.md`, `index.md`, `README.md`) to reference `v1.0.2` GitHub Releases wheels while PyPI holds legacy `v0.3.10`
    - Add `Security & Verification` (`security.md`) and `Changelog` (`changelog.md`) pages to Zensical docs
- **security & ci**:
    - Add `SECURITY.md`, `deny.toml`, and `cargo-deny` + `actionlint` CI checks
    - Migrate `.github/workflows/docs.yml` to shared reusable Zensical workflows in `threatpatrols/github-workflows-public`
    - Pin `Dockerfile` base image to immutable `rust:1.101.0-alpine@sha256:...` digest and enforce `--locked` in Docker and maturin wheel builds
    - Align maintainer email (`contact@threatpatrols.com`) and copyright notices across `LICENSE`, `README.md`, and docs

## 1.0.1 (2026-12-31)

- **deps & security**:
    - Upgrade `pyo3` to `0.30.1` (migrating to `Py<PyAny>` and `Python::detach`)
    - Pin all GitHub Actions to 40-character commit SHAs and bump `actions/upload-pages-artifact` (v5.0.1) and `softprops/action-gh-release` (v3.0.6)
    - Add Dependabot configuration with 14-day cooldown across Cargo, GitHub Actions, Docker, and uv docs dependencies
- **docs**:
    - Split documentation into dedicated Examples (`watcher-examples`, `systemd-examples`, `other-command-examples`) and turnkey `systemd` Recipes (`email-alerts-systemd`, `slack-alerts-systemd`, `multi-action-dispatcher`)
    - Document `v1.0.0` Rust rewrite history and `legacy-python` branch in `README.md` and docs

## 1.0.0 (2026-12-31)

- **breaking**:
    - Full Rust rewrite with native Linux (`AF_PACKET`) and macOS (`/dev/bpf*`) capture - zero Python, Scapy, or `libpcap` runtime dependencies
    - Redesigned CLI flags (`--request-new`/`--request-none`/`--request-all`, `--reply-new`/`--reply-none`/`--reply-all`, `--exec-nmap`, `--exec-user`); legacy v0.3.x flags emit clear migration guidance
    - Default datafile `./arpwitch.dat` in CWD and automatic debounced atomic flushing (removed `--interval`)
- **features**:
    - Real-time streaming capture and non-blocking bounded `--exec` worker pool (`--exec-on`, `--exec-concurrency`, `--exec-timeout`, `--exec-cooldown`, `ARPWITCH_*` env vars)
    - ARP MAC-change / flip-flop detection (`mac_change_*` with `previous_hw`), gratuitous ARP, 802.1Q VLAN, and RFC 5227 / IPv6 DAD probe filtering (`--ignore-probes`)
    - Optional IPv6 ICMPv6 Neighbor Discovery (`--ndp`), `--cidr-include`/`--cidr-exclude`, `SIGHUP` flush & OUI reload, `--format table`, `--stats`, `--completions`, `--oui-dump`, and `--oui-file` replacement
    - Native PyO3/maturin Python bindings (`import arpwitch`) and `arpwitch` console script (`abi3-py39`)
    - Signed & attested releases (`.deb`, `.rpm`, `.tar.gz`, Linux static `musl` & macOS binaries, Python wheels, CycloneDX SBOM, GitHub attestations, Sigstore Cosign) and Zensical docs site

## 0.3.7 (2021-02-01)

- Cleanly exit on `SIGINT`

## 0.3.6 (2020-12-17)

- Fix documentation links

## 0.3.5 (2020-12-17)

- Update documentation

## 0.3.3 (2020-12-15)

- Fix `.gitignore` that was preventing `.yml` files from being committed

## 0.3.1 (2020-12-15)

- Rearrange project structure
