---
description: Core architecture, design guardrails, supply-chain policy, build workflow, and testing conventions for arpwitch.
---

# arpwitch Project Rules

`arpwitch` is a standalone, zero-dependency Rust ARP/NDP monitor (BSD-2-Clause, Copyright Threat Patrols Pty Ltd) that ships as a statically linked Linux `musl` binary, native macOS binary, and optional PyO3/maturin Python package (`import arpwitch` + `arpwitch` CLI).

## Repository Map

- `src/main.rs` / `src/app.rs` - Thin binary entrypoint delegating to shared `run_cli()` (also invoked by the Python `arpwitch` console script).
- `src/cli.rs` - CLI (`clap`), v1.0.0 switch design, `--completions`, `--format json|table`, `--exec-on`, `--cidr-include`/`--cidr-exclude`, `--ndp`, and legacy v0.3.x flag migration notices.
- `src/packet.rs` - Pure-Rust Ethernet II (+ optional 802.1Q VLAN) ARP (`0x0806`) and IPv6 ICMPv6 NDP (`0x86DD`, NS/NA) frame parser.
- `src/sniffer/` - Continuous event-driven `PacketSource`: Linux `AF_PACKET` (`linux.rs`) and macOS `/dev/bpf*` (`macos.rs`), multi-interface support, zero `libpcap` dependency.
- `src/cidr.rs` - IPv4 and IPv6 CIDR parsing and include/exclude filtering.
- `src/engine.rs` - Streaming engine: ARP/NDP MAC-change/flip-flop detection (`mac_change_*`), dedup window, probe filtering, debounced atomic datafile flushing, and `SIGHUP` flush/OUI reload.
- `src/exec.rs` - Non-blocking bounded `--exec` worker pool with `{IP}`/`{HW}`/`{VENDOR}`/etc. substitution (preserving shell `${VAR}`), `ARPWITCH_*` env vars, per-host cooldown, and `setpgid` + `SIGTERM`→`SIGKILL` timeout cleanup.
- `src/datafile.rs` - Atomic JSON persistence (`arpwitch.dat`), backward-compatible with v0.3.x datafiles, rich IP/MAC/CIDR/vendor queries, `--stats`, and table formatters.
- `src/oui.rs` & `data/oui.tsv.gz` - Embedded 32,500+ entry IEEE OUI table, `--oui-dump`, and `--oui-file` replacement loader (TSV, `oui.csv`, `oui.txt`).
- `src/python.rs` & `python/arpwitch/` - Optional PyO3 (`--features python`, `abi3-py39`) Python bindings + PEP 561 type stubs (`__init__.pyi`, `py.typed`).
- `packaging/arpwitch.service` - Hardened non-root `systemd` unit (`DynamicUser=yes`, `CAP_NET_RAW`, `ExecReload=-HUP`).
- `docs/` - Zensical documentation site (`docs/zensical.toml`, `docs/pyproject.toml`, `docs/uv.lock`, `docs/docs/*.md`).
- `Dockerfile` & `Makefile` - Pinned `rust:1.101.0-alpine` static `musl` build (`--bin arpwitch`), clippy, rustfmt, host smoke test, and isolated `uv` Zensical docs targets.

## Non-Negotiable Design Guardrails

1. **Zero external C library dependencies for capture**: Never add `libpcap` or `*-sys` bindings to the core binary. Linux uses direct `AF_PACKET` (`libc`), macOS uses direct `/dev/bpf*` (`libc`).
2. **Non-blocking streaming architecture**: Never stall packet capture on `--exec` subprocesses or disk flushes. Keep `--exec` bounded and isolated in per-child process groups (`setpgid`).
3. **Clean `stdout` / `stderr` separation**: `stdout` is strictly structured output (NDJSON events, JSON/table query/stats, TSV OUI dump, completions, ASCII witch). All logs and diagnostics go to `stderr`.
4. **Safe-by-default & backward-compatible datafiles**:
   - Atomic temp-file + `sync_all` + `rename` writes for `arpwitch.dat`.
   - Always remain able to read legacy v0.3.x JSON datafiles cleanly.
   - Keep PyO3 strictly behind `--features python` so standalone Linux `musl` static builds (`cargo build --release --bin arpwitch`) remain 100% self-contained.
5. **macOS parity**: Any change touching `src/sniffer/` or Unix syscalls must pass `cargo clippy --target aarch64-apple-darwin -- -D warnings`.

## Dependency & Supply-Chain Policy

Dependencies across **all** ecosystems must be actively maintained:

- **Covered ecosystems**:
  - Rust crates (`Cargo.toml`, `Cargo.lock`)
  - GitHub Actions (`.github/workflows/*.yml`)
  - Docker base images (`Dockerfile`, `Makefile`)
  - Python/uv documentation tooling (`docs/pyproject.toml`, `docs/uv.lock`)
- **14-day cooldown period**: Apply available dependency updates once they have passed a **14-day cooldown** since publication to allow SBOM/vulnerability/malware detection (matching `.github/dependabot.yml` `cooldown.default-days: 14` and `docs/pyproject.toml` `exclude-newer = "14 days ago"`). Only bypass the cooldown for urgent security fixes.
- **Immutable references (hashes/digests/lockfiles)**:
  - **GitHub Actions**: Pin every `uses:` to a full 40-character commit SHA with a version comment (e.g., `uses: actions/checkout@<sha> # v7.0.1`). Never use floating tags (`@v4`, `@main`, `@stable`).
  - **Lockfiles**: Commit and keep `Cargo.lock` and `docs/uv.lock` strictly in sync with their manifests.
- **Check pending updates before release**: Fetch remote branches / check open Dependabot PRs before cutting a release so eligible updates are folded in and verified before tagging.

## Build, Lint, and Test Workflow

- `make fmt` / `make fmt-check` - format / check formatting.
- `make clippy` - `cargo clippy --all-targets -- -D warnings` (0 warnings required).
- `cargo clippy --features python -- -D warnings` - verify PyO3 bindings have 0 warnings.
- `cargo clippy --target aarch64-apple-darwin -- -D warnings` - verify macOS BPF backend compiles cleanly.
- `make build` - runs tests and exports static musl `./arpwitch`.
- `make smoke` - host smoke test against `./arpwitch`.
- `make info` - verifies static-pie musl linkage, version, and binary size.
- `make docs-sync` / `make docs-build` / `make docs-serve` - syncs, builds (`--clean --strict`), and previews Zensical docs.

## Testing & Documentation Conventions

- Place focused unit tests in `#[cfg(test)] mod tests` within each `src/` module.
- Place end-to-end streaming, anomaly detection, CIDR, `--exec-on`, `SIGHUP`, and NDP tests in `tests/integration.rs` using `tempfile::TempDir` and mock `PacketSource` (never requiring root).
- When changing CLI flags, event schema, Python bindings, or OUI behavior, update `README.md`, `docs/docs/`, and `python/arpwitch/__init__.pyi` in the same change.
- Never use em-dashes (`—`) in prose, comments, CLI strings, or documentation; use plain ASCII hyphens (`-`) instead.
