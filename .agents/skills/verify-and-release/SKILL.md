---
name: verify-and-release
description: >-
  Use when verifying changes before a commit, auditing binary size/linkage,
  testing Python wheels, refreshing Cargo.lock, or cutting a release of arpwitch.
---

# Verification & Release Runbook

Use this procedure to validate changes locally or prepare a tagged release.

## Pre-Commit Verification Gate

Run in order and require zero warnings/failures:

```bash
make fmt-check                                          # or 'make fmt' first
make clippy                                             # Linux static musl clippy (-D warnings)
cargo clippy --features python -- -D warnings           # PyO3 bindings clippy
cargo clippy --target aarch64-apple-darwin -- -D warnings  # macOS BPF clippy
make build                                              # runs unit + integration tests, exports static ./arpwitch
make smoke                                              # host smoke test
make info                                               # verify static-pie musl linkage, version, and size
make docs-build                                         # zensical build --clean --strict
```

If `src/python.rs` or `pyproject.toml` changed, also smoke-test the Python wheel:

```bash
uv tool run maturin build --out /tmp/arpwitch-wheels
```

## Dependency Updates

All ecosystems must follow the **14-day cooldown** and **immutable reference (SHA/lockfile)** policy:

- **Rust crates** (`Cargo.toml` / `Cargo.lock`): Apply updates ≥14 days old, run `make lock`, `make clippy`, and `make build-no-cache`. Audit `make info` for binary size regressions and confirm no dynamic linkage was introduced.
- **GitHub Actions** (`.github/workflows/*.yml`): Update to releases ≥14 days old and pin every `uses:` to the full 40-character commit SHA with a `# vX.Y.Z` comment.
- **Docker base images** (`Dockerfile` / `Makefile`): Keep `rust:*-alpine` updated (≥14 days old).
- **Docs tooling** (`docs/pyproject.toml` / `docs/uv.lock`): Keep `exclude-newer = "14 days ago"` in `docs/pyproject.toml` and verify with `make docs-sync && make docs-build`.

## Cutting a Release

1. Check open Dependabot PRs / remote branches (`git fetch origin`) and fold in eligible updates.
2. Bump `version` in `Cargo.toml` (and `docs/pyproject.toml` if appropriate), refresh `Cargo.lock`, and update `CHANGELOG.md` and `docs/docs/install.md`.
3. Run the full Pre-Commit Verification Gate above.
4. Commit changes and create an annotated tag `vX.Y.Z` (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`).
5. Push `main` and tag `vX.Y.Z` only when explicitly requested by the user.
