# Security & Verification

`arpwitch` is built for production Linux and macOS hosts where low-overhead packet capture, minimal attack surface, and verifiable release provenance matter.

---

## Threat Model & Safety Guarantees

- **Zero C library capture dependencies**: Linux uses direct `AF_PACKET` raw sockets and macOS uses direct `/dev/bpf*` via `libc` - no `libpcap`, Scapy, or Python runtime required.
- **Least-privilege execution**: On Linux, `arpwitch` runs cleanly as a non-root user (such as `systemd`'s `DynamicUser=yes`) with only `CAP_NET_RAW` granted (`AmbientCapabilities=CAP_NET_RAW` or `setcap cap_net_raw+ep`).
- **Non-blocking, isolated `--exec` worker pool**: Subprocesses run in bounded background workers (`--exec-concurrency`) inside dedicated process groups (`setpgid`) with `SIGTERM` -> `SIGKILL` timeout enforcement (`--exec-timeout`) and per-host cooldowns (`--exec-cooldown`).
- **Safe template expansion**: `{VENDOR}` values are shell-escaped in `--exec` command templates, and all event fields are also exported safely via `ARPWITCH_*` environment variables.
- **Atomic datafile writes**: `arpwitch.dat` is written to a temporary file, synced (`sync_all`), and atomically renamed into place so crashes or `SIGHUP` reloads never corrupt observations.

!!! note "Operator-configured `--exec` commands"
    `--exec` templates are trusted operator configuration. Prefer reading `ARPWITCH_*` environment variables inside a dedicated script over interpolating untrusted fields directly into complex shell pipelines.

---

## Verifying Official Releases

Every official release on [GitHub Releases](https://github.com/threatpatrols/arpwitch/releases) is built from source on GitHub-hosted runners and ships with:

- `SHA256SUMS` - SHA-256 digests of all release assets
- `SHA256SUMS.sigstore.json` - keyless Sigstore Cosign signature bundle bound to the GitHub Actions OIDC identity
- `sbom.cdx.json` - CycloneDX Software Bill of Materials
- GitHub Build Provenance & CycloneDX SBOM attestations

```shell
VERSION=v1.0.2

curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/${VERSION}/SHA256SUMS"
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/${VERSION}/SHA256SUMS.sigstore.json"

# 1. Verify keyless Sigstore Cosign signature on SHA256SUMS
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/threatpatrols/arpwitch/\.github/workflows/release\.yml@refs/tags/${VERSION}$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS

# 2. Verify downloaded binary / package checksum
sha256sum --ignore-missing -c SHA256SUMS

# 3. Optional: verify GitHub Build Provenance and SBOM attestations
gh attestation verify "arpwitch-${VERSION}-linux-amd64" -R threatpatrols/arpwitch
gh attestation verify "arpwitch-${VERSION}-linux-amd64" -R threatpatrols/arpwitch \
  --predicate-type https://cyclonedx.org/bom
```

---

## Supply-Chain Policy

- **14-day cooldown**: Dependency updates across Rust crates, GitHub Actions, Docker base images, and Python/uv docs tooling observe a 14-day cooldown before adoption (except urgent security fixes).
- **Immutable references**: GitHub Actions are pinned to 40-character commit SHAs, Docker build images are pinned to multi-arch `@sha256:` digests, and lockfiles (`Cargo.lock`, `docs/uv.lock`) are committed.
- **Automated gates**: CI runs `cargo-deny` (RustSec advisories, license allowlist, crate sources), `actionlint`, `rustfmt`, and `clippy -D warnings` on every push and pull request.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues. Report privately via:

- **GitHub Security Advisories** (preferred): [threatpatrols/arpwitch/security/advisories/new](https://github.com/threatpatrols/arpwitch/security/advisories/new)
- **Email**: `security@threatpatrols.com`
