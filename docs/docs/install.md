# Install & Verify

Prebuilt release packages and binaries are published on [GitHub Releases](https://github.com/threatpatrols/arpwitch/releases) for Linux (`amd64`, `arm64`) and macOS (`arm64`, `amd64`), and Python wheels (CLI + native `import arpwitch` library) are available via PyPI.

## Python (`pip` / `uv` / `pipx`)

```shell
pip install arpwitch
# or as a standalone CLI tool:
uv tool install arpwitch
```

See the [Python Library](python.md) guide for `OuiDatabase`, `Datafile`, `parse_ethernet_frame`, and `Sniffer` usage.

## Debian / Ubuntu (`.deb`)

```shell
curl -LO https://github.com/threatpatrols/arpwitch/releases/latest/download/arpwitch_1.0.0_amd64.deb
sudo dpkg -i arpwitch_1.0.0_amd64.deb
```

## RHEL / Fedora / Rocky (`.rpm`)

```shell
curl -LO https://github.com/threatpatrols/arpwitch/releases/latest/download/arpwitch-1.0.0-1.x86_64.rpm
sudo rpm -Uvh arpwitch-1.0.0-1.x86_64.rpm
```

## Linux Static Binary (`.tar.gz`)

```shell
curl -LO https://github.com/threatpatrols/arpwitch/releases/latest/download/arpwitch-v1.0.0-linux-amd64.tar.gz
tar -xzf arpwitch-v1.0.0-linux-amd64.tar.gz
sudo install -m 0755 arpwitch /usr/local/bin/arpwitch
```

## macOS (`.tar.gz`)

```shell
# Apple Silicon (arm64) — use darwin-amd64 on Intel Macs
curl -LO https://github.com/threatpatrols/arpwitch/releases/latest/download/arpwitch-v1.0.0-darwin-arm64.tar.gz
tar -xzf arpwitch-v1.0.0-darwin-arm64.tar.gz
sudo install -m 0755 arpwitch /usr/local/bin/arpwitch
```

## Build from Source

```shell
# Static musl Linux binary via Docker (matches CI)
make build

# Or natively with Cargo (Linux or macOS)
cargo build --release
```

## Least-Privilege Capture (`CAP_NET_RAW`)

On Linux, you can grant `CAP_NET_RAW` directly to the binary so `arpwitch` can sniff ARP frames without running as `root`:

```shell
sudo setcap cap_net_raw+ep /usr/bin/arpwitch
```

On macOS, run with `sudo` or ensure your user has read permission on `/dev/bpf*`.

## Verifying Release Signatures & Attestations

Every release includes `SHA256SUMS`, `SHA256SUMS.sigstore.json` (Cosign keyless OIDC bundle), `sbom.cdx.json` (CycloneDX SBOM), and GitHub Artifact Attestations.

### 1. Verify Cosign signature on `SHA256SUMS`

```shell
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/threatpatrols/arpwitch/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

### 2. Verify checksum of your downloaded artifact

```shell
sha256sum -c SHA256SUMS --ignore-missing
```

### 3. Verify GitHub Build Provenance & SBOM Attestation

```shell
gh attestation verify arpwitch-v1.0.0-linux-amd64 --owner threatpatrols
```
