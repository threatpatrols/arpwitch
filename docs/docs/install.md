# Install & Verify

Prebuilt release packages, static binaries, and native Python wheels (`.whl`) are published on [GitHub Releases](https://github.com/threatpatrols/arpwitch/releases) for Linux (`amd64`, `arm64`) and macOS (`arm64`, `amd64`).

## Python Wheels (`pip` / `uv`)

Install the prebuilt `v1.0.2` native wheel (`abi3-py39`, works on Python 3.9 through 3.13+) directly from GitHub Releases:

```shell
# Linux x86_64
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl

# Linux aarch64
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-manylinux2014_aarch64.manylinux_2_17_aarch64.whl

# macOS Apple Silicon (arm64)
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-macosx_11_0_arm64.whl

# macOS Intel (x86_64)
pip install https://github.com/threatpatrols/arpwitch/releases/download/v1.0.2/arpwitch-1.0.2-cp39-abi3-macosx_10_12_x86_64.whl
```

!!! note "PyPI Package Status"
    The `arpwitch` package currently on PyPI is the legacy `v0.3.10` Python/Scapy release. Use the GitHub Releases wheel URLs above for the `v1.0.2` Rust-backed CLI and native `import arpwitch` bindings.

See the [Python Library](python.md) guide for `OuiDatabase`, `Datafile`, `parse_ethernet_frame`, and `Sniffer` usage.

## Debian / Ubuntu (`.deb`)

```shell
VERSION=1.0.2
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/v${VERSION}/arpwitch_${VERSION}_amd64.deb"
sudo dpkg -i "arpwitch_${VERSION}_amd64.deb"
```

## RHEL / Fedora / Rocky (`.rpm`)

```shell
VERSION=1.0.2
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/v${VERSION}/arpwitch-${VERSION}-1.x86_64.rpm"
sudo rpm -Uvh "arpwitch-${VERSION}-1.x86_64.rpm"
```

## Linux Static Binary (`.tar.gz`)

```shell
VERSION=1.0.2
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/v${VERSION}/arpwitch-v${VERSION}-linux-amd64.tar.gz"
tar -xzf "arpwitch-v${VERSION}-linux-amd64.tar.gz"
sudo install -m 0755 arpwitch /usr/local/bin/arpwitch
```

## macOS (`.tar.gz`)

```shell
# Apple Silicon (arm64) - use darwin-amd64 on Intel Macs
VERSION=1.0.2
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/v${VERSION}/arpwitch-v${VERSION}-darwin-arm64.tar.gz"
tar -xzf "arpwitch-v${VERSION}-darwin-arm64.tar.gz"
sudo install -m 0755 arpwitch /usr/local/bin/arpwitch
```

## Build from Source

```shell
# Static musl Linux binary via Docker (matches CI)
make build

# Or natively with Cargo (Linux or macOS)
cargo build --release --locked
```

## Least-Privilege Capture (`CAP_NET_RAW`)

On Linux, you can grant `CAP_NET_RAW` directly to the binary so `arpwitch` can sniff ARP frames without running as `root`:

```shell
sudo setcap cap_net_raw+ep /usr/bin/arpwitch
```

On macOS, run with `sudo` or ensure your user has read permission on `/dev/bpf*`.

## Verifying Release Signatures & Attestations

Every release includes `SHA256SUMS`, `SHA256SUMS.sigstore.json` (Cosign keyless OIDC bundle), `sbom.cdx.json` (CycloneDX SBOM), and GitHub Artifact Attestations.

### 1. Download & Verify Cosign Signature on `SHA256SUMS`

```shell
VERSION=1.0.2
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/v${VERSION}/SHA256SUMS"
curl -fsSLO "https://github.com/threatpatrols/arpwitch/releases/download/v${VERSION}/SHA256SUMS.sigstore.json"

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
# Works against any downloaded release artifact (.tar.gz, .deb, .rpm, .whl, or raw binary)
gh attestation verify "arpwitch-v${VERSION}-linux-amd64.tar.gz" -R threatpatrols/arpwitch
```

See the [Security & Verification](security.md) guide for the full threat model and supply-chain details.
