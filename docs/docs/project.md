# Project

**Arpwitch** is maintained by [Threat Patrols Pty Ltd](https://www.threatpatrols.com).

## Links

- **Repository:** [github.com/threatpatrols/arpwitch](https://github.com/threatpatrols/arpwitch)
- **Releases:** [github.com/threatpatrols/arpwitch/releases](https://github.com/threatpatrols/arpwitch/releases)
- **Issues:** [github.com/threatpatrols/arpwitch/issues](https://github.com/threatpatrols/arpwitch/issues)
- **Organization:** [github.com/threatpatrols](https://github.com/threatpatrols)

## Version History

- **`v1.0.0+` (`main` branch):** Full **Rust** rewrite with native Linux `AF_PACKET` and macOS `/dev/bpf*` capture, real-time streaming, non-blocking `--exec` worker pool, ARP MAC-change detection, IPv6 NDP (`--ndp`), embedded IEEE OUI database, and native PyO3/maturin Python bindings.
- **`v0.2.0` - `v0.3.10` ([`legacy-python`](https://github.com/threatpatrols/arpwitch/tree/legacy-python) branch):** Original Python 3 implementation built on `scapy`, `psutil`, and `ouilookup` (formerly the `master` branch, preserved for historical reference).
- **`v2018.x`:** Deprecated year-based legacy Python releases.

## Supply-Chain Security

Every tagged release (`v*`) is built in GitHub Actions with pinned action SHAs and produces:

- Statically linked `musl` Linux binaries (`amd64`, `arm64`) and native macOS binaries (`arm64`, `amd64`)
- Debian (`.deb`), RPM (`.rpm`), and `.tar.gz` packages
- CycloneDX JSON SBOM (`sbom.cdx.json`)
- GitHub Build Provenance and CycloneDX SBOM attestations
- Keyless Sigstore Cosign signature bundle (`SHA256SUMS.sigstore.json`)
