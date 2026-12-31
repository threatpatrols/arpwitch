# Project

**Arpwitch** is maintained by [Threat Patrols Pty Ltd](https://www.threatpatrols.com).

## Links

- **Repository:** [github.com/threatpatrols/arpwitch](https://github.com/threatpatrols/arpwitch)
- **Releases:** [github.com/threatpatrols/arpwitch/releases](https://github.com/threatpatrols/arpwitch/releases)
- **Issues:** [github.com/threatpatrols/arpwitch/issues](https://github.com/threatpatrols/arpwitch/issues)
- **Organization:** [github.com/threatpatrols](https://github.com/threatpatrols)

## Supply-Chain Security

Every tagged release (`v*`) is built in GitHub Actions with pinned action SHAs and produces:

- Statically linked `musl` Linux binaries (`amd64`, `arm64`) and native macOS binaries (`arm64`, `amd64`)
- Debian (`.deb`), RPM (`.rpm`), and `.tar.gz` packages
- CycloneDX JSON SBOM (`sbom.cdx.json`)
- GitHub Build Provenance and CycloneDX SBOM attestations
- Keyless Sigstore Cosign signature bundle (`SHA256SUMS.sigstore.json`)
