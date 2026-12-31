## Summary

<!-- Describe what this PR changes and why. -->

## Verification Checklist

- [ ] `make fmt-check` passes
- [ ] `make clippy` passes with zero warnings (plus `--features python` and `aarch64-apple-darwin`)
- [ ] `make build` and `make smoke` pass
- [ ] `make info` confirms static-pie musl linkage and acceptable binary size
- [ ] `make docs-build` passes (`--clean --strict`) if docs, CLI, or Python API changed
