# Release Process

## Before release

- Remove unsupported deployment or PQC claims.
- Review [THREAT_MODEL.md](docs/THREAT_MODEL.md) and security findings.
- Confirm LICENSE, NOTICE, dependency, and container base-image information.
- Run CI and record the exact commit and toolchain.
- Publish supported-platform, algorithm/provider, and interoperability matrices.
- Enable private vulnerability reporting or publish an acknowledged private
  reporting address.
- Record maintainers and release approvers.

## Release artifacts

- source archive or tag;
- signed container or provenance attestation where supported;
- checksums;
- release notes;
- SBOM for the container and source dependencies;
- known limitations and upgrade instructions.

## Cryptographic releases

No release may use "PQC-safe", "PQC-ready", or equivalent assurance language
unless reproducible runtime evidence and review cover every claimed boundary.
Algorithm or provider support should be described narrowly by runtime,
platform, mode, and tested client.

## After release

- Verify the published artifact digest matches CI/build output.
- Announce deprecation and security-impact changes.
- Monitor for base-image, dependency, cryptographic-library, and CI advisories.
- Publish a rollback or patched-release plan for security regressions.
