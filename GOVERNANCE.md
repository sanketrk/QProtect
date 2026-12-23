# Project Governance

## Roles

- **Maintainers** set project direction, approve releases, and review
  contributions for correctness and security impact.
- **Contributors** propose changes and participate in project discussions.

## Decisions

Routine changes are approved through reviewed pull requests. Security-sensitive
changes, incompatible configuration changes, cryptographic support claims,
and release policy require maintainer review and should have written rationale
in the relevant issue or pull request.

## Maintainers

The initial maintainer list should be recorded with repository/profile
identifiers before public release. A maintainer should not be assumed solely
from repository file ownership.

## Cryptographic claims

PQC or PQC-safe claims require reproducible runtime evidence, an algorithm and
provider scope, a supported-platform matrix, and threat-model review.

## Releases

Release owners must verify:

- CI passes on supported platforms;
- container and source artifacts are reproducible or documented;
- checksums/provenance are published;
- release notes identify security and compatibility changes;
- no unsupported PQC claims are present.
