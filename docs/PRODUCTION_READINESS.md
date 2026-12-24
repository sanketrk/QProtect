# Production readiness

This document defines the minimum release gates for the pragmatic QProtect
target: a highly available OpenShift deployment providing TLS 1.3 hybrid
key-establishment on inbound and outbound paths.

## Release claim

"Production-grade" means that the exact released image and configuration:

- pass reproducible build and runtime tests;
- have documented cryptographic scope and downgrade behavior;
- run under restricted OpenShift SCC;
- have no known critical or high unresolved security findings;
- have supply-chain, rollback, backup, and incident procedures;
- have no unsupported certification claim.

It does not mean CMVP/FIPS-certified or "PQC-safe" unless a separately approved
certificate/platform/build assessment exists.

See [REVERSE_PROXY_PRODUCT_SCOPE.md](./REVERSE_PROXY_PRODUCT_SCOPE.md).
HSM/KMS/application-signing modules are separate from the reverse-proxy core;
they are release blockers only for deployments that require those capabilities.

## Cryptographic scope

The first production target is:

- TLS 1.3;
- inbound and outbound hybrid X25519MLKEM768 key establishment;
- classical X.509 identities/signatures;
- explicit upstream certificate verification and hostname/SNI policy;
- strict mode with no silent downgrade;
- an explicitly documented fallback mode if required.

PQC certificates/signatures, ML-DSA, application-layer PQC, and HSM integration
are separate work packages and are not release blockers for hybrid-KEX-only
scope.

## Engineering gates

1. Pin the builder/runtime base image digests and source provenance.
2. Build and attest amd64 and arm64 images from the same declared toolchain.
3. Verify OpenResty and LuaJIT are linked to the intended OpenSSL libraries.
4. Publish provider, algorithm, TLS-group, and handshake evidence.
5. Test strict and fallback policies; reject classical KEX in strict routes.
6. Verify inbound and outbound SNI, trust anchors, hostname verification,
   certificate rotation, and failure behavior.
7. Run under OpenShift restricted-v2 SCC with arbitrary UID.
8. Test read-only root filesystem and all temporary/log volumes.
9. Run HA, rolling upgrade, pod disruption, rescheduling, and upstream failure
   tests.
10. Scan source, dependencies, container, modules, and runtime for vulnerabilities.
11. Publish SBOM, provenance, checksums, release notes, rollback, and support
    policy.

## OpenShift gates

- replicas: at least 2;
- PodDisruptionBudget;
- topology spread/anti-affinity;
- resources and horizontal or vertical scaling policy;
- NetworkPolicy;
- Secrets externalized and rotation tested;
- Route and Service ownership validated;
- readiness must not succeed until TLS/runtime prerequisites are healthy;
- liveness must avoid unsafe restart loops.

## Explicit exclusions

- no claim of CMVP/NIST applicability from provider activation;
- no claim that two certificates are selected correctly without demonstrated
  SNI/service/certificate routing;
- no claim of PQC application/JWT protection;
- no claim of "PQC-safe" from a successful X25519MLKEM768 handshake alone.
