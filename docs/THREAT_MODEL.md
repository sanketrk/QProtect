# Threat Model

This document is the starting point for security and PQC review. It is not a
completed independent assurance assessment.

## Assets

- availability and integrity of routed HTTP traffic;
- confidentiality and integrity of TLS sessions;
- upstream credentials and private keys;
- proxy configuration, logs, and audit records;
- release/build provenance and container supply chain.

## Session bearer risk

Session cookies are stateless ML-DSA-65 bearer tokens with a maximum lifetime
of 15 minutes. Logout clears current chunked and legacy cookie names from the
browser, but does not revoke a copied token. A stolen token remains valid until
expiry. Immediate revocation requires shared state across all QProtect replicas
and is not implemented in this deployment.

Invalid ML-DSA signatures are counted per client address in each NGINX pod;
after 30 failures in 60 seconds, that pod rejects further signature checks
from the address for the remaining window. This limits single-source verifier
saturation but is not a cross-replica or distributed rate limit.
The proxy also atomically admits at most two native signature verifications
per observed source address at a time, before posting work to its four-thread
pool. OpenShift passthrough Routes do not expose the original client source IP
to backend pods, so those counters can represent a router address and combine
multiple external clients. Apply an edge-level client limit when per-client
fairness is required on passthrough Routes.

Lua authorization rejections are logged at most once per observed source
address per minute with a coarse reason code; signatures and cookie values are
never written. Native ML-DSA failures log the first and thirtieth failure in a
window. Dashboard bad-password logs are similarly sampled at the first and
tenth attempt.

## Trust boundaries

1. Internet or network clients to QProtect.
2. QProtect to upstream services.
3. Container configuration/environment to the proxy process.
4. Build/release infrastructure to deployed artifacts.
5. Certificate and key management systems to container mounts/secrets.

## Initial threats

- TLS downgrade or unsupported/incorrect cryptographic configuration.
- Classical cryptographic assets remaining vulnerable to a sufficiently
  capable quantum computer.
- Compromise of private keys in container filesystems or logs.
- Host-header, forwarding-header, SSRF, request-smuggling, or upstream-routing
  mistakes.
- Supply-chain compromise of base images, dependencies, or CI actions.
- Denial of service through resource exhaustion or large request handling.
- Unsafe operator fallback that silently disables security controls.

## PQC scope to define separately

Record and test each of these surfaces independently:

- client-to-proxy key establishment;
- proxy-to-upstream key establishment;
- identity signatures and certificate formats;
- application signatures/tokens and key storage;
- management-plane/authentication traffic;
- rollback and classical/hybrid interoperability policy.

## Required evidence

A PQC claim should link to reproducible evidence for:

- runtime, OpenSSL/provider, and linked-library versions;
- negotiated algorithms and groups;
- certificate/signature formats;
- supported clients and failure behavior;
- downgrade/fallback policy;
- performance/resource impact;
- key and certificate lifecycle;
- independent review status.
