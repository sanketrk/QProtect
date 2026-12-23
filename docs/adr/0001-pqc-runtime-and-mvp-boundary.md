# ADR 0001: PQC runtime and MVP boundary

## Status

Proposed

## Context

QProtect's MVP is a reverse proxy with hybrid post-quantum key-establishment
support for inbound TLS and outbound TLS to compatible upstreams. OpenShift is
a reference deployment, not the initial primary reproducibility target.

The stock OpenResty image and a stock distribution OpenSSL cannot be assumed to
provide or link compatible PQC KEM support. QProtect must prove the complete
runtime, not merely the presence of PQC configuration options.

## Decision

- Use a custom OpenResty build linked against the selected PQC-capable OpenSSL
  runtime.
- Start runtime evaluation with an OpenSSL 3.5 or later maintained release
  line, with the exact patch version pinned after compatibility and security
  review.
- Start interoperability work with X25519MLKEM768/ML-KEM-768-style hybrid KEX,
  subject to exact provider and runtime naming/availability.
- Keep classical X.509 identities and signatures in scope as a compatibility
  baseline.
- Do not claim PQC certificates, PQC signatures, PQC mTLS, or application-layer
  PQC token/signature support in the MVP unless a separate ADR approves them.
- Use route or listener policy for downgrade behavior. "PQC required" modes
  must not silently fall back to classical KEX; fallback modes must be explicit
  and documented.
- Make Docker/Compose the primary reproducible build and test target.
- Treat OpenShift as a reference deployment until a supported OpenShift runtime
  matrix exists.

## Consequences

The initial build will need to:

1. compile or package OpenSSL;
2. compile OpenResty/nginx against that exact OpenSSL;
3. ensure runtime loader paths cannot accidentally select a different OpenSSL;
4. expose runtime identity and provider/algorithm diagnostics;
5. validate TLS 1.3 listener and upstream KEX behavior;
6. publish a negotiation and fallback test matrix.

Container supply-chain and long-term maintenance complexity will be higher than
using a stock OpenResty image. This is preferable to a false claim based on a
configuration setting that may not be implemented by the linked runtime.

## Alternatives considered

- Stock OpenResty plus stock OpenSSL: rejected pending evidence that the exact
  image and linked libraries provide required KEX support.
- An external PQC TLS sidecar/gateway: deferred, useful for phased migration,
  but outside the MVP runtime selected for direct OpenResty integration.
- OQS provider/vendor runtime: deferred pending interoperability, maintenance,
  and support analysis.

## Required evidence before implementation approval

- exact OpenSSL patch version and provenance;
- exact OpenResty and nginx source/patch versions;
- linked library and loader paths;
- `openssl list -kem-algorithms` or equivalent provider evidence;
- exact supported TLS group names;
- server and client negotiation captures;
- inbound and outbound smoke tests;
- downgrade/fallback tests;
- documented failure behavior.
