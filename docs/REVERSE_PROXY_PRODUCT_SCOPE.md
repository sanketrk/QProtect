# Full reverse-proxy product scope

QProtect is a full PQC-enabled reverse-proxy product, not an MVP-only
prototype. The core is a reverse proxy and TLS/KEX gateway; application signing
and HSM/KMS key custody are optional, isolated capabilities.

## Core product

- classical/PQC/hybrid TLS termination;
- TLS 1.3 only for PQC modes;
- X25519MLKEM768 hybrid key establishment;
- inbound and outbound hybrid KEX;
- classical, ML-DSA-44, and ML-DSA-65 identity profiles;
- SNI/route/listener-based dual-stack routing;
- upstream TLS certificate and hostname verification;
- strict and documented fallback policies;
- host/path routing, load balancing, health, and failover;
- request/response controls, observability, audit, and policy;
- highly available OpenShift deployment;
- certificate rotation/reload;
- arbitrary UID/restricted SCC and read-only-root support.

## Key boundary

The proxy core need not own HSM/KMS solely to proxy traffic. Private identity
keys are required only for certificates terminated or used by QProtect:

- listener identity private keys;
- upstream mTLS identity private keys;
- optional PQC application signing keys.

Ephemeral TLS KEM/session keys are handled by the TLS runtime.

## Key custody modes

- external PKI/identity provider supplies certificates and approved key custody;
- KMS/HSM-backed identity keys through a supported TLS/key provider;
- software-backed development/test keys;
- no application signing/HSM integration unless explicitly enabled.

QProtect must not claim HSM/KMS-equivalent custody for software Secrets.

## Full-PQC release gates

- exact runtime/provider/HSM/KMS product support;
- native ML-DSA-44/65 certificates;
- proven SNI/separate-route dual-stack routing;
- inbound/outbound hybrid handshakes;
- strict/fallback and downgrade tests;
- upstream trust/SNI/mTLS tests;
- HA, failover, rolling upgrade, rotation, and rollback;
- supply-chain, vulnerability, audit, operations, and incident controls;
- formal cryptographic/security review and residual-risk acceptance.
