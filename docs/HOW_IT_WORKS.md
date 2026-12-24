# How QProtect works

QProtect is an experimental OpenResty reverse proxy for evaluating hybrid
post-quantum TLS and certificate profiles in front of an existing application.
It builds OpenResty against a custom OpenSSL 3.5.9 runtime, listens for TLS 1.3,
proxies requests upstream, and records handshake details for review.

## Build the runtime

The Docker build downloads OpenSSL and OpenResty source archives and verifies
them against the pinned values in `config/build-sources.env`. It
builds OpenSSL with the FIPS module enabled, then compiles OpenResty against
the custom OpenSSL headers and libraries. The runtime image includes both
custom builds and selects one Nginx configuration using
`QPROTECT_BUILD_PROFILE` (`baseline`, `hybrid`, or `full-pqc`).

At startup, the image substitutes the upstream hostname and port into the
selected configuration and runs OpenResty as a non-root user on port `8443`.
Certificate and key files are supplied separately, usually as mounted
Kubernetes Secrets.

```mermaid
flowchart LR
    A[OpenSSL 3.5.9 source] --> C[Custom OpenSSL runtime]
    B[OpenResty source] --> D[Compile against custom OpenSSL]
    C --> D
    D --> E[QProtect image]
    F[Build profile config] --> E
    G[Mounted certificate Secrets] --> H[Running TLS listener]
    E --> H
```

Enabling a FIPS provider does not by itself establish FIPS certification. The
project treats provider and algorithm checks as runtime evidence, not a
certification claim.

## Process an inbound request

The OpenShift reference uses TLS passthrough Routes. The router forwards the
client's TLS connection to the QProtect Service, which targets the listener on
port `8443`. This lets QProtect's OpenSSL runtime handle the handshake.

```mermaid
sequenceDiagram
    participant C as Client
    participant R as OpenShift passthrough Route
    participant Q as QProtect / OpenResty
    participant O as OpenSSL 3.5.9
    participant A as Upstream application
    C->>R: TLS ClientHello (SNI and supported groups)
    R->>Q: Forward TLS connection unchanged
    Q->>O: Negotiate TLS 1.3 key exchange
    O-->>C: Handshake using selected group and QProtect certificate
    Note over Q: SNI selects the configured certificate profile
    C->>Q: Encrypted HTTP request
    Q->>A: Proxied HTTP request plus forwarding/TLS metadata headers
    A-->>Q: HTTP response
    Q-->>C: TLS-protected response
```

The TLS key exchange and certificate identity are separate:

- `X25519MLKEM768` combines X25519 and ML-KEM-768 for hybrid key exchange.
- Classical, ML-DSA-44, and ML-DSA-65 certificates authenticate the server.
  The full-PQC config selects certificate profiles by SNI.

The baseline profile allows classical groups. The hybrid profile explicitly
configures `X25519MLKEM768`. The full-PQC profile offers only
`X25519MLKEM768`, with no classical key-exchange fallback. Exact behavior depends on
the built image, configured certificates, client, and OpenSSL runtime.

After TLS terminates, OpenResty forwards HTTP to the configured upstream. The
hybrid config also includes a `/resource` path that makes a verified TLS
connection to an HTTPS upstream. The full-PQC reference deployment verifies
the LoginApp upstream certificate and SNI over HTTPS inside the cluster.

## Control and observe

The dashboard is a separate, read-only workload in OpenShift. It reports the
active key-exchange policy, observes QProtect access-log records, and can run
TLS probes. Policy changes go through the deployment workflow, which updates
the ConfigMap and rolls out QProtect; existing TLS connections can continue
until they close. Local demo mode has an in-memory policy selector.

The observation page reads QProtect pod logs through the Kubernetes API. The
access log records request details, TLS protocol, cipher, negotiated curve,
SNI, upstream status, and timings. The page orders observations by timestamp.
A probe runs the PQC-capable OpenSSL client with a selected SNI and reports the
handshake result; it is diagnostic evidence, not a packet capture.

```mermaid
flowchart LR
    U[Operator] -->|Review active policy| D[Dashboard]
    U -->|Deploy reviewed config| W[Deployment workflow]
    W -->|Update ConfigMap + rollout| Q[QProtect pods]
    D -->|TLS 1.3 + selected SNI probe| Q
    Q -->|Access logs| D
    D -->|Protocol, cipher, group, SNI, upstream| U
```

The dashboard requires credentials and a serving certificate stored in
`qprotect-dashboard-auth` and `qprotect-dashboard-tls` Secrets. Its probes run
from the dashboard pod against the QProtect Service. Sample manifests contain
placeholder image digests, names, and hostnames that must be replaced for a
real deployment.

## Scope of evidence

QProtect is an experimental evaluation runtime. Its smoke checks exercise
specific pinned builds and scenarios, including hybrid key exchange, SNI
profiles, proxying, and OpenShift restrictions. They do not establish
interoperability across all clients and platforms, production readiness, or
FIPS certification. Certificate issuance, key custody, HSM/KMS integration,
HA, rotation, and release assurance remain separate operational concerns.

LoginApp uses the JDK ML-DSA provider for application-token signing. QProtect
verifies ML-DSA-65 in its native NGINX module. Neither component is part of
the proxy's TLS handshake.
