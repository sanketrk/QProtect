<div align="center">

<h1>QProtect</h1>

<h3>A reverse proxy that adds post-quantum security to existing applications.</h3>

<p><strong>Bring hybrid post-quantum encryption and quantum-resistant server identities<br>in front of existing applications.</strong></p>

<p><a href="docs/HOW_IT_WORKS.md"><strong>Explore how QProtect works →</strong></a> &nbsp;·&nbsp; <a href="#probe-and-observation">See the probe and observation screens</a> &nbsp;·&nbsp; <a href="docs/DEPLOYMENT.md">Choose a deployment path</a></p>

</div>

<p align="center"><img src="docs/assets/qprotect-edge-hero.svg" alt="QProtect protects traffic between clients and existing applications, with policy control and runtime observation" width="100%"></p>

<table>
<tr>
<td align="center"><img src="docs/assets/icon-connection.svg" width="36" height="36" alt=""><br><strong>Protect the connection</strong><br>Evaluate TLS 1.3 with hybrid post-quantum key exchange</td>
<td align="center"><img src="docs/assets/icon-identity.svg" width="36" height="36" alt=""><br><strong>Choose server identity</strong><br>Compare classical and post-quantum certificate profiles</td>
<td align="center"><img src="docs/assets/icon-observation.svg" width="36" height="36" alt=""><br><strong>See what happened</strong><br>Review probe results and observed request records</td>
</tr>
</table>

## Who QProtect is for

QProtect is for platform, infrastructure, and security teams evaluating post-quantum TLS in front of applications they already run. It gives application teams a way to explore the connection changes without rewriting the application.

## Architecture: non-blocking verification and horizontal scaling

ML-DSA session verification is CPU work, so QProtect never runs it on the
NGINX event loop. The native module posts each `EVP_DigestVerify` call to a
dedicated NGINX thread pool (`qprotect_mldsa_verify`, 4 threads with a
bounded queue of 256 in the supplied configurations) and returns
`NGX_AGAIN`. That request waits for its verdict, but the worker process
keeps accepting and serving other connections; a completion handler resumes
the request phases when verification finishes. If the pool is unavailable
or its queue is full, QProtect rejects the request with `503` rather than
queueing without bound or letting an unverified request through — overload
fails closed.

This separation is deliberate. Signature verification has a predictable,
self-contained cost (about 0.1 ms per ML-DSA-65 verification in the
[project benchmark](reports/performance/PERF_OPENSSL_MLDSA65_CRYPTO_ONLY_2026-12-24.md)),
so it belongs on worker threads sized for CPU, not on the event loop that
also owns TLS handshakes, proxying, and every other connection. A slow or
hostile verification load can therefore saturate the verifier pool without
stalling unrelated traffic on the same instance.

QProtect instances are also stateless with respect to sessions: the session
travels in the client's cookie, verification is local, and the JWKS is
fetched over validated TLS and cached per instance. Capacity therefore
scales horizontally — each additional replica brings its own verifier
thread pool, so verification throughput grows roughly linearly with replica
count, with no session affinity required from the load balancer.

Two limits move rather than disappear when scaling out. First, each
instance still has a finite verifier queue, so traffic must be spread
evenly and an instance whose queue is saturated will shed load with `503`
until capacity catches up; sizing replicas (and pool threads) to peak
verification demand remains an operator responsibility. Second, shared
dependencies — the JWKS endpoint each replica refreshes from, and the
upstream application — become the next ceilings once verification is no
longer the constraint.

<a id="probe-and-observation"></a>
## Probe and observation

The probe checks a TLS handshake. The observation view shows connection details recorded by QProtect.

<p><strong>Handshake probe</strong><br><a href="docs/assets/screenshots/handshake-probe.png"><img src="docs/assets/screenshots/handshake-probe.png" alt="QProtect dashboard showing an ML-DSA-44 TLS 1.3 probe result, hybrid X25519 and ML-KEM-768 key exchange, and the self-signed test certificate notice" width="100%"></a><br><sub>ML-DSA-44 test identity. The certificate shown is self-signed.</sub></p>

<p><strong>Runtime observation</strong><br><a href="docs/assets/screenshots/runtime-observation.png"><img src="docs/assets/screenshots/runtime-observation.png" alt="QProtect dashboard showing recent requests with TLS 1.3, cipher, hybrid X25519 and ML-KEM-768 key exchange, and site name" width="100%"></a><br><sub>Recent requests with negotiated TLS details and requested site name.</sub></p>

<details>
<summary><strong>What do TLS, SNI, and PQC mean?</strong></summary>

- **TLS** is the encryption used by HTTPS.
- **Post-quantum cryptography (PQC)** refers to algorithms designed to resist attacks from future quantum computers.
- **Server Name Indication (SNI)** is the website name sent when a secure connection begins. QProtect uses it to choose the right server certificate.
- **Hybrid key exchange** combines the established X25519 method with the post-quantum ML-KEM-768 method to agree on connection keys.
- **ML-DSA** is a post-quantum digital-signature algorithm used here for server identity certificates. It has a different job from key exchange.

</details>

## Choose what to evaluate

| Profile | What it allows | What it helps you explore |
|:--|:--|:--|
| **Baseline** | Classical TLS 1.3 groups and an ECDSA P-384 certificate | A classical comparison point |
| **Hybrid** | `X25519MLKEM768` for the configured listener and verified upstream path | A migration path that combines classical and post-quantum key exchange |
| **Full-PQC** | Hybrid and classical groups, plus classical, ML-DSA-44, and ML-DSA-65 certificate profiles selected by hostname | Mixed client support and post-quantum identities |

A certificate identifies the server. Key exchange establishes the secret used to encrypt the connection. QProtect lets you evaluate these as separate parts of a migration.

## How teams use QProtect

```mermaid
flowchart LR
    B[Build pinned runtime] --> P[Choose connection profile]
    P --> T[Probe with PQC-capable OpenSSL]
    T --> O[Inspect QProtect access logs]
    O --> B
```

1. **Build:** compile OpenResty against the custom OpenSSL 3.5.9 runtime. Source archives must match the supplied SHA-256 values.
2. **Configure:** select a baseline, hybrid, or full-PQC profile and provide certificate Secrets.
3. **Connect:** use a client that supports the selected TLS group and certificate signature.
4. **Verify:** inspect the negotiated protocol, cipher, key exchange, certificate identity, and proxy result.

## Runtime evidence

| Capability | Evidence in the pinned test runtime |
|:--|:--|
| OpenResty linked to the custom OpenSSL build | Runtime smoke-tested |
| TLS 1.3 listener; TLS 1.2 rejected | Runtime smoke-tested |
| Hybrid `X25519MLKEM768` key exchange, inbound and outbound | Runtime smoke-tested |
| Classical, ML-DSA-44, and ML-DSA-65 certificate generation and hostname routing | Runtime smoke-tested |
| ML-DSA-65 LoginApp session JWS | JDK signing with native QProtect verification |
| OpenShift restricted-v2 arbitrary UID | CRC/OpenShift Local runtime-tested |
| Passthrough Route and hybrid proxy request | CRC/OpenShift Local runtime-tested |

## Add the control and observation dashboard

The control and observation dashboard is an optional, separate workload. It can change an allowlisted key-exchange policy, run an OpenSSL probe, and inspect the values recorded by QProtect. The dashboard’s **How it works** page is served by that workload; [HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) is the standalone project guide linked from this README.

```mermaid
flowchart LR
    U[Operator] -->|Choose policy| D[Dashboard]
    D -->|ConfigMap update + rollout| Q[QProtect]
    D -->|OpenSSL probe| Q
    Q -->|TLS and request access logs| D
    D -->|Show observed result| U
```

The dashboard reads pod logs through the Kubernetes API. Browser APIs are not used as proof of the negotiated key-exchange group. See the [dashboard guide](qprotect-dashboard/README.md) and [dashboard code](qprotect-dashboard/static/how-it-works.html).

## Try it

For the complete build and deployment choices, see the [deployment guide](docs/DEPLOYMENT.md). The smoke scripts build the image, create temporary certificates and an upstream, check the handshake, and clean up.

<details>
<summary><strong>Run the Docker hybrid smoke test</strong></summary>

Requirements: Docker. Source archive versions and SHA-256 values are locked in
`config/build-sources.env` and checked by CI.

```sh
./tests/hybrid-smoke.sh
```

For classical and ML-DSA certificate profiles:

```sh
./tests/full-pqc-smoke.sh
```

</details>

<details>
<summary><strong>Deploy the OpenShift reference</strong></summary>

The reference manifests use placeholder image digests and hostnames. Replace them, provide the classical, ML-DSA-44, ML-DSA-65, and upstream CA Secrets, then review before applying. The upstream CA Secret is named `qprotect-internal-ca` and must contain `ca.crt`.

```sh
kubectl apply --dry-run=client -k deploy/openshift
kubectl apply -k deploy/openshift
```

Create the `qprotect-dashboard-auth` and `qprotect-dashboard-tls` Secrets
before deploying the dashboard, and replace the Route destination CA bundle.
See the [dashboard deployment instructions](qprotect-dashboard/README.md).

</details>

<details>
<summary><strong>Run the LoginApp demo</strong></summary>

The Spring Boot LoginApp demonstrates request forwarding and cookie handling through QProtect. After login it issues a short-lived ML-DSA-65 JWS in `HttpOnly`, `Secure`, `SameSite=Strict` cookies split into 3,000-character chunks. QProtect requires a valid session for application routes, checks the token issuer and audience, and verifies its signature and expiry before forwarding. Application requests without a valid cookie receive `401` (or redirect to sign-in for HTML navigation); only the sign-in page and script, `POST /api/login`, and `POST /api/logout` are available without a session. QProtect's local health and readiness probes remain available to platform checks. The workspace includes a **Log out** button that clears the current chunked and legacy cookie names and redirects to sign-in. Sessions are stateless bearer tokens: a copied token remains valid until its 15-minute expiry, because shared revocation state is not configured. Unknown key IDs are rejected without a JWKS network refresh; key rotation can take up to the configured JWKS cache TTL to become visible. LoginApp signs with the JDK's ML-DSA implementation and publishes its public keys at `/.well-known/jwks.json`; QProtect fetches and caches the JWKS over certificate-validated TLS and verifies in its native OpenResty module on the NGINX thread pool. No signer or verifier service is required. See the [LoginApp session configuration](login-app/README.md).

Login credentials are supplied through environment variables; the repository
does not include a usable demo account. The complete local proxy setup is in
the [LoginApp guide](login-app/README.md). For transport evidence, use the
PQC-capable client harness:

```sh
./tests/login-app-smoke.sh
```

</details>

## Scope and assurance

QProtect is an experimental evaluation runtime. The evidence above applies to specific builds and platforms; it does not establish universal compatibility, production readiness, or FIPS certification. The OpenSSL FIPS provider is enabled in the build, but provider activation alone is not a certification claim.

Certificate issuance, hardware or cloud key storage, high availability, rotation, and release assurance remain separate deployment concerns.

## Project links

| Start here | Engineering and operations |
|:--|:--|
| [How QProtect works](docs/HOW_IT_WORKS.md) | [Deployment guide](docs/DEPLOYMENT.md) |
| [Control and observation dashboard](qprotect-dashboard/README.md) | [Threat model](docs/THREAT_MODEL.md) |
| [LoginApp demo](login-app/README.md) | [Production readiness](docs/PRODUCTION_READINESS.md) |
| [Full-PQC scope](docs/FULL_PQC_PRODUCTION_SCOPE.md) | [Security reporting](docs/project/SECURITY.md) |

QProtect is licensed under Apache-2.0. See [CONTRIBUTING](docs/project/CONTRIBUTING.md), [GOVERNANCE](docs/project/GOVERNANCE.md), [SUPPORT](docs/project/SUPPORT.md), [CODE_OF_CONDUCT](docs/project/CODE_OF_CONDUCT.md), [NOTICE](NOTICE), and [LICENSE](LICENSE).
