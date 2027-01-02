<div align="center">

<h1>QProtect</h1>

<h3>A reverse proxy that adds post-quantum security to existing applications.</h3>

<p><strong>Bring hybrid post-quantum encryption and quantum-resistant server identities<br>in front of existing applications.</strong></p>

<p><a href="docs/HOW_IT_WORKS.md"><strong>Explore how QProtect works →</strong></a> &nbsp;·&nbsp; <a href="docs/DEPLOYMENT.md">Choose a deployment path</a></p>

</div>

<p align="center"><img src="docs/assets/qprotect-edge-hero.svg" alt="QProtect protects traffic between clients and existing applications, with hybrid key exchange, server identity and session verification" width="100%"></p>

<p align="center"><strong>CONFIGURABLE SESSION SIGNATURES</strong><br>Choose public-key ML-DSA-65 or shared-secret HS256. HS256 can keep its secret in a hardware security module (HSM).</p>

<table>
<tr>
<td align="center"><img src="docs/assets/icon-connection.svg" width="36" height="36" alt=""><br><strong>Protect the connection</strong><br>Evaluate TLS 1.3 with hybrid post-quantum key exchange</td>
<td align="center"><img src="docs/assets/icon-identity.svg" width="36" height="36" alt=""><br><strong>Choose server identity</strong><br>Compare classical and post-quantum certificate profiles</td>
<td align="center"><img src="docs/assets/icon-observation.svg" width="36" height="36" alt=""><br><strong>See what happened</strong><br>Review probe results and observed request records</td>
</tr>
</table>

## Who QProtect is for

QProtect is for platform, infrastructure, and security teams evaluating post-quantum TLS in front of applications they already run. It gives application teams a way to explore the connection changes without rewriting the application.

## Session signatures: choose the trust model

**QProtect can verify either public-key ML-DSA-65 signatures or shared-secret
HS256 signatures.** Choose the same mode in the application that issues the
cookie and in QProtect using `QPROTECT_SESSION_ALGORITHM`. The default is
`ML-DSA-65`.

| Mode | Signing and verification | Key material |
|:--|:--|:--|
| `ML-DSA-65` · public-key | LoginApp signs; QProtect verifies in its native worker pool | LoginApp publishes its public key; QProtect does not need the private key |
| `HS256` · shared-secret | LoginApp signs and QProtect verifies using the same secret | The secret can be held in an HSM; no public key is published |

For HS256, QProtect reuses a PKCS#11 session and key handle per verifier
thread. The HMAC secret stays inside the HSM; QProtect sends each token to the
HSM for verification.

Routes that require authentication use the selected session cookie; routes
configured as public do not need one. See the [cookie contract and session
policy](docs/DEPLOYMENT.md#session-cookie-contract) and the
[HS256 HSM setup](login-app/README.md#optional-hs256-with-pkcs11).

## Runtime route kill switch

**Disable a vulnerable route immediately, without restarting QProtect.**
Operators can block an exact path or an entire path subtree, for one HTTP
method or all methods. QProtect rejects the request before authentication and
before it reaches the application. Durable rules come from a mounted JSON file
and take effect after a graceful NGINX reload. A loopback-only API is also
available for immediate temporary overrides. See the
[kill-switch commands and behavior](docs/DEPLOYMENT.md#emergency-per-route-kill-switch).

## Architecture

```mermaid
flowchart LR
    C[Client] -->|TLS 1.3 request| E[TLS and request routing]
    E -->|session token| V[ML-DSA or HSM verifier workers]
    V -->|verification result| E
    E -->|accepted request| A[Existing application]
    I[Session issuer JWKS] -. public signing keys .-> E
```

QProtect sits in front of an application and negotiates the configured TLS
policy. It verifies the configured session token before forwarding requests
to protected routes. Routes, public endpoints, rate limits,
token claim expectations, JWKS caching, and verifier capacity are deployment
settings. Operators can also disable a route or route subtree at runtime
through a loopback-only control endpoint; no proxy restart is required.
QProtect does not assume application-specific login or logout paths.

NGINX handles network I/O with its event-driven worker model. **ML-DSA
session signature checks run on a dedicated, bounded worker pool**, so an
NGINX worker can handle other connections while a request waits for its
verification result. TLS handshake cryptography and lightweight token
parsing still use NGINX worker CPU. In the measured workload, this remaining
worker-side work was not a significant performance limitation.

In three isolated four-thread runs of the native ML-DSA-65 worker path, the
combined input assembly, base64url decoding, key import, OpenSSL setup, and
verification averaged **114.400 µs mean**, **123.309 µs p95**, and **215.885 µs
p99**, with **zero failures**. This excludes NGINX queue wait and HTTP/TLS.

In a separate warmed request-path run, QProtect handled **8,722 requests per
second** at **3.201 ms p95** and **5.131 ms p99**, with no errors. This used 10
persistent connections and a valid two-chunk ML-DSA-65 cookie. These local
measurements are not a production capacity guarantee. Async TLS would be worth
evaluating if profiling shows handshake crypto saturating NGINX workers. See the
[end-to-end methodology and results](reports/performance/PERF_COMPARISON_REPORT.md),
[isolated worker results](reports/performance/PERF_NATIVE_MLDSA65_WORKER_2027-01-02.md),
and [isolated EVP results](reports/performance/PERF_OPENSSL_MLDSA65_CRYPTO_ONLY_2026-12-24.md).

QProtect instances do not store user sessions, so a client can reach any
instance. Add instances to share traffic; the session issuer and application
must also be able to handle the added load.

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

The control and observation dashboard is an optional, separate workload. It shows the policy currently deployed, runs an OpenSSL probe, and inspects the values recorded by QProtect; policy changes themselves go through the deployment workflow, which updates the ConfigMap and rolls out QProtect. The dashboard’s **How it works** page is served by that workload; [HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) is the standalone project guide linked from this README.

```mermaid
flowchart LR
    U[Operator] -->|Review deployed policy| D[Dashboard]
    W[Deployment workflow] -->|ConfigMap update + rollout| Q[QProtect]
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
`config/build-sources.env` and verified against the downloaded archives at build time.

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

The Spring Boot LoginApp demonstrates request forwarding and cookie handling through QProtect. After login it issues a short-lived ML-DSA-65 JWS in `HttpOnly`, `Secure`, `SameSite=Strict` cookies split into 3,000-character chunks. QProtect's demo deployment config makes the sign-in page, `POST /api/login`, and `POST /api/logout` public and applies the issuer, audience, token lifetime, rate-limit, and JWKS settings. Those paths and values are example deployment policy, not LoginApp logic in the proxy. The workspace includes a **Log out** button that clears the chunked and legacy cookie names and redirects to sign-in. Sessions are stateless bearer tokens: a copied token remains valid until its configured expiry, because shared revocation state is not configured. Unknown key IDs are rejected without a JWKS network refresh; key rotation can take up to the configured JWKS cache TTL to become visible. LoginApp signs with the JDK's ML-DSA implementation and publishes its public keys as JWKS; QProtect fetches and caches them over certificate-validated TLS and verifies in its native OpenResty module on the NGINX thread pool. No signer or verifier service is required. See the [LoginApp session configuration](login-app/README.md) and [deployment settings](docs/DEPLOYMENT.md#qprotect-session-policy).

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
