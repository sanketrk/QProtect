<div align="center">

<h1>QProtect</h1>

<h3>A reverse proxy that adds post-quantum security to existing applications.</h3>

<p><strong>Bring hybrid post-quantum encryption and quantum-resistant server identities<br>in front of existing applications.</strong></p>

<p><a href="HOW_IT_WORKS.md"><strong>Explore how QProtect works →</strong></a> &nbsp;·&nbsp; <a href="#probe-and-observation">See the probe and observation screens</a> &nbsp;·&nbsp; <a href="DEPLOYMENT.md">Choose a deployment path</a></p>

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
| ML-DSA-44/65/87 software signing utility | Sign/verify utility; ML-DSA-87 session JWS option |
| OpenShift restricted-v2 arbitrary UID | CRC/OpenShift Local runtime-tested |
| Passthrough Route and hybrid proxy request | CRC/OpenShift Local runtime-tested |

## Add the control and observation dashboard

The control and observation dashboard is an optional, separate workload. It can change an allowlisted key-exchange policy, run an OpenSSL probe, and inspect the values recorded by QProtect. The dashboard’s **How it works** page is served by that workload; [HOW_IT_WORKS.md](HOW_IT_WORKS.md) is the standalone project guide linked from this README.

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

For the complete build and deployment choices, see the [deployment guide](DEPLOYMENT.md). The smoke scripts build the image, create temporary certificates and an upstream, check the handshake, and clean up.

<details>
<summary><strong>Run the Docker hybrid smoke test</strong></summary>

Requirements: Docker, `OPENSSL_SHA256`, and `OPENRESTY_SHA256` for the approved source archives.

```sh
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'
./tests/hybrid-smoke.sh
```

For classical and ML-DSA certificate profiles:

```sh
./tests/full-pqc-smoke.sh
```

</details>

<details>
<summary><strong>Deploy the OpenShift reference</strong></summary>

The reference manifests use placeholder image digests and hostnames. Replace them, provide the classical, ML-DSA-44, and ML-DSA-65 certificate Secrets, then review before applying:

```sh
kubectl apply --dry-run=client -f openshift-full-pqc.yaml
kubectl apply -f openshift-full-pqc.yaml
kubectl apply -f qprotect-dashboard.yaml
```

Create the `qprotect-dashboard-auth` Secret before deploying the dashboard. The dashboard probe also needs a reachable QProtect image. See the [dashboard deployment instructions](qprotect-dashboard/README.md).

</details>

<details>
<summary><strong>Run the LoginApp demo</strong></summary>

The Spring Boot LoginApp demonstrates request forwarding and cookie handling through QProtect. After login it issues a short-lived `HttpOnly`, `Secure`, `SameSite=Strict` JWS split into 3,000-character cookies with an algorithm-specific prefix. QProtect reassembles the chunks, checks signature and expiry, then forwards requests; invalid or incomplete sessions receive `401`. The workspace includes a **Log out** button that clears every supported session-cookie chunk and redirects to sign-in. Select `HS256` (default) or `ML-DSA-87` with `QPROTECT_SESSION_JWS_ALGORITHM`. LoginApp publishes the signer’s public keys at `/.well-known/jwks.json`; QProtect fetches and caches the JWKS over certificate-validated TLS, then asks a separate TLS-protected verifier to check each JWS. The private signing keys are not mounted in that verifier. The Lua request handler has no FFI crypto calls. See the [LoginApp session configuration](login-app/README.md).

```sh
docker build -t qprotect-login-app ./login-app
docker run --rm -p 127.0.0.1:8080:8080 qprotect-login-app
```

Open `http://localhost:8080/` and sign in with `demo/demo`. For transport evidence, use the PQC-capable client harness:

```sh
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'
./tests/login-app-smoke.sh
```

</details>

## Scope and assurance

QProtect is an experimental evaluation runtime. The evidence above applies to specific builds and platforms; it does not establish universal compatibility, production readiness, or FIPS certification. The OpenSSL FIPS provider is enabled in the build, but provider activation alone is not a certification claim.

Certificate issuance, hardware or cloud key storage, high availability, rotation, and release assurance remain separate deployment concerns. The optional `pqc-signing` utility is separate from the proxy's TLS handshake.

## Project links

| Start here | Engineering and operations |
|:--|:--|
| [How QProtect works](HOW_IT_WORKS.md) | [Deployment guide](DEPLOYMENT.md) |
| [Control and observation dashboard](qprotect-dashboard/README.md) | [Threat model](THREAT_MODEL.md) |
| [LoginApp demo](login-app/README.md) | [Production readiness](PRODUCTION_READINESS.md) |
| [Full-PQC scope](FULL_PQC_PRODUCTION_SCOPE.md) | [Security reporting](SECURITY.md) |

QProtect is licensed under Apache-2.0. See [CONTRIBUTING](CONTRIBUTING.md), [GOVERNANCE](GOVERNANCE.md), [SUPPORT](SUPPORT.md), [CODE_OF_CONDUCT](CODE_OF_CONDUCT.md), [NOTICE](NOTICE), and [LICENSE](LICENSE).
