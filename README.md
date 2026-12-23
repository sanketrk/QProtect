<div align="center">

<h1>QProtect</h1>

<h3>Keep your application behind a proxy. Test stronger HTTPS protection at the edge.</h3>

<p>QProtect is an experimental reverse proxy for trying post-quantum encryption with real application traffic.</p>

<p><a href="HOW_IT_WORKS.md"><strong>See how it works →</strong></a> &nbsp;·&nbsp; <a href="DEPLOYMENT.md">Deployment guide</a> &nbsp;·&nbsp; <a href="#runtime-tested-capabilities">What has been tested</a></p>

</div>

> **Project status:** Experimental. Specific builds have passed handshake and proxy smoke checks. QProtect is not production-ready or certified, and these checks do not prove that every client or platform will work.

## The request path

A client opens an encrypted HTTPS connection to QProtect. QProtect chooses the right server certificate, finishes the encryption handshake, then forwards the request to the application.

```mermaid
flowchart LR
    C([Browser or service]) -->|Opens secure HTTPS connection| Q{{QProtect<br/>Checks the connection<br/>and chooses a certificate}}
    Q -->|Forwards the web request| A[Your application]
    A -->|Sends the response| Q
    Q -->|Returns it over HTTPS| C
    D[Operator dashboard] -.->|Changes allowed encryption<br/>and checks connections| Q
    classDef client fill:#eaf0ff,stroke:#315efb,color:#10213a,stroke-width:2px
    classDef proxy fill:#0d2038,stroke:#69e4ff,color:#fff,stroke-width:3px
    classDef app fill:#eaf8ef,stroke:#08783f,color:#10213a,stroke-width:2px
    classDef tool fill:#f4f2ff,stroke:#8277e8,color:#29245f,stroke-width:2px
    class C client
    class Q proxy
    class A app
    class D tool
```

| **What QProtect checks** | **What QProtect forwards** | **What operators can inspect** |
|:---|:---|:---|
| How the secure connection was encrypted, and which certificate it used | The ordinary web request and response | The negotiated protocol, encryption, requested hostname, and upstream result |

<details>
<summary><strong>Plain-English guide to the terms</strong></summary>

- **TLS** is the encryption used by HTTPS.
- **Post-quantum cryptography (PQC)** means cryptographic algorithms designed to withstand attacks from future quantum computers.
- **Hybrid key exchange** combines a widely used classical method with ML-KEM-768, a newer post-quantum method, to agree on encryption keys.
- **Server Name Indication (SNI)** is the website name a client sends at the start of a TLS connection. QProtect uses that name to choose the matching server certificate.
- **ML-DSA** is a post-quantum digital-signature algorithm. In QProtect, ML-DSA certificates are used to identify the server; they perform a different job from key exchange.

</details>

**Under the hood:** QProtect is built with OpenResty and a custom OpenSSL 3.5.9 runtime. The walkthrough explains the build, handshake, certificate selection, and evidence flow.

---

## Who should evaluate QProtect

- platform/security teams assessing PQC TLS migration;
- OpenResty/OpenSSL engineers investigating custom builds;
- OpenShift teams validating arbitrary UID, SCC, Routes, and runtime linkage;
- organizations planning certificate issuance and secure key storage;
- researchers comparing hybrid encryption and ML-DSA certificate profiles.

## What QProtect achieves today

In the pinned test runtime, QProtect can:

- build OpenResty against a custom OpenSSL 3.5.9 runtime;
- expose a TLS 1.3 listener;
- negotiate `X25519MLKEM768`;
- choose classical, ML-DSA-44, and ML-DSA-65 server certificates based on the requested hostname (SNI);
- proxy a successful request to an upstream;
- run as an arbitrary UID under OpenShift `restricted-v2`;
- provide health and container-health behavior;
- exercise a software-provider ML-DSA signing utility.

These outcomes are useful for:

- PQC migration/interop laboratories;
- platform and OpenSSL/OpenResty integration research;
- architecture and threat-model reviews;
- prototype OpenShift deployments;
- measuring where standard tooling, PKI, clients, and upstreams do and do not
  support the desired algorithms.

## Why teams should look at QProtect

QProtect offers one place to experiment with several normally separate
questions:

1. **Which cryptography software is actually handling the connection?**
2. **Can the proxy use both established and post-quantum methods to agree on encryption keys?**
3. **Can classical and post-quantum server identities coexist on one proxy?**
4. **What happens across OpenShift and upstream TLS boundaries?**
5. **Which pieces remain outside QProtect, such as issuing certificates, secure key storage, and signing?**

It is intended to make those answers reproducible instead of relying on a
configuration that merely names a PQC algorithm.

Cryptographic transitions are infrastructure programs, not configuration
toggles. QProtect separates the major boundaries:

- **Connection encryption:** TLS 1.3 with a choice of hybrid or classical key exchange;
- **Identity:** classical, ML-DSA-44, and ML-DSA-65 certificate profiles;
- **Routing:** choose classical or post-quantum server certificates based on the requested hostname;
- **Application signing:** optional signed-token integration;
- **Key storage:** optional hardware, cloud, or software-provider adapters.

This lets teams evaluate and adopt each boundary independently instead of
conflating provider activation, handshake support, certificates, signing, and
key-management certification.

## Runtime-tested capabilities

Evidence below is specific to the pinned test runtime and platform.

| Capability | Status |
| --- | --- |
| OpenSSL/OpenResty custom linkage | Runtime smoke-tested |
| TLS 1.3 listener and TLS 1.2 rejection | Runtime smoke-tested |
| Inbound/outbound `X25519MLKEM768` | Runtime smoke-tested |
| ML-DSA-44/65 certificate generation | Runtime smoke-tested |
| Hostname-based selection of classical, ML-DSA-44, and ML-DSA-65 certificates | Runtime smoke-tested |
| ML-DSA-44/65 software signing utility | Sign/verify smoke-tested |
| OpenShift restricted-v2 arbitrary UID | CRC/OpenShift Local runtime-tested |
| Passthrough Route and hybrid proxy path | CRC/OpenShift Local runtime-tested |

Runtime evidence does not establish production support across every UBI,
OpenShift, client, upstream, certificate, or key-storage implementation.

## Architecture

```text
Post-quantum or classical client
        |
        | Encrypted HTTPS + requested website name
        v
QProtect proxy + custom OpenSSL runtime
        |
        | Proxied application request
        v
       upstream service

Optional: identity and signing boundary
        |
        +-- software test provider
        +-- Hardware or cloud key-storage adapter
        +-- Certificate issuer
```

The reverse-proxy core, application signing, and key-custody layers are
separate. Hardware or cloud key storage is not a prerequisite for proxy routing or hybrid key exchange.

### Control and observation dashboard

The separate [QProtect control and observation dashboard](qprotect-dashboard/README.md)
can apply allowlisted TLS key-exchange policies to the full-PQC OpenShift
deployment and observe negotiated protocol, encryption method, and key
exchange from QProtect pod access logs. Browser APIs are not used as evidence
for the negotiated key exchange.

See [How QProtect works](HOW_IT_WORKS.md) for the end-to-end build, secure
connection, hostname-based certificate choice, proxy, and observation flows.
The same walkthrough is available in the dashboard's **How it works** page.

## Supported profiles

### `baseline`

Classical TLS 1.3 and ECDSA P-384 identity baseline.

### `hybrid`

TLS 1.3 listener/upstream profile with `X25519MLKEM768`; intended as the
transport migration profile.

### `full-pqc`

Separate hostname-based profiles for classical, ML-DSA-44, and ML-DSA-65
certificates, subject to exact runtime and client support.

The exact profile names and algorithms must be confirmed against a deployed
image; configuration presence is not interoperability evidence.

## Deploy

The repository has two deployment paths:

1. **Docker smoke environment:** reproducible local build and handshake test;
2. **OpenShift reference:** restricted-SCC deployment manifest and passthrough
   Route, with certificates supplied as Secrets.

Neither is a production-ready or certified deployment.

### Browser LoginApp demonstration

The [LoginApp](/Users/sanket/Documents/QProtect/login-app/README.md) is a
Spring Boot backend and browser UI intended to demonstrate request forwarding
and cookie handling through QProtect:

```sh
docker build -t qprotect-login-app ./login-app
docker run --rm -p 127.0.0.1:8080:8080 qprotect-login-app
```

Open `http://localhost:8080/` and sign in with `demo/demo`. For the
QProtect/PQC transport harness:

```sh
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'
./tests/login-app-smoke.sh
```

Browser transport auto-negotiation depends on browser/PQC support. Ordinary
browser APIs do not reliably expose the negotiated TLS KEX group; the harness
uses a PQC-capable OpenSSL client for transport evidence.

### Docker smoke deployment

For enterprise/source and prebuilt-container deployment choices, see
[DEPLOYMENT.md](DEPLOYMENT.md). It documents both local fork/source builds and
the expectations for GitHub Packages publishing. No official prebuilt image
should be assumed available until the publishing workflow has run successfully
and the package/digest has been verified.

Docker smoke tests require approved source checksums and a running Docker
daemon:

```sh
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'

# Build and test hybrid X25519MLKEM768 inbound/outbound proxying.
./tests/hybrid-smoke.sh

# Build and test classical/ML-DSA-44/ML-DSA-65 SNI profiles.
./tests/full-pqc-smoke.sh
```

The scripts generate temporary test certificates, build `qprotect:hybrid` or
`qprotect:full-pqc`, start an upstream and proxy network, run handshake checks,
and clean up. They are evidence tools, not a general Helm/operator installer.

For a manual hybrid image build:

```sh
docker build \
  --build-arg OPENSSL_SHA256="$OPENSSL_SHA256" \
  --build-arg OPENRESTY_SHA256="$OPENRESTY_SHA256" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .
```

Mount certificates and upstream CA material at the paths referenced by
`nginx.conf.hybrid`, then run the image. Exact runtime and upstream trust
configuration must be validated.

### OpenShift reference deployment

Prerequisites:

- OpenShift/Kubernetes CLI access;
- an image in a reachable registry;
- `qprotect-classical`, `qprotect-mldsa44`, and `qprotect-mldsa65` Secrets,
  each containing `tls.crt` and `tls.key`;
- `qprotect-upstream-ca` only if the deployed full-PQC profile enables upstream
  certificate verification;
- Routes matching the configured SNI hostnames;
- permission for the `restricted-v2` SCC and required volumes.

The manifests currently require a digest-pinned image and reviewed hostnames:

```sh
# Review and replace example image, hosts, and Secret names.
kubectl apply --dry-run=client -f openshift-full-pqc.yaml

# Apply only after registry, certificate, Route, and trust-store review.
kubectl apply -f openshift-full-pqc.yaml
oc get pods,routes,svc -n <namespace>
```

The full-PQC manifest is a reference multi-Service/Route deployment. It does
not generate certificates or Secrets, and it does not create production
certificate issuance, secure key storage, DNS, ingress, or external registry authorization.

Example Secret creation (replace PEM files and do not commit private keys):

```sh
kubectl create secret tls qprotect-classical \
  --cert=./classical/tls.crt --key=./classical/tls.key
kubectl create secret tls qprotect-mldsa44 \
  --cert=./mldsa44/tls.crt --key=./mldsa44/tls.key
kubectl create secret tls qprotect-mldsa65 \
  --cert=./mldsa65/tls.crt --key=./mldsa65/tls.key
```

## OpenShift validation status

CRC/OpenShift Local reference runtime checks used `restricted-v2` and SCC-
assigned UID `1000650000`. Production OpenShift, Route, SCC, certificate
issuance, HA, key storage, network, and upstream behavior remain platform-specific release gates.

See [PRODUCTION_READINESS.md](./PRODUCTION_READINESS.md) for release gates,
[THREAT_MODEL.md](./THREAT_MODEL.md) for security boundaries, and
[FULL_PQC_PRODUCTION_SCOPE.md](./FULL_PQC_PRODUCTION_SCOPE.md) for the full
PQC product scope.

## Assurance and security

QProtect does not claim:

- “PQC-safe” or “quantum-proof” status;
- CMVP/NIST/FIPS certification;
- universal PQC interoperability;
- ML-DSA dual-certificate routing from configuration alone;
- hardware-backed key protection from software Secrets.

Provider activation or runtime algorithm listings are evidence points, not
certification.

Report vulnerabilities according to [SECURITY.md](./SECURITY.md).

## Roadmap

- production hardware, cloud, and vendor key-storage adapters;
- JOSE/JWT interoperability review;
- HA, failover, certificate rotation, and rollback tests;
- multi-architecture and client/upstream compatibility matrices;
- formal threat-model and cryptographic review;
- signed provenance, SBOM, and release attestation;
- formal assurance tracks for exact supported platforms and builds.

## Project

QProtect is Apache-2.0 licensed. See [CONTRIBUTING.md](./CONTRIBUTING.md),
[GOVERNANCE.md](./GOVERNANCE.md), [SUPPORT.md](./SUPPORT.md),
[CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md), [NOTICE](./NOTICE), and
[LICENSE](./LICENSE).
