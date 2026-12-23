<div align="center">

<h1>QProtect</h1>

<h3>Explore hybrid post-quantum TLS at the reverse proxy layer</h3>

<p><strong>OpenResty + a custom OpenSSL 3.5.9 runtime · TLS 1.3 · SNI-based identity routing</strong></p>

<p>
  <a href="https://openresty.org/"><img alt="OpenResty 1.27.1.2" src="https://img.shields.io/badge/OpenResty-1.27.1.2-00A86B?logo=nginx&logoColor=white"></a>
  <a href="https://www.openssl.org/"><img alt="OpenSSL 3.5.9" src="https://img.shields.io/badge/OpenSSL-3.5.9-721412?logo=openssl&logoColor=white"></a>
  <a href="#runtime-tested-capabilities"><img alt="TLS 1.3" src="https://img.shields.io/badge/TLS-1.3-315EFB"></a>
  <a href="#assurance-and-security"><img alt="Experimental" src="https://img.shields.io/badge/status-experimental-orange"></a>
</p>

<p><strong><a href="HOW_IT_WORKS.md">Read the How it works guide →</a></strong> &nbsp;·&nbsp; <a href="#runtime-tested-capabilities">Explore runtime evidence</a> &nbsp;·&nbsp; <a href="DEPLOYMENT.md">Deployment guide</a></p>

</div>

> **Experimental runtime:** QProtect has smoke-test evidence for hybrid `X25519MLKEM768` and ML-DSA-44/65 SNI profiles in pinned test builds. It is not production-ready or certified, and it does not claim universal interoperability or “PQC-safe” assurance.

## At a glance

```mermaid
flowchart LR
    C([Client]) -->|TLS 1.3 · SNI · key share| R[OpenShift Route<br/>TLS passthrough]
    R -->|Encrypted TLS| Q{{QProtect<br/>OpenResty + OpenSSL 3.5.9}}
    Q -->|Select group + certificate| H[(TLS handshake)]
    H -->|HTTP after TLS termination| A[Upstream application]
    Q -.->|Access log evidence| D[Control & observation dashboard]
    D -.->|Allowlisted policy + probe| Q
    classDef client fill:#eaf0ff,stroke:#315efb,color:#10213a,stroke-width:2px
    classDef proxy fill:#0d2038,stroke:#69e4ff,color:#fff,stroke-width:3px
    classDef app fill:#eaf8ef,stroke:#08783f,color:#10213a,stroke-width:2px
    classDef evidence fill:#f4f2ff,stroke:#8277e8,color:#29245f,stroke-width:2px
    class C,R client
    class Q proxy
    class H,A app
    class D evidence
```

| **Hybrid key exchange** | **Certificate identity** | **Upstream proxy** | **Runtime evidence** |
|:---:|:---:|:---:|:---:|
| `X25519MLKEM768` | Classical and ML-DSA profiles via SNI | HTTP or verified TLS path | Handshake values from OpenSSL and QProtect logs |

---

## Who should evaluate QProtect

- platform/security teams assessing PQC TLS migration;
- OpenResty/OpenSSL engineers investigating custom builds;
- OpenShift teams validating arbitrary UID, SCC, Routes, and runtime linkage;
- organizations defining PKI and HSM/KMS boundaries;
- researchers comparing hybrid KEX and ML-DSA certificate profiles.

## What QProtect achieves today

In the pinned test runtime, QProtect can:

- build OpenResty against a custom OpenSSL 3.5.9 runtime;
- expose a TLS 1.3 listener;
- negotiate `X25519MLKEM768`;
- route classical, ML-DSA-44, and ML-DSA-65 SNI profiles;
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

1. **Which PQC runtime is actually linked and used?**
2. **Can the proxy negotiate the intended hybrid group?**
3. **Can classical and PQC certificate profiles coexist through routing?**
4. **What happens across OpenShift and upstream TLS boundaries?**
5. **Which pieces remain outside QProtect, such as PKI, HSM/KMS, and signing?**

It is intended to make those answers reproducible instead of relying on a
configuration that merely names a PQC algorithm.

Cryptographic transitions are infrastructure programs, not configuration
toggles. QProtect separates the major boundaries:

- **Transport:** TLS 1.3 hybrid key establishment;
- **Identity:** classical, ML-DSA-44, and ML-DSA-65 certificate profiles;
- **Routing:** SNI/listener-based classical and PQC profiles;
- **Application:** optional PQC signing/JWS boundary;
- **Key custody:** optional HSM/KMS/software-provider adapters.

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
| SNI routing for classical, ML-DSA-44, and ML-DSA-65 | Runtime smoke-tested |
| ML-DSA-44/65 software signing utility | Sign/verify smoke-tested |
| OpenShift restricted-v2 arbitrary UID | CRC/OpenShift Local runtime-tested |
| Passthrough Route and hybrid proxy path | CRC/OpenShift Local runtime-tested |

Runtime evidence does not establish production support across every UBI,
OpenShift, client, upstream, HSM/KMS, PKI, or certificate implementation.

## Architecture

```text
PQC/classical client
        |
        | TLS 1.3 / SNI
        v
QProtect OpenResty + PQC-capable OpenSSL
        |
        | verified TLS / routing policy
        v
       upstream service

Optional: identity and signing boundary
        |
        +-- software test provider
        +-- HSM/KMS/vendor adapter
        +-- PKI/certificate provider
```

The reverse-proxy core, application signing, and key-custody layers are
separate. HSM/KMS is not a prerequisite for proxy routing or hybrid KEX.

### Control and observation dashboard

The separate [QProtect control and observation dashboard](qprotect-dashboard/README.md)
can apply allowlisted TLS key-exchange policies to the full-PQC OpenShift
deployment and observe handshake protocol/cipher/curve values from QProtect
pod access logs. Browser APIs are not used as evidence for negotiated KEX
groups.

See [How QProtect works](HOW_IT_WORKS.md) for the end-to-end build, TLS
handshake, SNI identity selection, proxy, and observation flows. The same
walkthrough is available in the dashboard's **How it works** page.

## Supported profiles

### `baseline`

Classical TLS 1.3 and ECDSA P-384 identity baseline.

### `hybrid`

TLS 1.3 listener/upstream profile with `X25519MLKEM768`; intended as the
transport migration profile.

### `full-pqc`

Separate SNI profiles for classical, ML-DSA-44, and ML-DSA-65 certificates,
subject to exact runtime and client support.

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
not generate certificates or Secrets, and it does not create production PKI,
HSM/KMS, DNS, ingress, or external registry authorization.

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
assigned UID `1000650000`. Production OpenShift, Route, SCC, PKI, HA,
HSM/KMS, network, and upstream behavior remain platform-specific release gates.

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
- HSM/KMS-equivalent key custody from software Secrets.

Provider activation or runtime algorithm listings are evidence points, not
certification.

Report vulnerabilities according to [SECURITY.md](./SECURITY.md).

## Roadmap

- production HSM/KMS and PKCS#11/vendor adapters;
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
