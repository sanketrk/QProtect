# Enterprise deployment options

This project is source-available. It does not currently publish an official,
supported, production-ready enterprise image. A prebuilt image is available
only after the repository/container publishing workflow has run successfully;
use it only if you trust the provenance, digest, and QProtect release process.

Forks or enterprises that need prebuilt images should run the workflow from
their own funded/available Actions account and/or publish through a controlled
enterprise registry.

For enterprise use, fork/copy the repository and have your release system build,
scan, sign, and promote images into a registry you control. Validate
certificates, key custody, browser support, PQC runtime support, and
operational controls separately.

## Option 1: Local source build

### Primitives

- Docker with BuildKit
- OpenSSL
- Approved checksums for the pinned OpenSSL 3.5.9 and OpenResty 1.27.1.2 sources
- Java 25 only if building/running the LoginApp outside Docker

Download the pinned source archives, calculate checksums, and build:

```sh
cd /path/to/QProtect

curl -fL "https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz" \
  -o /tmp/openssl-3.5.9.tar.gz
curl -fL "https://openresty.org/download/openresty-1.27.1.2.tar.gz" \
  -o /tmp/openresty-1.27.1.2.tar.gz

export OPENSSL_SHA256="$(sha256sum /tmp/openssl-3.5.9.tar.gz | cut -d' ' -f1)"
export OPENRESTY_SHA256="$(sha256sum /tmp/openresty-1.27.1.2.tar.gz | cut -d' ' -f1)"

docker build \
  --build-arg OPENSSL_SHA256="$OPENSSL_SHA256" \
  --build-arg OPENRESTY_SHA256="$OPENRESTY_SHA256" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .

docker build -t qprotect-login-app ./login-app
```

Build a full-PQC image instead with
`--build-arg QPROTECT_BUILD_PROFILE=full-pqc`.

The repository smoke tests are more complete than a manual single-container
start and require approved checksums:

```sh
export OPENSSL_SHA256='<approved checksum>'
export OPENRESTY_SHA256='<approved checksum>'
./tests/hybrid-smoke.sh
./tests/full-pqc-smoke.sh
./tests/login-app-smoke.sh
```

## Option 2: Prebuilt/published image

The container publishing workflow is
[container-publish.yml](.github/workflows/container-publish.yml). On a successful
push to `main` or release tag, it attempts to publish:

- `ghcr.io/<owner>/qprotect-hybrid:<tag>`
- `ghcr.io/<owner>/qprotect-full-pqc:<tag>`
- `ghcr.io/<owner>/qprotect-baseline:<tag>`
- `ghcr.io/<owner>/qprotect-login-app:<tag>`

For this upstream repository owner, those names would start with
`ghcr.io/sanketrk/`. Package visibility and existence are controlled by GitHub
Packages settings and the workflow result; inspect/pull only after confirming
the package exists and the digest/signature/provenance meets policy.

As of repository publication, no upstream image should be assumed present until
the publishing workflow has run successfully and the package/digest has been
verified. `docker pull ghcr.io/sanketrk/...` cannot establish provenance or
availability by itself.

To download a successfully published package:

```sh
docker pull ghcr.io/sanketrk/qprotect-hybrid:main
docker pull ghcr.io/sanketrk/qprotect-login-app:main
```

For private packages, authenticate:

```sh
echo "$GITHUB_TOKEN" | docker login ghcr.io -u USERNAME --password-stdin
```

## Local LoginApp Compose demo

This stack runs LoginApp over TLS and separates signing from verification. The
signer is the only service with ML-DSA private keys; QProtect and LoginApp talk
to the signer and verifier over certificate-validated TLS. Generated TLS
materials are development-only.

Build local images and create certificates:

```sh
cd /path/to/QProtect
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'
docker build --build-arg OPENSSL_SHA256="$OPENSSL_SHA256" \
  --build-arg OPENRESTY_SHA256="$OPENRESTY_SHA256" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid -t qprotect:hybrid .
docker build -t qprotect-login-app:latest ./login-app
./scripts/prebuilt-hybrid-bootstrap.sh
./scripts/internal-tls-bootstrap.sh
```

For HS256, provide one base64-encoded key to LoginApp and the verifier:

```sh
export QPROTECT_SESSION_JWS_ALGORITHM=HS256
export QPROTECT_SESSION_JWS_HMAC_KEY="$(openssl rand -base64 32 | tr -d '\n')"
docker compose -f docker-compose.prebuilt-hybrid.yml up -d --build
```

For ML-DSA-87, set the algorithm and create the signing key plus verifier-only
public-key copy before starting Compose:

```sh
export QPROTECT_SESSION_JWS_ALGORITHM=ML-DSA-87
./scripts/session-signing-key-bootstrap.sh
docker compose -f docker-compose.prebuilt-hybrid.yml up -d --build
```

Open `https://localhost:9448` and sign in with `demo/demo`. Stop the stack with
`docker compose -f docker-compose.prebuilt-hybrid.yml down`.

For OpenShift, use `pqc-signing/openshift.yaml` for separate TLS-protected
signer and verifier services. Create the named signer, verifier, public-key,
internal-CA, and optional HMAC Secrets from your deployment PKI and key
management process before applying the manifests.

### Full-PQC test certificates

The full-PQC smoke test generates classical, ML-DSA-44, and ML-DSA-65 test
certificates and cleans up them afterward. It is the authoritative repository
example for the runtime-supported certificate layout:

```sh
export OPENSSL_SHA256='<approved checksum>'
export OPENRESTY_SHA256='<approved checksum>'
./tests/full-pqc-smoke.sh
```

The test harness creates:

- `full-pqc-test-certs/classical/tls.{crt,key}`
- `full-pqc-test-certs/mldsa44/tls.{crt,key}`
- `full-pqc-test-certs/mldsa65/tls.{crt,key}`

It removes `full-pqc-test-certs` on completion. Preserve copies temporarily by
editing/running the certificate-generation portion yourself, or start from the
generation commands in `tests/full-pqc-smoke.sh`.

ML-DSA certificate generation requires the project's PQC-capable OpenSSL image
and provider; ordinary workstation OpenSSL may not support `mldsa44` or
`mldsa65`. This repository's full-PQC smoke test creates those certificates
inside `qprotect:full-pqc`, then copies them out. These are test certificates,
not an enterprise PKI process.

For an enterprise deployment, obtain/issue certificates from an approved PKI
provider and mount them at the paths referenced by the selected profile:

- full-PQC classical:
  `/etc/nginx/certs/classical/tls.{crt,key}`
- full-PQC ML-DSA-44:
  `/etc/nginx/certs/mldsa44/tls.{crt,key}`
- full-PQC ML-DSA-65:
  `/etc/nginx/certs/mldsa65/tls.{crt,key}`

Validate native client support for ML-DSA certificates and chain trust before
production use. Browser support and certificate verification behavior vary.

## Fork/enterprise checklist

- Fork or mirror the repository.
- Configure/approve source downloads and checksums.
- Build and scan in controlled CI.
- Sign and attest promoted artifacts.
- Push to an enterprise registry.
- Replace demo credentials and signing secrets.
- Configure certificates/PKI and upstream trust.
- Define browser/client support and fallback policy.
- Test OpenShift/Kubernetes, network policy, Secrets, SCC/restricted settings,
  logging, audit, rotation, rollback, and disaster recovery.
- Do not treat smoke tests or an unsigned `latest`/`main` package as production
  certification.
