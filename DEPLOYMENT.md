# Enterprise deployment options

This project is source-available. It does not currently publish an official,
supported, production-ready enterprise image. A prebuilt image is available
only after the repository/container publishing workflow has run successfully;
use it only if you trust the provenance, digest, and QProtect release process.

At present, GitHub Actions publishing attempts are blocked by the account
billing/runner status ("account is locked due to a billing issue"), so this
repository does not have verified upstream prebuilt GHCR images to recommend.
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

## Local hybrid prebuilt-style Compose boot

This example uses published/push-result image names and local test certificates.
It is a demonstration, not a production deployment.

```sh
cd /path/to/QProtect
chmod +x scripts/prebuilt-hybrid-bootstrap.sh
./scripts/prebuilt-hybrid-bootstrap.sh

docker compose -f docker-compose.prebuilt-hybrid.yml pull
docker compose -f docker-compose.prebuilt-hybrid.yml up -d
```

Open `https://localhost:9448` and accept only the locally generated test
certificate. The LoginApp demo credentials are configured only for this local
Compose demonstration.

To stop:

```sh
docker compose -f docker-compose.prebuilt-hybrid.yml down
```

The full-PQC profiles, ML-DSA certificates, browser support, HSM/KMS integration,
certificate trust, signing utility, and production identity policies require
separate validation and are not covered by this local Compose example.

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
