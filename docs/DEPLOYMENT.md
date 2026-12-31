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

Build against the checked-in source version and checksum lock:

```sh
cd /path/to/QProtect

docker build \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .

docker build -t qprotect-login-app ./login-app
```

Build a full-PQC image instead with
`--build-arg QPROTECT_BUILD_PROFILE=full-pqc`.

The repository smoke tests use the checked-in checksum lock:

```sh
./tests/hybrid-smoke.sh
./tests/full-pqc-smoke.sh
./tests/login-app-smoke.sh
```

## Option 2: Prebuilt/published image

The container publishing workflow is
[container-publish.yml](../.github/workflows/container-publish.yml). On a successful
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

This stack runs LoginApp over TLS. LoginApp uses the JDK 25 ML-DSA provider to
sign tokens directly from a read-only mounted key directory and publishes the
public keys as JWKS. QProtect verifies ML-DSA-65 in its native NGINX module.
Generated TLS materials are development-only.

Build local images and create certificates:

```sh
cd /path/to/QProtect
docker build --build-arg QPROTECT_BUILD_PROFILE=hybrid -t qprotect:hybrid .
docker build -t qprotect-login-app:latest ./login-app
./scripts/prebuilt-hybrid-bootstrap.sh
./scripts/internal-tls-bootstrap.sh
```

Create the LoginApp ML-DSA-65 signing key before starting Compose. LoginApp
publishes the matching public key through JWKS;
QProtect fetches and caches it for local native verification:

```sh
export QPROTECT_SESSION_JWS_KEY_ID=login-session-65
export QPROTECT_LOCAL_TLS_PASSWORD="$(openssl rand -hex 24)"
export DEMO_USERNAME='operator'
read -r -s -p 'LoginApp password: ' DEMO_PASSWORD; echo
export DEMO_PASSWORD_BCRYPT="$(htpasswd -bnBC 12 '' "$DEMO_PASSWORD" | cut -d: -f2)"
unset DEMO_PASSWORD
./scripts/session-signing-key-bootstrap.sh
docker compose -f deploy/compose/docker-compose.prebuilt-hybrid.yml up -d --build
```

Open `https://localhost:9448` and sign in with the credentials you supplied in
`DEMO_USERNAME` and `DEMO_PASSWORD_BCRYPT`. Stop the stack with
`docker compose -f deploy/compose/docker-compose.prebuilt-hybrid.yml down`.

### QProtect session policy

The proxy reads session policy from environment variables. The Compose demo
provides LoginApp example defaults; override them in the environment or in the
Compose file for another application. Set the issuer and audience to values
that the application actually puts in its signed token. Public route entries
use `METHOD /path`; a trailing `*` matches a path prefix. An empty public-route
setting means every application route requires a valid session. Rate limits
use the same route syntax and are disabled when the route list is empty.

| Variable | Purpose | Demo default |
|:--|:--|:--|
| `QPROTECT_SESSION_ALGORITHM` | Selects `ML-DSA-65` or `HS256`; set the same value in LoginApp and QProtect | `ML-DSA-65` |
| `QPROTECT_SESSION_HS256_KID` | Expected HSM key ID for HS256; set identically in LoginApp and QProtect | unset |
| `QPROTECT_SESSION_ISSUER` | Required token `iss` claim | `qprotect-login-app` |
| `QPROTECT_SESSION_AUDIENCE` | Required token `aud` claim | `qprotect-session-proxy` |
| `QPROTECT_SESSION_PUBLIC_ROUTES` | Routes allowed without a session | LoginApp sign-in, login, and logout routes |
| `QPROTECT_SESSION_RATE_LIMIT_ROUTES` | Routes to limit by client IP | `POST /api/login` |
| `QPROTECT_SESSION_RATE_LIMIT_MAX` / `...WINDOW_SECONDS` | Requests allowed per route and client IP per window | `10` / `60` |
| `QPROTECT_SESSION_SIGN_IN_URI` | Redirect target for HTML requests with no valid session; empty returns 401 | `/index.html` |
| `QPROTECT_SESSION_MAX_TOKEN_AGE_SECONDS` | Maximum age of the token's `iat` | `900` |
| `QPROTECT_SESSION_MAX_TOKEN_LIFETIME_SECONDS` | Maximum `exp - iat` | `900` |
| `QPROTECT_SESSION_CLOCK_SKEW_SECONDS` | Allowed timestamp skew | `30` |
| `QPROTECT_SESSION_JWKS_PATH` | JWKS resource path on the upstream | `/.well-known/jwks.json` |
| `QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS` / `...STALE_TTL_SECONDS` | Fresh and stale-if-error JWKS cache windows | `300` / `900` |
| `QPROTECT_SESSION_VERIFY_FAILURE_LIMIT` / `...WINDOW_SECONDS` | Invalid signatures allowed per client IP and window | `30` / `60` |
| `QPROTECT_SESSION_VERIFY_CONCURRENCY_LIMIT` / `...INFLIGHT_TTL_SECONDS` | Concurrent verifications per client IP and reservation expiry | `2` / `60` |
| `QPROTECT_SESSION_AUTH_LOG_WINDOW_SECONDS` | Per-client auth-failure log sampling window | `60` |
| `QPROTECT_PKCS11_MODULE`, `...TOKEN_LABEL`, `...KEY_LABEL`, `...PIN_FILE` | QProtect vendor module and HSM key selection | unset; HS256 only |
| `QPROTECT_PKCS11_JAVA_CONFIG` | LoginApp SunPKCS11 provider config path | unset; HS256 only |

These settings define application route and claim policy and select the
session JWS algorithm. They do not add application-specific endpoints to the
proxy.

### Emergency per-route kill switch

QProtect can load durable route blocks from a mounted JSON file. Set
`QPROTECT_ROUTE_KILLSWITCH_FILE` to the file path and mount the file read-only
into the container. Each entry uses an exact path or a subtree ending in
`/*`; method `*` matches every method. Query strings are not part of the route
match. For example, `/api/v1/risky/*` covers that route and all paths below it;
`/*` disables every application path.

```json
{
  "disabled_routes": [
    { "method": "*", "path": "/api/v1/risky/*" },
    { "method": "POST", "path": "/admin/export" }
  ]
}
```

After changing the mounted file, gracefully reload NGINX. New workers load the
policy and existing workers drain their active requests:

```sh
docker compose exec -T qprotect \
  /opt/openresty/nginx/sbin/nginx -p /opt/openresty/nginx/ \
  -c /tmp/nginx.conf -s reload
```

For OpenShift, run the same command once per replica:

```sh
oc exec <qprotect-pod> -c qprotect -- \
  /opt/openresty/nginx/sbin/nginx -p /opt/openresty/nginx/ \
  -c /tmp/nginx.conf -s reload
```

The Compose examples mount `deploy/route-killswitch.json.example` at
`/etc/qprotect/route-killswitch.json`. The OpenShift Kustomize example mounts
`deploy/openshift/route-killswitch.json.example` through a ConfigMap. Replace
the source for your chosen deployment with your managed file and set
`QPROTECT_ROUTE_KILLSWITCH_FILE` to its mounted path. For multiple replicas,
update the mounted source and gracefully reload each proxy. In OpenShift, the
ConfigMap volume updates asynchronously; reload after the new file appears in
each pod.
If a configured file is missing or invalid, QProtect rejects application
routes with `503` until a valid policy is loaded.

For an immediate temporary override, the loopback control API listens only on
`127.0.0.1:8085` inside each QProtect container and is not exposed through the
public Service. Use container or pod exec access to call it. A disabled route
returns `503` before session checks or upstream forwarding, including when
the route is otherwise public.

Disable a path for every method:

```sh
docker compose exec -T qprotect curl -fsS -X POST \
  http://127.0.0.1:8085/_qprotect/admin/routes/disable \
  -H 'Content-Type: application/json' \
  -d '{"method":"*","path":"/api/v1/risky/*"}'
```

Use `"method":"POST"` to disable only that method. `GET /_qprotect/admin/routes`
shows mounted rules and temporary runtime overrides. Posting the same method
and path to `/_qprotect/admin/routes/enable` clears only the runtime override;
remove a mounted rule from the file and reload NGINX to re-enable a durable
block.

### Session cookie contract

An application only needs to issue this cookie for routes that QProtect is
configured to protect. A request to a route listed in
`QPROTECT_SESSION_PUBLIC_ROUTES` does not need a session cookie. An application
that does not use cookie sessions can mark its routes public; QProtect then
provides TLS and proxying for those routes without session authentication.
Every route omitted from that list requires a valid cookie and gets `401` (or
the configured sign-in redirect for HTML requests) when the cookie is absent
or invalid.

For protected routes, the browser sends the session in the HTTP `Cookie`
request header. The reference format is:

| Part | Required format |
|:--|:--|
| Cookie names | ML-DSA mode uses `QPROTECT_SESSION_MLDSA65_0` through `_3`; HS256 mode uses `QPROTECT_SESSION_HS256_0` through `_3`. Indexes start at 0 with no gaps. QProtect orders chunks by index. The matching unchunked cookie name is also accepted. Do not send both formats together. |
| Chunk values | Consecutive pieces of one compact JWS string, each at most 3,000 characters; at most four chunks (12,000 characters total). Missing, duplicate, or out-of-range chunks are rejected. |
| JWS | Three compact segments: base64url protected header, base64url JSON payload, and a signature. |
| Header | `alg` is the configured `ML-DSA-65` or `HS256`, `typ: JWT`, and a nonempty `kid`. ML-DSA `kid` selects a public key from JWKS; HS256 `kid` must equal `QPROTECT_SESSION_HS256_KID` and selects the configured HSM key. |
| Claims | Nonempty string `sub`, configured `iss` and `aud`, numeric `iat` and `exp`; optional numeric `nbf`. Age, lifetime, and clock-skew limits come from the session policy settings above. |
| Cookie attributes | Set `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`. Set cookie lifetime no longer than the token's `exp`. |

The browser joins no chunks itself: it sends each cookie pair in the request
header, and QProtect orders and reassembles the pieces before parsing and
verifying the JWS. The selected algorithm determines the cookie name and
signature verification path. Chunk size/count, route policy, and token claims
are deployment settings or shared LoginApp/QProtect configuration.

### HS256 with PKCS#11

Set `QPROTECT_SESSION_ALGORITHM=HS256` in LoginApp and QProtect and configure
the same `QPROTECT_SESSION_HS256_KID` in both. Provision a shared HSM secret
key of at least 32 random bytes with `CKM_SHA256_HMAC` and both signing and
verification enabled. LoginApp
uses the JDK `SunPKCS11` provider and a provider config file
(`QPROTECT_PKCS11_JAVA_CONFIG`) that points to the vendor module. QProtect
loads that module by absolute path from `QPROTECT_PKCS11_MODULE` and calls
PKCS#11 `C_Verify` inside its bounded native verifier pool. Both services read
the PIN from `QPROTECT_PKCS11_PIN_FILE`; mount it read-only with mode `0400`,
or `0440` with a service-only group, and permissions that let the service UID
read it. Configure
`QPROTECT_PKCS11_TOKEN_LABEL` and `QPROTECT_PKCS11_KEY_LABEL` on QProtect and
`QPROTECT_PKCS11_KEY_LABEL` on LoginApp.

QProtect keeps one logged-in PKCS#11 session and its session-scoped key handle
per verifier thread. It never copies the HMAC secret into proxy memory, and it
still performs a fresh HSM verification for each token. The number of active
sessions grows with verifier threads across NGINX workers and replicas; check
that total against the HSM's session limits. If a session fails, QProtect
reopens it and retries once. After key rotation, reload or replace QProtect so
new verifier threads resolve the configured HSM key again.

The standard PKCS#11 API does not make every vendor module plug-and-play.
Qualify the module for its OS/architecture, token and key provisioning,
`CKM_SHA256_HMAC`, concurrent use, JDK SunPKCS11 compatibility, and dependent
libraries. Mount vendor files read-only; keep the module and PIN out of the
repository. HS256 uses the same HSM-resident secret for signing and
verification and does not publish JWKS. HMAC signing runs on a LoginApp
request thread; QProtect verification runs on its native bounded worker pool.
ML-DSA-65 with JWKS remains the default mode.

For Futurex local testing, use
`deploy/compose/docker-compose.futurex-hs256.yml` as the Compose override.
Mount the extracted FXPKCS11 package directory, its connection config and
certificates, and a separate PIN file. The overlay sets `FXPKCS11_CFG` in both
containers. Run Futurex's `configTest` and `PKCS11Manager` first to confirm the
client package can reach the HSM. Futurex's current Linux guide lists the x64
OpenSSL 3 module at `x64/OpenSSL-3.x/libfxpkcs11.so`, and says the tarball is
downloaded from the Futurex Portal. This host builds Linux ARM64 images, so
the containers need Linux AMD64 images. Docker Buildx here supports AMD64
emulation for functional checks, but that is not representative for
performance measurements. Futurex documents TCP 9100 as the default Excrypt
port. See the [FXPKCS11 install
guide](https://docs.futurex.com/Integrations/HSM/Generic/Generic_Futurex_PKCS_11/Install_Futurex_PKCS_11_FXPKCS11)
and [configuration guide](https://docs.futurex.com/Integrations/HSM/Generic/Generic_Futurex_PKCS_11/Edit_the_Futurex_PKCS_11_configuration_file).

In the OpenShift full-PQC reference, the JWKS URI is set in the mounted NGINX
ConfigMap (`qprotect-full-pqc-nginx.conf`); update the three internal JWKS
`proxy_pass` paths there to match the issuer.

For OpenShift, mount the ML-DSA key Secret read-only into LoginApp and
configure `QPROTECT_SIGNING_KEYS` and `QPROTECT_SESSION_JWS_KEY_ID`. Create the
ML-DSA public-key and internal-CA Secrets from your deployment PKI
and key-management process before applying the manifests.

### Full-PQC test certificates

The full-PQC smoke test generates classical, ML-DSA-44, and ML-DSA-65 test
certificates and cleans up them afterward. It is the authoritative repository
example for the runtime-supported certificate layout:

```sh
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
