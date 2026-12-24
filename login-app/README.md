# QProtect LoginApp

Browser-facing test application for QProtect.

The demo login issues a short-lived JWS in `HttpOnly`, `Secure`, `SameSite=Strict`
cookies. Tokens are split into 3,000-character chunks named
`QPROTECT_SESSION_MLDSA65_0`, `QPROTECT_SESSION_MLDSA65_1`, and so on. QProtect
requires contiguous, unique chunks, reassembles the token, checks its issuer
and audience, verifies it, and only then forwards protected requests. Requests
without a valid cookie receive `401` (or redirect to the sign-in page for HTML
navigation). Only the sign-in page and script, `POST /api/login`, and
`POST /api/logout` are available without a session for application traffic;
QProtect's local health/readiness probes remain available to platform checks.
LoginApp also validates the token for `/api/session`.
The workspace **Log out** button calls `POST /api/logout`, which expires the
ML-DSA cookie chunks and the legacy unchunked cookie name, then returns the
browser to the sign-in page. A copied bearer token remains valid until its
15-minute expiry; this deployment has no shared token-revocation store.

```sh
export DEMO_USERNAME='<choose-a-private-username>'
export DEMO_PASSWORD_BCRYPT='<bcrypt hash>'
```

Choose a private username and password. Generate the bcrypt hash locally, for
example with Apache `htpasswd`, and keep both values in your shell environment
or secret manager. Do not commit them.

LoginApp uses the JDK 25 ML-DSA provider directly. Mount the
`QPROTECT_SIGNING_KEYS` directory read-only into LoginApp and set
`QPROTECT_SESSION_JWS_KEY_ID` to the active key directory. LoginApp loads the
private key and publishes the public keys at `/.well-known/jwks.json`.
QProtect fetches that endpoint over certificate-validated TLS, validates the
JWKs, and caches them for
`QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS` (default 300, bounded to 5–3600
seconds). QProtect verifies the JWS in a native OpenResty module using its
NGINX thread pool. The native verifier gets the selected public key from the
cached JWKS; Lua performs cookie parsing,
claim checks, and key ID selection. The ML-DSA private key is available only
to LoginApp in the application process.

For local key rotation, add the new key pair under a new key ID directory in
`QPROTECT_SIGNING_KEYS` and set `QPROTECT_SESSION_JWS_KEY_ID` to that ID before
LoginApp starts issuing tokens. Keep old public keys in the signing directory
until their tokens have expired and the proxy cache has refreshed. Generate the development TLS
materials with `scripts/internal-tls-bootstrap.sh`; generate ML-DSA test keys
with `scripts/session-signing-key-bootstrap.sh` after building `qprotect:hybrid`.
The Compose demo has no signer or verifier service. The generated CA and
certificates are for local demonstration use.

To run the local Compose demo, build the images and certificates from the
repository root:

```sh
cd ..
export DEMO_USERNAME='operator'
read -r -s -p 'LoginApp password: ' DEMO_PASSWORD; echo
export DEMO_PASSWORD_BCRYPT="$(htpasswd -bnBC 12 '' "$DEMO_PASSWORD" | cut -d: -f2)"
unset DEMO_PASSWORD
export QPROTECT_LOCAL_TLS_PASSWORD="$(openssl rand -hex 24)"
docker build --build-arg QPROTECT_BUILD_PROFILE=hybrid -t qprotect:hybrid .
docker build -t qprotect-login-app:latest ./login-app
./scripts/internal-tls-bootstrap.sh
```

Create the ML-DSA-65 signing key pair before starting the stack:

```sh
export QPROTECT_SESSION_JWS_KEY_ID=login-session-65
./scripts/session-signing-key-bootstrap.sh
docker compose -f deploy/compose/docker-compose.prebuilt-hybrid.yml up -d --build
```

The session cookie is `HttpOnly`, `Secure`, and `SameSite=Strict`. This is a
local demonstration, not a bank-production authentication system.

The browser is not reliable evidence of the negotiated TLS key-exchange group;
browser user-space APIs generally do not expose that detail. Use QProtect's
custom PQC-capable OpenSSL client or packet capture to prove transport
negotiation.

## QProtect proxy demonstration

The repository harness builds QProtect, this Spring app, and a Docker network:

```sh
../tests/login-app-smoke.sh
```

The harness demonstrates PQC-capable transport negotiation and forwarding.

The browser itself is the user-facing transport demonstration. Whether a
browser can auto-negotiate PQC and expose the negotiated group depends on the
browser/runtime; ordinary browser JavaScript cannot reliably report the TLS
KEX group.
