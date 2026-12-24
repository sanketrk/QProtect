# QProtect LoginApp

Browser-facing test application for QProtect.

The demo login issues a short-lived JWS in `HttpOnly`, `Secure`, `SameSite=Strict`
cookies. Tokens are split into 3,000-character chunks with distinct prefixes
(`QPROTECT_SESSION_HS256_0` or `QPROTECT_SESSION_MLDSA87_0`, then `_1`, and so on);
QProtect requires contiguous, unique chunks,
reassembles the token, verifies it, and only then forwards the request. LoginApp
also reassembles and validates it for `/api/session`.
Algorithm-specific names keep HMAC and ML-DSA sessions separate when both demos
use `localhost` on different ports.
The workspace **Log out** button calls `POST /api/logout`, which expires all
supported algorithm-specific cookie chunks and the legacy session cookie, then
returns the browser to the sign-in page.

Choose the algorithm with `QPROTECT_SESSION_JWS_ALGORITHM`:

```sh
export DEMO_USERNAME='demo'
export DEMO_PASSWORD_BCRYPT='<bcrypt hash>'
export QPROTECT_SESSION_JWS_ALGORITHM='HS256' # or ML-DSA-87
```

For `HS256`, set the same base64-encoded secret of at least 32 bytes as
`QPROTECT_SESSION_JWS_HMAC_KEY` in LoginApp and the verifier service. For
`ML-DSA-87`, LoginApp calls the TLS-protected signer at
`QPROTECT_SESSION_SIGNER_URL`; set `QPROTECT_SESSION_JWS_KEY_ID` in LoginApp
and the signer. LoginApp publishes the signer's public keys at
`/.well-known/jwks.json`. QProtect fetches that endpoint over certificate
validated TLS, validates the JWKs, and caches them for
`QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS` (default 300, bounded to 5–3600
seconds). It sends the compact JWS to a separate TLS-protected verifier
service. The verifier container receives public keys only; the signing
container is the only one with private keys. Lua performs cookie parsing,
claim checks, and key ID selection, with no FFI crypto calls.

For local key rotation, publish each new key in LoginApp's JWKS and install its
public key in the verifier before LoginApp starts issuing tokens with that
`kid`. Keep old public keys in both places until their tokens have expired and
the proxy cache has refreshed. Generate the development TLS materials with
`scripts/internal-tls-bootstrap.sh`; generate ML-DSA test keys with
`scripts/session-signing-key-bootstrap.sh` after building `qprotect:hybrid`.
The Compose demo includes the signer and verifier services. The generated CA
and certificates are for local demonstration use.

To run the local Compose demo, build the images and certificates from the
repository root:

```sh
cd ..
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'
docker build --build-arg OPENSSL_SHA256="$OPENSSL_SHA256" \
  --build-arg OPENRESTY_SHA256="$OPENRESTY_SHA256" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid -t qprotect:hybrid .
docker build -t qprotect-login-app:latest ./login-app
./scripts/internal-tls-bootstrap.sh
```

For HS256, share a base64-encoded key between LoginApp and the verifier:

```sh
export QPROTECT_SESSION_JWS_ALGORITHM=HS256
export QPROTECT_SESSION_JWS_HMAC_KEY="$(openssl rand -base64 32 | tr -d '\n')"
docker compose -f docker-compose.prebuilt-hybrid.yml up -d --build
```

For ML-DSA-87, create both the signing key and verifier's public-key copy before
starting the stack:

```sh
export QPROTECT_SESSION_JWS_ALGORITHM=ML-DSA-87
./scripts/session-signing-key-bootstrap.sh
docker compose -f docker-compose.prebuilt-hybrid.yml up -d --build
```

The session cookie is `HttpOnly`, `Secure`, and `SameSite=Strict`. This is a
local demonstration, not a bank-production authentication system.

The browser is not reliable evidence of the negotiated TLS key-exchange group;
browser user-space APIs generally do not expose that detail. Use QProtect's
custom PQC-capable OpenSSL client or packet capture to prove transport
negotiation.

## Run with Docker

```sh
docker build -t qprotect-login-app ./login-app
docker run --rm -p 127.0.0.1:8080:8080 qprotect-login-app
```

Open `http://localhost:8080/`.

For a production-style proxy demonstration, put QProtect TLS in front of this
service and use HTTPS upstream or a trusted internal network policy.

## QProtect proxy demonstration

The repository harness builds QProtect, this Spring app, and a Docker network:

```sh
export OPENSSL_SHA256='<approved-openssl-sha256>'
export OPENRESTY_SHA256='<approved-openresty-sha256>'
../tests/login-app-smoke.sh
```

The harness demonstrates PQC-capable transport negotiation and forwarding.

The browser itself is the user-facing transport demonstration. Whether a
browser can auto-negotiate PQC and expose the negotiated group depends on the
browser/runtime; ordinary browser JavaScript cannot reliably report the TLS
KEX group.
