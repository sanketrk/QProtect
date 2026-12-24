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

Choose the algorithm with `QPROTECT_SESSION_JWS_ALGORITHM`:

```sh
export DEMO_USERNAME='demo'
export DEMO_PASSWORD_BCRYPT='<bcrypt hash>'
export QPROTECT_SESSION_JWS_ALGORITHM='HS256' # or ML-DSA-87
```

For `HS256`, set the same base64-encoded secret of at least 32 bytes as
`QPROTECT_SESSION_JWS_HMAC_KEY` in LoginApp and QProtect. For `ML-DSA-87`,
LoginApp calls the internal signer at `QPROTECT_SESSION_SIGNER_URL`; set the
same `QPROTECT_SESSION_JWS_KEY_ID` in LoginApp and QProtect, mount the private
key only in the signer, and mount its matching public key in QProtect. Generate
local test keys with `scripts/session-signing-key-bootstrap.sh` after building
`qprotect:hybrid`. The Compose demo includes the signer service.

For a local HMAC run, generate and export one shared key before starting both
services:

```sh
export QPROTECT_SESSION_JWS_HMAC_KEY="$(openssl rand -base64 32 | tr -d '\n')"
docker compose -f docker-compose.prebuilt-hybrid.yml up -d --build
```

For the ML-DSA-87 option, set `QPROTECT_SESSION_JWS_ALGORITHM=ML-DSA-87`, run
`scripts/session-signing-key-bootstrap.sh`, then start the same Compose stack.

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
