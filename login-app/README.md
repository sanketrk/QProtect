# QProtect LoginApp

Browser-facing test application for QProtect.

The demo login uses environment-provided credentials and a short-lived,
HS256-signed JWS session cookie. QProtect validates the JWS signature and
expiration before forwarding requests that carry the cookie. LoginApp also
validates the cookie when it handles `/api/session`. QProtect and LoginApp
must receive the same base64-encoded HMAC key:

```sh
export DEMO_USERNAME='demo'
export DEMO_PASSWORD_BCRYPT='<bcrypt hash>'
export QPROTECT_SESSION_JWS_HMAC_KEY='<base64-encoded secret of at least 32 bytes>'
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
