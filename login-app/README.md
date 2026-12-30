# QProtect LoginApp

Browser-facing test application for QProtect.

The demo login issues a short-lived JWS in `HttpOnly`, `Secure`, `SameSite=Strict`
cookies. By default it uses ML-DSA-65 and splits tokens into 3,000-character
chunks named `QPROTECT_SESSION_MLDSA65_0`, `QPROTECT_SESSION_MLDSA65_1`, and so
on. Optional HS256 mode uses `QPROTECT_SESSION_HS256` with the same chunking
rules. QProtect
reassembles contiguous, unique chunks (up to four, 3,000 characters each),
checks its issuer
and audience, verifies it, and only then forwards protected requests. Requests
without a valid cookie receive `401` (or redirect to the sign-in page for HTML
navigation). Only the sign-in page and script, `POST /api/login`, and
`POST /api/logout` are available without a session for application traffic;
QProtect's local health/readiness probes remain available to platform checks.
This is the reference application's configured route policy: other
applications can make different routes public, and only routes configured as
protected require this cookie. See the [cookie contract](../docs/DEPLOYMENT.md#session-cookie-contract).
LoginApp also validates the token for `/api/session`.
The workspace **Log out** button calls `POST /api/logout`, which expires both
algorithm cookie names and their chunks, then returns the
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

## Optional HS256 with PKCS#11

Set `QPROTECT_SESSION_ALGORITHM=HS256` in both LoginApp and QProtect and set
`QPROTECT_SESSION_HS256_KID` to the same stable key ID in each. The `kid` is
the JWS key identifier; it does not identify a public JWKS entry in this mode.
Configure `QPROTECT_PKCS11_TOKEN_LABEL` and `QPROTECT_PKCS11_KEY_LABEL` with
the HSM token and secret-key labels. Provision one HSM-resident secret key
that is at least 32 random bytes and supports `CKM_SHA256_HMAC` signing and
verification. LoginApp uses the
JDK `SunPKCS11` provider through `QPROTECT_PKCS11_JAVA_CONFIG`; the example is
in [pkcs11-java.cfg.example](../deploy/compose/pkcs11-java.cfg.example).
QProtect loads the same vendor module from `QPROTECT_PKCS11_MODULE` and calls
PKCS#11 `C_Verify`.

For local Compose, use `deploy/compose/docker-compose.pkcs11-hs256.yml` as an
override. Point its module directory, PIN file, and Java provider config
variables at deployment-owned files. The PIN file must be mode `0400`, or
`0440` with a group limited to the service, and readable by the service UID.
The example module path is
`/opt/qprotect/pkcs11/libvendor-pkcs11.so`; update the Java provider config if
the vendor library has a different name or path. Set `slotListIndex` to the
HSM slot selected by the vendor configuration; QProtect independently matches
the configured token label. Keep the vendor module and PIN outside Git.

Example invocation after exporting the required `QPROTECT_PKCS11_*` values:

```sh
docker compose \
  -f deploy/compose/docker-compose.prebuilt-hybrid.yml \
  -f deploy/compose/docker-compose.pkcs11-hs256.yml up -d
```

For Futurex, use `deploy/compose/docker-compose.futurex-hs256.yml` instead of
the generic override. `FUTUREX_FXPKCS11_DIR` must point to the extracted
Futurex package directory containing `fxpkcs11.cfg`, its connection
certificates, and the selected `libfxpkcs11.so`. The overlay sets
`FXPKCS11_CFG` for both containers and mounts the vendor files read-only. Copy
[`sunpkcs11-futurex.cfg.example`](../deploy/compose/sunpkcs11-futurex.cfg.example)
to `sunpkcs11.cfg` in that directory and adjust its library path and slot to
match the package and HSM configuration. Put the HSM operator PIN in
`FUTUREX_PIN_HOST_FILE`; remove the operator password from the vendor config
after enabling PIN-file login. Keep the package, config, certificates, and PIN
out of Git.

Futurex distributes FXPKCS11 through its portal; a CryptoHub endpoint package
can also contain the module and connection material. Current Futurex Linux
instructions list an x64 OpenSSL 3 build at
`x64/OpenSSL-3.x/libfxpkcs11.so`, with `fxpkcs11.cfg` at the package root.
The configuration must include the HSM endpoint and connection certificates;
it can supply passwords through environment-variable references. The
QProtect image built here is Linux ARM64, so this x64 module requires Linux
AMD64 images. Docker Buildx on this Apple Silicon Mac supports AMD64 emulation,
which is suitable for functional testing but not performance measurements.
Run Futurex `configTest` and `PKCS11Manager` against the HSM before starting
the app. HSM connectivity must also be allowed from the containers (Futurex
documents TCP 9100 as the default
Excrypt port). See Futurex's [FXPKCS11 installation
guide](https://docs.futurex.com/Integrations/HSM/Generic/Generic_Futurex_PKCS_11/Install_Futurex_PKCS_11_FXPKCS11),
[FXPKCS11 configuration guide](https://docs.futurex.com/Integrations/HSM/Generic/Generic_Futurex_PKCS_11/Edit_the_Futurex_PKCS_11_configuration_file),
and [CryptoHub client setup](https://openvpn.net/as-docs/v3/tutorials/tutorial--epki-with-futurex-cryptohub/).

Build the Linux AMD64 test images on this Mac with:

```sh
docker build --platform linux/amd64 --build-arg QPROTECT_BUILD_PROFILE=hybrid -t qprotect:futurex-test .
docker build --platform linux/amd64 -t qprotect-login-app:futurex-test ./login-app
```

Then set `QPROTECT_IMAGE=qprotect:futurex-test` and
`LOGIN_APP_IMAGE=qprotect-login-app:futurex-test` when starting the base
Compose file with the Futurex override.

PKCS#11 standardizes the API, but it does not guarantee identical module
configuration, key provisioning, mechanism availability, or behavior across
vendors. Qualify the selected module for the target OS/architecture,
`CKM_SHA256_HMAC`, concurrent calls from the verifier pool, and JDK SunPKCS11
compatibility. The HMAC key stays in the HSM when the vendor module supports
non-extractable keys. LoginApp signs on its request thread; QProtect verifies
on its bounded native worker pool. HS256 does not publish JWKS because the
verification key is symmetric. ML-DSA/JWKS remains the default and does not
need PKCS#11.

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
