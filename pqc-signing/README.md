# QProtect PQC signing utility

This utility provides separate signer and verify-only service roles for ML-DSA
test deployments. The signer handles private-key operations and serves the
public JWKS. The verifier receives public keys only and checks ML-DSA JWS and
HS256 signatures. It is not HSM/KMS production integration.

## API

- `POST /sign` with `{"algorithm":"ML-DSA-44|ML-DSA-65|ML-DSA-87","key_id":"...","payload":"..."}`
- `POST /verify` with `{"jws":"..."}` (verify role).
- `GET /.well-known/jwks.json` (sign role).
- `GET /healthz`.

The service requires TLS certificate and key paths through
`QPROTECT_SIGNER_TLS_CERT` and `QPROTECT_SIGNER_TLS_KEY`. Select routes with
`QPROTECT_SIGNER_MODE=sign` or `verify`; the sign role has no verification
route, and the verify role has no signing or JWKS route. Its HTTP request body
is capped at 64 KiB.

The compact JWS uses URL-safe base64 header/payload/signature encoding and the
registered `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` JOSE algorithm identifiers
from [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).

## Keys

`QPROTECT_SIGNING_KEYS` defaults to `/etc/qprotect/signing`. Keys are:

```text
<key-id>/ml_dsa_44.key
<key-id>/ml_dsa_44.pub
<key-id>/ml_dsa_65.key
<key-id>/ml_dsa_65.pub
<key-id>/ml_dsa_87.key
<key-id>/ml_dsa_87.pub
```

Mount signing keys only into the signer. The verifier needs a separate
`QPROTECT_SIGNING_KEYS` directory containing public `.pub` files only. Keep the
verifier's public-key set in sync with the published JWKS during rotation.
Private keys mounted into the software test provider are development/test
only. Production should use an HSM/KMS adapter and must not mount exportable
private keys.

## HSM/KMS boundary

Production integrations should implement the same HTTP boundary while replacing
filesystem/OpenSSL signing with approved vendor/HSM/KMS APIs. Required controls
include non-exportable keys, audit, dual control, key rotation, algorithm
allow-listing, and verification policy.

The signing utility fail-closes on `QPROTECT_SIGNING_PROVIDER` values other than
`software`. Any HSM/KMS deployment must implement and test vendor/provider
support before changing that boundary; "provider configured" is not an
integration.
