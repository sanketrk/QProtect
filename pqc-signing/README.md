# QProtect PQC signing utility

This signing utility provides an initial ML-DSA-44/65/87 signing and verification boundary
for software-key test deployments. It is not HSM/KMS production integration.

## API

- `POST /sign` with `{"algorithm":"ML-DSA-44|ML-DSA-65|ML-DSA-87","key_id":"...","payload":"..."}`
- `POST /verify` with `{"jws":"..."}`.
- `GET /healthz`.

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

Private keys mounted into the software test provider are development/test only.
Production should use an HSM/KMS adapter and must not mount exportable private
keys.

## HSM/KMS boundary

Production integrations should implement the same HTTP boundary while replacing
filesystem/OpenSSL signing with approved vendor/HSM/KMS APIs. Required controls
include non-exportable keys, audit, dual control, key rotation, algorithm
allow-listing, and verification policy.

The signing utility fail-closes on `QPROTECT_SIGNING_PROVIDER` values other than
`software`. Any HSM/KMS deployment must implement and test vendor/provider
support before changing that boundary; "provider configured" is not an
integration.
