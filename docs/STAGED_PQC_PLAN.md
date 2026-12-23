# QProtect staged PQC implementation plan

## Stage 1: reproducible classical baseline

- UBI 9 or UBI 10 builder/runtime.
- Custom OpenSSL build and custom OpenResty build.
- Verify `ldd`, `readelf`, `openssl version`, provider activation, and image
  digest.
- Classical ECDSA P-384 TLS 1.3 listener.
- Restricted-SCC/OpenShift arbitrary UID deployment.
- No PQC or CMVP production claim.

Exit criteria:

- container starts repeatedly;
- OpenResty resolves the intended OpenSSL library/module paths;
- TLS 1.3 succeeds;
- TLS 1.2 fails;
- health/readiness and reverse proxy smoke tests pass;
- the deployment works under a random OpenShift UID.

## Stage 2: FIPS module and policy

- Pin source tarball and source checksum.
- Pin OpenResty and runtime dependency checksums.
- Install and verify `fipsmodule.cnf`.
- Verify provider activation and FIPS default properties.
- Separate provider/module activation evidence from CMVP applicability.

A CMVP or NIST statement requires exact module, platform, build, certificate,
and security-policy alignment. It must not be inferred from OpenSSL version
or `fips=yes`.

## Stage 3: inbound hybrid KEX

- Select the exact runtime-supported hybrid group name.
- Validate `X25519MLKEM768` negotiation with the exact OpenSSL/OpenResty build
  and supported clients.
- Publish handshake evidence rather than configuration-only evidence.
- Define strict and permitted-fallback modes per route/listener.

## Stage 4: outbound hybrid KEX

- Test upstream certificate validation, SNI, trust store, and KEX together.
- Require a compatible upstream runtime.
- Record fallback behavior explicitly.
- Verify connection pooling and failure/retry behavior.

## Stage 5: ML-DSA/dual-certificate research

- Validate native ML-DSA-65 certificate/signature support in the exact runtime.
- Demonstrate a certificate-selection mechanism rather than assuming
  `-sigalgs` causes it.
- Prefer SNI/separate listener or front-end routing until runtime behavior is
  proven.
- Do not enter this phase under the hybrid-KEX MVP gate.
