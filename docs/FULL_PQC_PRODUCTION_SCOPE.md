# Full PQC production scope proposal

This is the proposed product-owner scope for a first "full-fledged" release.
It is not a claim that the repository or runtime currently implements every
item.

## Target

- TLS 1.3 reverse proxy on highly available OpenShift.
- Hybrid X25519MLKEM768 key establishment inbound and outbound.
- ML-DSA-44 and ML-DSA-65 identities/signatures.
- Classical and PQC dual-stack certificate paths.
- PQC JWS/JWT/request-signing support.
- HSM/KMS-backed key management for production; software keys only in
  development/test unless independently approved.
- Commercial production-grade assurance. No FIPS 140-3/CMVP certification claim
  unless exact module/platform/build evidence is approved.

## Identity and certificate scope

The first identity targets are ML-DSA-44 and ML-DSA-65 for the PQC certificate
paths, with classical ECDSA P-384/approved RSA compatibility.

The deployment profile must document which clients/services receive 44 versus
65, whether 44 is preferred for constrained/internal use, and whether 65 is
the default external or high-assurance profile.

Dual certificate selection must be demonstrated by a supported routing
mechanism. The baseline shall not assume that `-sigalgs mldsa65` alone causes
certificate selection. Preferred patterns:

- separate listeners/Services/Routes/SNI names;
- SNI-based routing when proven by the exact runtime;
- an application/TLS front end with demonstrated selection semantics.

Runtime finding: the exact OpenSSL 3.5.9/OpenResty 1.27.1.2 test runtime can
select ML-DSA-44 and ML-DSA-65 certificates when clients advertise those
signature algorithms, while a standard client received ML-DSA-65 by default
from the same-listener stack. This is not a portable classical/PQC
dual-stack guarantee; classical public clients require separate SNI/listener
or front-end routing until independently proven.

PQC mTLS is separate from server authentication and requires client-certificate
policy, trust-chain, revocation, PKI, and HSM/KMS implementation.

## Application scope

- JWS/JWT algorithms and header/payload validation;
- request signing and verification;
- explicit algorithm allow-lists; no implicit "none", HMAC downgrade, or
  cross-algorithm key confusion;
- key IDs, issuer/audience/clock-skew policy;
- signature size and header-buffer sizing;
- key rotation and overlap windows;
- audit and revocation behavior.

## Key-management scope

Production:

- HSM or cloud KMS primary;
- keys non-exportable where supported;
- signing/KEM operations use approved providers/APIs;
- OpenShift Secrets contain no production private keys;
- dual control, audit, backup/recovery, and rotation policies.

Development/test:

- software keys only;
- ephemeral/explicit test keys;
- no reuse of production material.

## Release gates

1. Exact OpenSSL/OpenResty/provider/HSM/KMS/runtime versions pinned and tested.
2. Native ML-DSA-44 and ML-DSA-65 certificate generation, parsing, validation, and handshake
   support proven.
3. Certificate-selection routing demonstrated for dual-stack clients.
4. Hybrid KEX proven inbound and outbound.
5. JWS/JWT/request-signing test vectors and negative tests pass.
6. Key lifecycle and rotation tested.
7. OpenShift restricted SCC and arbitrary UID passed.
8. HA/failure/rolling upgrade/rollback tests passed.
9. Signed provenance/SBOM/checksums/policy scan completed.
10. External security/cryptographic review completed.

## Deferred/conditional

- ML-DSA-87 is deferred unless separately required.
- FIPS 140-3/CMVP requires exact platform/module/build evidence.
- HSM vendor support and interoperability are not assumed.
- Formal PQC PKI/compliance standards require customer/Jurisdiction approval.
