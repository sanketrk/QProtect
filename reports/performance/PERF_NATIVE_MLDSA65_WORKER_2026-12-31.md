# Native ML-DSA-65 Worker Verification Latency

**Run date:** 31 December 2026
**OpenSSL:** 3.5.9, FIPS provider active with `fips=yes`
**Environment:** local Docker Linux/ARM64 builder image
**Concurrency:** four worker threads
**Algorithm:** ML-DSA-65

## Results

| Measure | Result |
| --- | ---: |
| Successful verification operations | 1,065,591 |
| Aggregate throughput | 35,519.61 operations/s |
| Mean latency | 112.460 µs |
| p50 latency | 101.770 µs |
| p95 latency | **119.684 µs** |
| p99 latency | **272.411 µs** |
| Verification failures | 0 |

The run used a 30-second warm-up followed by one 30-second measured interval.
Percentiles were computed from sorted per-operation monotonic-clock samples
pooled across the four workers. These are one-run results, not averages across
repeated trials.

## Method

A temporary C harness mirrored the worker-side work in
`ngx_http_qp_mldsa_verify()` using the project's pinned OpenSSL 3.5.9 build. At
startup it generated an ephemeral ML-DSA-65 key and signed a fixed JWS input.
Each measured operation then decoded the public key and JWS signature from
base64url, parsed the JWS signing input, imported the public key with
`EVP_PKEY_fromdata`, initialized an `EVP_MD_CTX`, called `EVP_DigestVerify`,
and freed the OpenSSL contexts and key. Four pthreads ran concurrently, matching
the configured QProtect verifier pool size. No persistent key or token file was
used.

This isolates the C worker's per-verification operations, including key import
and setup. It does not call the NGINX module hook itself and does not include
NGINX thread-pool queue wait, request context allocation, Lua cookie parsing,
JWKS fetch/cache, TLS, HTTP, or upstream processing. The end-to-end request-path
measurement is documented separately in
[PERF_COMPARISON_REPORT.md](PERF_COMPARISON_REPORT.md).

The harness was temporary and is not included as a reusable benchmark program;
the reported methodology describes the operations and run settings used for
this measurement.
