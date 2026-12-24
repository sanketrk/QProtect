# ML-DSA-65 OpenSSL Verification Cost Under Load

**Run date:** 24 December 2026 (IST)
**OpenSSL:** 3.5.9, runtime provider reported `fips`
**Concurrency:** 4 verifier threads, matching QProtect's configured NGINX thread pool

## Result

The measured OpenSSL verification operation took **100.000 µs at p95** and
**156.625 µs at p99** under four concurrent verifier threads. This is the
`EVP_DigestVerify` call with the public key already imported and the verification
context initialized.

The native worker's broader OpenSSL section, including public-key import,
verification-context setup, signature verification, and cleanup, took
**108.125 µs at p95** and **188.583 µs at p99**.

| Scope | Successful operations | Aggregate ops/s | p50 | p95 | p99 | Failures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `EVP_DigestVerify` call only | 1,251,713 | 41,723.59 | 87.833 µs | **100.000 µs** | **156.625 µs** | 0 |
| Native worker: key import/setup + verify + cleanup | 1,176,263 | 39,207.32 | 93.000 µs | **108.125 µs** | **188.583 µs** | 0 |

Each scope had a 30-second warm-up followed by a 30-second measured run. The
latencies are nearest-rank percentiles over all successful operations in that
measured run. The workload verified a fixed valid ML-DSA-65 signature over a
200-byte JWS signing input.

## What the numbers include

- **`EVP_DigestVerify` call only:** measures the OpenSSL signature operation;
  public-key import and `EVP_DigestVerifyInit` happen before the timer.
- **Native worker scope:** matches QProtect's OpenSSL key import and verification
  calls for each request, including context allocation and cleanup.

Neither scope includes base64url decoding, Lua cookie/JWS parsing, NGINX thread
pool queue wait, HTTP/TLS, or upstream application time. The reported
microseconds are per-operation service times under four-way concurrent load,
not the request latencies from the end-to-end benchmark.

The benchmark ran in the local ARM64 Docker environment, which reported 4 CPUs.
It used the same locally built OpenSSL 3.5.9 library and ML-DSA-65 key family as
QProtect. No request path or separate service was involved.
