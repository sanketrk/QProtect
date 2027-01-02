# Native ML-DSA-65 Worker Verification Latency

**Run date:** 2 January 2027
**OpenSSL:** 3.5.9, FIPS provider active with `fips=yes`
**Environment:** local Docker Linux/ARM64 builder image
**Concurrency:** four worker threads
**Algorithm:** ML-DSA-65

## Results

Each trial used a 30-second warm-up followed by a 30-second measured interval.
Latencies are nearest-rank percentiles over each trial's per-operation monotonic
clock samples pooled across four workers. The mean row averages the three trial
throughput and percentile values; it is not a percentile over the combined
sample set.

| Trial | Successful operations | Operations/s | Mean | p50 | p95 | p99 | Failures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,050,689 | 35,022.97 | 114.056 µs | 102.785 µs | 122.417 µs | 239.376 µs | 0 |
| 2 | 1,041,739 | 34,724.63 | 115.086 µs | 107.973 µs | 124.121 µs | 178.806 µs | 0 |
| 3 | 1,050,819 | 35,027.30 | 114.057 µs | 102.886 µs | 123.390 µs | 229.473 µs | 0 |
| **Mean** | **3,143,247 total** | **34,924.97** | **114.400 µs** | **104.548 µs** | **123.309 µs** | **215.885 µs** | **0** |

## Method

The repeatable harness is [`tests/perf_native_mldsa65_worker.c`](../../tests/perf_native_mldsa65_worker.c), run by [`tests/perf-native-mldsa65-worker.sh`](../../tests/perf-native-mldsa65-worker.sh). It builds and uses the repository's pinned OpenSSL 3.5.9 FIPS provider. At startup, it creates an ephemeral ML-DSA-65 key and signs a fixed JWS. For each measured operation, four threads run the same shared input assembly and exact-length base64url helpers used by the NGINX module, parse the JWS boundaries, decode the public key and signature, import the public key with `EVP_PKEY_fromdata`, initialize an `EVP_MD_CTX`, call `EVP_DigestVerify`, and free the OpenSSL contexts and key.

The measurement includes worker-side input assembly, JWS boundary parsing,
public-key and signature decoding, key import, verification setup, signature
verification, and cleanup. It excludes Lua cookie chunk assembly and semantic
JWT/JWS validation, NGINX thread-pool queue wait, request-context allocation,
JWKS fetch/cache, TLS, HTTP, and upstream processing. These are isolated
per-operation service times under four-way concurrent load, not end-to-end
request latency.

## Previous single trial

The 31 December 2026 single-trial run measured 35,519.61 operations/s, 112.460
µs mean, 101.770 µs p50, 119.684 µs p95, and 272.411 µs p99, with zero
failures. The new three-trial mean is 114.400 µs mean, 123.309 µs p95, and
215.885 µs p99. The runs use the same four-worker method; the January report
averages three trials to show run-to-run variation.
