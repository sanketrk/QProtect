# Perf Comparison Report

**Status:** Historical verifier comparison plus current local ML-DSA-65 measurements; not deployed
**Updated:** 2 January 2027
**Algorithm:** ML-DSA-65

## Summary

These measurements cover the ML-DSA-65 session JWS path only. Its native NGINX module verifies ML-DSA signatures with OpenSSL on the NGINX thread pool. An optional HS256/PKCS#11 path was added separately; this report contains no HSM measurements. The separate Go signer/verifier services remain removed.

The latest local request-path run, on 31 December, averaged **8,722.41 requests/s**, **3.201 ms p95**, and **5.131 ms p99** across three 30-second trials, with zero errors. QProtect verified a valid two-chunk ML-DSA-65 cookie on `/api/workload`; the complete methodology and trial results follow below. The previous 24 December run used a different load generator and setup and is retained separately for historical context.

An earlier full `/api/session` test measured 1,940.09 requests/s and p95 8.246 ms. That route also makes LoginApp verify the cookie, so it performs two signature verifications. These measurements are not directly comparable with the fresh run or the historical OpenSSL-versus-Go test because their paths and load generators differ.

For isolated latency of the native worker-side ML-DSA operations, see the
[2 January 2027 worker benchmark](PERF_NATIVE_MLDSA65_WORKER_2027-01-02.md).
Across three four-thread trials it averaged 114.400 µs mean, 123.309 µs p95,
and 215.885 µs p99; it excludes NGINX scheduling, Lua/JWKS handling, and network
latency. The earlier single-trial result is retained in the 31 December report.

## Fresh local request-path run — 31 December 2026

This run exercised QProtect's native module with a valid two-chunk ML-DSA-65
cookie on `/api/workload`. The LoginApp workload endpoint did not perform a
second session verification. The test used TLS 1.3 with `X25519MLKEM768`, a
Node.js 3.6.4 load generator, 10 concurrent persistent HTTP/1.1 connections, a
30-second warm-up, and three 30-second measured trials. Latencies are measured
client-side through completion of the upstream response; errors count any
response other than HTTP 200 or a connection failure.

| Trial | Requests | Req/s | p50 | p95 | p99 | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 266,250 | 8,875.00 | 0.846 ms | 3.144 ms | 5.034 ms | 0 |
| 2 | 261,487 | 8,716.23 | 0.857 ms | 3.219 ms | 5.144 ms | 0 |
| 3 | 257,280 | 8,576.00 | 0.867 ms | 3.239 ms | 5.215 ms | 0 |
| **Mean** | **785,017** | **8,722.41** | **0.857 ms** | **3.201 ms** | **5.131 ms** | **0** |

This is a full request-path measurement: it includes TLS connection reuse,
Lua cookie/JWS and cached-JWKS handling, native verification, and upstream
processing. It is not directly comparable to the 24 December Go-generator
measurements below, which used a different load generator and setup. The
isolated worker measurement above separates the native verification work from
request-path latency.

## Earlier OpenSSL request-path comparison — 24 December 2026

That 24 December verifier run used `/api/workload`, which does not verify the session in LoginApp. QProtect received a valid two-chunk ML-DSA-65 cookie and verified it before forwarding. The valid-cookie comparison used a same-size unrecognized cookie as the control. Both paths used the same proxy, backend, endpoint, 10 workers, persistent HTTP/1.1 connections, and three 30-second trials after a 30-second warm-up.

| Path | Mean req/s | Mean p50 | Mean p95 | Pooled p55 | Pooled p99 | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Same-size ignored cookie | 2,748.04 | 3.360 ms | 5.966 ms | Not measured | Not measured | 0 |
| Valid ML-DSA-65 cookie | 2,307.81 | 4.019 ms | 7.020 ms | **4.039 ms** | **9.724 ms** | 0 |

The p55 and p99 values come from a separate valid-cookie-only tail run, using nearest-rank percentiles over 210,916 raw samples. Its per-run p99 values were 11.371, 9.201, and 9.118 ms. Full details are in [the OpenSSL tail-latency report](PERF_OPENSSL_TAIL_2026-12-24.md).

### Full LoginApp session path

A separate end-to-end comparison used `/api/session`, where QProtect verifies
the cookie and LoginApp verifies it again. It used the same local ARM64 Docker
host, 10 workers, and three 30-second runs per path. These figures include the
second Java verification and should not be read as the native verifier's
standalone path cost.

| Path | Mean req/s | Mean p50 | Mean p95 | Errors |
| --- | ---: | ---: | ---: | ---: |
| LoginApp direct | 6,403.70 | 1.343 ms | 2.528 ms | 9 |
| QProtect → LoginApp | 1,940.09 | 4.705 ms | 8.246 ms | 0 |

The direct path had nine connection drops in one run. The proxied path had no
errors. This end-to-end comparison is separate from the `/api/workload`
verifier-path measurements above.

## Historical OpenSSL-versus-Go test setup

The historical OpenSSL-versus-Go comparison used:

- `/api/workload` through the HTTPS reverse proxy, with an authenticated ML-DSA-65 session cookie.
- 10 concurrent workers for each 30 second run.
- TLS 1.3 with X25519MLKEM768 and HTTP keep-alive.
- The same Go 1.27.5 load generator, Docker network, upstream app, and host for both proxy variants.
- End-to-end request rate and per-run request latency. The p95 figures below are the mean of each variant's three per-run p95 values; they are not a pooled percentile.

The test ran on the local Docker environment (`linux/arm64`). It is a single-host comparison, not a capacity test or a production workload simulation.

## Historical matched run results

| Run | OpenSSL req/s | OpenSSL p95 | Go req/s | Go p95 | Request failures |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 3,045.2 | 5.301 ms | 2,953.1 | 5.589 ms | 0 / 0 |
| 2 | 3,086.1 | 5.249 ms | 3,012.6 | 5.341 ms | 0 / 0 |
| 3 | 2,993.1 | 5.412 ms | 2,908.8 | 5.698 ms | 0 / 0 |
| **Mean** | **3,041.5** | **5.321 ms** | **2,958.2** | **5.543 ms** | **0 / 0** |

Across these runs, Go averaged **2.7% fewer requests per second** and **4.2% higher p95 latency** than OpenSSL. The run-to-run variation and small gap mean this is not evidence that Go is inherently slower; it means this integration did not demonstrate a speedup here.

## Earlier verifier experiments

These results came from an earlier benchmark session using the same authenticated workload shape and 10 virtual users for 30 seconds. They are listed separately because the load-generator/session details were not identical to the latest Go comparison; do not combine them into one average.

| Option | Runs (req/s; p95) | Mean req/s | Mean p95 | Observation |
| --- | --- | ---: | ---: | --- |
| OpenSSL 3.5.9 EVP baseline | 3,543; 4.73 ms · 3,718; 4.34 ms | 3,630.5 | 4.535 ms | Reference for that session |
| OpenSSL with temporary parsed-key cache | 3,504; 4.80 ms · 3,643; 4.51 ms | 3,573.5 | 4.655 ms | No material improvement |
| `mldsa-native` verifier candidate | 3,646; 4.54 ms · 3,441; 4.90 ms | 3,543.5 | 4.720 ms | Overlapped baseline variation; no clear gain |

The parsed-key cache was removed after the experiment. The `mldsa-native` candidate was temporary and was not deployed.

## Options considered

| Option | Integration and evidence | Assessment |
| --- | --- | --- |
| **OpenSSL 3.5.9 in the NGINX C module** | Current path; verification is dispatched through the NGINX thread pool. Measured in both benchmark sessions. | Keep as the reference implementation. It has the clearest operational and provider alignment in this project. |
| **OpenSSL with cached parsed public keys** | Temporary per-thread cache experiment; two runs. | No material gain. Not retained. |
| **`mldsa-native`** | Temporary native verifier candidate with the same proxy/request path; two runs. | No clear speed improvement. Not retained. |
| **Go 1.27.5 `crypto/mldsa`** | Local C shared library loaded lazily from an NGINX thread-pool worker. Three matched 30 second runs; valid and tampered-cookie checks passed. | Technically viable for local verification, but it did not improve performance in this setup. The prototype was removed after evaluation. |
| **Rust ML-DSA library** | Considered as a C ABI candidate; not benchmarked. [RustCrypto's `ml-dsa` documentation](https://docs.rs/ml-dsa/latest/ml_dsa/) says its implementation has not been independently audited. | No performance conclusion. Requires implementation review and a matched benchmark before consideration. |
| **Direct LuaJIT FFI call** | Not benchmarked. A direct call would execute synchronously in the Lua request worker. | Not the tested Go design. Keep crypto in the NGINX thread pool if evaluating an in-process native library. |
| **Separate verifier service** | Historical architecture; no isolated, apples-to-apples ML-DSA benchmark was collected for this report. The service has since been removed. | Not part of the current architecture. |

## Correctness and security observations

- The Go prototype accepted a valid ML-DSA-65 session on `/api/workload`.
- A modified session cookie was rejected with HTTP 401.
- All six measured Go/OpenSSL runs with a valid, freshly issued cookie had zero request failures.
- An expired-cookie run produced unauthorized responses and was discarded rather than counted as performance data.
- The Go candidate uses the Go standard library implementation but was not built or assessed as a FIPS 140-3 validated module. Go's package documentation describes behavior that depends on the Go FIPS module version. Algorithm support alone is not a FIPS validation claim. [Go `crypto/mldsa` documentation](https://pkg.go.dev/crypto/mldsa)
- The prototype is not a production or deployment recommendation based on these results.

## Limits and recommendation

The measurements cover one host, one concurrency level, one short workload, and one request path. They do not establish maximum capacity, resource consumption, behavior under sustained saturation, or performance on other CPUs. The Go result is close to OpenSSL and should be treated as “no demonstrated speedup,” not a universal ranking of Go and C.

Keep OpenSSL as the current verifier. The Go prototype has been removed from the implementation. Before reconsidering a Go or Rust switch, benchmark repeated runs at several concurrency levels, collect CPU and memory use, and confirm the required cryptographic validation posture for the target deployment.
