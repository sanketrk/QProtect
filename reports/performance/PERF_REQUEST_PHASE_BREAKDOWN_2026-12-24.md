# ML-DSA-65 Valid-Cookie Request Phase Breakdown

**Run date:** 24 December 2026 (IST)
**Path:** 10 persistent clients through QProtect to LoginApp `/api/workload`
**Verifier pool:** 4 NGINX thread-pool workers
**OpenSSL:** 3.5.9, FIPS provider

## Results

The warmed run completed **206,875 valid-cookie requests** at **2,298.61
requests/s**, with no request failures. Percentiles below are nearest-rank over
the pooled request samples. Lua timings use `CLOCK_MONOTONIC`; native timings
use `CLOCK_MONOTONIC` in the NGINX module.

| Phase | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Client-observed request total | 4.035 ms | **6.886 ms** | **9.648 ms** |
| Lua: cookie parse and chunk reassembly | 18.625 µs | 40.541 µs | 180.831 µs |
| Lua: JWS decode and claim checks | 59.000 µs | 182.664 µs | 421.087 µs |
| Lua: cached JWKS lookup and internal-header setup | 6.958 µs | 13.833 µs | 65.001 µs |
| NGINX verifier-thread queue wait | 51.791 µs | 474.204 µs | 948.637 µs |
| Native: JWS/key/signature decode | 10.291 µs | 19.333 µs | 95.501 µs |
| Native: public-key import and verify-context setup | 9.042 µs | 18.875 µs | 100.915 µs |
| Native: `EVP_DigestVerify` | 92.163 µs | **382.709 µs** | **746.391 µs** |
| Native: cleanup | 0.500 µs | 1.041 µs | 1.667 µs |
| Native worker total | 115.415 µs | 436.783 µs | 817.121 µs |
| Unattributed request remainder (derived per request) | 3.642 ms | 6.357 ms | 8.965 ms |

The remainder is client-observed latency minus the Lua, queue, and native
worker durations for each individual request. It includes NGINX scheduling and
other proxy work, upstream handling and response transfer, and client-side
request/response overhead. It is not a direct measurement of upstream service
time. Per-phase percentiles do not add to the total percentile because each
phase can be slow on different requests.

## Load setup and scope

- 30-second warm-up, then three 30-second trials.
- Ten concurrent clients reused persistent HTTP/1.1 TLS connections.
- The valid two-chunk ML-DSA-65 session cookie was checked by QProtect before
  forwarding to LoginApp `/api/workload`; LoginApp did not verify the cookie on
  that route.
- The JWKS cache was warm during measured trials. Cold JWKS fetch time is not
  included in the phase values above.
- A temporary benchmark build added response timing headers and native phase
  clocks. The active local proxy was not changed. Timing instrumentation adds
  some overhead, so these values describe the instrumented run.
- The client-facing TLS connection used classical P-256 because the host
  LibreSSL client could not negotiate the configured hybrid group. The proxy's
  upstream TLS connection remained configured for X25519MLKEM768.
