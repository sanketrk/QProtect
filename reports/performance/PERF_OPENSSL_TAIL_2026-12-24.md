# Warmed OpenSSL ML-DSA-65 Verifier Tail Latency

**Run date:** 24 December 2026 (IST)
**Path:** Valid ML-DSA-65 cookie through QProtect to LoginApp `/api/workload`

This run measured the QProtect verifier path only. LoginApp does not validate
the cookie on `/api/workload`. There was no control path in this run.

The run used 10 workers, one 30-second warm-up, and three 30-second measured
trials. Connections were persistent HTTP/1.1 over TLS 1.3. Percentiles use
nearest-rank selection. The pooled row combines all 210,310 successful measured
request latencies.

| Trial | Requests/s | p95 | p99 | Errors |
| --- | ---: | ---: | ---: | ---: |
| 1 | 2,335.50 | 6.914 ms | 10.216 ms | 0 |
| 2 | 2,290.21 | 7.065 ms | 10.273 ms | 0 |
| 3 | 2,383.28 | 6.619 ms | 9.110 ms | 0 |
| **Pooled raw samples** | **2,336.33 mean** | **6.850 ms** | **9.856 ms** | **0** |

Report **p95 = 6.850 ms** and **p99 = 9.856 ms** for the warmed valid-cookie
verifier path. The stack and temporary images were removed after the run.
