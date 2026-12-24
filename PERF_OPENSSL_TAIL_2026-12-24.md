# OpenSSL ML-DSA-65 Verifier Tail Latency

This follow-up measured only valid ML-DSA-65 cookie requests through QProtect
to LoginApp's `/api/workload`. LoginApp does not verify the cookie on this
endpoint, so QProtect performs the session verification. There was no control
path in this run.

The test used 10 workers, one 30-second warm-up, and three 30-second measured
runs with persistent HTTP/1.1 connections over TLS 1.3. Percentiles use
nearest-rank selection. The pooled row combines 210,916 successful request
latencies from all three runs.

| Trial | Requests/s | p55 | p99 | Errors |
| --- | ---: | ---: | ---: | ---: |
| 1 | 2,239.67 | 4.042 ms | 11.371 ms | 0 |
| 2 | 2,399.91 | 4.023 ms | 9.201 ms | 0 |
| 3 | 2,390.16 | 4.053 ms | 9.118 ms | 0 |
| **Pooled raw samples** | **2,343.25 mean** | **4.039 ms** | **9.724 ms** | **0** |

Report **p55 = 4.039 ms** and **p99 = 9.724 ms** for the pooled valid-cookie
verifier path. The first trial's p99 was higher than the later trials.

Milestones: cached current images built in about 5 seconds; isolated stack
startup took about 1 second; warm-up took 30 seconds; measured sampling took
90 seconds; cleanup took about 1 second. Temporary containers, network, and
image tags were removed after the run.
