# TLS Handshake Benchmark — 2026-12-28

## Scope

Measured fresh TLS 1.3 handshakes to the locally running QProtect proxies. This isolates inbound TLS setup from HTTP requests, cookie parsing, JWS verification, and upstream proxying. It does not test async TLS behavior or maximum proxy capacity.

## Setup

- Client: macOS, Python 3.14, OpenSSL 3.6.4
- Server: local Docker containers, OpenSSL 3.5.9, OpenResty 1.27.1.2
- Four client workers, paced to 20 new connections per second each (80 handshakes/second offered load)
- Five-second warm-up, then three 10-second trials per profile
- Fresh TCP connection and full TLS handshake for every sample; no session resumption observed
- TLS 1.3, `X25519MLKEM768` key exchange, certificate-chain verification enabled
- Handshake latency starts immediately before the TLS handshake call and ends when it succeeds. TCP connect time is excluded.
- ML-DSA profiles use their corresponding ML-DSA certificate; the classical profiles use ECDSA certificates.

## Results

Values are arithmetic means of the three trial results. Each trial completed 800 handshakes with zero errors.

| Profile | Offered load | p50 | p95 | p99 | Handshake errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hybrid proxy, ECDSA certificate | 80/s | 1.943 ms | 3.119 ms | 4.907 ms | 0 / 2,400 |
| Full-PQC proxy, ECDSA certificate | 80/s | 1.968 ms | 3.187 ms | 5.610 ms | 0 / 2,400 |
| Full-PQC proxy, ML-DSA-44 certificate | 80/s | 1.605 ms | 2.708 ms | 3.639 ms | 0 / 2,400 |
| Full-PQC proxy, ML-DSA-65 certificate | 80/s | 1.882 ms | 3.605 ms | 5.084 ms | 0 / 2,400 |

## Trial detail

| Profile | Trial | Completed | p50 | p95 | p99 | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Hybrid ECDSA | 1 | 800 | 1.914 ms | 2.954 ms | 3.694 ms | 0 |
| Hybrid ECDSA | 2 | 800 | 1.933 ms | 3.007 ms | 4.714 ms | 0 |
| Hybrid ECDSA | 3 | 800 | 1.983 ms | 3.397 ms | 6.312 ms | 0 |
| Full-PQC ECDSA | 1 | 800 | 1.970 ms | 3.130 ms | 4.748 ms | 0 |
| Full-PQC ECDSA | 2 | 800 | 1.951 ms | 3.057 ms | 3.838 ms | 0 |
| Full-PQC ECDSA | 3 | 800 | 1.984 ms | 3.375 ms | 8.245 ms | 0 |
| Full-PQC ML-DSA-44 | 1 | 800 | 1.580 ms | 2.621 ms | 3.851 ms | 0 |
| Full-PQC ML-DSA-44 | 2 | 800 | 1.603 ms | 2.797 ms | 3.673 ms | 0 |
| Full-PQC ML-DSA-44 | 3 | 800 | 1.631 ms | 2.706 ms | 3.393 ms | 0 |
| Full-PQC ML-DSA-65 | 1 | 800 | 1.867 ms | 3.758 ms | 5.410 ms | 0 |
| Full-PQC ML-DSA-65 | 2 | 800 | 1.932 ms | 3.762 ms | 5.415 ms | 0 |
| Full-PQC ML-DSA-65 | 3 | 800 | 1.848 ms | 3.295 ms | 4.426 ms | 0 |

## Interpretation and limits

At this fixed, modest connection rate, all four profiles completed without handshake failures. The observed p95 ranged from 2.708 to 3.605 ms, and p99 ranged from 3.639 to 5.610 ms across profiles. These are local same-host results, so network delay is minimal and client/server contend for the same machine resources.

The fixed client pacing means the reported 80/s is the test load, not a measured maximum. This benchmark cannot show how handshake cost changes near saturation, how much CPU the proxy spends per handshake, or whether TLS cryptography blocks an NGINX worker. Those need separate saturation and worker-CPU measurements, ideally from a remote load generator.
