# TLS Concurrency and Worker CPU Benchmark — 2026-12-28

## Purpose

Measure how fresh downstream TLS connections affect request latency, throughput, and QProtect proxy CPU as concurrent clients increase. A persistent-TLS control uses the same route to show the effect of reusing downstream connections.

This is the follow-up to `PERF_TLS_HANDSHAKES_2026-12-28.md`. The earlier fixed-rate test measured handshake latency at 80 handshakes/second; it did not measure load scaling or proxy CPU and should not be used to answer the non-blocking question by itself.

## Setup and scope

- Client: macOS, Python 3.14, OpenSSL 3.6.4
- Proxies: local Docker containers, OpenResty 1.27.1.2, OpenSSL 3.5.9
- TLS 1.3 with `X25519MLKEM768`; certificate-chain verification enabled
- Profiles: hybrid proxy with ECDSA certificate; full-PQC proxy with ML-DSA-65 certificate
- Route: `GET /index.html`, the public sign-in page. It returns HTTP 200 and traverses QProtect to LoginApp.
- Fresh-connection ramp: 1, 2, 4, 8, 16, and 32 concurrent clients; two 10-second trials at each level. Every request opens a new TCP connection and performs a full TLS handshake. No TLS session resumption was observed.
- Persistent-TLS control: 1, 8, and 32 concurrent clients; two 10-second trials per level. Each client reuses its downstream TLS connection for repeated HTTP requests. The harness reconnects when NGINX reaches its keep-alive request limit.
- Request latency includes TCP connect, TLS handshake, request forwarding, and the response. The separately reported handshake latency excludes TCP connect and ends after TLS establishment.
- CPU is sampled from Docker's proxy-container CPU percentage during each trial. It covers the NGINX master and workers. Values above 100% mean the container used more than one CPU core.

## Fresh TLS: mean of two trials

| Profile | Concurrent clients | Requests/s | Request p95 | Request p99 | TLS handshake p95 | Proxy CPU avg / peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Hybrid ECDSA | 1 | 301 | 4.435 ms | 6.231 ms | 1.853 ms | 40% / 79% |
| Hybrid ECDSA | 2 | 570 | 4.977 ms | 7.174 ms | 2.110 ms | 61% / 69% |
| Hybrid ECDSA | 4 | 856 | 7.043 ms | 10.591 ms | 2.838 ms | 92% / 104% |
| Hybrid ECDSA | 8 | 1,191 | 10.528 ms | 14.436 ms | 3.955 ms | 123% / 140% |
| Hybrid ECDSA | 16 | 1,377 | 18.691 ms | 24.235 ms | 6.096 ms | 138% / 156% |
| Hybrid ECDSA | 32 | 1,453 | 36.631 ms | 52.522 ms | 10.562 ms | 148% / 168% |
| Full-PQC ML-DSA-65 | 1 | 307 | 4.608 ms | 7.428 ms | 2.319 ms | 35% / 40% |
| Full-PQC ML-DSA-65 | 2 | 480 | 7.557 ms | 19.092 ms | 3.134 ms | 61% / 76% |
| Full-PQC ML-DSA-65 | 4 | 879 | 6.880 ms | 8.920 ms | 3.177 ms | 99% / 111% |
| Full-PQC ML-DSA-65 | 8 | 1,150 | 10.987 ms | 14.646 ms | 4.522 ms | 128% / 144% |
| Full-PQC ML-DSA-65 | 16 | 1,300 | 20.128 ms | 26.323 ms | 6.934 ms | 141% / 158% |
| Full-PQC ML-DSA-65 | 32 | 1,401 | 36.858 ms | 47.253 ms | 11.366 ms | 154% / 172% |

All fresh-connection trials returned HTTP 200 with zero request or TLS errors. The two-client ML-DSA-65 trials varied substantially: p99 was 8.157 ms in one and 30.026 ms in the other. Treat that row as noisy; it does not change the broader 16-to-32-client trend.

## Persistent TLS control: mean of two trials

| Profile | Concurrent clients | Requests/s | Request p95 | Request p99 | Proxy CPU avg / peak |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hybrid ECDSA | 1 | 764 | 1.910 ms | 3.477 ms | 28% / 31% |
| Hybrid ECDSA | 8 | 2,968 | 4.266 ms | 5.913 ms | 91% / 105% |
| Hybrid ECDSA | 32 | 3,765 | 14.146 ms | 20.115 ms | 116% / 130% |
| Full-PQC ML-DSA-65 | 1 | 782 | 1.704 ms | 2.690 ms | 31% / 31% |
| Full-PQC ML-DSA-65 | 8 | 2,880 | 4.436 ms | 6.046 ms | 87% / 104% |
| Full-PQC ML-DSA-65 | 32 | 3,825 | 13.738 ms | 19.011 ms | 114% / 129% |

All persistent-control trials returned HTTP 200 with zero errors. Each persistent client reconnects roughly once per 1,000 requests when NGINX recycles its keep-alive connection.

## What this says about non-blocking TLS

Under this local test, fresh handshakes drive proxy CPU upward and request throughput flattens around 1,400–1,450 requests/second between 16 and 32 clients. Request p95 rises from roughly 10–11 ms at 8 clients to roughly 36–37 ms at 32 clients. With downstream TLS reused, throughput is about 2.9k requests/second at 8 clients and 3.8k at 32, with lower p95 latency.

This supports that connection churn has a measurable CPU and latency cost. It does **not** prove that a TLS handshake blocks an NGINX worker for the full measured duration: container CPU is aggregate, and each request also traverses the upstream/LoginApp path. It also does not show that async TLS would improve application throughput by the same factor. A definitive async-TLS comparison needs worker-level CPU/event-loop delay instrumentation and an otherwise identical build with and without supported async crypto integration.

The client and proxy share the same host, so they compete for CPU. Results are a local comparison, not a production capacity claim. The route is public and bypasses session-signature verification; this benchmark isolates TLS and proxy forwarding behavior rather than measuring the ML-DSA JWS verifier.
