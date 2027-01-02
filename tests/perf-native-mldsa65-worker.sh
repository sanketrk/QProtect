#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="qprotect:perf-worker-builder"

docker build --target builder --tag "${image}" "${root}"
docker run --rm \
  --volume "${root}/tests/perf_native_mldsa65_worker.c:/tmp/perf_native_mldsa65_worker.c:ro" \
  --volume "${root}/config/openssl/openssl.cnf:/tmp/qprotect-openssl.cnf:ro" \
  --env OPENSSL_CONF=/tmp/qprotect-openssl.cnf \
  --env OPENSSL_MODULES=/opt/openssl-3.5.9/lib64/ossl-modules \
  --env LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
  "${image}" sh -c '
    cc -O2 -std=c11 -Wall -Wextra -Werror -pthread \
      -I/opt/openssl-3.5.9/include \
      -I/src/ngx_http_qprotect_mldsa_module \
      /tmp/perf_native_mldsa65_worker.c \
      /src/ngx_http_qprotect_mldsa_module/qprotect_mldsa_input.c \
      -L/opt/openssl-3.5.9/lib64 -Wl,-rpath,/opt/openssl-3.5.9/lib64 \
      -lcrypto -o /tmp/perf_native_mldsa65_worker && \
    /tmp/perf_native_mldsa65_worker
  '
