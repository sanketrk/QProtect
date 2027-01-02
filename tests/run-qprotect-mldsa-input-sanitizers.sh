#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
module="${root}/nginx/modules/ngx_http_qprotect_mldsa_module"
openssl_prefix="${OPENSSL_PREFIX:-}"

if [[ -z "${openssl_prefix}" ]]; then
  if [[ -d /opt/homebrew/opt/openssl@3/include ]]; then
    openssl_prefix=/opt/homebrew/opt/openssl@3
  elif [[ -d /usr/include/openssl ]]; then
    openssl_prefix=/usr
  else
    echo "Set OPENSSL_PREFIX to an OpenSSL 3 development install" >&2
    exit 2
  fi
fi

cc="${CC:-clang}"
out="${TMPDIR:-/tmp}/qprotect-mldsa-input-sanitizers"
sanitizers="address,undefined"
defines=(-DQP_FUZZ_STANDALONE)
link_flags=()

if [[ "${QP_USE_LIBFUZZER:-0}" == "1" ]]; then
  sanitizers="fuzzer,address,undefined"
  defines=()
  link_flags=("-max_total_time=${QP_FUZZ_SECONDS:-30}" -max_len=8192 -timeout=5)
fi

"${cc}" -std=c11 -O1 -g -Wall -Wextra -Werror \
  "-fsanitize=${sanitizers}" -fno-omit-frame-pointer \
  "${defines[@]}" \
  -I"${openssl_prefix}/include" \
  -I"${module}" \
  "${root}/tests/fuzz_qprotect_mldsa_input.c" \
  "${module}/qprotect_mldsa_input.c" \
  -L"${openssl_prefix}/lib" -lcrypto \
  -Wl,-rpath,"${openssl_prefix}/lib" \
  -o "${out}"

asan_options="detect_leaks=1:halt_on_error=1"
if [[ "$(uname -s)" == "Darwin" ]]; then
  asan_options="detect_leaks=0:halt_on_error=1"
fi

if [[ "${QP_USE_LIBFUZZER:-0}" == "1" ]]; then
  corpus="${TMPDIR:-/tmp}/qprotect-mldsa-input-corpus"
  rm -rf "${corpus}"
  mkdir -p "${corpus}"
  python3 - "${corpus}" <<'PY'
from pathlib import Path
import sys

corpus = Path(sys.argv[1])
for name, encoded_len, selector in (
    ("hs256", 43, 0),
    ("mldsa65-public", 2603, 1),
    ("mldsa65-signature", 4412, 2),
):
    seed = bytearray(b"A" * 8)
    seed[0:2] = (1).to_bytes(2, "big")
    seed[2:4] = (1).to_bytes(2, "big")
    seed[4:6] = encoded_len.to_bytes(2, "big")
    seed[6] = selector
    seed[7] = 255
    (corpus / name).write_bytes(seed)
PY
  ASAN_OPTIONS="${asan_options}" UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
    "${out}" "${link_flags[@]}" "${corpus}"
  echo "C verifier input boundary: libFuzzer campaign passed"
else
  ASAN_OPTIONS="${asan_options}" UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" "${out}"
  echo "C verifier input boundary: 200000 sanitizer-backed fuzz iterations passed"
fi
