#!/usr/bin/env bash
set -euo pipefail

openssl_bin="${1:-/opt/openssl-3.5.9/bin/openssl}"
openresty_bin="${2:-/opt/openresty/nginx/sbin/nginx}"

echo "== OpenSSL =="
"${openssl_bin}" version -a

echo "== Providers =="
"${openssl_bin}" list -providers

echo "== Modules =="
ls -l "$(dirname "$(dirname "${openssl_bin}")")/lib64/ossl-modules" 2>/dev/null || true

echo "== OpenResty/OpenSSL linkage =="
ldd "${openresty_bin}" | grep -E "ssl|crypto|lib(pcre|z|gcc)" || true

echo "== OpenResty loader diagnostics =="
if command -v readelf >/dev/null; then
    readelf -d "${openresty_bin}" | grep -E "NEEDED|RPATH|RUNPATH" || true
else
    echo "readelf not installed in runtime image"
fi

echo "== OpenResty =="
"${openresty_bin}" -V 2>&1
