#!/usr/bin/env bash
set -euo pipefail

openssl_bin="${1:-/opt/openssl-3.5.9/bin/openssl}"
openresty_bin="${2:-/opt/openresty/nginx/sbin/nginx}"

test -x "${openssl_bin}"
test -x "${openresty_bin}"

probe_dir="$(mktemp -d /tmp/qprotect-probe.XXXXXX)"
trap 'rm -rf "${probe_dir}"' EXIT

"${openssl_bin}" list -providers | tee "${probe_dir}/providers.txt"
grep -q "OpenSSL FIPS Provider" "${probe_dir}/providers.txt"

ldd "${openresty_bin}" | tee "${probe_dir}/nginx.ldd"
grep -q "/opt/openssl-3.5.9/lib64" "${probe_dir}/nginx.ldd"

"${openresty_bin}" -V 2>&1 | tee "${probe_dir}/nginx-version.txt"
grep -q "/opt/openssl-3.5.9" "${probe_dir}/nginx-version.txt"
