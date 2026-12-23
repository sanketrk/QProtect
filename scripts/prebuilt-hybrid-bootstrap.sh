#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cert_dir="${root}/prebuilt-certs/public-ecdsa"
ca_dir="${root}/prebuilt-certs/upstream-ca"

mkdir -p "${cert_dir}" "${ca_dir}"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${cert_dir}/tls.key" \
  -out "${cert_dir}/tls.crt" \
  -days 30 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1
cp "${cert_dir}/tls.crt" "${ca_dir}/tls.crt"
chmod -R a+rX "${root}/prebuilt-certs"

echo "Generated local test certificates in ${root}/prebuilt-certs"
