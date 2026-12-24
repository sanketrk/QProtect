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
  -addext "subjectAltName=DNS:localhost,DNS:qprotect-upstream" >/dev/null 2>&1
cp "${cert_dir}/tls.crt" "${ca_dir}/tls.crt"
cp "${cert_dir}/tls.crt" "${ca_dir}/ca.crt"
chmod 755 "${cert_dir}" "${ca_dir}"
docker run --pull=never --rm --user 0 -v "${root}/prebuilt-certs:/certs" --entrypoint sh qprotect:hybrid \
  -c 'chown 1001:0 /certs/public-ecdsa/tls.key'
chmod 600 "${cert_dir}/tls.key"
chmod 644 "${cert_dir}/tls.crt" "${ca_dir}/tls.crt" "${ca_dir}/ca.crt"

echo "Generated local test certificates in ${root}/prebuilt-certs"
