#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

cleanup() {
  docker rm -f qprotect-hybrid-test qprotect-hybrid-upstream >/dev/null 2>&1 || true
  docker network rm qprotect-hybrid-test >/dev/null 2>&1 || true
  rm -rf "${root}/test-certs"
}
trap cleanup EXIT

# Source versions and expected hashes from the checked-in lock file.
. "${root}/config/build-sources.env"

rm -rf "${root}/test-certs"
mkdir -p "${root}/test-certs/public-ecdsa" "${root}/test-certs/upstream-ca" "${root}/test-certs/internal-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${root}/test-certs/public-ecdsa/tls.key" \
  -out "${root}/test-certs/public-ecdsa/tls.crt" \
  -days 1 -subj "/CN=qprotect-upstream" \
  -addext "subjectAltName=DNS:qprotect-upstream" >/dev/null 2>&1
cp "${root}/test-certs/public-ecdsa/tls.crt" "${root}/test-certs/upstream-ca/tls.crt"
cp "${root}/test-certs/public-ecdsa/tls.crt" "${root}/test-certs/internal-ca/ca.crt"
chmod 0755 "${root}/test-certs" "${root}/test-certs/public-ecdsa" \
  "${root}/test-certs/upstream-ca" "${root}/test-certs/internal-ca"

docker build \
  --build-arg OPENSSL_SHA256="${OPENSSL_SHA256}" \
  --build-arg OPENRESTY_SHA256="${OPENRESTY_SHA256}" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .

docker run --rm --user 0 -v "${root}/test-certs:/certs" --entrypoint sh qprotect:hybrid \
  -c 'chown 1001:0 /certs/public-ecdsa/tls.key && chmod 600 /certs/public-ecdsa/tls.key'
chmod 644 "${root}/test-certs/public-ecdsa/tls.crt" "${root}/test-certs/internal-ca/ca.crt"

docker network create qprotect-hybrid-test >/dev/null
docker run -d --name qprotect-hybrid-upstream --network qprotect-hybrid-test \
  --network-alias qprotect-upstream \
  -v "${root}/test-certs/public-ecdsa:/etc/nginx/certs/public-ecdsa:ro" \
  qprotect:hybrid \
  /opt/openssl-3.5.9/bin/openssl s_server -accept 9443 \
  -cert /etc/nginx/certs/public-ecdsa/tls.crt \
  -key /etc/nginx/certs/public-ecdsa/tls.key \
  -tls1_3 -groups X25519MLKEM768 -www >/dev/null

for i in $(seq 1 30); do
  if docker exec qprotect-hybrid-upstream sh -lc \
    'LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client \
     -brief -connect 127.0.0.1:9443 -tls1_3 -groups X25519MLKEM768 </dev/null' \
    >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker run -d --name qprotect-hybrid-test --network qprotect-hybrid-test \
  -p 127.0.0.1:8443:8443 \
  -v "${root}/test-certs/public-ecdsa:/etc/nginx/certs/public-ecdsa:ro" \
  -v "${root}/test-certs/upstream-ca:/etc/nginx/certs/upstream-ca:ro" \
  -v "${root}/test-certs/internal-ca:/etc/nginx/certs/internal-ca:ro" \
  qprotect:hybrid >/dev/null

for i in $(seq 1 30); do
  if docker exec qprotect-hybrid-test /opt/openresty/nginx/sbin/nginx -t >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

qprotect_id=qprotect-hybrid-test

docker exec "${qprotect_id}" sh -lc \
  'OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
   /opt/openssl-3.5.9/bin/openssl s_client -brief -connect 127.0.0.1:8443 \
   -servername localhost -tls1_3 -groups X25519MLKEM768 </dev/null' \
  2>&1 | tee /tmp/qprotect-inbound-hybrid.txt
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" /tmp/qprotect-inbound-hybrid.txt

docker exec qprotect-hybrid-test sh -lc \
  'OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
   /opt/openssl-3.5.9/bin/openssl s_client -brief -connect qprotect-upstream:9443 \
   -servername qprotect-upstream -tls1_3 -groups X25519MLKEM768 </dev/null' \
  2>&1 | tee /tmp/qprotect-outbound-hybrid.txt
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" /tmp/qprotect-outbound-hybrid.txt

printf 'GET /resource HTTP/1.0\r\nHost: localhost\r\n\r\n' |
  docker exec -i "${qprotect_id}" sh -lc \
    'OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
     /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 \
     -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-resource.txt
grep -q "HTTP/1.1 401" /tmp/qprotect-resource.txt

echo "QProtect hybrid smoke test passed"
