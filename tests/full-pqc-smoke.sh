#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

OPENSSL_SHA256="${OPENSSL_SHA256:?set OPENSSL_SHA256}"
OPENRESTY_SHA256="${OPENRESTY_SHA256:?set OPENRESTY_SHA256}"

cleanup() {
  docker rm -f qprotect-full-pqc-test qprotect-full-pqc-upstream qprotect-full-pqc-gen >/dev/null 2>&1 || true
  docker network rm qprotect-full-pqc >/dev/null 2>&1 || true
  rm -rf "${root}/full-pqc-test-certs"
}
trap cleanup EXIT

rm -rf "${root}/full-pqc-test-certs"
mkdir -p "${root}/full-pqc-test-certs/classical" \
  "${root}/full-pqc-test-certs/mldsa44" \
  "${root}/full-pqc-test-certs/mldsa65"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${root}/full-pqc-test-certs/classical/tls.key" \
  -out "${root}/full-pqc-test-certs/classical/tls.crt" \
  -days 1 -subj "/CN=classical.example" >/dev/null 2>&1

docker build \
  --build-arg OPENSSL_SHA256="${OPENSSL_SHA256}" \
  --build-arg OPENRESTY_SHA256="${OPENRESTY_SHA256}" \
  --build-arg QPROTECT_BUILD_PROFILE=full-pqc \
  -t qprotect:full-pqc .

docker run -d --name qprotect-full-pqc-gen -u0 qprotect:full-pqc sh -c 'sleep 300' >/dev/null
docker exec -u0 qprotect-full-pqc-gen sh -lc \
  'for a in mldsa44 mldsa65; do OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl req -x509 -newkey "$a" -nodes -keyout /tmp/$a.key -out /tmp/$a.crt -days 1 -subj /CN=$a >/dev/null 2>&1; done'
docker cp qprotect-full-pqc-gen:/tmp/mldsa44.crt "${root}/full-pqc-test-certs/mldsa44/tls.crt"
docker cp qprotect-full-pqc-gen:/tmp/mldsa44.key "${root}/full-pqc-test-certs/mldsa44/tls.key"
docker cp qprotect-full-pqc-gen:/tmp/mldsa65.crt "${root}/full-pqc-test-certs/mldsa65/tls.crt"
docker cp qprotect-full-pqc-gen:/tmp/mldsa65.key "${root}/full-pqc-test-certs/mldsa65/tls.key"

chmod -R a+rX "${root}/full-pqc-test-certs"

docker network create qprotect-full-pqc >/dev/null
docker run -d --name qprotect-full-pqc-upstream --network qprotect-full-pqc nginx:alpine >/dev/null
docker run -d --name qprotect-full-pqc-test --network qprotect-full-pqc \
  -e QPROTECT_UPSTREAM_HOST=qprotect-full-pqc-upstream \
  -e QPROTECT_UPSTREAM_PORT=80 \
  -p 127.0.0.1:9447:8443 \
  -v "${root}/full-pqc-test-certs:/etc/nginx/certs:ro" \
  qprotect:full-pqc >/dev/null

for i in $(seq 1 30); do
  if docker exec qprotect-full-pqc-test curl -kfsS https://127.0.0.1:8443/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

for sni in classical.example mldsa44.example.internal mldsa65.example.internal; do
  docker exec qprotect-full-pqc-test sh -lc \
    "OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
     /opt/openssl-3.5.9/bin/openssl s_client -brief -connect 127.0.0.1:8443 \
     -servername ${sni} -tls1_3 -groups X25519MLKEM768 </dev/null" \
    2>&1 | tee "/tmp/qprotect-full-pqc-${sni}.txt"
  grep -q "Negotiated TLS1.3 group: X25519MLKEM768" "/tmp/qprotect-full-pqc-${sni}.txt"
done

docker exec qprotect-full-pqc-test sh -lc \
  'printf "GET / HTTP/1.0\r\nHost: classical.example\r\n\r\n" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername classical.example -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-full-pqc-proxy.txt
grep -q "HTTP/1.1 200" /tmp/qprotect-full-pqc-proxy.txt

echo "QProtect full-PQC smoke test passed"
