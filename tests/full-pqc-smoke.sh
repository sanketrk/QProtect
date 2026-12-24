#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

# Source versions and expected hashes from the checked-in lock file.
. "${root}/config/build-sources.env"

cleanup() {
  docker rm -f qprotect-full-pqc-test qprotect-full-pqc-upstream qprotect-full-pqc-gen >/dev/null 2>&1 || true
  docker network rm qprotect-full-pqc >/dev/null 2>&1 || true
  rm -rf "${root}/full-pqc-test-certs"
}
trap cleanup EXIT

rm -rf "${root}/full-pqc-test-certs"
mkdir -p "${root}/full-pqc-test-certs/classical" \
  "${root}/full-pqc-test-certs/mldsa44" \
  "${root}/full-pqc-test-certs/mldsa65" \
  "${root}/full-pqc-test-certs/upstream" \
  "${root}/full-pqc-test-certs/internal-ca"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${root}/full-pqc-test-certs/classical/tls.key" \
  -out "${root}/full-pqc-test-certs/classical/tls.crt" \
  -days 1 -subj "/CN=classical.example" \
  -addext "subjectAltName=DNS:classical.example" >/dev/null 2>&1

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${root}/full-pqc-test-certs/upstream/tls.key" \
  -out "${root}/full-pqc-test-certs/upstream/tls.crt" \
  -days 1 -subj "/CN=qprotect-full-pqc-upstream" \
  -addext "subjectAltName=DNS:qprotect-full-pqc-upstream" >/dev/null 2>&1
cp "${root}/full-pqc-test-certs/upstream/tls.crt" \
  "${root}/full-pqc-test-certs/internal-ca/ca.crt"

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

chmod 755 "${root}/full-pqc-test-certs" "${root}/full-pqc-test-certs/classical" \
  "${root}/full-pqc-test-certs/mldsa44" "${root}/full-pqc-test-certs/mldsa65" \
  "${root}/full-pqc-test-certs/upstream" "${root}/full-pqc-test-certs/internal-ca"
docker run --rm --user 0 -v "${root}/full-pqc-test-certs:/certs" --entrypoint sh qprotect:full-pqc \
  -c 'for alg in classical mldsa44 mldsa65 upstream; do chown 1001:0 /certs/$alg/tls.key; chmod 600 /certs/$alg/tls.key; chmod 644 /certs/$alg/tls.crt; done'
chmod 644 "${root}/full-pqc-test-certs/internal-ca/ca.crt"

docker network create qprotect-full-pqc >/dev/null
docker run -d --name qprotect-full-pqc-upstream --network qprotect-full-pqc \
  -v "${root}/full-pqc-test-certs/upstream:/etc/nginx/certs/public-ecdsa:ro" \
  qprotect:full-pqc /opt/openssl-3.5.9/bin/openssl s_server -accept 9443 \
  -cert /etc/nginx/certs/public-ecdsa/tls.crt -key /etc/nginx/certs/public-ecdsa/tls.key \
  -tls1_3 -groups X25519MLKEM768 -www >/dev/null
docker run -d --name qprotect-full-pqc-test --network qprotect-full-pqc \
  -e QPROTECT_UPSTREAM_HOST=qprotect-full-pqc-upstream \
  -e QPROTECT_UPSTREAM_PORT=9443 \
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
  2>&1 | tee /tmp/qprotect-full-pqc-upstream.txt
grep -Eq "HTTP/1\.[01] 200" /tmp/qprotect-full-pqc-upstream.txt

docker exec qprotect-full-pqc-test sh -lc \
  'printf "GET /healthz HTTP/1.0\r\nHost: classical.example\r\n\r\n" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername classical.example -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-full-pqc-health.txt
grep -q "HTTP/1.1 200" /tmp/qprotect-full-pqc-health.txt
docker exec qprotect-full-pqc-test sh -lc \
  'printf "GET /api/workload HTTP/1.0\r\nHost: classical.example\r\n\r\n" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername classical.example -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-full-pqc-protected.txt
grep -q "HTTP/1.1 401" /tmp/qprotect-full-pqc-protected.txt

echo "QProtect full-PQC smoke test passed"
