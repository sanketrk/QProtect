#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

cleanup() {
  docker rm -f qprotect-login-app-smoke qprotect-login-proxy-smoke >/dev/null 2>&1 || true
  docker network rm qprotect-login-test-smoke >/dev/null 2>&1 || true
  rm -rf "${root}/login-app-test-certs"
}
trap cleanup EXIT

docker build -t qprotect-login-app "${root}/login-app"

OPENSSL_SHA256="${OPENSSL_SHA256:?set OPENSSL_SHA256}"
OPENRESTY_SHA256="${OPENRESTY_SHA256:?set OPENRESTY_SHA256}"
QPROTECT_SESSION_JWS_HMAC_KEY="$(openssl rand -base64 32 | tr -d '\n')"
docker build \
  --build-arg OPENSSL_SHA256="${OPENSSL_SHA256}" \
  --build-arg OPENRESTY_SHA256="${OPENRESTY_SHA256}" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .

rm -rf "${root}/login-app-test-certs"
mkdir -p "${root}/login-app-test-certs/public-ecdsa" "${root}/login-app-test-certs/upstream-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${root}/login-app-test-certs/public-ecdsa/tls.key" \
  -out "${root}/login-app-test-certs/public-ecdsa/tls.crt" \
  -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1
cp "${root}/login-app-test-certs/public-ecdsa/tls.crt" \
  "${root}/login-app-test-certs/upstream-ca/tls.crt"
chmod -R a+rX "${root}/login-app-test-certs"

docker network create qprotect-login-test-smoke >/dev/null
docker run -d --name qprotect-login-app-smoke --network qprotect-login-test-smoke \
  -e DEMO_USERNAME=demo \
  -e 'DEMO_PASSWORD_BCRYPT=$2a$10$C9jiAG3GNjX4bdfVFyphLeY1nCisC08rUvDiQOGCNMLWopgckP5q6' \
  -e QPROTECT_SESSION_JWS_ALGORITHM=HS256 \
  -e QPROTECT_SESSION_JWS_HMAC_KEY="${QPROTECT_SESSION_JWS_HMAC_KEY}" \
  --network-alias qprotect-login-app \
  qprotect-login-app >/dev/null

docker run -d --name qprotect-login-proxy-smoke --network qprotect-login-test-smoke \
  -e QPROTECT_UPSTREAM_HOST=qprotect-login-app \
  -e QPROTECT_UPSTREAM_PORT=8080 \
  -e QPROTECT_SESSION_JWS_ALGORITHM=HS256 \
  -e QPROTECT_SESSION_JWS_HMAC_KEY="${QPROTECT_SESSION_JWS_HMAC_KEY}" \
  -p 127.0.0.1:19448:8443 \
  -v "${root}/login-app-test-certs/public-ecdsa:/etc/nginx/certs/public-ecdsa:ro" \
  -v "${root}/login-app-test-certs/upstream-ca:/etc/nginx/certs/upstream-ca:ro" \
  qprotect:hybrid >/dev/null

for i in $(seq 1 30); do
  if docker exec qprotect-login-proxy-smoke curl -kfsS https://127.0.0.1:8443/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

for i in $(seq 1 30); do
  if docker exec qprotect-login-proxy-smoke curl -fsS \
    http://qprotect-login-app:8080/api/session >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker exec qprotect-login-proxy-smoke sh -lc \
  'OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
   /opt/openssl-3.5.9/bin/openssl s_client -brief -connect 127.0.0.1:8443 \
   -servername localhost -tls1_3 -groups X25519MLKEM768 </dev/null' \
  2>&1 | tee /tmp/qprotect-login-transport.txt
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" /tmp/qprotect-login-transport.txt

docker exec qprotect-login-proxy-smoke sh -lc \
  'printf "POST /api/login HTTP/1.0\r\nHost: localhost\r\nOrigin: https://localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nusername=demo&password=demo" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-login-proxy.txt
grep -q "Set-Cookie: QPROTECT_SESSION_HS256_0=" /tmp/qprotect-login-proxy.txt

session_token="$(sed -n 's/^Set-Cookie: QPROTECT_SESSION_HS256_0=\([^;]*\).*/\1/p' /tmp/qprotect-login-proxy.txt | head -n 1)"
test -n "${session_token}"
docker exec -e SESSION_TOKEN="${session_token}" qprotect-login-proxy-smoke sh -lc \
  'printf "GET /api/session HTTP/1.0\r\nHost: localhost\r\nCookie: QPROTECT_SESSION_HS256_0=%s\r\n\r\n" "$SESSION_TOKEN" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-session-valid.txt
grep -q '"authenticated":true' /tmp/qprotect-session-valid.txt

docker exec qprotect-login-proxy-smoke sh -lc \
  'printf "GET /api/session HTTP/1.0\r\nHost: localhost\r\nCookie: QPROTECT_SESSION_HS256_0=invalid\r\n\r\n" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-session-invalid.txt
if ! grep -q 'HTTP/1.1 401' /tmp/qprotect-session-invalid.txt; then
  echo "QProtect did not reject an invalid session cookie" >&2
  exit 1
fi

echo "QProtect LoginApp transport and forwarding smoke passed"
