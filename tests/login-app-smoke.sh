#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"
cert_dir="${root}/login-app-test-certs"

cleanup() {
  docker rm -f qprotect-login-app-smoke qprotect-login-proxy-smoke \
    qprotect-login-verifier-smoke >/dev/null 2>&1 || true
  docker network rm qprotect-login-test-smoke >/dev/null 2>&1 || true
  rm -rf "${cert_dir}"
}
trap cleanup EXIT

OPENSSL_SHA256="${OPENSSL_SHA256:?set OPENSSL_SHA256}"
OPENRESTY_SHA256="${OPENRESTY_SHA256:?set OPENRESTY_SHA256}"
QPROTECT_SESSION_JWS_HMAC_KEY="$(openssl rand -base64 32 | tr -d '\n')"
QPROTECT_LOCAL_TLS_DIR="${cert_dir}/internal-tls"
export QPROTECT_LOCAL_TLS_DIR
export QPROTECT_LOCAL_TLS_PASSWORD=qprotect-local-test

docker build -t qprotect-login-app:latest ./login-app
docker build \
  --build-arg OPENSSL_SHA256="${OPENSSL_SHA256}" \
  --build-arg OPENRESTY_SHA256="${OPENRESTY_SHA256}" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .
docker build --build-arg QPROTECT_RUNTIME_IMAGE=qprotect:hybrid \
  -t qprotect-pqc-signer:local ./pqc-signing
scripts/internal-tls-bootstrap.sh
mkdir -p "${cert_dir}/public-ecdsa" "${cert_dir}/verification-keys"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${cert_dir}/public-ecdsa/tls.key" \
  -out "${cert_dir}/public-ecdsa/tls.crt" \
  -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1
chmod -R a+rX "${cert_dir}"

docker network create qprotect-login-test-smoke >/dev/null
docker run -d --name qprotect-login-verifier-smoke --network qprotect-login-test-smoke \
  --network-alias qprotect-pqc-verifier \
  -e QPROTECT_SIGNER_MODE=verify \
  -e QPROTECT_SIGNING_KEYS=/etc/qprotect/verification \
  -e QPROTECT_SESSION_JWS_HMAC_KEY="${QPROTECT_SESSION_JWS_HMAC_KEY}" \
  -e QPROTECT_SIGNER_ADDRESS=:9446 -e QPROTECT_SIGNER_PORT=9446 \
  -e QPROTECT_SIGNER_TLS_CERT=/etc/qprotect/tls/tls.crt \
  -e QPROTECT_SIGNER_TLS_KEY=/etc/qprotect/tls/tls.key \
  -v "${cert_dir}/verification-keys:/etc/qprotect/verification:ro" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/verifier:/etc/qprotect/tls:ro" \
  qprotect-pqc-signer:local >/dev/null

docker run -d --name qprotect-login-app-smoke --network qprotect-login-test-smoke \
  --network-alias qprotect-login-hmac \
  -e DEMO_USERNAME=demo \
  -e 'DEMO_PASSWORD_BCRYPT=$2a$10$C9jiAG3GNjX4bdfVFyphLeY1nCisC08rUvDiQOGCNMLWopgckP5q6' \
  -e QPROTECT_SESSION_JWS_ALGORITHM=HS256 \
  -e QPROTECT_SESSION_JWS_HMAC_KEY="${QPROTECT_SESSION_JWS_HMAC_KEY}" \
  -e QPROTECT_SESSION_VERIFIER_URL=https://qprotect-pqc-verifier:9446 \
  -e SERVER_PORT=8443 -e SERVER_SSL_ENABLED=true \
  -e SERVER_SSL_KEY_STORE=file:/etc/qprotect/tls/tls.p12 \
  -e SERVER_SSL_KEY_STORE_TYPE=PKCS12 \
  -e SERVER_SSL_KEY_STORE_PASSWORD="${QPROTECT_LOCAL_TLS_PASSWORD}" \
  -e "JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/etc/qprotect/ca/truststore.p12 -Djavax.net.ssl.trustStorePassword=${QPROTECT_LOCAL_TLS_PASSWORD}" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/login-app:/etc/qprotect/tls:ro" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/ca:/etc/qprotect/ca:ro" \
  qprotect-login-app:latest >/dev/null

docker run -d --name qprotect-login-proxy-smoke --network qprotect-login-test-smoke \
  -e QPROTECT_UPSTREAM_HOST=qprotect-login-hmac \
  -e QPROTECT_UPSTREAM_PORT=8443 \
  -e QPROTECT_SESSION_JWS_ALGORITHM=HS256 \
  -e QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS=300 \
  -p 127.0.0.1:19448:8443 \
  -v "${cert_dir}/public-ecdsa:/etc/nginx/certs/public-ecdsa:ro" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/ca:/etc/nginx/certs/internal-ca:ro" \
  qprotect:hybrid >/dev/null

for i in $(seq 1 30); do
  if docker exec qprotect-login-proxy-smoke curl -kfsS \
    https://127.0.0.1:8443/healthz >/dev/null 2>&1; then break; fi
  sleep 1
done
for i in $(seq 1 30); do
  if docker exec qprotect-login-proxy-smoke curl -kfsS \
    https://qprotect-login-hmac:8443/api/health >/dev/null 2>&1; then break; fi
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
