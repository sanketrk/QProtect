#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"
cert_dir="${root}/login-app-test-certs"

cleanup() {
  docker rm -f qprotect-login-app-smoke qprotect-login-proxy-smoke >/dev/null 2>&1 || true
  docker network rm qprotect-login-test-smoke >/dev/null 2>&1 || true
  rm -rf "${cert_dir}"
}
trap cleanup EXIT

# Source versions and expected hashes from the checked-in lock file.
. "${root}/config/build-sources.env"
QPROTECT_LOCAL_TLS_DIR="${cert_dir}/internal-tls"
signing_key_dir="${cert_dir}/session-signing-keys/login-session-65"
export QPROTECT_LOCAL_TLS_DIR
export QPROTECT_LOCAL_TLS_PASSWORD="$(openssl rand -hex 24)"

docker build -t qprotect-login-app:latest ./login-app
docker build \
  --build-arg OPENSSL_SHA256="${OPENSSL_SHA256}" \
  --build-arg OPENRESTY_SHA256="${OPENRESTY_SHA256}" \
  --build-arg QPROTECT_BUILD_PROFILE=hybrid \
  -t qprotect:hybrid .
scripts/internal-tls-bootstrap.sh
mkdir -p "${cert_dir}/upstream-ca"
cp "${QPROTECT_LOCAL_TLS_DIR}/ca/ca.crt" "${cert_dir}/upstream-ca/tls.crt"
mkdir -p "${signing_key_dir}"
docker run --rm --user 0 -v "${signing_key_dir}:/keys" \
  --entrypoint /opt/openssl-3.5.9/bin/openssl qprotect:hybrid \
  genpkey -algorithm ML-DSA-65 -out /keys/ml_dsa_65.key
docker run --rm --user 0 -v "${signing_key_dir}:/keys" \
  --entrypoint /opt/openssl-3.5.9/bin/openssl qprotect:hybrid \
  pkey -in /keys/ml_dsa_65.key -pubout -out /keys/ml_dsa_65.pub
chmod 600 "${signing_key_dir}/ml_dsa_65.key"
chmod 644 "${signing_key_dir}/ml_dsa_65.pub"
mkdir -p "${cert_dir}/public-ecdsa"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout "${cert_dir}/public-ecdsa/tls.key" \
  -out "${cert_dir}/public-ecdsa/tls.crt" \
  -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1
docker run --rm --user 0 -v "${cert_dir}:/certs" --entrypoint sh qprotect:hybrid \
  -c 'chown 1001:0 /certs/session-signing-keys/login-session-65/ml_dsa_65.key /certs/public-ecdsa/tls.key'
chmod 755 "${cert_dir}" "${cert_dir}/public-ecdsa" "${cert_dir}/session-signing-keys" \
  "${signing_key_dir}" "${cert_dir}/upstream-ca"
chmod 600 "${cert_dir}/public-ecdsa/tls.key"
chmod 644 "${cert_dir}/public-ecdsa/tls.crt" "${cert_dir}/upstream-ca/tls.crt"

docker network create qprotect-login-test-smoke >/dev/null
docker run -d --name qprotect-login-app-smoke --network qprotect-login-test-smoke \
  --network-alias qprotect-login-mldsa \
  -e DEMO_USERNAME=smoke-user \
  -e 'DEMO_PASSWORD_BCRYPT=$2y$10$Fdyb/cowDGspq00IwTsP0OVXf1DGAZxE8f1jryqs0.CNtJGJDyKau' \
  -e QPROTECT_SESSION_JWS_KEY_ID=login-session-65 \
  -e QPROTECT_SIGNING_KEYS=/etc/qprotect/signing \
  -e SERVER_PORT=8443 -e SERVER_SSL_ENABLED=true \
  -e SERVER_SSL_KEY_STORE=file:/etc/qprotect/tls/tls.p12 \
  -e SERVER_SSL_KEY_STORE_TYPE=PKCS12 \
  -e SERVER_SSL_KEY_STORE_PASSWORD="${QPROTECT_LOCAL_TLS_PASSWORD}" \
  -e "JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/etc/qprotect/ca/truststore.p12 -Djavax.net.ssl.trustStorePassword=${QPROTECT_LOCAL_TLS_PASSWORD}" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/login-app:/etc/qprotect/tls:ro" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/ca:/etc/qprotect/ca:ro" \
  -v "${cert_dir}/session-signing-keys:/etc/qprotect/signing:ro" \
  qprotect-login-app:latest >/dev/null

docker run -d --name qprotect-login-proxy-smoke --network qprotect-login-test-smoke \
  -e QPROTECT_UPSTREAM_HOST=qprotect-login-mldsa \
  -e QPROTECT_UPSTREAM_PORT=8443 \
  -e QPROTECT_SESSION_ISSUER=qprotect-login-app \
  -e QPROTECT_SESSION_AUDIENCE=qprotect-session-proxy \
  -e 'QPROTECT_SESSION_PUBLIC_ROUTES=GET /,HEAD /,GET /index.html,GET /login.js,POST /api/login,POST /api/logout' \
  -e 'QPROTECT_SESSION_RATE_LIMIT_ROUTES=POST /api/login' \
  -e QPROTECT_SESSION_SIGN_IN_URI=/index.html \
  -e QPROTECT_SESSION_JWKS_PATH=/.well-known/jwks.json \
  -e QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS=300 \
  -p 127.0.0.1:19448:8443 \
  -v "${cert_dir}/public-ecdsa:/etc/nginx/certs/public-ecdsa:ro" \
  -v "${QPROTECT_LOCAL_TLS_DIR}/ca:/etc/nginx/certs/internal-ca:ro" \
  -v "${cert_dir}/upstream-ca:/etc/nginx/certs/upstream-ca:ro" \
  qprotect:hybrid >/dev/null

for i in $(seq 1 30); do
  if docker exec qprotect-login-proxy-smoke curl -kfsS \
    https://127.0.0.1:8443/healthz >/dev/null 2>&1; then break; fi
  sleep 1
done
for i in $(seq 1 30); do
  if docker exec qprotect-login-proxy-smoke curl -kfsS \
    https://127.0.0.1:8443/index.html >/dev/null 2>&1; then break; fi
  sleep 1
done

docker exec qprotect-login-proxy-smoke sh -lc \
  'OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 \
   /opt/openssl-3.5.9/bin/openssl s_client -brief -connect 127.0.0.1:8443 \
   -servername localhost -tls1_3 -groups X25519MLKEM768 </dev/null' \
  2>&1 | tee /tmp/qprotect-login-transport.txt
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" /tmp/qprotect-login-transport.txt

docker exec qprotect-login-proxy-smoke sh -lc \
  'printf "GET /api/workload HTTP/1.0\r\nHost: localhost\r\n\r\n" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-session-missing.txt
grep -q 'HTTP/1.1 401' /tmp/qprotect-session-missing.txt

docker exec qprotect-login-proxy-smoke sh -lc \
  'printf "POST /api/login HTTP/1.0\r\nHost: localhost\r\nOrigin: https://localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 45\r\n\r\nusername=smoke-user&password=smoke-only-7e92f" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-login-proxy.txt
grep -q "Set-Cookie: QPROTECT_SESSION_MLDSA65_0=" /tmp/qprotect-login-proxy.txt

session_token="$(sed -n 's/^Set-Cookie: QPROTECT_SESSION_MLDSA65_0=\([^;]*\).*/\1/p' /tmp/qprotect-login-proxy.txt | head -n 1)"
session_token_1="$(sed -n 's/^Set-Cookie: QPROTECT_SESSION_MLDSA65_1=\([^;]*\).*/\1/p' /tmp/qprotect-login-proxy.txt | head -n 1)"
test -n "${session_token}"
test -n "${session_token_1}"
docker exec -e SESSION_TOKEN="${session_token}" -e SESSION_TOKEN_1="${session_token_1}" qprotect-login-proxy-smoke sh -lc \
  'printf "GET /api/session HTTP/1.0\r\nHost: localhost\r\nCookie: QPROTECT_SESSION_MLDSA65_0=%s; QPROTECT_SESSION_MLDSA65_1=%s\r\n\r\n" "$SESSION_TOKEN" "$SESSION_TOKEN_1" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-session-valid.txt
grep -q '"authenticated":true' /tmp/qprotect-session-valid.txt

docker exec qprotect-login-proxy-smoke sh -lc \
  'printf "GET /api/session HTTP/1.0\r\nHost: localhost\r\nCookie: QPROTECT_SESSION_MLDSA65_0=invalid\r\n\r\n" | timeout 20s env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 /opt/openssl-3.5.9/bin/openssl s_client -quiet -connect 127.0.0.1:8443 -servername localhost -tls1_3 -groups X25519MLKEM768' \
  2>&1 | tee /tmp/qprotect-session-invalid.txt
if ! grep -q 'HTTP/1.1 401' /tmp/qprotect-session-invalid.txt; then
  echo "QProtect did not reject an invalid session cookie" >&2
  exit 1
fi

echo "QProtect LoginApp transport and forwarding smoke passed"
