#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tls_dir="${QPROTECT_LOCAL_TLS_DIR:-${root}/internal-tls}"
password="${QPROTECT_LOCAL_TLS_PASSWORD:-qprotect-local-dev}"

if [[ -e "${tls_dir}/ca/ca.crt" || -e "${tls_dir}/ca-private/ca.key" ]]; then
  echo "Internal TLS files already exist in ${tls_dir}; refusing to replace them" >&2
  exit 1
fi

mkdir -p "${tls_dir}/ca" "${tls_dir}/ca-private" "${tls_dir}/login-app" "${tls_dir}/signer" "${tls_dir}/verifier"
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
  -keyout "${tls_dir}/ca-private/ca.key" -out "${tls_dir}/ca/ca.crt" \
  -subj "/CN=QProtect Local Internal CA" >/dev/null 2>&1

issue_cert() {
  local name="$1" dns="$2"
  local dir="${tls_dir}/${name}"
  openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -keyout "${dir}/tls.key" -out "${dir}/tls.csr" -subj "/CN=${dns}" >/dev/null 2>&1
  local alt_names
  case "${name}" in
    login-app) alt_names="DNS:login-app,DNS:qprotect-login-hmac,DNS:qprotect-login-mldsa" ;;
    signer) alt_names="DNS:qprotect-pqc-signer,DNS:qprotect-pqc-signer-local" ;;
    *) alt_names="DNS:${dns}" ;;
  esac
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "${alt_names}" > "${dir}/extensions.cnf"
  openssl x509 -req -in "${dir}/tls.csr" -CA "${tls_dir}/ca/ca.crt" \
    -CAkey "${tls_dir}/ca-private/ca.key" -CAcreateserial -out "${dir}/tls.crt" \
    -days 365 -sha256 -extfile "${dir}/extensions.cnf" >/dev/null 2>&1
  if [[ "${name}" == "login-app" ]]; then
    openssl pkcs12 -export -out "${dir}/tls.p12" -inkey "${dir}/tls.key" \
      -in "${dir}/tls.crt" -certfile "${tls_dir}/ca/ca.crt" \
      -passout "pass:${password}" >/dev/null 2>&1
  fi
  rm -f "${dir}/tls.csr" "${dir}/extensions.cnf"
}

issue_cert login-app login-app
issue_cert signer qprotect-pqc-signer
issue_cert verifier qprotect-pqc-verifier
docker run --rm -v "${tls_dir}/ca:/tls" eclipse-temurin:25-jre \
  keytool -importcert -noprompt -storetype PKCS12 -keystore /tls/truststore.p12 \
  -storepass "${password}" -alias qprotect-local-ca -file /tls/ca.crt >/dev/null 2>&1
chmod -R a+rX "${tls_dir}"
chmod 600 "${tls_dir}/ca-private/ca.key" "${tls_dir}"/{login-app,signer,verifier}/tls.key

echo "Generated development-only internal TLS certificates in ${tls_dir}"
