#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
key_id="${QPROTECT_SESSION_JWS_KEY_ID:-login-session-1}"
key_dir="${root}/session-signing-keys/${key_id}"
public_dir="${root}/session-verification-keys/${key_id}"

case "${key_id}" in
  ''|.|..|*/*|*\\*) echo "invalid QPROTECT_SESSION_JWS_KEY_ID" >&2; exit 2 ;;
esac

mkdir -p "${key_dir}"
chmod 700 "${key_dir}"
if [[ -e "${key_dir}/ml_dsa_87.key" || -e "${key_dir}/ml_dsa_87.pub" ]]; then
  echo "ML-DSA-87 key files already exist in ${key_dir}; refusing to overwrite" >&2
  exit 1
fi

docker run --rm --user 0 \
  -v "${key_dir}:/keys" \
  --entrypoint /opt/openssl-3.5.9/bin/openssl \
  qprotect:hybrid genpkey -algorithm ML-DSA-87 -out /keys/ml_dsa_87.key

docker run --rm --user 0 \
  -v "${key_dir}:/keys" \
  --entrypoint /opt/openssl-3.5.9/bin/openssl \
  qprotect:hybrid pkey -in /keys/ml_dsa_87.key -pubout -out /keys/ml_dsa_87.pub

# The local signer container runs as UID 1001; this development-only key must
# be readable from the bind mount. Do not use this file permission in production.
chmod 644 "${key_dir}/ml_dsa_87.key"
chmod 644 "${key_dir}/ml_dsa_87.pub"
mkdir -p "${public_dir}"
install -m 644 "${key_dir}/ml_dsa_87.pub" "${public_dir}/ml_dsa_87.pub"
echo "Generated local ML-DSA-87 signing key in ${key_dir} and verifier public key in ${public_dir}"
