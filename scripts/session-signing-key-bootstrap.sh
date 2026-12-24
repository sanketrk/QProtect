#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
key_id="${QPROTECT_SESSION_JWS_KEY_ID:-login-session-65}"
key_dir="${root}/session-signing-keys/${key_id}"

case "${key_id}" in
  ''|.|..|*/*|*\\*) echo "invalid QPROTECT_SESSION_JWS_KEY_ID" >&2; exit 2 ;;
esac

mkdir -p "${key_dir}"
chmod 755 "${key_dir}"
if [[ -e "${key_dir}/ml_dsa_65.key" || -e "${key_dir}/ml_dsa_65.pub" ]]; then
  echo "ML-DSA-65 key files already exist in ${key_dir}; refusing to overwrite" >&2
  exit 1
fi

docker run --pull=never --rm --user 0 \
  -v "${key_dir}:/keys" \
  --entrypoint /opt/openssl-3.5.9/bin/openssl \
  qprotect:hybrid genpkey -algorithm ML-DSA-65 -out /keys/ml_dsa_65.key

docker run --pull=never --rm --user 0 \
  -v "${key_dir}:/keys" \
  --entrypoint /opt/openssl-3.5.9/bin/openssl \
  qprotect:hybrid pkey -in /keys/ml_dsa_65.key -pubout -out /keys/ml_dsa_65.pub

# The local LoginApp runs as UID 1001. Keep the private key owner-readable only.
docker run --pull=never --rm --user 0 -v "${key_dir}:/keys" --entrypoint sh qprotect:hybrid \
  -c 'chown 1001:0 /keys/ml_dsa_65.key'
chmod 600 "${key_dir}/ml_dsa_65.key"
chmod 644 "${key_dir}/ml_dsa_65.pub"
echo "Generated local ML-DSA-65 signing key pair in ${key_dir}"
