#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: $0 HOST:PORT classical|hybrid [CA_FILE]" >&2
}

endpoint="${1:-}"
mode="${2:-}"
ca_file="${3:-}"
if [[ -z "${endpoint}" || ( "${mode}" != "classical" && "${mode}" != "hybrid" ) ]]; then
  usage
  exit 2
fi

ca_args=()
[[ -z "${ca_file}" ]] || ca_args=(-CAfile "${ca_file}")

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

openssl s_client -brief -connect "${endpoint}" -servername "${endpoint%%:*}" \
  -tls1_3 "${ca_args[@]}" </dev/null >"${tmpdir}/tls13.out" 2>&1 ||
  { cat "${tmpdir}/tls13.out" >&2; exit 1; }

if [[ "${mode}" == "hybrid" ]]; then
  openssl s_client -brief -connect "${endpoint}" -servername "${endpoint%%:*}" \
    -tls1_3 -groups X25519MLKEM768 "${ca_args[@]}" \
    </dev/null >"${tmpdir}/hybrid.out" 2>&1 ||
    { cat "${tmpdir}/hybrid.out" >&2; exit 1; }
  grep -Eiq "Negotiated.*X25519MLKEM768|TLS.*group.*X25519MLKEM768" \
    "${tmpdir}/hybrid.out" ||
    { cat "${tmpdir}/hybrid.out" >&2; echo "X25519MLKEM768 was not negotiated" >&2; exit 1; }
fi

openssl s_client -connect "${endpoint}" -servername "${endpoint%%:*}" \
  -tls1_3 "${ca_args[@]}" </dev/null 2>/dev/null |
  awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' \
  >"${tmpdir}/peer.pem"

[[ -s "${tmpdir}/peer.pem" ]] || { echo "Could not extract peer certificate" >&2; exit 1; }
openssl x509 -in "${tmpdir}/peer.pem" -noout -text >"${tmpdir}/peer.txt"
grep -Eiq "Public Key Algorithm:.*id-ecPublicKey|ASN1 OID:.*secp384r1|NIST CURVE:.*P-384" \
  "${tmpdir}/peer.txt" ||
  { echo "Peer certificate is not identifiable as ECDSA P-384" >&2; exit 1; }

if openssl s_client -brief -connect "${endpoint}" -servername "${endpoint%%:*}" \
  -tls1_2 "${ca_args[@]}" </dev/null >"${tmpdir}/tls12.out" 2>&1; then
  echo "TLS 1.2 unexpectedly completed" >&2
  exit 1
fi

echo "${mode} endpoint verification passed"
