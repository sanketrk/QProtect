#!/usr/bin/env python3
"""Guard the full-PQC upstream, secret permissions, and service-account wiring."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


kustomization = (ROOT / "deploy/openshift/kustomization.yaml").read_text()
full_pqc = (ROOT / "deploy/openshift/openshift-full-pqc.yaml").read_text()
login = (ROOT / "deploy/openshift/login-app.yaml").read_text()
proxy = (ROOT / "deploy/openshift/qprotect-full-pqc-nginx.conf").read_text()
compose = (ROOT / "deploy/compose/docker-compose.hybrid.yml").read_text()
bootstrap = (ROOT / "scripts/prebuilt-hybrid-bootstrap.sh").read_text()

if any(item not in kustomization for item in (
    "- login-app.yaml", "- network-policies.yaml", "- openshift-full-pqc.yaml"
)):
    fail("full-PQC Kustomize base must include LoginApp, network policy, and QProtect")
if not re.search(r"name: QPROTECT_UPSTREAM_HOST\s+value: login-app", full_pqc):
    fail("full-PQC NGINX upstream must target the LoginApp Service")
if not re.search(r"name: QPROTECT_UPSTREAM_PORT\s+value: \"8443\"", full_pqc):
    fail("full-PQC NGINX upstream must use LoginApp HTTPS")
if not re.search(
    r"kind: Service\s+metadata:\s+name: login-app\s+spec:.*?name: https\s+port: 8443\s+targetPort: https",
    login,
    re.DOTALL,
):
    fail("LoginApp HTTPS Service is missing")
if "automountServiceAccountToken: false" not in full_pqc:
    fail("internet-facing full-PQC NGINX must not mount a ServiceAccount token")
if "automountServiceAccountToken: false" not in login:
    fail("LoginApp must not mount a ServiceAccount token")
network_policies = (ROOT / "deploy/openshift/network-policies.yaml").read_text()
if "policy-group.network.openshift.io/ingress" not in network_policies:
    fail("NetworkPolicy must allow traffic from the OpenShift ingress namespace")
if "app: qprotect-full-pqc" not in network_policies or "app: login-app" not in network_policies:
    fail("NetworkPolicy must restrict direct LoginApp access to QProtect")
for path, text in (("full-PQC", full_pqc), ("LoginApp", login)):
    if re.search(r"secretName: qprotect-(?:classical|mldsa44|mldsa65|login-signing|login-tls)\n\s+defaultMode: 0644", text):
        fail(f"{path} mounts a private-key Secret world-readable")
    if "defaultMode: 0440" not in text:
        fail(f"{path} Secret volumes need restrictive file modes")
if "proxy_ssl_trusted_certificate /etc/nginx/certs/internal-ca/ca.crt;" not in proxy:
    fail("full-PQC NGINX upstream TLS trust configuration is missing")
if not re.search(r"ssl_ecdh_curve\s+X25519MLKEM768\s*;", proxy):
    fail("full-PQC listener must offer only the post-quantum hybrid key exchange")
if re.search(r"ssl_ecdh_curve\s+[^;]*(?:prime256v1|secp384r1)", proxy):
    fail("full-PQC listener must not include classical fallback groups")
for mount in ("/etc/nginx/certs/upstream-ca", "/etc/nginx/certs/internal-ca"):
    if mount not in compose:
        fail(f"hybrid compose is missing its {mount} CA mount")
if 'cp "${cert_dir}/tls.crt" "${ca_dir}/ca.crt"' not in bootstrap:
    fail("hybrid bootstrap must supply the internal-ca.crt filename expected by NGINX")
if "DNS:qprotect-upstream" not in bootstrap:
    fail("hybrid upstream certificate SAN must match qprotect-upstream")
dashboard = (ROOT / "qprotect-dashboard/dashboard.py").read_text()
if 'self.headers.get("Authorization", "")' not in dashboard or 'if not authorization:' not in dashboard:
    fail("missing dashboard credentials must not count as failed password attempts")
if 'if matched:' not in dashboard or "self.request.settimeout(10)" not in dashboard:
    fail("dashboard authentication recovery and socket timeout are required")
if "logLines" in dashboard:
    fail("dashboard API must not return raw pod log lines")
print("full-PQC upstream wiring, CA mounts, secret modes, and token mounts are guarded")
