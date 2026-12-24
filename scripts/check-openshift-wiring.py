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

if "- login-app.yaml" not in kustomization or "- openshift-full-pqc.yaml" not in kustomization:
    fail("full-PQC Kustomize base must include LoginApp and QProtect")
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
for path, text in (("full-PQC", full_pqc), ("LoginApp", login)):
    if re.search(r"secretName: qprotect-(?:classical|mldsa44|mldsa65|login-signing|login-tls)\n\s+defaultMode: 0644", text):
        fail(f"{path} mounts a private-key Secret world-readable")
    if "defaultMode: 0440" not in text:
        fail(f"{path} Secret volumes need restrictive file modes")
if "proxy_ssl_trusted_certificate /etc/nginx/certs/internal-ca/ca.crt;" not in proxy:
    fail("full-PQC NGINX upstream TLS trust configuration is missing")
for mount in ("/etc/nginx/certs/upstream-ca", "/etc/nginx/certs/internal-ca"):
    if mount not in compose:
        fail(f"hybrid compose is missing its {mount} CA mount")
print("full-PQC upstream wiring, CA mounts, secret modes, and token mounts are guarded")
