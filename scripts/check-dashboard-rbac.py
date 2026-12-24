#!/usr/bin/env python3
"""Keep the OpenShift dashboard Role read-only and namespace-scoped."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
manifest = (ROOT / "deploy/openshift/qprotect-dashboard.yaml").read_text()
kustomization = (ROOT / "deploy/openshift/kustomization.yaml").read_text()

if not re.search(r"(?m)^namespace:\s*qprotect\s*$", kustomization):
    sys.exit("OpenShift dashboard resources must use the dedicated qprotect namespace")

role = re.search(r"(?ms)^kind: Role\s*\n(.*?)(?=^---\s*$)", manifest)
if not role:
    sys.exit("dashboard Role is missing")
body = role.group(1)
if re.search(r"(?m)^\s*verbs:\s*\[[^\]]*\b(?:create|update|patch|delete|impersonate)\b", body):
    sys.exit("dashboard Role must not mutate Kubernetes resources")
if not re.search(r'resourceNames:\s*\["qprotect-dashboard-config"\]', body):
    sys.exit("dashboard ConfigMap access must be resource-name scoped")
if not re.search(r'resourceNames:\s*\["qprotect-full-pqc"\]', body):
    sys.exit("dashboard Deployment access must be resource-name scoped")
if re.search(r'resources:\s*\[[^\]]*"jobs"', body):
    sys.exit("dashboard must not create probe Jobs")
print("dashboard RBAC is read-only and bound to the dedicated namespace")
