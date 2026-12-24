#!/usr/bin/env python3
"""Check that build source checksums and immutable image/action pins exist."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    lock = {}
    for line in (ROOT / "config/build-sources.env").read_text().splitlines():
        if not line.strip():
            continue
        key, value = line.split("=", 1)
        lock[key] = value
    dockerfile = (ROOT / "Dockerfile").read_text()
    for key in ("OPENSSL_VERSION", "OPENSSL_SHA256", "OPENRESTY_VERSION", "OPENRESTY_SHA256"):
        if not re.search(rf"^ARG {key}={re.escape(lock[key])}$", dockerfile, re.MULTILINE):
            fail(f"Dockerfile does not use locked {key}")
    for key in ("UBI_BUILDER", "UBI_RUNTIME"):
        if not re.search(rf"^ARG {key}=.+@sha256:[0-9a-f]{{64}}$", dockerfile, re.MULTILINE):
            fail(f"Dockerfile does not pin {key} by digest")

    for filename in ("Dockerfile", "login-app/Dockerfile", "qprotect-dashboard/Dockerfile"):
        for number, line in enumerate((ROOT / filename).read_text().splitlines(), 1):
            if line.lstrip().startswith("FROM ") and "${" not in line and "@sha256:" not in line:
                fail(f"{filename}:{number}: base image is not pinned by digest")

    dashboard_dockerfile = (ROOT / "qprotect-dashboard/Dockerfile").read_text()
    if not re.search(r"^ARG QPROTECT_PQC_IMAGE\s*$", dashboard_dockerfile, re.MULTILINE):
        fail("dashboard source image must be supplied as an immutable build argument")
    publish = (ROOT / ".github/workflows/container-publish.yml").read_text()
    if "qprotect-full-pqc@${pqc_digest}" not in publish:
        fail("dashboard build must consume the immutable full-PQC image digest")
    workflow_permissions = publish.split("jobs:", 1)[0]
    if re.search(r"(?m)^\s+packages:\s*write\s*$", workflow_permissions):
        fail("packages:write must not be granted at workflow scope")
    for job in ("qprotect", "login-app", "dashboard"):
        match = re.search(rf"(?ms)^  {job}:\s*\n(.*?)(?=^  [a-z][a-z0-9-]*:\s*$|\Z)", publish)
        if not match or "packages: write" not in match.group(1):
            fail(f"publish job {job} must have its own packages:write permission")

    for workflow in (ROOT / ".github/workflows/ci.yml", ROOT / ".github/workflows/container-publish.yml"):
        for number, line in enumerate(workflow.read_text().splitlines(), 1):
            if re.match(r"\s*-\s*uses:\s*", line) and not re.search(r"@[0-9a-f]{40}(?:\s|$)", line):
                fail(f"{workflow.relative_to(ROOT)}:{number}: action is not pinned to a commit")
        if "sha256sum /tmp/" in workflow.read_text():
            fail(f"{workflow.relative_to(ROOT)} computes checksums from untrusted downloads")
    print("build source, action, and base image pins are present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
