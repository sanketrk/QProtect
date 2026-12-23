import json
import os
import re
import ssl
import time
import secrets
import subprocess
import urllib.request
import urllib.error
import base64
import hmac
from datetime import datetime
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICEACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
NAMESPACE = os.environ.get("POD_NAMESPACE", "default")
DEPLOYMENT = os.environ.get("QPROTECT_DEPLOYMENT", "qprotect-full-pqc")
CONFIG_MAP = os.environ.get("QPROTECT_CONFIG_MAP", "qprotect-dashboard-config")
API = os.environ.get("KUBERNETES_SERVICE_HOST")
PORT = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS", "443")
LOCAL_MODE = os.environ.get("DASHBOARD_LOCAL_MODE", "0") == "1"
LOCAL_POLICY = "pqc-hybrid"
LOCAL_LOG = os.environ.get("QPROTECT_LOCAL_LOG", "/var/log/qprotect/access.log")
PROBE_IMAGE = os.environ.get("QPROTECT_PROBE_IMAGE", "registry.example.invalid/qprotect:CHANGE_ME")
PROBE_SERVICE = os.environ.get("QPROTECT_PROBE_SERVICE", "qprotect-full-pqc")
PROBE_PROFILES = {
    "classical": ("classical.example", "ECDSA P-384 / classical"),
    "mldsa44": ("mldsa44.example.internal", "ML-DSA-44"),
    "mldsa65": ("mldsa65.example.internal", "ML-DSA-65"),
}
DASHBOARD_USERNAME = os.environ.get("DASHBOARD_USERNAME", "")
DASHBOARD_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")

GROUP_POLICIES = {
    "pqc-hybrid": "X25519MLKEM768:prime256v1:secp384r1",
    "pqc-only": "X25519MLKEM768",
    "classical": "prime256v1:secp384r1",
}

def parse_access_line(line, pod):
    def value(pattern, default="unknown"):
        match = re.search(pattern, line)
        return match.group(1) if match else default

    timestamp = value(r"\[(.*?)\]")
    request = re.search(r'"([A-Z]+) ([^" ]+)(?: HTTP/[^" ]+)?"\s+(\d{3})', line)
    return {
        "pod": pod, "timestamp": timestamp,
        "request": f"{request.group(1)} {request.group(2)}" if request else "HTTP request",
        "status": request.group(3) if request else "unknown",
        "protocol": value(r'\btls="([^"]*)"'),
        "cipher": value(r'\bcipher="([^"]*)"'),
        "curve": value(r'\bcurve="([^"]*)"'),
        "sni": value(r'\bsni="([^"]*)"'),
        "route": value(r'\broute="([^"]*)"'),
        "upstream": value(r'\bupstream="([^"]*)"'),
        "upstream_status": value(r'\bupstream_status="([^"]*)"'),
        "request_time": value(r'\brequest_time=([^\s]+)'),
        "upstream_time": value(r'\bupstream_time=([^\s]+)'),
    }

def observation_time(observation):
    try:
        return datetime.strptime(observation["timestamp"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except (ValueError, KeyError):
        return 0

def raw_log_time(line):
    match = re.search(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]", line)
    if not match:
        return 0
    return observation_time({"timestamp": match.group(1)})

def kubernetes_context():
    if not API:
        raise RuntimeError("Kubernetes in-cluster environment variables are unavailable")
    with open(f"{SERVICEACCOUNT}/token", encoding="ascii") as handle:
        token = handle.read().strip()
    context = ssl.create_default_context(cafile=f"{SERVICEACCOUNT}/ca.crt")
    base = f"https://{API}:{PORT}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    return base, context, headers

def k8s_request(path, method="GET", body=None, content_type="application/json"):
    base, context, headers = kubernetes_context()
    request_headers = dict(headers)
    request_headers["Content-Type"] = content_type
    data = json.dumps(body).encode() if body is not None and not isinstance(body, bytes) else body
    request = urllib.request.Request(base + path, data=data, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(request, context=context, timeout=10) as response:
            payload = response.read()
            return json.loads(payload) if payload else {}
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace")
        raise RuntimeError(f"Kubernetes API {error.code}: {detail}")

def get_config():
    return k8s_request(f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIG_MAP}")

def status():
    if LOCAL_MODE:
        observations = []
        raw_lines = []
        errors = []
        try:
            with open(LOCAL_LOG, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()[-200:]
            raw_lines = [f"[local-docker] {line}" for line in lines[-30:]]
            raw_lines.sort(key=raw_log_time)
            observations = [parse_access_line(line, "local-docker") for line in lines
                            if re.search(r'\b(?:curve|tls|cipher)="', line)]
        except OSError as error:
            errors.append(f"local-docker: {error}")
        return {
            "policy": LOCAL_POLICY,
            "curve": GROUP_POLICIES[LOCAL_POLICY],
            "observations": sorted(observations, key=observation_time)[-50:],
            "logLines": raw_lines,
            "errors": errors,
        }
    config = get_config()
    nginx = config.get("data", {}).get("nginx.conf", "")
    match = re.search(r"\bssl_ecdh_curve\s+([^;]+);", nginx)
    deployment = k8s_request(f"/apis/apps/v1/namespaces/{NAMESPACE}/deployments/{DEPLOYMENT}")
    policy = deployment.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {}).get(
        "qprotect.example/curve-policy", "unknown"
    )
    records, raw_lines, errors = observations()
    return {"policy": policy, "curve": match.group(1).strip() if match else "unknown",
            "observations": records, "logLines": raw_lines, "errors": errors}

def observations():
    pods = k8s_request(
        f"/api/v1/namespaces/{NAMESPACE}/pods?"
        f"labelSelector=app%3D{DEPLOYMENT}"
    )
    records = []
    raw_lines = []
    errors = []
    for pod in pods.get("items", []):
        name = pod["metadata"]["name"]
        try:
            base, context, headers = kubernetes_context()
            request = urllib.request.Request(
                base + f"/api/v1/namespaces/{NAMESPACE}/pods/{name}/log?tailLines=200",
                headers=headers,
            )
            with urllib.request.urlopen(request, context=context, timeout=10) as response:
                lines = response.read().decode(errors="replace").splitlines()
            raw_lines.extend(f"[{name}] {line}" for line in lines[-30:])
            records.extend(parse_access_line(line, name) for line in lines
                           if re.search(r'\b(?:curve|tls|cipher)="', line))
        except Exception as error:
            errors.append(f"{name}: {error}")
    records.sort(key=observation_time)
    raw_lines.sort(key=raw_log_time)
    return records[-50:], raw_lines[-30:], errors

def apply_policy(policy):
    if policy not in GROUP_POLICIES:
        raise ValueError("Unsupported policy")
    global LOCAL_POLICY
    if LOCAL_MODE:
        LOCAL_POLICY = policy
        return status()
    config = get_config()
    nginx = config.get("data", {}).get("nginx.conf", "")
    nginx, count = re.subn(
        r"\bssl_ecdh_curve\s+[^;]+;",
        f"ssl_ecdh_curve {GROUP_POLICIES[policy]};",
        nginx,
        count=1,
    )
    if count != 1:
        raise RuntimeError("Nginx configuration does not contain ssl_ecdh_curve")
    config["data"]["nginx.conf"] = nginx
    k8s_request(
        f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIG_MAP}",
        "PUT",
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": config["metadata"], "data": config["data"]},
    )
    k8s_request(
        f"/apis/apps/v1/namespaces/{NAMESPACE}/deployments/{DEPLOYMENT}",
        "PATCH",
        {"spec": {"template": {"metadata": {"annotations": {"qprotect.example/curve-policy": policy}}}}},
        "application/strategic-merge-patch+json",
    )
    return status()

def run_probe(profile):
    if LOCAL_MODE:
        if profile not in PROBE_PROFILES:
            raise ValueError("Unsupported probe profile")
        sni, label = PROBE_PROFILES[profile]
        openssl = "/opt/openssl-3.5.9/bin/openssl"
        if not os.path.exists(openssl):
            return {
                "profile": profile,
                "label": label,
                "status": "unavailable",
                "summary": "The dashboard container is not yet configured with the PQC-capable OpenSSL probe.",
            }
        env = os.environ.copy()
        env.update({
            "OPENSSL_CONF": "/opt/openssl-3.5.9/ssl/openssl.cnf",
            "OPENSSL_MODULES": "/opt/openssl-3.5.9/lib64/ossl-modules",
            "LD_LIBRARY_PATH": "/opt/openssl-3.5.9/lib64",
        })
        command = [
            openssl, "s_client", "-brief", "-msg",
            "-connect", f"{os.environ.get('QPROTECT_PROBE_HOST', 'qprotect-full-pqc-login-proxy')}:8443",
            "-servername", sni, "-tls1_3", "-groups", "X25519MLKEM768",
        ]
        try:
            completed = subprocess.run(command, input="", text=True, capture_output=True, timeout=20, env=env)
            log = (completed.stdout + "\n" + completed.stderr).strip()
        except Exception as error:
            log = str(error)
        succeeded = "CONNECTION ESTABLISHED" in log and "Negotiated TLS1.3 group: X25519MLKEM768" in log
        signature = next((text for text in ("mldsa44", "mldsa65", "ecdsa_secp384r1_sha384")
                          if text.lower() in log.lower()), "not identified")
        return {
            "profile": profile,
            "label": label,
            "status": "success" if succeeded else "failed",
            "summary": "TLS 1.3 connection established with hybrid X25519MLKEM768 key exchange."
                      if succeeded else "The probe did not establish the expected connection.",
            "identity": signature,
            "log": "\n".join(
                line for line in log.splitlines()
                if any(marker in line for marker in (
                    "Handshake", "Certificate chain", "CONNECTION ESTABLISHED",
                    "Protocol version", "Ciphersuite", "Peer certificate",
                    "Signature type", "Negotiated TLS1.3 group",
                    "Verification error", "DONE"
                ))
            ) or log[-12000:],
        }
    if profile not in PROBE_PROFILES:
        raise ValueError("Unsupported probe profile")
    sni, label = PROBE_PROFILES[profile]
    if not re.fullmatch(r"[A-Za-z0-9.-]+", PROBE_SERVICE):
        raise RuntimeError("QPROTECT_PROBE_SERVICE must be a DNS service name")
    job_name = f"qprotect-probe-{profile}-{secrets.token_hex(3)}"
    command = (
        "env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf "
        "LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 "
        "/opt/openssl-3.5.9/bin/openssl s_client -brief -msg "
        f"-connect {PROBE_SERVICE}:8443 "
        f"-servername {sni} -tls1_3 -groups X25519MLKEM768 </dev/null"
    )
    job = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": job_name, "namespace": NAMESPACE},
        "spec": {
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 300,
            "template": {
                "metadata": {"labels": {"app": "qprotect-dashboard-probe", "qprotect-probe": profile}},
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{
                        "name": "probe",
                        "image": PROBE_IMAGE,
                        "command": ["sh", "-lc", command],
                    }],
                },
            },
        },
    }
    k8s_request(f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs", "POST", job)
    pod_name = None
    log = ""
    for _ in range(30):
        time.sleep(1)
        pods = k8s_request(
            f"/api/v1/namespaces/{NAMESPACE}/pods?"
            f"labelSelector=job-name%3D{job_name}"
        )
        if pods.get("items"):
            pod_name = pods["items"][0]["metadata"]["name"]
            phase = pods["items"][0].get("status", {}).get("phase")
            if phase in ("Succeeded", "Failed"):
                try:
                    base, context, headers = kubernetes_context()
                    request = urllib.request.Request(
                        base + f"/api/v1/namespaces/{NAMESPACE}/pods/{pod_name}/log",
                        headers=headers,
                    )
                    with urllib.request.urlopen(request, context=context, timeout=10) as response:
                        log = response.read().decode(errors="replace")
                except Exception as error:
                    log = f"Unable to read probe log: {error}"
                break
    succeeded = "CONNECTION ESTABLISHED" in log and "Negotiated TLS1.3 group: X25519MLKEM768" in log
    signature = next((text for text in ("mldsa44", "mldsa65", "ecdsa_secp384r1_sha384")
                      if text.lower() in log.lower()), "not identified")
    return {
        "profile": profile,
        "label": label,
        "status": "success" if succeeded else "failed",
        "summary": "TLS 1.3 connection established with hybrid X25519MLKEM768 key exchange."
                  if succeeded else "The probe did not establish the expected connection.",
        "identity": signature,
        "log": "\n".join(
            line for line in log.splitlines()
            if any(marker in line for marker in (
                "Handshake", "Certificate chain", "CONNECTION ESTABLISHED",
                "Protocol version", "Ciphersuite", "Peer certificate",
                "Signature type", "Negotiated TLS1.3 group",
                "Verification error", "DONE"
            ))
        ) or log[-12000:],
    }

class Handler(BaseHTTPRequestHandler):
    def authorized(self):
        if not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD:
            return False
        expected = "Basic " + base64.b64encode(
            f"{DASHBOARD_USERNAME}:{DASHBOARD_PASSWORD}".encode()
        ).decode()
        return hmac.compare_digest(self.headers.get("Authorization", ""), expected)

    def same_origin(self):
        origin = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        parsed = urlsplit(origin)
        return parsed.scheme in ("http", "https") and bool(host) and hmac.compare_digest(
            parsed.netloc.lower(), host.lower()
        )

    def read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("Invalid Content-Length") from error
        if length < 0 or length > 4096:
            raise ValueError("Request body is too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def require_auth(self):
        if self.authorized():
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="QProtect dashboard", charset="UTF-8"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def send_json(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.require_auth():
            return
        if self.path == "/api/status":
            try:
                self.send_json(200, status())
            except Exception as error:
                self.send_json(500, {"error": str(error)})
            return
        page = "/" if self.path == "/" else self.path.lstrip("/")
        if page == "/":
            page = "index.html"
        elif page not in ("index.html", "control.html", "observation.html", "topology.html", "how-it-works.html", "styles.css"):
            self.send_json(404, {"error": "not found"})
            return
        try:
            with open(f"/app/static/{page}", "rb") as handle:
                data = handle.read()
            self.send_response(200)
            content_type = "text/css; charset=utf-8" if page == "styles.css" else "text/html; charset=utf-8"
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except FileNotFoundError:
            self.send_json(404, {"error": "not found"})
        return

    def do_POST(self):
        if not self.require_auth():
            return
        if not self.same_origin():
            self.send_json(403, {"error": "same-origin request required"})
            return
        if self.path == "/api/probe":
            try:
                body = self.read_json_body()
                self.send_json(200, run_probe(body.get("profile")))
            except (ValueError, RuntimeError, json.JSONDecodeError) as error:
                self.send_json(400, {"error": str(error)})
            return
        if self.path != "/api/control":
            self.send_json(404, {"error": "not found"})
            return
        try:
            body = self.read_json_body()
            self.send_json(200, apply_policy(body.get("policy")))
        except (ValueError, RuntimeError, json.JSONDecodeError) as error:
            self.send_json(400, {"error": str(error)})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    if not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD:
        raise SystemExit("DASHBOARD_USERNAME and DASHBOARD_PASSWORD must be set")
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
