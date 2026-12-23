import json
import os
import re
import ssl
import time
import secrets
import subprocess
import urllib.request
import urllib.error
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

GROUP_POLICIES = {
    "pqc-hybrid": "X25519MLKEM768:prime256v1:secp384r1",
    "pqc-only": "X25519MLKEM768",
    "classical": "prime256v1:secp384r1",
}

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
        try:
            with open(LOCAL_LOG, encoding="utf-8", errors="replace") as handle:
                all_lines = handle.read().splitlines()
                raw_lines = all_lines[-30:]
                for line in all_lines[-200:]:
                    curve = re.search(r"\bcurve=\"([^\"]*)\"", line)
                    protocol = re.search(r"\btls=\"([^\"]*)\"", line)
                    cipher = re.search(r"\bcipher=\"([^\"]*)\"", line)
                    sni = re.search(r"\bsni=\"([^\"]*)\"", line)
                    route = re.search(r"\broute=\"([^\"]*)\"", line)
                    upstream = re.search(r"\bupstream=\"([^\"]*)\"", line)
                    upstream_status = re.search(r"\bupstream_status=\"([^\"]*)\"", line)
                    request_time = re.search(r"\brequest_time=([^\s]+)", line)
                    upstream_time = re.search(r"\bupstream_time=([^\s]+)", line)
                    timestamp = re.search(r"\[(.*?)\]", line)
                    request = re.search(r'"([A-Z]+) ([^"]+) ', line)
                    if curve or protocol or cipher:
                        observations.append({
                            "pod": "local-docker",
                            "timestamp": timestamp.group(1) if timestamp else "unknown",
                            "protocol": protocol.group(1) if protocol else "unknown",
                            "cipher": cipher.group(1) if cipher else "unknown",
                            "curve": curve.group(1) if curve else "unknown",
                            "sni": sni.group(1) if sni else "unknown",
                            "route": route.group(1) if route else "unknown",
                            "upstream": upstream.group(1) if upstream else "unknown",
                            "upstream_status": upstream_status.group(1) if upstream_status else "unknown",
                            "request_time": request_time.group(1) if request_time else "unknown",
                            "upstream_time": upstream_time.group(1) if upstream_time else "unknown",
                            "request": (request.group(1) + " " + request.group(2)) if request else "HTTP request",
                        })
        except OSError:
            observations = [{
                "pod": "local-docker",
                "timestamp": "unknown",
                "protocol": "TLS1.3",
                "curve": "use a PQC-capable probe; log not yet available",
            }]
        return {
            "policy": LOCAL_POLICY,
            "curve": GROUP_POLICIES[LOCAL_POLICY],
            "observations": observations[-50:],
            "logLines": raw_lines,
        }
    config = get_config()
    nginx = config.get("data", {}).get("nginx.conf", "")
    match = re.search(r"\bssl_ecdh_curve\s+([^;]+);", nginx)
    deployment = k8s_request(f"/apis/apps/v1/namespaces/{NAMESPACE}/deployments/{DEPLOYMENT}")
    policy = deployment.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {}).get(
        "qprotect.example/curve-policy", "unknown"
    )
    return {"policy": policy, "curve": match.group(1).strip() if match else "unknown", "observations": observations()}

def observations():
    pods = k8s_request(
        f"/api/v1/namespaces/{NAMESPACE}/pods?"
        f"labelSelector=app%3D{DEPLOYMENT}"
    )
    observations = []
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
            for line in lines:
                curve = re.search(r"\bcurve=\"([^\"]*)\"", line)
                protocol = re.search(r"\btls=\"([^\"]*)\"", line)
                timestamp = re.search(r"\[(.*?)\]", line)
                if curve or protocol:
                    observations.append({
                        "pod": name,
                        "timestamp": timestamp.group(1) if timestamp else "unknown",
                        "protocol": protocol.group(1) if protocol else "unknown",
                        "curve": curve.group(1) if curve else "unknown",
                    })
        except Exception:
            continue
    return observations[-50:]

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
    job_name = f"qprotect-probe-{profile}-{secrets.token_hex(3)}"
    command = (
        "env OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf "
        "LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64 "
        "/opt/openssl-3.5.9/bin/openssl s_client -brief -msg "
        f"-connect {PROBE_SERVICE}:{8443 if False else '8443'} "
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
    def send_json(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/status":
            try:
                self.send_json(200, status())
            except Exception as error:
                self.send_json(500, {"error": str(error)})
            return
        page = "/" if self.path == "/" else self.path.lstrip("/")
        if page == "/":
            page = "index.html"
        elif page not in ("index.html", "control.html", "observation.html", "topology.html", "styles.css"):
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
        if self.path == "/api/probe":
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                self.send_json(200, run_probe(body.get("profile")))
            except (ValueError, RuntimeError, json.JSONDecodeError) as error:
                self.send_json(400, {"error": str(error)})
            return
        if self.path != "/api/control":
            self.send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            self.send_json(200, apply_policy(body.get("policy")))
        except (ValueError, RuntimeError, json.JSONDecodeError) as error:
            self.send_json(400, {"error": str(error)})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
