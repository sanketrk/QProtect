import json
import logging
import os
import re
import ssl
import time
import subprocess
import threading
import urllib.request
import urllib.error
import base64
import hmac
from collections import deque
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
PROBE_SERVICE = os.environ.get("QPROTECT_PROBE_SERVICE", "qprotect-full-pqc")
PROBE_PORT = os.environ.get("QPROTECT_PROBE_PORT", "443")
LOGGER = logging.getLogger("qprotect-dashboard")
DASHBOARD_TLS_CERT = os.environ.get("DASHBOARD_TLS_CERT_FILE", "")
DASHBOARD_TLS_KEY = os.environ.get("DASHBOARD_TLS_KEY_FILE", "")
PROBE_CA_FILE = os.environ.get("QPROTECT_PROBE_CA_FILE", "")
PROBE_LOCK = threading.Lock()
PROBE_TIMES = {}
PROBE_SLOTS = threading.BoundedSemaphore(3)
PROBE_PROFILES = {
    "classical": ("classical.example.invalid", "ECDSA P-384 / classical"),
    "mldsa44": ("mldsa44.example.internal", "ML-DSA-44"),
    "mldsa65": ("mldsa65.example.internal", "ML-DSA-65"),
}
DASHBOARD_USERNAME = os.environ.get("DASHBOARD_USERNAME", "")
DASHBOARD_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")
AUTH_LOCK = threading.Lock()
AUTH_FAILURES = {}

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
        "request": f"{request.group(1)} {urlsplit(request.group(2)).path}" if request else "HTTP request",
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
        LOGGER.error("Kubernetes API request failed with status %s", error.code)
        raise RuntimeError("Kubernetes API request failed") from error

def get_config():
    return k8s_request(f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIG_MAP}")

def status():
    if LOCAL_MODE:
        observations = []
        errors = []
        try:
            with open(LOCAL_LOG, encoding="utf-8", errors="replace") as handle:
                lines = list(deque(handle, maxlen=200))
            observations = [parse_access_line(line, "local-docker") for line in lines
                            if re.search(r'\b(?:curve|tls|cipher)="', line)]
        except OSError:
            LOGGER.exception("Local QProtect log read failed")
            errors.append("local-docker: log read failed")
        return {
            "policy": LOCAL_POLICY,
            "curve": GROUP_POLICIES[LOCAL_POLICY],
            "controlAvailable": True,
            "observations": sorted(observations, key=observation_time)[-50:],
            "errors": errors,
        }
    config = get_config()
    nginx = config.get("data", {}).get("nginx.conf", "")
    match = re.search(r"\bssl_ecdh_curve\s+([^;]+);", nginx)
    deployment = k8s_request(f"/apis/apps/v1/namespaces/{NAMESPACE}/deployments/{DEPLOYMENT}")
    policy = deployment.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {}).get(
        "qprotect.example/curve-policy", "unknown"
    )
    records, errors = observations()
    return {"policy": policy, "curve": match.group(1).strip() if match else "unknown",
            "controlAvailable": False,
            "observations": records, "errors": errors}

def observations():
    pods = k8s_request(
        f"/api/v1/namespaces/{NAMESPACE}/pods?"
        f"labelSelector=app%3D{DEPLOYMENT}&limit=20"
    )
    records = []
    errors = []
    for pod in pods.get("items", [])[:20]:
        name = pod["metadata"]["name"]
        try:
            base, context, headers = kubernetes_context()
            request = urllib.request.Request(
                base + f"/api/v1/namespaces/{NAMESPACE}/pods/{name}/log?tailLines=200",
                headers=headers,
            )
            with urllib.request.urlopen(request, context=context, timeout=10) as response:
                lines = response.read(262144).decode(errors="replace").splitlines()
            records.extend(parse_access_line(line, name) for line in lines
                           if re.search(r'\b(?:curve|tls|cipher)="', line))
        except Exception:
            LOGGER.exception("Could not read QProtect pod log")
            errors.append(f"{name}: log read failed")
    records.sort(key=observation_time)
    return records[-50:], errors

def apply_policy(policy):
    if policy not in GROUP_POLICIES:
        raise ValueError("Unsupported policy")
    global LOCAL_POLICY
    if LOCAL_MODE:
        LOCAL_POLICY = policy
        return status()
    raise PermissionError("OpenShift policy changes must be applied through the deployment workflow")

class ProbeRateLimited(Exception):
    pass


def run_probe(profile, client_ip):
    if profile not in PROBE_PROFILES:
        raise ValueError("Unsupported probe profile")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", PROBE_SERVICE):
        raise RuntimeError("QPROTECT_PROBE_SERVICE must be a DNS service name")
    try:
        port = int(PROBE_PORT)
    except ValueError as error:
        raise RuntimeError("QPROTECT_PROBE_PORT must be a valid TCP port") from error
    if not 1 <= port <= 65535:
        raise RuntimeError("QPROTECT_PROBE_PORT must be a valid TCP port")
    sni, label = PROBE_PROFILES[profile]
    now = time.monotonic()
    with PROBE_LOCK:
        is_new_client = client_ip not in PROBE_TIMES
        previous = PROBE_TIMES.get(client_ip, 0)
        if now - previous < 15:
            raise ProbeRateLimited()
        if len(PROBE_TIMES) >= 1024:
            for address, timestamp in list(PROBE_TIMES.items()):
                if now - timestamp > 60:
                    PROBE_TIMES.pop(address, None)
        if is_new_client and len(PROBE_TIMES) >= 1024:
            raise ProbeRateLimited()
        PROBE_TIMES[client_ip] = now
    if not PROBE_SLOTS.acquire(blocking=False):
        raise ProbeRateLimited()
    openssl = "/opt/openssl-3.5.9/bin/openssl"
    if not os.path.exists(openssl):
        PROBE_SLOTS.release()
        return {"profile": profile, "label": label, "status": "unavailable",
                "summary": "The dashboard image does not contain the PQC-capable OpenSSL probe."}
    env = os.environ.copy()
    env.update({
        "OPENSSL_CONF": "/opt/openssl-3.5.9/ssl/openssl.cnf",
        "OPENSSL_MODULES": "/opt/openssl-3.5.9/lib64/ossl-modules",
        "LD_LIBRARY_PATH": "/opt/openssl-3.5.9/lib64",
    })
    command = [
        openssl, "s_client", "-brief", "-msg", "-connect", f"{PROBE_SERVICE}:{port}",
        "-servername", sni, "-tls1_3", "-groups", "X25519MLKEM768",
        "-verify_return_error", "-verify", "5", "-verify_hostname", sni,
        "-CAfile", PROBE_CA_FILE,
    ]
    return_code = -1
    try:
        if not PROBE_CA_FILE or not os.path.isfile(PROBE_CA_FILE):
            raise RuntimeError("TLS probe trust bundle is unavailable")
        completed = subprocess.run(command, input="", text=True, capture_output=True,
                                   timeout=20, env={
                                       "PATH": "/opt/openssl-3.5.9/bin:/usr/bin:/bin",
                                       "OPENSSL_CONF": env["OPENSSL_CONF"],
                                       "OPENSSL_MODULES": env["OPENSSL_MODULES"],
                                       "LD_LIBRARY_PATH": env["LD_LIBRARY_PATH"],
                                   })
        return_code = completed.returncode
        log = (completed.stdout + "\n" + completed.stderr).strip()
    except Exception as error:
        LOGGER.exception("TLS probe failed")
        log = type(error).__name__
    finally:
        PROBE_SLOTS.release()
    succeeded = (return_code == 0 and "Verification: OK" in log
                 and "CONNECTION ESTABLISHED" in log
                 and "Negotiated TLS1.3 group: X25519MLKEM768" in log)
    signature = next((text for text in ("mldsa44", "mldsa65", "ecdsa_secp384r1_sha384")
                      if text.lower() in log.lower()), "not identified")
    lines = [line for line in log.splitlines()
             if any(marker in line for marker in (
                 "Handshake", "Certificate chain", "CONNECTION ESTABLISHED",
                 "Protocol version", "Ciphersuite", "Peer certificate", "Signature type",
                 "Negotiated TLS1.3 group", "Verification", "DONE"))]
    return {
        "profile": profile,
        "label": label,
        "status": "success" if succeeded else "failed",
        "summary": "TLS 1.3 connection established with hybrid X25519MLKEM768 key exchange."
                  if succeeded else "The probe did not establish the expected connection.",
        "identity": signature,
        "log": "\n".join(lines)[:12000],
    }

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        self.request.do_handshake()
        super().setup()
        self.request.settimeout(10)

    def end_headers(self):
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def authorized(self):
        if LOCAL_MODE:
            return True
        if not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD:
            return False
        authorization = self.headers.get("Authorization", "")
        if not authorization:
            return False
        expected = "Basic " + base64.b64encode(
            f"{DASHBOARD_USERNAME}:{DASHBOARD_PASSWORD}".encode()
        ).decode()
        matched = hmac.compare_digest(authorization, expected)
        client_ip = self.client_address[0]
        now = time.monotonic()
        if matched:
            with AUTH_LOCK:
                AUTH_FAILURES.pop(client_ip, None)
            return True
        with AUTH_LOCK:
            failures, started = AUTH_FAILURES.get(client_ip, (0, now))
            if now - started >= 60:
                failures, started = 0, now
            if failures >= 10:
                return False
            if len(AUTH_FAILURES) >= 1024 and client_ip not in AUTH_FAILURES:
                AUTH_FAILURES.clear()
            failures += 1
            AUTH_FAILURES[client_ip] = (failures, started)
            if failures in (1, 10):
                LOGGER.warning("Dashboard authentication failed client=%s failures=%d", client_ip, failures)
            return False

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
        payload = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(payload, dict):
            raise ValueError("JSON request body must be an object")
        return payload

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
        if code == 429:
            self.send_header("Retry-After", "15")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.require_auth():
            return
        path = urlsplit(self.path).path
        if path == "/api/status":
            try:
                self.send_json(200, status())
            except Exception:
                LOGGER.exception("Dashboard status request failed")
                self.send_json(503, {"error": "dashboard status is unavailable"})
            return
        page = "/" if path == "/" else path.lstrip("/")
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
        path = urlsplit(self.path).path
        if path == "/api/probe":
            try:
                body = self.read_json_body()
                self.send_json(200, run_probe(body.get("profile"), self.client_address[0]))
            except ProbeRateLimited:
                self.send_json(429, {"error": "probe rate limit reached"})
            except ValueError:
                self.send_json(400, {"error": "invalid probe request"})
            except Exception:
                LOGGER.exception("Dashboard probe request failed")
                self.send_json(503, {"error": "probe is unavailable"})
            return
        if path != "/api/control":
            self.send_json(404, {"error": "not found"})
            return
        try:
            body = self.read_json_body()
            self.send_json(200, apply_policy(body.get("policy")))
        except PermissionError:
            self.send_json(403, {"error": "policy changes are managed by the deployment workflow"})
        except ValueError:
            self.send_json(400, {"error": "invalid control request"})
        except Exception:
            LOGGER.exception("Dashboard policy update failed")
            self.send_json(503, {"error": "policy update is unavailable"})

    def log_message(self, format, *args):
        return


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 64

    def __init__(self, address, handler, max_workers=32):
        self.worker_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.worker_slots.release()

if __name__ == "__main__":
    if not LOCAL_MODE and (not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD):
        raise SystemExit("DASHBOARD_USERNAME and DASHBOARD_PASSWORD must be set")
    if not DASHBOARD_TLS_CERT or not DASHBOARD_TLS_KEY:
        raise SystemExit("DASHBOARD_TLS_CERT_FILE and DASHBOARD_TLS_KEY_FILE must be set")
    if not PROBE_CA_FILE or not os.path.isfile(PROBE_CA_FILE):
        raise SystemExit("QPROTECT_PROBE_CA_FILE must point to the probe trust bundle")
    server = BoundedThreadingHTTPServer(("0.0.0.0", 8443), Handler)
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.load_cert_chain(DASHBOARD_TLS_CERT, DASHBOARD_TLS_KEY)
    server.socket = tls_context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
    server.serve_forever()
