#!/usr/bin/env python3
"""Require Lua session authorization in every NGINX location that proxies."""

from pathlib import Path
import re
import sys


FILES = [
    *sorted(Path("config/nginx").glob("nginx.conf*")),
    Path("deploy/openshift/qprotect-full-pqc-nginx.conf"),
]
LOCATION = re.compile(r"^\s*location\b.*\{\s*$")


def check(path: Path) -> list[str]:
    lines = path.read_text().splitlines()
    errors = []
    index = 0
    while index < len(lines):
        if not LOCATION.match(lines[index]):
            index += 1
            continue
        start = index
        depth = 1
        index += 1
        block = []
        while index < len(lines) and depth:
            line = lines[index]
            # NGINX braces are standalone or terminate directives. Template
            # placeholders such as {{QPROTECT_UPSTREAM_HOST}} are ignored.
            stripped = re.sub(r"\{\{[^}]*\}\}", "", line)
            depth += stripped.count("{") - stripped.count("}")
            block.append(line)
            index += 1
        if any(re.search(r"\bproxy_pass\b", line) for line in block):
            if not any("access_by_lua_file" in line for line in block):
                errors.append(f"{path}:{start + 1}: proxy location has no access_by_lua_file")
    return errors


def main() -> int:
    errors = [error for path in FILES for error in check(path)]
    for path in FILES:
        source = path.read_text()
        if 'lua_shared_dict qprotect_verify_failures' not in source:
            errors.append(f"{path}: missing per-IP verifier failure counter")
        if 'lua_shared_dict qprotect_verify_inflight' not in source:
            errors.append(f"{path}: missing atomic per-IP verifier in-flight counter")
        if 'lua_shared_dict qprotect_auth_failure_logs' not in source:
            errors.append(f"{path}: auth failures are not rate-limited for logging")
        if 'set $qprotect_mldsa_result "";' not in source:
            errors.append(f"{path}: native verification result variable is not declared")
        if 'proxy_set_header Accept "application/json";' not in source:
            errors.append(f"{path}: internal JWKS proxy request must accept JSON")
        if 'log_by_lua_file /opt/openresty/nginx/lua/record_verify_failure.lua;' not in source:
            errors.append(f"{path}: native verification failures are not recorded")
    lua = Path("lua/verify_session.lua").read_text()
    if 'uri == "/stub_status"' in lua:
        errors.append("lua/verify_session.lua: stub_status must not bypass session authorization")
    if "unknown kid is rejected without a network refresh" not in lua:
        errors.append("lua/verify_session.lua: unknown JWKS kids must be rejected without a fetch")
    native = Path("nginx/modules/ngx_http_qprotect_mldsa_module/ngx_http_qprotect_mldsa_access_module.c").read_text()
    if 'r->internal && r->uri.len == sizeof("/_qprotect_jwks") - 1' not in native:
        errors.append("native verifier must permit the protected internal JWKS subrequest")
    failure_log = Path("lua/record_verify_failure.lua").read_text()
    if 'ngx_string("qprotect_mldsa_result")' not in native or '"invalid"' not in native:
        errors.append("native verifier result is not exposed to the failure counter")
    if 'ngx.var.qprotect_mldsa_result ~= "invalid"' not in failure_log:
        errors.append("native verification failures are not counted by client IP")
    if 'inflight:incr(client_key, 1, 0, inflight_ttl)' not in lua or 'return nil, "limited"' not in lua:
        errors.append("native verifier work must reserve a bounded per-IP slot before dispatch")
    if 'QPROTECT_SESSION_PUBLIC_ROUTES' not in lua or 'QPROTECT_SESSION_RATE_LIMIT_ROUTES' not in lua:
        errors.append("application public routes and request rate limits must be deployment-configurable")
    if 'QPROTECT_SESSION_ISSUER' not in lua or 'QPROTECT_SESSION_AUDIENCE' not in lua:
        errors.append("session issuer and audience must be deployment-configurable")
    if any(value in lua for value in ('"/api/login"', '"/api/logout"', '"qprotect-login-app"', '"qprotect-session-proxy"')):
        errors.append("Lua session policy must not contain LoginApp-specific endpoint or claim values")
    if 'inflight:incr(slot_key, -1)' not in failure_log:
        errors.append("native verifier in-flight reservations are not released")
    if 'logs:add("auth:" .. client_ip, true, log_window)' not in lua:
        errors.append("Lua authorization failures are not sampled into logs")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"checked Lua authorization in proxy locations across {len(FILES)} NGINX configs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
