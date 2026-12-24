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
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"checked Lua authorization in proxy locations across {len(FILES)} NGINX configs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
