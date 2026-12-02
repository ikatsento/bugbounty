"""Deep JavaScript mining with BishopFox jsluice.

jsluice parses JS into an AST (not regex), so it recovers endpoints, request
shapes and secrets that the regex-based :mod:`bounty_recon.recon.jsintel` misses
— the key surface-expander on SPA/Next.js targets. Falls back silently when the
binary is absent; jsintel still runs.

Two modes per JS file:
* ``jsluice urls``    -> endpoints (fed back into the probe/active surface)
* ``jsluice secrets`` -> hardcoded API keys / tokens (reported as findings)
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from bounty_recon import scope as _scope
from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.orchestrate.tools import find_tool

_MAX_JS = 40
_MAX_BYTES = 3_000_000


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


# jsluice extracts every string literal that parses as a path — filter the noise
# (bare extensions, bundler internals, build-template fragments) from real routes.
_BARE_EXT = re.compile(r"^/\.[a-z0-9]+$")


def _useful_path(url: str) -> bool:
    path = urlsplit(url).path
    if not path or path == "/":
        return False
    if _BARE_EXT.match(path):                      # "/.css", "/.json"
        return False
    low = path.lower()
    if "node_modules" in low or "/dist/compiled/" in low:
        return False
    if path.startswith("/_") and not path.startswith("/_next/data"):
        return False                               # /_head /_index /_tree /_next/...
    return True


def _run(binary: str, mode: str, path: str, base: str, timeout: int) -> list[dict]:
    cmd = [binary, mode, path]
    if mode == "urls" and base:
        cmd += ["-R", base]
    out: list[dict] = []
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    except Exception:
        pass
    return out


def run_jsluice(js_urls: list[str], timeout: int = 60) -> tuple[list[str], list[Finding], dict]:
    """Mine the given JS URLs. Returns (endpoints, secret_findings, metadata)."""
    binary = find_tool("jsluice")
    meta = {"tool": "jsluice", "ran": False, "reason": "", "js_scanned": 0}
    if not binary:
        meta["reason"] = "jsluice not installed"
        return [], [], meta

    endpoints: set[str] = set()
    findings: list[Finding] = []
    scanned = 0
    for js in js_urls[:_MAX_JS]:
        if not _in_scope(js):
            continue
        try:
            st, _, body = http_get(js, timeout=12)
        except Exception:
            continue
        if st != 200 or not body:
            continue
        origin = f"{urlsplit(js).scheme}://{urlsplit(js).netloc}"
        with tempfile.NamedTemporaryFile("wb", suffix=".js", delete=True) as tf:
            tf.write(body[:_MAX_BYTES])
            tf.flush()
            scanned += 1
            for obj in _run(binary, "urls", tf.name, origin, timeout):
                u = obj.get("url") or ""
                if not u:
                    continue
                full = urljoin(js, u)
                if (urlsplit(full).scheme in ("http", "https") and _in_scope(full)
                        and _useful_path(full)):
                    endpoints.add(full)
            for obj in _run(binary, "secrets", tf.name, origin, timeout):
                kind = obj.get("kind") or obj.get("detector") or "secret"
                sev = (obj.get("severity") or "").lower()
                severity = "High" if sev in ("high", "critical") else "Medium"
                data = obj.get("data")
                snippet = json.dumps(data)[:160] if data is not None else ""
                findings.append(Finding(
                    severity=severity,
                    title=f"Hardcoded secret in JS ({kind})",
                    target=js,
                    confidence="firm",
                    detector="orchestrate.jsluice",
                    evidence=f"jsluice flagged a {kind} secret in {Path(js).name}: {snippet}",
                    remediation="Remove the secret from client-side JS; rotate it; "
                                "move it server-side.",
                    cwe="CWE-798",
                    tags=["secret", "js", "info-leak"],
                ))
    meta.update(ran=True, js_scanned=scanned, endpoints=len(endpoints),
                secrets=len(findings))
    return sorted(endpoints), findings, meta
