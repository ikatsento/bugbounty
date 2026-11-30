"""Security-header posture check."""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

REQUIRED_HEADERS = {
    "content-security-policy": ("Medium", "CSP missing — XSS risk increased", "CWE-693"),
    "x-content-type-options": ("Low", "MIME-type sniffing enabled", "CWE-693"),
    "x-frame-options": ("Medium", "Clickjacking possible", "CWE-1021"),
    "strict-transport-security": ("Medium", "HSTS missing — MITM risk", "CWE-319"),
    "referrer-policy": ("Low", "Referrer data may leak to third parties", "CWE-200"),
}


def _norm(hdrs: dict) -> dict:
    return {k.lower(): v for k, v in hdrs.items()}


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        _, hdrs, _ = http_get(target, timeout=8)
    except Exception:
        return findings
    h = _norm(hdrs)
    # Header posture is an ORIGIN-level policy — anchor findings to the origin so
    # they dedup to one per host instead of once per discovered path.
    p = urlsplit(target)
    target = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else target

    for hdr, (sev, impact, cwe) in REQUIRED_HEADERS.items():
        if not h.get(hdr):
            findings.append(Finding(
                severity=sev, title=f"Missing security header: {hdr}",
                target=target, confidence="firm", detector="detect.headers",
                evidence=f"Header '{hdr}' absent — {impact}",
                remediation=f"Set the '{hdr}' response header.",
                cwe=cwe, tags=["headers", "misconfig"]))

    csp = h.get("content-security-policy", "")
    if csp:
        directives: dict[str, list[str]] = {}
        for part in csp.split(";"):
            toks = part.strip().split()
            if toks:
                directives[toks[0].lower()] = toks[1:]
        script_vals = directives.get("script-src", directives.get("default-src", []))
        has_nonce = any("nonce-" in v for v in script_vals) or "'strict-dynamic'" in csp
        if "'unsafe-inline'" in script_vals and not has_nonce:
            findings.append(Finding(
                severity="Medium", title="CSP allows unsafe-inline scripts",
                target=target, confidence="firm", detector="detect.headers",
                evidence="'unsafe-inline' in script-src without a nonce/hash.",
                remediation="Use nonces or hashes instead of 'unsafe-inline'.",
                cwe="CWE-79", tags=["headers", "csp"]))

    server = h.get("server", "")
    if server and any(c.isdigit() for c in server):
        findings.append(Finding(
            severity="Low", title="Server version disclosed",
            target=target, confidence="confirmed", detector="detect.headers",
            evidence=f"Server: {server}",
            remediation="Strip version information from the Server header.",
            cwe="CWE-200", tags=["headers", "info-leak"]))
    return findings
