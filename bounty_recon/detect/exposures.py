"""Sensitive-path / file exposure probing with graded severity.

Grades each reachable path instead of calling everything High: benign public
files (robots.txt, security.txt) → Info; secrets/VCS/DB → Critical; metrics /
debug / config / admin → High. Only reachable, non-HTML, non-error responses
count — a 200 that returns the SPA index page is not an exposure.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get, threaded_map
from bounty_recon.core.models import Finding

SENSITIVE_PATHS = [
    "/.env", "/.env.local", "/.env.production", "/.env.backup",
    "/.git/HEAD", "/.git/config", "/.git/logs/HEAD",
    "/config.json", "/settings.json", "/app.config.js",
    "/backup.sql", "/dump.sql", "/db.sqlite", "/backup.zip",
    "/main.js.map", "/app.js.map", "/bundle.js.map",
    "/.well-known/security.txt", "/.well-known/openid-configuration",
    "/openapi.json", "/swagger.json", "/swagger-ui.html", "/api-docs", "/graphql",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/configprops",
    "/actuator/heapdump", "/actuator/mappings", "/actuator/beans",
    "/env", "/configprops", "/jolokia", "/heapdump",
    "/metrics", "/prometheus", "/debug/pprof", "/debug/vars",
    "/server-status", "/server-info", "/phpinfo.php",
    "/admin", "/phpmyadmin", "/adminer.php", "/wp-login.php",
    "/robots.txt", "/sitemap.xml", "/.DS_Store", "/.htaccess", "/.htpasswd",
]

BENIGN_PATHS = {
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/.well-known/openid-configuration",
}
_CRITICAL = (".env", ".git/", ".htpasswd", "backup", "dump.sql", ".sqlite",
             "db_backup", "id_rsa", "credentials", "/adminer", "/phpmyadmin",
             "heapdump", "phpinfo")
_HIGH = ("/metrics", "/actuator", "debug", "/env", "swagger", "openapi",
         "/.ds_store", "/config", "/.htaccess", "server-status", "/graphql",
         "pprof", "/jolokia")


def _grade(path: str) -> str:
    p = path.lower()
    if p in BENIGN_PATHS:
        return "Info"
    if any(m in p for m in _CRITICAL):
        return "Critical"
    if any(m in p for m in _HIGH):
        return "High"
    return "Medium"


def _looks_like_app_page(body: bytes, ctype: str) -> bool:
    """A 200 that is just the SPA/HTML index is not an exposure."""
    if "text/html" in ctype.lower():
        return True
    head = body[:512].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def run(target: str, result=None, paths: list[str] | None = None) -> list[Finding]:
    base = f"{urlsplit(target).scheme}://{urlsplit(target).netloc}"
    use = paths or SENSITIVE_PATHS

    def probe(path: str):
        url = base + path
        try:
            status, hdrs, body = http_get(url, follow=False, timeout=8)
        except Exception:
            return None
        if status not in (200, 206):
            return None
        ctype = {k.lower(): v for k, v in hdrs.items()}.get("content-type", "")
        if _looks_like_app_page(body, ctype):
            return None
        if not body:
            return None
        return (url, path, status, len(body), ctype)

    findings: list[Finding] = []
    for _, res in threaded_map(probe, use, label="exposure"):
        if not res:
            continue
        url, path, status, size, ctype = res
        # Benign public files (robots.txt, sitemap.xml, security.txt, openid
        # discovery) are MEANT to be reachable — reporting them is pure noise.
        if path in BENIGN_PATHS:
            continue
        sev = _grade(path)
        findings.append(Finding(
            severity=sev,
            title=f"Exposed sensitive path: {path}",
            target=url,
            confidence="confirmed" if sev in ("Critical", "High") else "firm",
            detector="detect.exposures",
            evidence=f"HTTP {status}, {size} bytes, content-type '{ctype or '?'}'",
            remediation="Restrict or remove this path from the public web root.",
            cwe="CWE-538",
            tags=["exposure", "misconfig"],
        ))
    return findings
