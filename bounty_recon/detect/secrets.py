"""Secret extraction from page HTML and same-host JavaScript bundles.

Findings are always MASKED — no live credential is written to a report. Only
same-host / in-scope JS is fetched (http_get enforces scope), so this never
reaches out to a CDN or third-party origin outside the program.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.core.patterns import (
    ENTROPY_GATED,
    ENTROPY_THRESHOLD,
    JS_SECRET_PATTERNS,
    SECRET_SEVERITY,
    is_valid_secret_url,
    mask_secret,
    shannon_entropy,
)

_COMPILED = {name: re.compile(pat) for name, pat in JS_SECRET_PATTERNS.items()}
_SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_MAX_JS = 25          # cap JS files scanned per host
_MAX_BYTES = 3_000_000


def _longest(match) -> str:
    if isinstance(match, tuple):
        return max(match, key=len) if match else ""
    return match or ""


def scan_text(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for name, rx in _COMPILED.items():
        for m in rx.finditer(text):
            token = _longest(m.groups()) if m.groups() else m.group(0)
            token = token.strip()
            if not token:
                continue
            if name == "Password in URL" and not is_valid_secret_url(token):
                continue
            if name in ENTROPY_GATED and shannon_entropy(token) < ENTROPY_THRESHOLD:
                continue
            key = f"{name}:{token}"
            if key in seen:
                continue
            seen.add(key)
            sev = SECRET_SEVERITY.get(name, "Medium")
            conf = "firm" if name in ENTROPY_GATED else "confirmed"
            findings.append(Finding(
                severity=sev,
                title=f"Exposed secret: {name}",
                target=source,
                confidence=conf,
                detector="detect.secrets",
                evidence=f"{name} = {mask_secret(token)} (in {source})",
                remediation="Rotate the credential immediately and remove it from "
                            "client-delivered code; load secrets server-side.",
                cwe="CWE-798",
                tags=["secret", "info-leak"],
            ))
    return findings


def _collect_js_urls(base_url: str, html: str) -> list[str]:
    own = urlsplit(base_url).netloc.lower()
    urls: list[str] = []
    for src in _SCRIPT_SRC.findall(html):
        full = urljoin(base_url, src)
        if urlsplit(full).netloc.lower() == own:   # same host only
            urls.append(full)
    return urls[:_MAX_JS]


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        _, _, body = http_get(target, timeout=10)
    except Exception:
        return findings
    html = body[:_MAX_BYTES].decode("utf-8", "replace")
    findings += scan_text(html, target)

    for js_url in _collect_js_urls(target, html):
        try:
            _, _, jb = http_get(js_url, timeout=10)
        except Exception:
            continue
        findings += scan_text(jb[:_MAX_BYTES].decode("utf-8", "replace"), js_url)
    return findings
