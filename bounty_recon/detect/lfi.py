"""Local file inclusion / path traversal detector (active).

Confirmation rule: a traversal / wrapper payload is only a finding when the
response actually proves a file read — ``lfi_confirmed`` matches /etc/passwd
content (``root:x:0:0:``), Windows win.ini sections, or a ``php://filter``
base64 blob that decodes to ``<?php``. A mere 200 status is NOT enough.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    LFI_PAYLOADS,
    candidate_params,
    lfi_confirmed,
    set_param,
)


def _is_php_source_disclosure(payload: str) -> bool:
    """True when the payload is a php://filter wrapper reading a .php source."""
    low = payload.lower()
    return "php://filter" in low and ".php" in low


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings
    for param in candidate_params(target, "lfi"):
        for payload in LFI_PAYLOADS:
            probe = set_param(target, param, payload)
            try:
                status, _hdrs, body = http_get(probe, timeout=8)
            except Exception:
                continue
            text = (body or b"").decode("utf-8", "replace")
            if not lfi_confirmed(text):
                continue
            php_src = _is_php_source_disclosure(payload)
            if php_src:
                severity = "Critical"
                proof = "php://filter returned a base64 blob decoding to PHP source (<?php)"
            elif "win.ini" in payload.lower():
                severity = "High"
                proof = "response contained Windows win.ini section markers"
            else:
                severity = "High"
                proof = "response contained /etc/passwd content (root:x:0:0:)"
            findings.append(Finding(
                severity=severity,
                title=f"Local file inclusion / path traversal in '{param}'",
                target=probe,
                confidence="confirmed",
                detector="detect.lfi",
                evidence=f"Payload {payload!r} → HTTP {status}; {proof}",
                remediation="Resolve to a canonical path and confirm it stays within an "
                            "allowed base dir; use basename() and reject wrappers "
                            "(php://, file://) and traversal sequences.",
                cwe="CWE-98",
                tags=["lfi", "path-traversal"],
            ))
            break   # one confirmed payload per param is enough
    return findings
