"""CRLF / HTTP response-header-injection detector (active).

Confirmation rule: each CRLF_PAYLOADS value carries an encoded CR/LF followed by
a ``bbcrlf: injected`` header. It is only a finding if the CRLF split actually
produced a *new response header* — i.e. the response headers contain ``bbcrlf``
with value ``injected``. A value merely reflected in the body is NOT reported.

Ported from v5.10 ``deep_crlf_param``.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    CRLF_PAYLOADS,
    candidate_params,
    raw_append,
)


def _injected_header(headers: dict) -> bool:
    h = {k.lower(): v for k, v in headers.items()}
    return h.get("bbcrlf", "").strip() == "injected"


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings
    for param in candidate_params(target, "redirect"):
        for payload in CRLF_PAYLOADS:
            probe = raw_append(target, param, payload)
            try:
                status, hdrs, _ = http_get(probe, follow=False, timeout=8)
            except Exception:
                continue
            if _injected_header(hdrs):
                findings.append(Finding(
                    severity="High",
                    title=f"CRLF / HTTP header injection in '{param}'",
                    target=probe,
                    confidence="confirmed",
                    detector="detect.crlf",
                    evidence=(f"Payload {payload!r} → HTTP {status}; the injected "
                              f"'bbcrlf: injected' appeared as a real response header "
                              f"(CRLF split confirmed). Can chain to Set-Cookie "
                              f"fixation, cache poisoning or reflected XSS."),
                    remediation="Strip/encode CR (%0d) and LF (%0a) from any value "
                                "placed into a response header or redirect Location.",
                    cwe="CWE-113",
                    tags=["crlf", "header-injection"],
                ))
                break   # one confirmed payload per param is enough
    return findings
