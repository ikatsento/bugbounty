"""Open-redirect detector (active).

Confirmation rule: a payload pointing at an external host is only a finding if
the server's response actually redirects there — the Location header (3xx) or a
meta/JS refresh resolves to the attacker-controlled host. A reflected-but-not-
followed value is NOT reported.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    OPEN_REDIRECT_PAYLOADS,
    candidate_params,
    set_param,
)

_EVIL_HOST = "evil.example.com"
_META_REFRESH = re.compile(
    r"""(?:url=|location(?:\.href)?\s*=\s*['"]?)\s*(https?:)?//?\\?/?evil\.example\.com""",
    re.I,
)


def _dest_host(loc: str) -> str:
    """The host a browser would actually navigate to for a Location value.

    Handles the real open-redirect bypass forms (protocol-relative ``//evil``,
    backslash ``/\\evil``, scheme-without-slashes ``https:evil``, userinfo
    ``@evil``, ``%2f`` path tricks) WITHOUT the substring false positive where
    the host only appears inside a query param (``/login?callbackUrl=...evil``).
    """
    v = (loc or "").strip().replace("\\", "/")
    # scheme with no "//" (https:evil.com) -> //evil.com
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:(?!//)(.*)$", v)
    if m:
        v = "//" + m.group(1).lstrip("/")
    if v.startswith("/"):                 # //evil, /\evil->//evil, \/\/evil->//evil
        v = re.sub(r"^/+", "//", v)
    if "//" not in v:
        v = "//" + v
    netloc = urlsplit(v).netloc.lower()
    netloc = netloc.split("@")[-1].split(":")[0]      # strip userinfo + port
    netloc = re.split(r"[/?#%]", netloc)[0]            # authority ends at these
    return netloc


def _redirects_to_evil(status: int, headers: dict, body: bytes) -> str | None:
    h = {k.lower(): v for k, v in headers.items()}
    loc = h.get("location", "")
    if loc and status in (301, 302, 303, 307, 308):
        host = _dest_host(loc)
        if host == _EVIL_HOST or host.endswith("." + _EVIL_HOST):
            return f"Location: {loc}"
    if status == 200 and body:
        text = body[:20000].decode("utf-8", "replace")
        if _META_REFRESH.search(text):
            return "meta/JS refresh to evil.example.com"
    return None


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings
    for param in candidate_params(target, "redirect"):
        for payload in OPEN_REDIRECT_PAYLOADS:
            probe = set_param(target, param, payload)
            try:
                status, hdrs, body = http_get(probe, follow=False, timeout=8)
            except Exception:
                continue
            evidence = _redirects_to_evil(status, hdrs, body)
            if evidence:
                findings.append(Finding(
                    severity="Medium",
                    title=f"Open redirect in '{param}'",
                    target=probe,
                    confidence="confirmed",
                    detector="detect.open_redirect",
                    evidence=f"Payload {payload!r} → HTTP {status}; {evidence}",
                    remediation="Allowlist redirect destinations; never redirect to a "
                                "user-supplied absolute URL or protocol-relative value.",
                    cwe="CWE-601",
                    tags=["open-redirect"],
                ))
                break   # one confirmed payload per param is enough
    return findings
