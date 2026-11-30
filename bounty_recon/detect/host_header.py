"""Host-header / X-Forwarded-Host injection detector (active).

The server is probed with a unique attacker host injected into one request-
routing header at a time (``Host``, ``X-Forwarded-Host``, ``X-Forwarded-Server``,
``X-Host``). We only emit a finding when the attacker host is reflected into a
*security-relevant* URL context — never on a bare plain-text echo:

* ``Location`` redirect header pointing at the attacker host → **confirmed**,
  **High** (cache-poisoning / redirect capable, i.e. reset-link poisoning → ATO).
* an absolute ``http(s)://<evil>…`` URL in the body (link / script / canonical /
  reset-link context) → **firm**, **Medium**.

A header value echoed as plain, non-URL text is not reported (reflection FP).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

_EVIL_HOST = "evil-bbhhi.example.com"

# Headers that frameworks / proxies commonly trust to rebuild the request host.
_INJECT_HEADERS = ("Host", "X-Forwarded-Host", "X-Forwarded-Server", "X-Host")

# Absolute http(s) URL whose host is the attacker host (or a sub-host of it).
_ABS_URL = re.compile(
    r"https?://(?:[^/\s\"'>]*\.)?evil-bbhhi\.example\.com(?:[:/][^\s\"'<>]*)?",
    re.I,
)


def _location_reflects(headers: dict) -> str | None:
    """Return evidence string if the Location header points at the evil host."""
    h = {k.lower(): v for k, v in headers.items()}
    loc = h.get("location", "")
    if not loc:
        return None
    netloc = urlsplit(loc if "//" in loc else "//" + loc.lstrip("/\\")).netloc.lower()
    # strip userinfo / port
    host = netloc.rsplit("@", 1)[-1].split(":", 1)[0]
    if host == _EVIL_HOST or host.endswith("." + _EVIL_HOST):
        return f"Location: {loc}"
    return None


def _body_reflects(body: bytes) -> str | None:
    """Return evidence string if the body carries an absolute URL at the evil host."""
    if not body:
        return None
    text = body[:50000].decode("utf-8", "replace")
    m = _ABS_URL.search(text)
    if m:
        return f"absolute URL in body: {m.group(0)}"
    return None


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    for hdr in _INJECT_HEADERS:
        try:
            status, headers, body = http_get(
                target, headers={hdr: _EVIL_HOST}, follow=False, timeout=8,
            )
        except Exception:
            continue

        loc_ev = _location_reflects(headers)
        if loc_ev:
            findings.append(Finding(
                severity="High",
                title=f"Host-header injection via '{hdr}' reaches Location redirect",
                target=target,
                confidence="confirmed",
                detector="detect.host_header",
                evidence=(f"Injected {hdr}: {_EVIL_HOST} → HTTP {status}; attacker host "
                          f"reflected into redirect — {loc_ev}"),
                description=("The server rebuilds an absolute redirect destination from an "
                             "attacker-controlled request header. This is redirect / web-cache-"
                             "poisoning capable and, on a password-reset flow, delivers the reset "
                             "link to an attacker host (account takeover)."),
                remediation=("Build absolute URLs and redirects from a server-side canonical base "
                             "URL; never trust Host / X-Forwarded-Host / X-Forwarded-Server / "
                             "X-Host. Validate the Host header against an allowlist."),
                cwe="CWE-644",
                tags=["host-header", "injection"],
            ))
            break   # Location reflection is the ceiling — stop at first confirmed.

        body_ev = _body_reflects(body)
        if body_ev:
            findings.append(Finding(
                severity="Medium",
                title=f"Host-header injection via '{hdr}' reflected in an absolute URL",
                target=target,
                confidence="firm",
                detector="detect.host_header",
                evidence=(f"Injected {hdr}: {_EVIL_HOST} → HTTP {status}; attacker host "
                          f"surfaced in an absolute URL in the response body — {body_ev}"),
                description=("The server embeds an absolute URL built from an attacker-controlled "
                             "request header into the response body (e.g. a link, script src, "
                             "canonical tag or password-reset link). An attacker who can influence "
                             "that header can point victims at a host they control."),
                remediation=("Build absolute URLs from a server-side canonical base URL; never "
                             "trust Host / X-Forwarded-Host / X-Forwarded-Server / X-Host."),
                cwe="CWE-644",
                tags=["host-header", "injection"],
            ))
            # one finding per header mechanism; keep probing the other headers.

    return findings
