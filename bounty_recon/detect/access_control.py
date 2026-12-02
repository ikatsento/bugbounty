"""Access-control (401/403) bypass detector (active).

Ported from the legacy ``detect_access_control_bypass`` / ``path_bypass_variants``
helpers. Given a URL that currently returns an access-denied status (401/403),
this tries a capped set of path-normalisation mutations and trusted-proxy header
spoofs that often slip past an edge/WAF path ACL.

Confirmation rule (avoid false positives):
  * First GET the target. Proceed ONLY if the baseline is access-denied
    (401/403, or a 200 whose body is really a forbidden/login/challenge page).
  * A variant is a finding ONLY if it returns 200 with a response that is
    materially different from the denied baseline: non-empty real content, not
    another denial page, not identical to the baseline body. Redirects and tiny
    stubs do not count.
Only the first confirmed bypass is reported.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

# Body markers that mean a response (even a 200) is really an access-denied /
# login / WAF-challenge page rather than the protected content.
_ACCESS_DENIED_MARKERS = (
    "403 forbidden", "401 unauthorized", "access denied", "not authorized",
    "forbidden", "attention required", "you have been blocked", "request blocked",
    "error 403", "error 401", "permission denied", "sign in", "log in to continue",
    "request rejected", "requested url was rejected", "consult with your administrator",
    "support id", "web application firewall", "incident id",
    "your request has been blocked", "blocked by", "unauthorized access",
    "not acceptable",
)

# Trusted-proxy header spoofs that frequently bypass IP/host-based ACLs on an
# origin that blindly trusts a fronting proxy. Capped and deduplicated.
_HEADER_BYPASS_SETS = [
    {"X-Original-URL": None},                     # None -> filled with the path
    {"X-Rewrite-URL": None},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"},
    {"X-Forwarded-Host": "localhost"},
    {"X-Client-IP": "127.0.0.1"},
    {"X-Forwarded-For": "localhost"},
]


def looks_like_access_denied(body_text: str) -> bool:
    """True if a body (even one served with HTTP 200) is really a
    forbidden / login / WAF-challenge page."""
    t = (body_text or "")[:2000].lower()
    return any(m in t for m in _ACCESS_DENIED_MARKERS)


def _path_bypass_variants(path: str) -> list[str]:
    """Path-normalisation mutations used to bypass edge/WAF path ACLs.

    Deduplicated, order-preserving. Trimmed to the highest-signal set from the
    legacy ``path_bypass_variants`` (kept small to cap total requests).
    """
    p = path if path.startswith("/") else "/" + path
    seg = p.lstrip("/")
    variants = [
        "/" + seg + "/",            # trailing slash
        "/." + seg,                 # leading /.
        "//" + seg,                 # double leading slash
        "/%2e" + seg,               # encoded dot prefix
        "/%2e/" + seg,
        "/" + seg + "/.",           # trailing /.
        "/" + seg + "/..;/",        # path-param ..;/
        "/..;/" + seg,
        "/" + (seg.upper() if seg else ""),   # case change
        "/" + seg + "%2f",          # encoded trailing slash
    ]
    seen: set[str] = set()
    out: list[str] = []
    for v in variants:
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _similar(a: bytes, b: bytes) -> bool:
    """True if two bodies are the same or near-identical in size (same template)."""
    if not a or not b:
        return False
    if a == b:
        return True
    la, lb = len(a), len(b)
    return abs(la - lb) <= max(64, int(0.03 * max(la, lb)))


def _is_bypass(status: int, body: bytes, base_body: bytes,
               catch_all: bytes | None = None) -> bool:
    """A 200 counts as a real bypass only if it is distinct, non-error content —
    and NOT the site's generic homepage/catch-all (the edge/SPA false positive:
    a CDN that serves its 200 app-shell for every path)."""
    if status != 200:
        return False
    if not body or len(body) <= 150:            # tiny stub / empty = not real access
        return False
    if base_body is not None and body == base_body:   # identical to denied page
        return False
    if catch_all is not None and _similar(body, catch_all):   # SPA/edge app-shell
        return False
    if looks_like_access_denied(body.decode("utf-8", "replace")):
        return False
    return True


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []

    # 1) Baseline: only proceed if the target is currently access-denied.
    try:
        base_status, _, base_body = http_get(target, follow=False, timeout=8, no_auth=True)
    except Exception:
        return findings

    denied = base_status in (401, 403)
    if not denied and base_status == 200 and base_body:
        denied = looks_like_access_denied(base_body.decode("utf-8", "replace"))
    if not denied:
        return findings                          # nothing to bypass

    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path or "/"

    # Learn the site's generic homepage/catch-all body so an edge/SPA that serves
    # a 200 app-shell for every path can't masquerade as a bypass.
    catch_all = None
    try:
        cs, _, cb = http_get(origin + "/", follow=True, timeout=8, no_auth=True)
        if cs == 200:
            catch_all = cb
    except Exception:
        catch_all = None

    # 2) Path-normalisation variants.
    for vp in _path_bypass_variants(path):
        variant_url = origin + vp
        try:
            status, _, body = http_get(variant_url, follow=False, timeout=8, no_auth=True)
        except Exception:
            continue
        if _is_bypass(status, body, base_body, catch_all):
            findings.append(Finding(
                severity="High",
                title="Access-control bypass via path normalisation",
                target=variant_url,
                confidence="confirmed",
                detector="detect.access_control",
                evidence=(f"{base_status} -> 200 via path {vp} "
                          f"({len(body)} bytes of distinct content)"),
                remediation="Normalise the path BEFORE the ACL check so the edge and "
                            "origin parsers agree; do not rely on string-prefix matching.",
                cwe="CWE-284",
                tags=["access-control", "403-bypass"],
            ))
            return findings                      # first confirmed bypass is enough

    # 3) Trusted-proxy header spoofs.
    for hdr_set in _HEADER_BYPASS_SETS:
        hdrs = {k: (path if v is None else v) for k, v in hdr_set.items()}
        try:
            status, _, body = http_get(target, headers=hdrs, follow=False, timeout=8, no_auth=True)
        except Exception:
            continue
        if _is_bypass(status, body, base_body, catch_all):
            label = ", ".join(f"{k}: {v}" for k, v in hdrs.items())
            findings.append(Finding(
                severity="High",
                title="Access-control bypass via trusted-proxy header spoof",
                target=target,
                confidence="confirmed",
                detector="detect.access_control",
                evidence=(f"{base_status} -> 200 via header {label} "
                          f"({len(body)} bytes of distinct content)"),
                remediation="Never trust client-supplied X-Forwarded-*/X-Original-URL/"
                            "X-Rewrite-URL/X-Custom-IP-Authorization headers; strip them "
                            "at the edge before the ACL check.",
                cwe="CWE-284",
                tags=["access-control", "403-bypass"],
            ))
            return findings                      # first confirmed bypass is enough

    return findings
