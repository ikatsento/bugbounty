"""Unauthenticated API-exposure detector (passive GET probe).

On a modern SPA (Next.js/React) there are no HTML forms and no ``?param=`` URLs
— the whole attack surface is the JSON API that the JS calls. ``recon.jsintel``
pulls those ``/api/*`` routes out of the bundles; this detector then asks the
one question that matters for broken-access-control / data-exposure:

    does the endpoint hand back JSON **without any credentials**?

We send a plain unauthenticated GET (no cookies, no auth header — the shared
client is scope-gated). A finding requires a genuine API/JSON response, never
the SPA's 200 HTML app-shell that a catch-all route serves for every path:

* **sensitive path + 200 JSON**  -> High (firm): e.g. /api/settings/credentials,
  /api/memory, /api/storage, /api/account — reachable with no session.
* **other path + 200 JSON**      -> Medium (tentative): public-looking config may
  still leak data; flagged for manual review, not as a confirmed leak.
* **5xx + framework stack trace** -> Low: verbose-error information disclosure.

Confidence is deliberately capped at ``firm`` — the tool proves the endpoint
answers unauthenticated, but a human must confirm the body is actually
sensitive and not intentionally public.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

# Path tokens that make an unauthenticated 200+JSON response high-impact.
_SENSITIVE = (
    "credential", "secret", "token", "apikey", "api-key", "password", "memory",
    "storage", "setting", "admin", "account", "billing", "payment", "invoice",
    "auth", "session", "private", "internal", "export", "backup", "user",
    "profile", "ssn", "card", "bank", "wallet", "connect",
)
_API_HINT = ("/api/", "/v1/", "/v2/", "/rest/", "/graphql", "/internal/", "/_next/data/")
_STACK_MARKERS = (
    "traceback (most recent call last)", "at java.", "at org.springframework",
    "node_modules", "/usr/local/lib/python", ".rb:in ", "nullpointerexception",
    "stack trace:", "exception in thread", "goroutine ", "panic:",
    "system.", "microsoft.aspnet", "werkzeug", "fastapi", "django.",
)
_HTML_START = ("<!doctype", "<html", "<head", "<body", "<!--")


def _is_api_url(url: str) -> bool:
    p = urlsplit(url).path.lower()
    if any(h in url.lower() for h in _API_HINT):
        return True
    # extension-less, non-root path on the same host is a plausible API route
    last = p.rsplit("/", 1)[-1]
    return bool(p) and p != "/" and "." not in last


def _looks_json(ctype: str, body: bytes) -> bool:
    if "json" in (ctype or "").lower():
        return True
    head = (body or b"")[:64].lstrip()
    if head[:1] in (b"{", b"["):
        low = head.lower()
        if not any(low.startswith(h.encode()) for h in _HTML_START):
            return True
    return False


def _is_app_shell(body: bytes) -> bool:
    head = (body or b"")[:512].lstrip().lower()
    return any(head.startswith(h.encode()) for h in _HTML_START)


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not _is_api_url(target):
        return findings

    try:
        # no_auth: this probe's entire claim is "reachable with NO session", so
        # it must never carry the configured --login cookie.
        status, hdrs, body = http_get(target, follow=False, timeout=8, no_auth=True)
    except Exception:
        return findings

    ctype = hdrs.get("content-type") or hdrs.get("Content-Type") or ""
    path = urlsplit(target).path

    # 5xx with a framework stack trace -> information disclosure.
    if 500 <= status < 600 and body:
        low = body[:4000].decode("utf-8", "replace").lower()
        if any(m in low for m in _STACK_MARKERS):
            return [Finding(
                severity="Low",
                title="Verbose server error / stack trace on API endpoint",
                target=target,
                confidence="firm",
                detector="detect.api_exposure",
                evidence=(f"GET {path} -> {status} with a framework stack trace "
                          f"({len(body)} bytes). Leaks internal paths/stack."),
                remediation="Return a generic error; log details server-side only.",
                cwe="CWE-209",
                tags=["info-leak", "api"],
            )]

    # The core check: unauthenticated 200 that is real JSON, not the app-shell.
    if status != 200 or not body or _is_app_shell(body):
        return findings
    if not _looks_json(ctype, body):
        return findings

    plow = path.lower()
    sensitive = any(tok in plow for tok in _SENSITIVE)
    snippet = body[:200].decode("utf-8", "replace").replace("\n", " ")
    if sensitive:
        findings.append(Finding(
            severity="High",
            title=f"Unauthenticated access to sensitive API endpoint ({path})",
            target=target,
            confidence="firm",
            detector="detect.api_exposure",
            evidence=(f"Unauthenticated GET {path} -> 200 {ctype or 'JSON'} "
                      f"({len(body)} bytes), no session/cookie sent. Body starts: "
                      f"{snippet!r}. Verify the data is user/tenant-scoped and that "
                      f"a session should be required."),
            remediation="Require and enforce authentication + per-object "
                        "authorization on this endpoint; deny by default.",
            cwe="CWE-306",
            tags=["access-control", "api", "idor-candidate"],
        ))
    else:
        findings.append(Finding(
            severity="Medium",
            title=f"API endpoint returns data without authentication ({path})",
            target=target,
            confidence="tentative",
            detector="detect.api_exposure",
            evidence=(f"Unauthenticated GET {path} -> 200 {ctype or 'JSON'} "
                      f"({len(body)} bytes). Body starts: {snippet!r}. May be "
                      f"intentionally public — review the data before reporting."),
            remediation="If the response is not meant to be public, require "
                        "authentication; otherwise confirm it exposes no private data.",
            cwe="CWE-200",
            tags=["api", "review"],
        ))
    return findings
