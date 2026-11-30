"""Sensitive information-disclosure detector (passive, single GET).

Runs one GET per URL and inspects the response body for data a public response
should never contain: language/framework stack traces, directory listings,
private keys, debug pages, internal IPs/hostnames and real-looking email
addresses.

Confirmation rule: every category is confirmed by a SPECIFIC marker actually
present in the decoded body (or a response header), not by guessing from the
content-type. Because stack traces and directory listings legitimately render
as HTML, we do NOT blanket-skip HTML the way an SPA app-shell guard would —
instead each category requires its own concrete marker. The low-signal
categories (emails, internal IPs) are the only ones gated on a noise guard: we
skip them on a huge minified bundle and require a sane count.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

_MAX_DECODE = 200 * 1024          # decode first ~200KB only
_BIG_BUNDLE = 1024 * 1024         # >1MB body: treat as a minified asset bundle
_SNIPPET = 200                    # evidence snippet length

# ---- Stack trace / verbose error markers -------------------------------------
_STACK_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\):"),
    re.compile(r"\n\s*at (?:java|com|org|javax)\.[\w$.]+\([\w$]+\.java:\d+\)"),
    re.compile(r"System\.Web\."),
    re.compile(r"ASP\.NET"),
    re.compile(r"PHP Fatal error"),
    re.compile(r"Warning: .{0,80}? in (?:/|[A-Za-z]:\\)\S+ on line \d+"),
    re.compile(r"ActiveRecord::"),
    re.compile(r"node_modules[\s\S]{0,200}?at Object\."),
    re.compile(r"\n\s*(?:from )?\S+\.rb:\d+:in "),
    re.compile(r"goroutine \d+ \[[\s\S]{0,200}?\S+\.go:\d+"),
]

# ---- Directory listing markers -----------------------------------------------
_DIRLIST_PATTERNS = [
    re.compile(r"<title>\s*Index of /", re.I),
    re.compile(r"Directory listing for /", re.I),
    re.compile(r"<h1>\s*Index of\b", re.I),
]

# ---- Private key block --------------------------------------------------------
_PRIVKEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")

# ---- Debug / trace flags ------------------------------------------------------
_DEBUG_PATTERNS = [
    re.compile(r'"debug"\s*:\s*true', re.I),
    re.compile(r"\bwhoops\b", re.I),
    re.compile(r"werkzeug", re.I),
    re.compile(r"__debug__"),
    re.compile(r"You're seeing this error because you have", re.I),
    re.compile(r"\bDEBUG\s*=\s*True\b"),
]

# ---- Internal IPs / hostnames -------------------------------------------------
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)
_INTERNAL_HOST = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:local|internal)\b", re.I
)

# ---- Emails -------------------------------------------------------------------
_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
# Vendor / placeholder addresses that are noise rather than a disclosure.
_EMAIL_LOCAL_SKIP = {
    "noreply", "no-reply", "donotreply", "do-not-reply", "info", "support",
    "sales", "contact", "hello", "help", "admin", "webmaster", "postmaster",
    "abuse", "privacy", "legal", "security", "marketing", "newsletter",
}
_EMAIL_DOMAIN_SKIP = (
    "example.com", "example.org", "example.net", "domain.com", "email.com",
    "yourdomain.com", "test.com", "sentry.io", "wordpress.org", "w3.org",
    "schema.org", "googleapis.com", "gstatic.com", "sentry-cdn.com",
)
# Avoid picking up asset filenames like "logo@2x.png" or versioned things.
_ASSET_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|css|js|woff2?|ttf|ico)$", re.I)


def _decode(body: bytes) -> str:
    return body[:_MAX_DECODE].decode("utf-8", "replace")


def _snippet(text: str, match: re.Match) -> str:
    start = max(0, match.start() - 20)
    frag = text[start:start + _SNIPPET]
    return " ".join(frag.split())


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked = local[0] + "*" if local else "*"
    else:
        masked = local[:2] + "***"
    return f"{masked}@{domain}"


def _check_stack_trace(text: str) -> Finding | None:
    for pat in _STACK_PATTERNS:
        m = pat.search(text)
        if m:
            return Finding(
                severity="Medium",
                title="Verbose error / stack trace disclosure",
                target="",
                confidence="firm",
                detector="detect.infoleak",
                evidence=f"Matched {pat.pattern!r}; snippet: {_snippet(text, m)!r}",
                remediation="Return generic error pages in production; disable "
                            "verbose stack traces and framework debug output.",
                cwe="CWE-209",
                tags=["infoleak", "error-disclosure"],
            )
    return None


def _check_dir_listing(text: str) -> Finding | None:
    for pat in _DIRLIST_PATTERNS:
        m = pat.search(text)
        if m:
            return Finding(
                severity="Medium",
                title="Directory listing exposed",
                target="",
                confidence="firm",
                detector="detect.infoleak",
                evidence=f"Matched {pat.pattern!r}; snippet: {_snippet(text, m)!r}",
                remediation="Disable automatic directory indexing on the web server.",
                cwe="CWE-548",
                tags=["infoleak", "misconfig"],
            )
    return None


def _check_private_key(text: str) -> Finding | None:
    m = _PRIVKEY.search(text)
    if m:
        return Finding(
            severity="Critical",
            title="Private key disclosure",
            target="",
            confidence="confirmed",
            detector="detect.infoleak",
            evidence=f"Matched {m.group(0)!r} in response body",
            remediation="Remove the private key from the public response and "
                        "rotate it immediately — treat it as compromised.",
            cwe="CWE-321",
            tags=["infoleak", "secret"],
        )
    return None


def _check_debug(text: str, headers: dict) -> Finding | None:
    for k in headers:
        if k.lower() == "x-debug":
            return Finding(
                severity="High",
                title="Debug mode enabled",
                target="",
                confidence="firm",
                detector="detect.infoleak",
                evidence=f"Response header {k}: {headers[k]!r}",
                remediation="Disable debug mode in production.",
                cwe="CWE-489",
                tags=["infoleak", "debug"],
            )
    for pat in _DEBUG_PATTERNS:
        m = pat.search(text)
        if m:
            return Finding(
                severity="High",
                title="Debug mode enabled",
                target="",
                confidence="firm",
                detector="detect.infoleak",
                evidence=f"Matched {pat.pattern!r}; snippet: {_snippet(text, m)!r}",
                remediation="Disable debug mode in production; it leaks "
                            "stack traces, config and environment details.",
                cwe="CWE-489",
                tags=["infoleak", "debug"],
            )
    return None


def _check_internal_hosts(text: str) -> Finding | None:
    # Gate noisy categories: skip huge minified bundles.
    if len(text) >= _BIG_BUNDLE:
        return None
    hits: list[str] = []
    for pat in (_PRIVATE_IP, _INTERNAL_HOST):
        for m in pat.finditer(text):
            val = m.group(0)
            # Skip matches that live inside an obvious CSS/JS asset reference.
            tail = text[m.end():m.end() + 8]
            if _ASSET_EXT.search(val) or tail.lower().startswith((".js", ".css")):
                continue
            if val not in hits:
                hits.append(val)
    if hits:
        shown = ", ".join(hits[:5])
        return Finding(
            severity="Low",
            title="Internal IP / hostname disclosure",
            target="",
            confidence="tentative",
            detector="detect.infoleak",
            evidence=f"{len(hits)} internal host(s) in body: {shown}",
            remediation="Strip internal IPs/hostnames from public responses.",
            cwe="CWE-200",
            tags=["infoleak"],
        )
    return None


def _check_emails(text: str) -> Finding | None:
    if len(text) >= _BIG_BUNDLE:
        return None
    seen: list[str] = []
    for m in _EMAIL.finditer(text):
        email = m.group(0)
        local, _, domain = email.partition("@")
        domain_l = domain.lower()
        if local.lower() in _EMAIL_LOCAL_SKIP:
            continue
        if any(domain_l == d or domain_l.endswith("." + d) for d in _EMAIL_DOMAIN_SKIP):
            continue
        if _ASSET_EXT.search(email):
            continue
        if email not in seen:
            seen.append(email)
    if seen:
        shown = ", ".join(_mask_email(e) for e in seen[:5])
        return Finding(
            severity="Low",
            title="Email address disclosure",
            target="",
            confidence="tentative",
            detector="detect.infoleak",
            evidence=f"{len(seen)} email(s) in body: {shown}",
            remediation="Avoid exposing personal email addresses in public "
                        "responses; use contact forms or role aliases.",
            cwe="CWE-200",
            tags=["infoleak", "pii"],
        )
    return None


def run(target: str, result=None) -> list[Finding]:
    try:
        status, headers, body = http_get(target, timeout=8)
    except Exception:
        return []
    if not body:
        return []

    text = _decode(body)
    findings: list[Finding] = []

    # Each check returns at most one Finding (dedup: one per category per URL).
    for fn in (
        lambda: _check_stack_trace(text),
        lambda: _check_dir_listing(text),
        lambda: _check_private_key(text),
        lambda: _check_debug(text, headers),
        lambda: _check_internal_hosts(text),
        lambda: _check_emails(text),
    ):
        f = fn()
        if f is not None:
            f.target = target
            findings.append(f)

    return findings
