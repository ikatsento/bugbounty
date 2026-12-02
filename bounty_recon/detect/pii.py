"""PII and secret exposure in response bodies (passive).

Scans each reachable response for two things:

* **Secrets** — provider credentials that must never ship to a client: AWS keys,
  Google/Stripe/GitHub/Slack tokens, JWTs, and PEM private keys. Reported
  regardless of content type (High/Critical).
* **PII** — emails, phone numbers, US SSNs and Luhn-valid card numbers. Reported
  when they appear in a JSON/API response or in bulk (>= 3 distinct), which is
  the pattern of a data leak rather than a marketing page footer.

Confirm-not-guess: card numbers are Luhn-checked, secrets use provider-specific
shapes, and the SPA HTML app-shell is skipped so a page that merely *mentions*
a contact email is not flagged as a leak.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

# --- secret signatures (provider-specific shapes keep FPs low) --------------
_SECRETS = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "High"),
    ("AWS secret access key", re.compile(r"\baws_secret[^\n]{0,20}[:=]\s*['\"][0-9a-zA-Z/+]{40}['\"]"), "Critical"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "High"),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), "Critical"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"), "Critical"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "Critical"),
    ("Google OAuth client secret", re.compile(r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b"), "Critical"),
    ("Private key (PEM)", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), "Critical"),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "High"),
    ("Twilio API key", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "High"),
    ("Mailgun/SendGrid key", re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"), "Critical"),
]

# --- PII signatures ---------------------------------------------------------
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[ \-.]?)?\(?\d{3}\)?[ \-.]\d{3}[ \-.]\d{4}(?!\d)")
_CARD = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
_HTML_START = (b"<!doctype", b"<html", b"<head", b"<body")
# emails that are almost always noise, not a PII leak
_EMAIL_NOISE = ("example.com", "sentry.io", "@sentry", "domain.com", "email.com",
                "@2x", "@types", "schema.org", "w3.org", "googleapis.com")


def _luhn(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"[ \-]", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total, parity = 0, len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_app_shell(body: bytes) -> bool:
    head = (body or b"")[:512].lstrip().lower()
    return any(head.startswith(h) for h in _HTML_START)


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        status, hdrs, body = http_get(target, follow=False, timeout=8)
    except Exception:
        return findings
    if status >= 400 or not body:
        return findings

    text = body[:600_000].decode("utf-8", "replace")
    ctype = (hdrs.get("content-type") or hdrs.get("Content-Type") or "").lower()
    is_json = "json" in ctype or (body[:1].lstrip() in (b"{", b"["))

    # 1) secrets — any content type
    for name, rx, sev in _SECRETS:
        m = rx.search(text)
        if m:
            findings.append(Finding(
                severity=sev,
                title=f"Secret exposed in response: {name}",
                target=target,
                confidence="firm",
                detector="detect.pii",
                evidence=f"{name} pattern in response body: {m.group(0)[:12]}… "
                         f"(len {len(m.group(0))}). Rotate immediately.",
                remediation="Never serve credentials to clients; rotate the exposed "
                            "secret and move it server-side.",
                cwe="CWE-200", tags=["secret", "pii"]))

    # 2) PII — only meaningful in a data/JSON response or in bulk (avoids footers)
    if _is_app_shell(body) and not is_json:
        return findings

    emails = {e for e in _EMAIL.findall(text)
              if not any(n in e.lower() for n in _EMAIL_NOISE)}
    if emails and (is_json or len(emails) >= 3):
        sample = ", ".join(list(emails)[:3])
        findings.append(Finding(
            severity="Medium" if is_json else "Low",
            title=f"Email addresses exposed in response ({len(emails)} distinct)",
            target=target, confidence="firm", detector="detect.pii",
            evidence=f"{len(emails)} email(s) in {'JSON ' if is_json else ''}response, "
                     f"e.g. {sample}. Confirm these are other users' PII, not public.",
            remediation="Do not return other users' PII; scope responses to the "
                        "authenticated principal.",
            cwe="CWE-359", tags=["pii"]))

    ssns = set(_SSN.findall(text))
    if ssns:
        findings.append(Finding(
            severity="High", title=f"US SSN(s) exposed in response ({len(ssns)})",
            target=target, confidence="firm", detector="detect.pii",
            evidence=f"{len(ssns)} SSN-formatted value(s) in response.",
            remediation="Never expose SSNs; mask and restrict to authorized access.",
            cwe="CWE-359", tags=["pii", "sensitive"]))

    cards = {c for c in _CARD.findall(text) if _luhn(c)}
    if cards:
        findings.append(Finding(
            severity="High", title=f"Payment card number(s) exposed ({len(cards)})",
            target=target, confidence="firm", detector="detect.pii",
            evidence=f"{len(cards)} Luhn-valid card number(s) in response.",
            remediation="Never return full PANs; tokenize/mask per PCI-DSS.",
            cwe="CWE-359", tags=["pii", "pci", "sensitive"]))

    if is_json:
        phones = set(_PHONE.findall(text))
        if len(phones) >= 3:
            findings.append(Finding(
                severity="Low", title=f"Phone numbers exposed in JSON ({len(phones)})",
                target=target, confidence="tentative", detector="detect.pii",
                evidence=f"{len(phones)} phone-formatted value(s) in JSON response.",
                remediation="Confirm these belong to other users; scope to the caller.",
                cwe="CWE-359", tags=["pii"]))
    return findings
