"""FP-hardened reflected-origin CORS audit.

Correctness rules (carried over from the v5.2.1 fix that cut a 21-finding
false-positive storm to 2):
  * EXACT match only (acao == origin), never substring.
  * Same-origin reflection is NORMAL and never reported.
  * At most one finding per class (foreign-reflection / null / wildcard).
  * Credentialed foreign reflection is High but labelled "needs sensitive-data
    confirmation" — a tiny/empty (health/stub) body is called out as likely
    not reportable.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

DEFAULT_TEST_ORIGINS = [
    "https://evil.example.com",
    "null",
]


def _norm(hdrs: dict) -> dict:
    return {k.lower(): v for k, v in hdrs.items()}


def run(target: str, result=None, test_origins: list[str] | None = None) -> list[Finding]:
    origins = test_origins or DEFAULT_TEST_ORIGINS
    p = urlsplit(target)
    own = f"{p.scheme}://{p.netloc}".lower()
    findings: list[Finding] = []

    reflected_foreign: list[tuple[str, bool]] = []
    null_creds = False
    wildcard = False
    wildcard_creds = False
    body_len = 0

    for origin in origins:
        try:
            _, hdrs, body = http_get(target, headers={"Origin": origin}, timeout=8)
        except Exception:
            continue
        h = _norm(hdrs)
        acao = (h.get("access-control-allow-origin", "") or "").strip()
        acac = "true" in (h.get("access-control-allow-credentials", "") or "").lower()
        if not acao:
            continue
        body_len = max(body_len, len(body or b""))
        if acao == "*":
            wildcard = True
            wildcard_creds = wildcard_creds or acac
            continue
        if acao.lower() == origin.lower():
            if origin.lower() == own:
                continue                        # same-origin reflection = normal
            if origin == "null":
                null_creds = null_creds or acac
            else:
                reflected_foreign.append((origin, acac))

    if reflected_foreign:
        creds = any(c for _, c in reflected_foreign)
        origins_list = ", ".join(o for o, _ in reflected_foreign[:6])
        tiny = body_len <= 64
        if creds:
            note = ("Reflects arbitrary foreign origins with "
                    "Access-Control-Allow-Credentials:true. "
                    + ("Body is tiny/empty (likely health/stub) — confirm on a "
                       "data-returning authenticated endpoint before reporting."
                       if tiny else
                       "Confirm it returns per-user/sensitive data (not public content)."))
            sev, conf = "High", "tentative"
        else:
            note = ("Reflects arbitrary foreign origins WITHOUT credentials — "
                    "limited impact; usually not reportable alone.")
            sev, conf = "Low", "firm"
        findings.append(Finding(
            severity=sev, title="CORS reflects arbitrary origin",
            target=target, confidence=conf, detector="detect.cors",
            evidence=f"ACAO reflects: {origins_list} | ACAC:{creds} | body≈{body_len}B. {note}",
            remediation="Allowlist exact origins; never reflect Origin with Allow-Credentials:true.",
            cwe="CWE-942", tags=["cors", "misconfig"]))

    if null_creds:
        findings.append(Finding(
            severity="High", title="CORS allows 'null' origin with credentials",
            target=target, confidence="tentative", detector="detect.cors",
            evidence="ACAO: null | ACAC: true — exploitable from a sandboxed iframe. "
                     "Requires this endpoint to return sensitive/credentialed data.",
            remediation="Never allow the 'null' origin with credentials.",
            cwe="CWE-942", tags=["cors", "misconfig"]))

    if wildcard:
        findings.append(Finding(
            severity="Info", title="CORS wildcard origin",
            target=target, confidence="firm", detector="detect.cors",
            evidence=f"ACAO: * (credentials:{wildcard_creds}). Safe for truly public data; "
                     "report only if it fronts sensitive data.",
            remediation="Scope CORS to specific origins if the resource is not public.",
            cwe="CWE-942", tags=["cors"]))
    return findings
