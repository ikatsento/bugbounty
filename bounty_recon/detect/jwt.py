"""JWT exposure / weakness detector (passive).

Fetches the target once, harvests any JSON Web Tokens from the response
(``Set-Cookie`` / ``Authorization`` headers and the body), and inspects each
distinct token's *header* and *payload* without verifying the signature.

Nothing here forges or re-signs anything — it only decodes what the server
already handed out. The full token and its signature are never placed in the
evidence; only the ``alg`` and a short masked prefix are shown.

Modelled on :func:`legacy ... audit_jwt_token`.
"""

from __future__ import annotations

import base64
import json
import re
import time

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

# A JWT is three base64url segments; the signature segment may be empty
# (as it is for ``alg:none`` tokens), hence the trailing ``*``.
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

# Claim-name fragments that indicate PII / privilege data riding in the token.
_SENSITIVE = ("email", "role", "is_admin", "admin", "password", "pass", "secret")

# Anything with an expiry further out than this is treated as "very long-lived".
_LONG_LIVED = 365 * 24 * 3600  # 1 year


def _b64url_decode(seg: str) -> bytes:
    """Defensive base64url decode — fixes padding, never raises."""
    try:
        seg = seg + "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(seg.encode("ascii", "ignore"))
    except Exception:
        return b""


def _decode_json(seg: str) -> dict:
    """Decode one JWT segment to a dict; returns ``{}`` on any problem."""
    raw = _b64url_decode(seg)
    if not raw:
        return {}
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {}
    return obj if isinstance(obj, dict) else {}


def _mask(token: str, alg: str) -> str:
    """Short, signature-free representation of a token for evidence strings."""
    head = token[:10]
    return f"alg={alg or '?'} token={head}...(masked, {len(token)} chars)"


def _harvest(headers: dict, body: bytes) -> dict:
    """Return ``{token: source-label}`` for every distinct JWT in the response."""
    found: dict[str, str] = {}
    norm = {k.lower(): v for k, v in headers.items()}
    for name in ("set-cookie", "authorization"):
        val = norm.get(name)
        if val:
            for tok in _JWT_RE.findall(str(val)):
                found.setdefault(tok, f"{name} header")
    if body:
        text = body.decode("utf-8", "replace")
        for tok in _JWT_RE.findall(text):
            found.setdefault(tok, "response body")
    return found


def _analyze(token: str, source: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    parts = token.split(".")
    if len(parts) < 2:
        return findings

    header = _decode_json(parts[0])
    payload = _decode_json(parts[1])
    if not header and not payload:
        return findings  # not decodable — skip rather than raise

    alg = str(header.get("alg", "")).strip()
    alg_l = alg.lower()
    masked = _mask(token, alg)

    # --- algorithm weaknesses -------------------------------------------
    if alg_l == "none":
        findings.append(Finding(
            severity="High",
            title="JWT accepts alg:none — signature not verified",
            target=target,
            confidence="firm",
            detector="detect.jwt",
            evidence=f"Token in {source}: {masked}. Header alg is 'none', "
                     "so the signature is not checked and the token can be forged.",
            remediation="Reject tokens whose header specifies 'none'; pin the "
                        "expected signing algorithm server-side.",
            cwe="CWE-347",
            tags=["jwt"],
        ))
    elif alg_l.startswith("hs"):
        # Symmetric HMAC where an asymmetric alg is usually expected: a
        # downgrade / key-confusion surface worth noting (low confidence).
        findings.append(Finding(
            severity="Low",
            title=f"JWT uses symmetric HMAC ({alg.upper() or 'HS'})",
            target=target,
            confidence="tentative",
            detector="detect.jwt",
            evidence=f"Token in {source}: {masked}. HMAC alg — if the server also "
                     "accepts RS/ES, test alg-confusion (sign with the public key).",
            remediation="Pin the expected algorithm server-side; prefer RS256/ES256 "
                        "and never let the token header choose RS vs HS.",
            cwe="CWE-347",
            tags=["jwt"],
        ))

    # --- sensitive claims -----------------------------------------------
    sensitive = [k for k in payload if any(w in str(k).lower() for w in _SENSITIVE)]
    if sensitive:
        findings.append(Finding(
            severity="Low",
            title=f"JWT exposes sensitive claims: {', '.join(sensitive[:4])}",
            target=target,
            confidence="firm",
            detector="detect.jwt",
            evidence=f"Token in {source}: {masked}. Payload carries PII/role claims: "
                     f"{', '.join(sensitive)}.",
            remediation="Keep PII, roles and secrets out of the JWT payload; it is "
                        "only base64url-encoded, not encrypted.",
            cwe="CWE-200",
            tags=["jwt"],
        ))

    # --- lifetime -------------------------------------------------------
    exp_raw = payload.get("exp")
    if payload:  # only reason about lifetime if we actually decoded a payload
        exp = None
        try:
            exp = int(exp_raw) if exp_raw is not None else None
        except (TypeError, ValueError):
            exp = None
        now = int(time.time())
        if exp_raw is None:
            findings.append(Finding(
                severity="Low",
                title="JWT has no expiry (exp) claim",
                target=target,
                confidence="firm",
                detector="detect.jwt",
                evidence=f"Token in {source}: {masked}. No 'exp' claim — the token "
                         "never expires on its own.",
                remediation="Issue short-lived tokens with an 'exp' claim and rotate.",
                cwe="CWE-613",
                tags=["jwt"],
            ))
        elif exp is not None and exp < now:
            findings.append(Finding(
                severity="Low",
                title="JWT is expired",
                target=target,
                confidence="firm",
                detector="detect.jwt",
                evidence=f"Token in {source}: {masked}. 'exp' is in the past "
                         f"({exp} < {now}) — stale token still being served.",
                remediation="Stop emitting expired tokens; ensure server-side "
                            "expiry validation.",
                cwe="CWE-613",
                tags=["jwt"],
            ))
        elif exp is not None and exp - now > _LONG_LIVED:
            findings.append(Finding(
                severity="Low",
                title="JWT is very long-lived",
                target=target,
                confidence="firm",
                detector="detect.jwt",
                evidence=f"Token in {source}: {masked}. 'exp' is more than a year "
                         f"out ({exp}) — a leaked token stays valid for a long time.",
                remediation="Shorten token lifetime and use refresh tokens.",
                cwe="CWE-613",
                tags=["jwt"],
            ))

    return findings


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        _, headers, body = http_get(target, timeout=8)
    except Exception:
        return findings

    tokens = _harvest(headers or {}, body or b"")
    if not tokens:
        return findings

    for token, source in tokens.items():
        findings.extend(_analyze(token, source, target))
    return findings
