"""IDOR / BOLA detector (active, object-level authorization).

Broken Object-Level Authorization is the #1 bug class on auth-gated JSON APIs
(an SPA's whole surface). This tests the object identifiers in a URL — numeric
query params (``?id=123``, ``user_id=``) and numeric path segments after an
ownership resource word (``/api/orders/123``) — two ways:

* **Two-session (confirmed)** — when a second identity is configured
  (``--cookie-b`` / ``--header-b``), fetch the object with session A, then with
  session B. If B receives *A's exact object* (same 200 JSON body), that is a
  proven cross-tenant read: **BOLA, High/Critical**.
* **Single-session (tentative)** — tamper the id (±1, =1) with the only session
  available. If a *different* id returns a *distinct* object (200 JSON, not an
  error, not the app-shell), the endpoint serves other objects by id with no
  visible ownership check — a strong IDOR candidate to confirm by hand.

Gated to ownership-looking ids to avoid flagging a public catalogue. Only GET
is sent; nothing is modified.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit, parse_qsl

from bounty_recon.core.http import http_get, HTTP_CFG
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import set_param

_OWNED_PARAM = {
    "id", "user", "user_id", "userid", "uid", "account", "account_id", "acct",
    "order", "order_id", "orderid", "invoice", "invoice_id", "profile",
    "customer", "customer_id", "doc", "doc_id", "document", "file", "file_id",
    "message", "msg", "msg_id", "booking", "ticket", "payment", "card",
    "address", "memory", "note", "record", "object", "resource", "key", "ref",
}
_OWNED_RESOURCE = {
    "users", "user", "accounts", "account", "orders", "order", "invoices",
    "invoice", "profiles", "profile", "customers", "customer", "documents",
    "document", "files", "file", "messages", "message", "bookings", "booking",
    "tickets", "ticket", "payments", "payment", "memory", "notes", "records",
    "sessions", "credentials", "settings", "me",
}
_HTML_START = (b"<!doctype", b"<html", b"<head", b"<body")


def _session_b() -> dict | None:
    b = HTTP_CFG.get("auth_headers_b")
    return dict(b) if b else None


def _object_body(status: int, hdrs: dict, body: bytes) -> bool:
    if status != 200 or not body or len(body) < 20:
        return False
    head = body[:512].lstrip().lower()
    if any(head.startswith(h) for h in _HTML_START):
        return False
    ctype = (hdrs.get("content-type") or hdrs.get("Content-Type") or "").lower()
    return "json" in ctype or body[:1].lstrip() in (b"{", b"[")


def _targets(url: str) -> list[tuple[str, str, int]]:
    """Return (kind, locator, value) for each ownership-looking numeric id.

    kind='query' locator=param-name; kind='path' locator=segment-index.
    """
    out: list[tuple[str, str, int]] = []
    parts = urlsplit(url)
    for name, val in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() in _OWNED_PARAM and val.isdigit():
            out.append(("query", name, int(val)))
    segs = parts.path.split("/")
    for i, seg in enumerate(segs):
        if seg.isdigit() and i > 0 and segs[i - 1].lower() in _OWNED_RESOURCE:
            out.append(("path", str(i), int(seg)))
    return out


def _mutate(url: str, kind: str, locator: str, new_val: int) -> str:
    if kind == "query":
        return set_param(url, locator, str(new_val))
    parts = urlsplit(url)
    segs = parts.path.split("/")
    segs[int(locator)] = str(new_val)
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segs),
                       parts.query, parts.fragment))


def _get(url: str, headers: dict | None = None):
    return http_get(url, headers=headers, follow=False, timeout=8)


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    targets = _targets(target)
    if not targets:
        return findings

    try:
        a_status, a_hdrs, a_body = _get(target)
    except Exception:
        return findings
    if not _object_body(a_status, a_hdrs, a_body):
        return findings      # session A can't even read it -> nothing to compare

    sess_b = _session_b()

    for kind, locator, value in targets:
        # --- two-session BOLA: does identity B get A's exact object? ---------
        if sess_b:
            try:
                b_status, b_hdrs, b_body = _get(target, headers=sess_b)
            except Exception:
                b_body = None
            if b_body is not None and _object_body(b_status, b_hdrs, b_body) \
                    and b_body == a_body:
                findings.append(Finding(
                    severity="High",
                    title=f"BOLA: object reachable by a second identity ({kind} '{locator}')",
                    target=target, confidence="confirmed", detector="detect.idor",
                    evidence=(f"Session A and session B both receive the identical "
                              f"object ({len(a_body)} bytes) from {target}. Identity B "
                              f"should not see A's object — broken object-level auth."),
                    remediation="Enforce per-object ownership on every read; check the "
                                "authenticated principal owns the requested object.",
                    cwe="CWE-639", tags=["idor", "bola", "access-control"]))
                return findings

        # --- single-session: does a different id return a distinct object? ---
        for new_val in (value + 1, value - 1, 1):
            if new_val == value or new_val < 0:
                continue
            probe = _mutate(target, kind, locator, new_val)
            try:
                p_status, p_hdrs, p_body = _get(probe)
            except Exception:
                continue
            if _object_body(p_status, p_hdrs, p_body) and p_body != a_body:
                findings.append(Finding(
                    severity="Medium",
                    title=f"IDOR candidate: object served by id ({kind} '{locator}')",
                    target=probe, confidence="tentative", detector="detect.idor",
                    evidence=(f"Changing the id {value}->{new_val} returns a DIFFERENT "
                              f"object (200 JSON, {len(p_body)} vs {len(a_body)} bytes) "
                              f"with no visible ownership check. Confirm {new_val} is "
                              f"another user's object (use a second account / --cookie-b)."),
                    remediation="Enforce per-object authorization; do not serve objects "
                                "by guessable id without an ownership check.",
                    cwe="CWE-639", tags=["idor", "access-control"]))
                break
    return findings
