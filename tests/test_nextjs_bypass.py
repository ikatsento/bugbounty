"""CVE-2025-29927 — Next.js middleware auth bypass detector.

Pins the three false-positive guards: gated baseline required, distinct real 200
required, and a decoy header value must NOT bypass.
"""

import bounty_recon as b

PROTECTED = b"<html><body>Admin dashboard - secret user list: alice, bob, carol" + b"x" * 300 + b"</body></html>"
LOGIN     = b"<html><body>Please sign in to continue</body></html>" + b"y" * 300


def _mk(login_status=302, login_loc="/login", bypass_ok=True, decoy_ok=False):
    """Build a fake http_get: gated baseline, 200 only for a real bypass header."""
    def fake_get(url, headers=None, follow=True, timeout=None, **k):
        hv = (headers or {}).get("x-middleware-subrequest")
        if hv is None:                                   # baseline = gated
            if login_status in (401, 403):
                return (login_status, {}, LOGIN)
            return (login_status, {"location": login_loc}, b"")
        is_decoy = "not-a-real" in hv
        if is_decoy:
            return (200, {}, PROTECTED) if decoy_ok else (login_status,
                    ({} if login_status in (401, 403) else {"location": login_loc}),
                    LOGIN if login_status in (401, 403) else b"")
        return (200, {}, PROTECTED) if bypass_ok else (login_status, {}, LOGIN)
    return fake_get


def test_redirect_to_login_bypass_is_high(monkeypatch):
    monkeypatch.setattr(b, "http_get", _mk(302, "/login", bypass_ok=True))
    f = b.detect_nextjs_middleware_bypass("https://t/dashboard")
    assert f and f[0]["severity"] == "High"
    assert "29927" in f[0]["title"]
    assert f[0]["category"] == "nextjs-mw-bypass"


def test_403_block_bypass_is_high(monkeypatch):
    monkeypatch.setattr(b, "http_get", _mk(403, bypass_ok=True))
    f = b.detect_nextjs_middleware_bypass("https://t/admin")
    assert f and f[0]["severity"] == "High"


def test_decoy_header_bypass_aborts(monkeypatch):
    # Endpoint returns 200 for ANY subrequest header (flaky) → must NOT be flagged.
    monkeypatch.setattr(b, "http_get", _mk(403, bypass_ok=True, decoy_ok=True))
    assert b.detect_nextjs_middleware_bypass("https://t/admin") == []


def test_ungated_baseline_is_silent(monkeypatch):
    # A route that is already 200 (not gated) proves nothing.
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, {}, PROTECTED))
    assert b.detect_nextjs_middleware_bypass("https://t/public") == []


def test_redirect_not_to_login_is_silent(monkeypatch):
    # A plain 302 to a non-auth path is benign edge normalisation, not a gate.
    monkeypatch.setattr(b, "http_get", _mk(302, "/en/home", bypass_ok=True))
    assert b.detect_nextjs_middleware_bypass("https://t/x") == []


# ── /_next/image optimizer SSRF (differential) ───────────────────────────────
def test_next_image_allowlist_enforced_is_safe(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (
        400, {"content-type": "application/json"}, b'{"error":"url parameter is not allowed"}'))
    assert b.detect_nextjs_image_ssrf("https://t") == []


def test_next_image_open_optimizer_is_flagged(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (
        200, {"content-type": "image/png"}, b"\x89PNG\r\n" + b"x" * 200))
    f = b.detect_nextjs_image_ssrf("https://t")
    assert f and f[0]["category"] == "ssrf" and "image optimizer" in f[0]["title"]


def test_next_image_absent_is_silent(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (404, {"content-type": "text/html"}, b"<html>404</html>"))
    assert b.detect_nextjs_image_ssrf("https://t") == []
