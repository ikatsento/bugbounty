"""v5.6 modern active detectors — NoSQLi login bypass, mass assignment,
OAuth redirect_uri, ASP.NET surface. Each pins its proof-gate + negative control."""

import json
import bounty_recon as b

SESSION_HDR = {"set-cookie": "sessionid=abc123def456; Path=/; HttpOnly"}


# ── NoSQL auth bypass ────────────────────────────────────────────────────────
def test_nosqli_auth_bypass_confirmed(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)

    def fake(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        d = json.loads(body) if body else {}
        pw = d.get("password", d.get("pass"))
        if isinstance(pw, dict) and ("$ne" in pw or "$gt" in pw):   # operator injection → auth
            return (200, SESSION_HDR, b'{"ok":true}')
        return (401, {}, b'{"error":"bad creds"}')                  # baseline + $eq control fail
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_nosqli_auth_bypass("https://t/api/login")
    assert f and f[0]["severity"] == "Critical" and f[0]["category"] == "nosqli"


def test_nosqli_accepts_anything_is_not_flagged(monkeypatch):
    # Endpoint returns a session for EVERY request (incl. invalid baseline) → no oracle.
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, SESSION_HDR, b'{"ok":true}'))
    assert b.detect_nosqli_auth_bypass("https://t/api/login") == []


def test_nosqli_csrf_cookie_is_not_auth(monkeypatch):
    # A csrftoken Set-Cookie on every response must NOT read as "logged in" (would
    # otherwise make the detector abort on Django/Rails). So the operator payload's
    # session cookie is still what distinguishes a bypass.
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    csrf = {"set-cookie": "csrftoken=longvalue1234567; Path=/"}

    def fake(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        d = json.loads(body) if body else {}
        pw = d.get("password", d.get("pass"))
        if isinstance(pw, dict) and ("$ne" in pw or "$gt" in pw):
            return (200, {"set-cookie": "sessionid=realvalue987654; Path=/; HttpOnly"}, b"{}")
        return (401, csrf, b'{"error":"bad creds"}')   # csrf on the failing baseline
    monkeypatch.setattr(b, "http_get", fake)
    # baseline (csrf only) must NOT look authed:
    assert b._auth_artifacts(401, csrf, b"{}") == set()
    f = b.detect_nosqli_auth_bypass("https://t/api/login")
    assert f and f[0]["severity"] == "Critical"


def test_nosqli_requires_active(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", False)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, SESSION_HDR, b"{}"))
    assert b.detect_nosqli_auth_bypass("https://t/api/login") == []


# ── Mass assignment ──────────────────────────────────────────────────────────
def test_mass_assignment_confirmed(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setitem(b.HTTP_CFG, "lowpriv_headers", {"Cookie": "session=LOW"})
    state = {"role": "user"}

    def fake(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if method in ("PATCH", "PUT", "POST") and body:
            state.update({k: v for k, v in json.loads(body).items() if k == "role"})
            return (200, {"content-type": "application/json"}, json.dumps(state).encode())
        return (200, {"content-type": "application/json"}, json.dumps(state).encode())
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_mass_assignment("https://t/api/account")
    assert f and f[0]["severity"] == "High" and "role=admin" in f[0]["evidence"]


def test_mass_assignment_rejected_write_not_flagged(monkeypatch):
    # The privileged field does NOT stick on re-read → no finding.
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setitem(b.HTTP_CFG, "lowpriv_headers", {"Cookie": "session=LOW"})
    fixed = {"content-type": "application/json"}

    def fake(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return (200, fixed, b'{"role":"user"}')   # always 'user' regardless of writes
    monkeypatch.setattr(b, "http_get", fake)
    assert b.detect_mass_assignment("https://t/api/account") == []


def test_mass_assignment_needs_lowpriv(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setitem(b.HTTP_CFG, "lowpriv_headers", {})
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, {"content-type": "application/json"}, b'{"role":"user"}'))
    assert b.detect_mass_assignment("https://t/api/account") == []


# ── OAuth redirect_uri ───────────────────────────────────────────────────────
AUTHZ = "https://t/oauth/authorize?response_type=code&client_id=abc&redirect_uri=https://t/cb&state=x"


def test_oauth_redirect_accepted_foreign_host_is_flagged(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if "evil.example.org" in url:
            return (302, {"location": "https://evil.example.org/cb?code=SECRET123"}, b"")
        return (302, {"location": "https://t/cb?code=ok"}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_oauth_redirect_uri(AUTHZ)
    assert f and f[0]["category"] == "oauth-redirect"
    assert f[0]["severity"] == "High"          # Location carries code= → ATO


def test_oauth_redirect_rejected_is_not_flagged(monkeypatch):
    # Server bounces the tampered redirect_uri back to the real callback → safe.
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (400, {}, b"invalid redirect_uri"))
    assert b.detect_oauth_redirect_uri(AUTHZ) == []


def test_oauth_non_authorize_url_ignored(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (302, {"location": "https://evil.example.org/"}, b""))
    assert b.detect_oauth_redirect_uri("https://t/page?redirect_uri=https://t/cb") == []  # no client_id/response_type


# ── ASP.NET surface ──────────────────────────────────────────────────────────
def test_aspnet_trace_axd_signature_is_high(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if url.endswith("/trace.axd"):
            return (200, {}, b"<h1>Application Trace</h1> Requests to this application ...")
        return (200, {}, b"<html>home</html>")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_aspnet_surface("https://t")
    assert any(x["severity"] == "High" and "trace.axd" in x["url"] for x in f)


def test_aspnet_axd_404_body_not_flagged(monkeypatch):
    # 200 but a generic not-found body (no trace signature) → not flagged.
    def fake(url, headers=None, follow=True, timeout=None, **k):
        return (200, {}, b"<html>404 - Page Not Found</html>")
    monkeypatch.setattr(b, "http_get", fake)
    assert [x for x in b.detect_aspnet_surface("https://t") if x["severity"] == "High"] == []


def test_aspnet_viewstate_is_low_lead(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if url.endswith(".axd"):
            return (404, {}, b"")
        return (200, {}, b'<form><input name="__VIEWSTATE" value="/wEPaa=="/></form>')
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_aspnet_surface("https://t")
    assert any(x["severity"] == "Low" and "VIEWSTATE" in x["title"] for x in f)
