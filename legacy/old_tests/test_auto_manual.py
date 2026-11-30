"""v5.9: --auto-manual — execute the playbook with proof, not assertion.

Covers the credential parser, the body-match guard (the thing that stops IDOR
false positives), and the three auth-bound probes end-to-end against a stubbed
HTTP layer: a vulnerable API must yield CONFIRMED findings, and a correctly
authorised API must yield NONE.
"""

import types
import bounty_recon as b


# ── credential parsing ────────────────────────────────────────────────────────
def test_auth_headers_bearer_and_bare():
    assert b.auth_headers("Bearer tok") == {"Authorization": "Bearer tok"}
    assert b.auth_headers("rawtoken") == {"Authorization": "Bearer rawtoken"}
    jwt = "eyJhbGciOiJIUzI1NiJ9.abc.def"
    assert b.auth_headers(jwt) == {"Authorization": f"Bearer {jwt}"}


def test_auth_headers_cookie_and_header():
    assert b.auth_headers("cookie: s=a; c=d") == {"Cookie": "s=a; c=d"}
    assert b.auth_headers("s=a; c=d") == {"Cookie": "s=a; c=d"}
    assert b.auth_headers("X-Api-Key: secret") == {"X-Api-Key": "secret"}
    assert b.auth_headers("") == {}


# ── the anti-false-positive guard ──────────────────────────────────────────────
def test_bodies_match_only_same_object():
    big = '{"id":42,"email":"a@x.com","pad":"' + "x" * 90 + '"}'
    assert b._am_bodies_match(big, big) is True
    assert b._am_bodies_match(big, big + '{"extra":1}') is True   # contained
    assert b._am_bodies_match('{"id":1}', '{"id":2}') is False
    assert b._am_bodies_match("", "x") is False


def _patch_http(monkeypatch, fn):
    monkeypatch.setattr(b, "http_get", fn)
    monkeypatch.setattr(b, "console",
                        types.SimpleNamespace(print=lambda *a, **k: None,
                                              rule=lambda *a, **k: None))
    monkeypatch.setattr(b, "OOB_SESSION", None)


def _args(**kw):
    base = dict(active=False, deep=True, oob="", auth_a="", auth_b="",
                auth_a_pre_mfa="", reset_email="")
    base.update(kw)
    return types.SimpleNamespace(**base)


A = b'{"id":1001,"email":"a@test.com","ssn":"AAA","note":"' + b"p" * 90 + b'"}'
B = b'{"id":2002,"email":"b@test.com","ssn":"BBB","note":"' + b"q" * 90 + b'"}'


def test_idor_confirmed_when_cross_account_read(monkeypatch):
    def http(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        auth = (headers or {}).get("Authorization", "")
        if url.rstrip("/").endswith("/api/orders"):
            if "TOKA" in auth: return 200, {}, b'{"order_id":1001}'
            if "TOKB" in auth: return 200, {}, b'{"order_id":2002}'
            return 401, {}, b"login"
        if "/api/orders/1001" in url: return 200, {}, A   # readable by anyone (vuln)
        if "/api/orders/2002" in url: return 200, {}, B
        return 404, {}, b""
    _patch_http(monkeypatch, http)
    r = b.ScanResult(target="t.com"); r.endpoints = ["https://t.com/api/orders"]
    out = b.run_auto_manual(r, ["https://t.com"], "https://t.com", "t.com",
                            _args(auth_a="TOKA", auth_b="TOKB"))
    idor = [f for f in out if f["category"] == "idor"]
    assert idor and all(f["severity"] == "High" for f in idor)
    assert all("CONFIRMED" in f["title"] for f in idor)


def test_idor_no_false_positive_when_scoped(monkeypatch):
    # server returns the CALLER's own object regardless of the id in the path
    def http(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        auth = (headers or {}).get("Authorization", "")
        if url.rstrip("/").endswith("/api/orders"):
            if "TOKA" in auth: return 200, {}, b'{"order_id":1001}'
            if "TOKB" in auth: return 200, {}, b'{"order_id":2002}'
            return 401, {}, b"login"
        if "/api/orders/" in url:
            if "TOKA" in auth: return 200, {}, A
            if "TOKB" in auth: return 200, {}, B
            return 401, {}, b"login"
        return 404, {}, b""
    _patch_http(monkeypatch, http)
    r = b.ScanResult(target="t.com"); r.endpoints = ["https://t.com/api/orders"]
    out = b.run_auto_manual(r, ["https://t.com"], "https://t.com", "t.com",
                            _args(auth_a="TOKA", auth_b="TOKB"))
    assert [f for f in out if f["category"] == "idor"] == []


def test_mfa_skip_confirmed_with_premfa_token(monkeypatch):
    def http(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if url.rstrip("/").endswith("/api/billing"):
            return 200, {}, b'{"card":"**** 4242","plan":"pro","addr":"' + b"x" * 80 + b'"}'
        return 404, {}, b""
    _patch_http(monkeypatch, http)
    r = b.ScanResult(target="t.com")
    out = b.run_auto_manual(r, ["https://t.com"], "https://t.com", "t.com",
                            _args(auth_a_pre_mfa="TOKA"))
    mfa = [f for f in out if f["category"] == "auth-bypass"]
    assert mfa and mfa[0]["severity"] == "High" and "CONFIRMED" in mfa[0]["title"]


def test_reset_host_injection_needs_oob_and_email(monkeypatch):
    # no OOB session + no email → no probe, no noise
    _patch_http(monkeypatch, lambda *a, **k: (404, {}, b""))
    assert b.reset_host_injection("https://t.com", "") == []
    assert b.reset_host_injection("https://t.com", "me@test.com") == []  # no OOB session


# ── auto-login (no token pasting) ───────────────────────────────────────────────
def test_split_creds_password_with_colon():
    assert b._split_creds("me@x.com:pa:ss") == ("me@x.com", "pa:ss")
    assert b._split_creds("") == (None, None)


def test_token_from_json_nested():
    assert b._token_from_json('{"data":{"access_token":"abcdefghij123"}}') == "abcdefghij123"
    assert b._token_from_json('{"nope":1}') == ""


def test_auto_login_http_captures_cookie_and_detects_mfa(monkeypatch):
    def http(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if method == "GET" and url.endswith("/login"):
            return 200, {"set-cookie": "sess=abc123; Path=/"}, b"<form></form>"
        if method == "POST":
            # server says: password ok, now do OTP (interim, not finished)
            return 200, {"set-cookie": "sess=stage2; Path=/"}, b'{"status":"mfa_required"}'
        return 404, {}, b""
    monkeypatch.setattr(b, "http_get", http)
    cred, pre = b.auto_login_http("https://t.com/login", "u@t.com", "pw")
    assert cred.startswith("Cookie:") and "sess=stage2" in cred
    assert pre.startswith("Cookie:")        # MFA keyword present → pre-MFA captured


def test_verify_session_rejects_login_page(monkeypatch):
    def http(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        # 200 but it's really a login page → must NOT count as a valid session
        return 200, {}, b"please sign in to continue"
    monkeypatch.setattr(b, "http_get", http)
    assert b.verify_session("Bearer x", ["https://t.com/api/me"]) is False


def test_verify_session_accepts_real_data(monkeypatch):
    monkeypatch.setattr(b, "http_get",
                        lambda *a, **k: (200, {}, b'{"id":1,"email":"u@t.com"}'))
    assert b.verify_session("Bearer x", ["https://t.com/api/me"]) is True


def test_resolve_auto_auth_skips_when_unverified(monkeypatch):
    # login returns a cookie, but verify always fails → auth_a must stay empty
    monkeypatch.setattr(b, "auto_login_http", lambda *a, **k: ("Cookie: s=dead", ""))
    monkeypatch.setattr(b, "verify_session", lambda *a, **k: False)
    monkeypatch.setattr(b, "console",
                        types.SimpleNamespace(print=lambda *a, **k: None, rule=lambda *a, **k: None))
    args = _args(creds_a="u:p")
    args.login_url = ""; args.login_api = ""; args.login_browser = False; args.auth_check_url = ""
    b.resolve_auto_auth(args, "https://t.com")
    assert args.auth_a == ""          # dead session never adopted


def test_resolve_auto_auth_adopts_verified_and_defaults_email(monkeypatch):
    monkeypatch.setattr(b, "auto_login_http", lambda *a, **k: ("Cookie: s=live", ""))
    monkeypatch.setattr(b, "verify_session", lambda *a, **k: True)
    monkeypatch.setattr(b, "console",
                        types.SimpleNamespace(print=lambda *a, **k: None, rule=lambda *a, **k: None))
    args = _args(creds_a="me@t.com:p")
    args.login_url = ""; args.login_api = ""; args.login_browser = False; args.auth_check_url = ""
    b.resolve_auto_auth(args, "https://t.com")
    assert args.auth_a == "Cookie: s=live"
    assert args.reset_email == "me@t.com"     # defaulted from A's username


def test_resolve_auto_auth_respects_raw_token(monkeypatch):
    # raw --auth-a present → do not log in / overwrite
    called = {"n": 0}
    def _login(*a, **k):
        called["n"] += 1; return ("Cookie: s=x", "")
    monkeypatch.setattr(b, "auto_login_http", _login)
    monkeypatch.setattr(b, "verify_session", lambda *a, **k: True)
    monkeypatch.setattr(b, "console",
                        types.SimpleNamespace(print=lambda *a, **k: None, rule=lambda *a, **k: None))
    args = _args(auth_a="Bearer RAW", creds_a="u:p")
    args.login_url = ""; args.login_api = ""; args.login_browser = False; args.auth_check_url = ""
    b.resolve_auto_auth(args, "https://t.com")
    assert args.auth_a == "Bearer RAW" and called["n"] == 0
