"""v5.4: depth upgrades — SPA/Flutter extraction, confirmed races, and the
two-identity access-control verification. Pure logic / http_get-patched."""

import itertools
import threading

import bounty_recon as b


# ── SPA / Flutter endpoint harvesting ────────────────────────────────────────
def test_extract_urls_from_js_recovers_hosts_and_paths():
    js = (
        'const base="https://api.backend.example/v2/graphql";'
        'fetch("/account/settings");'
        'r("/internal/admin/users");'
        'logo="/assets/logo.png"; chunk="/main.dart.js"; map="/app.js.map";'
    )
    hosts, paths = b.extract_urls_from_js(js)
    assert "api.backend.example" in hosts
    assert "/account/settings" in paths
    assert "/internal/admin/users" in paths
    # static assets must be filtered out — they are noise, not endpoints
    assert "/assets/logo.png" not in paths
    assert "/main.dart.js" not in paths
    assert "/app.js.map" not in paths


def test_probe_spa_bundles_detects_flutter(monkeypatch):
    def responder(url, *a, **k):
        if url.endswith(".js"):
            return (200, {}, b"// compiled dart")
        if url.endswith((".json", "NOTICES")):
            return (404, {}, b"")
        return (200, {}, b"<html><body>flutter_bootstrap.js</body></html>")
    monkeypatch.setattr(b, "http_get", responder)
    stack, found = b.probe_spa_bundles("https://cody.fluttercee.example")
    assert stack == "Flutter (web)"
    assert any(u.endswith("main.dart.js") for u in found)


# ── Confirmed race condition ─────────────────────────────────────────────────
def test_confirm_race_flags_length_spread(monkeypatch):
    counter = itertools.count()
    lock = threading.Lock()

    def responder(url, *a, **k):
        with lock:
            i = next(counter)
        return (200, {}, b"x" * (10 + i))      # every response a different length

    monkeypatch.setattr(b, "http_get", responder)
    f = b.confirm_race("https://t.example/redeem", n=20)
    assert f is not None and f["category"] == "race-condition"
    assert "spread" in f["evidence"]


def test_confirm_race_stable_responses_is_none(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda url, *a, **k: (200, {}, b"identical"))
    assert b.confirm_race("https://t.example/stable", n=20) is None


# ── Two-identity access-control / IDOR verification ──────────────────────────
def _two_identity_responder(low_status):
    low_cookie = "sess=lowpriv"

    def responder(url, *a, **k):
        headers = k.get("headers") or {}
        if headers.get("Cookie") == low_cookie:
            if low_status == 200:
                return (200, {}, b"A" * 1000)     # low-priv served the same data
            return (low_status, {}, b"denied")
        return (200, {}, b"A" * 1000)             # privileged baseline
    return responder, low_cookie


def test_two_identity_bypass_is_high(monkeypatch):
    responder, low_cookie = _two_identity_responder(200)
    monkeypatch.setattr(b, "http_get", responder)
    monkeypatch.setitem(b.HTTP_CFG, "lowpriv_headers", {"Cookie": low_cookie})
    out = b.verify_access_two_identity(["https://t.example/api/orders/1"])
    assert len(out) == 1 and out[0]["severity"] == "High"
    assert out[0]["category"] == "access-control"


def test_two_identity_enforced_is_clean(monkeypatch):
    responder, low_cookie = _two_identity_responder(403)
    monkeypatch.setattr(b, "http_get", responder)
    monkeypatch.setitem(b.HTTP_CFG, "lowpriv_headers", {"Cookie": low_cookie})
    out = b.verify_access_two_identity(["https://t.example/api/orders/1"])
    assert out == []


def test_two_identity_noop_without_second_identity(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "lowpriv_headers", {})
    assert b.verify_access_two_identity(["https://t.example/x"]) == []


# ── Authenticated-mode header plumbing ───────────────────────────────────────
def test_configure_http_stores_auth_headers():
    b.configure_http(auth_headers={"Cookie": "sess=abc"},
                     lowpriv_headers={"Cookie": "sess=low"})
    try:
        assert b.HTTP_CFG["auth_headers"]["Cookie"] == "sess=abc"
        assert b.HTTP_CFG["lowpriv_headers"]["Cookie"] == "sess=low"
    finally:
        b.configure_http(auth_headers={}, lowpriv_headers={})
