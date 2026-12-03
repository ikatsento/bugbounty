"""NextAuth (/api/auth/*) detector pack."""

import bounty_recon as b

PROVIDERS = (200, {"content-type": "application/json"},
             b'{"github":{"id":"github","name":"GitHub","signinUrl":"/api/auth/signin/github"}}')
SESSION_LEAK = (200, {"content-type": "application/json"},
                b'{"user":{"name":"Victim","email":"victim@corp.com"},"expires":"2027-01-01"}')
SESSION_EMPTY = (200, {"content-type": "application/json"}, b'{}')


def test_providers_detects_nextauth_and_leads(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if url.endswith("/api/auth/providers"):
            return PROVIDERS
        if url.endswith("/api/auth/session"):
            return SESSION_EMPTY
        return (404, {}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_nextauth("https://t")
    cats = [x["title"] for x in f]
    assert any("provider list exposed" in t for t in cats)
    assert any("test current auth-takeover CVEs" in t for t in cats)   # CVE lead emitted
    # empty session must NOT be flagged as a leak
    assert not any(x["severity"] == "High" for x in f)


def test_populated_session_is_high_leak(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if url.endswith("/api/auth/session"):
            return SESSION_LEAK
        return (404, {}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_nextauth("https://t")
    assert any(x["severity"] == "High" and x["category"] == "nextauth"
               and "POPULATED session" in x["title"] for x in f)


def test_callbackurl_open_redirect_flagged(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if "callbackUrl=" in url and "evil.example.org" in url:
            return (302, {"location": "https://evil.example.org/cb"}, b"")
        return (404, {}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_nextauth("https://t")
    assert any(x["category"] == "oauth-redirect" and "callbackUrl open redirect" in x["title"] for x in f)


def test_callbackurl_bounced_back_not_flagged(monkeypatch):
    # signin redirects back to its own host → safe, not an open redirect.
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if "callbackUrl=" in url:
            return (302, {"location": "https://t/login"}, b"")
        return (404, {}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    assert not [x for x in b.detect_nextauth("https://t") if x["category"] == "oauth-redirect"]


def test_not_nextauth_is_silent(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (404, {}, b"not here"))
    assert b.detect_nextauth("https://t") == []


def test_loc_host_handles_protocol_relative():
    assert b._loc_host("//evil.example.org/x") == "evil.example.org"
    assert b._loc_host("https://evil.example.org:443/x") == "evil.example.org"
    assert b._loc_host("https://user@evil.example.org/x") == "evil.example.org"
