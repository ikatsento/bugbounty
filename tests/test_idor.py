"""IDOR / BOLA detector. http_get monkeypatched; HTTP_CFG for session B."""

from bounty_recon.detect import idor

_J = {"content-type": "application/json"}


def test_single_session_idor_candidate(monkeypatch):
    def fake(url, headers=None, follow=False, timeout=8, **kw):
        if url.endswith("/api/orders/5"):
            return 200, _J, b'{"id":5,"total":100,"owner":"me"}'
        if url.endswith("/api/orders/6"):
            return 200, _J, b'{"id":6,"total":999,"owner":"someone-else"}'
        return 404, _J, b'{"error":"not found"}'
    monkeypatch.setattr(idor, "http_get", fake)
    fs = idor.run("https://x.com/api/orders/5")
    assert fs and fs[0].cwe == "CWE-639" and fs[0].confidence == "tentative"
    assert "IDOR" in fs[0].title


def test_two_session_bola_confirmed(monkeypatch):
    obj = b'{"id":5,"ssn":"secret","owner":"userA"}'

    def fake(url, headers=None, follow=False, timeout=8, **kw):
        # both identities get A's object -> BOLA
        return 200, _J, obj
    monkeypatch.setattr(idor, "http_get", fake)
    monkeypatch.setitem(idor.HTTP_CFG, "auth_headers_b", {"Cookie": "session=B"})
    fs = idor.run("https://x.com/api/orders/5")
    assert fs and fs[0].severity == "High" and fs[0].confidence == "confirmed"
    assert "BOLA" in fs[0].title
    monkeypatch.setitem(idor.HTTP_CFG, "auth_headers_b", {})


def test_no_owned_id_no_finding(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("should not probe a URL with no ownership id")
    monkeypatch.setattr(idor, "http_get", boom)
    assert idor.run("https://x.com/api/features") == []
    assert idor.run("https://x.com/static/app.js?v=3") == []


def test_appshell_baseline_skipped(monkeypatch):
    def fake(url, headers=None, follow=False, timeout=8, **kw):
        return 200, {"content-type": "text/html"}, b"<!doctype html><html>app</html>"
    monkeypatch.setattr(idor, "http_get", fake)
    assert idor.run("https://x.com/api/orders/5") == []


def test_query_param_id_detected(monkeypatch):
    def fake(url, headers=None, follow=False, timeout=8, **kw):
        if "user_id=5" in url:
            return 200, _J, b'{"user_id":5,"name":"A"}'
        if "user_id=6" in url or "user_id=4" in url:
            return 200, _J, b'{"user_id":6,"name":"B"}'
        return 404, _J, b'{}'
    monkeypatch.setattr(idor, "http_get", fake)
    fs = idor.run("https://x.com/api/profile?user_id=5")
    assert fs and "IDOR" in fs[0].title
