"""Tests for the SSTI active detector — no network, http_get is monkeypatched."""

from bounty_recon.detect import ssti


def test_ssti_confirms_on_evaluated_canary(monkeypatch):
    """Server echoes the marker-wrapped value, computing 7*7 -> 49 only when the
    template braces are present; the literal control stays uncomputed."""
    def fake_get(url, timeout=8, **kw):
        # pull the injected value out of the query string
        from urllib.parse import urlsplit, parse_qs
        val = parse_qs(urlsplit(url).query).get("name", [""])[0]
        # evaluate ONLY the real template canary "{{7*7}}" (Jinja2/Twig)
        body = val.replace("{{7*7}}", "49")
        return 200, {}, body.encode()

    monkeypatch.setattr(ssti, "http_get", fake_get)
    fs = ssti.run("https://x.com/p?name=hi")
    assert fs and fs[0].severity == "High"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.ssti"
    assert fs[0].cwe == "CWE-1336"
    assert "ssti" in fs[0].tags
    assert "49" in fs[0].evidence


def test_ssti_no_finding_on_plain_reflection(monkeypatch):
    """Server reflects the payload verbatim (no template evaluation) -> no finding."""
    def fake_get(url, timeout=8, **kw):
        from urllib.parse import urlsplit, parse_qs
        val = parse_qs(urlsplit(url).query).get("name", [""])[0]
        return 200, {}, val.encode()   # echoed, never computed

    monkeypatch.setattr(ssti, "http_get", fake_get)
    assert ssti.run("https://x.com/p?name=hi") == []


def test_ssti_no_query_returns_empty(monkeypatch):
    # should not even call http_get
    monkeypatch.setattr(ssti, "http_get",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("called")))
    assert ssti.run("https://x.com/nopath") == []
