"""Tests for JS intelligence: endpoint + bucket extraction from JS (offline)."""

from bounty_recon.recon import jsintel


def test_jsintel_extracts_api_endpoints_and_buckets(monkeypatch):
    html = (b'<html><head>'
            b'<script src="/static/app.js"></script>'
            b'<script src="https://cdn.other.com/x.js"></script>'  # cross-host: skipped
            b'</head><body>see https://acme-prod.s3.amazonaws.com/f</body></html>')
    appjs = (b'const api="/api/v2/users?id=1";fetch("/admin/settings");'
             b'var b="https://storage.googleapis.com/acme-dumps/db.sql";'
             b'load("/static/logo.svg");')  # svg path must be ignored

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if url == "https://ex.com":
            return 200, {"Content-Type": "text/html"}, html
        if url.endswith("/static/app.js"):
            return 200, {"Content-Type": "application/javascript"}, appjs
        return 404, {}, b""

    monkeypatch.setattr(jsintel, "http_get", fake_get)
    out = jsintel.harvest(["https://ex.com"])
    eps = out["endpoints"]
    assert "https://ex.com/api/v2/users?id=1" in eps
    assert "https://ex.com/admin/settings" in eps
    assert not any(e.endswith(".svg") for e in eps)
    # only same-host JS was fetched
    assert out["js"] == ["https://ex.com/static/app.js"]
    # bucket references pulled from both HTML and JS
    assert any("s3.amazonaws.com" in b for b in out["buckets"])
    assert any("storage.googleapis.com" in b for b in out["buckets"])


def test_jsintel_handles_dead_host(monkeypatch):
    def boom(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        raise ConnectionError("down")
    monkeypatch.setattr(jsintel, "http_get", boom)
    out = jsintel.harvest(["https://ex.com"])
    assert out == {"endpoints": [], "buckets": [], "js": []}
