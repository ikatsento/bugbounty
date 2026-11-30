"""Tests for the JavaScript source-map exposure detector (no network)."""

from bounty_recon.detect import sourcemap

_PAGE = b'<html><body><script src="/static/app.js"></script></body></html>'
_VALID_MAP = b'{"version":3,"sources":["webpack://./src/secret.js"],"mappings":"AAAA"}'
_APP_SHELL = b'<!doctype html><html><head><title>SPA</title></head><body>app</body></html>'


def test_confirmed_medium_on_valid_map(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        if url == "https://x.com/":
            return 200, {"content-type": "text/html"}, _PAGE
        if url == "https://x.com/static/app.js":
            return 200, {"content-type": "application/javascript"}, b"console.log(1)"
        if url == "https://x.com/static/app.js.map":
            return 200, {"content-type": "application/json"}, _VALID_MAP
        return 404, {}, b""

    monkeypatch.setattr(sourcemap, "http_get", fake_get)
    fs = sourcemap.run("https://x.com/")
    assert len(fs) == 1
    f = fs[0]
    assert f.severity == "Medium"
    assert f.confidence == "confirmed"
    assert f.detector == "detect.sourcemap"
    assert f.cwe == "CWE-540"
    assert f.tags == ["sourcemap", "info-leak"]
    assert "https://x.com/static/app.js.map" in f.evidence
    assert "1 sources" in f.evidence
    assert f.target == "https://x.com/static/app.js.map"


def test_no_finding_on_spa_app_shell(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        if url == "https://x.com/":
            return 200, {"content-type": "text/html"}, _PAGE
        if url == "https://x.com/static/app.js":
            return 200, {"content-type": "application/javascript"}, b"console.log(1)"
        # SPA catch-all serves the HTML app shell with a 200 for the .map path.
        if url == "https://x.com/static/app.js.map":
            return 200, {"content-type": "text/html"}, _APP_SHELL
        return 404, {}, b""

    monkeypatch.setattr(sourcemap, "http_get", fake_get)
    assert sourcemap.run("https://x.com/") == []


def test_no_finding_when_no_map_anywhere(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        if url == "https://x.com/":
            return 200, {"content-type": "text/html"}, _PAGE
        if url == "https://x.com/static/app.js":
            return 200, {"content-type": "application/javascript"}, b"console.log(1)"
        # No .map served anywhere.
        return 404, {}, b"not found"

    monkeypatch.setattr(sourcemap, "http_get", fake_get)
    assert sourcemap.run("https://x.com/") == []


def test_sourcemapping_comment_resolved(monkeypatch):
    """A //# sourceMappingURL comment pointing at a differently-named map."""
    calls = []

    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        calls.append(url)
        if url == "https://x.com/":
            return 200, {}, _PAGE
        if url == "https://x.com/static/app.js":
            js = b"console.log(1)\n//# sourceMappingURL=app.min.js.map\n"
            return 200, {}, js
        if url == "https://x.com/static/app.min.js.map":
            return 200, {}, _VALID_MAP
        return 404, {}, b""

    monkeypatch.setattr(sourcemap, "http_get", fake_get)
    fs = sourcemap.run("https://x.com/")
    assert len(fs) == 1
    assert fs[0].target == "https://x.com/static/app.min.js.map"
    # The comment-resolved candidate is tried before the naive .map guess.
    assert "https://x.com/static/app.min.js.map" in calls


def test_secret_in_sources_content_yields_extra_finding(monkeypatch):
    map_with_secret = (
        b'{"version":3,"sources":["webpack://./src/aws.js"],'
        b'"sourcesContent":["const key = \\"AKIAIOSFODNN7EXAMPLE\\";"],'
        b'"mappings":"AAAA"}'
    )

    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        if url == "https://x.com/":
            return 200, {}, _PAGE
        if url == "https://x.com/static/app.js":
            return 200, {}, b"console.log(1)"
        if url == "https://x.com/static/app.js.map":
            return 200, {}, map_with_secret
        return 404, {}, b""

    monkeypatch.setattr(sourcemap, "http_get", fake_get)
    fs = sourcemap.run("https://x.com/")
    # One sourcemap finding + one AWS key secret finding.
    assert len(fs) == 2
    sm = [f for f in fs if f.detector == "detect.sourcemap"]
    sec = [f for f in fs if f.detector == "detect.secrets"]
    assert len(sm) == 1
    assert sm[0].evidence.endswith("sourcesContent present).")
    assert len(sec) == 1
    assert sec[0].severity == "Critical"
    assert "AWS Access Key" in sec[0].title
    # Secret is masked, never the raw credential.
    assert "AKIAIOSFODNN7EXAMPLE" not in sec[0].evidence


def test_only_one_finding_per_map_dedup(monkeypatch):
    """Two script tags resolving to the same map produce a single finding."""
    page = (b'<html><script src="/static/app.js"></script>'
            b'<script src="/static/app.js"></script></html>')

    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        if url == "https://x.com/":
            return 200, {}, page
        if url == "https://x.com/static/app.js":
            return 200, {}, b"console.log(1)"
        if url == "https://x.com/static/app.js.map":
            return 200, {}, _VALID_MAP
        return 404, {}, b""

    monkeypatch.setattr(sourcemap, "http_get", fake_get)
    fs = sourcemap.run("https://x.com/")
    assert len(fs) == 1
