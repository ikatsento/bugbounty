"""Tests for the XXE active detector (no network)."""

from bounty_recon.detect import xxe


def test_xxe_confirmed_critical_on_passwd_echo(monkeypatch):
    def fake_get(url, headers=None, method="GET", body=None, follow=True, timeout=8, **kw):
        # The vulnerable endpoint reflects the resolved external entity.
        return 200, {}, b"<foo>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:</foo>"

    monkeypatch.setattr(xxe, "http_get", fake_get)
    fs = xxe.run("https://x.com/api/xml")
    assert fs
    assert fs[0].severity == "Critical"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.xxe"
    assert fs[0].cwe == "CWE-611"
    assert fs[0].tags == ["xxe"]
    assert "api/xml" in fs[0].target
    # Breaks on first confirmed — exactly one finding.
    assert len(fs) == 1


def test_xxe_no_finding_on_normal_pages(monkeypatch):
    def fake_get(url, headers=None, method="GET", body=None, follow=True, timeout=8, **kw):
        return 200, {}, b"<html><body>welcome home</body></html>"

    monkeypatch.setattr(xxe, "http_get", fake_get)
    assert xxe.run("https://x.com/api") == []


def test_xxe_generic_200_is_not_a_finding(monkeypatch):
    def fake_get(url, headers=None, method="GET", body=None, follow=True, timeout=8, **kw):
        return 200, {}, b'{"ok": true, "message": "accepted"}'

    monkeypatch.setattr(xxe, "http_get", fake_get)
    assert xxe.run("https://x.com/api") == []


def test_xxe_error_without_file_content_is_not_critical(monkeypatch):
    def fake_get(url, headers=None, method="GET", body=None, follow=True, timeout=8, **kw):
        # Parser rejects the DOCTYPE but no file is read back.
        return 400, {}, b"org.xml.sax.SAXParseException: DOCTYPE is disallowed"

    monkeypatch.setattr(xxe, "http_get", fake_get)
    fs = xxe.run("https://x.com/api")
    # No confirmed/Critical finding — the entity never resolved.
    assert all(f.severity != "Critical" for f in fs)
    assert all(f.confidence != "confirmed" for f in fs)
    # Optional conservative surface note, if emitted, must be Low/tentative.
    for f in fs:
        assert f.severity == "Low"
        assert f.confidence == "tentative"
        assert f.detector == "detect.xxe"


def test_xxe_http_errors_are_swallowed(monkeypatch):
    def fake_get(url, headers=None, method="GET", body=None, follow=True, timeout=8, **kw):
        raise ConnectionError("boom")

    monkeypatch.setattr(xxe, "http_get", fake_get)
    assert xxe.run("https://x.com/api") == []
