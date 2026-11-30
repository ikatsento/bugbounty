"""Tests for the LFI / path-traversal active detector (no network)."""

from bounty_recon.detect import lfi


def test_lfi_confirmed_on_passwd_content(monkeypatch):
    def fake_get(url, timeout=8, **kw):
        if "etc" in url.lower() and "passwd" in url.lower():
            return 200, {}, b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"
        return 200, {}, b"<html>normal</html>"

    monkeypatch.setattr(lfi, "http_get", fake_get)
    fs = lfi.run("https://x.com/page?file=home")
    assert fs
    assert fs[0].severity == "High"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.lfi"
    assert fs[0].cwe == "CWE-98"
    assert fs[0].tags == ["lfi", "path-traversal"]


def test_lfi_no_finding_on_normal_page(monkeypatch):
    monkeypatch.setattr(lfi, "http_get",
                        lambda url, timeout=8, **kw: (200, {}, b"<html><body>welcome</body></html>"))
    fs = lfi.run("https://x.com/page?file=home")
    assert fs == []


def test_lfi_empty_without_query():
    assert lfi.run("https://x.com/page") == []
