"""Tests for the SSRF active detector (no network)."""

from bounty_recon.detect import ssrf


def test_ssrf_confirmed_on_metadata_reflection(monkeypatch):
    def fake_get(url, timeout=8, **kw):
        # Server is vulnerable: it fetches the 169.254.169.254 metadata endpoint
        # and reflects its content back in the response body.
        if "169.254.169.254" in url:
            return 200, {}, (b'{"instance-id": "i-0abc123", '
                             b'"ami-id": "ami-0def456"}')
        return 200, {}, b"<html>normal page</html>"

    monkeypatch.setattr(ssrf, "http_get", fake_get)
    fs = ssrf.run("https://x.com/fetch?url=https://example.com/image.png")
    assert fs
    assert fs[0].severity == "Critical"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.ssrf"
    assert fs[0].cwe == "CWE-918"
    assert fs[0].tags == ["ssrf"]
    assert any(m in fs[0].evidence for m in ("instance-id", "ami-id"))


def test_ssrf_no_finding_on_payload_reflection_only(monkeypatch):
    def fake_get(url, timeout=8, **kw):
        # Server merely echoes the payload URL back — no metadata content.
        # This must NOT be reported (no blind / reflection-only FPs).
        return 200, {}, ("You requested: " + url).encode()

    monkeypatch.setattr(ssrf, "http_get", fake_get)
    fs = ssrf.run("https://x.com/fetch?url=https://example.com/image.png")
    assert fs == []


def test_ssrf_empty_without_query():
    assert ssrf.run("https://x.com/fetch") == []
