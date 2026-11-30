"""Tests for the host-header injection detector (no network)."""

from bounty_recon.detect import host_header

_EVIL = "evil-bbhhi.example.com"


def test_confirmed_high_on_location_redirect(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        headers = headers or {}
        # Vulnerable: the X-Forwarded-Host value is baked into an absolute
        # redirect destination.
        if headers.get("X-Forwarded-Host") == _EVIL:
            return 302, {"Location": f"https://{_EVIL}/path"}, b""
        return 200, {}, b"<html>normal page</html>"

    monkeypatch.setattr(host_header, "http_get", fake_get)
    fs = host_header.run("https://x.com/account")
    assert fs
    assert fs[0].severity == "High"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.host_header"
    assert fs[0].cwe == "CWE-644"
    assert fs[0].tags == ["host-header", "injection"]
    assert "X-Forwarded-Host" in fs[0].evidence
    assert "Location" in fs[0].evidence


def test_firm_medium_on_absolute_url_in_body(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        headers = headers or {}
        # Vulnerable: the attacker host surfaces in an absolute reset-link URL
        # in the body (no redirect).
        injected = headers.get("Host") or headers.get("X-Forwarded-Host") \
            or headers.get("X-Forwarded-Server") or headers.get("X-Host")
        if injected == _EVIL:
            body = f'<link href="https://{_EVIL}/reset?token=abc123">'.encode()
            return 200, {}, body
        return 200, {}, b"<html>normal page</html>"

    monkeypatch.setattr(host_header, "http_get", fake_get)
    fs = host_header.run("https://x.com/forgot-password")
    assert fs
    assert fs[0].severity == "Medium"
    assert fs[0].confidence == "firm"
    assert fs[0].detector == "detect.host_header"
    assert fs[0].cwe == "CWE-644"
    assert fs[0].tags == ["host-header", "injection"]
    assert _EVIL in fs[0].evidence


def test_no_finding_when_header_ignored(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        # Server ignores the injected header entirely — attacker host never
        # surfaces anywhere.
        return 200, {}, b"<html><a href='https://x.com/home'>home</a></html>"

    monkeypatch.setattr(host_header, "http_get", fake_get)
    assert host_header.run("https://x.com/account") == []


def test_no_finding_on_plain_text_echo(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        headers = headers or {}
        injected = next((v for v in headers.values() if v == _EVIL), None)
        # Weak reflection: the host is echoed only as plain, non-URL text.
        if injected:
            return 200, {}, f"Your host is: {_EVIL}".encode()
        return 200, {}, b"<html>normal page</html>"

    monkeypatch.setattr(host_header, "http_get", fake_get)
    assert host_header.run("https://x.com/account") == []
