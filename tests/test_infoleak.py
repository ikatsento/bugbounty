"""Tests for the sensitive information-disclosure detector (no network)."""

from bounty_recon.detect import infoleak


def _patch(monkeypatch, status, resp_headers, body):
    def fake_get(url, headers=None, follow=True, timeout=None, **kw):
        return status, dict(resp_headers), body
    monkeypatch.setattr(infoleak, "http_get", fake_get)


def test_python_traceback_medium_cwe209(monkeypatch):
    body = (
        b"Traceback (most recent call last):\n"
        b'  File "/srv/app/views.py", line 42, in handler\n'
        b"    do_thing()\n"
        b"ZeroDivisionError: division by zero\n"
    )
    _patch(monkeypatch, 500, {"Content-Type": "text/plain"}, body)
    fs = infoleak.run("https://x.com/boom")
    assert fs
    f = next(f for f in fs if f.cwe == "CWE-209")
    assert f.severity == "Medium"
    assert f.detector == "detect.infoleak"
    assert f.target == "https://x.com/boom"
    assert "Traceback" in f.evidence


def test_private_key_critical(monkeypatch):
    body = (
        b"-----BEGIN RSA PRIVATE KEY-----\n"
        b"MIIEpAIBAAKCAQEA0abcdef...\n"
        b"-----END RSA PRIVATE KEY-----\n"
    )
    _patch(monkeypatch, 200, {"Content-Type": "text/plain"}, body)
    fs = infoleak.run("https://x.com/key.pem")
    assert fs
    f = next(f for f in fs if f.cwe == "CWE-321")
    assert f.severity == "Critical"
    assert f.confidence == "confirmed"
    assert "PRIVATE KEY" in f.evidence


def test_django_debug_page_high(monkeypatch):
    body = (
        b"<html><body><h1>DisallowedHost</h1>"
        b"<p>You're seeing this error because you have DEBUG = True in your "
        b"Django settings file.</p></body></html>"
    )
    _patch(monkeypatch, 500, {"Content-Type": "text/html"}, body)
    fs = infoleak.run("https://x.com/")
    assert fs
    f = next(f for f in fs if f.cwe == "CWE-489")
    assert f.severity == "High"
    assert f.title == "Debug mode enabled"


def test_clean_page_returns_empty(monkeypatch):
    body = (
        b"<!doctype html><html><head><title>Welcome</title></head>"
        b"<body><h1>Our Product</h1><p>Sign up today.</p></body></html>"
    )
    _patch(monkeypatch, 200, {"Content-Type": "text/html"}, body)
    assert infoleak.run("https://x.com/") == []


def test_directory_listing_medium_cwe548(monkeypatch):
    body = (
        b"<html><head><title>Index of /uploads</title></head>"
        b"<body><h1>Index of /uploads</h1><pre>"
        b'<a href="a.txt">a.txt</a></pre></body></html>'
    )
    _patch(monkeypatch, 200, {"Content-Type": "text/html"}, body)
    fs = infoleak.run("https://x.com/uploads/")
    assert fs
    f = next(f for f in fs if f.cwe == "CWE-548")
    assert f.severity == "Medium"
    assert f.title == "Directory listing exposed"
