"""PII / secret response scanner. http_get monkeypatched."""

from bounty_recon.detect import pii


def _patch(monkeypatch, body, ctype="application/json", status=200):
    monkeypatch.setattr(pii, "http_get",
                        lambda url, follow=True, timeout=8, **kw: (status, {"content-type": ctype}, body))


def test_aws_key_is_high(monkeypatch):
    _patch(monkeypatch, b'{"k":"AKIAIOSFODNN7EXAMPLE"}')
    fs = pii.run("https://x.com/api/config")
    assert any(f.severity == "High" and "AWS access key" in f.title for f in fs)


def test_private_key_is_critical(monkeypatch):
    _patch(monkeypatch, b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...", ctype="text/plain")
    fs = pii.run("https://x.com/key")
    assert fs and fs[0].severity == "Critical"


def test_emails_in_json_reported(monkeypatch):
    _patch(monkeypatch, b'[{"email":"a@corp.com"},{"email":"b@corp.com"},{"email":"c@corp.com"}]')
    fs = pii.run("https://x.com/api/users")
    assert any("Email addresses" in f.title for f in fs)


def test_email_in_html_appshell_not_reported(monkeypatch):
    _patch(monkeypatch, b"<!doctype html><html>contact support@corp.com</html>", ctype="text/html")
    assert pii.run("https://x.com/") == []


def test_luhn_valid_card_reported_invalid_not(monkeypatch):
    _patch(monkeypatch, b'{"card":"4111111111111111"}')   # valid Visa test number
    assert any("card" in f.title.lower() for f in pii.run("https://x.com/api/pay"))
    _patch(monkeypatch, b'{"card":"4111111111111112"}')   # fails Luhn
    assert not any("card" in f.title.lower() for f in pii.run("https://x.com/api/pay"))


def test_ssn_reported(monkeypatch):
    _patch(monkeypatch, b'{"ssn":"123-45-6789"}')
    assert any("SSN" in f.title for f in pii.run("https://x.com/api/profile"))
