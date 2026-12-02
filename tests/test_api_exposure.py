"""Unauthenticated API-exposure detector. No network: http_get monkeypatched."""

from bounty_recon.detect import api_exposure as ax


def _patch(monkeypatch, status, ctype, body):
    def fake_get(url, follow=True, timeout=8, **kw):
        return status, {"content-type": ctype}, body
    monkeypatch.setattr(ax, "http_get", fake_get)


def test_sensitive_json_unauth_is_high(monkeypatch):
    _patch(monkeypatch, 200, "application/json", b'{"apiKey":"sk-live-123","user":"a"}')
    fs = ax.run("https://x.com/api/settings/credentials")
    assert fs and fs[0].severity == "High" and fs[0].confidence == "firm"
    assert fs[0].cwe == "CWE-306" and "credentials" in fs[0].title


def test_nonsensitive_json_unauth_is_medium_tentative(monkeypatch):
    _patch(monkeypatch, 200, "application/json", b'{"theme":"dark","locale":"en"}')
    fs = ax.run("https://x.com/api/modes")
    assert fs and fs[0].severity == "Medium" and fs[0].confidence == "tentative"


def test_app_shell_html_is_not_a_finding(monkeypatch):
    # SPA catch-all serving its 200 HTML shell for /api/* must NOT be flagged.
    _patch(monkeypatch, 200, "text/html", b"<!doctype html><html><body>app</body></html>")
    assert ax.run("https://x.com/api/memory") == []


def test_401_is_not_a_finding(monkeypatch):
    _patch(monkeypatch, 401, "application/json", b'{"error":"unauthorized"}')
    assert ax.run("https://x.com/api/storage") == []


def test_405_is_not_a_finding(monkeypatch):
    _patch(monkeypatch, 405, "", b"")
    assert ax.run("https://x.com/api/voice/session") == []


def test_stack_trace_5xx_is_low(monkeypatch):
    _patch(monkeypatch, 500, "text/html",
           b"Traceback (most recent call last):\n  File '/usr/local/lib/python3.11/app.py'")
    fs = ax.run("https://x.com/api/features")
    assert fs and fs[0].severity == "Low" and fs[0].cwe == "CWE-209"


def test_non_api_url_is_skipped(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must not probe a non-API static URL")
    monkeypatch.setattr(ax, "http_get", boom)
    assert ax.run("https://x.com/assets/logo.png") == []
    assert ax.run("https://x.com/") == []


def test_probe_is_always_anonymous(monkeypatch):
    # Regression: with a --login session configured, the "unauthenticated"
    # probe must still send NO cookie, i.e. call http_get(no_auth=True).
    # Otherwise an injected session turns a 401 into a 200 -> false positive.
    seen = {}

    def fake_get(url, follow=True, timeout=8, no_auth=False, **kw):
        seen["no_auth"] = no_auth
        return 401, {"content-type": "application/json"}, b'{"error":"unauthenticated"}'

    monkeypatch.setattr(ax, "http_get", fake_get)
    fs = ax.run("https://x.com/api/memory")
    assert seen.get("no_auth") is True          # probed anonymously
    assert fs == []                             # 401 -> correctly no finding
