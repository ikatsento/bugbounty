"""Browser-login session capture. The browser itself isn't unit-tested; the
pure cookie-handling (scope filtering, header rendering, scope guard) is."""

import pytest

from bounty_recon import scope as _scope
from bounty_recon.core.login import (
    capture_session,
    cookies_to_header,
    filter_cookies,
)


def _scope_for(host):
    return _scope.Scope.from_lines([host], source="<test>")


def test_filter_cookies_keeps_target_parent_drops_third_party():
    # Login host is app.target.com; scope is exactly that host.
    sc = _scope_for("app.target.com")
    raw = [
        {"name": "session", "value": "abc", "domain": "app.target.com"},  # host-only
        {"name": "sso", "value": "s", "domain": ".target.com"},           # parent -> sent to host
        {"name": "ga", "value": "track", "domain": ".google-analytics.com"},
        {"name": "oauth", "value": "x", "domain": "accounts.google.com"}, # SSO bounce
    ]
    out = filter_cookies(raw, sc.allows, host="app.target.com")
    assert out == {"session": "abc", "sso": "s"}
    assert "ga" not in out and "oauth" not in out


def test_filter_cookies_sibling_host_not_sent_but_in_scope_kept():
    # Wildcard scope: a cookie for a sibling in-scope host is kept via allows(),
    # even though the login host would not be sent it.
    sc = _scope.Scope.from_lines(["*.target.com"], source="<test>")
    raw = [
        {"name": "a", "value": "1", "domain": "api.target.com"},
        {"name": "b", "value": "2", "domain": "evil.com"},
    ]
    out = filter_cookies(raw, sc.allows, host="app.target.com")
    assert out == {"a": "1"}


def test_filter_cookies_last_name_wins_and_skips_nameless():
    sc = _scope_for("t.com")
    raw = [
        {"name": "id", "value": "1", "domain": "t.com"},
        {"name": "id", "value": "2", "domain": "t.com"},
        {"value": "nameless", "domain": "t.com"},
    ]
    assert filter_cookies(raw, sc.allows, host="t.com") == {"id": "2"}


def test_cookies_to_header():
    assert cookies_to_header({"a": "1", "b": "2"}) == "a=1; b=2"
    assert cookies_to_header({}) == ""


def test_capture_rejects_out_of_scope_login_url():
    sc = _scope_for("target.com")
    with pytest.raises(ValueError):
        capture_session("https://evil.com/login", sc.allows)


def test_capture_missing_playwright_raises_runtimeerror(monkeypatch):
    # Force the import inside capture_session to fail, in-scope URL.
    import builtins
    sc = _scope_for("target.com")
    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name.startswith("playwright"):
            raise ImportError("no playwright")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError) as ei:
        capture_session("https://target.com/login", sc.allows)
    assert "Playwright is not installed" in str(ei.value)
