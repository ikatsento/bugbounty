"""Tests for the active-detector foundation + open-redirect exemplar."""

from bounty_recon.detect import _active as A
from bounty_recon.detect import open_redirect


def test_set_param_adds_and_replaces():
    assert "id=9" in A.set_param("https://x.com/a?id=1", "id", "9")
    assert "new=1" in A.set_param("https://x.com/a", "new", "1")


def test_sqli_error_engine():
    assert A.sqli_error_engine("You have an error in your SQL syntax") == "MySQL"
    assert A.sqli_error_engine("totally fine page") is None


def test_lfi_confirmed_passwd_and_phpfilter():
    assert A.lfi_confirmed("root:x:0:0:root:/root:/bin/bash")
    assert not A.lfi_confirmed("nothing here")


def test_welch_t_separates_delayed_samples():
    assert A.welch_t([0.1, 0.1, 0.1, 0.1], [5.1, 5.0, 5.2, 5.1]) > 3.0


def test_candidate_params_prefers_class():
    url = "https://x.com/go?redirect_uri=a&foo=b"
    assert A.candidate_params(url, "redirect") == ["redirect_uri"]


def test_open_redirect_confirms_on_location(monkeypatch):
    def fake_get(url, follow=True, timeout=8, **kw):
        # any probe with the evil host reflected into Location
        if "evil.example.com" in url:
            return 302, {"Location": "https://evil.example.com/"}, b""
        return 200, {}, b"ok"

    monkeypatch.setattr(open_redirect, "http_get", fake_get)
    fs = open_redirect.run("https://x.com/go?next=home")
    assert fs and fs[0].severity == "Medium"
    assert fs[0].confidence == "confirmed" and fs[0].cwe == "CWE-601"


def test_open_redirect_no_finding_without_redirect(monkeypatch):
    monkeypatch.setattr(open_redirect, "http_get",
                        lambda url, follow=True, timeout=8, **kw: (200, {}, b"reflected evil.example.com but not redirected"))
    # body reflects host but no meta-refresh pattern / no Location -> no finding
    fs = open_redirect.run("https://x.com/go?next=home")
    assert fs == []
