"""Regression: open-redirect must flag the real destination host, not a
substring of the Location (the callbackUrl false positive seen on a live SPA)."""

from bounty_recon.detect import open_redirect as orr
from bounty_recon.detect.open_redirect import _dest_host, _redirects_to_evil


def test_dest_host_bypass_forms_resolve_to_evil():
    for loc in ("https://evil.example.com", "//evil.example.com",
                "https:evil.example.com", "/\\evil.example.com",
                "\\/\\/evil.example.com", "https://evil.example.com%2f..",
                "https://user@evil.example.com/", "http://evil.example.com:8080/x"):
        assert _dest_host(loc).endswith("evil.example.com"), loc
        assert _redirects_to_evil(302, {"Location": loc}, b"")


def test_callbackurl_substring_is_not_a_redirect():
    # real same-origin redirect to /login carrying evil only inside callbackUrl
    loc = ("https://cody.fluttercee.com/login?callbackUrl="
           "%2Fb%3Fa%3Dhttps%253A%252F%252Fevil.example.com%26b%3D2")
    assert _dest_host(loc) == "cody.fluttercee.com"
    assert _redirects_to_evil(307, {"Location": loc}, b"") is None


def test_relative_and_path_host_not_flagged():
    assert _redirects_to_evil(302, {"Location": "/login?next=//evil.example.com"}, b"") is None
    assert _redirects_to_evil(302, {"Location": "https://safe.com/evil.example.com/p"}, b"") is None


def test_end_to_end_no_fp(monkeypatch):
    # server 307s to same-origin /login echoing the payload in callbackUrl
    def fake(url, follow=False, timeout=8, **kw):
        loc = f"https://cody.fluttercee.com/login?callbackUrl={url}"
        return 307, {"Location": loc}, b""
    monkeypatch.setattr(orr, "http_get", fake)
    assert orr.run("https://cody.fluttercee.com/b?a=1&b=2&c=3") == []
