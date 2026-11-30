"""Tests for parameter extraction + vuln-class classification."""

from bounty_recon.recon import params as P


def test_params_of():
    assert P.params_of("https://x.com/a?id=1&q=2&id=3") == ["id", "q"]
    assert P.params_of("https://x.com/a") == []


def test_classify_param():
    assert "sqli" in P.classify_param("id")
    assert "redirect" in P.classify_param("redirect_uri")
    assert "ssrf" in P.classify_param("url")
    assert P.classify_param("totally_unknown_param_xyz") == []


def test_classify_url():
    cls = P.classify_url("https://x.com/p?redirect_uri=a&id=5&foo=1")
    assert "redirect" in cls and "id" in cls.get("sqli", [])
    assert "redirect_uri" in cls["redirect"]


def test_parameterized_dedups():
    urls = [
        "https://x.com/a?id=1",
        "https://x.com/a?id=2",        # same path+paramset -> dup
        "https://x.com/b?q=1",
        "https://x.com/static.js",     # no query -> dropped
    ]
    out = P.parameterized(urls)
    assert len(out) == 2
    assert all("?" in u for u in out)


def test_classify_tokenized_camelcase_and_delimited():
    assert "redirect" in P.classify_param("returnUrl")
    assert "redirect" in P.classify_param("redirect_url")
    assert "idor" in P.classify_param("productId") or "sqli" in P.classify_param("productId")
    # precise: a token-match must not fire on a substring like 'width' containing 'id'
    assert "sqli" not in P.classify_param("width")


def test_junk_params_not_classified():
    assert P.classify_param("v") == []
    assert P.classify_param("utm_source") == []


def test_static_assets_and_junk_dropped():
    urls = [
        "https://x.com/app.js?v=123",       # static + junk -> drop
        "https://x.com/style.css?ver=9",    # static -> drop
        "https://x.com/page?id=5",          # real -> keep
        "https://x.com/track?utm_source=a", # only junk param -> drop
    ]
    out = P.parameterized(urls)
    assert out == ["https://x.com/page?id=5"]


def test_is_static():
    assert P.is_static("https://x.com/a/b/main.js?v=1")
    assert not P.is_static("https://x.com/api/users?id=1")


def test_surface_map_groups_by_class():
    urls = [
        "https://x.com/s?url=http://e",   # ssrf/redirect
        "https://x.com/i?id=1",           # sqli/idor
        "https://x.com/x?q=hi",           # xss
    ]
    surf = P.surface_map(urls)
    assert "ssrf" in surf and "sqli" in surf and "xss" in surf
    assert all(isinstance(v, list) and v for v in surf.values())
