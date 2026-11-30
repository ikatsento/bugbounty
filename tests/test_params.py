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


def test_surface_map_groups_by_class():
    urls = [
        "https://x.com/s?url=http://e",   # ssrf/redirect
        "https://x.com/i?id=1",           # sqli/idor
        "https://x.com/x?q=hi",           # xss
    ]
    surf = P.surface_map(urls)
    assert "ssrf" in surf and "sqli" in surf and "xss" in surf
    assert all(isinstance(v, list) and v for v in surf.values())
