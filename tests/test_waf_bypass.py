"""WAF payload-bypass prover + mutation engine.

Fires ONLY when the raw payload is WAF-blocked AND a mutation reaches origin.
"""

import bounty_recon as b

CF_BLOCK = (403, {"cf-ray": "abc"}, b"Attention Required! | Cloudflare")
ORIGIN_OK = (200, {}, b"<html>search results</html>" + b"x" * 200)


def test_mutations_are_bounded_and_ordered():
    m = b.waf_evade_mutations("<script>alert(1)</script>")
    assert m[0] == "<script>alert(1)</script>"          # raw first
    assert len(m) == len(set(m))                        # deduped
    assert any("%3C" in v or "%3c" in v for v in m)     # url-encoded present
    assert any(v != v.lower() and v != v.upper() for v in m)  # case variant present


def test_traversal_mutations_include_nested_and_encoded():
    m = b.waf_evade_mutations("../../../../etc/passwd")
    assert any("..%2f" in v for v in m)
    assert any("....//" in v for v in m)


def test_waf_bypass_confirmed_when_mutation_reaches_origin(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)

    def fake(url, headers=None, follow=True, timeout=None, **k):
        # raw canary (single url-encoded dangerous chars) is blocked; a double-encoded
        # / case / parser variant reaches origin.
        if "%253C" in url or "%2F" in url.upper() or "ScRiPt" in url or "/**/" in url or "%u00" in url:
            return ORIGIN_OK
        return CF_BLOCK
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_waf_bypass("https://t/search")
    assert f and f[0]["category"] == "waf-bypass" and f[0]["severity"] == "Low"


def test_waf_bypass_silent_when_nothing_blocked(monkeypatch):
    # WAF never blocks → nothing to bypass → no finding (no FP).
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: ORIGIN_OK)
    assert b.detect_waf_bypass("https://t/search") == []


def test_waf_bypass_silent_when_everything_blocked(monkeypatch):
    # WAF blocks raw AND every mutation → not evadable → no finding.
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: CF_BLOCK)
    assert b.detect_waf_bypass("https://t/search") == []


def test_waf_bypass_requires_active(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", False)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: CF_BLOCK)
    assert b.detect_waf_bypass("https://t/search") == []
