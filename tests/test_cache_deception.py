"""Web Cache Deception detector — must fire on cacheable path-confusion but NOT
on an SPA catch-all (the hard false-positive case)."""

import bounty_recon as b

DYNPAGE = b"<html>Account of alice - balance 4213.55 - token abcdef" + b"z" * 300 + b"</html>"
CATCH   = b"<html><div id=app></div><script src=/main.js></script></html>" + b"q" * 300
REALCSS = b"body{margin:0}" + b"/* css */" * 60


def _get(page=DYNPAGE, variant=DYNPAGE, catchall=CATCH, vheaders=None):
    vheaders = vheaders if vheaders is not None else {"cache-control": "public, max-age=600"}

    def fake(url, headers=None, follow=True, timeout=None, **k):
        if "doesnotexist" in url:
            return (200, {}, catchall)
        if ".css" in url or ".js" in url or ";" in url or "%2e" in url:
            return (200, vheaders, variant)
        return (200, {}, page)
    return fake


def test_wcd_cacheable_path_confusion_is_flagged(monkeypatch):
    monkeypatch.setattr(b, "http_get", _get())
    f = b.detect_web_cache_deception("https://t/account")
    assert f and f[0]["category"] == "cache-deception"
    assert f[0]["severity"] == "Medium"


def test_wcd_spa_catchall_is_not_flagged(monkeypatch):
    # The .css variant returns the SPA catch-all (same as a random path) -> not WCD.
    monkeypatch.setattr(b, "http_get", _get(page=DYNPAGE, variant=CATCH, catchall=CATCH))
    assert b.detect_web_cache_deception("https://t/account") == []


def test_wcd_real_static_asset_is_not_flagged(monkeypatch):
    # .css returns an actual stylesheet (body differs from the page) -> no confusion.
    monkeypatch.setattr(b, "http_get", _get(variant=REALCSS))
    assert b.detect_web_cache_deception("https://t/account") == []


def test_wcd_non_cacheable_is_not_flagged(monkeypatch):
    # Path confusion present, but response is explicitly private/no-store -> no WCD.
    monkeypatch.setattr(b, "http_get", _get(vheaders={"cache-control": "private, no-store"}))
    assert b.detect_web_cache_deception("https://t/account") == []


def test_wcd_base_is_catchall_bails(monkeypatch):
    # If the base path itself is the SPA catch-all, prove nothing.
    monkeypatch.setattr(b, "http_get", _get(page=CATCH, variant=CATCH, catchall=CATCH))
    assert b.detect_web_cache_deception("https://t/account") == []
