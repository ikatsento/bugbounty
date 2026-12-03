"""Layer 2 evasive injection + CVE-2026-44573 /_next/data auth-bypass."""

import bounty_recon as b

CF = (403, {"cf-ray": "x"}, b"Attention Required! | Cloudflare")
PASSWD = (200, {}, b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" + b"x" * 100)


# ── Layer 2: evasive injection ───────────────────────────────────────────────
def test_evasive_lfi_lands_through_waf(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)

    def fake(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        # raw traversal blocked; a nested/encoded mutation reaches origin + reads passwd
        if "..%2f" in url or "....//" in url or "%2e%2e" in url or "%252f" in url:
            return PASSWD
        if "passwd" in url or "%2fetc" in url.lower() or "etc%2f" in url.lower():
            return CF            # raw (single-encoded) is WAF-blocked
        return (404, {}, b"nope")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.run_evasive_injection("https://t/view?file=x")
    assert any(x["category"] == "lfi" and "WAF-evasion" in x["title"] for x in f)


def test_evasive_requires_active(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", False)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: CF)
    assert b.run_evasive_injection("https://t/view?file=x") == []


def test_evasive_silent_when_raw_not_blocked(monkeypatch):
    # Nothing is WAF-blocked → the deep engine owns it → evasive module stays quiet.
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, {}, b"ok, nothing sensitive"))
    assert b.run_evasive_injection("https://t/view?file=x") == []


# ── CVE-2026-44573 /_next/data auth bypass ───────────────────────────────────
HOME = (200, {}, b'<html><script id="__NEXT_DATA__">{"buildId":"aB3xKk9","props":{}}</script></html>')
PROPS = (200, {"content-type": "application/json"}, b'{"pageProps":{"user":{"id":1,"email":"victim@x.com"}}}')


def test_next_data_bypass_confirmed(monkeypatch):
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if url.endswith("__NEXT_DATA__") or url == "https://t" or url == "https://t/":
            return HOME
        if "/_next/data/aB3xKk9/dashboard.json" in url:
            return PROPS                               # data route leaks props
        if url.rstrip("/").endswith("/dashboard"):
            return (302, {"location": "/login"}, b"")  # HTML route is gated
        return (404, {}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_nextjs_data_bypass("https://t", gated_paths=["https://t/dashboard"])
    assert f and "CVE-2026-44573" in f[0]["title"] and f[0]["severity"] == "High"


def test_next_data_not_flagged_when_html_route_open(monkeypatch):
    # Data route serves props BUT the HTML route is also public → not a bypass.
    def fake(url, headers=None, follow=True, timeout=None, **k):
        if url in ("https://t", "https://t/"):
            return HOME
        if "/_next/data/aB3xKk9/dashboard.json" in url:
            return PROPS
        if url.rstrip("/").endswith("/dashboard"):
            return (200, {}, b"<html>public dashboard</html>")   # not gated
        return (404, {}, b"")
    monkeypatch.setattr(b, "http_get", fake)
    assert b.detect_nextjs_data_bypass("https://t", gated_paths=["https://t/dashboard"]) == []


def test_next_data_no_buildid_bails(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, {}, b"<html>no next data</html>"))
    assert b.detect_nextjs_data_bypass("https://t", gated_paths=["https://t/dashboard"]) == []
