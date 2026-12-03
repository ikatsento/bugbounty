"""active_param_targets must resolve relative endpoints against the base URL and
never hand an out-of-scope / bogus host to the ACTIVE injection engine.

Regression for the live run that fired an SSRF probe at `https://api/features`
(host 'api') and would have probed the third-party `adjara.atlassian.net`.
"""

from urllib.parse import urlsplit
import bounty_recon as b


def _targets(endpoints, params=None):
    r = b.ScanResult(target="cody.fluttercee.com")
    r.endpoints = endpoints
    r.parameters = params or []
    return b.active_param_targets(r, ["https://cody.fluttercee.com"],
                                  "https://cody.fluttercee.com")


def test_relative_endpoint_resolves_against_base():
    t = _targets(["api/features?fresh=1"])
    assert "https://cody.fluttercee.com/api/features?fresh=1" in t
    assert all(urlsplit(u).netloc != "api" for u in t)   # never the bogus 'api' host


def test_out_of_scope_host_is_dropped():
    t = _targets(["https://adjara.atlassian.net/x?y=1",
                  "https://cody.fluttercee.com/a?b=1"])
    hosts = {urlsplit(u).netloc for u in t}
    assert "adjara.atlassian.net" not in hosts
    assert "cody.fluttercee.com" in hosts


def test_in_scope_subdomain_is_kept():
    t = _targets(["https://n8n.cody.fluttercee.com/x?y=1"])
    assert any(urlsplit(u).netloc == "n8n.cody.fluttercee.com" for u in t)


def test_bogus_absolute_host_is_dropped():
    # Absolute URLs whose host has no dot (the old 'https://api/...' bug, or an
    # internal name like redis) are dropped; relative paths resolve to base.
    t = _targets(["http://api/x?y=1", "http://redis:6379/x?y=1"])
    assert t == []


def test_synthesised_urls_stay_in_scope():
    t = _targets(["https://adjara.atlassian.net/api"], params=["id", "q"])
    assert all(urlsplit(u).netloc.endswith("fluttercee.com") for u in t)


# ── injection-surface hygiene: static assets + cache-buster params ───────────
def test_is_static_asset():
    assert b._is_static_asset("https://t/_next/static/chunks/x.js?dpl=abc")
    assert b._is_static_asset("https://t/app.css?v=2")
    assert b._is_static_asset("https://t/logo.png")
    assert not b._is_static_asset("https://t/api/features?fresh=1")
    assert not b._is_static_asset("https://t/search?q=1")


def test_active_targets_drop_static_chunks():
    r = b.ScanResult(target="t.com")
    r.endpoints = [
        "https://t.com/_next/static/chunks/a.js?dpl=zzz",   # static → dropped
        "https://t.com/app.css?v=9",                         # static → dropped
        "https://t.com/api/features?fresh=1",                # real → kept
    ]
    r.parameters = []
    tgts = b.active_param_targets(r, ["https://t.com"], "https://t.com")
    assert "https://t.com/api/features?fresh=1" in tgts
    assert not any("/_next/static/" in u or u.endswith(".css?v=9") for u in tgts)


def test_deep_injection_skips_cachebuster_param(monkeypatch):
    # A non-static URL carrying ?dpl= must not get probed on that param.
    calls = {"n": 0}
    monkeypatch.setattr(b, "_body_len", lambda u: (200, 100))
    def spy(url, param, *a, **k):
        calls["n"] += 1
        return None
    monkeypatch.setattr(b, "deep_ssrf_param", lambda url, param, oob, active: spy(url, param))
    for name in ("deep_sqli_param","deep_lfi_param","deep_nosqli_param","deep_open_redirect_param","deep_crlf_param","deep_cmdi_param"):
        monkeypatch.setattr(b, name, lambda *a, **k: None)
    b.run_deep_injection(["https://t.com/x?dpl=abc"], oob="", active=False)
    assert calls["n"] == 0        # dpl skipped entirely
