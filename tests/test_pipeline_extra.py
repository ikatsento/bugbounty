"""Tests for the new pipeline phases: sub-domain takeover + content discovery."""

from bounty_recon import pipeline as P
from bounty_recon import scope as S
from bounty_recon.orchestrate import ffuf


def test_pipeline_flags_takeover(monkeypatch):
    sc = S.Scope.from_lines(["example.com"])
    monkeypatch.setattr(P, "enum_subdomains", lambda d: ["app.example.com"])
    monkeypatch.setattr(P, "resolve_dns",
                        lambda hosts: {"app.example.com": {"A": [], "CNAME": ["x.herokuapp.com"], "live": False}})
    monkeypatch.setattr(P, "check_dns_takeover",
                        lambda host, cnames: {"host": host, "cname": cnames[0],
                                              "service": "herokuapp.com", "fingerprint": "No such app"})
    monkeypatch.setattr(P, "check_live", lambda hosts: [])   # no live hosts needed

    cfg = P.ScanConfig(domain="example.com", enum_subs=True, run_detectors=False, log=None)
    result = P.run_scan(cfg, sc)
    takeovers = [f for f in result.findings if f.detector == "recon.takeover"]
    assert takeovers and takeovers[0].severity == "High"
    assert "app.example.com" in takeovers[0].target


def test_ffuf_native_rejects_catchall(monkeypatch):
    # Simulate an SPA: the random-404 baseline and every word return the SAME
    # 200 body -> native discovery must report nothing.
    spa = b"<!doctype html><html>app</html>" * 3

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return 200, {"Content-Type": "text/html"}, spa

    monkeypatch.setattr(ffuf, "http_get", fake_get)
    monkeypatch.setattr(ffuf, "find_tool", lambda n: None)   # force native path
    S.set_active(S.Scope.from_lines(["example.com"]))
    try:
        urls, meta = ffuf.run_ffuf("https://example.com")
    finally:
        S.set_active(None)
    assert urls == []
    assert meta["tool"] == "native"


def test_ffuf_native_finds_distinct_path(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if url.endswith("/admin"):
            return 200, {"Content-Type": "text/html"}, b"ADMIN PANEL" * 50
        return 404, {}, b"not found"

    monkeypatch.setattr(ffuf, "http_get", fake_get)
    monkeypatch.setattr(ffuf, "find_tool", lambda n: None)
    S.set_active(S.Scope.from_lines(["example.com"]))
    try:
        urls, _ = ffuf.run_ffuf("https://example.com")
    finally:
        S.set_active(None)
    assert any(u.endswith("/admin") for u in urls)
