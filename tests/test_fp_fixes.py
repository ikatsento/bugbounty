"""Regression tests for two false positives seen on a live SPA target:

1. CVE 'Spring Boot Actuator exposed' firing on the word 'spring' in a Next.js
   homepage without any actuator endpoint being reachable.
2. NoSQLi firing on a baseline-200 -> probe-403 (the app REJECTING the param).
"""

from bounty_recon import scope as S
from bounty_recon.cve import engine
from bounty_recon.detect import nosqli


# ── CVE: SPA must not trigger an actuator "exposure" ───────────────────────
def test_cve_actuator_not_reported_on_spa(monkeypatch):
    spa = (b'<!doctype html><html class="yljefq_variable spring-ease">'
           b'<body>app</body></html>')

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        # homepage AND any /actuator/* path all return the SPA index (200 HTML),
        # exactly like a Next.js catch-all.
        return 200, {"Content-Type": "text/html"}, spa

    monkeypatch.setattr(engine, "http_get", fake_get)
    monkeypatch.setattr(engine, "fetch_kev_catalog", lambda *a, **k: set())
    findings = engine.run("https://cody.example.com")
    assert not any("actuator" in f.title.lower() or "spring" in f.title.lower()
                   for f in findings), [f.title for f in findings]


def test_cve_actuator_reported_when_endpoint_real(monkeypatch):
    actuator = b'{"activeProfiles":["prod"],"propertySources":[]}'
    spa = b'<!doctype html><html>app</html>'

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if "/actuator/env" in url:
            return 200, {"Content-Type": "application/json"}, actuator
        return 200, {"Content-Type": "text/html"}, b"spring " + spa

    monkeypatch.setattr(engine, "http_get", fake_get)
    monkeypatch.setattr(engine, "fetch_kev_catalog", lambda *a, **k: set())
    findings = engine.run("https://real.example.com")
    hit = [f for f in findings if "actuator" in f.title.lower() or "spring" in f.title.lower()]
    assert hit and hit[0].confidence == "confirmed"
    assert "/actuator/env" in hit[0].target


# ── NoSQLi: a 200 -> 403 rejection is not injection ────────────────────────
def _run_nosqli(monkeypatch, base_status, base_len, probe_status, probe_len):
    import bounty_recon.detect._active as A

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if "$ne" in url or "$gt" in url or "$regex" in url:
            return probe_status, {}, b"x" * probe_len
        return base_status, {}, b"x" * base_len

    monkeypatch.setattr(nosqli, "http_get", fake_get)
    monkeypatch.setattr(A, "http_get", fake_get)   # baseline() lives in _active
    S.set_active(S.Scope.from_lines(["example.com"]))
    try:
        return nosqli.run("https://example.com/login?callbackUrl=%2F")
    finally:
        S.set_active(None)


def test_nosqli_no_finding_on_rejection(monkeypatch):
    # baseline 200/25279B, probe 403/4549B — the app rejected the param.
    assert _run_nosqli(monkeypatch, 200, 25279, 403, 4549) == []


def test_nosqli_fires_on_denial_to_success_flip(monkeypatch):
    # baseline 403 (denied), probe 200 (operator bypassed the filter).
    fs = _run_nosqli(monkeypatch, 403, 500, 200, 9000)
    assert fs and fs[0].detector == "detect.nosqli"
