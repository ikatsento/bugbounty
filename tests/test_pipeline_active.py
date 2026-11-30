"""Integration test: the pipeline wires passive + CVE + active phases, offline."""

from bounty_recon import pipeline as P
from bounty_recon import scope as S
from bounty_recon.core.models import Finding


def _finding(detector, sev="High"):
    return Finding(severity=sev, title=f"x {detector}", target="https://x.example.com/p?id=1",
                   detector=detector)


def test_run_scan_invokes_active_and_cve(monkeypatch):
    sc = S.Scope.from_lines(["example.com"])

    # Stub recon so no network is used.
    monkeypatch.setattr(P, "enum_subdomains", lambda d: ["example.com"])
    monkeypatch.setattr(P, "resolve_dns", lambda hosts: {})
    monkeypatch.setattr(P, "check_live", lambda hosts: [
        {"host": "example.com", "url": "https://example.com", "status": 200}])
    monkeypatch.setattr(P, "harvest_urls", lambda d, live, **k: (
        ["https://example.com/p?id=1&redirect_uri=a"], {"tool": "stub"}))

    # Stub detector registries so we assert the phases run, not the probes.
    called = {"passive": 0, "active": 0, "cve": 0}

    def mk(kind):
        def fn(url, result=None):
            called[kind] += 1
            return [_finding(f"detect.{kind}")]
        return fn

    monkeypatch.setattr(P, "PASSIVE_DETECTORS", {"p": mk("passive")})
    monkeypatch.setattr(P, "ACTIVE_DETECTORS", {"a": mk("active")})
    monkeypatch.setattr(P, "HOST_DETECTORS", {})          # skip real graphql/jwt
    monkeypatch.setattr(P, "ACTIVE_URL_DETECTORS", {})    # skip real 403-bypass
    monkeypatch.setattr(P.cve_engine, "run", mk("cve"))

    cfg = P.ScanConfig(domain="example.com", enum_subs=True, harvest_urls=True,
                       active=True, run_cve=True, run_nuclei=False, log=None)
    result = P.run_scan(cfg, sc)

    assert called["passive"] >= 1
    assert called["cve"] >= 1
    assert called["active"] >= 1          # ran on the harvested param URL
    assert len(result.findings) >= 3
    assert result.surface                  # surface map populated (redirect class)
    assert S.active() is None              # scope deactivated after the run


def test_run_scan_refuses_empty_scope():
    import pytest
    with pytest.raises(S.ScopeError):
        P.run_scan(P.ScanConfig(domain="example.com", log=None), S.Scope())
