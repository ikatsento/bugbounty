"""Tests for nuclei parsing, tool audit, and CLI scope enforcement."""

from bounty_recon.orchestrate import audit_tools
from bounty_recon.orchestrate.nuclei import _finding_from_nuclei, run_nuclei
from bounty_recon import cli


def test_nuclei_parse_maps_severity_and_cwe():
    obj = {
        "template-id": "exposed-env",
        "matched-at": "https://example.com/.env",
        "info": {"name": "Exposed .env", "severity": "high",
                 "classification": {"cwe-id": ["cwe-200"]},
                 "reference": ["https://example.com/ref"]},
    }
    f = _finding_from_nuclei(obj)
    assert f.severity == "High"
    assert f.cwe == "CWE-200"
    assert f.target.endswith("/.env")
    assert f.detector == "orchestrate.nuclei"


def test_nuclei_parse_requires_target():
    assert _finding_from_nuclei({"info": {"severity": "high"}}) is None


def test_run_nuclei_graceful_without_binary(monkeypatch):
    monkeypatch.setattr("bounty_recon.orchestrate.nuclei.find_tool", lambda n: None)
    findings, meta = run_nuclei(["https://example.com"])
    assert findings == []
    assert meta["ran"] is False


def test_audit_tools_shape():
    audit = audit_tools()
    assert "nuclei" in audit
    assert set(audit["nuclei"]) == {"installed", "path", "role", "install"}


def test_cli_requires_a_target(capsys):
    assert cli.main([]) == 2
    assert "target is required" in capsys.readouterr().err.lower()


def test_cli_rejects_two_targets(capsys):
    assert cli.main(["a.com", "-t", "b.com"]) == 2
    assert "only one" in capsys.readouterr().err.lower()


def test_cli_autoscopes_single_target(monkeypatch, capsys):
    captured = {}

    def fake_run_scan(cfg, sc):
        captured["domain"] = cfg.domain
        captured["scope"] = sc
        from bounty_recon.core.models import ScanResult
        return ScanResult(target=cfg.domain)

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    # -t with a URL, no scope -> auto-scope to the host, scan proceeds.
    rc = cli.main(["-t", "https://example.com/app", "--no-subs"])
    assert rc == 0
    assert captured["domain"] == "example.com"
    assert captured["scope"].allows("example.com")
    assert captured["scope"].allows("api.example.com")
    assert not captured["scope"].allows("evil.com")
    assert "auto-scoped" in capsys.readouterr().err.lower()


def test_cli_refuses_out_of_scope_target(capsys):
    rc = cli.main(["evil.com", "--in-scope", "example.com"])
    assert rc == 2
    assert "not in scope" in capsys.readouterr().err.lower()


def test_cli_check_tools_exits_zero(capsys):
    assert cli.main(["--check-tools"]) == 0
    assert "tool audit" in capsys.readouterr().out.lower()
