"""Tests for secret extraction, exposure grading, and tool-wrapper parsing."""

from bounty_recon.core.patterns import (
    is_valid_secret_url,
    mask_secret,
    shannon_entropy,
)
from bounty_recon.detect import exposures, secrets
from bounty_recon.orchestrate.dalfox import _finding_from_dalfox
from bounty_recon.orchestrate.sqlmap import run_sqlmap
from bounty_recon import scope as S


# ---- secrets --------------------------------------------------------------
def test_scan_text_finds_aws_key_masked():
    text = 'const k = "AKIAIOSFODNN7EXAMPLE";'
    fs = secrets.scan_text(text, "https://x.example.com/app.js")
    aws = [f for f in fs if "AWS Access Key" in f.title]
    assert aws and aws[0].severity == "Critical"
    assert "AKIAIOSFODNN7" not in aws[0].evidence   # masked
    assert "…" in aws[0].evidence or "***" in aws[0].evidence


def test_scan_text_entropy_gate_suppresses_low_entropy_generic():
    # Generic API key pattern but a low-entropy, repetitive token -> suppressed.
    text = '"api_key": "aaaaaaaaaaaaaaaa"'
    assert not [f for f in secrets.scan_text(text, "s") if "Generic API Key" in f.title]


def test_password_in_url_placeholder_rejected():
    assert not is_valid_secret_url("https://user:password@example.com/")
    assert is_valid_secret_url("https://svc:Str0ngP@ssw0rd@internal-db.corp.io/")


def test_mask_and_entropy_helpers():
    assert mask_secret("short") == "sh***"
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("A1b2C3d4") > 2.0


# ---- exposures ------------------------------------------------------------
def test_exposure_grading():
    assert exposures._grade("/.env") == "Critical"
    assert exposures._grade("/.git/HEAD") == "Critical"
    assert exposures._grade("/actuator/env") == "High"
    assert exposures._grade("/metrics") == "High"
    assert exposures._grade("/robots.txt") == "Info"


def test_exposure_ignores_html_index():
    assert exposures._looks_like_app_page(b"<!doctype html><html>", "text/html")
    assert not exposures._looks_like_app_page(b"DB_PASSWORD=x", "text/plain")


def test_exposure_skips_benign_public_files(monkeypatch):
    # Every probed path returns a real non-HTML 200 body.
    def fake_get(url, follow=True, timeout=8, **kw):
        return 200, {"content-type": "text/plain"}, b"DB_PASSWORD=secret\n"

    monkeypatch.setattr(exposures, "http_get", fake_get)
    fs = exposures.run("https://example.com", paths=["/robots.txt", "/.env"])
    titles = [f.title for f in fs]
    assert any("/.env" in t for t in titles)          # real exposure reported
    assert not any("/robots.txt" in t for t in titles)  # benign file skipped


# ---- dalfox parse ---------------------------------------------------------
def test_dalfox_verified_is_confirmed_high():
    f = _finding_from_dalfox({"data": "https://x.example.com/?q=1",
                              "type": "V", "severity": "High", "param": "q"})
    assert f.severity == "High" and f.confidence == "confirmed"


def test_dalfox_requires_url():
    assert _finding_from_dalfox({"type": "V"}) is None


# ---- sqlmap scope guard ---------------------------------------------------
def test_sqlmap_refuses_out_of_scope():
    S.set_active(S.Scope.from_lines(["example.com"]))
    try:
        findings, meta = run_sqlmap("https://evil.com/?id=1")
        assert findings == [] and meta["reason"] == "target out of scope"
    finally:
        S.set_active(None)
