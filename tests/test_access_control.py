"""Tests for the access-control (401/403) bypass detector (no network)."""

from bounty_recon.detect import access_control

_DENIED = b"<html><head><title>403 Forbidden</title></head><body>Access Denied</body></html>"
# A long, distinct body with no access-denied markers -> counts as real content.
_SECRET = (b"<html><body><h1>Admin Dashboard</h1>"
           + b"<p>Welcome back, operator. Here is the internal control panel.</p>" * 5
           + b"</body></html>")


def test_bypass_via_header_x_original_url(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None, no_auth=False):
        if headers and "X-Original-URL" in headers:
            return 200, {}, _SECRET
        return 403, {}, _DENIED

    monkeypatch.setattr(access_control, "http_get", fake_get)
    fs = access_control.run("https://x.com/admin")
    assert len(fs) == 1
    f = fs[0]
    assert f.severity == "High"
    assert f.confidence == "confirmed"
    assert f.detector == "detect.access_control"
    assert f.cwe == "CWE-284"
    assert f.tags == ["access-control", "403-bypass"]
    assert "X-Original-URL" in f.evidence
    assert "403 -> 200" in f.evidence


def test_bypass_via_trailing_slash_path(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None, no_auth=False):
        # No header spoof reaches this fake; distinguish purely by URL.
        if url.endswith("/admin/"):
            return 200, {}, _SECRET
        return 403, {}, _DENIED

    monkeypatch.setattr(access_control, "http_get", fake_get)
    fs = access_control.run("https://x.com/admin")
    assert len(fs) == 1
    f = fs[0]
    assert f.severity == "High"
    assert f.confidence == "confirmed"
    assert f.detector == "detect.access_control"
    assert f.cwe == "CWE-284"
    assert f.tags == ["access-control", "403-bypass"]
    assert "/admin/" in f.evidence
    assert "403 -> 200" in f.evidence


def test_no_finding_when_baseline_not_denied(monkeypatch):
    # Baseline is a normal 200 page -> nothing to bypass.
    monkeypatch.setattr(access_control, "http_get",
                        lambda url, headers=None, follow=True, timeout=None,
                        method="GET", body=None, no_auth=False: (200, {}, _SECRET))
    assert access_control.run("https://x.com/admin") == []


def test_no_finding_when_all_variants_denied(monkeypatch):
    # Baseline 403 and every variant also 403 -> no bypass.
    monkeypatch.setattr(access_control, "http_get",
                        lambda url, headers=None, follow=True, timeout=None,
                        method="GET", body=None, no_auth=False: (403, {}, _DENIED))
    assert access_control.run("https://x.com/admin") == []
