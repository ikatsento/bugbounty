"""Tests for the version-aware CVE fingerprinting engine (no network).

Covers the three contract areas:
  1. version_in_range ge/le/lt/gt/eq boundary decisions (real CVE_CHECKS ranges);
  2. extract_product_version pulling a version from a header/body fingerprint;
  3. run() emitting a confirmed Finding for a vulnerable banner and nothing for
     an up-to-date one, with http_get and the KEV fetch monkeypatched offline.
"""

from bounty_recon.cve import engine
from bounty_recon.cve.data import CVE_CHECKS


# ── 1. version_in_range: ge / le / lt / gt / eq boundaries ──────────────────────
def test_version_in_range_gitlab_ge_lt_boundaries():
    # Real range ported from CVE_CHECKS GitLab (CVE-2023-7028): {ge:16.1, lt:16.1.6}.
    rng = [{"ge": "16.1", "lt": "16.1.6"}]
    assert version_true(rng, "16.1")      # ge boundary (inclusive)
    assert version_true(rng, "16.1.5")    # inside
    assert not version_true(rng, "16.1.6")  # lt boundary (exclusive) → patched
    assert not version_true(rng, "16.0.9")  # below ge
    # OR across the full GitLab spec: a later branch version is still caught.
    gitlab = _ranges_for("CVE-2023-7028")
    assert version_true(gitlab, "16.7.1")   # matches {ge:16.7, lt:16.7.2}
    assert not version_true(gitlab, "16.7.2")


def test_version_in_range_grafana_le_boundary():
    # Real range ported from CVE_CHECKS Grafana (CVE-2021-43798): {ge:8.0.0, le:8.3.0}.
    rng = _ranges_for("CVE-2021-43798")
    assert version_true(rng, "8.0.0")     # ge boundary
    assert version_true(rng, "8.3.0")     # le boundary (inclusive)
    assert not version_true(rng, "8.3.1")  # above le → patched
    assert not version_true(rng, "7.9.9")  # below ge


def test_version_in_range_jenkins_lt_boundary():
    # Real range ported from CVE_CHECKS Jenkins (CVE-2024-23897): {lt:2.442}.
    rng = _ranges_for("CVE-2024-23897")
    assert version_true(rng, "2.441")     # below lt → vulnerable
    assert not version_true(rng, "2.442")  # lt boundary (exclusive) → patched
    assert not version_true(rng, "2.450")


def test_version_in_range_gt_and_eq():
    assert version_true([{"gt": "8.3.0"}], "8.3.1")
    assert not version_true([{"gt": "8.3.0"}], "8.3.0")   # gt is exclusive
    assert version_true([{"eq": "1.2.3"}], "1.2.3")
    assert not version_true([{"eq": "1.2.3"}], "1.2.4")


def test_version_in_range_unknown_yields_none():
    # ranges [] / None, or an unreadable version, are "cannot tell" (None), never True.
    assert engine.version_in_range("1.0", []) is None
    assert engine.version_in_range("1.0", None) is None
    assert engine.version_in_range(None, [{"lt": "2.0"}]) is None
    assert engine.version_in_range("not-a-version", [{"lt": "2.0"}]) is None


# ── 2. extract_product_version from a header / body fingerprint ─────────────────
def test_extract_version_from_server_style_header():
    # Jenkins exposes its version in the X-Jenkins response header.
    ver = engine.extract_product_version(
        "https://ci.example.com", "Jenkins",
        fallback_headers={"X-Jenkins": "2.440", "Server": "Jetty(10.0.x)"})
    assert ver == "2.440"


def test_extract_version_from_body_fingerprint():
    # Confluence prints its version in the page body.
    ver = engine.extract_product_version(
        "https://wiki.example.com", "Atlassian Confluence",
        fallback_text="<meta>Confluence 8.5.1 Data Center</meta>")
    assert ver == "8.5.1"


def test_extract_version_unknown_product_is_none():
    assert engine.extract_product_version("https://x", "Nope", fallback_text="x") is None


# ── 3. run(): confirmed for a vulnerable banner, nothing for up-to-date ─────────
def _patch_offline(monkeypatch, status, resp_headers, resp_body):
    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return status, dict(resp_headers), resp_body
    monkeypatch.setattr(engine, "http_get", fake_get)
    monkeypatch.setattr(engine, "fetch_kev_catalog", lambda *a, **k: set())


def test_run_confirms_vulnerable_jenkins(monkeypatch):
    # Jenkins 2.440 < 2.442 → CVE-2024-23897 version-confirmed vulnerable.
    _patch_offline(monkeypatch, 200,
                   {"X-Jenkins": "2.440", "Content-Type": "text/html"},
                   b"<html><title>Jenkins</title></html>")
    findings = engine.run("https://ci.example.com/login")
    jk = [f for f in findings if "CVE-2024-23897" in f.title]
    assert jk, "expected a confirmed Jenkins CVE finding"
    f = jk[0]
    assert f.confidence == "confirmed"
    assert f.severity == "Critical"
    assert f.detector == "detect.cve"
    assert "2.440" in f.evidence
    assert "cve-2024-23897" in f.tags


def test_run_emits_nothing_for_uptodate_jenkins(monkeypatch):
    # Jenkins 2.450 >= 2.442 → patched → no CVE finding.
    _patch_offline(monkeypatch, 200,
                   {"X-Jenkins": "2.450", "Content-Type": "text/html"},
                   b"<html><title>Jenkins</title></html>")
    findings = engine.run("https://ci.example.com/login")
    assert not [f for f in findings if "CVE-2024-23897" in f.title]


def test_run_lead_when_version_unreadable(monkeypatch):
    # OFBiz fingerprint matches but no version is exposed → honest LOW lead.
    _patch_offline(monkeypatch, 200,
                   {"Content-Type": "text/html"},
                   b"<html>Powered by Apache OFBiz</html>")
    findings = engine.run("https://shop.example.com/")
    leads = [f for f in findings if "CVE-2023-51467" in f.title]
    assert leads and leads[0].severity == "Low"
    assert leads[0].confidence == "tentative"


def test_run_handles_network_error(monkeypatch):
    def boom(*a, **k):
        raise ConnectionError("offline")
    monkeypatch.setattr(engine, "http_get", boom)
    monkeypatch.setattr(engine, "fetch_kev_catalog", lambda *a, **k: set())
    assert engine.run("https://x.example.com/") == []


# ── helpers ─────────────────────────────────────────────────────────────────────
def version_true(ranges, ver) -> bool:
    return engine.version_in_range(ver, ranges) is True


def _ranges_for(cve_id):
    for c in CVE_CHECKS:
        if c["cve"] == cve_id:
            return c["ranges"]
    raise KeyError(cve_id)
