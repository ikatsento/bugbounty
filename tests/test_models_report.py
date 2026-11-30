"""Tests for Finding/ScanResult models, dedup, and report rendering."""

import json

import pytest

from bounty_recon.core.models import Finding, ScanResult
from bounty_recon.report import dedup_findings, render_json, render_markdown, render_sarif


def _f(**kw):
    base = dict(severity="High", title="t", target="https://example.com")
    base.update(kw)
    return Finding(**base)


def test_finding_validates_severity():
    with pytest.raises(ValueError):
        _f(severity="Bogus")


def test_finding_validates_confidence():
    with pytest.raises(ValueError):
        _f(confidence="maybe")


def test_dedup_keeps_highest_severity():
    a = _f(severity="Medium", detector="d", title="dup")
    b = _f(severity="Critical", detector="d", title="dup")
    out = dedup_findings([a, b])
    assert len(out) == 1
    assert out[0].severity == "Critical"


def test_dedup_distinct_targets_not_merged():
    a = _f(detector="d", title="x", target="https://a.example.com")
    b = _f(detector="d", title="x", target="https://b.example.com")
    assert len(dedup_findings([a, b])) == 2


def test_scanresult_counts():
    r = ScanResult(target="example.com")
    r.add(_f(severity="High"))
    r.add(_f(severity="Low", title="other"))
    c = r.counts()
    assert c["High"] == 1 and c["Low"] == 1 and c["Critical"] == 0


def test_render_json_roundtrips():
    r = ScanResult(target="example.com")
    r.add(_f())
    doc = json.loads(render_json(r))
    assert doc["target"] == "example.com"
    assert doc["summary"]["counts"]["High"] == 1


def test_render_markdown_contains_finding():
    r = ScanResult(target="example.com")
    r.add(_f(title="Missing header"))
    md = render_markdown(r)
    assert "Missing header" in md and "example.com" in md


def test_render_sarif_valid_shape():
    r = ScanResult(target="example.com")
    r.add(_f(title="CORS issue", cwe="CWE-942"))
    doc = json.loads(render_sarif(r))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"][0]["properties"]["severity"] == "High"
