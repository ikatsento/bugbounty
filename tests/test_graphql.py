"""Tests for the GraphQL endpoint detector (no network)."""

from bounty_recon.detect import graphql


def test_graphql_introspection_enabled_confirmed(monkeypatch):
    schema_body = (
        b'{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"},'
        b'{"name":"Mutation"}]}}}'
    )

    def fake_get(url, headers=None, method="GET", body=None, timeout=10, **kw):
        if url.endswith("/graphql"):
            return 200, {}, schema_body
        return 404, {}, b"not found"

    monkeypatch.setattr(graphql, "http_get", fake_get)
    fs = graphql.run("https://x.com/some/page?q=1")
    assert fs
    med = fs[0]
    assert med.severity == "Medium"
    assert med.confidence == "confirmed"
    assert med.detector == "detect.graphql"
    assert med.cwe == "CWE-200"
    assert med.tags == ["graphql", "introspection"]
    assert "https://x.com/graphql" in med.evidence


def test_graphql_none_found(monkeypatch):
    monkeypatch.setattr(
        graphql, "http_get",
        lambda url, headers=None, method="GET", body=None, timeout=10, **kw:
            (404, {}, b"<html>Not Found</html>"),
    )
    assert graphql.run("https://x.com/page") == []


def test_graphql_introspection_disabled_info(monkeypatch):
    err_body = b'{"errors":[{"message":"Must provide query string."}]}'

    def fake_get(url, headers=None, method="GET", body=None, timeout=10, **kw):
        if url.endswith("/graphql"):
            return 400, {}, err_body
        return 404, {}, b"not found"

    monkeypatch.setattr(graphql, "http_get", fake_get)
    fs = graphql.run("https://x.com/")
    assert len(fs) == 1
    info = fs[0]
    assert info.severity == "Info"
    assert info.confidence == "firm"
    assert info.detector == "detect.graphql"
    assert info.title == "GraphQL endpoint found (introspection disabled)"
    assert "https://x.com/graphql" in info.evidence
