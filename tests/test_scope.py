"""Tests for the scope guard — the safety core. Default-deny must hold."""

import pytest

from bounty_recon import scope as S


def test_empty_scope_allows_nothing():
    sc = S.Scope()
    assert sc.is_empty
    assert not sc.allows("example.com")
    assert not sc.allows("https://example.com/x")


def test_bare_host_matches_apex_and_subdomains():
    sc = S.Scope.from_lines(["example.com"])
    assert sc.allows("example.com")
    assert sc.allows("api.example.com")
    assert sc.allows("https://deep.api.example.com/path")
    assert not sc.allows("notexample.com")
    assert not sc.allows("example.com.evil.com")


def test_wildcard_matches_subdomains_only():
    sc = S.Scope.from_lines(["*.example.com"])
    assert sc.allows("api.example.com")
    assert not sc.allows("example.com")          # apex excluded for *.host


def test_exact_host_rule():
    sc = S.Scope.from_lines(["api.example.com"])
    # bare-host semantics: apex+subs of api.example.com
    assert sc.allows("api.example.com")
    assert not sc.allows("www.example.com")


def test_exclusion_takes_precedence():
    sc = S.Scope.from_lines(["example.com", "!admin.example.com"])
    assert sc.allows("www.example.com")
    assert not sc.allows("admin.example.com")
    assert not sc.allows("https://admin.example.com/panel")


def test_cidr_rule():
    sc = S.Scope.from_lines(["203.0.113.0/24"])
    assert sc.allows("203.0.113.5")
    assert not sc.allows("203.0.114.5")
    assert not sc.allows("example.com")          # hostname not an IP in CIDR


def test_url_prefix_rule():
    sc = S.Scope.from_lines(["https://example.com/api/*"])
    assert sc.allows("https://example.com/api/users")
    assert not sc.allows("https://example.com/admin")


def test_lookalike_not_matched():
    sc = S.Scope.from_lines(["example.com"])
    for bad in ["evilexample.com", "example.com.attacker.net", "xexample.com"]:
        assert not sc.allows(bad), bad


def test_guard_raises_out_of_scope():
    sc = S.Scope.from_lines(["example.com"])
    S.set_active(sc)
    try:
        assert S.guard("https://example.com/x") == "https://example.com/x"
        with pytest.raises(S.ScopeError):
            S.guard("https://evil.com/x")
    finally:
        S.set_active(None)


def test_guard_noop_without_active_scope():
    S.set_active(None)
    assert S.guard("https://anything.com") == "https://anything.com"


def test_reason_strings():
    sc = S.Scope.from_lines(["example.com", "!admin.example.com"])
    assert "excluded" in sc.reason("admin.example.com")
    assert "allowed" in sc.reason("www.example.com")
    assert "default-deny" in sc.reason("other.com")
