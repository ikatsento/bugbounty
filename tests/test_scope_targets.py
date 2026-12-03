"""active_param_targets must resolve relative endpoints against the base URL and
never hand an out-of-scope / bogus host to the ACTIVE injection engine.

Regression for the live run that fired an SSRF probe at `https://api/features`
(host 'api') and would have probed the third-party `adjara.atlassian.net`.
"""

from urllib.parse import urlsplit
import bounty_recon as b


def _targets(endpoints, params=None):
    r = b.ScanResult(target="cody.fluttercee.com")
    r.endpoints = endpoints
    r.parameters = params or []
    return b.active_param_targets(r, ["https://cody.fluttercee.com"],
                                  "https://cody.fluttercee.com")


def test_relative_endpoint_resolves_against_base():
    t = _targets(["api/features?fresh=1"])
    assert "https://cody.fluttercee.com/api/features?fresh=1" in t
    assert all(urlsplit(u).netloc != "api" for u in t)   # never the bogus 'api' host


def test_out_of_scope_host_is_dropped():
    t = _targets(["https://adjara.atlassian.net/x?y=1",
                  "https://cody.fluttercee.com/a?b=1"])
    hosts = {urlsplit(u).netloc for u in t}
    assert "adjara.atlassian.net" not in hosts
    assert "cody.fluttercee.com" in hosts


def test_in_scope_subdomain_is_kept():
    t = _targets(["https://n8n.cody.fluttercee.com/x?y=1"])
    assert any(urlsplit(u).netloc == "n8n.cody.fluttercee.com" for u in t)


def test_bogus_absolute_host_is_dropped():
    # Absolute URLs whose host has no dot (the old 'https://api/...' bug, or an
    # internal name like redis) are dropped; relative paths resolve to base.
    t = _targets(["http://api/x?y=1", "http://redis:6379/x?y=1"])
    assert t == []


def test_synthesised_urls_stay_in_scope():
    t = _targets(["https://adjara.atlassian.net/api"], params=["id", "q"])
    assert all(urlsplit(u).netloc.endswith("fluttercee.com") for u in t)
