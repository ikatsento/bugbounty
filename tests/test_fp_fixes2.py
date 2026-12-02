"""Regression tests for the second batch of live false positives:

1. Security-header findings duplicated per discovered path (now origin-scoped).
2. XXE 'parser reachable' note firing on an HTTP 403 (access denied, not parsing).
3. access-control 403->200 'bypass' that is just the edge/SPA 200 app-shell.
"""

from bounty_recon.detect import access_control, headers, xxe
from bounty_recon.report import dedup_findings


# 1. header findings anchor to the origin -> dedup across paths.
def test_header_findings_are_origin_scoped(monkeypatch):
    monkeypatch.setattr(headers, "http_get",
                        lambda url, timeout=8: (200, {"Content-Type": "text/html"}, b"x"))
    a = headers.run("https://ex.com/health")
    b = headers.run("https://ex.com/metrics")
    assert a and all(f.target == "https://ex.com" for f in a)
    # same origin + same missing header -> dedup collapses to one each
    merged = dedup_findings(a + b)
    assert len(merged) == len(a)


# 2. XXE note must not fire on a 403.
def test_xxe_no_note_on_403(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return 403, {}, b"<error>DOCTYPE entity not allowed</error>"
    monkeypatch.setattr(xxe, "http_get", fake_get)
    assert xxe.run("https://ex.com/api") == []


def test_xxe_note_on_500_parser_error(monkeypatch):
    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return 500, {}, b"org.xml.sax error: DOCTYPE is disallowed; entity reference"
    monkeypatch.setattr(xxe, "http_get", fake_get)
    fs = xxe.run("https://ex.com/api")
    assert fs and all(f.confidence == "tentative" and f.severity == "Low" for f in fs)


# 3. access-control must ignore an SPA app-shell served for a bypass variant.
def test_access_control_rejects_catchall(monkeypatch):
    homepage = b"<!doctype html><html><body>" + b"app shell " * 50 + b"</body></html>"

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if url.endswith("/") and "admin" not in url:          # homepage / catch-all
            return 200, {}, homepage
        if headers or url != "https://ex.com/admin":          # any variant
            return 200, {}, homepage                          # edge serves app-shell
        return 403, {}, b"403 Forbidden"                      # baseline denied

    monkeypatch.setattr(access_control, "http_get", fake_get)
    # every "bypass" returns the homepage app-shell -> no real bypass
    assert access_control.run("https://ex.com/admin") == []


def test_access_control_confirms_real_bypass(monkeypatch):
    homepage = b"<html>home</html>"
    secret = b"SECRET ADMIN DASHBOARD " * 20

    def fake_get(url, headers=None, follow=True, timeout=None, method="GET",
                 body=None, no_auth=False):
        if url == "https://ex.com/" :
            return 200, {}, homepage
        if url == "https://ex.com/admin" and not headers:
            return 403, {}, b"403 Forbidden"
        if headers and ("X-Original-URL" in headers or "X-Rewrite-URL" in headers):
            return 200, {}, secret                            # real distinct content
        return 403, {}, b"403 Forbidden"

    monkeypatch.setattr(access_control, "http_get", fake_get)
    fs = access_control.run("https://ex.com/admin")
    assert fs and fs[0].severity == "High" and fs[0].detector == "detect.access_control"
