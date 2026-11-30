"""Tests for the JWT detector (no network).

Sample tokens are built from real base64url-encoded header/payload segments
with a dummy signature — nothing is verified, which is exactly what the
detector inspects.
"""

import base64
import json
import time

from bounty_recon.detect import jwt


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict, payload: dict, signature: str) -> str:
    return f"{_b64url(header)}.{_b64url(payload)}.{signature}"


# A recognisable dummy signature we can assert never leaks into evidence.
_DUMMY_SIG = "DUMMYSIGNATUREdeadbeef0123456789"


def test_alg_none_in_set_cookie_is_high_firm_and_masked(monkeypatch):
    token = _make_jwt(
        {"alg": "none", "typ": "JWT"},
        {"sub": "1234", "exp": int(time.time()) + 3600},
        _DUMMY_SIG,
    )

    def fake_get(url, timeout=8, **kw):
        return 200, {"Set-Cookie": f"session={token}; Path=/"}, b"<html>ok</html>"

    monkeypatch.setattr(jwt, "http_get", fake_get)
    fs = jwt.run("https://x.com/")

    high = [f for f in fs if f.severity == "High"]
    assert high, "alg:none must produce a High finding"
    f = high[0]
    assert f.confidence == "firm"
    assert f.detector == "detect.jwt"
    assert f.cwe == "CWE-347"
    assert f.tags == ["jwt"]

    # The raw signature (and the full token) must never appear in any evidence.
    for finding in fs:
        assert _DUMMY_SIG not in finding.evidence
        assert token not in finding.evidence
    assert "alg=none" in f.evidence


def test_hs256_plain_token_no_high_finding(monkeypatch):
    token = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "42", "exp": int(time.time()) + 3600},  # valid, short-lived
        _DUMMY_SIG,
    )

    def fake_get(url, timeout=8, **kw):
        return 200, {}, f'{{"token": "{token}"}}'.encode()

    monkeypatch.setattr(jwt, "http_get", fake_get)
    fs = jwt.run("https://x.com/")

    assert not any(f.severity == "High" for f in fs), "HS256 must not be High"
    # Whatever is reported stays signature-free.
    for finding in fs:
        assert _DUMMY_SIG not in finding.evidence
        assert token not in finding.evidence


def test_no_token_returns_empty(monkeypatch):
    def fake_get(url, timeout=8, **kw):
        return 200, {"Content-Type": "text/html"}, b"<html>nothing here</html>"

    monkeypatch.setattr(jwt, "http_get", fake_get)
    assert jwt.run("https://x.com/") == []
