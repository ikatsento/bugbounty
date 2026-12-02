"""http_get session handling: auth_headers attach by default, no_auth strips them.

Regression for the --login false positive: an injected session cookie must NOT
reach a probe that asked to be anonymous (no_auth=True)."""

import pytest

from bounty_recon import scope as _scope
from bounty_recon.core import http as H


class _FakeResp:
    def __init__(self):
        self.status_code = 200
        self.headers = {}
        self.content = b"ok"


class _FakeClient:
    """Captures the headers of the last request."""
    def __init__(self):
        self.last_headers = None

    def request(self, method, url, headers=None, timeout=None, follow_redirects=False):
        self.last_headers = headers
        return _FakeResp()

    def post(self, url, headers=None, timeout=None, follow_redirects=False, content=None):
        self.last_headers = headers
        return _FakeResp()


@pytest.fixture
def fake_client(monkeypatch):
    client = _FakeClient()
    monkeypatch.setattr(H, "HAS_HTTPX", True)
    monkeypatch.setattr(H, "_get_client", lambda: client)
    # Open scope so the guard allows the test host.
    monkeypatch.setattr(_scope, "active", lambda: None)
    # Known session.
    monkeypatch.setitem(H.HTTP_CFG, "auth_headers", {"Cookie": "session=SECRET"})
    yield client
    monkeypatch.setitem(H.HTTP_CFG, "auth_headers", {})


def test_auth_header_attached_by_default(fake_client):
    H.http_get("https://x.com/api/thing")
    assert fake_client.last_headers.get("Cookie") == "session=SECRET"


def test_no_auth_strips_session(fake_client):
    H.http_get("https://x.com/api/thing", no_auth=True)
    assert "Cookie" not in fake_client.last_headers


def test_per_call_header_still_wins_with_auth(fake_client):
    H.http_get("https://x.com/api/thing", headers={"Cookie": "override=1"})
    assert fake_client.last_headers.get("Cookie") == "override=1"
