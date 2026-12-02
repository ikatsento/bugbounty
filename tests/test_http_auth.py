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


def test_null_jar_prevents_set_cookie_leaking_to_next_request():
    # The actual failing sequence, end-to-end through a real httpx client:
    # response #1 sets a session cookie; without the null jar httpx would store
    # it and auto-attach it to request #2. With the null jar, request #2 must
    # carry NO Cookie header at all.
    import httpx

    if not H.HAS_HTTPX:
        import pytest
        pytest.skip("httpx not installed")

    seen_cookie_headers = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookie_headers.append(request.headers.get("cookie"))
        return httpx.Response(
            200,
            headers=[("set-cookie",
                      "__Secure-authjs.session-token=SECRET; Path=/; Secure; HttpOnly")],
            text="ok",
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    H._install_null_jar(client)
    client.get("https://x.com/api/thing")      # #1: server sets session cookie
    client.get("https://x.com/api/other")      # #2: must NOT resend it
    client.close()

    assert seen_cookie_headers == [None, None]  # neither request carried a jar cookie


def test_null_jar_is_installed_on_shared_client():
    # The shared client must get the null jar (not a default CookieJar), so it
    # never persists cookies between requests.
    if not H.HAS_HTTPX:
        import pytest
        pytest.skip("httpx not installed")
    H.close_client()
    c = H._get_client()
    assert isinstance(c.cookies.jar, H._NullJar)
    H.close_client()
