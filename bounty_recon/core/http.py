"""Shared HTTP client with rate limiting, retry, concurrency — and scope gating.

Every outbound request is routed through :func:`bounty_recon.scope.guard`, so
an active scope makes out-of-scope requests impossible from anywhere in the
package. This is the enforcement choke-point.
"""

from __future__ import annotations

import concurrent.futures
import random
import threading
import time

from bounty_recon import scope as _scope

try:
    import httpx
    HAS_HTTPX = True
except ImportError:  # pragma: no cover
    HAS_HTTPX = False

TIMEOUT = 12
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
BROWSER_HEADERS = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

HTTP_CFG = {
    "threads": 20,
    "rate": 0.0,        # global req/s cap (0 = unlimited)
    "retries": 2,
    "timeout": TIMEOUT,
    "active": False,    # gate for intrusive probes
    "verbose": False,
    "auth_headers": {},   # session A headers attached to EVERY request
    "auth_headers_b": {}, # session B — used only by the BOLA/IDOR two-identity test
}


class _RateLimiter:
    """Thread-safe token bucket. rate<=0 means unlimited."""

    def __init__(self, rate: float):
        self.rate = rate
        self.capacity = max(rate, 1.0)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        if self.rate <= 0:
            return
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens < 1.0:
                time.sleep((1.0 - self.tokens) / self.rate)
                self.tokens = 0.0
                self.updated = time.monotonic()
            else:
                self.tokens -= 1.0


_RL = _RateLimiter(0.0)
_CLIENT = None
_CLIENT_LOCK = threading.Lock()


import http.cookiejar as _cookiejar


class _NullJar(_cookiejar.CookieJar):
    """A cookie jar that stores nothing and sends nothing.

    The scanner controls authentication explicitly: the configured session is
    attached as a ``Cookie`` header on each request (unless ``no_auth``). A
    normal jar would store a ``Set-Cookie`` from an authenticated response
    (NextAuth and friends rotate the session token on every request) and then
    AUTO-ATTACH it to later requests — including a ``no_auth`` probe — silently
    re-authenticating it and turning a protected 401 into a 200. That is the
    false positive we must never emit.

    We null the jar at the ``http.cookiejar`` layer (not via an ``httpx.Cookies``
    subclass): ``httpx.Client(cookies=...)`` re-wraps whatever it is given in a
    fresh ``httpx.Cookies``, discarding a subclass — but it still delegates
    storage/sending to ``cookies.jar``, so replacing that jar sticks.
    """

    def extract_cookies(self, response, request) -> None:  # never store
        return None

    def set_cookie(self, cookie) -> None:                  # belt and braces
        return None

    def add_cookie_header(self, request) -> None:          # never send from jar
        return None


def _install_null_jar(client) -> None:
    """Replace a client's cookie jar so it never persists cookies."""
    try:
        client.cookies.jar = _NullJar()
    except Exception:  # pragma: no cover - defensive
        pass


def configure(threads=None, rate=None, retries=None, timeout=None,
              active=None, verbose=None, auth_headers=None,
              auth_headers_b=None) -> None:
    global _RL
    if threads is not None:
        HTTP_CFG["threads"] = max(1, int(threads))
    if rate is not None:
        HTTP_CFG["rate"] = float(rate)
    if retries is not None:
        HTTP_CFG["retries"] = max(0, int(retries))
    if timeout is not None:
        HTTP_CFG["timeout"] = int(timeout)
    if active is not None:
        HTTP_CFG["active"] = bool(active)
    if verbose is not None:
        HTTP_CFG["verbose"] = bool(verbose)
    if auth_headers is not None:
        HTTP_CFG["auth_headers"] = dict(auth_headers)
    if auth_headers_b is not None:
        HTTP_CFG["auth_headers_b"] = dict(auth_headers_b)
    _RL = _RateLimiter(HTTP_CFG["rate"])


def _get_client():
    global _CLIENT
    if not HAS_HTTPX:
        return None
    if _CLIENT is None:
        with _CLIENT_LOCK:
            if _CLIENT is None:
                limits = httpx.Limits(
                    max_connections=max(HTTP_CFG["threads"] * 2, 40),
                    max_keepalive_connections=max(HTTP_CFG["threads"], 20),
                )
                try:
                    _CLIENT = httpx.Client(http2=True, verify=True, limits=limits,
                                           trust_env=False, headers=BROWSER_HEADERS)
                except Exception:
                    _CLIENT = httpx.Client(http2=False, verify=True, limits=limits,
                                           trust_env=False, headers=BROWSER_HEADERS)
                _install_null_jar(_CLIENT)   # never persist Set-Cookie (see _NullJar)
    return _CLIENT


def close_client() -> None:
    global _CLIENT
    if _CLIENT is not None:
        try:
            _CLIENT.close()
        except Exception:
            pass
        _CLIENT = None


def http_get(url: str, headers: dict | None = None, follow: bool = True,
             timeout: int | None = None, method: str = "GET", body=None,
             no_auth: bool = False):
    """Scope-gated HTTP request. Returns (status, headers_dict, body_bytes).

    Raises :class:`bounty_recon.scope.ScopeError` if an active scope forbids the
    target, and ConnectionError on unrecoverable network failure.

    The configured session (``auth_headers``) is attached to every request so
    the scan can reach authenticated surface. Pass ``no_auth=True`` for a
    deliberately anonymous request — detectors that answer "can an attacker with
    NO session reach this?" (api_exposure, access_control) must use it, otherwise
    an injected cookie turns a 401 into a 200 and manufactures a false positive.
    """
    _scope.guard(url)                       # <-- enforcement choke-point
    timeout = timeout or HTTP_CFG["timeout"]
    h = dict(BROWSER_HEADERS)
    if not no_auth:
        h.update(HTTP_CFG.get("auth_headers") or {})   # session (Cookie/Authorization/…)
    if headers:
        h.update(headers)                           # per-call headers win
    attempts = HTTP_CFG["retries"] + 1
    last_err = None

    for attempt in range(attempts):
        _RL.acquire()
        try:
            if HAS_HTTPX:
                client = _get_client()
                if method == "POST":
                    r = client.post(url, headers=h, timeout=timeout,
                                    follow_redirects=follow, content=body)
                else:
                    r = client.request(method, url, headers=h, timeout=timeout,
                                       follow_redirects=follow)
                return r.status_code, dict(r.headers), r.content
            import urllib.error as ue
            import urllib.request as ur
            import ssl as _ssl
            ctx = _ssl.create_default_context()
            req = ur.Request(url, headers=h,
                             data=body.encode() if isinstance(body, str) else body,
                             method=method)
            try:
                with ur.urlopen(req, context=ctx, timeout=timeout) as resp:
                    return (resp.status,
                            {k.lower(): v for k, v in resp.headers.items()},
                            resp.read())
            except ue.HTTPError as e:
                body_r = b""
                try:
                    body_r = e.read()
                except Exception:
                    pass
                hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
                return e.code, hdrs, body_r
        except _scope.ScopeError:
            raise
        except Exception as e:  # noqa: BLE001 - best-effort networking
            last_err = e
            if attempt < attempts - 1:
                time.sleep(min(0.5 * (2 ** attempt), 4.0) + random.random() * 0.2)
                continue
    raise ConnectionError(str(last_err))


def threaded_map(fn, items, workers: int | None = None, label: str = ""):
    """Run *fn* over *items* concurrently; return list of (item, result|None)."""
    items = list(items)
    if not items:
        return []
    workers = workers or HTTP_CFG["threads"]
    workers = max(1, min(workers, len(items)))
    out = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(fn, it): it for it in items}
        for fut in concurrent.futures.as_completed(futures):
            it = futures[fut]
            try:
                out.append((it, fut.result()))
            except Exception as e:  # noqa: BLE001
                if HTTP_CFG["verbose"]:
                    print(f"  ! {label} {it}: {e}")
                out.append((it, None))
    return out
