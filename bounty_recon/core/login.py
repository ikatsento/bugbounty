"""Interactive session capture via a real browser (Playwright).

The honest way to reach an app's authenticated surface without storing a
password: open a real Chromium window, let the human log in by hand (2FA,
OAuth, SSO, captcha — anything the browser can do), then read the resulting
session cookies straight out of the browser context.

Cookies are **scope-filtered** before they leave this process: a cookie set by
an out-of-scope domain (an OAuth provider, an analytics host) is dropped, so a
login flow that bounces through third parties never smuggles their cookies into
the scan. Nothing is sent anywhere — the cookies are read locally and handed to
the scope-gated HTTP client as the `Cookie` header.

Playwright is an optional dependency (``pip install 'bounty-recon[crawl]'`` then
``playwright install chromium``); importing this module never requires it, only
calling :func:`capture_session` does.
"""

from __future__ import annotations

import sys
from urllib.parse import urlsplit


def _host(u: str) -> str:
    return (urlsplit(u).hostname or "").lower()


def _sent_to(cookie_domain: str, host: str) -> bool:
    """True if a browser would send a cookie scoped to ``cookie_domain`` to
    ``host`` — i.e. host is the domain or a sub-domain of it."""
    d = cookie_domain.lstrip(".").lower()
    h = host.lower()
    return bool(d) and (h == d or h.endswith("." + d))


def filter_cookies(raw, allows, host: str = "") -> dict[str, str]:
    """Keep cookies that belong to the authenticated target, drop third parties.

    ``raw`` is Playwright's ``context.cookies()`` output (dicts with
    ``name``/``value``/``domain``). A cookie is kept when the login ``host``
    would be sent it (its domain is ``host`` or a parent of it — this preserves
    a session cookie set on the parent domain, e.g. ``.target.com`` for a login
    at ``app.target.com``) OR when its own domain is independently in scope.
    Third-party cookies picked up during an OAuth/SSO bounce (``accounts.
    google.com``, analytics) match neither and are discarded, so they never
    reach the scan. Later cookies with the same name win.
    """
    out: dict[str, str] = {}
    for c in raw or []:
        name = c.get("name")
        if not name:
            continue
        dom = (c.get("domain") or "").lstrip(".").lower()
        if not dom:
            continue
        if (host and _sent_to(dom, host)) or allows(dom):
            out[name] = c.get("value", "")
    return out


def cookies_to_header(cookies: dict[str, str]) -> str:
    """Render a cookie dict as a single ``Cookie`` header value."""
    return "; ".join(f"{k}={v}" for k, v in cookies.items() if k)


def capture_session(
    start_url: str,
    allows,
    *,
    headless: bool = False,
    nav_timeout_ms: int = 30000,
    log=lambda m: print(m, file=sys.stderr),
    label: str = "session",
    wait_seconds_no_tty: int = 90,
) -> dict[str, str]:
    """Open a browser, let the user log in, return in-scope cookies.

    Raises ``RuntimeError`` if Playwright is unavailable, ``ValueError`` if the
    login URL is out of scope.
    """
    host = _host(start_url)
    if host and not allows(host):
        raise ValueError(f"login URL host {host!r} is out of scope")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:  # pragma: no cover - env-dependent
        raise RuntimeError(
            "Playwright is not installed. Install it with:\n"
            "    pip install 'bounty-recon[crawl]'\n"
            "    playwright install chromium"
        ) from e

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=headless)
        except Exception as e:  # pragma: no cover - env-dependent
            raise RuntimeError(
                f"could not launch Chromium ({e}). Run: playwright install chromium"
            ) from e
        ctx = browser.new_context()
        page = ctx.new_page()
        try:
            page.goto(start_url, timeout=nav_timeout_ms)
        except Exception as e:
            log(f"[!] could not open {start_url}: {e} (log in anyway, then continue)")

        log(f"\n  +-- LOGIN ({label}) --------------------------------------------")
        log("  |  A Chromium window is open.")
        log("  |   1. Log in to the target there (2FA / OAuth / SSO all fine).")
        log("  |   2. When you are logged in, come back here and press Enter.")
        log("  |  Cookies are read locally and scope-filtered. Nothing is sent.")
        log("  +----------------------------------------------------------------\n")

        if sys.stdin and sys.stdin.isatty():
            try:
                input("  Press Enter once you are logged in... ")
            except EOFError:
                pass
        else:
            log(f"  [i] no interactive terminal; waiting {wait_seconds_no_tty}s "
                "for login to complete...")
            page.wait_for_timeout(wait_seconds_no_tty * 1000)

        raw = ctx.cookies()
        browser.close()

    cookies = filter_cookies(raw, allows, host=host)
    return cookies
