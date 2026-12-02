"""Auto-discover POST request shapes so the body-SQLi tester needs no Burp.

Two sources, both same-host / scope-gated via :func:`http_get`:

* **HTML forms** — parse ``<form method=post>`` on live pages, collect the
  ``name=`` of every input/select/textarea, and synthesise a form-urlencoded
  body with dummy values. This is how login/register/search POSTs are found.
* **JS fetch/axios** — best-effort scan of inline HTML for
  ``fetch("/x", {method:"POST", body: JSON.stringify({a,b})})`` and
  ``axios.post("/x", {a,b})``, synthesising a JSON body from the captured keys.

Each returns a request dict ``{url, method, headers, body, content_type}`` that
:func:`bounty_recon.detect.sqli.run` consumes directly.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlencode

from bounty_recon.core.http import http_get

_MAX_PAGES = 10
_MAX_BYTES = 2_000_000
_MAX_FORMS = 30
# Field names we must NOT send a SQL probe value into blindly as the only change
# (still collected — the detector decides) but whose dummy value should be sane.
_EMAILISH = ("email", "mail")


class _FormParser(HTMLParser):
    """Collect forms as {method, action, fields:[(name, type, value)]}."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"method": a.get("method", "get").lower(),
                         "action": a.get("action", ""), "fields": []}
        elif tag in ("input", "select", "textarea") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["fields"].append(
                    (name, a.get("type", "text").lower(), a.get("value", "")))

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None

    def close(self):  # flush an unclosed trailing <form>
        super().close()
        if self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _dummy(name: str, ftype: str, value: str) -> str:
    if value:
        return value
    if ftype in ("email",) or any(t in name.lower() for t in _EMAILISH):
        return "test@example.com"
    if ftype == "number":
        return "1"
    return "test"


def extract_forms(html: str, base_url: str) -> list[dict]:
    """Pure HTML -> list of POST request dicts (no network)."""
    p = _FormParser()
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass
    out: list[dict] = []
    for form in p.forms:
        if form["method"] != "post":
            continue                       # body-SQLi path only tests POST/PUT
        fields = [f for f in form["fields"]
                  if f[1] not in ("submit", "button", "reset", "image", "file")]
        if not fields:
            continue
        action = urljoin(base_url, form["action"] or "")
        body = urlencode([(n, _dummy(n, t, v)) for n, t, v in fields],
                         safe="*()[]{}/:@!$'")
        out.append({
            "url": action,
            "method": "POST",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": body,
            "content_type": "application/x-www-form-urlencoded",
        })
    return out


# ---- best-effort JS POST extraction ---------------------------------------
_FETCH = re.compile(
    r'fetch\(\s*["\']([^"\']+)["\'][^)]*?method\s*:\s*["\']post["\']'
    r'[^)]*?JSON\.stringify\(\s*\{([^}]*)\}', re.I | re.S)
_AXIOS = re.compile(
    r'axios\.post\(\s*["\']([^"\']+)["\']\s*,\s*\{([^}]*)\}', re.I | re.S)
_KEY = re.compile(r'["\']?([A-Za-z_][A-Za-z0-9_]*)["\']?\s*:')


def extract_js_posts(text: str, base_url: str) -> list[dict]:
    """Pure JS/HTML text -> list of JSON POST request dicts (no network)."""
    out: list[dict] = []
    for rx in (_FETCH, _AXIOS):
        for path, objbody in rx.findall(text):
            keys = [k for k in _KEY.findall(objbody) if k not in ("method", "headers")]
            if not keys or path.startswith(("http://", "https://")) and \
                    urlsplit(path).netloc.lower() != urlsplit(base_url).netloc.lower():
                continue
            url = urljoin(base_url, path)
            body = "{" + ",".join(f'"{k}":"test"' for k in dict.fromkeys(keys)) + "}"
            out.append({
                "url": url, "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "body": body, "content_type": "application/json",
            })
    return out


def _dedup(reqs: list[dict]) -> list[dict]:
    seen: set[tuple] = set()
    out: list[dict] = []
    for r in reqs:
        from bounty_recon.detect._active import body_kind, body_params
        kind = body_kind(r.get("content_type"), r.get("body"))
        key = (r["url"], r["method"], tuple(sorted(body_params(r.get("body"), kind))))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def discover(live_urls: list[str], fetch=http_get) -> list[dict]:
    """Fetch pages, return deduped POST request dicts (HTML forms + JS posts)."""
    reqs: list[dict] = []
    for base in live_urls[:_MAX_PAGES]:
        try:
            st, _, body = fetch(base, timeout=10)
        except Exception:
            continue
        if not body:
            continue
        html = body[:_MAX_BYTES].decode("utf-8", "replace")
        reqs += extract_forms(html, base)
        reqs += extract_js_posts(html, base)
        if len(reqs) >= _MAX_FORMS:
            break
    return _dedup(reqs)[:_MAX_FORMS]
