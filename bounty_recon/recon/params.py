"""Parameter extraction + vuln-class classification.

Encodes the "which parameter smells like which bug" knowledge that web-pentest
write-ups teach, as name-based heuristics. Used to route discovered URLs to the
right active tester (XSS->dalfox, SQLi->sqlmap) and to surface an attack-surface
map without any active probing.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

# Static assets never carry injectable params worth active testing — filter them
# out (uro-style) before classifying or feeding dalfox/sqlmap.
_STATIC_EXT = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm",
    ".mp3", ".wav", ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".avif",
)
# Cache-buster / tracking params that look injectable but aren't worth testing.
_JUNK_PARAMS = {"v", "ver", "version", "_", "cb", "cachebuster", "ts", "t",
                "rand", "nocache", "utm_source", "utm_medium", "utm_campaign",
                "utm_term", "utm_content", "fbclid", "gclid"}


def is_static(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(_STATIC_EXT)


def _tokens(name: str) -> set[str]:
    """Split a param name into comparable tokens (camelCase + delimiters)."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return {t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t}

# Parameter-name signals per vuln class (lowercased substring match).
PARAM_CLASSES: dict[str, list[str]] = {
    "xss": ["q", "query", "search", "s", "keyword", "name", "message", "comment",
            "redirect", "url", "returnurl", "return", "callback", "cb", "jsonp",
            "html", "content", "body", "text", "title", "lang", "page", "id"],
    "sqli": ["id", "user", "username", "uid", "pid", "cat", "category", "product",
             "item", "order", "sort", "filter", "page", "limit", "offset", "query",
             "search", "num", "key", "select", "where", "from", "report"],
    "ssrf": ["url", "uri", "dest", "destination", "redirect", "redirect_uri",
             "redirect_url", "return", "returnurl", "next", "data", "path",
             "continue", "host", "site", "domain", "feed", "callback", "image",
             "img", "src", "source", "load", "page", "file", "proxy", "fetch",
             "resource", "api", "endpoint", "port", "to", "out", "view", "dir"],
    "redirect": ["redirect", "redirect_uri", "redirect_url", "redir", "url",
                 "return", "returnurl", "return_url", "next", "target", "dest",
                 "destination", "continue", "goto", "out", "to", "link", "forward"],
    "lfi": ["file", "path", "page", "doc", "document", "folder", "root", "pg",
            "style", "template", "php_path", "include", "inc", "locate", "show",
            "site", "view", "content", "layout", "mod", "conf", "load", "read"],
    "ssti": ["name", "template", "preview", "id", "page", "message", "content",
             "query", "q", "search", "redirect", "view", "lang"],
    "idor": ["id", "uid", "user_id", "userid", "account", "acc", "order_id",
             "orderid", "doc_id", "file_id", "invoice", "number", "no", "pid",
             "profile", "customer", "key", "ref", "record", "row"],
    "open_file": ["file", "filename", "download", "doc", "attachment", "export"],
}


def params_of(url: str) -> list[str]:
    try:
        return sorted(parse_qs(urlsplit(url).query).keys())
    except Exception:
        return []


def classify_param(name: str) -> list[str]:
    """Classify a param by exact name OR any of its tokens (camelCase-aware).

    Token matching catches `redirect_url`, `returnUrl`, `productId`, … while
    staying precise: it matches whole tokens, so `id` does not match `width`.
    """
    n = name.lower()
    if n in _JUNK_PARAMS:
        return []
    toks = _tokens(name)
    hits = []
    for cls, names in PARAM_CLASSES.items():
        signals = set(names)
        if n in signals or (toks & signals):
            hits.append(cls)
    return hits


def classify_url(url: str) -> dict[str, list[str]]:
    """Map vuln-class -> the params in *url* that match it."""
    out: dict[str, list[str]] = {}
    for p in params_of(url):
        for cls in classify_param(p):
            out.setdefault(cls, []).append(p)
    return out


def parameterized(urls: list[str], skip_static: bool = True) -> list[str]:
    """URLs carrying a testable query string (dedup by path+param-set).

    Static assets and URLs whose only params are cache-busters/tracking are
    dropped by default — they are never worth active testing.
    """
    seen: set[tuple] = set()
    out: list[str] = []
    for u in urls:
        ps = urlsplit(u)
        if not ps.query:
            continue
        if skip_static and is_static(u):
            continue
        names = params_of(u)
        if skip_static and not (set(names) - _JUNK_PARAMS):
            continue                       # only junk params -> skip
        key = (ps.netloc, ps.path, tuple(names))
        if key in seen:
            continue
        seen.add(key)
        out.append(u)
    return out


def surface_map(urls: list[str]) -> dict[str, list[str]]:
    """Aggregate: vuln-class -> sample URLs whose params match that class."""
    surface: dict[str, list[str]] = {}
    for u in parameterized(urls):
        for cls in classify_url(u):
            surface.setdefault(cls, [])
            if len(surface[cls]) < 25:
                surface[cls].append(u)
    return surface
