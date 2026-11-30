"""Parameter extraction + vuln-class classification.

Encodes the "which parameter smells like which bug" knowledge that web-pentest
write-ups teach, as name-based heuristics. Used to route discovered URLs to the
right active tester (XSS->dalfox, SQLi->sqlmap) and to surface an attack-surface
map without any active probing.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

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
    n = name.lower()
    hits = []
    for cls, names in PARAM_CLASSES.items():
        if n in names or any(part == n for part in names):
            hits.append(cls)
    return hits


def classify_url(url: str) -> dict[str, list[str]]:
    """Map vuln-class -> the params in *url* that match it."""
    out: dict[str, list[str]] = {}
    for p in params_of(url):
        for cls in classify_param(p):
            out.setdefault(cls, []).append(p)
    return out


def parameterized(urls: list[str]) -> list[str]:
    """URLs that carry a query string (dedup by path+param-set)."""
    seen: set[tuple] = set()
    out: list[str] = []
    for u in urls:
        ps = urlsplit(u)
        if not ps.query:
            continue
        key = (ps.netloc, ps.path, tuple(params_of(u)))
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
