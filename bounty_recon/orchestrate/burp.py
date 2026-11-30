"""Import URLs from a Burp Suite export or a plain URL list.

This is the bridge to AUTHENTICATED surface: passive recon and crawling only
see what's reachable without a session. Proxy your authenticated browsing (or an
API client) through Burp, "Save items" / copy URLs, and feed the file here — the
imported URLs flow into the surface map and the active detectors, so the tool
tests the endpoints that actually matter.

URLs are extracted without parsing the XML as a document (no entity resolution),
and every imported URL is scope-filtered.
"""

from __future__ import annotations

import re
from pathlib import Path

from bounty_recon import scope as _scope

# <url>http://..</url>  and  <url><![CDATA[http://..]]></url>
_URL_TAG = re.compile(r"<url>\s*(?:<!\[CDATA\[)?\s*(https?://[^<\]]+?)\s*(?:\]\]>)?\s*</url>",
                      re.I)
_BARE_URL = re.compile(r"https?://[^\s\"'<>)]+", re.I)


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


def parse_burp_xml(text: str) -> list[str]:
    """Extract request URLs from a Burp 'Save items' XML export (string)."""
    return [m.group(1).strip() for m in _URL_TAG.finditer(text)]


def parse_url_list(text: str) -> list[str]:
    """Extract URLs from a plain list (one per line) or any text blob."""
    out: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = _BARE_URL.search(line)
        if m:
            out.append(m.group(0))
    return out


def import_urls(paths: list[str]) -> tuple[list[str], dict]:
    """Load + scope-filter URLs from one or more Burp XML / URL-list files."""
    found: set[str] = set()
    read_ok = 0
    for p in paths or []:
        try:
            text = Path(p).read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        read_ok += 1
        urls = parse_burp_xml(text) if "<url>" in text.lower() else parse_url_list(text)
        for u in urls:
            if _in_scope(u):
                found.add(u)
    out = sorted(found)
    return out, {"tool": "import", "files": read_ok, "count": len(out)}
