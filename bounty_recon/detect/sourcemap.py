"""JavaScript source-map exposure detector.

A published ``.js.map`` file leaks the original source of a bundle — directory
layout, developer comments, and frequently hard-coded secrets that minification
would otherwise obscure. On modern SPAs this is a common, real finding.

Confirmation rule: a map URL is only reported when it returns HTTP 200 with a
*genuine* JSON source map — the body starts with ``{`` and carries ``"version"``
plus ``"sources"`` or ``"mappings"``. SPA catch-all routes that serve the app
shell (HTML) with a 200 are rejected, which keeps the false-positive rate down.

Bonus: when a map embeds ``sourcesContent`` (the original source text), that text
is scanned with :func:`bounty_recon.detect.secrets.scan_text`, so any leaked and
already-masked credentials are reported too.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect.secrets import scan_text

_SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
# //# sourceMappingURL=app.js.map   (also legacy //@)
_SM_COMMENT = re.compile(
    r'//[#@]\s*sourceMappingURL\s*=\s*([^\s"\'<>]+)', re.I)

_MAX_JS = 15              # cap JS files inspected per page
_MAX_MAPS = 10            # cap sourcemap findings reported
_MAX_BYTES = 5_000_000    # cap bytes decoded from any single response
_MAX_SCAN = 2_000_000     # cap sourcesContent text handed to the secret scanner


def _collect_js_urls(base_url: str, html: str) -> list[str]:
    """Same-host ``<script src=...js>`` URLs, de-duplicated, order-preserving."""
    own = urlsplit(base_url).netloc.lower()
    urls: list[str] = []
    seen: set[str] = set()
    for src in _SCRIPT_SRC.findall(html):
        full = urljoin(base_url, src)
        if urlsplit(full).netloc.lower() != own:       # same host only
            continue
        path = urlsplit(full).path.lower()
        if not path.endswith(".js"):
            continue
        if full in seen:
            continue
        seen.add(full)
        urls.append(full)
    return urls[:_MAX_JS]


def _map_candidates(js_url: str, js_body: bytes) -> list[str]:
    """Candidate map URLs for a JS file: a declared comment, then ``<js>.map``."""
    cands: list[str] = []
    text = js_body[:_MAX_BYTES].decode("utf-8", "replace")
    for rel in _SM_COMMENT.findall(text):
        rel = rel.strip()
        if rel.startswith("data:"):          # inline map, nothing to fetch
            continue
        cands.append(urljoin(js_url, rel))
    cands.append(js_url + ".map")
    # de-dup, preserve order
    out: list[str] = []
    seen: set[str] = set()
    for c in cands:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _parse_source_map(body: bytes) -> dict | None:
    """Return the parsed map iff it is a real JSON source map, else ``None``."""
    stripped = body[:_MAX_BYTES].lstrip()
    if not stripped.startswith(b"{"):
        return None
    text = stripped.decode("utf-8", "replace")
    if '"version"' not in text:
        return None
    if '"sources"' not in text and '"mappings"' not in text:
        return None
    try:
        data = json.loads(text)
    except Exception:
        return None
    if not isinstance(data, dict) or "version" not in data:
        return None
    if "sources" not in data and "mappings" not in data:
        return None
    return data


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        _, _, body = http_get(target, timeout=10)
    except Exception:
        return findings
    html = body[:_MAX_BYTES].decode("utf-8", "replace")

    seen_maps: set[str] = set()
    maps_reported = 0

    for js_url in _collect_js_urls(target, html):
        if maps_reported >= _MAX_MAPS:
            break
        try:
            _, _, js_body = http_get(js_url, timeout=10)
        except Exception:
            continue

        for map_url in _map_candidates(js_url, js_body):
            if maps_reported >= _MAX_MAPS:
                break
            if map_url in seen_maps:
                continue
            seen_maps.add(map_url)
            try:
                status, _, map_body = http_get(map_url, timeout=10)
            except Exception:
                continue
            if status != 200:
                continue
            data = _parse_source_map(map_body)
            if data is None:                   # HTML app-shell / not a real map
                continue

            sources = data.get("sources") or []
            n_sources = len(sources) if isinstance(sources, list) else 0
            contents = data.get("sourcesContent")
            has_contents = isinstance(contents, list) and any(
                isinstance(c, str) and c for c in contents)

            evidence = (
                f"Source map at {map_url} returned HTTP 200 with a valid JSON "
                f"source map ({n_sources} sources entr"
                f"{'y' if n_sources == 1 else 'ies'}; "
                f"sourcesContent {'present' if has_contents else 'absent'}).")
            findings.append(Finding(
                severity="Medium",
                title="JavaScript source map exposed",
                target=map_url,
                confidence="confirmed",
                detector="detect.sourcemap",
                evidence=evidence,
                remediation="Do not deploy .js.map files to production, or restrict "
                            "them to internal/authenticated access; strip the "
                            "sourceMappingURL comment from shipped bundles.",
                cwe="CWE-540",
                tags=["sourcemap", "info-leak"],
            ))
            maps_reported += 1

            if has_contents:
                joined = "\n".join(
                    c for c in contents if isinstance(c, str))[:_MAX_SCAN]
                findings += scan_text(joined, map_url)

            break   # one confirmed map per JS file is enough
    return findings
