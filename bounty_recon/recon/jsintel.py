"""JavaScript intelligence — mine JS bundles for hidden API endpoints, Next.js
routes, and referenced cloud buckets.

On SPAs (React/Next/Vue) the real server-side surface lives inside JS chunks, not
in passively-harvested URLs. Pulling API paths out of the JS feeds them into the
surface map and the active detectors — this is the main surface-expander for the
"grab everything and test it" goal. Everything is same-host / scope-gated; cloud
buckets are only REPORTED (referenced), never probed out of scope.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bounty_recon.core.http import http_get

# API-ish path strings embedded in JS.
_API_PATH = re.compile(
    r'["\'](/(?:api|v[0-9]|rest|graphql|admin|auth|oauth|user|users|account|'
    r'webhook|settings|config|internal|private|payment|order|upload)'
    r'[a-zA-Z0-9_\-/\.]+[\?a-zA-Z0-9_\-=&]*)["\']')
_SCRIPT_SRC = re.compile(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', re.I)
_BUILD_ID = re.compile(r'"buildId"\s*:\s*"([a-zA-Z0-9_\-]+)"')
_BUCKET_REFS = [
    re.compile(r'https?://[a-z0-9.\-]+\.s3[a-z0-9.\-]*\.amazonaws\.com[^\s"\'<>]*', re.I),
    re.compile(r'https?://s3\.amazonaws\.com/[a-z0-9._\-]+[^\s"\'<>]*', re.I),
    re.compile(r'https?://storage\.googleapis\.com/[a-z0-9._\-]+[^\s"\'<>]*', re.I),
    re.compile(r'https?://[a-z0-9\-]+\.blob\.core\.windows\.net[^\s"\'<>]*', re.I),
]
_MAX_JS = 40
_MAX_BYTES = 3_000_000


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _same_host_js(base_url: str, html: str) -> list[str]:
    own = urlsplit(base_url).netloc.lower()
    out: list[str] = []
    for src in _SCRIPT_SRC.findall(html):
        full = urljoin(base_url, src)
        if urlsplit(full).netloc.lower() == own:
            out.append(full)
    return out


def _nextjs_chunks(base_url: str, html: str) -> list[str]:
    origin = _origin(base_url)
    chunks: list[str] = []
    try:
        bid = _BUILD_ID.search(html)
        manifest = (f"{origin}/_next/static/{bid.group(1)}/_buildManifest.js"
                    if bid else None)
        if not manifest:
            m = re.search(r'src=["\']([^"\']+/_buildManifest\.js[^"\']*)["\']', html)
            manifest = urljoin(base_url, m.group(1)) if m else None
        if manifest:
            st, _, body = http_get(manifest, timeout=8)
            if st == 200:
                mt = body.decode("utf-8", "replace")
                for c in re.findall(r'["\'](static/chunks/[^"\']+\.js)["\']', mt):
                    chunks.append(f"{origin}/_next/{c}")
    except Exception:
        pass
    return chunks


def harvest(live_urls: list[str]) -> dict:
    """Return {'endpoints': [...full urls], 'buckets': [...], 'js': [...]}."""
    endpoints: set[str] = set()
    buckets: set[str] = set()
    js_seen: set[str] = set()

    for base in live_urls[:5]:
        try:
            _, _, body = http_get(base, timeout=10)
        except Exception:
            continue
        html = body[:_MAX_BYTES].decode("utf-8", "replace")
        origin = _origin(base)
        for rx in _BUCKET_REFS:
            buckets.update(rx.findall(html))
        js_urls = _same_host_js(base, html) + _nextjs_chunks(base, html)

        for js in js_urls:
            if js in js_seen or len(js_seen) >= _MAX_JS:
                continue
            js_seen.add(js)
            try:
                st, _, jb = http_get(js, timeout=10)
            except Exception:
                continue
            if st != 200 or not jb:
                continue
            text = jb[:_MAX_BYTES].decode("utf-8", "replace")
            for m in _API_PATH.finditer(text):
                path = m.group(1).strip()
                if len(path) > 4 and not path.endswith((".js", ".css", ".svg", ".png")):
                    endpoints.add(origin + path)
            for rx in _BUCKET_REFS:
                buckets.update(rx.findall(text))

    return {
        "endpoints": sorted(endpoints),
        "buckets": sorted(buckets),
        "js": sorted(js_seen),
    }
