"""Content discovery: brute-force hidden paths/dirs/APIs to expand the surface.

Uses ffuf when installed (fast, JSON output), with a native threaded fallback so
discovery still works without it. Every discovered URL is scope-filtered. The
404/catch-all baseline is learned first so SPA "everything returns 200" sites
don't produce a wall of false hits.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from urllib.parse import urlsplit

from bounty_recon import scope as _scope
from bounty_recon.core.http import http_get, threaded_map
from bounty_recon.detect._active import rand_marker
from bounty_recon.orchestrate.tools import find_tool

# Compact high-signal wordlist (dirs, API routes, admin/debug, config).
WORDLIST = [
    "admin", "administrator", "api", "api/v1", "api/v2", "api/v3", "app", "apps",
    "auth", "backup", "backups", "config", "console", "dashboard", "data", "db",
    "debug", "dev", "docs", "download", "downloads", "export", "files", "graphql",
    "internal", "login", "logout", "logs", "management", "manager", "metrics",
    "monitoring", "oauth", "panel", "private", "prod", "public", "rest", "secret",
    "secrets", "server-status", "services", "settings", "setup", "signin", "signup",
    "staging", "static", "status", "storage", "swagger", "swagger-ui", "system",
    "test", "tmp", "upload", "uploads", "user", "users", "v1", "v2", "webhook",
    "well-known", "wp-admin", "wp-json", "actuator", "health", "ready", "info",
    "env", "version", "robots.txt", "sitemap.xml", "openapi.json", "swagger.json",
    "api-docs", "graphiql", ".well-known/security.txt", "phpinfo.php", "server-info",
    "adminer.php", "phpmyadmin", "jenkins", "grafana", "kibana", "redoc",
]

_MATCH_CODES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405}


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


def _baseline_404(base: str) -> tuple[int, int]:
    """Probe a random path to learn the catch-all status + body size."""
    try:
        st, _, b = http_get(f"{base}/{rand_marker('zz')}{rand_marker('q')}", follow=False, timeout=8)
        return st, len(b or b"")
    except Exception:
        return 404, -1


def _native_discovery(base: str, words, timeout_each=6) -> list[str]:
    base_status, base_len = _baseline_404(base)

    def probe(word: str):
        url = f"{base}/{word.lstrip('/')}"
        if not _in_scope(url):
            return None
        try:
            st, _, b = http_get(url, follow=False, timeout=timeout_each)
        except Exception:
            return None
        if st not in _MATCH_CODES:
            return None
        # reject catch-all: same status AND near-identical size as the random 404
        if st == base_status and base_len > 0 and abs(len(b or b"") - base_len) < 48:
            return None
        return url

    found = [u for _, u in threaded_map(probe, words, label="ffuf") if u]
    return sorted(set(found))


def _ffuf_discovery(binary: str, base: str, words, timeout: int) -> list[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as wf:
        wf.write("\n".join(words))
        wl = wf.name
    cmd = [binary, "-u", f"{base}/FUZZ", "-w", wl, "-mc",
           ",".join(str(c) for c in sorted(_MATCH_CODES)), "-ac", "-json", "-s"]
    urls: set[str] = set()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            u = obj.get("url") or ""
            if u and _in_scope(u):
                urls.add(u)
    except Exception:
        pass
    return sorted(urls)


def run_ffuf(target: str, wordlist=None, timeout: int = 300) -> tuple[list[str], dict]:
    """Discover content under *target*'s host. Returns (urls, metadata)."""
    sp = urlsplit(target)
    base = f"{sp.scheme}://{sp.netloc}" if sp.scheme and sp.netloc else target.rstrip("/")
    words = wordlist or WORDLIST
    binary = find_tool("ffuf")
    meta = {"tool": "ffuf" if binary else "native", "base": base}
    if binary:
        urls = _ffuf_discovery(binary, base, words, timeout)
    else:
        urls = _native_discovery(base, words)
    meta["count"] = len(urls)
    return urls, meta
