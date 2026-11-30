"""Harvest URLs from archives (gau) and live crawl (katana), scope-filtered.

This is the surface-discovery step that feeds the active param testers
(dalfox/sqlmap). Every URL is filtered through the active scope before it is
returned, so nothing out of scope is ever harvested or handed downstream.
"""

from __future__ import annotations

import subprocess
from urllib.parse import urlsplit

from bounty_recon import scope as _scope
from bounty_recon.orchestrate.tools import find_tool

_MAX_URLS = 5000


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


def _run_gau(domain: str, timeout: int) -> set[str]:
    binary = find_tool("gau")
    if not binary:
        return set()
    out: set[str] = set()
    try:
        proc = subprocess.run([binary, "--threads", "5", "--subs", domain],
                              capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            u = line.strip()
            if u.startswith("http") and _in_scope(u):
                out.add(u)
    except Exception:
        pass
    return out


def _run_katana(url: str, timeout: int, depth: int = 2) -> set[str]:
    binary = find_tool("katana")
    if not binary:
        return set()
    out: set[str] = set()
    try:
        proc = subprocess.run(
            [binary, "-u", url, "-silent", "-d", str(depth), "-jc", "-kf", "all"],
            capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            u = line.strip()
            if u.startswith("http") and _in_scope(u):
                out.add(u)
    except Exception:
        pass
    return out


def harvest_urls(domain: str, live_urls: list[str], gau_timeout: int = 180,
                 katana_timeout: int = 180) -> tuple[list[str], dict]:
    """Collect in-scope URLs via gau (archives) + katana (crawl of live hosts)."""
    meta = {"tool": "gau+katana", "gau": bool(find_tool("gau")),
            "katana": bool(find_tool("katana"))}
    urls: set[str] = set()
    urls |= _run_gau(domain, gau_timeout)
    for u in live_urls[:5]:                 # crawl the first few live hosts
        urls |= _run_katana(u, katana_timeout)
        if len(urls) >= _MAX_URLS:
            break
    result = sorted(urls)[:_MAX_URLS]
    meta["count"] = len(result)
    return result, meta
