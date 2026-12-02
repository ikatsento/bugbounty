"""API route discovery with kiterunner (``kr``).

Katana/gau crawl links; they do not find API routes that are never linked.
kiterunner brute-forces API paths (and methods) from a route wordlist — the
right tool for the auth-gated JSON surface of an SPA. Discovered routes are fed
back as probe targets so :mod:`bounty_recon.detect.api_exposure` and the active
detectors see them.

Needs a route wordlist (``.kite`` or a plain list). Looked up via the
``KITERUNNER_WORDLIST`` env var or a few common locations; skips cleanly if none
is found, so the pipeline never hard-depends on it.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from bounty_recon import scope as _scope
from bounty_recon.orchestrate.tools import find_tool

_WORDLIST_CANDIDATES = (
    "~/.kiterunner/routes-large.kite",
    "~/.kiterunner/routes-small.kite",
    "~/wordlists/routes-large.kite",
    "/usr/share/wordlists/routes-large.kite",
)


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


def _find_wordlist() -> str | None:
    env = os.environ.get("KITERUNNER_WORDLIST")
    if env and Path(env).expanduser().is_file():
        return str(Path(env).expanduser())
    for c in _WORDLIST_CANDIDATES:
        p = Path(c).expanduser()
        if p.is_file():
            return str(p)
    return None


def run_kiterunner(live_urls: list[str], timeout: int = 900) -> tuple[list[str], dict]:
    """Brute-force API routes on *live_urls*. Returns (route_urls, metadata)."""
    binary = find_tool("kr") or find_tool("kiterunner")
    meta = {"tool": "kiterunner", "ran": False, "reason": ""}
    if not binary:
        meta["reason"] = "kiterunner (kr) not installed"
        return [], meta
    wordlist = _find_wordlist()
    if not wordlist:
        meta["reason"] = ("no route wordlist — set KITERUNNER_WORDLIST to a .kite "
                          "file (assetnote routes-large.kite)")
        return [], meta
    targets = [u for u in live_urls if _in_scope(u)]
    if not targets:
        meta["reason"] = "no in-scope targets"
        return [], meta

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write("\n".join(targets))
        in_path = tf.name

    # A .kite (kitebuilder) file loads with -w; a plain word list with -W.
    flag = "-w" if wordlist.endswith(".kite") else "-W"
    cmd = [binary, "scan", in_path, flag, wordlist, "-o", "json", "-x", "3", "-j", "10"]
    routes: set[str] = set()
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
            url = obj.get("url") or ""
            if not url:
                req = obj.get("request") or {}
                host = req.get("host") or ""
                path = req.get("path") or obj.get("path") or ""
                url = (host.rstrip("/") + path) if host else ""
                if url and not url.startswith("http"):
                    url = "https://" + url
            if url and urlsplit(url).scheme in ("http", "https") and _in_scope(url):
                routes.add(url)
        meta.update(ran=True, routes=len(routes))
    except subprocess.TimeoutExpired:
        meta.update(ran=True, reason="timeout")
    except Exception as e:  # noqa: BLE001
        meta.update(reason=f"error: {e}")
    return sorted(routes), meta
