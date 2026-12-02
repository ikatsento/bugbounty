"""Hidden HTTP parameter discovery with Arjun.

Many endpoints accept parameters that never appear in any crawled URL — the
classic "hidden param" surface (debug=, admin=, redirect=, id=). Arjun brute-
forces them; the discovered params are turned into parameterised URLs that flow
straight into the active injection detectors (SQLi/XSS/SSRF/...), so a hidden
param is actually *tested*, not just listed. Falls back silently if absent.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

from bounty_recon import scope as _scope
from bounty_recon.orchestrate.tools import find_tool

_MAX_TARGETS = 25


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


def _with_params(url: str, params: list[str]) -> str:
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    for p in params:
        q.setdefault(p, "1")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       urlencode(q), parts.fragment))


def run_arjun(urls: list[str], method: str = "GET",
              timeout: int = 600) -> tuple[list[str], dict]:
    """Discover hidden params on *urls*. Returns (parameterised_urls, metadata)."""
    binary = find_tool("arjun")
    targets = [u for u in urls[:_MAX_TARGETS] if _in_scope(u)]
    meta = {"tool": "arjun", "ran": False, "reason": "", "targets": len(targets)}
    if not binary:
        meta["reason"] = "arjun not installed"
        return [], meta
    if not targets:
        meta["reason"] = "no in-scope targets"
        return [], meta

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as inf:
        inf.write("\n".join(targets))
        in_path = inf.name
    out_path = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False).name

    cmd = [binary, "-i", in_path, "-oJ", out_path, "-m", method, "-q"]
    param_urls: set[str] = set()
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        meta["ran"] = True
        # Arjun writes the file only when it finds params; empty/absent = 0 found.
        try:
            raw = open(out_path, encoding="utf-8").read().strip()
        except OSError:
            raw = ""
        if not raw:
            meta["found"] = 0
            return [], meta
        data = json.loads(raw)
        # Shape varies by version: {url: {"params":[...]}} or {url: [params]} or
        # a list of {"url":..., "params":[...]}.
        items = (data.items() if isinstance(data, dict)
                 else [(d.get("url"), d) for d in data if isinstance(d, dict)])
        for url, info in items:
            if isinstance(info, dict):
                params = info.get("params") or info.get("parameters")
            else:
                params = info
            if url and params and _in_scope(url):
                param_urls.add(_with_params(url, list(params)))
        meta["found"] = len(param_urls)
    except subprocess.TimeoutExpired:
        meta.update(ran=True, reason="timeout")
    except Exception as e:  # noqa: BLE001
        meta.update(reason=f"parse: {e}")
    return sorted(param_urls), meta
