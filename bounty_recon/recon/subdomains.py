"""Passive subdomain enumeration from free public sources.

All discovered hosts are filtered through the active scope by the caller
before any of them is probed; enumeration itself only queries third-party
passive-DNS APIs about the apex domain.
"""

from __future__ import annotations

import json
import re

from bounty_recon.core.http import http_get


def _crtsh(domain: str) -> set[str]:
    subs: set[str] = set()
    try:
        status, _, body = http_get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20)
        if status == 200:
            for entry in json.loads(body):
                for n in entry.get("name_value", "").split("\n"):
                    n = n.strip().lstrip("*.").lower()
                    if n.endswith(f".{domain}") or n == domain:
                        subs.add(n)
    except Exception:
        pass
    return subs


def _hackertarget(domain: str) -> set[str]:
    subs: set[str] = set()
    try:
        status, _, body = http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
        if status == 200:
            for line in body.decode("utf-8", "replace").splitlines():
                if "," in line:
                    host = line.split(",")[0].strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
    except Exception:
        pass
    return subs


def _alienvault(domain: str) -> set[str]:
    subs: set[str] = set()
    try:
        status, _, body = http_get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=12)
        if status == 200:
            for entry in json.loads(body).get("passive_dns", []):
                h = entry.get("hostname", "").strip().lower()
                if h.endswith(f".{domain}") or h == domain:
                    subs.add(h)
    except Exception:
        pass
    return subs


def _anubis(domain: str) -> set[str]:
    subs: set[str] = set()
    try:
        status, _, body = http_get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=10)
        if status == 200:
            for s in json.loads(body):
                s = s.strip().lower()
                if s.endswith(f".{domain}") or s == domain:
                    subs.add(s)
    except Exception:
        pass
    return subs


def _rapiddns(domain: str) -> set[str]:
    subs: set[str] = set()
    try:
        status, _, body = http_get(f"https://rapiddns.io/subdomain/{domain}?full=1", timeout=12)
        if status == 200:
            text = body.decode("utf-8", "replace")
            for m in re.finditer(rf'<td>([a-zA-Z0-9_\-\.]+\.{re.escape(domain)})</td>', text):
                subs.add(m.group(1).lower())
    except Exception:
        pass
    return subs


SOURCES = {
    "crt.sh": _crtsh,
    "hackertarget": _hackertarget,
    "alienvault": _alienvault,
    "anubis": _anubis,
    "rapiddns": _rapiddns,
}


def enum_subdomains(domain: str, sources: list[str] | None = None) -> list[str]:
    """Return a sorted list of discovered sub-domains (apex included)."""
    use = sources or list(SOURCES)
    found: set[str] = set()
    for name in use:
        fn = SOURCES.get(name)
        if fn:
            found |= fn(domain)
    found.add(domain)
    return sorted(found)
