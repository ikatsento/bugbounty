"""DNS resolution and dangling-CNAME (sub-domain takeover) detection."""

from __future__ import annotations

import socket

from bounty_recon.core.http import http_get, threaded_map

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:  # pragma: no cover
    HAS_DNS = False

# CNAME target substring -> body fingerprint of an unclaimed service.
TAKEOVER_FINGERPRINTS = {
    "s3.amazonaws.com": "NoSuchBucket",
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "herokudns.com": "No such app",
    "ghs.googlehosted.com": "404",
    "wordpress.com": "Do you want to register",
    "pantheonsite.io": "The gods are wise",
    "fastly.net": "Fastly error: unknown domain",
    "zendesk.com": "Help Center Closed",
    "unbouncepages.com": "The requested URL was not found",
    "readthedocs.io": "unknown to Read the Docs",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
}


def _resolve_one(host: str) -> dict:
    rec = {"A": [], "CNAME": [], "MX": [], "live": False}
    try:
        if HAS_DNS:
            for rtype in ("A", "CNAME", "MX"):
                try:
                    for r in dns.resolver.resolve(host, rtype):
                        rec[rtype].append(str(r))
                    if rtype == "A":
                        rec["live"] = True
                except Exception:
                    pass
        else:
            rec["A"].append(socket.gethostbyname(host))
            rec["live"] = True
    except Exception:
        pass
    return rec


def resolve_dns(hosts: list[str]) -> dict[str, dict]:
    results = threaded_map(_resolve_one, hosts, label="dns")
    return {host: rec for host, rec in results if rec is not None}


def check_dns_takeover(host: str, cnames: list[str]) -> dict | None:
    for cname in cnames:
        for svc, fingerprint in TAKEOVER_FINGERPRINTS.items():
            if svc in cname:
                try:
                    _, _, body = http_get(f"https://{host}", timeout=8)
                    if fingerprint.lower() in body.decode("utf-8", "replace").lower():
                        return {"host": host, "cname": cname, "service": svc,
                                "fingerprint": fingerprint}
                except Exception:
                    pass
    return None
