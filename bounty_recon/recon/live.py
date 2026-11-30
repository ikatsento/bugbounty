"""Live-host probing: which hosts answer on HTTPS/HTTP, and basic fingerprint."""

from __future__ import annotations

from bounty_recon.core.http import http_get, threaded_map


def _norm(hdrs: dict) -> dict:
    return {k.lower(): v for k, v in hdrs.items()}


def _check_one(host: str) -> dict | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            status, hdrs, _ = http_get(url, follow=True, timeout=8)
            h = _norm(hdrs)
            return {
                "host": host,
                "url": url,
                "scheme": scheme,
                "status": status,
                "server": h.get("server", ""),
                "powered_by": h.get("x-powered-by", ""),
                "redirect": h.get("location", ""),
            }
        except Exception:
            continue
    return None


def check_live(hosts: list[str]) -> list[dict]:
    results = threaded_map(_check_one, hosts, label="live")
    return [r for _, r in results if r]
