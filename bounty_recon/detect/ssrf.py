"""Server-side request forgery detector (active).

Confirmation rule: a parameter is only a finding when the server actually
fetches a cloud-metadata endpoint and reflects its content back. For each
candidate param we set it to each URL in ``CLOUD_METADATA_TARGETS`` and emit a
Finding ONLY when the response body contains one of ``CLOUD_METADATA_MARKERS``
(e.g. ``instance-id``, ``ami-id``, ``security-credentials``). Reflection of the
payload URL alone, timeouts, or status codes are NOT enough — this tool has no
OOB listener, so only content-reflected SSRF is confirmable here, which is
intentional; everything else is skipped silently.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    CLOUD_METADATA_MARKERS,
    CLOUD_METADATA_TARGETS,
    candidate_params,
    set_param,
)


def _marker_seen(body: bytes, meta_url: str) -> str | None:
    """Return the metadata marker found in *body*, if any.

    The reflected payload URL is stripped first: some markers (``meta-data``,
    ``computeMetadata``) occur inside the metadata URLs themselves, so a server
    that merely echoes the payload back must not look like a fetch. Only a
    marker surviving in the remaining content proves the endpoint was fetched.
    """
    text = (body or b"").decode("utf-8", "replace")
    text = text.replace(meta_url, "")
    for marker in CLOUD_METADATA_MARKERS:
        if marker in text:
            return marker
    return None


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings
    for param in candidate_params(target, "ssrf"):
        confirmed = False
        for service, meta_url in CLOUD_METADATA_TARGETS.items():
            probe = set_param(target, param, meta_url)
            try:
                status, _hdrs, body = http_get(probe, timeout=8)
            except Exception:
                continue
            marker = _marker_seen(body, meta_url)
            if not marker:
                continue
            findings.append(Finding(
                severity="Critical",
                title=f"Server-side request forgery in '{param}'",
                target=probe,
                confidence="confirmed",
                detector="detect.ssrf",
                evidence=f"Param set to {service} metadata endpoint {meta_url!r} → "
                         f"HTTP {status}; response reflected metadata marker {marker!r}, "
                         "proving the server fetched the internal endpoint.",
                remediation="Allowlist outbound hosts; block RFC1918 and 169.254.169.254 "
                            "(link-local / cloud metadata); disable unused URL schemes and "
                            "resolve + re-validate the host after redirects.",
                cwe="CWE-918",
                tags=["ssrf"],
            ))
            confirmed = True
            break   # one confirmed metadata service per param is enough
        if confirmed:
            continue
    return findings
