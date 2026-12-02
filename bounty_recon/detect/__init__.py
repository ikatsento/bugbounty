"""Native detectors, grouped by how the pipeline drives them.

PASSIVE_DETECTORS   — per discovered URL, no payloads (headers, CORS, secrets,
                      sensitive-path exposure).
HOST_DETECTORS      — once per live host (GraphQL introspection, JWT weaknesses).
ACTIVE_URL_DETECTORS— per discovered URL, intrusive, needs no params
                      (401/403 access-control bypass).
ACTIVE_DETECTORS    — per parameterized URL, intrusive, confirm-first
                      (SQLi, SSTI, LFI, open-redirect, SSRF, CRLF, CMDi, NoSQLi).

Version-aware CVE fingerprinting lives in :mod:`bounty_recon.cve`.
"""

from bounty_recon.detect import headers, cors, secrets, exposures, infoleak
from bounty_recon.detect import graphql, jwt, access_control, host_header, xxe
from bounty_recon.detect import sourcemap, api_exposure, pii, idor
from bounty_recon.detect import (
    sqli, ssti, lfi, open_redirect, ssrf, crlf, cmdi, nosqli,
)

PASSIVE_DETECTORS = {
    "headers": headers.run,
    "cors": cors.run,
    "secrets": secrets.run,
    "exposures": exposures.run,
    "infoleak": infoleak.run,
    "api_exposure": api_exposure.run,
    "pii": pii.run,
}

HOST_DETECTORS = {
    "graphql": graphql.run,
    "jwt": jwt.run,
    "sourcemap": sourcemap.run,
}

ACTIVE_URL_DETECTORS = {
    "access_control": access_control.run,
    "host_header": host_header.run,
    "xxe": xxe.run,
    "idor": idor.run,
}

ACTIVE_DETECTORS = {
    "sqli": sqli.run,
    "ssti": ssti.run,
    "lfi": lfi.run,
    "open_redirect": open_redirect.run,
    "ssrf": ssrf.run,
    "crlf": crlf.run,
    "cmdi": cmdi.run,
    "nosqli": nosqli.run,
}

# Backwards-compatible alias.
DETECTORS = PASSIVE_DETECTORS

__all__ = [
    "PASSIVE_DETECTORS", "HOST_DETECTORS", "ACTIVE_URL_DETECTORS",
    "ACTIVE_DETECTORS", "DETECTORS",
    "headers", "cors", "secrets", "exposures", "infoleak",
    "graphql", "jwt", "sourcemap", "access_control", "host_header", "xxe",
    "api_exposure", "pii", "idor",
    "sqli", "ssti", "lfi", "open_redirect", "ssrf", "crlf", "cmdi", "nosqli",
]
