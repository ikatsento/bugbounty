"""Native detectors.

PASSIVE_DETECTORS run once per live host URL and send no payloads
(header posture, CORS, secret extraction, sensitive-path exposure).

ACTIVE_DETECTORS send payloads and MUST only run when active mode is enabled;
they operate on discovered parameterized URLs and confirm before reporting
(SQLi, SSTI, LFI, open-redirect, SSRF, CRLF, command injection, NoSQLi).

CVE fingerprinting lives in :mod:`bounty_recon.cve` and runs per live host.
"""

from bounty_recon.detect import headers, cors, secrets, exposures
from bounty_recon.detect import (
    sqli, ssti, lfi, open_redirect, ssrf, crlf, cmdi, nosqli,
)

PASSIVE_DETECTORS = {
    "headers": headers.run,
    "cors": cors.run,
    "secrets": secrets.run,
    "exposures": exposures.run,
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

# Backwards-compatible alias: the passive set is the default "detectors".
DETECTORS = PASSIVE_DETECTORS

__all__ = [
    "PASSIVE_DETECTORS", "ACTIVE_DETECTORS", "DETECTORS",
    "headers", "cors", "secrets", "exposures",
    "sqli", "ssti", "lfi", "open_redirect", "ssrf", "crlf", "cmdi", "nosqli",
]
