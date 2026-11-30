"""Native detectors. Each exposes ``run(target, result)`` returning Findings.

These are deliberately limited to high-signal, low-false-positive checks that
external tools don't do well (header posture, FP-hardened CORS). Deep injection
testing is delegated to dedicated tools via :mod:`bounty_recon.orchestrate`.
"""

from bounty_recon.detect import headers as headers
from bounty_recon.detect import cors as cors
from bounty_recon.detect import secrets as secrets
from bounty_recon.detect import exposures as exposures

DETECTORS = {
    "headers": headers.run,
    "cors": cors.run,
    "secrets": secrets.run,
    "exposures": exposures.run,
}

__all__ = ["DETECTORS", "headers", "cors", "secrets", "exposures"]
