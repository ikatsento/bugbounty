"""JSON report emitter."""

from __future__ import annotations

import json

from bounty_recon.core.models import ScanResult


def render_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent, default=str)
