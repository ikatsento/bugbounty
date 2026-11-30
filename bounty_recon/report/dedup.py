"""Collapse equivalent findings, keeping the highest-severity representative."""

from __future__ import annotations

from bounty_recon.core.models import Finding


def dedup_findings(findings: list[Finding]) -> list[Finding]:
    best: dict[str, Finding] = {}
    for f in findings:
        key = f.dedup_key
        cur = best.get(key)
        if cur is None or f.rank < cur.rank:
            best[key] = f
    return sorted(best.values(), key=lambda f: (f.rank, f.detector, f.title))
