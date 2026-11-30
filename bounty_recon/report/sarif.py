"""SARIF 2.1.0 report emitter (for GitHub code-scanning / CI ingestion)."""

from __future__ import annotations

import json

from bounty_recon import VERSION
from bounty_recon.core.models import ScanResult

_SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}


def render_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    sarif_results = []
    for f in result.sorted_findings():
        rule_id = f"{f.detector}/{f.title}".replace(" ", "_")[:200]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title[:120] or rule_id,
                "shortDescription": {"text": f.title[:200] or rule_id},
                "properties": {"tags": f.tags, "cwe": f.cwe},
            }
        sarif_results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": f.evidence or f.description or f.title},
            "properties": {
                "severity": f.severity,
                "confidence": f.confidence,
                "target": f.target,
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.target or result.target}
                }
            }],
        })

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "bounty_recon",
                "version": VERSION,
                "informationUri": "https://github.com/ikatsento/bugbounty",
                "rules": list(rules.values()),
            }},
            "results": sarif_results,
        }],
    }
    return json.dumps(doc, indent=2)
