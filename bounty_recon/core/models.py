"""Data models for findings and scan results."""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass, field, asdict
from typing import Any

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEV_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Info": "⚪"}
VALID_SEVERITIES = tuple(SEV_ORDER)

# Confidence: how sure we are the finding is real & exploitable, not just a signal.
VALID_CONFIDENCE = ("confirmed", "firm", "tentative")


def severity_rank(sev: str) -> int:
    return SEV_ORDER.get(sev, 99)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Finding:
    """A single vulnerability / observation.

    ``confidence`` separates a *confirmed* exploitable issue from a mere
    *signal*, which is what keeps the false-positive rate down: reporting
    layers can gate on it.
    """

    severity: str                       # Critical / High / Medium / Low / Info
    title: str
    target: str                         # host or URL the finding applies to
    confidence: str = "firm"            # confirmed / firm / tentative
    detector: str = ""                  # module that produced it (e.g. "detect.cors")
    evidence: str = ""                  # concrete proof (request/response excerpt)
    description: str = ""
    remediation: str = ""
    cwe: str = ""                       # e.g. "CWE-79"
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEV_ORDER:
            raise ValueError(f"invalid severity {self.severity!r}")
        if self.confidence not in VALID_CONFIDENCE:
            raise ValueError(f"invalid confidence {self.confidence!r}")

    @property
    def rank(self) -> int:
        return severity_rank(self.severity)

    @property
    def dedup_key(self) -> str:
        """Stable key for de-duplicating equivalent findings across hosts."""
        basis = f"{self.detector}|{self.title}|{self.target}".lower()
        return hashlib.sha1(basis.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Aggregate state for one scan run."""

    target: str
    timestamp: str = field(default_factory=_now)
    scope_source: str = ""
    subdomains: list = field(default_factory=list)
    dns_records: dict = field(default_factory=dict)
    live_hosts: list = field(default_factory=list)
    technologies: dict = field(default_factory=dict)
    endpoints: list = field(default_factory=list)
    parameters: list = field(default_factory=list)
    surface: dict = field(default_factory=dict)   # vuln-class -> sample param URLs
    findings: list[Finding] = field(default_factory=list)
    tool_runs: list[dict] = field(default_factory=list)   # orchestrated tool metadata
    summary: dict = field(default_factory=dict)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.rank, f.title))

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEV_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        d["summary"] = {**self.summary, "counts": self.counts()}
        return d
