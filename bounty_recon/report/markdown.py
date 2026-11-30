"""Markdown report emitter."""

from __future__ import annotations

from bounty_recon.core.models import ScanResult, SEV_EMOJI


def render_markdown(result: ScanResult) -> str:
    counts = result.counts()
    lines: list[str] = []
    lines.append(f"# Bug Bounty Scan — {result.target}")
    lines.append("")
    lines.append(f"- **Scanned:** {result.timestamp}")
    if result.scope_source:
        lines.append(f"- **Scope:** `{result.scope_source}`")
    lines.append(f"- **Live hosts:** {len(result.live_hosts)}  "
                 f"**Sub-domains:** {len(result.subdomains)}")
    sev_line = "  ".join(f"{SEV_EMOJI[s]} {s}: {counts[s]}" for s in SEV_EMOJI)
    lines.append(f"- **Findings:** {sev_line}")
    lines.append("")

    if result.surface:
        lines.append("## Attack surface (parameters by vuln class)")
        lines.append("")
        for cls, urls in sorted(result.surface.items()):
            lines.append(f"- **{cls}** — {len(urls)} candidate URL(s), e.g. `{urls[0]}`")
        lines.append("")

    findings = result.sorted_findings()
    if not findings:
        lines.append("_No findings._")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")
    for f in findings:
        emoji = SEV_EMOJI.get(f.severity, "")
        lines.append(f"### {emoji} [{f.severity}] {f.title}")
        lines.append("")
        lines.append(f"- **Target:** `{f.target}`")
        lines.append(f"- **Confidence:** {f.confidence}  ·  **Detector:** `{f.detector}`")
        if f.cwe:
            lines.append(f"- **CWE:** {f.cwe}")
        if f.evidence:
            lines.append(f"- **Evidence:** {f.evidence}")
        if f.description:
            lines.append(f"- **Description:** {f.description}")
        if f.remediation:
            lines.append(f"- **Remediation:** {f.remediation}")
        if f.references:
            refs = ", ".join(f.references[:6])
            lines.append(f"- **References:** {refs}")
        lines.append("")
    return "\n".join(lines)
