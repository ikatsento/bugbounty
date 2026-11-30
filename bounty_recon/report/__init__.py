"""Reporting: dedup + Markdown / JSON / SARIF emitters."""

from bounty_recon.report.dedup import dedup_findings
from bounty_recon.report.markdown import render_markdown
from bounty_recon.report.json_report import render_json
from bounty_recon.report.sarif import render_sarif

__all__ = ["dedup_findings", "render_markdown", "render_json", "render_sarif"]
