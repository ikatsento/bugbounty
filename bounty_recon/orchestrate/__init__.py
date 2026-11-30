"""Orchestration of external security tools (subfinder, httpx, nuclei, ...).

Every target handed to an external tool is first filtered through the active
scope, so orchestrated tools can never be pointed out of scope by this package.
"""

from bounty_recon.orchestrate.tools import (
    ToolSpec,
    KNOWN_TOOLS,
    find_tool,
    audit_tools,
)
from bounty_recon.orchestrate.nuclei import run_nuclei
from bounty_recon.orchestrate.dalfox import run_dalfox
from bounty_recon.orchestrate.sqlmap import run_sqlmap
from bounty_recon.orchestrate.ffuf import run_ffuf
from bounty_recon.orchestrate.burp import import_urls

__all__ = ["ToolSpec", "KNOWN_TOOLS", "find_tool", "audit_tools",
           "run_nuclei", "run_dalfox", "run_sqlmap", "run_ffuf", "import_urls"]
