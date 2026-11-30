"""bounty_recon — scope-safe bug-bounty recon & scan orchestrator.

A thin, well-tested orchestration layer:
  1. HARD scope enforcement before any request leaves the machine.
  2. Fast native recon (subdomains, live hosts, DNS).
  3. Orchestration of best-in-class external tools (subfinder, httpx,
     nuclei, dalfox, sqlmap) rather than hand-rolled injection probes.
  4. Native correlation, dedup, triage and reporting (MD / JSON / SARIF).

Rebuilt from the v5.x monolith into a modular package. The legacy
single-file implementation is preserved under ``legacy/`` and in git
history for reference.
"""

VERSION = "6.0.0"

__all__ = ["VERSION"]
