"""Run sqlmap (SQLi) against a single in-scope URL; parse the verdict.

Defaults are intentionally conservative: detection only (no --dump, no --os-shell),
batch/non-interactive, low risk/level. sqlmap is only invoked on an explicit URL
the caller passes — never swept across a whole host list automatically.
"""

from __future__ import annotations

import re
import subprocess

from bounty_recon import scope as _scope
from bounty_recon.core.models import Finding
from bounty_recon.orchestrate.tools import find_tool

_INJECTABLE = re.compile(r"the following injection point|is vulnerable|Parameter:\s", re.I)


def run_sqlmap(url: str, data: str | None = None, level: int = 1, risk: int = 1,
               timeout: int = 900) -> tuple[list[Finding], dict]:
    binary = find_tool("sqlmap")
    meta = {"tool": "sqlmap", "ran": False, "reason": "", "target": url}
    if not binary:
        meta["reason"] = "sqlmap not installed"
        return [], meta

    active = _scope.active()
    if active is not None and not active.allows(url):
        meta["reason"] = "target out of scope"
        return [], meta

    cmd = [binary, "-u", url, "--batch", "--disable-coloring",
           f"--level={level}", f"--risk={risk}", "--technique=BEUST"]
    if data:
        cmd += ["--data", data]

    findings: list[Finding] = []
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = proc.stdout + proc.stderr
        params = re.findall(r"Parameter:\s*([^\s(]+)", out)
        if _INJECTABLE.search(out):
            findings.append(Finding(
                severity="Critical",
                title="SQL injection (sqlmap)",
                target=url,
                confidence="confirmed",
                detector="orchestrate.sqlmap",
                evidence=("sqlmap confirmed an injectable parameter"
                          + (f": {', '.join(sorted(set(params)))}" if params else "")),
                remediation="Use parameterized queries / prepared statements.",
                cwe="CWE-89",
                tags=["sqli", "sqlmap"],
            ))
        meta.update(ran=True, returncode=proc.returncode, injectable=bool(findings))
    except subprocess.TimeoutExpired:
        meta.update(ran=True, reason="timeout")
    except Exception as e:  # noqa: BLE001
        meta.update(reason=f"error: {e}")
    return findings, meta
