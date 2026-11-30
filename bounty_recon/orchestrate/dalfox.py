"""Run dalfox (XSS scanner) against in-scope URLs; parse JSON into Findings."""

from __future__ import annotations

import json
import subprocess

from bounty_recon import scope as _scope
from bounty_recon.core.models import Finding
from bounty_recon.orchestrate.tools import find_tool


def _finding_from_dalfox(obj: dict) -> Finding | None:
    url = obj.get("data") or obj.get("url") or ""
    if not url:
        return None
    sev_map = {"High": "High", "Medium": "Medium", "Low": "Low", "Info": "Info"}
    sev = sev_map.get(obj.get("severity", "Medium"), "Medium")
    poc_type = obj.get("type", "")
    # Verified reflected/DOM XSS from dalfox is high-confidence; "grep"/"G" is weaker.
    confirmed = str(poc_type).upper() in ("V", "R", "VERIFY", "REFLECTED", "DOM")
    return Finding(
        severity="High" if confirmed else sev,
        title="XSS (dalfox)",
        target=url,
        confidence="confirmed" if confirmed else "tentative",
        detector="orchestrate.dalfox",
        evidence=f"type={poc_type} param={obj.get('param', '?')} "
                 f"payload={obj.get('payload', '')[:120]}",
        cwe="CWE-79",
        tags=["xss", "dalfox"],
    )


def run_dalfox(urls: list[str], timeout: int = 900) -> tuple[list[Finding], dict]:
    binary = find_tool("dalfox")
    meta = {"tool": "dalfox", "ran": False, "reason": ""}
    if not binary:
        meta["reason"] = "dalfox not installed"
        return [], meta

    active = _scope.active()
    in_scope = [u for u in urls if (active is None or active.allows(u))]
    if not in_scope:
        meta["reason"] = "no in-scope URLs"
        return [], meta

    findings: list[Finding] = []
    # dalfox pipe mode reads targets on stdin, emits one JSON object per line.
    cmd = [binary, "pipe", "--format", "json", "--silence", "--no-spinner"]
    try:
        proc = subprocess.run(cmd, input="\n".join(in_scope),
                              capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            f = _finding_from_dalfox(obj)
            if f and (active is None or active.allows(f.target)):
                findings.append(f)
        meta.update(ran=True, targets=len(in_scope), returncode=proc.returncode)
    except subprocess.TimeoutExpired:
        meta.update(ran=True, reason="timeout")
    except Exception as e:  # noqa: BLE001
        meta.update(reason=f"error: {e}")
    return findings, meta
