"""Run nuclei against in-scope targets and parse results into Findings."""

from __future__ import annotations

import json
import subprocess
import tempfile

from bounty_recon import scope as _scope
from bounty_recon.core.models import Finding
from bounty_recon.orchestrate.tools import find_tool

# nuclei severity -> our severity
_SEV_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "unknown": "Info",
}


def _finding_from_nuclei(obj: dict) -> Finding | None:
    info = obj.get("info", {}) or {}
    sev = _SEV_MAP.get(str(info.get("severity", "info")).lower(), "Info")
    name = info.get("name") or obj.get("template-id") or "nuclei match"
    target = obj.get("matched-at") or obj.get("host") or obj.get("url") or ""
    if not target:
        return None
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]
    classification = info.get("classification", {}) or {}
    cwe = ""
    cwe_ids = classification.get("cwe-id") or []
    if isinstance(cwe_ids, str):
        cwe_ids = [cwe_ids]
    if cwe_ids:
        cwe = str(cwe_ids[0]).upper()
    extracted = obj.get("extracted-results") or []
    evidence = obj.get("matcher-name", "")
    if extracted:
        evidence = (evidence + " | extracted: " + ", ".join(map(str, extracted[:5]))).strip(" |")
    return Finding(
        severity=sev,
        title=f"nuclei: {name}",
        target=target,
        confidence="firm",
        detector="orchestrate.nuclei",
        evidence=evidence or f"template {obj.get('template-id', '?')} matched",
        description=info.get("description", ""),
        cwe=cwe,
        references=list(refs),
        tags=["nuclei"] + list(info.get("tags", []) if isinstance(info.get("tags"), list) else []),
        raw={"template-id": obj.get("template-id", "")},
    )


def run_nuclei(targets: list[str], extra_args: list[str] | None = None,
               severity: str = "low,medium,high,critical",
               timeout: int = 1800) -> tuple[list[Finding], dict]:
    """Run nuclei over in-scope *targets*. Returns (findings, run_metadata).

    Out-of-scope targets are dropped before nuclei is invoked.
    """
    binary = find_tool("nuclei")
    meta = {"tool": "nuclei", "ran": False, "reason": "", "targets": 0}
    if not binary:
        meta["reason"] = "nuclei not installed"
        return [], meta

    active = _scope.active()
    in_scope = [t for t in targets if (active is None or active.allows(t))]
    dropped = len(targets) - len(in_scope)
    if not in_scope:
        meta["reason"] = "no in-scope targets"
        return [], meta

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write("\n".join(in_scope))
        targets_file = tf.name

    cmd = [binary, "-list", targets_file, "-jsonl", "-silent",
           "-severity", severity, "-no-color"]
    if extra_args:
        cmd += extra_args

    findings: list[Finding] = []
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            f = _finding_from_nuclei(obj)
            # defence in depth: re-check the matched target against scope
            if f and (active is None or active.allows(f.target)):
                findings.append(f)
        meta.update(ran=True, targets=len(in_scope), dropped_out_of_scope=dropped,
                    returncode=proc.returncode)
    except subprocess.TimeoutExpired:
        meta.update(ran=True, reason="timeout", targets=len(in_scope))
    except Exception as e:  # noqa: BLE001
        meta.update(reason=f"error: {e}")
    return findings, meta
