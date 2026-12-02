"""Verified secret scanning of client-side JS with trufflehog.

Downloads the target's JS bundles into a temp dir and runs
``trufflehog filesystem`` over them. trufflehog's value over a regex grep is
*verification*: with ``--only-verified`` it live-checks a candidate credential
against its provider, so a reported secret is one that actually works — a
Critical, not a maybe. Falls back silently if trufflehog is absent.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from bounty_recon import scope as _scope
from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.orchestrate.tools import find_tool

_MAX_JS = 40
_MAX_BYTES = 3_000_000


def _in_scope(url: str) -> bool:
    active = _scope.active()
    return active is None or active.allows(url)


def run_trufflehog(js_urls: list[str], only_verified: bool = True,
                   timeout: int = 300) -> tuple[list[Finding], dict]:
    """Scan the given JS URLs for secrets. Returns (findings, metadata)."""
    binary = find_tool("trufflehog")
    meta = {"tool": "trufflehog", "ran": False, "reason": ""}
    if not binary:
        meta["reason"] = "trufflehog not installed"
        return [], meta

    with tempfile.TemporaryDirectory() as td:
        n = 0
        for js in js_urls[:_MAX_JS]:
            if not _in_scope(js):
                continue
            try:
                st, _, body = http_get(js, timeout=12)
            except Exception:
                continue
            if st != 200 or not body:
                continue
            name = Path(urlsplit(js).path).name or f"chunk{n}.js"
            (Path(td) / f"{n:03d}_{name}").write_bytes(body[:_MAX_BYTES])
            n += 1
        if n == 0:
            meta["reason"] = "no JS fetched"
            return [], meta

        cmd = [binary, "filesystem", td, "--json", "--no-update"]
        if only_verified:
            cmd.append("--only-verified")
        findings: list[Finding] = []
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                detector = obj.get("DetectorName") or "secret"
                verified = bool(obj.get("Verified"))
                findings.append(Finding(
                    severity="Critical" if verified else "High",
                    title=f"{'Verified ' if verified else ''}secret in JS ({detector})",
                    target=js_urls[0] if js_urls else detector,
                    confidence="confirmed" if verified else "firm",
                    detector="orchestrate.trufflehog",
                    evidence=(f"trufflehog {detector} secret"
                              + (" — VERIFIED live against the provider" if verified
                                 else " (unverified)")
                              + f"; raw starts {str(obj.get('Raw',''))[:24]!r}"),
                    remediation="Rotate the credential immediately; never ship secrets "
                                "in client-side JS.",
                    cwe="CWE-798",
                    tags=["secret", "js"] + (["verified"] if verified else []),
                ))
            meta.update(ran=True, js_scanned=n, secrets=len(findings))
        except subprocess.TimeoutExpired:
            meta.update(ran=True, reason="timeout")
        except Exception as e:  # noqa: BLE001
            meta.update(reason=f"error: {e}")
    return findings, meta
