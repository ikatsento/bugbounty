"""OS command-injection detector (active, time-based only).

Confirm, don't guess: a shell-separator payload appending ``sleep 5`` must make
the response consistently ~5s slower than a benign baseline, confirmed
statistically by ``confirm_time_based`` (slow, so naturally self-gated). No
reflection/error heuristics — only a confirmed timing delay is reported.

Ported from v5.10 ``deep_cmdi_param`` (local time-based branch).
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get  # noqa: F401  (kept for monkeypatch/consistency)
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    CMDI_TIME_PROBES,
    candidate_params,
    confirm_time_based,
    set_param,
)


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings
    for param in candidate_params(target, "lfi"):
        baseline_url = set_param(target, param, "1")
        confirmed = False
        for tmpl in CMDI_TIME_PROBES:
            probe = set_param(target, param, "1" + tmpl % 5)
            if confirm_time_based(baseline_url, probe, delay=5, samples=4):
                findings.append(Finding(
                    severity="Critical",
                    title=f"OS command injection (time-based) in '{param}'",
                    target=probe,
                    confidence="confirmed",
                    detector="detect.cmdi",
                    evidence=(f"`{tmpl % 5}` delayed the response ~5s (Welch t>3 over 4 "
                              f"interleaved samples). Shell execution of user input "
                              f"confirmed by timing; swap sleep→id and OOB-confirm to "
                              f"demonstrate RCE."),
                    remediation="Never pass user input to a shell; use exec-array APIs "
                                "with a fixed binary + argument list.",
                    cwe="CWE-78",
                    tags=["cmdi", "rce"],
                ))
                confirmed = True
                break
        if confirmed:
            continue
    return findings
