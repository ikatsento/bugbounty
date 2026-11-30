"""NoSQL (MongoDB-style) operator-injection detector (active, differential).

Conservative by design: this is a *differential* signal, not proof. We append a
MongoDB operator to a parameter (e.g. ``param[$ne]=x``) and compare the response
against a benign baseline. A materially different, non-error response that
changes when the operator is applied is reported as a **firm** (not confirmed)
finding — the operator object reached the query and altered its result, which
still needs manual confirmation that it bypasses auth / leaks other users' data.

Ported from v5.10 ``deep_nosqli_param``.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    NOSQLI_PROBES,
    baseline,
    candidate_params,
    raw_append,
)


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings

    base_status, base_len = baseline(target)

    for param in candidate_params(target, "nosqli"):
        for op, val in NOSQLI_PROBES:
            inj = raw_append(target, param + op, val)
            try:
                st, _, b = http_get(inj, timeout=8)
            except Exception:
                continue
            inj_len = len(b or b"")
            # ignore error / dead responses — a 5xx or a failed fetch is not signal
            if st == 0 or st >= 500:
                continue
            # (a) status flip from a denial to a success — the operator may have
            #     bypassed a filter (classic auth-bypass signal).
            status_flip = (st != base_status
                           and st in (200, 201, 302)
                           and base_status in (400, 401, 403, 404, 429))
            # (b) materially different body between two SUCCESSFUL responses.
            #     A probe that returns 4xx is the server REJECTING the malformed
            #     parameter (input validation) — that is the OPPOSITE of injection,
            #     so a baseline-200 -> probe-403 must NOT be reported.
            len_delta = (st < 400 and base_status < 400 and base_len > 0
                         and abs(inj_len - base_len) > max(200, base_len * 0.5))
            if status_flip or len_delta:
                how = (f"HTTP {base_status}→{st}" if status_flip
                       else f"body {base_len}B→{inj_len}B (HTTP {st})")
                findings.append(Finding(
                    severity="Medium",
                    title=f"Possible NoSQL operator injection in '{param}' ({op})",
                    target=inj,
                    confidence="firm",
                    detector="detect.nosqli",
                    evidence=(f"`{param}{op}={val}` changed the response: {how}. A "
                              f"MongoDB-style operator object reached the query and "
                              f"altered its result. Differential only — confirm it "
                              f"bypasses auth / returns other users' data."),
                    remediation="Reject object-typed values where a string is expected; "
                                "cast and validate query parameters server-side.",
                    cwe="CWE-943",
                    tags=["nosqli"],
                ))
                break   # one operator signal per param is enough
    return findings
