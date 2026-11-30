"""Server-side template injection detector (active).

Confirmation rule: a template-engine canary is only a finding if the server
actually *evaluates* the expression. We wrap a canary such as ``{{7*7}}`` in a
unique random marker and inject ``<marker>{{7*7}}<marker>``; it is a real SSTI
only when the response contains ``<marker>49<marker>`` (the expression was
computed *between* the markers). To rule out plain reflection we also send a
control value ``<marker>7*7<marker>`` (literal, no template braces) and require
that the control response does NOT already contain ``<marker>49<marker>``. Only
then is the finding emitted.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    SSTI_CANARIES,
    candidate_params,
    rand_marker,
    set_param,
)


def _body_text(body: bytes) -> str:
    return (body or b"").decode("utf-8", "replace")


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings

    for param in candidate_params(target, "ssti"):
        confirmed = False
        for payload, expected, engine in SSTI_CANARIES:
            marker = rand_marker()
            wrapped = f"{marker}{payload}{marker}"
            evaluated = f"{marker}{expected}{marker}"

            # strip the braces/sigils to form a literal control: anything that
            # is not an alphanumeric or the arithmetic operator is dropped, so
            # "{{7*7}}" -> "7*7", "${7*7}" -> "7*7", "<%= 7*7 %>" -> "7*7".
            inner = "".join(c for c in payload if c.isalnum() or c in "*+-/ ").strip()
            control = f"{marker}{inner}{marker}"

            probe = set_param(target, param, wrapped)
            try:
                _, _, body = http_get(probe, timeout=8)
            except Exception:
                continue
            if evaluated not in _body_text(body):
                continue

            # the canary evaluated between our markers — now rule out reflection
            control_url = set_param(target, param, control)
            try:
                _, _, cbody = http_get(control_url, timeout=8)
            except Exception:
                continue
            if evaluated in _body_text(cbody):
                # the computed value appears even for the literal control, so it
                # is coincidental reflection, not evaluation.
                continue

            findings.append(Finding(
                severity="High",
                title=f"Server-side template injection in '{param}' ({engine})",
                target=probe,
                confidence="confirmed",
                detector="detect.ssti",
                evidence=(f"Payload {wrapped!r} → response contains {evaluated!r}: the "
                          f"{engine} expression {payload!r} was evaluated to {expected!r} "
                          f"between unique markers, while the literal control {control!r} "
                          f"was not computed (evaluation, not reflection)."),
                remediation="Never render user input through a template engine; use a "
                            "logic-less/sandboxed engine and pass data as context "
                            "variables, never as template source.",
                cwe="CWE-1336",
                tags=["ssti"],
            ))
            confirmed = True
            break
        if confirmed:
            break   # one confirmed param is enough
    return findings
