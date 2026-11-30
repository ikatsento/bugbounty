"""SQL-injection detector (active).

Confirm, don't guess. Three techniques, each with its own evidence rule:

* **error-based** (confirmed / High): a probe must raise a recognised DB error
  *and* a balanced doubled quote must make that error disappear — proving the
  error is injection-triggered, not a static part of the page.
* **boolean-based** (firm / Medium): the TRUE page tracks the baseline while the
  FALSE page differs materially, so the response depends on injected SQL truth.
* **time-based** (confirmed / High): a SLEEP/WAITFOR probe delays the response,
  confirmed statistically by ``confirm_time_based`` (slow, so naturally gated).

Ported from v5.10 ``deep_sqli_param``.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    SQLI_BOOLEAN_PAIRS,
    SQLI_ERROR_PROBES,
    SQLI_TIME_PROBES,
    baseline,
    candidate_params,
    confirm_time_based,
    rand_marker,
    set_param,
    sqli_error_engine,
)


def _sqlmap(url: str, param: str, extra: str = "") -> str:
    hint = f'sqlmap -u "{set_param(url, param, "1")}" -p {param} --batch'
    return f"{hint} {extra}".strip()


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    if not urlsplit(target).query:
        return findings

    base_status, base_len = baseline(target)

    for param in candidate_params(target, "sqli"):
        confirmed = False

        # 1) error-based -------------------------------------------------------
        for p in SQLI_ERROR_PROBES:
            try:
                _, _, b = http_get(set_param(target, param, rand_marker("sq") + p), timeout=8)
            except Exception:
                continue
            engine = sqli_error_engine(b.decode("utf-8", "replace"))
            if not engine:
                continue
            # confirm injection-triggered: a balanced doubled quote removes it
            try:
                _, _, b2 = http_get(
                    set_param(target, param, rand_marker("sq") + p + p), timeout=8)
            except Exception:
                b2 = b""
            if sqli_error_engine(b2.decode("utf-8", "replace")):
                continue  # error is static — present even when balanced
            findings.append(Finding(
                severity="High",
                title=f"SQL injection (error-based, {engine}) in '{param}'",
                target=set_param(target, param, f"PAYLOAD{p}"),
                confidence="confirmed",
                detector="detect.sqli",
                evidence=(f"Injecting {p!r} raised a {engine} SQL error; a balanced "
                          f"{p + p!r} removed it (error is injection-triggered, not "
                          f"static). Confirm/exploit: "
                          f"{_sqlmap(target, param, '--level 5 --risk 3')}"),
                remediation="Use parameterised queries / prepared statements; never "
                            "concatenate user input into SQL.",
                cwe="CWE-89",
                tags=["sqli"],
            ))
            confirmed = True
            break
        if confirmed:
            continue

        # 2) boolean-based (differential) -------------------------------------
        for p_true, p_false in SQLI_BOOLEAN_PAIRS:
            try:
                m = rand_marker("1")
                st_t, _, bt = http_get(set_param(target, param, m + p_true), timeout=8)
                _, _, bf = http_get(set_param(target, param, m + p_false), timeout=8)
            except Exception:
                continue
            lt, lf = len(bt or b""), len(bf or b"")
            # TRUE page ≈ baseline, FALSE page materially different, TRUE != FALSE
            if (base_len > 0
                    and abs(lt - base_len) < max(40, base_len * 0.02)
                    and abs(lt - lf) > max(80, base_len * 0.05)
                    and st_t == base_status):
                findings.append(Finding(
                    severity="Medium",
                    title=f"Possible boolean-based SQLi in '{param}' (needs manual confirm)",
                    target=set_param(target, param, f"PAYLOAD{p_true}"),
                    confidence="firm",
                    detector="detect.sqli",
                    evidence=(f"TRUE `{p_true}` -> {lt}B (~ baseline {base_len}B); "
                              f"FALSE `{p_false}` -> {lf}B. Response tracks the boolean "
                              f"condition. Confirm: {_sqlmap(target, param, '--technique=B --level 5')}"),
                    remediation="Use parameterised queries; response content must not "
                                "depend on injected SQL truth.",
                    cwe="CWE-89",
                    tags=["sqli"],
                ))
                confirmed = True
                break
        if confirmed:
            continue

        # 3) time-based (statistical sampling; naturally gated by its own cost)
        baseline_url = set_param(target, param, "1")
        for tmpl, engine in SQLI_TIME_PROBES[:4]:
            probe = set_param(target, param, "1" + tmpl % 5)
            if confirm_time_based(baseline_url, probe, delay=5, samples=4):
                findings.append(Finding(
                    severity="High",
                    title=f"SQL injection (time-based, {engine}) in '{param}'",
                    target=probe,
                    confidence="confirmed",
                    detector="detect.sqli",
                    evidence=(f"`{tmpl % 5}` delayed the response ~5s (Welch t>3 over 4 "
                              f"interleaved samples). Blind SQLi confirmed by timing. "
                              f"Exploit: {_sqlmap(target, param, '--technique=T --level 5')}"),
                    remediation="Use parameterised queries / prepared statements.",
                    cwe="CWE-89",
                    tags=["sqli"],
                ))
                confirmed = True
                break
        if confirmed:
            continue

    return findings
