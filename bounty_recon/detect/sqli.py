"""SQL-injection detector (active).

Confirm, don't guess. Three techniques, each with its own evidence rule:

* **error-based** (confirmed / High): a probe must raise a recognised DB error
  *and* a balanced doubled quote must make that error disappear — proving the
  error is injection-triggered, not a static part of the page.
* **boolean-based** (firm / Medium): the TRUE page tracks the baseline while the
  FALSE page differs materially, so the response depends on injected SQL truth.
* **time-based** (confirmed / High): a SLEEP/WAITFOR probe delays the response,
  confirmed statistically by ``confirm_time_based`` (slow, so naturally gated).

The same three rules run against **GET query params** (mutating the URL) and
against **POST/PUT body params** — form-urlencoded or JSON — which is where
login/auth and JSON-API injection actually lives. Pass a URL string for the
query path, or a request dict ``{"url", "method", "body", "headers",
"content_type"}`` for the body path.

Ported from v5.10 ``deep_sqli_param``.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.detect._active import (
    FORM_CT,
    JSON_CT,
    SQLI_BOOLEAN_PAIRS,
    SQLI_ERROR_PROBES,
    SQLI_TIME_PROBES,
    baseline,
    body_kind,
    body_params,
    candidate_params,
    confirm_time_based,
    confirm_time_based_req,
    rand_marker,
    set_body_param,
    set_param,
    sqli_error_engine,
)


def _sqlmap(url: str, param: str, extra: str = "") -> str:
    hint = f'sqlmap -u "{set_param(url, param, "1")}" -p {param} --batch'
    return f"{hint} {extra}".strip()


def _sqlmap_post(url: str, body: str, param: str, extra: str = "") -> str:
    hint = f'sqlmap -u "{url}" --data \'{body}\' -p {param} --batch'
    return f"{hint} {extra}".strip()


def run(target, result=None) -> list[Finding]:
    """Dispatch: a request dict -> body injection; a URL string -> query injection."""
    if isinstance(target, dict):
        return _run_request(target)
    return _run_get(str(target))


def _run_get(target: str, result=None) -> list[Finding]:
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


# ----- POST / PUT body injection -------------------------------------------

def _run_request(req: dict, result=None) -> list[Finding]:
    """Test the body params of a request dict for SQLi (same evidence rules)."""
    url = req.get("url", "")
    method = (req.get("method") or "GET").upper()
    headers = {str(k): str(v) for k, v in (req.get("headers") or {}).items()}
    body = req.get("body") or ""

    # A GET with no body is just the query path.
    if method == "GET" and not body:
        return _run_get(url)
    if not body:
        return []

    ct = (req.get("content_type")
          or next((v for k, v in headers.items() if k.lower() == "content-type"), None))
    kind = body_kind(ct, body)
    if not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = JSON_CT if kind == "json" else FORM_CT

    try:
        base_status, _, bb = http_get(url, method=method, headers=headers,
                                      body=body, timeout=8)
        base_len = len(bb or b"")
    except Exception:
        base_status, base_len = 0, -1

    findings: list[Finding] = []
    for param in body_params(body, kind):
        f = _test_body_param(url, method, headers, body, kind, param,
                             base_status, base_len)
        if f:
            findings.append(f)
    return findings


def _test_body_param(url, method, headers, body, kind, param,
                     base_status, base_len) -> Finding | None:
    def send(value):
        return http_get(url, method=method, headers=headers,
                        body=set_body_param(body, param, value, kind), timeout=8)

    # 1) error-based -------------------------------------------------------
    for p in SQLI_ERROR_PROBES:
        try:
            _, _, b = send(rand_marker("sq") + p)
        except Exception:
            continue
        engine = sqli_error_engine(b.decode("utf-8", "replace"))
        if not engine:
            continue
        try:
            _, _, b2 = send(rand_marker("sq") + p + p)  # balanced doubled quote
        except Exception:
            b2 = b""
        if sqli_error_engine(b2.decode("utf-8", "replace")):
            continue  # error is static — present even when balanced
        return Finding(
            severity="High",
            title=f"SQL injection (error-based, {engine}) in body param '{param}'",
            target=url,
            confidence="confirmed",
            detector="detect.sqli",
            evidence=(f"{method} body param {param!r}: injecting {p!r} raised a {engine} "
                      f"SQL error; a balanced {p + p!r} removed it (error is "
                      f"injection-triggered, not static). Confirm/exploit: "
                      f"{_sqlmap_post(url, body, param, '--level 5 --risk 3')}"),
            remediation="Use parameterised queries / prepared statements; never "
                        "concatenate user input into SQL.",
            cwe="CWE-89",
            tags=["sqli", "post"],
        )

    # 2) boolean-based (differential) -------------------------------------
    for p_true, p_false in SQLI_BOOLEAN_PAIRS:
        try:
            m = rand_marker("1")
            st_t, _, bt = send(m + p_true)
            _, _, bf = send(m + p_false)
        except Exception:
            continue
        lt, lf = len(bt or b""), len(bf or b"")
        if (base_len > 0
                and abs(lt - base_len) < max(40, base_len * 0.02)
                and abs(lt - lf) > max(80, base_len * 0.05)
                and st_t == base_status):
            return Finding(
                severity="Medium",
                title=f"Possible boolean-based SQLi in body param '{param}' (needs manual confirm)",
                target=url,
                confidence="firm",
                detector="detect.sqli",
                evidence=(f"{method} body param {param!r}: TRUE `{p_true}` -> {lt}B "
                          f"(~ baseline {base_len}B); FALSE `{p_false}` -> {lf}B. "
                          f"Response tracks the boolean condition. Confirm: "
                          f"{_sqlmap_post(url, body, param, '--technique=B --level 5')}"),
                remediation="Use parameterised queries; response content must not "
                            "depend on injected SQL truth.",
                cwe="CWE-89",
                tags=["sqli", "post"],
            )

    # 3) time-based (statistical sampling; naturally gated by its own cost)
    base_body = set_body_param(body, param, "1", kind)
    for tmpl, engine in SQLI_TIME_PROBES[:4]:
        probe_body = set_body_param(body, param, "1" + tmpl % 5, kind)
        if confirm_time_based_req(url, method, headers, base_body, probe_body,
                                  delay=5, samples=4):
            return Finding(
                severity="High",
                title=f"SQL injection (time-based, {engine}) in body param '{param}'",
                target=url,
                confidence="confirmed",
                detector="detect.sqli",
                evidence=(f"{method} body param {param!r}: `{tmpl % 5}` delayed the "
                          f"response ~5s (Welch t>3 over 4 interleaved samples). Blind "
                          f"SQLi confirmed by timing. Exploit: "
                          f"{_sqlmap_post(url, body, param, '--technique=T --level 5')}"),
                remediation="Use parameterised queries / prepared statements.",
                cwe="CWE-89",
                tags=["sqli", "post"],
            )
    return None
