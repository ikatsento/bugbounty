"""GraphQL endpoint detector (active).

Confirmation rule: a finding is only emitted when a probed path is a *real*
GraphQL endpoint. Introspection being **enabled** (the response carries a
``__schema`` / ``data`` object with type definitions) is a confirmed Medium
info-leak. If the endpoint clearly exists but introspection is disabled (it
answers with a GraphQL-style error such as "must provide query string"), that
is reported as a firm Info note instead. Batch-query support, when trivially
observable, is added as a Low note.
"""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding

_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/console", "/graphiql"]
_INTROSPECT = '{"query":"{__schema{types{name}}}"}'
_BATCH_TEST = '[{"query":"{__typename}"},{"query":"{__typename}"}]'
_JSON_HDR = {"Content-Type": "application/json"}


def _base(target: str) -> str:
    parts = urlsplit(target)
    if not parts.scheme or not parts.netloc:
        return ""
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def _introspection_enabled(text: str) -> bool:
    """A real GraphQL endpoint with introspection exposed."""
    return '"__schema"' in text or ('"data"' in text and '"types"' in text)


def _is_json_response(headers: dict, body: bytes) -> bool:
    """True only for a real JSON response — rejects SPA/HTML app-shells that
    return 200 for any path (the source of the /graphql false positive)."""
    ct = ""
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            ct = (v or "").lower()
            break
    if "application/json" in ct or "application/graphql" in ct:
        return True
    head = (body[:64].lstrip() if body else b"").lower()
    if head.startswith(b"<!doctype") or head.startswith(b"<html"):
        return False
    return head.startswith(b"{") or head.startswith(b"[")


def _looks_like_graphql_error(text: str) -> bool:
    """A JSON body that rejected the query in a GraphQL-specific way.

    Requires a real GraphQL error envelope — NOT the bare word 'graphql'
    appearing somewhere (which an Apollo-client SPA bundle contains).
    """
    low = text.lower()
    if '"errors"' not in low:
        return False
    return (
        "must provide query string" in low
        or "must provide a query" in low
        or "cannot query field" in low
        or "syntax error" in low
        or '"errors"' in low
    )


def run(target: str, result=None) -> list[Finding]:
    findings: list[Finding] = []
    base = _base(target)
    if not base:
        return findings

    for path in _PATHS:
        url = base + path
        try:
            status, _hdrs, body = http_get(
                url, headers=_JSON_HDR, method="POST", body=_INTROSPECT, timeout=10,
            )
        except Exception:
            continue

        # A real GraphQL endpoint answers with JSON. An SPA catch-all returns
        # its HTML app-shell at 200 for /graphql — reject that outright.
        if not _is_json_response(_hdrs, body):
            continue

        text = body.decode("utf-8", "replace") if body else ""

        if status == 200 and _introspection_enabled(text):
            type_count = text.count('"name"')
            findings.append(Finding(
                severity="Medium",
                title="GraphQL introspection enabled",
                target=url,
                confidence="confirmed",
                detector="detect.graphql",
                evidence=(f"Introspection query to {url} returned a schema "
                          f"(HTTP {status}, ~{type_count} type definitions exposed)."),
                remediation="Disable introspection in production and enforce query "
                            "depth/complexity limits.",
                cwe="CWE-200",
                tags=["graphql", "introspection"],
            ))

            # Optional: batch-query support (rate-limit bypass vector).
            try:
                st2, _h2, b2 = http_get(
                    url, headers=_JSON_HDR, method="POST", body=_BATCH_TEST, timeout=8,
                )
                b2_text = b2.decode("utf-8", "replace") if b2 else ""
                if st2 == 200 and b2_text.count('"data"') >= 2:
                    findings.append(Finding(
                        severity="Low",
                        title="GraphQL query batching enabled",
                        target=url,
                        confidence="firm",
                        detector="detect.graphql",
                        evidence=f"Batch array of 2 queries accepted at {url}.",
                        remediation="Disable query batching or enforce per-query "
                                    "rate limiting.",
                        cwe="CWE-200",
                        tags=["graphql", "batching"],
                    ))
            except Exception:
                pass

            break   # first working endpoint is enough

        if _looks_like_graphql_error(text):
            findings.append(Finding(
                severity="Info",
                title="GraphQL endpoint found (introspection disabled)",
                target=url,
                confidence="firm",
                detector="detect.graphql",
                evidence=(f"{url} responded as a GraphQL endpoint (HTTP {status}) "
                          f"but introspection appears disabled."),
                remediation="Confirm introspection is disabled across all "
                            "environments.",
                cwe="CWE-200",
                tags=["graphql", "introspection"],
            ))
            break   # first working endpoint is enough

    return findings
