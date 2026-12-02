"""Parse a raw HTTP request (Burp 'Copy to file' / 'Save item') into a dict.

The output shape matches what :func:`bounty_recon.detect.sqli.run` and
:func:`bounty_recon.orchestrate.sqlmap.run_sqlmap` expect::

    {"url", "method", "headers", "body", "content_type"}

This is the ergonomic way to point the body-aware injection testers at a real
authenticated request: intercept it in Burp/Caido, save it, pass it with
``--request-file``. No parsing of the response — request only.
"""

from __future__ import annotations


def parse_raw_request(text: str, default_scheme: str = "https") -> dict:
    """Parse *text* (a raw HTTP request) into a request dict.

    Scheme defaults to https unless the Host carries ``:80`` or an absolute
    request-URI already names one. Raises ValueError on an unparseable request.
    """
    if not text or not text.strip():
        raise ValueError("empty request")

    # Split headers from body on the first blank line (tolerate CRLF or LF).
    norm = text.replace("\r\n", "\n")
    head, _, body = norm.partition("\n\n")
    lines = head.split("\n")

    request_line = lines[0].strip()
    parts = request_line.split()
    if len(parts) < 2:
        raise ValueError(f"malformed request line: {request_line!r}")
    method, path = parts[0].upper(), parts[1]

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip() or ":" not in line:
            continue
        k, _, v = line.partition(":")
        headers[k.strip()] = v.strip()

    host = next((v for k, v in headers.items() if k.lower() == "host"), "")
    content_type = next((v for k, v in headers.items()
                         if k.lower() == "content-type"), None)

    # Build the absolute URL.
    if path.lower().startswith(("http://", "https://")):
        url = path
    else:
        if not host:
            raise ValueError("no Host header and request-URI is not absolute")
        scheme = default_scheme
        if host.endswith(":80"):
            scheme = "http"
        elif host.endswith(":443"):
            host = host[: -len(":443")]
        url = f"{scheme}://{host}{path if path.startswith('/') else '/' + path}"

    return {
        "url": url,
        "method": method,
        "headers": headers,
        "body": body.strip("\n"),
        "content_type": content_type,
    }
