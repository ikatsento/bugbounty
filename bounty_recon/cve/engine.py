"""Version-aware CVE fingerprinting engine.

Ported faithfully from the v5.10 reference. The accuracy fix lives here: a
product fingerprint is only a *lead*; this module reads the running version
(where it is exposed unauthenticated) and compares it to the vulnerable range
before claiming a CVE. If the version cannot be read, or the range is not
encoded, the finding is honestly downgraded to a LOW lead rather than an
over-claimed Critical.

Range semantics (``version_in_range``): a version matches a range dict when it
satisfies ALL of its ops (ge/gt/le/lt/eq); a ``ranges`` list is OR — any dict
matching means vulnerable. ``ranges == []`` / ``None`` yield None ("cannot
tell"): callers treat ``None`` as an exposure and ``[]`` as a lead.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from bounty_recon.core.http import http_get
from bounty_recon.core.models import Finding
from bounty_recon.cve.data import CVE_CHECKS

try:                                                    # optional, better parsing
    from packaging.version import Version as _PkgVersion
except Exception:                                       # stdlib-only fallback
    _PkgVersion = None


# ── version machinery ──────────────────────────────────────────────────────────
_VER_RE = re.compile(r'(\d+(?:\.\d+){0,3}(?:[.\-]?(?:rc|beta|alpha|b|a|p)\d+)?)', re.I)


def parse_version(s):
    """Parse a messy version string into a comparable key, or None.

    Returns a (kind, value) pair so that two keys produced by this same function
    compare correctly: ("pkg", packaging.Version) when ``packaging`` is
    installed, else ("tup", tuple-of-ints). Mixing kinds never happens because
    both the running version and every range bound pass through here
    identically."""
    if s is None:
        return None
    m = _VER_RE.search(str(s))
    if not m:
        return None
    raw = m.group(1)
    if _PkgVersion is not None:
        try:
            return ("pkg", _PkgVersion(raw))
        except Exception:
            pass
    nums = re.findall(r'\d+', raw)
    if not nums:
        return None
    return ("tup", tuple(int(x) for x in nums[:4]))


def _ver_cmp(a, b):
    """Compare two parse_version() keys of the same kind → -1 / 0 / 1."""
    ka, va = a
    kb, vb = b
    if ka == "tup" and kb == "tup":
        n = max(len(va), len(vb))
        va = va + (0,) * (n - len(va))
        vb = vb + (0,) * (n - len(vb))
    return (va > vb) - (va < vb)


def version_in_range(ver_str, ranges):
    """Decide whether a running version falls in a vulnerable range.

    Returns True / False / None, where None means "cannot tell" (no version, an
    unparseable version, or a CVE whose exact range is not encoded — ranges ==
    []). ranges == None means "not a version CVE" and also yields None here
    (callers treat that separately as an exposure)."""
    if not ranges:                      # None or [] → cannot determine
        return None
    pv = parse_version(ver_str)
    if pv is None:
        return None
    for rng in ranges:
        ok = True
        for op, bound in rng.items():
            pb = parse_version(bound)
            if pb is None:
                continue
            c = _ver_cmp(pv, pb)
            if   op == "ge" and not (c >= 0): ok = False
            elif op == "gt" and not (c >  0): ok = False
            elif op == "le" and not (c <= 0): ok = False
            elif op == "lt" and not (c <  0): ok = False
            elif op == "eq" and not (c == 0): ok = False
            if not ok:
                break
        if ok:
            return True
    return False


def _fmt_ranges(ranges):
    """Human-readable rendering of a ranges spec for evidence strings."""
    if ranges is None:
        return "n/a"
    if ranges == []:
        return "range unspecified (verify manually)"
    sym = {"ge": "≥", "gt": ">", "le": "≤", "lt": "<", "eq": "="}
    parts = []
    for r in ranges:
        parts.append(" ".join(f"{sym.get(op, op)}{b}" for op, b in r.items()))
    return " OR ".join(parts)


# ── fingerprint helpers ─────────────────────────────────────────────────────────
def norm_headers(hdrs: dict) -> dict:
    return {k.lower(): v for k, v in (hdrs or {}).items()}


def _norm_body(raw: bytes) -> str:
    """Letters-only, lowercased, length-capped signature of a body."""
    txt = raw[:8000].decode("utf-8", errors="replace").lower()
    return re.sub(r"[^a-z]", "", txt)[:2000]


_ERROR_BODY_RE = re.compile(
    r'("status(code)?"\s*:\s*[45]\d\d|'          # {"statuscode":404 ...}
    r'"error"\s*:\s*(true|"not\s*found")|'        # {"error":"not found"}
    r'\b404\b.{0,15}not\s*found|'                 # 404 Not Found
    r'page\s+not\s+found|'
    r'\bnginx\b.{0,40}(not\s*found|bad\s*gateway|forbidden))', re.I)


# product → [ (path|None, where['header'|'json'|'body'], regex) ] — HIGH PRECISION
# only. path None reuses the already-fetched fingerprint response. A product is
# listed here ONLY when the running version is reliably readable unauthenticated;
# otherwise the verdict falls back to a LOW lead (correct & honest).
PRODUCT_VERSION_EXTRACTORS = {
    "Jenkins": [
        (None,     "header", r'x-jenkins:\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)'),
        ("/login", "header", r'x-jenkins:\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)'),
    ],
    "Grafana": [
        ("/api/health", "json", r'"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)'),
    ],
    "Atlassian Confluence": [
        (None, "body", r'Confluence\s+([0-9]+\.[0-9]+\.[0-9]+)'),
        ("/",  "body", r'Confluence\s+([0-9]+\.[0-9]+\.[0-9]+)'),
    ],
}


def extract_product_version(base_url, product, fallback_text="", fallback_headers=None):
    """Best-effort read of a product's running version from an unauthenticated
    response. Returns a version string or None. Only high-precision sources are
    used (see PRODUCT_VERSION_EXTRACTORS) so a hit is trustworthy."""
    extractors = PRODUCT_VERSION_EXTRACTORS.get(product)
    if not extractors:
        return None
    base = base_url.rstrip("/")
    for path, where, pat in extractors:
        text = ""
        if path is None:
            if where == "header":
                h = norm_headers(fallback_headers or {})
                text = " ".join(f"{k}: {v}" for k, v in h.items())
            else:
                text = fallback_text or ""
        else:
            try:
                st, h, b = http_get(base + path, follow=False, timeout=8)
            except Exception:
                continue
            if where == "header":
                text = " ".join(f"{k}: {v}" for k, v in norm_headers(h).items())
            else:
                text = b.decode("utf-8", "replace")
        if not text:
            continue
        m = re.search(pat, text, re.I)
        if m:
            return m.group(1)
    return None


# ── CISA Known Exploited Vulnerabilities catalogue (authoritative KEV source) ──
CISA_KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json")
_KEV_CACHE = {"ids": None, "ts": 0.0}


def fetch_kev_catalog(ttl: int = 86400) -> set:
    """Return a set of CVE ids on the CISA KEV catalogue, cached in a module
    global. Fetched with a plain stdlib urllib call (NOT the scope-gated
    http_get, so the fixed CISA host is never rejected as out of scope).
    Returns an empty set on any failure so callers degrade gracefully
    (offline-safe)."""
    now = time.time()
    if _KEV_CACHE["ids"] is not None and (now - _KEV_CACHE["ts"] < ttl):
        return _KEV_CACHE["ids"]
    ids: set = set()
    try:
        import ssl
        import urllib.request as _ur
        ctx = ssl.create_default_context()
        req = _ur.Request(CISA_KEV_URL, headers={"User-Agent": "bounty-recon-cve/1.0"})
        with _ur.urlopen(req, context=ctx, timeout=20) as resp:
            if getattr(resp, "status", 200) == 200:
                data = json.loads(resp.read().decode("utf-8", "replace"))
                ids = {v.get("cveID", "") for v in data.get("vulnerabilities", [])
                       if v.get("cveID")}
    except Exception:
        ids = set()
    _KEV_CACHE.update(ids=ids, ts=now)
    return ids


def _cvss_severity(metrics: dict) -> tuple:
    """Extract (score, label) from an NVD metrics object, preferring CVSS v3.1."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = (metrics or {}).get(key) or []
        if arr:
            data = arr[0].get("cvssData", {})
            score = data.get("baseScore", 0.0)
            sev = (arr[0].get("baseSeverity") or data.get("baseSeverity") or "").capitalize()
            if not sev:
                sev = ("Critical" if score >= 9 else "High" if score >= 7
                       else "Medium" if score >= 4 else "Low")
            return float(score or 0), sev
    return 0.0, "Info"


_CVE_ID_RE = re.compile(r'CVE-\d{4}-\d+$')


def _fingerprint_hit(check: dict, text: str):
    """Return the keyword that identifies this product in *text*, or None.

    Matches with word boundaries so weak substrings don't bleed
    ('nable' in 'enable')."""
    for keyword in check["match"]:
        k = keyword.lower()
        if re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", text):
            return keyword
    return None


def _looks_like_html(body: bytes) -> bool:
    head = body[:256].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def _confirm_exposure_paths(base: str, check: dict):
    """Probe a check's declared paths; return (url, snippet, token) only if one
    is genuinely exposed. Guards against SPA/catch-all 200s: the endpoint must
    return a NON-HTML 200 whose body matches a product token. A single-page app
    that serves its index for any path (and thus echoes words like 'spring')
    is rejected, which is what kills the homepage-keyword false positive.
    """
    for path in check.get("paths", []):
        url = base.rstrip("/") + path
        try:
            st, hdrs, body = http_get(url, timeout=8)
        except Exception:
            continue
        if st != 200 or not body or _looks_like_html(body):
            continue
        h = norm_headers(hdrs)
        if "text/html" in (h.get("content-type", "") or "").lower():
            continue
        txt = body[:8000].decode("utf-8", errors="replace").lower()
        if _ERROR_BODY_RE.search(txt):
            continue
        tok = _fingerprint_hit(check, txt)
        if tok:
            return url, txt[:160].replace("\n", " ").strip(), tok
    return None


def run(target: str, result=None) -> list[Finding]:
    """Fingerprint known-vulnerable products on *target* and emit Findings.

    Fetches *target* once, fingerprints each CVE_CHECKS product against the
    response headers+body, reads the running version where it is exposed, and
    compares it to the vulnerable range. Emits a ``confirmed`` Finding when the
    version is inside a known vulnerable range, a LOW ``tentative`` lead when the
    fingerprint matches but the version/range can't be verified, and an exposure
    Finding for non-version (ranges == None) entries. KEV-listed CVEs are tagged
    and noted. Never raises — networking is wrapped in try/except."""
    findings: list[Finding] = []

    try:
        status, hdrs, body = http_get(target)
    except Exception:
        return findings

    # a product page is a 200 (or a 401/403 login) — never a redirect/404/5xx.
    if status in (404, 410) or status >= 500 or (300 <= status < 400):
        return findings

    decoded = body[:8000].decode("utf-8", errors="replace").lower()
    if _ERROR_BODY_RE.search(decoded):
        return findings

    h = norm_headers(hdrs)
    header_str = " ".join(f"{k}: {v}" for k, v in h.items()).lower()
    text = decoded + " " + header_str

    sp = urlsplit(target)
    base = f"{sp.scheme}://{sp.netloc}" if sp.scheme and sp.netloc else target.rstrip("/")

    kev_ids = fetch_kev_catalog()

    for check in CVE_CHECKS:
        matched_on = _fingerprint_hit(check, text)
        if not matched_on:
            continue

        product = check["product"]
        cid = check["cve"]
        ranges = check.get("ranges", [])
        is_cve = bool(_CVE_ID_RE.match(str(cid)))
        kev = bool((kev_ids and cid in kev_ids) or check.get("kev"))
        snippet = decoded[:200].replace("\n", " ").strip()

        def _refs() -> list[str]:
            r = []
            if is_cve:
                r.append(f"https://nvd.nist.gov/vuln/detail/{cid}")
            if kev:
                r.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
            return r

        def _tags(*extra: str) -> list[str]:
            t = ["cve"]
            if is_cve:
                t.append(cid.lower())
            cat = check.get("category")
            if cat:
                t.append(cat)
            if kev:
                t.append("kev")
            t.extend(extra)
            return t

        kev_note = " KEV-listed: actively exploited in the wild." if kev else ""

        # (A) exposure / info entries (ranges None, or non-CVE marker): the
        #     fingerprint IS the finding. No version claim is made.
        if ranges is None or not is_cve:
            # If the entry asserts an exposed ENDPOINT (declares paths), we must
            # confirm it by actually fetching one of those paths — a homepage
            # keyword match is NOT evidence that /actuator/env is exposed.
            if check.get("paths"):
                confirmed = _confirm_exposure_paths(base, check)
                if not confirmed:
                    continue
                ep_url, ep_snippet, ep_tok = confirmed
                findings.append(Finding(
                    severity=check["severity"],
                    title=(f"{product} exposed" if not is_cve else f"{product} — {cid}")
                          + (" [KEV]" if kev else ""),
                    target=ep_url,
                    confidence="confirmed",
                    detector="detect.cve",
                    evidence=(f"Endpoint {ep_url} returned a non-HTML HTTP 200 matching "
                              f"'{ep_tok}'.{kev_note} Body: {ep_snippet[:120]}"),
                    description=check.get("detail", ""),
                    remediation=check["remediation"],
                    references=_refs(),
                    tags=_tags(check.get("category", "exposure")),
                    raw={"cve": cid, "product": product, "kev": kev, "endpoint": ep_url},
                ))
                continue
            # No paths declared: header/marker fingerprint only (firm).
            title = f"{product} — {cid}" if is_cve else f"{product} exposed"
            if kev:
                title += " [KEV]"
            findings.append(Finding(
                severity=check["severity"],
                title=title,
                target=base,
                confidence="firm",
                detector="detect.cve",
                evidence=(f"Fingerprint '{matched_on}' in a live HTTP {status} response "
                          f"(not a 404/catch-all).{kev_note} Body: {snippet[:120]}"),
                description=check.get("detail", ""),
                remediation=check["remediation"],
                references=_refs(),
                tags=_tags(check.get("category", "exposure")),
                raw={"cve": cid, "product": product, "category": check.get("category", "exposure"),
                     "kev": kev, "matched": matched_on},
            ))
            continue

        # (B) version-dependent CVE: read the running version and decide.
        ver = extract_product_version(base, product, fallback_text=decoded,
                                      fallback_headers=hdrs)
        verdict = version_in_range(ver, ranges)      # True / False / None
        rng_s = _fmt_ranges(ranges)

        if verdict is True:
            title = f"{cid} — {product} (version-confirmed vulnerable: {ver})"
            if kev:
                title += " [KEV]"
            findings.append(Finding(
                severity=check["severity"],
                title=title,
                target=base,
                confidence="confirmed",
                detector="detect.cve",
                evidence=(f"Running {product} {ver} IS within the vulnerable range ({rng_s}). "
                          f"Fingerprint '{matched_on}' on a live HTTP {status}.{kev_note} "
                          f"{check.get('detail', '')}"),
                description=check.get("detail", ""),
                remediation=check["remediation"],
                references=_refs(),
                tags=_tags("cve-confirmed"),
                raw={"cve": cid, "product": product, "version": ver, "ranges": ranges,
                     "kev": kev, "matched": matched_on},
            ))
        elif verdict is False:
            # version read and NOT in the vulnerable range → patched → no finding.
            continue
        else:   # verdict is None → cannot confirm → honest LOW lead
            why = (f"running version {ver} was read but {cid}'s exact range is not encoded "
                   f"here — confirm against the advisory"
                   if ver else
                   "the running version could NOT be read unauthenticated")
            title = f"LEAD — {product} detected, version unconfirmed ({cid}?)"
            if kev:
                title += " [KEV]"
            findings.append(Finding(
                severity="Low",
                title=title,
                target=base,
                confidence="tentative",
                detector="detect.cve",
                evidence=(f"{product} fingerprinted via '{matched_on}' on a live HTTP {status}, but "
                          f"{why}. {cid} affects {rng_s}. VERIFY the version before claiming — do not "
                          f"report as a confirmed CVE as-is.{kev_note} {check.get('detail', '')}"),
                description=check.get("detail", ""),
                remediation=check["remediation"],
                references=_refs(),
                tags=_tags("cve-lead"),
                raw={"cve": cid, "product": product, "version": ver, "ranges": ranges,
                     "kev": kev, "matched": matched_on},
            ))
    return findings
