#!/usr/bin/env python3
"""
spa_api_probe.py — SPA API-surface discovery + baseline-aware probing
=====================================================================
Automates the manual steps you were doing by hand against an Angular/React
SPA behind a CDN/WAF, WITHOUT the empty-$U / empty-$A footguns:

  1. Fetches the root, detects an SPA, and learns the catch-all ("soft-200")
     signature by requesting a random nonexistent path. Every later response
     is compared against it, so the `/.env%2f -> 200` style FALSE POSITIVES
     (which are just the app shell) are suppressed automatically.

  2. Pulls every referenced JS bundle (and the imports they reference),
     then extracts the REAL attack surface:
        - absolute API base URLs (https://api.…)
        - relative API endpoints  (/api/…, /v1/…)
        - OAuth / redirect_uri values
        - secrets / tokens / JWTs (entropy-gated)

  3. Probes each discovered endpoint automatically and classifies the
     response against the baseline:
        REAL-JSON   → a genuine backend endpoint (inspect it)
        AUTH-GATED  → 401/403 with a real body (needs a token; IDOR candidate)
        WAF-BLOCKED → CDN/WAF denied (Akamai "Access Denied", etc.)
        SPA-SHELL   → catch-all app shell (NOT a finding — filtered)
     plus optional HTTP-method-tampering on each (GET vs PUT/DELETE/PATCH).

Read-only by default (GET/HEAD/OPTIONS). Use --methods to add verb tampering.
Authorised targets only.

Usage:
    python3 spa_api_probe.py https://sportsbook.maxbet.rs
    python3 spa_api_probe.py https://target -H "Authorization: Bearer eyJ..." --methods
    python3 spa_api_probe.py https://target --json out.json
"""
from __future__ import annotations
import argparse, concurrent.futures as cf, json, random, re, string, sys
from urllib.parse import urljoin, urlparse

# ── HTTP client: prefer httpx (what your recon script uses), fall back to urllib ──
try:
    import httpx
    _HAS_HTTPX = True
except Exception:
    _HAS_HTTPX = False
    import urllib.request, urllib.error, ssl
    _SSL_CTX = ssl.create_default_context()
    _SSL_CTX.check_hostname = False
    _SSL_CTX.verify_mode = ssl.CERT_NONE

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
TIMEOUT = 12

# ── regexes for mining JS ──
RE_SCRIPT   = re.compile(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', re.I)
RE_MODULE   = re.compile(r'(?:import|from)\s*["\']([^"\']+\.js)["\']')  # nested esm imports
RE_CHUNK    = re.compile(r'["\']([\w./-]+?\.[a-f0-9]{8,}\.js)["\']')     # hashed chunks referenced in a bundle
RE_ABS_API  = re.compile(r'https?://[a-z0-9.-]*(?:api|gateway|backend|service|auth|account|user|wallet|payment|bet)[a-z0-9.-]*\.[a-z]{2,}(?:/[^\s"\'`()<>]*)?', re.I)
RE_REL_API  = re.compile(r'["\'`](/(?:api|v\d|rest|graphql|gql|internal|account|users?|wallet|payment|auth|oauth|session|bet|ticket|order)[A-Za-z0-9_./{}:-]*)["\'`]')
RE_REDIRECT = re.compile(r'(?:redirect_uri|redirectUri|returnUrl|redirect_url|callback)["\']?\s*[:=]\s*["\']([^"\']+)["\']', re.I)
RE_JWT      = re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b')
RE_SECRET   = re.compile(
    r'(?P<k>(?:api[_-]?key|apikey|secret|access[_-]?token|client[_-]?secret|auth[_-]?token|'
    r'aws_access_key_id|AIza[0-9A-Za-z_-]{10,}|sk_live_[0-9A-Za-z]{10,}|xox[baprs]-[0-9A-Za-z-]{10,}))'
    r'["\']?\s*[:=]\s*["\']([^"\']{8,})["\']', re.I)

SKIP_EP_SUFFIX = (".js", ".css", ".svg", ".png", ".jpg", ".woff", ".woff2", ".ico", ".map", ".json")


# ───────────────────────── HTTP ─────────────────────────
class Resp:
    __slots__ = ("status", "headers", "body", "url", "error")
    def __init__(self, status=0, headers=None, body=b"", url="", error=""):
        self.status = status; self.headers = headers or {}; self.body = body
        self.url = url; self.error = error
    @property
    def text(self): return self.body.decode("utf-8", "replace")


def _client():
    if _HAS_HTTPX:
        return httpx.Client(verify=False, follow_redirects=True, timeout=TIMEOUT,
                            headers={"User-Agent": UA}, http2=True)
    return None


def fetch(url, client=None, method="GET", extra_headers=None, follow=True):
    headers = {"User-Agent": UA}
    if extra_headers: headers.update(extra_headers)
    try:
        if _HAS_HTTPX:
            c = client or _client()
            r = c.request(method, url, headers=headers, follow_redirects=follow)
            h = {k.lower(): v for k, v in r.headers.items()}
            return Resp(r.status_code, h, r.content, str(r.url))
        req = urllib.request.Request(url, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=_SSL_CTX) as r:
                return Resp(r.status, {k.lower(): v for k, v in r.headers.items()},
                            r.read(), r.geturl())
        except urllib.error.HTTPError as e:
            return Resp(e.code, {k.lower(): v for k, v in (e.headers or {}).items()},
                        e.read() if hasattr(e, "read") else b"", url)
    except Exception as e:
        return Resp(0, {}, b"", url, error=type(e).__name__)


# ───────────────────── baseline / classification ─────────────────────
def _sig(raw: bytes) -> str:
    """Letters-only lowercased fingerprint — identical sig == 'same page' regardless of path."""
    txt = raw[:8000].decode("utf-8", "replace").lower()
    return re.sub(r"[^a-z]", "", txt)[:1500]


def _rand_path():
    return "/" + "".join(random.choice(string.ascii_lowercase) for _ in range(18)) + "/zzz" + str(random.randint(1000, 9999))


WAF_MARKERS = ("access denied", "errors.edgesuite.net", "request unsuccessful",
               "attention required", "cloudflare", "akamai", "incapsula",
               "you don't have permission", "unsupported request", "forbidden")


def classify(resp: Resp, baseline_sig: str) -> str:
    if resp.status == 0:
        return "ERROR"
    low = resp.text[:4000].lower()
    if resp.status in (401, 403):
        # a real auth gate returns a small JSON/text body; a WAF returns its own page
        if any(m in low for m in WAF_MARKERS):
            return "WAF-BLOCKED"
        return "AUTH-GATED"
    if any(m in low for m in WAF_MARKERS):
        return "WAF-BLOCKED"
    if _sig(resp.body) == baseline_sig:
        return "SPA-SHELL"              # the catch-all app shell → NOT a finding
    ct = resp.headers.get("content-type", "")
    if "json" in ct or low.lstrip().startswith(("{", "[")):
        return "REAL-JSON"
    if resp.status < 400:
        return "REAL-OTHER"
    return f"HTTP-{resp.status}"


# ───────────────────── JS mining ─────────────────────
def abs_url(base, src):
    if src.startswith("http"): return src
    if src.startswith("//"):   return "https:" + src
    p = urlparse(base)
    if src.startswith("/"):    return f"{p.scheme}://{p.netloc}{src}"
    return urljoin(base, src)


def collect_js(base_url, root_html, client):
    js = set()
    for m in RE_SCRIPT.finditer(root_html):
        js.add(abs_url(base_url, m.group(1)))
    # one level of nested chunk/import discovery
    nested = set()
    for ju in list(js):
        r = fetch(ju, client)
        if r.status != 200:
            continue
        for m in RE_CHUNK.finditer(r.text):
            nested.add(abs_url(base_url, m.group(1)))
        for m in RE_MODULE.finditer(r.text):
            nested.add(abs_url(ju, m.group(1)))
    js |= nested
    return sorted(js)


def mine_js(js_text, base_url):
    out = {"abs_api": set(), "rel_api": set(), "redirects": set(), "jwts": set(), "secrets": set()}
    for m in RE_ABS_API.finditer(js_text):
        out["abs_api"].add(m.group(0).rstrip('/",\')'))
    for m in RE_REL_API.finditer(js_text):
        p = m.group(1)
        if not p.lower().endswith(SKIP_EP_SUFFIX) and len(p) > 3:
            out["rel_api"].add(p)
    for m in RE_REDIRECT.finditer(js_text):
        out["redirects"].add(m.group(1))
    for m in RE_JWT.finditer(js_text):
        out["jwts"].add(m.group(0))
    for m in RE_SECRET.finditer(js_text):
        key, val = m.group(1), m.group(2)
        if _entropy(val) >= 3.0 and val.lower() not in ("undefined", "null", "changeme", "password"):
            out["secrets"].add(f"{key} = {val[:48]}")
    return out


def _entropy(s):
    if not s: return 0.0
    from math import log2
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n/len(s)) * log2(n/len(s)) for n in freq.values())


# ── runtime config discovery: the REAL API base of SPAs lives here, not in the
#    minified bundle (Angular environment.json, Module-Federation manifests, …) ──
RUNTIME_CONFIG_PATHS = [
    "/assets/config/config.json", "/assets/config.json", "/assets/app-config.json",
    "/assets/configs/config.json", "/assets/environment.json", "/assets/env.json",
    "/assets/data/config.json", "/config.json", "/app-config.json", "/env.json",
    "/mf-manifest.json", "/remoteEntry.js", "/assets/i18n/config.json",
    "/assets/runtime-config.json", "/assets/settings.json",
]
# config keys whose VALUES are API bases / server-side fetchers worth probing
_INTERESTING_KEY = re.compile(r'(api|base|url|endpoint|host|gateway|remote|cometd|'
                              r'proxy|backend|service|auth|oauth|wallet|payment|socket|ws)', re.I)


def _walk_config(obj, found, path=""):
    """Collect (key, string-value) pairs where the value looks like a URL or /path."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk_config(v, found, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _walk_config(v, found, f"{path}[{i}]")
    elif isinstance(obj, str):
        if obj.startswith(("http://", "https://", "/")) and len(obj) > 1:
            found.append((path, obj))


def discover_runtime_config(base, client):
    """Returns (config_hits, api_bases, extra_paths). config_hits = list of
    (file, key, value); api_bases = absolute/relative bases to feed the prober."""
    hits, api_bases, extra_paths = [], set(), set()
    for p in RUNTIME_CONFIG_PATHS:
        r = fetch(base + p, client)
        if r.status != 200 or len(r.body) < 2:
            continue
        txt = r.text
        pairs = []
        try:
            _walk_config(json.loads(txt), pairs)
        except Exception:
            # not JSON (e.g. remoteEntry.js) — regex any url/path string literals
            for m in re.finditer(r'["\']((?:https?://|/)[^"\']{3,120})["\']', txt):
                pairs.append(("<raw>", m.group(1)))
        for key, val in pairs:
            interesting = bool(_INTERESTING_KEY.search(key)) or key == "<raw>"
            hits.append((p, key, val, interesting))
            if not interesting:
                continue
            # a server-side fetcher param (…/mediaproxy/?url=…) → flag as SSRF surface
            if re.search(r'[?&](url|target|dest|uri|path|src|image|redirect)=', val, re.I):
                api_bases.add(("SSRF-SURFACE", val))
            elif val.startswith("http"):
                pu = urlparse(val)
                api_bases.add(("API-BASE", val if pu.path not in ("", "/") else val))
                if pu.netloc != urlparse(base).netloc:
                    api_bases.add(("OFF-HOST", val))     # different backend host
                # same-host path → also a probe candidate
                if pu.netloc == urlparse(base).netloc and pu.path not in ("", "/"):
                    extra_paths.add(pu.path.rstrip("/"))
            elif val.startswith("/"):
                extra_paths.add(val.rstrip("/"))
    return hits, sorted(api_bases), sorted(extra_paths)


# ───────────────────── main flow ─────────────────────
def run(target, extra_headers, do_methods, workers):
    base = target.rstrip("/")
    client = _client()
    report = {"target": base, "spa": False, "baseline_status": None,
              "js_bundles": [], "abs_api": [], "rel_api": [], "redirects": [],
              "jwts": [], "secrets": [], "endpoints": []}

    # 1) root + baseline --------------------------------------------------
    root = fetch(base, client, extra_headers=extra_headers)
    if root.status == 0:
        print(f"[!] cannot reach {base} ({root.error})"); return report
    baseline = fetch(base + _rand_path(), client, extra_headers=extra_headers)
    baseline_sig = _sig(baseline.body)
    report["baseline_status"] = baseline.status
    report["spa"] = bool(re.search(r"<(app-root|ss-root|ng-|div id=\"root\")", root.text, re.I)) \
                    or "ng-version" in root.text.lower() or baseline.status == 200
    print(f"[*] target        : {base}")
    print(f"[*] root status   : {root.status}   server: {root.headers.get('server','?')}")
    print(f"[*] baseline(rand): HTTP {baseline.status}  sig-len={len(baseline_sig)}  "
          f"→ SPA catch-all {'YES (200-fallback filter ON)' if baseline.status==200 else 'no'}")

    # 1b) runtime config discovery (the real API base of a SPA lives here) ----
    cfg_hits, api_bases, cfg_paths = discover_runtime_config(base, client)
    report["runtime_config"] = [{"file": f, "key": k, "value": v} for (f, k, v, i) in cfg_hits if i]
    report["api_bases"] = [{"kind": kind, "value": v} for (kind, v) in api_bases]
    if cfg_hits:
        files = sorted({f for (f, _, _, _) in cfg_hits})
        print(f"[*] runtime config: {len(files)} file(s) → {', '.join(files)}")
        for kind, v in api_bases:
            tag = {"SSRF-SURFACE": "🎯 SSRF", "OFF-HOST": "🌐 off-host",
                   "API-BASE": "📡 api-base"}.get(kind, kind)
            print(f"      {tag:<12} {v}")

    # 2) JS mining --------------------------------------------------------
    js_urls = collect_js(base, root.text, client)
    report["js_bundles"] = js_urls
    print(f"[*] js bundles    : {len(js_urls)}")
    agg = {"abs_api": set(), "rel_api": set(), "redirects": set(), "jwts": set(), "secrets": set()}
    for ju in js_urls:
        r = fetch(ju, client)
        if r.status != 200:
            continue
        m = mine_js(r.text, base)
        for k in agg: agg[k] |= m[k]
    for k in agg: report[k] = sorted(agg[k])

    print(f"[*] abs API hosts : {len(agg['abs_api'])}")
    for u in sorted(agg["abs_api"])[:40]: print(f"      ↳ {u}")
    print(f"[*] rel endpoints : {len(agg['rel_api'])}")
    print(f"[*] redirect_uris : {len(agg['redirects'])}")
    for u in sorted(agg["redirects"])[:20]: print(f"      ↳ {u}")
    if agg["jwts"]:    print(f"[!] JWTs in JS    : {len(agg['jwts'])}  (decode at jwt.io — check alg/exp/claims)")
    if agg["secrets"]:
        print(f"[!] secrets in JS : {len(agg['secrets'])}")
        for s in sorted(agg["secrets"])[:20]: print(f"      ↳ {s}")

    # 3) probe discovered endpoints --------------------------------------
    candidates = sorted(set(agg["rel_api"]) | set(cfg_paths))   # JS + runtime-config paths
    if not candidates:
        print("[*] no relative API endpoints discovered — inspect api_bases above by hand.")
        return report

    # strip templated path params so the URL is actually requestable
    def requestable(ep):
        ep = re.sub(r"\{[^}]+\}", "1", ep)         # {id} -> 1
        ep = re.sub(r":[A-Za-z_]+", "1", ep)        # :id  -> 1
        return base + (ep if ep.startswith("/") else "/" + ep)

    print(f"\n[*] probing {len(candidates)} endpoint(s) (baseline-aware)…\n")
    rows = []

    def probe(ep):
        url = requestable(ep)
        r = fetch(url, client, extra_headers=extra_headers)
        cls = classify(r, baseline_sig)
        row = {"endpoint": ep, "url": url, "status": r.status, "class": cls,
               "ctype": r.headers.get("content-type", ""), "len": len(r.body)}
        if do_methods and cls not in ("SPA-SHELL", "WAF-BLOCKED", "ERROR"):
            vt = {}
            for mth in ("PUT", "DELETE", "PATCH", "OPTIONS"):
                rm = fetch(url, client, method=mth, extra_headers=extra_headers)
                vt[mth] = f"{rm.status}/{classify(rm, baseline_sig)}"
            row["methods"] = vt
        return row

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        rows = list(ex.map(probe, candidates))

    report["endpoints"] = rows
    order = {"REAL-JSON": 0, "AUTH-GATED": 1, "REAL-OTHER": 2}
    rows.sort(key=lambda r: (order.get(r["class"], 5), r["endpoint"]))
    icon = {"REAL-JSON": "🟢", "AUTH-GATED": "🔑", "REAL-OTHER": "🟡",
            "WAF-BLOCKED": "🛡 ", "SPA-SHELL": "· ", "ERROR": "✗ "}
    interesting = 0
    for r in rows:
        if r["class"] in ("SPA-SHELL", "ERROR"):   # noise — collapse
            continue
        interesting += 1
        line = f"  {icon.get(r['class'],'  ')}{r['class']:<11} {r['status']:<4} {r['endpoint']}"
        if r.get("methods"):
            line += "   methods=" + ",".join(f"{k}:{v}" for k, v in r["methods"].items())
        print(line)
    shells = sum(1 for r in rows if r["class"] == "SPA-SHELL")
    print(f"\n[*] {interesting} real/interesting endpoint(s); "
          f"{shells} suppressed as SPA catch-all (your '.env%2f 200' false positives).")
    print("[*] next: inspect REAL-JSON bodies; replay AUTH-GATED with a logged-in token "
          "(-H 'Authorization: Bearer …') and diff two account IDs for IDOR.")
    return report


def main():
    ap = argparse.ArgumentParser(description="SPA API-surface discovery + baseline-aware probing (authorised targets only)")
    ap.add_argument("target", help="https://host")
    ap.add_argument("-H", "--header", action="append", default=[], help="extra header, repeatable (e.g. -H 'Authorization: Bearer …')")
    ap.add_argument("--methods", action="store_true", help="also test PUT/DELETE/PATCH/OPTIONS verb tampering")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--json", metavar="FILE", help="write full report as JSON")
    a = ap.parse_args()

    extra = {}
    for h in a.header:
        if ":" in h:
            k, v = h.split(":", 1); extra[k.strip()] = v.strip()
    if not a.target.startswith("http"):
        a.target = "https://" + a.target

    rep = run(a.target, extra, a.methods, a.workers)
    if a.json:
        with open(a.json, "w") as f: json.dump(rep, f, indent=2, default=str)
        print(f"\n[*] JSON written → {a.json}")


if __name__ == "__main__":
    main()
