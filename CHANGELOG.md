# Changelog

## 5.4.0 — SPA API-surface discovery + unauth data-exposure verdict (2026)

Driven by a live engagement against an Angular/Module-Federation SPA behind
Akamai, where the scanner reported 11 bogus "High" findings (all the app-shell
catch-all) and every manual API guess hit the SPA index instead of the real API.

Added / changed
- **SPA runtime-config discovery** — `discover_spa_api_surface()` reads
  `assets/config*.json`, `mf-manifest.json`, Angular `environment.json`, etc. to
  recover the **real API base** of a modern SPA (it lives in runtime config, not
  the minified bundle). Surfaces are added to the endpoint list.
- **Unauthenticated data-exposure verdict** — `data_exposure_verdict()` fetches
  every unauth-reachable resource and scans each body for **PII** (email, phone,
  Serbian JMBG, IBAN, card, name, DOB, address, balance) and **credentials**
  (password, JWT, AWS/GCP/Stripe keys, private key, DB conn string, DSN). New
  main-flow section **18b** prints a per-host verdict; Sentry DSN is correctly
  classified Info (public-by-design), not a credential leak.
- **SSRF-surface detection from config** — a server-side URL-fetch param declared
  in runtime config (e.g. `/mediaproxy/?url=`) is flagged as an SSRF candidate.
- **`_fetch_text()`** — forces `Accept-Encoding: identity` and transparently
  gzip/brotli/deflate-decompresses bodies. Fixes silent JSON-parse failures where
  `http_get` returned raw compressed bytes.
- **FIX: path-normalisation ACL bypass is now SPA-baseline aware.** A variant 200
  whose body matches the app-shell catch-all is no longer reported as an
  access-control bypass — this removes the `.env%2f -> 200` false-positive class.
- **`spa_api_probe.py`** — standalone + importable version of the discovery +
  baseline-aware endpoint prober (`-H`, `--methods`, `--json`).

## 5.3.0 — deep coverage: every subdomain, every folder, exposed creds (2026)

Addressed the core complaint that the scanner wasn't checking the whole site
("every subdomain, every folder, hidden exposed credentials").

Added / changed
- **Every live subdomain.** The per-host modules (endpoint sweep, headers,
  exposures, Actuator, CVE fingerprints, access-control bypass, JS secrets) no
  longer cap at the first 3–5 hosts — they iterate **all live hosts** up to
  `--max-hosts` (default 25). `--all-hosts` removes the cap; `--redteam`/`--full`
  enable it automatically. Subdomain-resolution and live-check caps scale with it.
- **Content discovery (`--content`)** — `discover_content()` brute-forces a
  ~250-path high-signal wordlist (dirs, `.env`/config/backup files, `.git`/`.svn`/
  `.aws`, actuator, DB dumps) **per host**, 404-baseline aware so catch-all pages
  don't false-positive. Discovered 401/403 paths are piped into the 403-bypass
  engine; readable 200 files are scanned for secrets.
- **Exposed credential = P1.** `scan_body_secrets()` runs the full secret-regex
  set over ANY discovered file body (.env/config/backup/JS) and reports **masked**
  High `exposed-credential` findings. Combined with the Actuator extractor, a
  readable `.env`/`credentials.json` now surfaces as a credential leak.
- Tests: +4 (body-secret masking, candidate coverage, 404-baseline skip, find).
  **70 pass.**

## 5.2.1 — CORS false-positive fix + Spring Actuator secret extraction (2026)

Found by a live `--full` scan that produced **21 "High CORS EXPLOITABLE"** findings —
including the site reflecting its **own** origin (normal, not a bug).

Fixed
- **CORS false positives.** `check_cors` now: exact-matches `acao == origin` (no
  substring confusion), **never reports same-origin reflection**, dedupes to ≤1
  finding per class (arbitrary-foreign / null / wildcard), and labels a reflected
  foreign origin as "needs sensitive-data confirmation — a health/empty/public
  endpoint is not reportable." The pipeline collapses host-wide behaviour into one
  finding that lists the affected endpoints. **21 → 2** on the same target.
- CORS exploitation verdict no longer auto-prints "✅ EXPLOITABLE"; it's now a
  `manual` verdict requiring a logged-in confirmation.

Added
- **`audit_actuator()`** — pulls `/actuator/env`, `/actuator/configprops`,
  `/actuator/heapdump` (and non-`/actuator` variants), extracts leaked DB
  credentials / AWS keys / tokens (values **masked**), reports Critical only when a
  real secret value is present. Covers the classic "AWS RDS creds via Actuator".
- Endpoint sweep: JavaMelody `/monitoring`, Hawtio, Druid, Nacos, Eureka, Hystrix,
  Tomcat `/manager/html`, and more actuator endpoints.
- FRAMEWORK_MAP: actuator, crlf, rce, nosqli, access-bypass, cve-feed.
- Tests: +6 (CORS same-origin/exact-match/dedupe, actuator extraction + masking,
  sweep paths). 66 pass.

## 5.2.0 — more CVEs + CRLF + environment/research pass (2026)

Added
- **+10 recent high-impact pre-auth CVE fingerprints** (CVE_CHECKS 11 → 21):
  GitLab CVE-2023-7028, Jenkins CVE-2024-23897, Confluence CVE-2023-22515/22518,
  Ivanti Connect Secure CVE-2023-46805/CVE-2024-21887/CVE-2025-22457, Fortinet
  FortiOS SSL-VPN CVE-2024-55591, PaperCut CVE-2023-27350, Adobe ColdFusion
  CVE-2023-26360, SonicWall SMA1000 CVE-2025-23006, Grafana CVE-2021-43798, Cisco
  ISE CVE-2025-20337. Each detects the **product**; confirm the version before
  claiming the CVE (same honest-fingerprint model as the existing entries).
- **CRLF / HTTP header injection** deep check (`deep_crlf_param`) — 6 encodings
  (incl. unicode `%E5%98%8A%E5%98%8D` and double-encoded `%250d%250a`), confirmed
  only when the injected header appears in the **response** headers.
- Tests: +2 (CVE schema/coverage, CRLF encodings). 60 pass.

Grounded in a fresh 2024-2026 source pass (perimeter-CVE briefings, HackTricks
CRLF, OWASP WSTG) — see README "Sources & credits".

## 5.1.0 — deep active injection + fresh-CVE grabbing (2026)

Root-caused why real scans "gave nothing": the v4.x detectors only probed the
base URL and param names visible in ONE page, and whole classes (SQLi, command
injection, active NoSQLi/LFI) were missing. Fixed both.

Added
- **Deep injection engine (`--deep`).** Takes the WHOLE discovered parameter
  surface (wayback + param-mine + JS endpoints + live hosts; synthesises test
  URLs from mined param names when a host exposes none) and actively tests every
  parameter:
  - **SQLi** — error-based (DB-error fingerprint, confirmed by a balanced quote
    removing the error), boolean-based (TRUE≈baseline / FALSE differs), time-based
    (Welch t-stat > 3 over interleaved samples; `--active` only).
  - **OS command injection** — time-based + OOB (`--active` only) → Critical.
  - **NoSQLi** — Mongo operator injection `[$ne]/[$gt]/[$regex]` differential.
  - **LFI / path traversal** — reported only when real file content returns
    (`root:x:0:0`, `win.ini`, base64-decoded `<?php`).
  - **open redirect** — confirmed by an off-site `Location` header.
  - **SSRF** — OOB callback with a unique token (`--active`).
  - **reflected XSS + SSTI** — now run across every parameterised URL, not just base.
  Intrusive probes (time-based, command-injection, OOB) fire **only** under `--active`.
- **`--cve-feed`** — live NVD API 2.0 feed: fresh CVE leads keyed to each detected
  technology. Only generic product names (e.g. `nginx`) leave the host.
- **nuclei runner** now includes the `cve` tag (+ `takeover`, `default-login`,
  `intrusive`); **`--update-templates`** grabs the newest templates first. Timeout
  raised 240s→600s for the larger CVE set.
- **403 bypass** — WebDAV verbs (`PROPFIND/MOVE/COPY/MKCOL/LOCK`) added to method
  tampering (per 2025 403-bypass write-ups + HackTricks).
- `--redteam` / `--full` now include `--deep` and the CVE feed.

Tests
- +10 in `tests/test_bypass.py` (SQL-error signature, LFI confirmation, Welch-t,
  param builders, CVSS parsing, target synthesis incl. base-query fix, active-gate
  on cmdi, CVE-feed stopwords, WebDAV verbs). 58 pass.

Sources (public, 2024-2026): the 403-bypass write-ups and methodology blogs are
listed in the README "Sources & credits" section.

## 5.0.0 — manual-methods + WAF/403 bypass overhaul (2026)

The tool was automation-only and missed bypasses that a Burp user finds by hand.
v5.0 closes both gaps.

Added
- **403/401 bypass engine, status-change aware.** `detect_access_control_bypass`
  no longer requires a 200 to flag a bypass. A denied `403/401` baseline that
  turns into `302/301/307/308/405/500/…` on a mutated request is now reported
  (Medium, "needs manual proof") — the classic **403→302** tell that a different,
  less-protected code path was reached. A genuine 200-with-content bypass stays
  High. Both re-confirm on a second request to suppress edge noise.
- **HTTP method tampering** (GET→POST/PUT/PATCH/DELETE/OPTIONS/TRACE/CONNECT/`FOO`),
  **~37 path-normalisation variants** (was 10), **trusted-proxy header combos**
  (`True-Client-IP`, `CF-Connecting-IP`, `Forwarded`, X-Original-URL pairs).
- Every candidate emits copy-paste **curl + ffuf one-liners**.
- **`--manual` / `*_MANUAL.md` playbook** — per-target by-hand checklist: recon→
  content→triage pipeline, the 403→302 bypass matrix, per-class recipes (IDOR,
  SSRF, XSS, SQLi/NoSQLi, SSTI, XXE, upload, open-redirect, CORS, JWT, GraphQL,
  MFA/rate-limit) with one-liners (curl/ffuf/sqlmap/dalfox/nuclei/wscat), a
  red-team chaining matrix, the OOB gate, and the "never submit alone" list.
- **`--tools`** — audits 20 offensive CLIs (subfinder, httpx, katana, gau, gf,
  ffuf, dalfox, sqlmap, ghauri, nuclei, dnsx, naabu, arjun, interactsh, …),
  prints install hints + target-wired one-liners for the missing ones.
- **`--redteam`** — bundle: `--full` + `--manual` + all bypass modules + TLS
  downgrade, red-team framed.
- `fingerprint_waf`: 12 more vendors (Azure Front Door, Fastly, GCP Armor,
  Wallarm, Reblaze, DDoS-Guard, Radware, …) and evaluation-ordered bypass tips
  (encoding → parser-quirk → protocol → vendor rule).

Tests
- +7 in `tests/test_bypass.py` (status-change logic, expanded matrices, curl
  builder, tool audit shape, playbook rendering, chaining matrix). 48 pass.
- Pinned contracts unchanged: `path_bypass_variants` invariants, single-header
  `HEADER_BYPASS_SETS`, and `_candidate_bypass` 200-only semantics all preserved.

## 4.10.0 — false-positive fixes found on a live target (2026)

Running v4.8 `--full` against a live Cloudflare/Next.js host (that 308-redirects
every path) produced 2 Critical + 2 High CVE findings and "EXPLOITABLE" S3 rows —
all false positives. Fixed both classes.

Fixed
- CVE fingerprint: ignore 3xx redirects (a product page is a 200/401/403, not a
  redirect) AND strip the echoed request path from the response HEADERS, not just
  the body — a 308 to `/moveit/` was matching "MOVEit" via its `Location` header.
- S3: a private (403) bucket now gets verdict "no" (not reportable / informational),
  not "✅ EXPLOITABLE". Only a publicly readable (200/Critical) bucket is exploitable.
- Tests (offline, http_get monkeypatched): 308 path-echo is suppressed, a real 200
  product still fingerprints, and the S3 public/private verdicts. Suite: 41 green.

## 4.9.0 — AI deep-analysis / gap review (2026)

Inspired (concept only — no AGPL code) by autonomous-pentest frameworks: let the
AI review the scanner's whole output and reason about what the deterministic
modules missed, then write a final analyst report.

Added
- `--ai-analyze`: feeds the full scan context (hosts, tech, endpoints, mined
  params, findings, counts) to the AI and asks for (1) coverage gaps, (2) deeper
  manual leads per surface, (3) plausible chains, (4) prioritised next actions,
  (5) analyst verdict. Distinct from `--ai-triage` (which only judges existing
  findings). Reuses the Ollama/Groq/Anthropic provider layer; renders into the
  Markdown + HTML reports. Leads are unproven — verify before reporting.
- `build_ai_analysis_context()` (pure, size-capped, JSON-serialisable) +
  `ai_deep_analysis()`; `ai_ask()` gained a `max_tokens` knob (3000 for analysis).
- Tests for the context builder (caps, flattening, empty result, serialisable).
  Suite: 37 tests, green. Graceful no-provider handling.

## 4.8.0 — access-bypass false-positive hardening (2026)

Found while running v4.7 against a live Cloudflare+F5 target: `--access-bypass`
flagged `/%2e/` as a High, but it was an F5/BIG-IP WAF block page served with
HTTP 200 ("The requested URL was rejected"), not a real bypass.

Fixed
- `--access-bypass` now RE-CONFIRMS a candidate on a second request (baseline must
  still deny AND the variant must still grant) — suppresses transient CDN/edge 200s
  and unstable boundaries.
- A 200 whose body is a WAF/block/login/challenge page (403/401 text, F5 "Request
  Rejected", "consult with your administrator", "support id", "web application
  firewall", …) is no longer treated as access — new `looks_like_access_denied`
  guard + minimum-length + distinct-from-baseline checks.
- Tests: `looks_like_access_denied`, `_candidate_bypass` FP shapes (incl. the exact
  live F5 page). Suite: 34 tests, green. Verified 0 findings on the live host.

## 4.7.0 — reflected-XSS surface + richer SSRF (2026)

Attack-surface techniques from XSSRush (N45HT) and SSRFmap (swisskyrepo),
re-implemented for the unauthenticated / no-browser design. Exploitation stays
manual; detections are FP-honest leads.

Added
- `--xss`: reflect a unique canary + special-char matrix (`<>"'`(){};=/`) through
  query params; report breakout chars that survive UNESCAPED and classify the
  context (html-tag / attribute / javascript). HTTP-only — a lead to confirm in a
  browser, never a claim of execution. In the safe/full profiles.
- SSRF enrichment: more cloud-metadata targets (Alibaba 100.100.100.200, Oracle
  OCI, Packet) and a SSRF_BYPASS_PAYLOADS list (decimal/hex/IPv6 loopback,
  gopher/dict/file schemes) wired into the manual SSRF recipe.
- Tests for the XSS reflection analyser (tag/attribute/javascript/encoded/absent)
  and the enriched SSRF data. Suite: 32 tests, green.
- ARSENAL.md: XSS reflection-matrix + SSRF localhost/scheme bypass recipes.

## 4.6.0 — unauthenticated-only (login replay removed) (2026)

The v4.5 login machinery was removed by request: this tool now finds everything
**without login**. No cookies, session or auth headers are ever sent.

Removed
- `--cookie`, `--auth-state` (Playwright storageState) and `--header` flags.
- `build_auth_headers`, `cookies_from_storage_state`, `parse_header_args` and the
  `HTTP_CFG["extra_headers"]` / `configure_http(extra_headers=...)` plumbing.

Kept (all unauthenticated)
- `--access-bypass`: 401/403 path-normalisation + trusted-proxy header spoofs.
- `--tls-downgrade`: https → cleartext http:// redirect detection.
- The unauthenticated sensitive/internal endpoint sweep (/rest/settings,
  /api/v1/stream/demo, /actuator, /metrics, …) — unchanged.

Tests
- Dropped the auth-helper tests; added a regression guard that the login
  machinery stays gone. Suite: 24 tests, green.

## 4.5.0 — authenticated scanning + access-control bypass (2026)

Generalised (no target-specific code) from an authorised n8n/Next.js engagement.

Added
- **Authenticated scanning**: `--cookie`, `--auth-state` (Playwright
  storageState JSON), and repeatable `--header` are merged into the shared HTTP
  layer and sent on every request, so all modules run behind a login.
- **`--access-bypass`**: on 401/403 endpoints, retry with path-normalisation
  (`/%2e/`, `..;/`, `//`, `%2f`, `%00`) and trusted-proxy header spoofs
  (`X-Forwarded-For/Host`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL`, …);
  report High if a variant returns 200 (confirm manually).
- **`--tls-downgrade`**: flag https endpoints that 3xx-redirect to cleartext
  `http://`. Both new modules join the `safe` and `full` profiles.
- Tests for the new pure logic (cookie/storageState/header parsing, path
  variants, downgrade detection). Suite: 25 tests, green.

ARSENAL
- The target-specific n8n webhook / SSRF-flow techniques stay as recipes in
  ARSENAL.md rather than FP-prone auto-probes.

## 4.4.0 — curated upgrade (2026)

Added
- **Test suite** (`tests/`, pytest): JWT audit, secret library + severity
  coverage, SARIF builder, cookie audit, Shannon entropy, dedup, severity order.
  `pip install -r requirements-dev.txt && pytest -q`.
- **SARIF 2.1.0 output** (`--sarif`) for CI / code-scanning ingestion.
- **JWT audit extended**: alg-confusion (RS/ES/PS→HS downgrade), `kid` path/SQLi
  injection, `jku`/`x5u` remote-key/SSRF injection (CVE-2018-0114 class).
- **Secret library +20 patterns** (2020-2026): GitHub fine-grained PAT, GitLab
  PAT, npm, PyPI, Anthropic `sk-ant-`, OpenAI project key, Telegram, Discord bot
  token + webhook, DigitalOcean, HashiCorp Vault, Square, Postman, New Relic,
  Datadog, Google OAuth refresh, private-key blocks — all with severities.
- **ARSENAL.md modern recipes**: HTTP request smuggling / H2 desync, web cache
  deception, OAuth/OIDC + SAML, client-side gadgets (as verified recipes).

Changed / fixed
- Version is single-sourced from the `VERSION` constant (docstring de-drifted).
- `requirements.txt` de-staled (dropped the retired `claude_hunter.py` note);
  added `requirements-dev.txt`.
- Tightened 3 bare `except:` clauses to specific exception types.

## 4.3.0 and earlier
See the version history block at the top of `bounty_recon.py`.
