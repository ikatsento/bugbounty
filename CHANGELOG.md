# Changelog

## 6.0.0 — modular rebuild + hard scope enforcement (2026-12-01)

Full rebuild of the v5.x single-file monolith (`bounty_recon.py`, ~7,700 lines)
into a modular, tested Python package. The old file is preserved under `legacy/`
and in git history; see `PORTING.md` for what has been migrated.

**New**
- **Hard scope enforcement** (`scope.py`) — default-deny; every outbound request
  routes through a single scope guard, so out-of-scope targets are impossible,
  including targets handed to orchestrated tools. A non-empty scope is required,
  or `-t TARGET` auto-scopes to exactly that target.
- Modular package: `core/` (models, scope-gated HTTP, secret patterns),
  `recon/` (subdomains, dns, live), `detect/` (headers, FP-hardened CORS,
  masked secret extraction, graded sensitive-path exposure), `orchestrate/`
  (nuclei, dalfox, sqlmap), `report/` (dedup, Markdown/JSON/SARIF).
- Typed `Finding` with a `confidence` field (confirmed/firm/tentative) to keep
  signals out of reports.
- One-touch `bounty-recon -t TARGET --all` and `--check-tools` tool audit.
- 37-test suite; CI installs the package and smoke-tests the CLI.

**Removed**
- The monolithic `bounty_recon.py` module (moved to `legacy/`).
- Hand-rolled deep-injection probes in favour of orchestrating maintained tools.
- Dead `nuclei.txt`; `pytest.ini` folded into `pyproject.toml`.

---

## 5.10.0 — cross-model adversarial triage + pip-installable (2026)

The "prove, don't dispatch" gate, applied to AI triage: a **second, different model**
now re-judges every CONFIRMED High/Critical finding and actively tries to *disprove*
it — the pattern that separates serious offensive frameworks from single-pass LLM
noise. Shared-failure-mode risk drops because the verifier is a genuinely different
model than the triager.

Added
- **Cross-model adversarial verification** (`ai_second_opinion` + `ai_adversarial_verify`).
  After `--ai-triage` confirms a High/Critical finding, a *different* model
  (different provider preferred; else a different model on the same provider) re-judges
  it with an adversarial system prompt whose only job is to break it (false positive /
  out of scope / unreproducible / over-rated). Verdicts:
  - **UPHELD** → stays CONFIRMED, badged "✅ cross-model verified" in the report.
  - **OVERRATED** → stays CONFIRMED, severity corrected to what the evidence proves.
  - **FALSE_POSITIVE** → flipped to **DISPUTED** and moved to a new report section
    ("two models disagree — verify by hand"), so it is never auto-submitted but also
    never silently dropped.
  Mechanical gate first: only CONFIRMED High/Critical reach the second model — never
  rejected or low-severity noise. On by default when a second model is available;
  `--no-ai-verify` disables it; it degrades silently (no second model → no verify).
- **`--no-ai-verify`** flag; `ANTHROPIC_VERIFY_MODEL` env override for the verifier.
- **`pyproject.toml`** — `pip install -e .` puts `bounty-recon` on PATH; version is
  single-sourced from the `VERSION` constant. Optional extras: `[ai]`, `[crawl]`, `[dev]`.
- 8 new tests (`tests/test_ai_verify.py`) covering model selection and all three verdicts.

Removed / cleaned
- Deleted the retired `Gopherus/` and `NoSQLMap/` local tool clones (Python-2,
  replaced long ago by native `make_gopher_payload()` / `deep_nosqli_param()`; zero
  code references remained). `.gitignore` now also covers `*.sarif` and build artifacts.

## 5.9.0 — `--auto-manual`: execute the playbook, don't just print it (2026)

The `--manual` flag emitted a by-hand bash checklist. `--auto-manual` now *runs*
that checklist and confirms what it finds — no UNCONFIRMED noise.

Added
- **`--auto-manual`** — fans the playbook out across the WHOLE discovered surface
  (every endpoint + mined param, not the `scan_urls[:3]` cap) and self-confirms:
  the 403→bypass walk over every 401/403 endpoint, reflection/open-redirect/CORS/
  SSTI probes (which prove themselves by echo), and blind SQLi/SSRF/XXE/RCE routed
  through the managed interactsh session so the end-of-scan poll promotes them to
  CONFIRMED or drops them. Included automatically by `--full`/`--everything`/`--redteam`.
- **Account-bound probes** (your own test accounts only), each proven not asserted:
  - **`--auth-a` / `--auth-b`** — cross-account IDOR/BOLA. An object id is listed
    under account B's own token, then read back byte-for-byte by account A (and by
    no credentials at all). An API that ignores the path id and returns the caller's
    own record can therefore never false-positive. Credential string is auto-detected
    (bearer token, `Cookie: …`, or `Header: value`).
  - **`--auth-a-pre-mfa`** — MFA/step-up skip. A token captured after password but
    before the 2nd factor that still reaches post-auth data proves the factor is not
    enforced server-side.
  - **`--reset-email`** — password-reset host-header injection, OOB-confirmed (needs
    an interactsh session; no session or no email → no probe, so no unprovable lead).
- **Auto-login — no token pasting.** `--creds-a user:pass` / `--creds-b` (+ optional
  `--login-url`, `--login-api`) make the tool log in and capture the session itself
  (Set-Cookie or a JSON `access_token`/`jwt`), then VERIFY it actually reads
  authenticated data before any probe uses it — a dead login is reported, never
  silently turned into a false "not vulnerable". `--login-browser` drives a real
  headless browser (Playwright) for SPA/JS logins and captures the **pre-2FA**
  session automatically, but only when an OTP/MFA field truly appears (keeps the
  MFA-skip finding honest). `--reset-email` defaults to account A's username when
  it is an address. Handles NextAuth (`/api/auth/csrf` + credentials callback),
  generic JSON and form logins, with CSRF auto-detection.
- Tests: `tests/test_auto_manual.py` — credential parsing, the body-match guard, both
  the vulnerable (CONFIRMED) and correctly-scoped (zero findings) IDOR paths, plus the
  login flow (cookie/token capture, MFA detection, and the guarantee that an
  unverified session is never adopted).

## 5.6.1 — one-command maximal run: `--everything` / `--all` (2026)

Added
- **`--everything` (alias `--all`)** — a single flag for "run literally everything":
  expands to `--profile aggressive` (= `--full` + `--active`) + `--all-hosts` +
  `--ports top1000` + `--cvemap` + `--cve-feed` + HTML/JSON/SARIF output. Prints a
  reminder to pass `--ssrf-callback <interactsh>` so the active blind probes have an
  OOB listener. Authorised targets only. Closes the gap that `--full` alone does not
  enable `--active`, `--all-hosts` or `--cvemap`.

## 5.6.0 — native gopher + NoSQLi logic (retire the Python-2 tools) (2026)

Gopherus and NoSQLMap are abandoned Python-2 tools that won't run on modern Python
(3.15). Rather than depend on them, their capability is now built into the script.

Added
- **Native gopher payload generator** (`make_gopher_payload()` + `--gopher`) — the
  Gopherus replacement, pure Python 3. `--gopher redis-rev --gopher-rhost H
  --gopher-rport P` prints a ready `gopher://` SSRF→RCE payload (also redis/memcached/
  smtp/zabbix). Binary-framed fastcgi/mysql defer to SSRFmap with the exact command.
  Redis cron payload uses real newline bytes (`%0A`) so the written crontab fires.
- **Native NoSQLi payloads** — `Payloads/nosqli.txt` (operator-injection auth bypass,
  blind `$regex` extraction, `$where` JS/time-based). Detection already lives in
  `deep_nosqli_param()` (`--deep`).

Changed
- Retired **Gopherus** and **NoSQLMap** from the tool catalogue and `CLONE_TOOLS`
  (replaced by the native logic above).
- Remaining clone-tool install hints use `python3 -m pip … --break-system-packages`
  (the bare `pip` command doesn't exist on a Homebrew Python).
- `-t/--target` is now optional so `--gopher` can run standalone; a scan with no
  target still errors cleanly (exit 2).

Tests: +7 (gopher generator incl. real-newline check; retired-tools guard). 115 pass.

## 5.5.1 — detect git-clone tools as installed (no more "optional not installed") (2026)

Fixed
- The 7 clone-based tools (SSRFmap, SSTImap, tplmap, commix, lfimap, NoSQLMap,
  Gopherus) ran as `python3 <dir>/<entry>.py`, so even after cloning them the audit
  still listed them "optional not installed". New `CLONE_TOOLS` map + `clone_tool_path()`
  locate the checkout (repo dir, cwd, `~`, `~/tools`, `~/opt`, `~/src`, `~/go/src`,
  `/opt`, case-insensitive) and mark the tool installed, rewriting its one-liner to
  the real path. A present checkout now shows `✓`, not `○`.
- `pytest.ini` scopes collection to `tests/` (and `norecursedirs` the tool
  checkouts) so a cloned tool's own test suite can't break `pytest`.
- `.gitignore` excludes the tool checkouts so they aren't committed into this repo.

## 5.5.0 — robust tool detection + verified cross-class tooling & payload sourcing (2026)

Follow-up to 5.4.0 addressing two requests: the tool audit kept flagging tools as
"missing" that were actually installed, and the payload/tool coverage should cite
the real, maintained public sources per class (not just XSS).

Fixed
- **Tool audit false "missing".** Go tools live in `~/go/bin`, pipx in
  `~/.local/bin`, brew in its prefix — none guaranteed on a subprocess PATH, so
  `shutil.which` reported installed tools (dnsx, gf, naabu, waybackurls,
  interactsh-client, …) as missing. New `tool_path()` resolves via PATH **and** the
  standard install dirs (`$GOBIN`/`$GOPATH/bin`, `~/go/bin`, `~/.local/bin`,
  `/opt/homebrew/bin`, `/usr/local/bin`, `~/.cargo/bin`). `check_external_tools`,
  `run_nuclei` and `run_cvemap` all use it, so the audit stops nagging about tools
  you already have.

Added
- **Verified per-class exploit tooling** in `EXTERNAL_TOOLS`: SSRFmap + Gopherus
  (SSRF→RCE), SSTImap + tplmap (SSTI), commix (OS command injection), lfimap (LFI),
  NoSQLMap (NoSQL) — each with its real repo + a target-wired one-liner.
- **Attributed payload sourcing** for every major class. `Payloads/{ssrf,sqli,ssti,
  lfi,cmd_injection}.txt` now head with the canonical maintained references
  (PortSwigger cheat sheets, PayloadsAllTheThings, James Kettle SSTI paper, SecLists)
  and name the right tool + OOB-confirmation discipline — matching the XSS treatment.

## 5.4.0 — version-aware CVE verification (kills fingerprint false positives) + port scan, auto-chaining, new exploit modules (2026)

Addressed the core complaint that the scanner reported **wrong CVE info** — it
flagged a product's login page and claimed the CVE without ever checking the
running version against the vulnerable range. It now verifies the version before
claiming, and honestly downgrades everything it can't prove.

Fixed (the accuracy fix)
- **No more blind CVE over-claims.** `CVE_CHECKS` fingerprints used to emit a
  Critical CVE from a path + banner keyword match alone, ignoring the version
  range written in their own `detail` text. Every versioned entry now carries a
  structured `ranges` policy and the verdict is decided by the running version:
  - version read **and in range** → `cve-confirmed`, original severity, with the
    confirmed version string as evidence;
  - version read **and not in range** → `cve-cleared` (Info) "likely patched —
    no finding claimed" (shown so you can see it was checked);
  - version **not readable** (common on hardened targets) → **downgraded to a
    `Low` `cve-lead`** "verify the version before claiming" — never a Critical.
- Exposure-style entries (phpMyAdmin, Spring Actuator, WordPress user-enum) are
  unaffected — they were already honest "panel exposed" findings.

Added
- **Version engine** — `parse_version()` / `version_in_range()` (prefers
  `packaging` when present, stdlib tuple fallback) and high-precision per-product
  `PRODUCT_VERSION_EXTRACTORS` (Jenkins `X-Jenkins` header, Grafana `/api/health`,
  Confluence footer). Only reliable unauthenticated sources are used, so a version
  hit is trustworthy; everything else degrades to a lead.
- **CISA KEV cross-check** — `fetch_kev_catalog()` pulls the authoritative
  Known-Exploited-Vulnerabilities feed (cached under `<out-dir>/.cache/kev.json`,
  offline-safe) and tags actively-exploited findings `🔥KEV`. `--no-kev` skips it.
- **In-process port scan (`--ports top100|top1000|<csv>`)** — asyncio TCP
  connect-scan + banner grab, no nmap/raw sockets. Management/DB ports become
  Medium `open-port` findings; banners feed the tech fingerprint. On in `safe`/
  `aggressive`/`full`/`redteam`.
- **Auto-chaining engine** — `exploit_chains/chains.json` + `build_attack_chains()`
  assemble an "🔗 Attack Chains" report section from the findings actually present
  (SSRF→cloud→RCE, XSS→ATO, secrets→access, open-redirect→OAuth, LFI→log-poison,
  subdomain-takeover→phishing, CORS→creds, cache-poison→XSS, IDOR, Actuator→RCE,
  confirmed-CVE, open-port pivot).
- **New exploit modules** in deep injection — serialized-object (deserialization)
  blob detection across Java/.NET/PHP/Ruby/Python/Node with the right gadget tool,
  and header-based SQLi on dynamic endpoints.
- **`cvemap` enrichment (`--cvemap`)** — optional ProjectDiscovery CLI keyed to
  detected product+version; labelled LEAD (keyword match, not a version proof).
- **New payload libraries** — `Payloads/{xxe,crlf,open_redirect,deserialization,
  prototype_pollution,graphql,ldap_xpath}.txt`.
- **Fresh KEV-listed CVE fingerprints** (all version-ranged from day one): Palo
  Alto GlobalProtect CVE-2024-3400, Cisco IOS XE CVE-2023-20198, ownCloud
  CVE-2023-49103, Fortra GoAnywhere CVE-2024-0204, VMware vCenter CVE-2023-34048.
- **CI** — `.github/workflows/tests.yml` runs pytest on push/PR across Python 3.9–3.12.

Changed
- The two placeholder "0-Day" entries (N-Central, IBM Novalink) are now honest
  `exposed-mgmt-endpoint` findings instead of fake CVE ids.
- `--cve` loads the KEV catalogue once and cross-checks every CVE finding.
- Tests: +28 (version compare/verdicts, chains, port scan, KEV, payloads, deser).
  **98 pass.**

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
