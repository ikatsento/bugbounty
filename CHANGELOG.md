# Changelog

## 5.7.2 — nuclei DAST fuzzing over the crawled surface (2026)

The automated param-fuzzing layer the big frameworks (reconFTW/Osmedeus) run and
we lacked. `run_nuclei_dast` + `--nuclei-dast` (on in `--full`/aggressive/redteam)
pipes the crawled parameterised URLs into `nuclei -dast` (reflected XSS / SQLi /
SSTI / LFI / redirect fuzzing templates); results are template-verified, tagged
`DAST:`. Needs the `--crawl` surface to have produced param URLs.

Tests unchanged (145) — subprocess-driven path covered by the existing nuclei
plumbing; DAST is the same JSONL parse.

## 5.7.1 — injection-surface hygiene (2026)

The v5.7.0 crawl worked (1 → 46 params tested) but started injecting into static
assets: a live run spammed ~25 "SSRF probe dispatched on 'dpl'" on
`/_next/static/chunks/*.js` — Vercel's deploy-id cache-buster, never a sink.

Fixed
- `_is_static_asset()` drops JS/CSS/map/image/font/… and `/_next/static/` from the
  injection target set (`active_param_targets` + `run_external_recon` params), so
  injection only hits real sinks.
- `run_deep_injection` skips cache-buster / build-id param names (`dpl`, `v`, `t`,
  `_`, `cb`, `buildid`, `hash`, …) even on non-static URLs.

Tests 142 → 145.

## 5.7.0 — external-recon orchestration: the depth multiplier (2026)

A live run exposed the real shallowness: "Deep Active Injection — Testing **1**
parameterised URL". The scanner mapped surface with its own light crawler while
20 specialist tools sat installed and unused. Now it drives them, the way a manual
hunt does — so injection tests hundreds of params, not one.

Added — `run_external_recon` + `--crawl` (on in `--full`/`--deep`/aggressive/redteam)
- Drives **katana** (JS-aware crawl), **gau** + **waybackurls** (historical URLs),
  **paramspider** (param URLs, deep) and **arjun** (hidden-param brute on key
  endpoints, deep). Each tool is bounded by a timeout and optional — a missing or
  slow tool is skipped, never fatal.
- Everything is **scope-filtered to the target apex** (no third-party hosts), then
  merged into `result.endpoints`, so `active_param_targets` / deep injection /
  evasive injection / reflected-XSS / SSTI all run across the *full* discovered
  surface. Deep raises the injection cap 40 → 120.
- New `3c. External Crawl + Param Discovery` section prints the surface it built.

Changed
- **WAF-bypass XSS** no longer reports the HTML-entity mutation as a "bypass": it
  defeats the WAF but also neuters the payload (entities render as text, not
  `<script>`), so it was a misleading enabler for the xss class. Still used for
  classes where it preserves semantics.

Tests 138 → 142.

## 5.6.4 — NextAuth / Auth.js detector pack (2026)

For Next.js targets that use NextAuth (next-auth / Auth.js), the common case on
`*.vercel`-style and self-hosted Next apps.

Added — `detect_nextauth` (runs in the `--oauth-test` section)
- **/api/auth/providers** → confirms NextAuth and enumerates the login/SSO surface (Info).
- **/api/auth/session** → **High** when a *populated* session is returned to an
  unauthenticated request (identity/PII disclosure); an empty `{}` logged-out
  response is correctly NOT flagged.
- **callbackUrl open redirect** → fires only when the signin flow 3xx-redirects to
  an attacker host (exact netloc match, protocol-relative aware).
- **CVE leads** (Low, when NextAuth is confirmed): email homoglyph ATO
  (GHSA-7rqj-j65f-68wh), provider-confusion account-linking (CVE-2026-73419),
  nodemailer multi-`@` (GHSA-5jpx-9hw9-2fx4), middleware SSRF (CVE-2025-57822) —
  with per-CVE manual steps added to MANUAL §3b and fixed-version guidance.

Tests 132 → 138.

## 5.6.3 — evasive injection (layer 2) + Next.js data-route bypass (2026)

Informed by current CVEs and WAF-evasion research (Next.js advisories;
Intigriti "SSRF in Next.js"; PortSwigger/Quarkslab WAF-bypass taxonomy).

Added
- **Layer 2 — evasive injection** (`run_evasive_injection`, on with `--waf-bypass`
  + `--active`). When the WAF **blocks** a real payload, it re-fires it through the
  `waf_evade_mutations` matrix and confirms with the SAME oracles the deep engine
  trusts: `/etc/passwd` bytes (LFI), DB-error signature (SQLi), evaluated product
  (SSTI). Additive — only acts when the raw payload was blocked, so it never
  double-reports or fires on an unblocked origin. Records the working encoding and
  a ready `sqlmap --tamper` / curl repro. This is the "bypass it like I do in Burp,
  automatically" piece.
- **Next.js data-route auth bypass — CVE-2026-44573 class** (`detect_nextjs_data_bypass`,
  in the `--nextjs-bypass` section). Extracts `buildId`, then for each gated route
  requests `/_next/data/<buildId>/<route>.json`; fires only when the HTML route is
  gated (login-redirect / 401 / 403) **and** the data route returns 200 with
  `pageProps` — the protected page's SSR data served without the middleware auth.
  Fed the content-discovery 401/403 paths. High.

Tests 126 → 132.

## 5.6.2 — WAF payload-bypass engine (2026)

The tool fingerprinted WAFs but gave up when one blocked a probe. Now it does
what you do by hand in Burp: mutate the payload and retry.

Added
- **`waf_evade_mutations()`** — a deterministic, deduped evasion matrix for any
  payload: case-flip, single/double URL-encode, `%uXXXX`, HTML-hex entity,
  SQL-comment/tab/newline/`+` spaces, nested/encoded traversal, null byte.
- **WAF payload-bypass prover** (`--waf-bypass`, `--active`): for each attack
  class (xss/sqli/lfi/ssti/cmdi/rce), if the WAF **blocks** the raw canary, it
  walks the matrix and reports the first mutation that **reaches the origin** —
  the exact encoding to carry your real payload through. Confirmed, low-FP (fires
  only when raw was blocked AND a mutation got past). Severity **Low** — honestly
  an enabler, not a standalone bug; `exploitation_for` tells you to land the real
  vuln through it (dalfox `--waf-evasion`, sqlmap `--tamper=…`).

Tests 120 → 126.

## 5.6.1 — live-run fixes against a Next.js target (2026)

Driven by a real `--profile aggressive` run against a Cloudflare-fronted Next.js
(NextAuth) target.

Fixed
- **Bogus active-probe target / out-of-scope traffic.** `active_param_targets`
  turned a relative endpoint (`api/features?fresh=1`) into `https://api/features`
  (host `api`) and would have fired injection at a third-party host harvested from
  JS (`adjara.atlassian.net`). Relatives now resolve against the base URL, and
  every active target is **scope-gated to the target apex** — no injection ever
  leaves scope, no dot-less bogus host is probed.
- **Banner understated coverage.** The startup `Modules:` line now lists the v5.6
  modules (access-bypass, tls-downgrade, xss, nextjs-bypass, nosqli-auth,
  mass-assign, oauth-test, aspnet) instead of a stale hardcoded subset.

Added
- **Discovered 401/403 paths feed the Next.js detector.** The 60+ forbidden paths
  content-discovery finds are now tested by CVE-2025-29927 (not just guessed
  routes), which is where a real middleware bypass surfaces.
- **Next.js image-optimizer SSRF** (`/_next/image?url=`): confirmed by the
  allowlist-rejection differential (a `400 'url parameter is not allowed'` = safe;
  an arbitrary host being fetched = open), OOB-upgradable. Medium.
- **MANUAL §3b**: Next.js `_next/data` SSR-props / middleware-skip probe and
  NextAuth `/api/auth/*` recipes (session leak, provider enum, `callbackUrl`
  open-redirect).

Tests 112 → 120 (scope/host resolution, image-optimizer differential).

## 5.6.0 — confirmed modern detectors + false-positive hardening (2026)

Two fronts: new 2024–2026 techniques that **confirm before they claim**, and a
pass over the heuristics that were emitting unconfirmed Medium+ findings.

Added — new detectors (every one is gated by a real proof, not a banner)
- **Next.js middleware auth bypass — CVE-2025-29927** (`--nextjs-bypass`, on in
  `--full`/`--aggressive`/`--redteam`). Sends `x-middleware-subrequest` to
  middleware-gated routes and reports **only** when a gated baseline (redirect to
  login / 401 / 403) flips to a *distinct, non-login* 200 — and a **decoy header
  value does NOT bypass** (control), so a flaky route can't false-fire. High.
- **Web Cache Deception** (runs with the cache module, incl. `safe`). A dynamic
  page served under a static-extension URL (`/acct/x.css`, `;x.css`, `%2e%2e`),
  confirmed by body-match to the real page **and** cacheability (`Cache-Control`
  public/max-age, `Age`, CDN cache-status) — with an SPA **catch-all guard** (a
  random path signature) so the Flutter/Next fallback index can't trip it. Medium.
- **Server-side prototype pollution — confirmed** via the Express `json spaces`
  gadget (`--active`): pollute `Object.prototype['json spaces']=N` on one request,
  then see a *clean* request's JSON re-indent to N. Near-zero FP.
- **NoSQL login bypass** (`--nosqli-auth`, `--active`): JSON operator injection
  (`{"$ne":null}`/`{"$gt":""}`) on login endpoints, confirmed by an auth-state
  change — invalid-cred baseline fails, the operator payload returns a session/
  token, and a `$eq`-to-garbage control also fails (else the endpoint accepts
  anything and we abort). Critical.
- **Mass assignment** (`--mass-assign`, needs `--active` + `--cookie-lowpriv`):
  read → write privileged fields the UI never sends → re-read, firing only if a
  privilege field actually flipped (before ≠ after == injected). Writes to YOUR
  own low-priv test account. High.
- **OAuth `redirect_uri` bypass** (`--oauth-test`): tampers `redirect_uri`
  (foreign host, subdomain/userinfo/path tricks) on discovered authorize
  endpoints; fires only when the Location host is *exactly* the attacker host.
  High when the hop carries code/token, else Medium.
- **ASP.NET surface** (`--aspnet`): `trace.axd` / `elmah.axd` confirmed by page
  signature (not bare status) = High; `__VIEWSTATE` present = Low MAC-less
  deserialization lead.
- **SSRF → AWS IMDSv2**: the two-step token flow + gopher/encoding payloads added
  to the metadata target set and the manual recipe (honestly manual — a plain
  URL-param SSRF can't set the PUT/header IMDSv2 needs).

Fixed — false positives removed (unconfirmed Medium+ downgraded to honest leads)
- **SSRF "probe dispatched"** was **High** the instant the OOB callback was
  injected, even though its own text said "no hit = not a finding". Now **Info**
  until the listener fires (consistent with `detect_ssrf_params`).
- **JWT `alg:none`** was **Critical** claiming "accepted" — acceptance was never
  tested. Now **High + UNCONFIRMED** with a replay recipe; Critical only once the
  server is shown to accept the stripped-signature token.
- **JWT `jku`/`x5u`** was **High** on mere header presence (legitimate in many
  OIDC setups). Now **Low** lead, matching `kid`.
- **Server-side prototype pollution** was **High** on bare key-reflection in JSON
  (any param-echoing endpoint tripped it). Now a **Low** lead unless the
  behavioural `json spaces` oracle confirms it.

Playbook / reporting
- New **MANUAL playbook §3b — Modern & 2024–2026 techniques**: copy-paste
  confirm-or-it-didn't-happen recipes for CVE-2025-29927, web cache deception,
  server-side PP, HTTP request smuggling/desync, alg:none & RS→HS replay, mass
  assignment/BOLA, and OAuth `redirect_uri`/`state`.
- Every new finding carries its `command` verify line, an honest
  `exploitation_for` verdict (yes/manual) with impact-proof steps, and MITRE/
  OWASP/WSTG framework tags.

Tests
- +28 regressions (83 → 112): Next.js bypass (gated-flip fires, decoy aborts,
  ungated/non-login silent), WCD (path-confusion fires, catch-all/real-asset/
  non-cacheable silent), PP (json-spaces confirms, reflection=Low, stable=silent),
  NoSQL bypass (operator confirms, accepts-anything aborts), mass assignment
  (sticks=High, rejected/no-lowpriv silent), OAuth (foreign-host code=High,
  rejected/non-authorize silent), ASP.NET (signature=High, 404-body/VIEWSTATE
  handled), and the SSRF/JWT severity downgrades.
- `http_get` now sends a body on any method (PUT/PATCH/DELETE), not just POST.

## 5.5.2 — method-tampering false-positive fix (2026)

A second live run surfaced a new storm from the same heuristic family: **40×
"ACL bypass via method tampering (TRACE: 403→405)"**. These are false positives
— Cloudflare (and most servers) answer `405 Method Not Allowed` to `TRACE` on
*every* path as a global policy, so "GET 403 → TRACE 405" is not a per-path
bypass.

Fixed
- **Control-path baseline for method tampering.** A verb's status change now
  counts only when the verb responds **differently on a non-restricted control
  path** than it does on the 403 path. A blanket `TRACE→405` (same status
  everywhere) is recognised as global method policy and dropped; a verb that is
  `405` on the restricted path but `404`/`200` on the control path (reached
  different logic on *this* path) is still reported. Removed all 40 bogus
  findings in the sample run while keeping genuine method bypasses.

## 5.5.1 — false-positive cleanup from a live run (2026)

Fixes driven by a real `--full` run against a Cloudflare-fronted Flutter target:

- **403→3xx "ACL bypass" false-positive storm removed.** A 401/403 whose
  path-normalised / `%2f` variant *redirects* (301/302/303/307/308) is benign
  edge normalisation (Cloudflare appending a trailing slash), not a bypass —
  you never reach the content. Dropped all 3xx from the status-change tell;
  only `405` (route exists behind the ACL) and `5xx` (payload hit server code)
  remain, alongside the separate 2xx-with-distinct-content STRONG signal. This
  alone removed ~12 bogus Medium findings in the sample run.
- **CVE-feed keyword noise.** Generic CDN/WAF/front-end keywords
  (`cloudflare`, `akamai`, `fastly`, `tailwind`, `react`, `vue`, `nextjs`, …)
  are now skipped — they keyword-match hundreds of unrelated NVD entries. And
  every CVE-feed lead is **capped at Medium** because it is an unconfirmed
  keyword match (no version check); the true NVD rating stays in the title for
  triage. No more "Critical 9.8" for a CSS framework.
- **SPA/Flutter host harvesting tightened.** Recovered backend hosts are now
  validated as real FQDNs, so regex misfires (`a`) and dev refs
  (`localhost:3000`) are dropped; the denylist also filters documentation /
  library hosts (`react.dev`, `github.com`, …) that are not the app backend.
- **Flutter bundle discovery fixed ("harvesting 0 bundles").** `probe_spa_bundles`
  now honours `<base href>`, reads bundle references out of `index.html` and
  `flutter_bootstrap.js`, and guards against SPA catch-all 200s, so it locates
  `main.dart.js` wherever it actually lives instead of only at the site root.

## 5.5.0 — depth: authenticated mode, confirmed races, SPA/Flutter surface (2026)

Addressed the "needs deeper checks" gap: the tool mapped surface well but was
light on *confirmation*, blind without a session, and nearly blind against
client-rendered (Flutter/SPA) apps.

Added
- **Optional authenticated mode** — `--cookie`, `--header` (repeatable), and
  `--cookie-lowpriv`. The primary identity's headers ride on every request
  through the shared scope-gated client; `--cookie-lowpriv` supplies a second
  identity. Reverses the v4.6 "unauthenticated-only" limitation (opt-in; the
  Playwright `--auth-state` flag stays gone).
- **Two-identity access-control / IDOR verification** (section 16b) — replays
  discovered URLs with both identities and diffs; a low-priv `2xx` matching the
  privileged response is flagged **High** (real broken-access-control, not a
  "candidate"). Runs only when `--cookie-lowpriv` is given.
- **Confirmed race conditions** — with `--active`, the race module now fires a
  20x concurrent burst at candidate endpoints and reports a server-verified
  finding when responses diverge (status/length), instead of only keyword
  "hints".
- **SPA / Flutter endpoint harvesting** — the `--js` module now probes the
  well-known Flutter bundles (`main.dart.js`, `flutter_bootstrap.js`,
  `flutter_service_worker.js`, …) that a `<script src>` crawl misses, and uses a
  broader extractor to recover backend **API hosts and paths** buried in the
  compiled bundles. Emits the detected stack + recovered hosts as findings —
  the key fix for client-rendered targets like `*.fluttercee.com`.

Burp extension kept in sync
- New passive check harvests API hosts/paths from JS & `main.dart.js` bundles
  into **Show mined**, and raises an Info issue listing recovered Flutter
  backend hosts.

## 5.4.0 — Burp Suite companion extension + dead-feature cleanup (2026)

Added
- **`burp/bounty_recon_burp.py`** — a single-file Jython extension that brings
  the toolkit into Burp Suite across the three PortSwigger phases, with a
  working lightweight analogue for each capability and a loadout guide
  (`burp/README.md`) mapping every one to its official BApp:
  - *Recon & Mapping:* Logger++-lite traffic table, Param-Miner-lite param/header
    harvesting, JSON-beautifier message tab, Retire.js-lite vulnerable-JS check.
  - *Testing:* Autorize-lite access-control/IDOR replay, CSRF-token passive
    check, ActiveScan++-lite insertion-point checks (SSTI / reflection anomaly).
  - *Exploitation & Validation:* Collaborator-Everywhere-lite OOB injection +
    polling, Turbo-Intruder-lite concurrent/race sender, and a
    **Follow 302→200 & reveal exposed** action that walks the redirect chain
    and scans each body for keys/JWTs/private-keys/dir-listings/stack-traces.
  - Every raised issue now embeds a copy-paste **`curl -i` reproduce block**
    (shows the 302/200) and a full **background + remediation writeup**;
    long-form writeups per finding type live in `burp/WRITEUPS.md`.
  - Access-control replay is redirect-aware: a low-priv `3xx` reads as
    ENFORCED, a `200` as a bypass.

Removed
- **`--playwright`** — the flag, its unused `playwright` import, and the README
  install hint were dead weight: no code ever read `args.playwright` and no
  headless crawl was ever performed, so the option silently did nothing. Removed
  to stop advertising a feature that was not working. (The manual "crawl with a
  headless browser" step in `Checklist/` remains as guidance.)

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
