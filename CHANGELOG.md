# Changelog

## 5.10.0 — deeper discovery + injection: tools run at FULL capability (2026)

Addresses the "0 findings, but the scanner isn't digging deep enough" case on
SPA / auth-walled targets (e.g. a Next.js app behind Cloudflare that 307s everything
to `/login` and where gau/wayback return **zero** parameterised URLs). The scanner now
*manufactures* attack surface and exercises every installed tool at its deepest setting.

- **nuclei DAST / fuzzing engine (`-dast`) — the biggest missed capability.** New
  `run_nuclei_dast()` feeds the whole discovered URL list via `-l` and runs nuclei's
  active fuzzing templates (SQLi, XSS, SSTI, command-injection, SSRF, CRLF, LFI, …) over
  every parameter. The old flow only ran template-match mode on 3 base URLs and never
  fuzzed a single parameter.
- **Active parameter discovery with `arjun`.** New `run_arjun()` brute-forces HIDDEN
  parameter names on live endpoints, then synthesises `endpoint?found=param…` URLs into
  the injection surface — exactly what's needed when passive sources find nothing.
- **Deeper crawling.** `enrich_urls_with_tools()` now runs katana at full capability
  (`-jc -jsl -kf all -aff -d 3` — JS-file endpoint parsing, known-files, form filling),
  plus `gospider` and `hakrawler` when present, `paramspider`, and `uro` de-duplication.
  (Proven on the Next.js target: surfaces `/api/features`,
  `/api/settings/credentials/connect`, `/login?callbackUrl=…` where gau returned 0.)
- **Deeper sqlmap.** `--level 5 --risk 3` (was 2/2), tamper scripts
  (`space2comment,between,randomcase,charencode`), and — when no `?param` URL exists —
  `--crawl 2 --forms` so POST/form params still get tested.
- **New injection tools wired in** (run when installed): `commix` (OS command injection,
  active), `crlfuzz` (CRLF / header injection), `kxss` (reflected-metachar XSS leads).
- **Tool registry expanded** (`EXTERNAL_TOOLS`, 19→28): added `x8`, `uro`, `qsreplace`,
  `gospider`, `hakrawler`, `commix`, `crlfuzz`, `kxss` — so `--tools` and
  `--install-missing` know about them too.
- All new findings classify correctly under `--confirmed-only` (tool-proven → confirmed;
  kxss leads → shown only under plain `--verify`). 70/70 tests still pass.
- VERSION → 5.10.0.

## 5.9.11 — status-line fixes + merge main (2026)

- **Status line no longer bleeds/wraps.** The live spinner budgets the full visible
  width — frame + text + the `2 Crit 8 High …` severity tally — so the tally is never
  pushed past the terminal edge (that caused the `11 Medi 5 L` overflow). The message is
  truncated with `…`; the tally is dropped only when the terminal is too narrow for both.
- **AI triage shows its own label.** `run_ai_triage` now sets the `AI Triage` phase, so
  the status stops reading the stale `Verification — re-testing findings` while triaging.
- Added `ui._clear_status()` before printing AI-triage results and after the combined AI
  pass, so section headers/results don't render on top of a live status line.
- Merged `origin/main` (v5.4 "clean findings-only terminal UI", #19) into the branch and
  resolved `CHANGELOG.md` / `bounty_recon.py` in favour of this branch (the superset),
  clearing the PR's merge conflicts.
- VERSION → 5.9.11.

## 5.9.10 — EVERYTHING: one report only, AI over the combined result (2026)

The menu's EVERYTHING flow now behaves like a single scan that happens to cover
several hosts — you see one report and one analysis, nothing else.

- **Per-host output hidden** — each host is scanned quietly (stdout captured) and its
  raw JSON is written to a hidden `./reports/.scan_parts/` dir, never surfaced. The
  screen shows only `▶ [i/N] scanning <host>…` → `✓ <host> — N confirmed finding(s)`.
- **One AI pass over the COMBINED result** — AI triage + attack-plan + deep-analysis
  run once on the merged findings (not per host), so the final report carries a single
  stitched analysis. `combine_reports(ai=(provider, model))` drives it.
- **Only the final combined report is produced** in the output dir
  (`combined.md/.html/.json`); the per-host parts stay tucked away in `.scan_parts/`.
- VERSION → 5.9.10.

## 5.9.9 — quieter startup: one-line tool status + install hint (2026)

- The 20-line **External tool audit** no longer prints on every run. Startup now shows
  a single line — `🧰 Tools 20/20 ready`, or `🧰 Tools 18/20 ready — missing: … (run
  --install-missing)` when something is absent.
- The full per-tool list is shown only with an explicit **`--tools`** (removed the
  auto-expand from the `--redteam` / `--full` bundles).
- **`--install-missing`** now re-checks tools after installing, so the summary reflects
  the post-install state in the same run.
- `requirements.txt` documents that it installs the **Python libs only** — the CLI
  binaries (subfinder/dalfox/nuclei/…) are Go/standalone and are installed by
  `--install-missing` (go/pipx/brew/npm), not pip.
- VERSION → 5.9.9.

## 5.9.8 — actually RUN the real tools (dalfox/sqlmap/ghauri + gau/katana) (2026)

Until now the scanner used its own Python XSS/SQLi detectors (a subset) and only
*referenced* the tools in commands. It now **orchestrates the best-in-class tools at
full capability** and folds their output into the report — so a `dalfox scan` you'd run
by hand happens inside the pipeline.

- **dalfox (full capability)** — `run_dalfox()` runs `dalfox pipe` with `--mining-dom
  --deep-domxss --waf-evasion` and blind-XSS (`-b <OAST>`) when a listener is up, over
  the whole discovered parameter surface. JSON PoCs → findings; **verified (`type:V`)
  PoCs are confirmed**, reflected/grep are review leads.
- **sqlmap + ghauri** — run on parameterised URLs under `--active`; a confirmed
  injection → Critical `sqli` finding (with DBMS when sqlmap reports it).
- **Discovery enrichment** — `enrich_urls_with_tools()` runs **gau / waybackurls /
  katana** when installed to widen the URL set fed to injection/dalfox (not just the
  built-in CDX fetch).
- All of the above run in the Deep Active Injection phase (auto-on under `--redteam`),
  each only if the tool is on PATH; the native detectors remain as fallback.
- Report/README updated to describe orchestration (the stale `_MANUAL.md` and
  "import-only" wording removed).
- VERSION → 5.9.8.

## 5.9.7 — menu simplified: EVERYTHING auto-combines + auto-AI (2026)

Trimmed the menu per feedback: **EVERYTHING** already is the full run, so the separate
"Full" preset and the manual "Combine reports" entry are gone, and EVERYTHING no longer
asks about AI or merging — it just does both.

- Menu presets now: **1 Passive · 2 Safe · 3 Aggressive · 4 🔥 EVERYTHING**, then
  **5 Custom · 6 Tools audit · 0 Quit**. Default selection is EVERYTHING.
- **EVERYTHING** (`4`): asks only for the target host(s) and output dir (+ one
  scope-restrict confirm). It then auto-enables local-Ollama AI when present and, for
  any number of hosts, **always produces ONE combined, AI-stitched report** — the merge
  is automatic, filtered to exactly this run's outputs (deterministic `--out` stems),
  so stale files in the dir are never pulled in.
- `combine_reports(..., only=[...])` gained a stem allow-list for that scoped merge.
- The `--combine DIR` CLI flag stays for manual/standalone merges.
- VERSION → 5.9.7.

## 5.9.6 — interactive menu (run with no args) + polished TUI (2026)

Run `python3 bounty_recon.py` with **no arguments** (or `--menu` / `-i`) and you get a
guided, good-looking menu instead of an error — presets at the top, **EVERYTHING** at
the bottom, and a custom module picker.

- **Interactive menu** (`interactive_menu`) rendered with `rich` (clean fallback when
  rich is absent): a bordered banner panel + a numbered preset table.
  - **1 Passive · 2 Safe · 3 Aggressive · 4 Full** — the scan profiles.
  - **5 🔥 EVERYTHING** — `--redteam --confirmed-only --html --json` + local-Ollama AI,
    optionally host-restricted. Enter **comma-separated hosts** and it scans each, then
    auto-`--combine`s them into ONE report.
  - **6 Custom…** — toggle individual modules by number (+ optional `--active`).
  - **7 Combine reports** — merge a directory of JSON into one report.
  - **8 Tools audit** — check installed external tools.
- Shared prompts (output dir, AI on/off with auto-detected Ollama model, HTML,
  confirmed-only, host-restrict) build the exact CLI flags under the hood — the menu is
  a front-end to the same engine, nothing bypasses it.
- Auto-launches only on a TTY with no args; non-interactive/CI use is unchanged.
- VERSION → 5.9.6.

## 5.9.5 — one combined report, OOB command-injection battery, redteam goes active (2026)

Makes a `--redteam` run produce **one clean, confirmed-only report across every host**,
runs the old manual playbook automatically, and adds a full command-injection bypass
battery that proves RCE out-of-band (zero-FP).

- **`--combine DIR`** — merge every `*.json` report in a directory into ONE combined
  `.md/.html/.json`: per-host findings are tagged `[host]` and de-duplicated, recon
  lists unioned, per-host AI analyses concatenated. Run the per-host scans with
  `--confirmed-only`, then `--combine ./reports` → a single zero-FP report.
- **OOB command-injection battery** — `deep_cmdi_param` now fires ~29 bypass variants
  per parameter (separators, `$IFS`/tab, brace-expansion, backticks, `$()`, newline,
  quote-break, DNS-only `nslookup`/`host`, Windows `powershell`), each carrying a
  unique OAST token. A callback to our interactsh listener = **CONFIRMED RCE**; no
  callback = dropped. New reference: [`Payloads/command_injection.txt`](./Payloads/command_injection.txt).
- **Generic OOB confirmation** — any finding with an `oob_token` (SSRF / RCE / XXE) is
  confirmed uniformly by a real callback; blind-only with no callback is rejected.
- **`--redteam` now enables `--active`** — time-based + the OOB cmdi battery actually
  fire (that's the point of a red-team run). Still never sends blind writes.
- **No more separate `_MANUAL.md`** — its techniques (IDOR/BOLA, broken-auth, 401/403
  bypass, SSRF, SSTI, SQLi, cmdi) now run automatically; only the genuinely
  credential-dependent checks (cross-account IDOR, mass-assignment writes, MFA/rate-limit)
  are appended to the single report as a short by-hand section.
- VERSION → 5.9.5.

## 5.9.4 — API "test-by-hand" list is now auto-tested (safe) + n8n probe (2026)

Turns the **"Manual attack surface — test these by hand"** block into automated,
**read-only** checks, grounded in current API-hacking writeups (OWASP API Top-10,
PortSwigger, HackTricks 401/403 bypasses, Unit42 BOLA automation). The hard safety
rule is unchanged: the scanner **never fires a blind PUT/POST/PATCH/DELETE** — writes
(mass-assignment) stay manual with a ready curl.

- **New `api_deep_probe()`** (runs inside `--api-exploit`, auto-on under `--redteam`):
  - **Broken auth** — replays each 401/403 endpoint with a *forged* bearer token; a
    200 + sensitive JSON ⇒ **CONFIRMED** (`category=broken-auth`), token not verified.
  - **401/403 authorization bypass** — ~22 read-only variants per blocked endpoint:
    path normalisation (trailing/double slash, `/..;/`, `%2e`, path params, case,
    `.json`) and trust headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For/Host`,
    `X-Custom-IP-Authorization`, …). A variant that returns sensitive data ⇒ **CONFIRMED**
    (`category=authz-bypass`).
  - **BOLA / object enumeration** — on id-bearing endpoints, GETs neighbouring numeric
    IDs (bounded ±3); distinct valid objects ⇒ **IDOR CONFIRMED**. UUID-keyed objects
    are flagged as a manual 2-account check.
  - **Mass-assignment lead** — privileged fields (`role`, `is_admin`, `balance`, …) on a
    writable object ⇒ **manual** lead with a safe PATCH template (never executed).
- **New `n8n_probe()`** — fingerprints n8n, reads historically pre-auth `/rest/*`
  endpoints (`/rest/settings`, `/metrics`, …), and maps the live `versionCli` to
  published advisories (CVE-2026-21858 / -65014 / -54307 / -56348) as verify-first leads.
- All new checks are **GET/HEAD/OPTIONS only**. Under `--confirmed-only` only the
  machine-confirmed ones survive (broken-auth, authz-bypass, unauth BOLA, settings-leak);
  manual leads (mass-assignment, UUID-IDOR, version→CVE) show without the flag.
- New finding categories mapped to MITRE/OWASP/WSTG; `--api-exploit` help updated.
- VERSION → 5.9.4.

## 5.9.3 — TOOLS.md: full merge of four community awesome-lists (2026)

Pulled **everything** from the most-referenced community tool collections into the
catalog so `TOOLS.md` is now a single breadth reference, with `bounty_recon.py`
positioned as the pipeline that chains a useful slice of it.

- **New `TOOLS.md` appendix — "Full merge from the community awesome-lists"**: 275+
  additional tools, de-duplicated against the curated phases (0–21) and re-grouped
  by phase (recon → exploitation → misc), each with a one-line description.
- **Sources merged:**
  - `vavkamil/awesome-bugbounty-tools`
  - `0xKayala/BugBountyTools`
  - `nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters` (`assets/tools.md`)
  - `0xmaximus/Galaxy-Bugbounty-Checklist` (checklist/payload repo — noted as a
    reference alongside `Checklist/` and `Payloads/`; no standalone tool list)
- Old/renamed paths of tools already listed (e.g. `dxa4481/trufflehog`,
  `zricethezav/gitleaks`, `owasp/amass`) and already-covered proxies (Burp, Caido,
  ZAP, Nmap) were suppressed so the merge adds net-new entries only.
- `bounty_recon.py` is called out at the top of the appendix as "our own tool in
  this stack"; catalog total updated to **475+** across `README.md` / `ARSENAL.md`.
- Docs-only; VERSION → 5.9.3.

## 5.9.2 — API endpoint auto-exploit + 2-account IDOR auto-diff (2026)

Automates the access-control work the scanner used to leave as a "test these by
hand" list — **safely**: GET/OPTIONS only, confirm-first, and it **never fires a
blind PUT/POST/DELETE** at a live endpoint (that could destroy real data).

- **`--api-exploit`** (auto-on under `--redteam`) — for every discovered `/api/`
  endpoint:
  - **Missing authorization** — GET with *no* credentials; if it returns a 200
    JSON body containing sensitive keys (email/token/credential/PII/…) and isn't a
    login wall, it's reported **High, ✓ CONFIRMED** (`category=missing-authz`).
  - **Advertised write methods** — `OPTIONS` Allow header exposing PUT/DELETE/PATCH
    is a **Low review lead** (`category=api-surface`). The scanner does **not**
    execute the write — it tells you to test it with your own account.
- **`--auth-a` / `--auth-b`** — supply two accounts' auth headers (e.g.
  `--auth-a 'Cookie: session=…'`) to enable a **GET-only, Autorize-style IDOR/BOLA
  auto-diff**: fetches each endpoint unauthenticated, as A, and as B, and flags
  (a) data served without authentication (CONFIRMED) and (b) a user-scoped endpoint
  returning the **same** private body to A and B (`category=idor`, review — confirm
  it's A's data reaching B). Mass-assignment stays manual (it needs writes).
- **Bug fix:** relative API endpoints (e.g. `/api/features?x=1`) were being turned
  into the bogus host `https://api/features` for SSRF/injection probes — now
  resolved against the real target origin.
- VERSION → 5.9.2.

## 5.9.1 — CVE-feed leads are now auto-tested with nuclei (2026)

Addressed the complaint that a `--cve-feed` run prints a wall of **unverified**
"possible match for tech X" CVEs (e.g. 14 `tailwind`/`cloudflare` NVD keyword
matches) that all end up as noise — the operator still had to prove each by hand.

- **Auto-confirmation.** During verification, every `cve-feed` lead's CVE id is
  now collected and **actually run against the live target with its own nuclei
  template** (`confirm_cves_with_nuclei` → one batched `nuclei -id CVE-…,CVE-…`).
  - Template **fires** → the finding is **✓ CONFIRMED** (`method=nuclei`) — a real,
    reportable hit.
  - Template **doesn't fire / doesn't exist** → **dropped as noise**
    (`method=nuclei-miss`) — "not present / not this version", so it never
    pollutes a `--confirmed-only` report.
  - nuclei absent → falls back to the old `speculative` label (unchanged).
- Net effect: with **`--confirmed-only`** you now see *only* CVEs the scanner
  proved are live on the target — a lead that does nothing is tested and removed,
  not shown. No scanner module emits new traffic beyond the targeted nuclei re-test.
- VERSION → 5.9.1.

## 5.9.0 — payload library + writeups expansion (2026)

Big additive expansion of the *reference* side of the repo (no scanner behavior
changes). Everything stays authorized-use-only, OOB-confirm-first, and public
community knowledge — grounded in PortSwigger Research, OWASP, HackTricks,
PayloadsAllTheThings and disclosed reports.

- **`Payloads/` grew from 7 to 27 vuln classes.** New dedicated, copy-paste payload
  files with detection → exploitation → confirmation discipline:
  - Injection: `nosqli`, `ldap_injection`, `xpath_injection`, `ssi_esi`, `crlf`, `email_injection`
  - Request/parse: `xxe` (consolidated), `request_smuggling`, `host_header`, `web_cache`, `file_upload`, `deserialization`
  - Access/auth: `idor_bola`, `mass_assignment`, `jwt`, `oauth_saml`, `csrf`, `cors`, `race_conditions`
  - Client-side: `prototype_pollution`, `clickjacking`
  - API/modern: `api_testing`, `graphql`, `websocket`, `open_redirect`
  - Modern surface & supply chain (2023-2026): `llm_ai` (prompt injection /
    agent-tool abuse / AI-output XSS), `client_side` (DOM XSS sinks / postMessage /
    DOM clobbering / CSS injection / CSPT), `business_logic`, `subdomain_takeover`,
    `dependency_confusion`. Existing `xss`/`sqli` also gained 2020-2026 sections
    (mXSS, markdown sinks; JSON-SQLi, OOB exfil, stacked-query RCE).
  - New **`Payloads/INDEX.md`** maps every file by class + impact. (37 payload files total.)
- **New `writeups/` library** — the *why* behind the payloads:
  - `technique-radar-2015-2026.md` — year-by-year history of the community's #1
    web hacking technique, the dominant theme each year, the landmark CVEs, and the
    hunt-today takeaway (verified against PortSwigger's Top 10 archive).
  - Per-class deep dives: `recon-playbook`, `xss`, `ssrf`, `sqli`, `access-control`,
    `auth-jwt-oauth-saml`, `request-smuggling-desync`, `deserialization-rce`, `api-graphql`.
- README structure + index updated to reference the new library.



- **`--confirmed-only`** — zero-FP send-to-team view: reports ONLY findings the
  scanner machine-confirmed (SSRF with an OOB callback to our listener, a 403/ACL
  bypass that actually serves protected content, a live secret, …). Nothing is
  left as "needs manual proof"; no result means no result.
- **403/ACL bypass confirmation now compares to the site root** — a flip that
  returns 200 but whose body matches the homepage is dropped as an SPA/edge
  catch-all (kills the Next.js "everything is 200" false positive); only content
  genuinely distinct from the root is **confirmed** as a real bypass.
- `--verified-only` still exists for the looser confirmed + needs-review view.

## 5.7.1 — working manual playbook + useful empty-result screen (2026)

- **Manual playbook commands now actually run when pasted.** Section 0 gained a
  one-time setup block (`export PATH=$PATH:$HOME/go/bin` so go tools resolve, and
  an auto-download of the SecLists `common.txt` wordlist that `ffuf`/`feroxbuster`
  need). Fixed the `amass` one-liner (`amass enum … -o` is invalid on v5 — now
  `amass enum -passive -d … | tee`).
- **"NO FINDINGS" is no longer a dead end.** When a `--verified-only` run confirms
  nothing, it explains why (nothing passed active verification — no FPs for the
  team), points to `--verify` to see the dropped candidates, and **lists the
  discovered `/api/*` endpoints as the manual attack surface** (IDOR/BOLA/broken
  auth — the real bugs that need valid creds), pointing at the `_MANUAL.md` playbook.

## 5.7.0 — the scanner confirms the leads itself (SSRF OOB + 403-bypass) (2026)

So the output is proven findings you can send, not "needs manual proof".

- **Blind SSRF auto-confirmation.** New managed interactsh listener (`OOBListener`):
  the scanner owns the OAST domain, injects tokenised callbacks
  (`token.<oast-domain>` so DNS *and* HTTP interactions correlate), then polls the
  interaction log at verification time. A callback for a finding's token →
  **✓ CONFIRMED**; no callback to our own listener → **noise** (not exploitable).
  Enabled by `--oob-confirm`, and automatically under `--redteam` when
  `interactsh-client` is installed — you no longer run interactsh separately or
  pass `--ssrf-callback`.
- **403/ACL-bypass auto-confirmation.** A `403→3xx` "bypass candidate" is now
  *followed*: if it lands back on 401/403/404 or a login page it is dropped as
  **noise** (just Cloudflare/edge path normalisation — the usual false positive);
  only a flip that actually reaches real 200 content is kept to review/confirm.
- Result: on a Cloudflare-fronted target the `..git/`, `.env.bak%2f`, … 403→307
  noise now disappears instead of filling the report.

## 5.6.1 — verification is now 3-tier (don't drop real leads) (2026)

Fixed `--verified-only` nuking everything on a live target: an OOB SSRF and
403/ACL-bypass candidates were marked unverified and hidden, leaving "NO
FINDINGS" even though they're exactly what you report after a manual/OAST check.

- Verification now returns three states instead of pass/fail:
  **✓ CONFIRMED** (machine-proved — report now), **⚠ NEEDS REVIEW** (a genuine
  lead to confirm by hand / on your OAST listener, then report), and
  **✗ noise** (info / hardening / speculative — e.g. missing-header findings,
  private buckets, tech-name-only CVE-feed matches).
- `--verified-only` now keeps **confirmed + needs-review** and drops only the
  noise. OOB SSRF → "check your listener"; access-bypass/CVE-fingerprint →
  needs-review; `cve-feed` speculative matches → noise.
- Run summary now reads `N confirmed, N to review, N noise`.

## 5.6.0 — auto-install tools + active finding verification (2026)

Two capabilities: the tool can set itself up, and it can prove a finding is real
before you ever see it. *Untested = unused.*

Added / changed
- **`--install-missing`** — auto-installs any external CLI the audit reports
  missing, using each tool's recorded `go install` / `pipx` / `brew` / `npm`
  command (falls back `pipx`→`pip --user`; fetches `gf` pattern files). Skips a
  tool whose package manager isn't present and tells you.
- **PATH auto-fix (always on)** — Go's bin dir (`$GOPATH/bin` or `~/go/bin`) is
  prepended to the process PATH at startup, so tools installed there are found
  immediately. Fixes the recurring "tool shows missing but is installed".
- **`--verify`** — after detection, every finding is actively re-tested and
  tagged **✓ VERIFIED** / **○ unverified** with the method + reason:
  - exposed/grabbed resources (`.git`, `.env`, actuator, secrets, CVE pages) are
    **re-fetched and content-proved** — a login redirect, 401/403, soft-404 or
    placeholder value marks it unverified, not reportable;
  - self-confirming injection detectors (SQLi/LFI/SSRF/LDAP/XPath/CRLF/…) carry
    their detection-time confirmation through;
  - everything else defers to the exploitation verdict.
- **`--verified-only`** — report ONLY what verification confirmed (implies
  `--verify`); hidden count is shown. The verdict is also written to the JSON/MD/
  HTML reports.
- `--redteam` now turns on `--verify` automatically.

## 5.5.0 — LDAP + XPath injection, faster subdomain enum (2026)

Closed the two injection-class gaps surfaced by cross-checking the scanner
against xalgord's *Massive Web-App Pentest Notes* methodology, and fixed a
real-world subdomain-enum stall.

Added / changed
- **LDAP injection (`deep_ldap_param`)** — error-based: an unescaped LDAP filter
  metacharacter raises a JNDI/LDAP error that a benign value does not. Low-FP,
  self-confirming. Runs under `--deep`.
- **XPath / XML injection (`deep_xpath_param`)** — error-based with the same
  balance-to-confirm logic as the SQLi error path. Runs under `--deep`.
- **Subdomain enumeration is now concurrent** — all passive sources run in
  parallel threads (each isolated with its own timeout + a global safety net),
  so a slow/hanging crt.sh can no longer stall the whole phase. `subfinder` and
  `amass` (passive) are now actually used when present on PATH.
- **`Checklist/learning_methodology.md`** — a credited 13-phase methodology +
  injection/OWASP coverage matrix distilled from the xalgord notes.

## 5.4.0 — clean findings-only terminal UI (dalfox/xssrush style) (2026)

Made the tool *look* like a tool you'd share. The terminal no longer dumps a
30-step wall of progress text; by default it shows only what matters.

Added / changed
- **Findings-only output by default.** A new output controller (`_UI`) suppresses
  all per-phase/per-host progress chatter and instead draws a single **live
  spinner status line** (on stderr) with the current phase and a running
  severity tally. **Findings stream to stdout live** as they are discovered,
  dalfox/xssrush-style, via a `LiveFindings` list that hooks every append/extend —
  no module code had to change.
- **ASCII banner** (`print_banner`) with version, target, profile, enabled
  modules, and the authorised-targets warning.
- **`-v` / `--verbose`** restores the full step-by-step log (every phase, every
  host) for debugging, exactly like previous versions.
- **Clean piping.** Status line is on stderr and auto-hides when stderr is not a
  TTY, so `| tee` / `> file` capture only the findings. Findings are de-duplicated
  in the live stream.
- The end-of-run **detailed report view** (severity-sorted, with `↳ verify:` and
  `🗺` framework lines), the severity chart, the summary and the report paths are
  always shown regardless of quiet/verbose. Colour-coded severity throughout.

No scanning logic changed — this release is purely presentation.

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
