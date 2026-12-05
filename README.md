# 🕵️ Bug Bounty Toolkit

**One script: Recon · Scanning · AI-Assisted Triage · Reporting — plus a payload/checklist library.**

> ## ⚠️ AUTHORIZED USE ONLY — READ FIRST
>
> **Use this tool ONLY against:**
> - targets explicitly listed in a bug bounty program's **scope list**, or
> - a **home lab / machine you own**, or
> - a system for which you hold **written permission** to test.
>
> **Do NOT use it on anything else.** It sends active injection and bypass
> traffic (SQLi, LFI, command-injection, SSRF, 403-bypass probes). Running it
> against systems you are not authorized to test is **illegal** and can get you
> banned, sued, or prosecuted. If you are unsure whether a target is in scope,
> **assume it is not** and do not scan it. Keep intrusive probes off with
> `--profile passive`; `--deep`/`--active`/`--redteam` are for in-scope targets only.
>
> You are solely responsible for how you use this software.

---

## Quick Start

```bash
# Install
pip install -r requirements.txt
# (optional) browser crawl:  playwright install chromium

# 🆕 Interactive menu — just run it with no arguments (presets + "EVERYTHING")
python3 bounty_recon.py            # or: python3 bounty_recon.py --menu

# Read-only recon (safe default)
python3 bounty_recon.py -t target.com --profile passive --out-dir ./reports

# Safe non-destructive probes (headers, CORS, cache, open-redirect, nuclei)
python3 bounty_recon.py -t target.com --profile safe --html --out-dir ./reports

# Everything, including active injection + OOB probes (authorised targets only)
python3 bounty_recon.py -t target.com --profile aggressive \
    --ssrf-callback https://your.interactsh.com --html --json

# Pick individual modules
python3 bounty_recon.py -t target.com --js --graphql --waf --cache-poison --lib-versions

# AI triage + attack plan on the findings (auto-detects Ollama/Groq/Anthropic)
python3 bounty_recon.py -t target.com --profile safe --ai-triage --ai-plan
```

Everything is now **one file** — `bounty_recon.py`. The old `claude_hunter.py`
and `artemis_triage.py` have been merged into it (`--ai-triage` / `--ai-plan`).

### Auto-install tools + verify findings (v5.6)

**Set itself up** — install any missing external CLI, then scan:
```bash
python3 bounty_recon.py -t target.com --tools --install-missing --redteam
```
It uses each tool's own `go install` / `pipx` / `brew` / `npm` command, fetches
`gf` patterns, and (always) adds `~/go/bin` to PATH so Go tools are found even if
you never exported it.

**Only report what's real** — `--verify` re-tests every finding and sorts it into
three tiers; `--verified-only` keeps the reportable ones and drops the noise:

| Tier | Meaning | Kept by `--verified-only`? |
|------|---------|----------------------------|
| **✓ CONFIRMED** | machine-proved (live `.git`/`.env`/secret, confirmed injection) | yes |
| **⚠ NEEDS REVIEW** | genuine lead — confirm by hand / on your OAST listener, then report (OOB SSRF, 403/ACL bypass, CVE fingerprint) | yes |
| **✗ noise** | info / hardening / speculative (missing headers, private buckets, tech-name-only CVE matches) | no |

**Send-to-team mode — `--confirmed-only`:** report *only* what the scanner
machine-confirmed (zero false positives, nothing left to prove by hand). No
result means no result.
```bash
# --redteam owns its own interactsh listener — no separate interactsh-client,
# no --ssrf-callback needed. It auto-confirms blind SSRF and drops 403-bypass FPs.
python3 bounty_recon.py -t target.com --redteam --active --confirmed-only --out-dir ./reports
# looser view (confirmed + genuine leads to review):  use --verified-only instead
```
How confirmation actually works:
- **Exposed/grabbed resources** (`.git`, `.env`, actuator, leaked secrets) are
  **re-fetched and content-proved** — a login redirect, 401/403, soft-404 or
  placeholder value drops them to noise.
- **Blind SSRF** (`--oob-confirm`, auto under `--redteam`) — the scanner runs a
  managed `interactsh` listener, fires tokenised callbacks, then checks its own
  log: a hit → **✓ CONFIRMED**, no hit → noise.
- **403/ACL bypass** — the `403→3xx` candidate is *followed*; if it lands on
  another 403/404/login it's dropped as noise (edge path-normalisation FP), only
  a real 200 with content is kept.

The verdict lands in the terminal *and* the JSON/MD/HTML reports. `--redteam`
enables `--verify` for you.

### Clean, findings-only output (v5.4)

By default the terminal stays quiet and reads like `dalfox` / `xssrush`: a banner,
a single live spinner status line showing the current phase + a running
severity tally, and **only the findings** streaming in as they are discovered —
no 30-step wall of progress text.

```
    ____                  __        ____
   / __ )____  __  ______  / /___  __ / __ \___  _________  ____
  / __  / __ \/ / / / __ \/ __/ / / // /_/ / _ \/ ___/ __ \/ __ \
 / /_/ / /_/ / /_/ / / / / /_/ /_/ // _, _/  __/ /__/ /_/ / / / /
/_____/\____/\__,_/_/ /_/\__/\__, //_/ |_|\___/\___/\____/_/ /_/
                            /____/
  v5.4.0   recon · scan · AI-triage — for authorised targets only

  🔴 Critical  SQL injection (error-based)        https://t.com/item?id=1
  🟠 High      CORS reflects arbitrary origin      https://api.t.com/
  🟡 Medium    Missing security headers (9)        https://t.com
```

- The spinner / status line goes to **stderr**; findings go to **stdout**, so
  `... | tee hits.txt` or piping stays clean (status auto-hides when not a TTY).
- Add **`-v` / `--verbose`** to see the full step-by-step log (every phase, every
  host) like previous versions.
- The end-of-run **detailed report view** (sorted by severity, with the `↳ verify:`
  and `🗺` framework lines) always prints, followed by the severity chart and the
  written report paths.

`--html` now writes an **interactive dashboard** (v4.1): severity donut, stat tiles,
live text/severity filtering, collapsible findings with copy-to-clipboard, and
foldable recon sections (subdomains, live hosts, tech, params, WAF, AI plan). It's
a single self-contained file — open it anywhere, no server, no external assets.

**v4.2 — fewer false positives + inline verification.** The CVE fingerprinter now
rejects catch-all 404/error pages, SPA indexes, path-echo matches, and substring
bleed (e.g. `nable` in `enable`), so it only flags a *live product page*. SSTI
uses a randomized differential (random `a*b` + baseline + reflected-literal check)
instead of a fixed `{{7*7}}`→`49`. And every actionable finding now prints its
**copy-paste verification commands** (`↳ verify:` lines) right in the terminal —
what to run and how, per class (SSRF, XSS, IDOR, SSTI, CORS, CSP, …).

**v4.3 — framework mapping.** Every finding is now tagged to **MITRE ATT&CK**,
**OWASP Top 10 (2021)** and **OWASP WSTG** (the `🗺` line in the terminal, chips in
the HTML report, a `**Framework:**` line in Markdown) — reports that speak the
language triagers trust. See [`METHODOLOGY.md`](./METHODOLOGY.md). *(Mapping inspired
by [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon), Apache-2.0.)*

**v4.4 — tests, SARIF, deeper JWT, more secrets.** A **pytest suite** now covers
the pure logic (JWT audit, secret library, SARIF, cookies, entropy, dedup,
severity order) — run `pip install -r requirements-dev.txt && pytest -q`.
`--sarif` writes a **SARIF 2.1.0** report for CI / code-scanning. The JWT audit
gained **alg-confusion (RS/ES→HS), `kid` injection and `jku`/`x5u` key-injection**
detection. The secret library added **20+ distinctive 2020-2026 token formats**
(GitLab/npm/fine-grained-GitHub PATs, Telegram, Discord, DigitalOcean, Vault,
Square, PyPI, Postman, `sk-ant-`, private-key blocks…). Modern 2020-2026
technique recipes (request smuggling/H2 desync, web cache deception, OAuth/SAML,
client-side gadgets) were added to [`ARSENAL.md`](./ARSENAL.md) as verified
recipes — deliberately **not** FP-prone auto-probes.

**v4.6 — unauthenticated-only (login replay removed).** This tool is
**no-login by design**: it never sends a cookie, session or auth header — every
module is pure unauthenticated black-box discovery. (The `--cookie` /
`--auth-state` / `--header` login flags briefly added in v4.5 were removed.)
Two unauthenticated checks, generalised from an authorised engagement, remain:
- **`--access-bypass`** — on endpoints that answer 401/403, retry with
  path-normalisation (`/%2e/`, `..;/`, `//`) **and** trusted-proxy header spoofs
  (`X-Forwarded-For`, `X-Original-URL`, …); report a High if a variant returns
  200 (confirm by hand). No credentials needed — it tests whether the edge/origin
  ACL can be tricked.
- **`--tls-downgrade`** — flags https endpoints that 3xx-redirect to cleartext
  `http://`. Both are in the `safe`/`full` profiles.

**v4.7 — reflected-XSS surface + richer SSRF.** Attack-surface techniques drawn
from [XSSRush](https://github.com/N45HT/XSSRush) and
[SSRFmap](https://github.com/swisskyrepo/SSRFmap), re-implemented to fit the
unauthenticated, no-browser design:
- **`--xss`** — reflects a unique canary plus a special-character matrix
  (`<>"'`` ` ``(){};=/`) through query params, then reports which **breakout
  chars survive unescaped** and classifies the context (`html-tag` / `attribute`
  / `javascript`). HTTP-only, so it's an XSS **lead to confirm in a browser** —
  it never claims execution (no false "alert fired"). In the `safe`/`full` profiles.
- **Richer SSRF** — the cloud-metadata target set grew (Alibaba `100.100.100.200`,
  Oracle OCI, Packet) and a `SSRF_BYPASS_PAYLOADS` list (decimal/hex/IPv6
  loopback, `gopher://`/`dict://`/`file://`) now feeds the manual SSRF recipe.
  32 tests, green.

---

## Repository Structure

```
bugbounty/
├── bounty_recon.py          ← the whole tool (recon + scan + AI triage + report)
├── ARSENAL.md               ← payloads, oneliners, WAF bypass, technique radar, submission rules
├── TOOLS.md                 ← 475+ tool catalog (curated phases + full awesome-list merge)
├── METHODOLOGY.md           ← MITRE ATT&CK / OWASP Top-10 / WSTG framework mapping
├── requirements.txt
├── Payloads/                ← payload library (37 files — see Payloads/INDEX.md)
│   ├── INDEX.md             ← full map of payload files by vuln class
│   ├── injection:   sqli · nosqli · cmd_injection · ssti · ldap_injection
│   │                xpath_injection · ssi_esi · crlf · email_injection
│   ├── client-side: xss · client_side · prototype_pollution · clickjacking
│   ├── request/parse: ssrf · xxe · request_smuggling · host_header
│   │                  web_cache · lfi · file_upload · deserialization
│   ├── access/auth: idor_bola · mass_assignment · jwt · oauth_saml · csrf · cors · race_conditions
│   ├── api/modern:  api_testing · graphql · websocket · open_redirect
│   ├── 2023-26:     llm_ai · business_logic · subdomain_takeover · dependency_confusion
│   └── evasion:     waf_bypass
├── writeups/                ← NEW: history + per-class deep dives
│   ├── README.md                       ← index
│   ├── technique-radar-2015-2026.md    ← year-by-year #1 techniques, themes, CVEs
│   ├── recon-playbook.md   xss-deep-dive.md   ssrf-deep-dive.md
│   ├── sqli-deep-dive.md   access-control.md  auth-jwt-oauth-saml.md
│   ├── request-smuggling-desync.md  deserialization-rce.md  api-graphql.md
├── xxe/
│   ├── basic.xml  svg_xxe.svg  docx_xxe.py
├── Checklist/
│   ├── 2026_methodology.md  modern_surface.md
├── exploit_chains/
│   ├── xss_to_ato.md  ssrf_to_rce.md
└── report_templates/
    └── report.md
```

---

## Scan Profiles

| Profile | What runs | Traffic |
|---------|-----------|---------|
| `passive` | subdomains, DNS, live hosts, tech, endpoint sweep, headers, TLS, CORS, exposures, JS secrets, wayback, params, CVE fingerprint, lib-versions | read-only |
| `safe` | passive **+** open-redirect, IDOR, LFI/XXE surface, race hints, cache-poison, nuclei | non-destructive probes |
| `aggressive` | **all** modules + SSTI/prototype-pollution injection + active SSRF OOB (implies `--active`) | intrusive |

Individual `--<module>` flags still work and can be combined with any profile.

---

## Key Flags

| Flag | Purpose |
|------|---------|
| `--profile passive\|safe\|aggressive` | module bundle + safety posture |
| `--active` | allow intrusive out-of-band probes |
| `--threads N` / `--rate R` / `--retries N` / `--timeout S` | concurrency, global req/s cap, retry/backoff |
| `--ssrf-callback URL` | OOB listener for active SSRF (needs `--active`) |
| `--ai-triage` / `--ai-plan` | 3-phase AI triage / attack plan over findings |
| `--ai-analyze` | AI deep-analysis of the WHOLE scan: coverage gaps the scanner missed, deeper manual leads, chains, final analyst report |
| `--ai-provider auto\|ollama\|groq\|anthropic` / `--ai-model` / `--ai-min-sev` | AI backend + scope |
| `--html` / `--json` / `--sarif` | extra report formats (Markdown always written; SARIF 2.1.0 for CI) |
| `--access-bypass` / `--tls-downgrade` | unauthenticated: 401/403 bypass — path-norm (~37 variants) + header spoof/combos + **HTTP method tampering**, **status-change aware** (flags the `403→302/405/500` tell, not just 200); https→http downgrade |
| `--xss` | reflected-XSS surface: canary + metachar reflection matrix, context-classified. Under `--deep`, also runs **dalfox** at full capability (WAF-evasion + DOM mining + deep-DOM XSS + blind-XSS to OAST) when installed |
| `--manual` | append the short credential-only by-hand section to the single report (cross-account IDOR, mass-assignment writes, MFA/rate-limit). The old separate `*_MANUAL.md` is gone — its techniques now run automatically |
| `--tools` | audit 20 offensive CLIs (subfinder/httpx/katana/gau/gf/ffuf/dalfox/sqlmap/ghauri/nuclei/dnsx/naabu/arjun/interactsh/…) + target-wired install hints & one-liners |
| `--redteam` | bundle: `--full` + `--active` + `--deep` + `--content` + `--all-hosts` + `--api-exploit` + `--verify` + `--oob-confirm` + all bypass modules. Runs dalfox/sqlmap/ghauri + the OOB command-injection battery; never fires blind writes |
| `--api-exploit` | auto-test discovered `/api/` endpoints: **missing authorization** (GET returns sensitive data with no token → CONFIRMED) + advertised write methods via `OPTIONS` (review). **GET/OPTIONS only — never fires blind PUT/POST/DELETE.** Auto-on under `--redteam` |
| `--auth-a` / `--auth-b` | two accounts' auth headers (e.g. `--auth-a 'Cookie: session=…'`) → GET-only Autorize-style **IDOR/BOLA cross-user auto-diff** on API endpoints |
| `--content` | brute-force hidden folders/files per host (~250-path list) + scan readable files for secrets (exposed-credential = High) |
| `--max-hosts N` / `--all-hosts` | run the per-host modules against N live subdomains (default 25) / every live subdomain |
| `--deep` | **deep active injection across ALL discovered params**: SQLi (error/boolean/time), command-injection (OOB bypass battery), NoSQLi, LFI, open-redirect, SSRF, XSS, SSTI. **Also orchestrates the real external scanners** — dalfox (full), and under `--active` sqlmap + ghauri — parsing their output into findings. Time/cmdi/OOB probes require `--active` |
| `--oob HOST` | OOB callback host (interactsh/Collaborator) for blind SSRF/command-injection (defaults to `--ssrf-callback`) |
| `--cve-feed` | query the **live NVD CVE feed** for each detected technology (fresh CVE leads) |
| `--update-templates` | run `nuclei -update-templates` first (grab the newest CVE templates) |
| `--full` | enable every module (read-only + active) |

Run `python3 bounty_recon.py --help` for the complete list.

---

## Module Reference (highlights)

Subdomain enum (crt.sh/HackerTarget/AlienVault/Anubis/RapidDNS/SecurityTrails) ·
DNS + dangling-CNAME takeover (22 services) · live-host + tech fingerprint ·
80+ sensitive-path sweep with soft-404 filter · security headers + CSP analysis ·
TLS (expiry, TLS 1.0/1.1, weak ciphers) · **CORS bypass matrix** · exposures
(.git, source maps, JWKS) · GraphQL audit · WAF fingerprint · SSRF · open redirect ·
SSTI · prototype pollution · race hints · IDOR · LFI/XXE surface · **cache poisoning** ·
**outdated-JS-lib (retire.js-lite)** · entropy-gated JS secret scan · JWT audit ·
Wayback + param mining · IDN homoglyph · CVE fingerprints · nuclei wrapper (OAST on) ·
**external scanner orchestration — runs dalfox (WAF-evasion + DOM mining + blind),
sqlmap & ghauri at full capability and folds their results in** · Dalfox/nuclei import ·
**AI 3-phase triage** · **AI attack plan**.

---

## AI Triage & deep analysis

`--ai-triage` runs a 3-phase review (worth pursuing? → reproduce → CVSS severity &
report) on each in-memory finding at or above `--ai-min-sev`, then writes the
confirmed set into the Markdown/JSON/HTML report.

`--ai-analyze` (v4.9) is different: it feeds the AI the **whole scan** — hosts,
tech, endpoints, mined params and findings — and asks it to reason about what the
deterministic modules **missed**: coverage gaps, concrete deeper manual leads per
surface, plausible chains, and a final analyst verdict. It's the "the scanner is
dumb, have a senior tester read everything and tell me what to check next" pass.
Leads are unproven — verify before reporting. Example:

```bash
./.venv/bin/python bounty_recon.py -t target.com --profile safe --xss \
    --access-bypass --tls-downgrade --ai-analyze --ai-triage --json --out-dir ./reports
```

Providers, in auto-detect order:

```bash
# Local & free
brew install ollama && ollama pull llama3.2 && ollama serve
# Groq
export GROQ_API_KEY=gsk_...
# Anthropic (override model with ANTHROPIC_MODEL, default claude-sonnet-5-5)
export ANTHROPIC_API_KEY=sk-ant-...
```

---

## Recommended External Tool Stack

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
go install -v github.com/hahwul/dalfox/v2@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/ffuf/ffuf/v2@latest
```

Pair with Burp Suite / Caido for manual testing and `interactsh-client` for OOB.

For the **full stack** (ProjectDiscovery + tomnomnom + per-class exploit tools,
475+ tools by category, incl. a full merge of the community awesome-lists) and a one-shot installer, see **[`TOOLS.md`](./TOOLS.md)**.
For payloads, modern oneliners and the technique radar, see **[`ARSENAL.md`](./ARSENAL.md)**.
For the **37-file payload library** by vuln type, see **[`Payloads/INDEX.md`](./Payloads/INDEX.md)**.
For **history + per-class deep-dive writeups** (2015–2026 technique radar, recon,
XSS/SSRF/SQLi/access-control/auth/smuggling/deser/API playbooks), see **[`writeups/`](./writeups/)**.

---

*All tools and payloads are for authorized security testing only.
Unauthorized use against systems you don't own is illegal.*

---

## Authorship & credits

- **Original toolkit © [@ikatsento](https://github.com/ikatsento)** — the
  `bounty_recon.py` scanner, repo structure, payload/checklist library and all
  releases through v4.10 are the repository owner's own work.
- **v5.0 / v5.1 upgrades** (manual-methods playbook, WAF/403 bypass overhaul,
  deep active-injection engine, live CVE feed) were implemented with **Claude Code**
  at the owner's request, as additive changes on top of that original work.
- Techniques and payloads are grounded in widely-published community knowledge
  (the bundled `security-arsenal`, HackTricks, and the public write-ups below),
  not invented. Every active check is a *lead* to confirm by hand before reporting.

### Sources (public, 2024–2026)

- HackTricks — [403 & 401 Bypasses](https://book.hacktricks.xyz/network-services-pentesting/pentesting-web/403-and-401-bypasses)
- InfoSec Write-ups — [The Ultimate Guide to 403 Forbidden Bypass (2025 edition)](https://infosecwriteups.com/the-ultimate-guide-to-403-forbidden-bypass-2025-edition-1b2e852e503e)
- Intigriti — [Discovering hidden parameters: an advanced guide](https://intigriti.com/researchers/blog/hacking-tools/finding-hidden-input-parameters)
- YesWeHack — [Parameter discovery: a quick guide to start](https://www.yeswehack.com/learn-bug-bounty/parameter-discovery-quick-guide-to-start)
- amrelsagaei — [Bug Bounty Hunting Methodology 2025](https://github.com/amrelsagaei/Bug-Bounty-Hunting-Methodology-2025)
- ProjectDiscovery — [Nuclei docs: template selection / filtering](https://docs.projectdiscovery.io/tools/nuclei/running) · NVD — [CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities)
- HackTricks — [CRLF (%0D%0A) Injection](https://book.hacktricks.xyz/pentesting-web/crlf-0d-0a) · OWASP WSTG — [Testing for HTTP Response Splitting](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/15-Testing_for_HTTP_Response_Splitting)
- Perimeter pre-auth CVE briefings (2024–2026): Horizon3, VulnCheck, Greenbone, SOCRadar — used to seed the recent CVE fingerprints (GitLab/Jenkins/Confluence/Ivanti/Fortinet/PaperCut/ColdFusion/SonicWall/Grafana/Cisco ISE). Always confirm the exact version against the vendor advisory / CISA KEV.
