# Burp Suite companion — `bounty_recon_burp.py`

A single-file **Jython** extension that brings the `bounty_recon` workflow into
Burp Suite, organised into the three PortSwigger phases: **Recon & Mapping →
Testing → Exploitation & Validation**.

It is deliberately a *quick-win / glue* layer. For each capability it ships a
working lightweight analogue **and** tells you which official BApp to install
for the heavyweight version. Use both: the bundled checks give you instant
coverage with zero config; the official BApps give you depth.

> ⚠️ **Authorized use only.** The active features (hidden-param guessing, active
> scan checks, Collaborator injection, the concurrent/race sender) send real
> traffic. Run them only against targets you are explicitly authorized to test.
> Keep the Testing/Exploitation toggles **off** until you are in scope.

---

## Install

1. Burp → **Settings → Extensions → Python environment** → set the location of
   `jython-standalone-2.7.x.jar`
   (download from https://www.jython.org/download — any 2.7.x).
2. Burp → **Extensions → Installed → Add**
   - Extension type: **Python**
   - Extension file: `burp/bounty_recon_burp.py`
3. A **“Bounty Recon”** tab appears with three sub-tabs. Loading messages print
   to **Extensions → Installed → (this extension) → Output**.

No Java build, no Gradle, no `.jar` to compile.

---

## What each phase gives you

### 🔍 1. Recon & Mapping
| Capability | Bundled (this extension) | Official BApp to add |
|---|---|---|
| Traffic search/filter | **Logger++-lite** table: live log of every request with a client-side filter box | **Logger++** |
| Hidden params & headers | **Param Miner-lite**: passively collects every parameter and header name seen across traffic (“Show mined”) | **Param Miner** (for active guessing + cache-key probing) |
| Readable API responses | **JSON (pretty)** message-editor tab — auto pretty-prints JSON request/response bodies | **JSON Beautifier** |
| Vulnerable JS libraries | **Retire.js-lite** passive scanner check (jQuery, AngularJS, Lodash, Bootstrap, Handlebars, Moment) → raises an Issue | **Retire.js** |
| Hidden API surface of SPA/Flutter apps | **SPA harvester**: passively pulls backend hosts + API paths out of every JS and `main.dart.js` bundle into **Show mined**; raises an Info issue listing Flutter backend hosts | **JS Link Finder** / **GAP** |

### 🧪 2. Testing
| Capability | Bundled (this extension) | Official BApp to add |
|---|---|---|
| Access control / IDOR | **Autorize-lite**: enable + paste a low-priv header (e.g. `Cookie: session=LOWPRIV`); every in-scope request is replayed with that identity and the responses diffed → `ENFORCED` / `BYPASS` / `UNCLEAR`, with an Issue on bypass | **Autorize** |
| Broader active coverage | **ActiveScan++-lite** insertion-point checks: SSTI (`{{733*777}}`/`${…}` → `569541`), reflected-metacharacter anomaly | **ActiveScan++** |
| Parsing/smuggling anomalies | the metacharacter/backslash reflection probe above is the **Backslash Powered** idea in miniature | **Backslash Powered Scanner** |
| Missing CSRF protection | **CSRF-lite** passive check: flags cookie-authenticated `POST/PUT/PATCH/DELETE` requests with no detectable anti-CSRF token | **CSRF Scanner** |

### 💥 3. Exploitation & Validation
| Capability | Bundled (this extension) | Official BApp to add |
|---|---|---|
| Out-of-band confirmation | **Collaborator-Everywhere-lite**: injects a unique Burp Collaborator payload into `X-Forwarded-For`, `Referer`, `X-Real-IP`, … on proxied traffic; **Poll interactions now** shows blind SSRF/XXE/pingback hits and maps each back to the header that triggered it | **Collaborator Everywhere** (requires Burp Pro) |
| Races & high-speed sending | **Turbo-Intruder-lite**: right-click any request → **“Send N concurrent (race)”**; fires N copies together and reports the status/length distribution (an anomaly = likely race) | **Turbo Intruder** (true single-packet attack) |
| Reveal what a redirect hides | **Follow 302→200 & reveal exposed**: right-click any request → follows the redirect chain (up to 6 hops), prints every hop's status, and scans each body for AWS/Google/Stripe keys, JWTs, private keys, bearer tokens, passwords, `Index of /`, and stack traces | — (unique to this extension) |

### Every finding carries its own evidence
When a check triggers, the raised Burp issue includes:
- a **Reproduce block** — a copy-paste `curl -sSk -i …` that re-sends the exact
  request so you *see* the `302`/`200` (add `-L` to follow the chain to the
  final `200`);
- a full **Background + Remediation** writeup on the Advisory tab (how to
  confirm, how to report, how to fix).

The long-form writeup for every finding type lives in
[`WRITEUPS.md`](WRITEUPS.md).

---

## Where it reuses the rest of the repo
- The **payload lists** under [`../Payloads/`](../Payloads) feed manual Repeater
  work; the ActiveScan++-lite canaries mirror the SSTI logic in
  [`../bounty_recon.py`](../bounty_recon.py).
- Run `bounty_recon.py` first for breadth (subdomains, nuclei, CVE
  fingerprints), then drive the interesting hosts through Burp with this
  extension for depth. Export Burp findings and merge them into a report using
  [`../report_templates/report.md`](../report_templates/report.md).

## Limitations (by design — install the real BApp when you need more)
- Collaborator features need **Burp Professional**; in Community the extension
  loads fine and simply disables OOB injection (it says so in Output).
- The race sender is thread-based, not single-packet — use **Turbo Intruder**
  for sub-millisecond windows.
- Every bundled Issue is raised at **Tentative/Firm** confidence: always
  manually confirm before reporting.
