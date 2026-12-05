# 📡 Technique Radar 2015–2026 — a hunter's history of web hacking

A year-by-year map of how web attacks actually evolved: the technique the
community crowned #1 each year (PortSwigger / WhiteHat *Top 10 Web Hacking
Techniques*), the theme that dominated, the landmark CVEs that defined the year,
and **what it means for your hunting today**.

> Why this matters: most "new" bugs are old techniques applied to new surfaces.
> Knowing the lineage tells you *where to point the old tricks*. The PortSwigger
> Top 10 (run by WhiteHat/Jeremiah Grossman 2006–2015, by PortSwigger since 2016)
> is the closest thing the field has to a written history. Read the originals —
> this is a map, not a replacement. **Authorized targets only.**

Legend: 🏆 = that year's community #1 · 🔥 = defining CVE/incident · 🎯 = hunt-today takeaway

---

## 2014 — the backdrop (memory & transport)
Not in scope of this radar's start, but it set the stage:
- 🔥 **Heartbleed** (CVE-2014-0160) — OpenSSL memory over-read, bled private keys.
- 🔥 **Shellshock** (CVE-2014-6271) — Bash env-var RCE via CGI.
- 🔥 **POODLE** — SSLv3 padding-oracle downgrade.
- 🎯 Lesson that still pays: transport/library bugs cascade across every app.

## 2015 — the TLS year 🏆 FREAK
- 🏆 **FREAK** topped the (WhiteHat-run) list; **LogJam**, and *Web Timing
  Attacks Made Practical* also placed. TLS downgrade/export-crypto dominated.
- Theme: crypto/transport attacks (FREAK, LogJam, DROWN looming).
- 🎯 Today: TLS config is mostly a hardening N/A in bounties, but **timing attacks
  came back with a vengeance in 2024** (see below) — the idea was planted here.

## 2016 — CORS, caching & image parsers (2016 was judged with 2017)
- 🔥 **ImageTragick** (CVE-2016-3714) — ImageMagick MVG/MSL → SSRF + RCE from an
  uploaded "image". Still worth testing any image pipeline.
- James Kettle's *Exploiting CORS Misconfigurations for Bitcoins and Bounties*
  turned CORS from theory into a bounty staple.
- 🔥 **DROWN** — cross-protocol TLS attack.
- 🎯 Today: image-conversion backends (ImageMagick/Ghostscript/ffmpeg) are still a
  goldmine — see `Payloads/file_upload.txt`.

## 2017 — the SSRF era begins 🏆 Orange Tsai, SSRF URL-parser
- 🏆 **A New Era of SSRF — Exploiting URL Parser in Trending Programming
  Languages** (Orange Tsai). Parser differentials between an app's URL validator
  and the library that *fetches* the URL → SSRF filter bypass. "A well deserved
  number one… enough to put anyone off fetching user-supplied URLs forever."
- #2 debut: **Web Cache Deception** (Omer Gil) — a technique that keeps coming back.
- 🔥 **Apache Struts 2 OGNL** (CVE-2017-5638) → the **Equifax** breach. 🔥 **Jenkins**,
  **Struts** RCEs everywhere.
- 🎯 Today: SSRF is still top-tier (cloud metadata = instant crit). The URL-parser
  differential idea generalized into the whole 2021–2024 "parser confusion" wave.
  See `Payloads/ssrf.txt`, `writeups/ssrf-deep-dive.md`.

## 2018 — parser logic & cache poisoning 🏆 Orange Tsai, path normalization
- 🏆 **Breaking Parser Logic: Take Your Path Normalization Off and Pop 0days Out**
  (Orange Tsai) — second year running. nginx/uWSGI path-normalization mismatches →
  ACL bypass, source disclosure, RCE.
- James Kettle's **Practical Web Cache Poisoning** made unkeyed-input poisoning a
  mainstream class.
- 🔥 **Drupalgeddon2** (CVE-2018-7600) — unauth RCE, mass-exploited.
- 🎯 Today: path-normalization/ACL-bypass (`/%2e/`, `..;/`, `//`) is the bread and
  butter of 403-bypass — the repo automates it (`--access-bypass`). Cache poisoning:
  `Payloads/web_cache.txt`.

## 2019 — desync & cache deception at scale 🏆 Web Cache Deception (quantified)
- 🏆 #1: the academic quantification of **Web Cache Deception** across the Alexa
  top 5000 (Sajjad Arshad et al).
- ⭐ **Community favorite: HTTP Desync Attacks — Request Smuggling Reborn**
  (James Kettle). The single most consequential technique revival of the decade.
- Orange Tsai & Meh Chang: **pre-auth RCE in SSL VPNs** — 🔥 **Pulse Secure**
  (CVE-2019-11510), 🔥 **Fortinet** (CVE-2018-13379), Citrix (CVE-2019-19781).
- 🔥 **Capital One** breach — SSRF → AWS IMDSv1 → S3. The payload in `ssrf.txt`
  that reads `/latest/meta-data/iam/security-credentials/` is *this* bug.
- 🎯 Today: smuggling + cache deception are both still live and still paid. The VPN
  pre-auth CVEs started the "edge appliance" gold rush that runs to this day.

## 2020 — HTTP/2 & protocol smuggling 🏆 h2c Smuggling
- 🏆 **h2c Smuggling** (Jake Miller, Bishop Fox) — tunnel past the front-end proxy
  via HTTP/2-cleartext upgrade. "An already-obsolete protocol is a gift to attackers."
- **NAT Slipstreaming** (Samy Kamkar), **Portable Data exFiltration: XSS for PDFs**
  (Gareth Heyes), Orange Tsai's MobileIron MDM pre-auth RCE.
- 🔥 **F5 BIG-IP TMUI** (CVE-2020-5902), 🔥 **Citrix ADC** (CVE-2019-19781),
  🔥 **SolarWinds** supply-chain (SUNBURST).
- 🎯 Today: h2c/HTTP-2 desync is a core smuggling vector — `Payloads/request_smuggling.txt`.
  Supply-chain entered the mainstream threat model here.

## 2021 — supply chain & smuggling's sequel 🏆 Dependency Confusion
- 🏆 **Dependency Confusion** (Alex Birsan) — publish a public package with an
  internal name + higher version → build systems at Apple, Microsoft, dozens more
  pull *your* code. Redrew the supply-chain map.
- #2 **HTTP/2: The Sequel Is Always Worse** (Kettle) — H2.CL/H2.TE/downgrade desync.
- #3 **ProxyLogon / ProxyShell** — Orange Tsai's MS Exchange chain (🔥 CVE-2021-26855
  SSRF→RCE), his 5th year in the top 10. **Hidden OAuth Attack Vector** (Stepankin).
- 🔥 **Log4Shell** (CVE-2021-44228) — `${jndi:ldap://…}` JNDI injection; the decade's
  most widespread RCE. See `Payloads/deserialization.txt`.
- 🎯 Today: still test every logged field for `${jndi:…}`; still check package
  namespaces; HTTP/2 desync is prime. Theme of the year: **parser inconsistency**.

## 2022 — SSO/OAuth & browser-powered desync 🏆 OAuth "dirty dancing"
- 🏆 **Account hijacking using dirty dancing in sign-in OAuth flows** (Frans Rosén) —
  chaining redirect/postMessage/state quirks into full ATO. SSO = the money class.
- **Browser-Powered Desync Attacks** (Kettle) — client-side request smuggling; the
  victim's own browser poisons the connection.
- 🔥 **Spring4Shell** (CVE-2022-22965), 🔥 **Confluence OGNL** (CVE-2022-26134),
  🔥 **Follina** (MSDT), Atlassian/Zimbra mass-exploits.
- 🎯 Today: OAuth/OIDC/SAML is where crits hide — `Payloads/oauth_saml.txt`,
  `writeups/auth-jwt-oauth-saml.md`.

## 2023 — race conditions reborn 🏆 Smashing the State Machine
- 🏆 **Smashing the State Machine: the true potential of web race conditions**
  (James Kettle) — the **single-packet attack** (HTTP/2) removes network jitter and
  makes limit-overrun/TOCTOU races trivially reproducible. Rewrote how we test races.
- Also top-10: **Server-side prototype pollution** (Kettle), **SSO gadgets:
  self-XSS→ATO**, **Blind CSS exfiltration** (`:has()` selector, no JS), **mTLS done
  wrong**, **HTTP Request Splitting** (Bazydło/ZDI), **Cookie Crumbles**.
- 🔥 **MOVEit Transfer** (CVE-2023-34362, Cl0p mass-extortion), 🔥 **Citrix Bleed**
  (CVE-2023-4966, session-token memory leak), **PaperCut**, **Ivanti** begins.
- 🎯 Today: run the single-packet race test on every "apply once" / balance /
  OTP flow — `Payloads/race_conditions.txt`. Server-side PP is under-tested —
  `Payloads/prototype_pollution.txt`.

## 2024 — semantic confusion & timing 🏆 Confusion Attacks (Apache)
- 🏆 **Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP
  Server** (Orange Tsai) — Filename/DocumentRoot/Handler confusion across Apache's
  module architecture → 9 CVEs, a whole new attack surface. His 3rd #1.
- #4 **WorstFit** (Orange Tsai & splitline) — Windows ANSI "best-fit" Unicode
  conversion → many CVEs. #7 **CVE-2024-4367 — arbitrary JS in PDF.js** (FontMatrix).
  **Gotta cache 'em all** (web cache poisoning/deception, Doyhenard). **Listen to the
  whispers: web timing attacks that actually work** (Kettle) — single-packet timing.
  **ChatGPT ATO via wildcard Web Cache Deception** (Harel).
- 🔥 **Ivanti Connect Secure** (CVE-2023-46805 + CVE-2024-21887), 🔥 **XZ Utils
  backdoor** (CVE-2024-3094), 🔥 **regreSSHion** (CVE-2024-6387), 🔥 **Palo Alto
  PAN-OS** (CVE-2024-3400), 🔥 **Ruby-SAML/GitLab** auth bypass (CVE-2024-45409).
- 🎯 Today: the dominant theme is **"two components interpret the same bytes
  differently."** Hunt Unicode/encoding normalization gaps (`WorstFit`), web-cache
  path confusion, and client-side parser bugs (PDF.js). Timing attacks are
  *practical* again — the single-packet technique is the enabler.

## 2025 — error-based injection, ORM & SSRF visibility 🏆 Successful Errors (SSTI)
- 🏆 **Successful Errors: New Code Injection and SSTI Techniques** (Vladislav
  Korchagin) — error-based blind SSTI + polyglot detection, surfacing injection
  that previously showed no output.
- #2 **ORM Leaking More Than You Joined For** (Alex Brown) — turn ORM/search-filter
  leaks into general data exfiltration. #3 **Novel SSRF via HTTP redirect loops**
  (@shubs) — make *blind* SSRF visible. #4 **Lost in Translation: exploiting Unicode
  normalization** (Barnett). #5 **SOAPwn: pwning .NET via HTTP-client proxies & WSDL**
  (Bazydło). #7 **Next.js, cache, and chains: the stale elixir** (Allam). #8
  **XSS-Leak: leaking cross-origin redirects**. #9 **Playing with HTTP/2 CONNECT**.
  #10 **Parser Differentials** (joernchen).
- 🔥 **Next.js middleware auth bypass** (CVE-2025-29927) — spoof `x-middleware-
  subrequest` to skip auth middleware; mass-impactful across Next.js apps.
- 🎯 Today: error-based oracles mean *blind ≠ unexploitable* — re-test "harmless"
  SSTI/injection for error leakage (`Payloads/ssti.txt`). ORM/GraphQL filter leakage
  is a fresh, under-saturated surface (`Payloads/graphql.txt`, `api_testing.txt`).

## 2026 — what to watch (the current year)
The 2026 Top 10 is selected the following February, so it isn't out yet. Based on
the 2024–2025 trajectory, the live frontiers to hunt now:
- **Semantic / parser differentials everywhere** — the throughline of 2024–2025.
  Any two components (edge vs origin, two libraries, framework vs proxy) that
  disagree on the same bytes → auth bypass, smuggling, cache attacks.
- **Framework-level auth bypasses** (post-Next.js-29927) — middleware/edge auth that
  trusts a spoofable header or internal-request marker. Check every meta-framework.
- **AI/LLM app surface** — prompt injection (direct + indirect/RAG), tool/function
  abuse → SSRF/SQLi through an agent, data exfil via markdown/image callbacks,
  insecure output handling. See `Checklist/modern_surface.md`.
- **Web timing attacks** now that the single-packet technique made them practical.
- **Edge-appliance & supply-chain pre-auth** CVEs continue (Ivanti/Fortinet/Citrix/
  Palo-Alto cadence). Watch CISA KEV.
- **Blind-made-visible** techniques (error-based SSTI, SSRF redirect loops, ORM leaks).

---

## The meta-lesson
Every #1 above is one of three moves:
1. **Revival** — an "obsolete" technique applied to a modern stack (desync '19,
   race conditions '23, timing '24).
2. **Differential** — two components disagree on the same input (SSRF parser '17,
   path norm '18, confusion attacks '24, Next.js '25).
3. **Surface shift** — a new component inherits old bugs (SSL-VPNs '19, Exchange '21,
   SSO '22, meta-frameworks & LLMs '25–26).

When you hit a wall, ask: *what old bug would this new component inherit, and which
two parsers here might disagree?* That question has produced a #1 nearly every year.

---

## Primary sources (read the originals)
- PortSwigger Research — Top 10 Web Hacking Techniques (annual): https://portswigger.net/research/top-10-web-hacking-techniques
- Per year: `/research/top-10-web-hacking-techniques-of-<year>` (2017–2025 on PortSwigger; 2006–2015 archived via WhiteHat/Jeremiah Grossman)
- James Kettle (albinowax) — desync, cache, race, timing research
- Orange Tsai (DEVCORE) — SSRF/parser/Exchange/Apache research
- CISA Known Exploited Vulnerabilities (KEV) catalog — the CVEs that actually got used
- OWASP Top 10 (2021) & OWASP API Security Top 10 (2023)

*Historical facts here (winners, CVE identifiers) are drawn from the public record;
verify any specific CVE against the vendor advisory / NVD before relying on it.*
