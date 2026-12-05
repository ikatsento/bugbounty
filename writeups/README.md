# ✍️ Writeups & Deep Dives

The *why* and *how-to-escalate* behind the payloads. `Payloads/` gives you the
strings to send; these writeups give you the mindset, the decision tree, and the
path from "weird response" to "reportable, chained impact." **Authorized targets only.**

## History
- [`technique-radar-2015-2026.md`](./technique-radar-2015-2026.md) — year-by-year
  map of how web attacks evolved: the community's #1 technique each year, the
  dominant themes, the landmark CVEs, and what each means for your hunting today.

## Per-class deep dives
| Writeup | Covers | Payloads |
|---|---|---|
| [`recon-playbook.md`](./recon-playbook.md) | the full recon→triage pipeline, asset discovery, content/JS mining | `../ARSENAL.md` |
| [`xss-deep-dive.md`](./xss-deep-dive.md) | reflected/stored/DOM, context breakout, CSP bypass, blind XSS, escalation to ATO | `../Payloads/xss.txt` |
| [`ssrf-deep-dive.md`](./ssrf-deep-dive.md) | finding sinks, filter bypass, cloud metadata, blind→visible, SSRF→RCE | `../Payloads/ssrf.txt` |
| [`sqli-deep-dive.md`](./sqli-deep-dive.md) | detection, union/error/blind, per-DBMS, WAF bypass, automation with sqlmap | `../Payloads/sqli.txt` |
| [`access-control.md`](./access-control.md) | IDOR/BOLA/BFLA methodology, 2-account testing, tenant isolation, mass assignment | `../Payloads/idor_bola.txt` |
| [`auth-jwt-oauth-saml.md`](./auth-jwt-oauth-saml.md) | session/JWT/SSO attack trees, the ATO chains that pay | `../Payloads/jwt.txt`, `oauth_saml.txt` |
| [`request-smuggling-desync.md`](./request-smuggling-desync.md) | fingerprinting, CL.TE/TE.CL/H2, exploitation, safe testing | `../Payloads/request_smuggling.txt` |
| [`deserialization-rce.md`](./deserialization-rce.md) | spotting blobs, gadget tooling per stack, OOB-first confirmation | `../Payloads/deserialization.txt` |
| [`api-graphql.md`](./api-graphql.md) | API surface discovery, OWASP API Top 10 hunting, GraphQL specifics | `../Payloads/api_testing.txt`, `graphql.txt` |

**Modern surface (2023–2026)** — payload files without a long-form writeup yet, but
self-contained: [`../Payloads/llm_ai.txt`](../Payloads/llm_ai.txt) (LLM/AI prompt
injection, agent/tool abuse, AI-output XSS), [`../Payloads/client_side.txt`](../Payloads/client_side.txt)
(DOM XSS sinks, postMessage, DOM clobbering, CSS injection, CSPT/RPO),
[`../Payloads/business_logic.txt`](../Payloads/business_logic.txt),
[`../Payloads/subdomain_takeover.txt`](../Payloads/subdomain_takeover.txt),
[`../Payloads/dependency_confusion.txt`](../Payloads/dependency_confusion.txt).

## How to use these
1. Recon with the **recon-playbook** → build your asset + URL + param inventory.
2. Route each surface to the matching deep dive (the "where to look" sections).
3. Pull the exact strings from `../Payloads/` and the oneliners from `../ARSENAL.md`.
4. **Confirm** every blind primitive out-of-band before you believe it.
5. **Chain** standalone leads into demonstrated impact — see `../ARSENAL.md` §7.
6. Report with the severity/structure guide in `../Checklist/2026_methodology.md`.

*Everything here is public community knowledge (PortSwigger, OWASP, HackTricks,
PayloadsAllTheThings, disclosed reports). Use only where you are authorized.*
