# Web-App Pentest Learning Methodology (13 phases)

A structured study + testing path, from fundamentals to business-logic flaws.
Use it as a checklist: for each phase, confirm you understand the concept, then
confirm `bounty_recon.py` (or a manual pass) actually exercises it on the target.

> **Source / credit:** the phase structure and learning-resource curation come
> from **xalgord**'s *Massive Web Application Penetration Testing / Bug Bounty
> Notes* — <https://github.com/xalgord/Massive-Web-Application-Penetration-Testing-Bug-Bounty-Notes>.
> That repo is a curated set of video/article links (not tooling); this file
> distills its methodology and maps each phase to this scanner's coverage.

| Phase | Focus | Covered by `bounty_recon.py` |
|------:|-------|------------------------------|
| 1 | History of the web / internet | — (background) |
| 2 | Web & server tech, HTTP, cookies, encoding | tech fingerprint, header/cookie audit |
| 3 | Lab setup (Burp Suite + bWAPP) | — (manual tooling) |
| 4 | Mapping the app & attack surface | subdomains, live hosts, endpoint sweep, content discovery, wayback, param-mine, JS endpoints |
| 5 | OWASP Top 10 (2021) | framework-mapped findings (`🗺` line); see below |
| 6 | Session management | cookie flags (HttpOnly/Secure/SameSite), CSRF hints |
| 7 | Bypassing client-side controls | parameter tampering (manual playbook), CORS, security headers |
| 8 | Attacking authentication / login | manual playbook (brute-force, username enum, reset flaws) |
| 9 | Access control (IDOR, privesc, hidden files) | IDOR candidates, content discovery, 403/401 access-bypass engine |
| 10 | Input validation (injections, XSS, misc) | see injection matrix below |
| 11 | Error-code generation / info leak | exposure check, error-fingerprint CVE module |
| 12 | Weak cryptography (SSL/TLS) | TLS check, TLS-downgrade module |
| 13 | Business logic | manual playbook (race conditions, logic hints) |

## Phase 10 — injection coverage matrix

| Class | Automated check | Flag |
|-------|-----------------|------|
| SQL injection (error/boolean/time) | `deep_sqli_param` | `--deep` (+`--active` for time-based) |
| NoSQL injection | `deep_nosqli_param` | `--deep` |
| OS command injection | `deep_cmdi_param` | `--deep --active` |
| LFI / RFI / path traversal | `deep_lfi_param`, `--lfi-xxe` | `--deep` / `--lfi-xxe` |
| XXE | `--lfi-xxe` + `xxe/` payloads | `--lfi-xxe` |
| **LDAP injection** | `deep_ldap_param` (error-based) | `--deep` |
| **XPath / XML injection** | `deep_xpath_param` (error-based) | `--deep` |
| Reflected XSS | `--xss` surface + `dalfox` one-liner | `--xss` |
| SSTI | `deep`/SSTI canary | `--ssti` / `--deep` |
| CRLF / header injection | `deep_crlf_param` | `--deep` |
| Open redirect | `deep_open_redirect_param` | `--open-redirect` / `--deep` |
| SSRF (incl. OOB) | `deep_ssrf_param` | `--ssrf` (+`--active --ssrf-callback`) |
| HTTP verb tampering | 403/401 bypass engine (method tampering) | `--access-bypass` |
| HTTP request smuggling | manual playbook note | manual |
| HTTP parameter pollution | manual playbook note | manual |

The two classes in **bold** (LDAP, XPath) were added in v5.5 specifically to
close the gaps this methodology highlighted.

## OWASP Top 10 (2021) quick reference

- **A01 Broken Access Control** — IDOR, 403-bypass, force-browsing hidden paths
- **A02 Cryptographic Failures** — TLS config, secrets in JS/config, cleartext transport
- **A03 Injection** — SQLi/NoSQLi/LDAP/XPath/OS-cmd/XSS (matrix above)
- **A04 Insecure Design** — business-logic review (manual)
- **A05 Security Misconfiguration** — headers, CORS, exposures, default pages
- **A06 Vulnerable/Outdated Components** — `--lib-versions`, CVE fingerprints, `--cve-feed`
- **A07 Identification & Auth Failures** — login brute-force, username enum, weak reset (manual)
- **A08 Software/Data Integrity** — insecure deserialization (manual)
- **A09 Logging & Monitoring Failures** — (out of band, usually not remotely testable)
- **A10 SSRF** — `deep_ssrf_param` + OOB callback
