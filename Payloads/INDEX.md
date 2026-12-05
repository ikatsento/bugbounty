# 📂 Payload Library Index

Each file is a focused, copy-paste payload reference with detection → exploitation
→ confirmation discipline. **Authorized targets only.** Every blind primitive needs
out-of-band (OOB) confirmation before you believe it — see the top of each file.

For *depth* (methodology, oneliners, submission rules) see [`../ARSENAL.md`](../ARSENAL.md).
For *history & per-class deep dives* see [`../writeups/`](../writeups/).
For *tools* see [`../TOOLS.md`](../TOOLS.md).

## Injection
| File | Class | Impact |
|---|---|---|
| [`sqli.txt`](./sqli.txt) | SQL injection (union/error/blind/2nd-order/header) | data theft, authn bypass, RCE |
| [`nosqli.txt`](./nosqli.txt) | NoSQL (Mongo/Couch/operator) | authn bypass, blind extraction |
| [`cmd_injection.txt`](./cmd_injection.txt) | OS command injection | RCE |
| [`ssti.txt`](./ssti.txt) | Server-side template injection | RCE |
| [`ldap_injection.txt`](./ldap_injection.txt) | LDAP injection | authn bypass, dir extraction |
| [`xpath_injection.txt`](./xpath_injection.txt) | XPath/XQuery injection | authn bypass, doc extraction |
| [`ssi_esi.txt`](./ssi_esi.txt) | SSI / Edge-Side Includes | RCE / SSRF / XSS |
| [`crlf.txt`](./crlf.txt) | CRLF / response splitting / header injection | session fixation, XSS, cache |
| [`email_injection.txt`](./email_injection.txt) | SMTP/email header injection | Bcc theft, spoof, RCE |

## Client-side
| File | Class | Impact |
|---|---|---|
| [`xss.txt`](./xss.txt) | XSS (reflected/stored/DOM, WAF bypass, polyglots) | session theft, ATO |
| [`prototype_pollution.txt`](./prototype_pollution.txt) | Prototype pollution (client + server) | XSS, RCE, authz bypass |
| [`clickjacking.txt`](./clickjacking.txt) | UI redress | chained state change |

## Server-side request / parsing
| File | Class | Impact |
|---|---|---|
| [`ssrf.txt`](./ssrf.txt) | SSRF (metadata, protocol smuggling) | cloud creds, internal access |
| [`xxe.txt`](./xxe.txt) | XML external entities | file read, SSRF, RCE |
| [`request_smuggling.txt`](./request_smuggling.txt) | HTTP desync (CL.TE/TE.CL/H2.*) | cross-user, authz bypass |
| [`host_header.txt`](./host_header.txt) | Host header / routing | reset poisoning, cache, SSRF |
| [`web_cache.txt`](./web_cache.txt) | Cache poisoning & deception | stored XSS for all, data leak |
| [`lfi.txt`](./lfi.txt) | LFI / path traversal | file read, RCE via log poison |
| [`file_upload.txt`](./file_upload.txt) | Malicious upload | RCE, stored XSS, XXE |
| [`deserialization.txt`](./deserialization.txt) | Insecure deserialization / JNDI | RCE |

## Access control & auth
| File | Class | Impact |
|---|---|---|
| [`idor_bola.txt`](./idor_bola.txt) | IDOR / BOLA / BFLA | cross-user/tenant access |
| [`mass_assignment.txt`](./mass_assignment.txt) | Mass assignment / over-posting | privesc, price/ownership tamper |
| [`jwt.txt`](./jwt.txt) | JWT (alg confusion, kid/jku, cracking) | ATO, privesc |
| [`oauth_saml.txt`](./oauth_saml.txt) | OAuth/OIDC/SAML SSO | ATO |
| [`csrf.txt`](./csrf.txt) | CSRF (token bypass, SameSite) | state change as victim |
| [`cors.txt`](./cors.txt) | CORS misconfiguration | credentialed data exfil |
| [`race_conditions.txt`](./race_conditions.txt) | Race / TOCTOU (single-packet) | double-spend, limit overrun |

## API & modern surfaces
| File | Class | Impact |
|---|---|---|
| [`api_testing.txt`](./api_testing.txt) | REST/API (OWASP API Top 10) checklist | the full API surface |
| [`graphql.txt`](./graphql.txt) | GraphQL (introspection, batching, BOLA) | data theft, brute, DoS |
| [`websocket.txt`](./websocket.txt) | WebSocket (CSWSH, tampering) | cross-origin data theft |
| [`open_redirect.txt`](./open_redirect.txt) | Open redirect | OAuth code theft chain |

## Modern surface & supply chain (2023–2026)
| File | Class | Impact |
|---|---|---|
| [`llm_ai.txt`](./llm_ai.txt) | LLM/AI apps — prompt injection, output XSS, agent/tool abuse | data exfil, SSRF/RCE via agent |
| [`client_side.txt`](./client_side.txt) | DOM XSS sinks, postMessage, DOM clobbering, CSS injection, CSPT/RPO | XSS, data theft |
| [`business_logic.txt`](./business_logic.txt) | Business-logic & payment-flow abuse | fraud, privesc, free goods |
| [`subdomain_takeover.txt`](./subdomain_takeover.txt) | Subdomain / NS / dangling-resource takeover | phishing, cookie/CORS/OAuth abuse |
| [`dependency_confusion.txt`](./dependency_confusion.txt) | Dependency confusion, repo-jacking, CI/CD supply chain | RCE in build/CI |

## Evasion
| File | Class |
|---|---|
| [`waf_bypass.txt`](./waf_bypass.txt) | WAF bypass by vendor + attack type |

---
*Techniques are public community knowledge (PortSwigger, PayloadsAllTheThings,
HackTricks, OWASP, disclosed reports). Use only where you are authorized.*
