# Recon Playbook — from a root domain to a ranked attack surface

Recon is a funnel, not a tool. The goal is a deduplicated inventory you can *route*
to the right test. **Authorized / in-scope assets only.** Oneliners live in
[`../ARSENAL.md`](../ARSENAL.md); this is the decision tree.

## 0. Scope first
- Pull program scope with `bbscope` (H1/Bugcrowd/Intigriti/YWH) or `arkadiyt/bounty-targets-data`.
- Record wildcard vs exact scope, out-of-scope hosts, allowed test types, and the
  OOB/PoC rules. Filter every later list down to scope (`Hacker-Scoper`).
- Decide: wide (many assets, breadth) vs deep (one app, depth). They need different recon.

## 1. Asset discovery (horizontal)
```
Root domain → subdomains → resolve → live hosts → screenshots → prioritize
```
- **Passive subs:** `subfinder -all`, `amass enum -passive`, `chaos`, crt.sh, `github-subdomains`.
- **Permute/brute:** `puredns` + a DNS wordlist, `dnsgen`/`gotator` for permutations.
- **Resolve before probing:** `dnsx`/`puredns` — dead names become phantom "live hosts"
  (a classic false-positive source).
- **Live + fingerprint:** `httpx -sc -title -tech-detect -cdn`.
- **ASN/IP space:** `asnmap`, `amass intel` → netblocks → `naabu`/`masscan` for ports.
- **Visual triage:** `gowitness`/`aquatone` grid → spot admin panels, defaults, dev/staging.
- **Horizontal (acquisitions):** reverse-whois, favicon hash (Shodan `http.favicon.hash`),
  copyright strings, analytics/GTM IDs, same TLS cert → sibling brands in scope.

## 2. Content & endpoint discovery (vertical)
- **Archived URLs:** `gau`, `waymore` (more sources than waybackurls), `katana` live crawl.
- **Declutter:** `uro` (kills near-duplicate URLs), `anew` (append-dedupe), `httpx -mc`.
- **Content brute:** `ffuf`/`feroxbuster` with `raft-*` + tech-specific lists; recurse.
- **JS is the map:** pull every `.js`, run `jsluice urls`/`jsluice secrets` (AST, not regex),
  `LinkFinder`, source-map recovery (`.map` → original source). Endpoints, API bases,
  feature flags, and keys hide here.
- **APIs:** look for `/swagger.json` `/openapi.json` `/graphql` `/.well-known/`, Postman
  dumps; `kiterunner` for API route brute. See [`api-graphql.md`](./api-graphql.md).

## 3. Parameter discovery
- `arjun` / `x8` / Param Miner per endpoint; mine params from JS and archives.
- `gf` classifies candidate URLs by bug class (xss/ssrf/idor/sqli/redirect/lfi/ssti).

## 4. Secrets & exposure sweep
- `trufflehog`/`gitleaks` on org repos + JS; `.git`/`.env`/`.DS_Store`/source maps;
  S3/GCS/Azure buckets (`cloud_enum`, `s3scanner`); dangling CNAME takeovers (`nuclei -t takeovers`).

## 5. Prioritize (where bugs actually are)
Rank by: **non-prod** (dev/staging/uat), **new tech/frameworks** (fewer eyes),
**auth surfaces** (login/SSO/reset), **APIs & GraphQL**, **file/url/webhook inputs**,
**old API versions**, and anything the screenshots flagged (panels, debug, defaults).

## 6. Route to tests
| Signal | Go to |
|---|---|
| `url=`/`webhook`/`import`/`preview` params | `ssrf-deep-dive.md` |
| `id=`/`user=`/object refs, APIs | `access-control.md` |
| reflected input, JS sinks | `xss-deep-dive.md` |
| login/SSO/JWT/reset | `auth-jwt-oauth-saml.md` |
| DB-backed search/filter | `sqli-deep-dive.md` |
| CDN/proxy in front, HTTP/2 | `request-smuggling-desync.md` |
| serialized blobs (rO0/O:/AAEAAAD) | `deserialization-rce.md` |

## 7. Continuous recon (set & forget)
`subfinder | anew subs.txt | notify` on a cron; diff new subs/JS/endpoints daily.
New assets = first-mover advantage. The repo scanner (`bounty_recon.py --profile
passive`) wraps a large slice of steps 1–5 and scores the surface for you.

## Pitfalls
- Wildcard DNS → everything "resolves": verify content, not just a response.
- CDN IPs ≠ origin: find origin via SecurityTrails history, SPF/MX, `.dev` leaks.
- Soft-404s inflate content-discovery hits: baseline a random path first.
