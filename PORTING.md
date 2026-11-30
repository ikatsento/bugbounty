# Porting status: v5.x monolith → v6 package

The v5.10 single-file implementation (164 functions, ~7,700 lines) is preserved
at `legacy/bounty_recon_v5.10_reference.py` and in git history. The v6 rebuild
re-implements its logic as a modular, tested package, dropping the parts that
drove the recurring false-positive fixes in the old CHANGELOG.

## Ported (working in v6)

| Capability            | v6 location                     | Notes |
|-----------------------|---------------------------------|-------|
| **Scope enforcement** | `scope.py`                      | NEW — default-deny, exclusions win, request choke-point |
| HTTP client + RL      | `core/http.py`                  | scope-gated at `http_get` |
| Finding/result model  | `core/models.py`                | NEW — typed `Finding` with confidence |
| Subdomain enum        | `recon/subdomains.py`           | crt.sh, HackerTarget, AlienVault, Anubis, RapidDNS |
| DNS + takeover        | `recon/dns.py`                  | |
| Live-host probe       | `recon/live.py`                 | |
| Header posture        | `detect/headers.py`             | |
| CORS (FP-hardened)    | `detect/cors.py`                | carries the v5.2.1 FP fix |
| nuclei orchestration  | `orchestrate/nuclei.py`         | JSONL → Finding, scope-filtered |
| dalfox orchestration  | `orchestrate/dalfox.py`         | XSS; verified = confirmed/High |
| sqlmap orchestration  | `orchestrate/sqlmap.py`         | detection-only, conservative defaults |
| Tool detection        | `orchestrate/tools.py`          | |
| JS/HTML secret extract | `detect/secrets.py` + `core/patterns.py` | 38 patterns, masked, entropy-gated |
| Sensitive-path exposure| `detect/exposures.py`           | graded severity, ignores SPA index |
| Dedup + MD/JSON/SARIF | `report/`                       | |

## Still to migrate (logic lives in `legacy/` for reference)

Prioritized. Each should land as a `detect/` or `orchestrate/` module emitting
`Finding` objects, with tests, and must route requests through `core.http`.

**Done since initial rebuild:**
- URL harvest (gau + katana) → `orchestrate/urls.py`
- Parameter discovery + vuln-class surface map → `recon/params.py`
- dalfox wired into the pipeline over discovered parameterized URLs
- Active confirm-first detectors ported from the v5.x engine → `detect/`:
  `sqli`, `ssti`, `lfi`, `open_redirect`, `ssrf`, `crlf`, `cmdi`, `nosqli`
  (shared primitives in `detect/_active.py`), run on the param surface under `--active`
- Version-aware CVE fingerprinting + CISA KEV → `cve/` (`--cve`)
- GraphQL introspection, JWT weaknesses, sub-domain takeover, 403/401
  access-control bypass → `detect/` (host/active-url detectors)
- Content discovery (ffuf + native fallback) → `orchestrate/ffuf.py` (`--content`)
- sqlmap over SQLi-class candidates → wired in the pipeline (`--sqlmap`)
- XXE + host-header injection detectors → `detect/` (active per-URL)
- Burp / URL-list import → `orchestrate/burp.py` (`--burp` / `--urls`): the
  bridge to authenticated surface; imported URLs feed the surface + detectors
- Web-pentest oneliner/payload reference → `docs/ONELINERS.md`
- Fixed a live GraphQL SPA false positive (require a JSON response, not HTML)
- JS intelligence → `recon/jsintel.py`: mines JS bundles / Next.js build
  manifest for hidden API endpoints (feed the surface) + referenced cloud
  buckets (reported scope-safe, never probed out of scope)
- Source-map exposure → `detect/sourcemap.py` (+ secret mining of sourcesContent)
- Sensitive-information disclosure → `detect/infoleak.py` (stack traces, debug
  mode, directory listing, private keys, internal IPs, PII)
- FP cleanup: header/CORS findings origin-scoped; XXE note gated to 200/500;
  access-control rejects edge/SPA app-shell "bypasses"

**High value, low FP (do next):**
- Content discovery → `orchestrate/ffuf.py` (seed exposures with discovered paths)
- Wire sqlmap over SQLi-candidate params from the surface map (capped, opt-in)
- Native open-redirect + SSRF confirmation on redirect/ssrf-class params
- Spring Actuator secret extraction (`audit_actuator`) → fold into `detect/exposures.py`
- Version-aware CVE fingerprinting (`check_cve_fingerprints`, KEV catalog)

**Medium:**
- Access-control / 403-bypass engine (`detect_access_control_bypass`)
- GraphQL introspection audit, JWT/cookie audits
- Open-redirect, cache-poisoning, TLS checks
- Auth-flow / IDOR cross-account probing (`idor_cross_account`, auth workflow)

**Lower / optional:**
- Hand-rolled deep injection probes (`deep_sqli_param`, etc.) — prefer delegating
  to sqlmap/dalfox/nuclei rather than re-porting; port only the pieces tools miss.
- AI triage layer (`run_ai_triage`, `ai_*`) → `ai/` package
- HTML report → `report/html.py`

## Principle

Keep native code only for what external tools do badly (scope, correlation,
auth flows, reporting). Everything else: orchestrate a maintained tool.
