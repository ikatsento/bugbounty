# API & GraphQL Deep Dive — discover the surface, hunt the OWASP API Top 10

Modern apps are APIs with a thin UI. Most of today's bounties are API bugs — usually
access control. Payloads: [`../Payloads/api_testing.txt`](../Payloads/api_testing.txt),
[`../Payloads/graphql.txt`](../Payloads/graphql.txt). Authorized targets only.

## Step 1 — discover the full API surface
- **Specs:** `/swagger.json` `/openapi.json` `/v3/api-docs` `/api-docs` `/redoc`
  `/graphql` `/graphiql` `/playground`. A leaked Swagger/Postman = the whole map.
- **JS bundles:** route tables, `fetch`/`axios` calls, base URLs, feature flags, keys
  (`jsluice`, `LinkFinder`, source maps).
- **Brute:** `kiterunner` (API-aware route brute with real API wordlists), `ffuf`.
- **Versions & shadows:** `/v1 /v2 /v3 /beta /internal /legacy`, `api-dev.`, `staging.api.` —
  old/forgotten APIs skip the checks the current one added (OWASP API9).
- **Mobile:** decompile APK/IPA (`apktool`, `jadx`, `MobSF`) for endpoints + hardcoded secrets.

## Step 2 — the OWASP API Top 10 hunt (where to spend time)
1. **API1 BOLA** — object-level authz. The dominant API bug. Two accounts, swap ids.
   See [`access-control.md`](./access-control.md).
2. **API2 Broken Auth** — JWT weaknesses (`jwt.txt`), no rate limit, token-in-URL,
   never-expiring keys. See [`auth-jwt-oauth-saml.md`](./auth-jwt-oauth-saml.md).
3. **API3 Property-level** — responses return more fields than the UI (PII, internal
   flags) = excessive data exposure; writing extra fields = mass assignment.
4. **API4 Resource consumption** — no pagination cap, expensive ops unthrottled, DoS.
5. **API5 BFLA** — function-level: call admin/editor routes as a normal user.
6. **API6 Business-flow abuse** — automate a "manual" flow (bulk redeem, scalping).
7. **API7 SSRF** — url/webhook/import/preview params (`ssrf-deep-dive.md`).
8. **API8 Misconfig** — CORS (`cors.txt`), verbose errors, debug routes, TRACE/PUT,
   default creds.
9. **API9 Inventory** — shadow/zombie endpoints (above).
10. **API10 Unsafe 3rd-party consumption** — inject through ingested upstream data.

## Step 3 — the per-request fuzz checklist
Strip `Authorization` → still 200? Swap method + `X-HTTP-Method-Override`. Flip
`Content-Type` (json↔form↔xml↔text/plain). Type-confuse a param (`id=1`→`id[]=1`→
`id={"$ne":null}`). Wrap/nest fields; add owner/tenant params. Overflow pagination;
try `0`,`-1`. Replay as user B (Burp Autorize). Add `?debug=1&admin=1`.

## GraphQL specifics
- **Introspection** (full schema) — and when it's off, **field-suggestion leakage**
  ("did you mean…") + `clairvoyance` rebuild the schema anyway.
- **BOLA via `node(id:)`/nested edges** — reach objects the top-level query guards.
- **Batching/aliasing** — many operations in one request bypasses per-request rate
  limits (brute OTP/login, redeem coupons). JSON array batching too.
- **Injection through arguments** — SQLi/NoSQLi pass through resolver args.
- **CSRF** when GET or non-JSON content-type is accepted; **DoS** via deep/circular queries.
- **Errors/`extensions`** leak backend type (`graphw00f`), resolver paths, debug data.
Tools: `graphw00f`, `clairvoyance`, `graphql-cop`, InQL (Burp), nuclei graphql templates.

## Reporting
Prove cross-user/cross-tenant access, an auth bypass, or data exposure with the exact
request and second-account verification. Introspection-on alone is informational.
