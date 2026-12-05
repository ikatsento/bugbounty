# Broken Access Control — IDOR / BOLA / BFLA methodology

The most-reported bug class in bounties, and the #1 OWASP risk. The technique is
simple; the discipline is everything. Payloads: [`../Payloads/idor_bola.txt`](../Payloads/idor_bola.txt),
[`../Payloads/mass_assignment.txt`](../Payloads/mass_assignment.txt). Authorized targets only.

## Set up to PROVE it: two accounts
- Register **User A** and **User B** (same tier) and, if possible, an **admin** and a
  **second tenant/org**. You cannot prove cross-user access from one session — a 200
  on your own object is not IDOR.
- Capture a full authenticated request flow for each (Burp).

## The four questions for every object/endpoint
1. **Can A read B's object?** (BOLA/IDOR) — swap the id.
2. **Can A write/delete B's object?** — write endpoints are often less guarded than reads.
3. **Can A reach a function above A's role?** (BFLA) — call admin/editor routes directly.
4. **Can A set fields A shouldn't?** (mass assignment) — add `role`/`isAdmin`/`owner`.

## Where the identifiers hide
- Path (`/users/1001`), query (`?id=1001`), body (`{"id":1001}`), headers
  (`X-Tenant-Id`, `X-Account`), JWT claims, cookies, referer, and hidden form fields.
- Encoded ids: base64, hex, short hashes (precompute neighbors), UUIDv1 (time-based,
  guessable). Look for id leakage elsewhere (lists, search, autocomplete, exports).

## The bypass toolkit (when a direct swap 403s)
- **Method swap:** GET blocked → try PUT/PATCH/DELETE/POST; add `X-HTTP-Method-Override`.
- **Add the owner param:** `/me` → `/me?user_id=1002`; parameter pollution `id=1001&id=1002`.
- **Wrapper/nesting:** `{"user":{"id":1002}}`, JSON:API `data.attributes`.
- **Format/version pivot:** add `.json`/`.xml`, `Accept:` swap, or `/v1/` (older =
  weaker) when `/v2/` enforces.
- **Path tricks:** `/../`, `//`, `%2e%2e` to escape a per-object check.
- **Tenant confusion:** path says org 2 but token says org 1 — which wins?
- **GraphQL:** `node(id:...)` / nested edges reach guarded objects (`graphql.txt`).

## Automate the diffing
- **Burp Autorize / AuthMatrix / Auth Analyzer:** replay every request from A's
  browsing as B (and as unauthenticated) and flag responses that still return data.
  This is the single highest-ROI access-control workflow.

## Escalation & chains
- IDOR on a role/permission field → privilege escalation (mass assignment).
- IDOR that leaks a reset token / PII → account takeover.
- BFLA to an admin "impersonate"/"export" function → full data access.
- Blind/second-order: the change isn't reflected to you but affects B — confirm from B.

## Reporting
Show the request as A, the cross-user/cross-tenant effect verified from B's session,
and the exact identifier manipulated. Quantify blast radius (any user? all tenants?).
Avoid touching real users' data beyond the minimum to prove it; use your own two accounts.
