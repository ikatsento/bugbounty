# Authentication & SSO Deep Dive — sessions, JWT, OAuth, SAML

Auth bugs are where Criticals live (full ATO). Payloads: [`../Payloads/jwt.txt`](../Payloads/jwt.txt),
[`../Payloads/oauth_saml.txt`](../Payloads/oauth_saml.txt). Authorized targets only; test on
your own accounts.

## Map the flow first
Draw every step: login → token issuance → session storage → refresh → logout →
password reset → SSO (OAuth/OIDC/SAML) → MFA. Each arrow is a test point.

## Classic session & login
- **Logic:** register with `admin'-- `-style collisions; reset-password token that's
  predictable/non-expiring/reusable; email-change that doesn't reverify; "remember me"
  tokens that never rotate; session not invalidated on logout/password change.
- **Rate limiting:** login/OTP brute (and the GraphQL alias-batching bypass, `graphql.txt`);
  response/timing oracle for valid usernames.
- **Reset poisoning:** `Host`/`X-Forwarded-Host` controls the reset link
  (`host_header.txt`) → token theft.
- **MFA:** backup-code brute, race the OTP counter (`race_conditions.txt`), skip the
  MFA step by going straight to the post-MFA endpoint, 2FA not enforced on all paths.

## JWT (it's just base64 — decode everything)
Attack tree (full detail in `jwt.txt`):
- `alg:none` / empty signature accepted?
- **HS256 weak secret** → crack (`hashcat -m 16500`) → forge any claim.
- **RS256→HS256 confusion** → sign HS256 with the public key as the HMAC secret.
- **`kid` injection** → path traversal / SQLi to control the key (e.g. `/dev/null` →
  empty key).
- **`jku`/`x5u`/`jwk` injection** → point to your own key set (with host-check bypass).
- **Claim tampering** after any bypass: `role`/`sub`/`isAdmin`/`aud`/`exp`.
- **Cross-service replay**, no `aud`/`iss` enforcement, tokens valid post-logout.

## OAuth 2.0 / OIDC (the 2022 #1 class)
The money bugs are **code/token theft via redirect_uri** and **state abuse**:
- `redirect_uri` validation weak (prefix/substring/`@`/`\`/path-append/open-redirect
  on the trusted host) → auth code lands on your host → ATO.
- Missing/replayable `state` → login CSRF / forced account linking.
- `response_type=token` (implicit) leaks the token in the URL fragment (Referer/history).
- PKCE downgrade (code accepted without `code_verifier`).
- Code not single-use / not bound to `client_id`; `client_secret` in a public client.
- `id_token` is a JWT → apply the JWT tree above.
- Lax IdP email verification → register victim's email → "Login with X" maps to their
  account. "Dirty dancing": chain redirect + postMessage + state to bounce the code.

## SAML
- **XML Signature Wrapping (XSW1–8)** with SAML Raider — keep the signed assertion,
  add an attacker one.
- **Signature stripping** / unsigned-assertion acceptance.
- **NameID comment injection** (CVE-2017-11427 class) and parser differentials
  (Ruby-SAML/GitLab CVE-2024-45409 class, 2024).
- **XXE** in the SAML XML parser (`xxe.txt`).
- Recipient/Destination/Audience/NotOnOrAfter not validated → replay to another SP / after expiry.

## Escalation
Every item above should end in a concrete outcome: log in as another/admin user,
forge a privileged token, or capture a victim's code/token with a working redirect.

## Reporting
Map the exact parameter, the decoded token/assertion before and after, and the ATO
proof on your own test accounts. SSO bugs are frequently Critical — show the full chain.
