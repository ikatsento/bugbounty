# Finding writeups — Bounty Recon Burp extension

Every issue the extension raises carries three things so you never see a bare
one-liner:

1. **Issue detail** — what was observed.
2. **Reproduce block** — a copy-paste `curl -sSk -i …` that re-sends the exact
   request. `-i` prints the status line, so you *see* the `302`/`200`; add `-L`
   to follow the redirect chain to the final `200`.
3. **Background + Remediation** — the writeups below, shown on the issue's
   Advisory tab.

The reference entries below expand each one: how to **confirm** it (turn a lead
into proof) and how to **report** it.

---

## 🔍 Recon & Mapping

### Outdated JavaScript library (Retire.js-lite) — *Low*
- **What it is:** a client-side library with a known CVE (jQuery < 3.5 XSS,
  Lodash < 4.17.21 prototype pollution, AngularJS EOL, Bootstrap XSS, …).
- **Confirm:** verify the version is actually loaded (not a stale comment), then
  reach the documented sink with attacker input (e.g. jQuery `.html()` →
  reflected XSS).
- **Report:** library + exact version + CVE + the reachable sink. Without a
  reachable sink this is informational, not a vulnerability.
- **Fix:** upgrade/remove the library; add Retire.js / `npm audit` to CI.

---

## 🧪 Testing

### Broken access control / IDOR (Autorize-lite) — *High*
- **What it is:** the same request, replayed with a lower-privilege identity,
  returned the same resource (status + length match). Authorization is not
  enforced server-side.
- **302 handling:** a low-priv response of `301/302/303/307/308` is treated as
  **ENFORCED (redirect)** — the app bounced the unauthorized user to login. A
  low-priv `200` matching the original is the **BYPASS** signal.
- **Confirm:** open the low-priv response — it must contain the *privileged
  object*, not an error/login page. Demonstrate reading (or changing) user B's
  data from user A's session.
- **Report:** two accounts, the ID you changed, both responses side by side.
- **Fix:** server-side object-level authorization on every request.

### Missing anti-CSRF token (CSRF-lite) — *Medium*
- **What it is:** a cookie-authenticated `POST/PUT/PATCH/DELETE` with no
  detectable CSRF token (`csrf`, `_token`, `authenticity_token`, …).
- **Confirm:** build an auto-submitting cross-site form (or credentialed
  `fetch`) and show the state change succeeds without the token. If the cookie
  is `SameSite=Lax/Strict` and the request is cross-site top-level navigation
  only, the attack may not fire — test it.
- **Report:** the PoC HTML + the resulting state change.
- **Fix:** per-session anti-CSRF token and/or `SameSite` cookie + Origin check.

### Server-Side Template Injection (ActiveScan++-lite) — *High*
- **What it is:** `{{733*777}}` / `${733*777}` came back as `569541` — the input
  is parsed as a template.
- **Confirm:** fingerprint the engine (Jinja2/Twig/Freemarker/Velocity each
  have distinct probes) before escalating to file read / SSRF / RCE.
- **Report:** the arithmetic proof, the engine, and the highest-impact payload
  you can safely demonstrate.
- **Fix:** never concatenate user input into template source; use sandboxed,
  logic-less templates with bound variables.

### Reflected metacharacter anomaly (Backslash-Powered-lite) — *Info*
- **What it is:** backslash/quote/angle chars reflected unencoded — the
  precondition for injection, not a confirmed bug.
- **Confirm:** follow with a context-appropriate payload (HTML/JS/SQL/template/
  header) and prove execution or data access. **Do not report the raw
  reflection alone** — it will be rejected.
- **Fix:** context-aware output encoding; parameterized queries; CSP.

---

## 💥 Exploitation & Validation

### Blind SSRF / XXE via OOB (Collaborator-Everywhere-lite) — *High+*
- **What it is:** the target called back to the injected Collaborator payload
  (in `X-Forwarded-For`, `Referer`, …), proving server-side request behaviour.
- **Confirm:** the Collaborator/interactsh interaction is server-verified
  evidence. Capture the interaction record **and** the request that triggered
  it. Escalate blind SSRF toward cloud metadata (169.254.169.254) only if in
  scope.
- **Report:** the injected header/param, the interaction (DNS/HTTP, source IP),
  timestamps.
- **Fix:** allow-list outbound destinations; disable external DTD/entities;
  ignore `X-Forwarded-*` for routing.

### Race condition (Turbo-Intruder-lite) — *Medium–High*
- **What it is:** N concurrent identical requests produced inconsistent
  statuses/lengths → a check-then-act window.
- **Confirm:** show the *business* effect — coupon applied twice, balance
  double-credited, limit bypassed. A length spread alone is only a hint.
- **Report:** the concurrency count, the response distribution, the duplicated
  effect. Note that true sub-millisecond windows need **Turbo Intruder**'s
  single-packet attack.
- **Fix:** transaction + unique constraint / row lock, or an idempotency key.

### Sensitive data exposed after redirect (302→200 reveal) — *High*
- **What it is:** an endpoint returned a `3xx` that a browser would follow, and
  a body in the chain exposed secrets, a directory listing, or a stack trace.
  Scanned for: AWS/Google/Stripe keys, JWTs, private keys, bearer tokens,
  passwords-in-body, Firebase URLs, `Index of /`, stack traces.
- **Confirm:** the Reproduce block's curl with `-L` reaches the exposed body;
  confirm the data is real and sensitive (not a decoy/sample).
- **Report:** the full redirect chain (statuses + URLs) and the exposed data,
  redacted appropriately in the writeup.
- **Fix:** return `401/403` (not a redirect) for unauthorized access; never emit
  the protected body alongside a redirect; strip secrets, directory indexing,
  and verbose errors.

---

> Confidence is set conservatively (Tentative/Firm). These are leads and
> first-pass confirmations — always reproduce manually before submitting, and
> cross-check severity against the program's policy (see
> [`../report_templates/report.md`](../report_templates/report.md)).
