# XSS Deep Dive — context, breakout, CSP, blind, and escalation

XSS is only interesting when you can prove execution *and* impact. Payloads live in
[`../Payloads/xss.txt`](../Payloads/xss.txt); this is how to think. Authorized targets only.

## The three types
- **Reflected** — input echoed in the immediate response. Needs a delivery vector
  (link/param). Lower severity unless chained.
- **Stored** — input persisted and rendered to others. The high-value one (admin
  panels, support tickets, profiles, filenames, logs viewed in a dashboard).
- **DOM-based** — a client-side sink executes attacker data; the server may never
  see the payload (it's after `#`). Grep JS for sinks.

## Step 1 — find reflection with a UNIQUE marker
Never test with `javascript`/`alert` first (keyword overlap lies). Inject a random
token, find where it lands, then test which metacharacters survive **in that context**:
```
?q=zz9marker<>"'`(){};=/     → see which of < > " ' ` survive unescaped
```

## Step 2 — identify the context, then break out
| Context | Looks like | Breakout |
|---|---|---|
| HTML text | `<div>MARKER</div>` | `<svg onload=alert()>` |
| HTML attribute (quoted) | `value="MARKER"` | `"><svg onload=alert()>` or `" onmouseover=alert() x="` |
| Attribute (unquoted) | `value=MARKER` | ` onmouseover=alert() ` (space breaks out) |
| Inside `<script>` | `var x='MARKER'` | `';alert()//` or `</script><svg onload=alert()>` |
| URL / href | `href="MARKER"` | `javascript:alert()` |
| Inside a JS template/`${}` | framework | `${alert()}` / `{{constructor.constructor('alert()')()}}` |

## Step 3 — DOM XSS: sources → sinks
**Sources:** `location.hash/search/href`, `document.referrer`, `window.name`,
`postMessage` data, `document.cookie`.
**Sinks:** `innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout(str)`,
`new Function`, `location=`, `el.src/href=`, jQuery `$()`/`.html()`, framework
`v-html`/`dangerouslySetInnerHTML`. Trace a source to a sink → DOM XSS. PortSwigger
**DOM Invader** automates this.

## Step 4 — defeat the defenses
- **HTML encoding** of `< >` → pivot to an attribute/JS context that doesn't need them.
- **WAF** → encoding, case, alt event handlers, unusual tags (`<details ontoggle>`),
  mutation XSS (mXSS), template literals — see `waf_bypass.txt`.
- **CSP** → look for `unsafe-inline`, `unsafe-eval`, a wildcard/overly-broad host,
  JSONP endpoints on an allowed host, Angular/AngularJS on-page (template injection),
  `base-uri` missing, or a nonce you can predict/reuse. `script-src 'self'` + an
  uploadable JS/JSONP on-origin = bypass.
- **Sanitizer (DOMPurify et al)** → check version for known mXSS bypasses; prototype
  pollution gadgets (`prototype_pollution.txt`) can defeat a sanitizer config.

## Step 5 — blind XSS (stored, fires elsewhere)
Plant a payload that calls home (XSS Hunter / your own collector) in fields rendered
by staff: support tickets, user-agent logs, referrer, filenames, "report abuse",
admin user lists. The callback gives you DOM, cookies, and the internal URL.

## Step 6 — escalate (alert() ≠ a good report)
- **Session theft** (only if cookie lacks HttpOnly): exfil `document.cookie`.
- **Session-riding** (HttpOnly set): use the XSS to drive authenticated requests —
  read the CSRF token, change email/password → **account takeover**. Example chain
  in `../Payloads/xss.txt` and `../exploit_chains/xss_to_ato.md`.
- **Admin XSS** → create a rogue admin, read all users, pivot.
- **Content injection / keylogging** on sensitive forms.

## Reporting
Show the real impact (ATO, data theft), the exact URL/field/context, the payload,
and the audience for stored XSS. Prefer a non-destructive PoC (`document.domain`,
a benign exfil to your own listener), and a cleanup note.
