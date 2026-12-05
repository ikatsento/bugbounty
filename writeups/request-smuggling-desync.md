# HTTP Request Smuggling / Desync — fingerprint, exploit, test safely

The 2019 revival (Kettle) that keeps paying through HTTP/2 (2021) and browser-powered
desync (2022). High impact, but careless testing harms *other users*. Payloads:
[`../Payloads/request_smuggling.txt`](../Payloads/request_smuggling.txt). Authorized
targets only; **never** on shared infra you could disrupt.

## The core idea
A front-end (CDN/LB/proxy) and the back-end disagree on where one request ends.
Leftover bytes you send get prepended to the **next** request on that connection —
which may be a victim's. Hence: cross-user impact, and hence: handle with care.

## Step 0 — prerequisites & safety
- Prefer a target you can test in isolation; keep concurrency minimal.
- Use Burp **HTTP Request Smuggler** (Albinowax) "Smuggle probe" — it uses safe
  timing probes and reconnects to avoid poisoning real users during detection.
- Stop immediately if you can't guarantee you're not affecting other traffic.

## Step 1 — fingerprint the desync type
- **CL.TE** — front-end honors Content-Length, back-end honors Transfer-Encoding.
- **TE.CL** — the reverse.
- **TE.TE** — both support TE; obfuscate the header so only one honors it.
- **CL.0** — back-end ignores CL on some paths (static/redirect) (2022).
- **H2.CL / H2.TE** — HTTP/2 request downgraded to HTTP/1.1 desyncs on a lying CL
  or a smuggled TE; plus CRLF/header injection via H2 header values & pseudo-headers.
- **h2c** — upgrade to HTTP/2-cleartext to tunnel past the proxy.
Detection is a **timing** differential (back-end waits for bytes that never come).
Confirm positive before escalating.

## Step 2 — confirm with a controlled prefix
Turn the timing signal into proof: smuggle a prefix that makes a *second* request
get an unexpected response (e.g. a 404/redirect where a 200 was due, or your prefix
reflected). One victim ↔ one attacker, controlled.

## Step 3 — exploit (impact)
- **Front-end auth bypass:** the smuggled request reaches an internal/admin path the
  front-end would have blocked (it never sees it).
- **Capture another user's request:** smuggle a prefix with a large `Content-Length`
  into a field that *stores/reflects* input (search, comment); the victim's following
  bytes (Cookie, Authorization) get appended and land in your readable store.
- **Response queue poisoning / request tunnelling:** desync the connection so victims
  receive attacker-influenced responses.
- **Reflected→stored escalation:** turn an on-page reflected input into a response
  served to the next visitor.

## Step 4 — HTTP/2 specifics (the modern vector)
In Burp: HTTP/2 tab, enable ALPN override, **disable** "Update Content-Length", and
inject CRLF into header values / use malformed pseudo-headers. H2.CL/H2.TE and h2c are
where most live findings are now (classic CL.TE/TE.CL is dead on nginx≥1.21, Envoy≥1.20;
still works on some HAProxy≤2.4, older F5/Citrix, ATS).

## Tools
Burp HTTP Request Smuggler, `smuggler.py` (defparam), `h2csmuggler.py`, Burp Turbo
Intruder for timing/concurrency.

## Reporting
Give the exact two-request sequence, the observed cross-request effect, the desync
class, and the front-end/back-end stack. Emphasize you confirmed it without harming
other users (controlled prefix, isolated connection). This class is usually High/Critical.
