# bounty_recon

**Scope-safe bug-bounty recon & scan orchestrator.**

A thin, well-tested orchestration layer for authorized bug-bounty work. It is
deliberately *not* a 7,700-line monolith: it does fast native recon, delegates
deep scanning to best-in-class tools, and — above all — **refuses to touch any
target outside an explicit, authorized scope.**

```
scope gate ─► recon ─► URL harvest ─► native detectors ─► tool orchestration ─► report
(default-deny) (subs/DNS/   (gau+katana →    (headers, CORS,    (nuclei, dalfox,   (md/json/
                live)        param surface)   secrets, exposed)   sqlmap)            sarif)
```

> ⚠️ **Authorized use only.** This tool is for targets you are explicitly
> permitted to test — your own systems or an in-scope bug-bounty program.
> Scanning systems without authorization is illegal in most jurisdictions.
> The tool enforces this by refusing to run without a non-empty scope.

## Why it's built this way

Twenty years of bug-bounty write-ups don't compress into one script — they
become *detection logic and methodology*. The proven parts already live in
maintained tools. So this tool keeps native code only for what tools do badly:

| Native (in this package)        | Delegated to external tools         |
|---------------------------------|-------------------------------------|
| **Hard scope enforcement**      | Templated vuln scan → `nuclei`      |
| Passive subdomain enum, DNS, live | XSS → `dalfox`                    |
| Header posture, FP-hardened CORS| Content discovery → `ffuf`          |
| Secret extraction (masked)      | Crawl/URLs → `katana`, `gau`        |
| Sensitive-path exposure (graded)|                                     |
| **Active, confirm-first probes**: SQLi, SSTI, LFI, open-redirect, SSRF, CRLF, CMDi, NoSQLi | |
| **403/401 access-control bypass** (path + header tricks) | |
| XXE · host-header injection · GraphQL · JWT · sub-domain takeover | |
| **Sensitive-data disclosure**: stack traces, debug mode, dir listing, private keys, PII | |
| **JS intelligence**: mine JS for hidden API endpoints + referenced buckets | |
| **Source-map exposure** (+ secret mining of `sourcesContent`) | |
| **Content discovery** (native brute; ffuf when present) | |
| **Version-aware CVE fingerprint** + CISA KEV | |
| Param surface map, correlation, dedup, reporting | |

## Install

```bash
git clone https://github.com/ikatsento/bugbounty
cd bugbounty
pip install -e .            # or: pip install -e ".[all]" for AI/crawl extras
bounty-recon --check-tools  # see which external tools are present
```

Python 3.9+. Core deps: `httpx`, `dnspython`. External tools (optional but
recommended) install via the hints printed by `--check-tools`.

## Scope is mandatory

The tool will not scan without a scope. Define it in a file (one rule per line):

```text
# scope.example.txt
example.com            # apex + all sub-domains
*.api.example.com      # sub-domains only
203.0.113.0/24         # a CIDR range
!admin.example.com     # exclusion — always wins
```

Matching rules:
- **Default-deny:** an empty scope allows nothing; no implicit "allow all".
- **Exclusions (`!`) always win** over includes.
- Bare `example.com` matches the apex *and* its sub-domains.
- `*.example.com` matches sub-domains only (not the apex).
- Look-alikes (`example.com.evil.com`, `evilexample.com`) never match.

Every outbound request in the package passes through the scope guard, so an
active scope makes out-of-scope requests impossible — including targets handed
to orchestrated tools like nuclei.

## Usage

```bash
# Single target, one touch — auto-scopes to exactly that target:
bounty-recon -t example.com --all

# Full passive recon + native detectors, scope from a file
bounty-recon example.com --scope scope.example.txt

# Harvest URLs + map attack surface by vuln class, then active XSS test
bounty-recon example.com --in-scope example.com --dalfox

# Active native injection testing (SQLi/SSTI/LFI/redirect/SSRF/CRLF/CMDi/NoSQLi)
# + CVE fingerprinting — INTRUSIVE, authorized scope only:
bounty-recon example.com --in-scope example.com --active --cve

# Reach AUTHENTICATED surface: proxy your logged-in browsing through Burp,
# "Save items" to XML (or paste a URL list), then feed it in:
bounty-recon -t example.com --all --burp burp_items.xml
bounty-recon -t example.com --all --urls authed_urls.txt

# Inline scope, skip sub-domain enum, add nuclei, write all report formats
bounty-recon example.com --in-scope example.com --no-subs --nuclei -o report

# Just the header/CORS posture, JSON to stdout
bounty-recon example.com --in-scope '*.example.com' --format json
```

Exit code is `1` if any Critical/High finding is present (CI-friendly), else `0`.

### Output

`--out PREFIX` writes `PREFIX.md`, `PREFIX.json`, and `PREFIX.sarif`
(SARIF 2.1.0 → ingestible by GitHub code-scanning). Findings carry a
**confidence** level (`confirmed` / `firm` / `tentative`) so you can separate a
proven issue from a mere signal — the thing that keeps noise out of reports.

## Package layout

```
bounty_recon/
  scope.py            # hard scope enforcement (the safety core)
  core/               # Finding/ScanResult models, HTTP client, rate limiter
  recon/              # subdomains, dns, live
  detect/             # native detectors: headers, cors, secrets, exposures
  orchestrate/        # external-tool runners: tools, nuclei, dalfox, sqlmap
  report/             # dedup, markdown, json, sarif
  pipeline.py         # scope -> recon -> detect -> orchestrate -> report
  cli.py              # argparse entry point (bounty-recon)
tests/                # scope / models / report / orchestrate / cli
legacy/               # the v5.x monolith, preserved for reference
```

## Status

This is the v6 rebuild. The v5.x single-file implementation is preserved under
[`legacy/`](legacy/) and in git history. See [`PORTING.md`](PORTING.md) for what
has been ported and what is still being migrated from the monolith.

## License

MIT — see [LICENSE](LICENSE).
