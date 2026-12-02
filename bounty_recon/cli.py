"""Command-line interface.

A scope is MANDATORY. The tool refuses to scan without an explicit, non-empty
scope — either a --scope file or one or more --in-scope rules. This is the
guardrail that keeps the tool to authorized bug-bounty program targets.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bounty_recon import VERSION, scope as _scope
from bounty_recon.core.http import configure as configure_http
from bounty_recon.core.rawreq import parse_raw_request
from bounty_recon.orchestrate.tools import audit_tools
from bounty_recon.pipeline import ScanConfig, run_scan
from bounty_recon.report import (
    dedup_findings,
    render_json,
    render_markdown,
    render_sarif,
)


def _parse_headers(header_list, cookie) -> dict:
    """Build a header dict from repeated 'K: V' strings + an optional Cookie."""
    out: dict[str, str] = {}
    for item in (header_list or []):
        if ":" in item:
            k, _, v = item.partition(":")
            out[k.strip()] = v.strip()
    if cookie:
        out["Cookie"] = cookie
    return out


def _build_scope(args) -> _scope.Scope:
    if args.scope:
        sc = _scope.Scope.from_file(args.scope)
    elif args.in_scope:
        lines = list(args.in_scope)
        lines += [f"!{x}" for x in (args.out_scope or [])]
        sc = _scope.Scope.from_lines(lines, source="<cli>")
    else:
        sc = _scope.Scope()
    return sc


def _print_tool_audit() -> None:
    print(f"bounty_recon {VERSION} — external tool audit\n")
    for name, info in audit_tools().items():
        mark = "✓" if info["installed"] else "✗"
        loc = info["path"] or f"(install: {info['install']})"
        print(f"  [{mark}] {name:10s} {info['role']:24s} {loc}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bounty-recon",
        description="Scope-safe bug-bounty recon & scan orchestrator.")
    p.add_argument("domain", nargs="?", help="target domain/host to scan (e.g. example.com)")
    p.add_argument("-t", "--target", metavar="TARGET", dest="target",
                   help="target domain/host (same as the positional arg). With no "
                        "explicit scope, the scope is set to exactly this target.")
    p.add_argument("--version", action="version", version=f"bounty_recon {VERSION}")

    sg = p.add_argument_group("scope (auto-derived from the target if omitted)")
    sg.add_argument("--scope", metavar="FILE", help="scope file (one rule per line)")
    sg.add_argument("--in-scope", action="append", metavar="RULE",
                    help="in-scope rule (repeatable): host, *.host, CIDR, URL prefix")
    sg.add_argument("--out-scope", action="append", metavar="RULE",
                    help="exclusion rule (repeatable)")

    rg = p.add_argument_group("scan options")
    rg.add_argument("--all", "--full", dest="all", action="store_true",
                    help="run EVERYTHING (recon + content discovery + JS intel + "
                         "CVE + nuclei + dalfox + sqlmap + all active injection "
                         "testing) and write <domain>.{md,json,sarif}")
    rg.add_argument("--no-subs", action="store_true", help="skip sub-domain enumeration")
    rg.add_argument("--nuclei", action="store_true", help="run nuclei (if installed)")
    rg.add_argument("--crawl", action="store_true",
                    help="harvest URLs (gau + katana) and map attack surface")
    rg.add_argument("--dalfox", action="store_true",
                    help="active XSS test discovered params with dalfox (implies --crawl)")
    rg.add_argument("--active", action="store_true",
                    help="run native payload-sending detectors (SQLi/SSTI/LFI/"
                         "open-redirect/SSRF/CRLF/CMDi/NoSQLi) on discovered "
                         "params — INTRUSIVE; authorized scope only (implies --crawl)")
    rg.add_argument("--cve", action="store_true",
                    help="version-aware CVE fingerprinting of live hosts")
    rg.add_argument("--content", action="store_true",
                    help="content discovery — brute-force hidden paths/APIs (ffuf or native)")
    rg.add_argument("--sqlmap", action="store_true",
                    help="run sqlmap on SQLi-class candidate URLs (capped; intrusive)")
    rg.add_argument("--deep", action="store_true",
                    help="FULL VISION: everything --all does PLUS jsluice, arjun, "
                         "kiterunner and trufflehog, feeding all discovered surface "
                         "back into the detectors. The deepest, slowest mode.")
    rg.add_argument("--jsluice", action="store_true",
                    help="deep JS mining for endpoints + secrets (implies --crawl)")
    rg.add_argument("--arjun", action="store_true",
                    help="brute-force hidden HTTP params, then test them (implies --crawl)")
    rg.add_argument("--kiterunner", action="store_true",
                    help="brute-force API routes (needs KITERUNNER_WORDLIST; implies --crawl)")
    rg.add_argument("--kiterunner-timeout", type=int, default=300, metavar="SECS",
                    help="per-run cap for kiterunner (default 300s). It prefers the "
                         "fast routes-small.kite; point KITERUNNER_WORDLIST at "
                         "routes-large.kite for an exhaustive (slow) sweep.")
    rg.add_argument("--trufflehog", action="store_true",
                    help="verified secret scanning of JS bundles (implies --crawl)")
    rg.add_argument("--burp", action="append", metavar="FILE",
                    help="import URLs from a Burp Suite 'Save items' XML export "
                         "(repeatable) — reaches AUTHENTICATED surface")
    rg.add_argument("--urls", action="append", metavar="FILE",
                    help="import URLs from a plain list, one per line (repeatable)")
    rg.add_argument("--request-file", action="append", metavar="FILE",
                    help="raw HTTP request file (Burp 'Copy to file') to test for "
                         "POST/JSON body SQLi — reaches login/auth params that URL "
                         "crawling never sees. Needs --active to send payloads. (repeatable)")
    rg.add_argument("--max-hosts", type=int, default=25, help="cap live hosts scanned")
    rg.add_argument("--threads", type=int, default=20)
    rg.add_argument("--rate", type=float, default=0.0, help="global req/s cap (0=unlimited)")

    ag = p.add_argument_group("authenticated session (unlocks auth-gated surface + BOLA)")
    ag.add_argument("--cookie", metavar="STR",
                    help="Cookie header attached to EVERY request (your logged-in session)")
    ag.add_argument("--header", "-H", action="append", metavar="K:V",
                    help="extra header on every request, e.g. 'Authorization: Bearer ...' (repeatable)")
    ag.add_argument("--cookie-b", metavar="STR",
                    help="a SECOND identity's Cookie — enables two-session BOLA confirmation")
    ag.add_argument("--header-b", action="append", metavar="K:V",
                    help="a second identity's header (repeatable); use with the IDOR/BOLA test")
    ag.add_argument("--login", action="store_true",
                    help="open a real browser, let you log in by hand, then capture the "
                         "session cookie automatically (needs Playwright). No password stored.")
    ag.add_argument("--login-b", action="store_true",
                    help="after --login, open a SECOND browser to capture a second "
                         "identity's session for BOLA (goes to the --cookie-b slot)")
    ag.add_argument("--login-url", metavar="URL",
                    help="page to open for login (default: https://<target>/)")
    ag.add_argument("--login-headless", action="store_true",
                    help="run the login browser headless (only useful for a no-UI auto flow)")

    og = p.add_argument_group("output")
    og.add_argument("-o", "--out", metavar="PREFIX", help="write PREFIX.{md,json,sarif}")
    og.add_argument("--format", choices=["md", "json", "sarif"], default="md",
                    help="stdout format (default md)")

    p.add_argument("--check-tools", action="store_true",
                   help="list external tools and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.check_tools:
        _print_tool_audit()
        return 0

    if args.target and args.domain and args.target != args.domain:
        print(f"error: two different targets given ({args.domain!r} and "
              f"{args.target!r}); pass only one.", file=sys.stderr)
        return 2
    raw_target = args.target or args.domain
    if not raw_target:
        print("error: a target is required. Example: bounty-recon -t example.com --all",
              file=sys.stderr)
        return 2

    # Accept a URL or a bare host; the pipeline works on the host.
    target = _scope._host_of(raw_target) or raw_target

    sc = _build_scope(args)
    if sc.is_empty:
        # No explicit scope: auto-scope to EXACTLY this target (apex + sub-domains).
        # Still default-deny for everything else — the named target is the
        # authorization signal for a single-site scan.
        sc = _scope.Scope.from_lines([target], source=f"<auto:{target}>")
        print(f"[i] no scope given — auto-scoped to '{target}' (and its sub-domains).",
              file=sys.stderr)
    if not sc.allows(target):
        print(f"error: target {target!r} is not in scope "
              f"({sc.reason(target)}).", file=sys.stderr)
        return 2

    auth_a = _parse_headers(args.header, args.cookie)
    auth_b = _parse_headers(args.header_b, args.cookie_b)

    # Interactive browser login: capture a live session cookie (and optionally a
    # second identity) instead of pasting one by hand. Scope-filtered in login.py.
    if args.login or args.login_b:
        from bounty_recon.core.login import capture_session, cookies_to_header
        start = args.login_url or f"https://{target}/"

        def _capture(label):
            ck = capture_session(start, sc.allows, headless=args.login_headless,
                                 log=lambda m: print(m, file=sys.stderr), label=label)
            if not ck:
                print(f"[!] login ({label}) captured no in-scope cookies — did the "
                      "login complete? Continuing unauthenticated.", file=sys.stderr)
                return None
            print(f"[i] captured {len(ck)} in-scope cookie(s) from login ({label}): "
                  f"{', '.join(list(ck)[:6])}{' …' if len(ck) > 6 else ''}",
                  file=sys.stderr)
            return cookies_to_header(ck)

        try:
            if args.login:
                hdr = _capture("A")
                if hdr and "Cookie" not in auth_a:
                    auth_a["Cookie"] = hdr
                elif hdr:
                    print("[i] --cookie already set; keeping it over the login cookie.",
                          file=sys.stderr)
            if args.login_b:
                hdr_b = _capture("B")
                if hdr_b and "Cookie" not in auth_b:
                    auth_b["Cookie"] = hdr_b
                elif hdr_b:
                    print("[i] --cookie-b already set; keeping it over the login cookie.",
                          file=sys.stderr)
        except (RuntimeError, ValueError) as e:
            print(f"error: --login: {e}", file=sys.stderr)
            return 2

    configure_http(threads=args.threads, rate=args.rate,
                   auth_headers=auth_a, auth_headers_b=auth_b)
    if auth_a:
        print(f"[i] authenticated session active ({len(auth_a)} header(s) on every "
              f"request).", file=sys.stderr)
    if auth_b:
        print("[i] second identity configured — two-session BOLA confirmation enabled.",
              file=sys.stderr)

    # Parse any supplied raw HTTP requests (POST/JSON body SQLi surface).
    post_targets = []
    for rf in (args.request_file or []):
        try:
            req = parse_raw_request(Path(rf).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"error: --request-file {rf!r}: {e}", file=sys.stderr)
            return 2
        host = _scope._host_of(req["url"])
        if host and not sc.allows(host):
            print(f"error: request-file {rf!r} host {host!r} is not in scope "
                  f"({sc.reason(host)}).", file=sys.stderr)
            return 2
        post_targets.append(req)
    if post_targets and not (args.active or args.all or args.deep):
        print("[i] --request-file supplied but not --active: body-SQLi payloads "
              "will NOT be sent. Add --active to test them.", file=sys.stderr)

    # --deep = --all PLUS the external discovery orchestrators (full vision).
    allmode = args.all or args.deep
    # --all / --deep are the one-touch switches: recon + every detector + files.
    out_prefix = args.out or (target if allmode else None)

    cfg = ScanConfig(
        domain=target,
        enum_subs=not args.no_subs,
        run_nuclei=args.nuclei or allmode,
        harvest_urls=(args.crawl or args.dalfox or args.active or allmode
                      or args.jsluice or args.arjun or args.kiterunner or args.trufflehog),
        run_dalfox=args.dalfox or allmode,
        active=args.active or allmode,
        run_cve=args.cve or allmode,
        content=args.content or allmode,
        run_sqlmap=args.sqlmap or allmode,
        run_jsluice=args.jsluice or allmode,
        run_arjun=args.arjun or allmode,
        run_kiterunner=args.kiterunner or allmode,
        kiterunner_timeout=args.kiterunner_timeout,
        run_trufflehog=args.trufflehog or allmode,
        import_files=(args.burp or []) + (args.urls or []),
        post_targets=post_targets,
        max_hosts=args.max_hosts,
        log=lambda m: print(m, file=sys.stderr),
    )

    result = run_scan(cfg, sc)
    result.findings = dedup_findings(result.findings)

    renderers = {"md": render_markdown, "json": render_json, "sarif": render_sarif}
    print(renderers[args.format](result))

    if out_prefix:
        Path(f"{out_prefix}.md").write_text(render_markdown(result), encoding="utf-8")
        Path(f"{out_prefix}.json").write_text(render_json(result), encoding="utf-8")
        Path(f"{out_prefix}.sarif").write_text(render_sarif(result), encoding="utf-8")
        print(f"[+] wrote {out_prefix}.{{md,json,sarif}}", file=sys.stderr)

    counts = result.counts()
    return 1 if (counts["Critical"] or counts["High"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
