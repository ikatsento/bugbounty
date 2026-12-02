"""Scan orchestration: scope -> recon -> detect -> tool orchestration -> report."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from bounty_recon import scope as _scope
from bounty_recon.core.http import close_client
from bounty_recon.core.models import Finding, ScanResult
from bounty_recon import cve as cve_engine
from bounty_recon.detect import (
    ACTIVE_DETECTORS,
    ACTIVE_URL_DETECTORS,
    HOST_DETECTORS,
    PASSIVE_DETECTORS,
)
from bounty_recon.detect import exposures as _exposures
from bounty_recon.detect import sqli as _sqli
from bounty_recon.orchestrate.nuclei import run_nuclei
from bounty_recon.orchestrate.dalfox import run_dalfox
from bounty_recon.orchestrate.sqlmap import run_sqlmap
from bounty_recon.orchestrate.ffuf import run_ffuf
from bounty_recon.orchestrate.burp import import_urls
from bounty_recon.orchestrate.urls import harvest_urls
from bounty_recon.orchestrate.jsluice import run_jsluice
from bounty_recon.orchestrate.arjun import run_arjun
from bounty_recon.orchestrate.kiterunner import run_kiterunner
from bounty_recon.orchestrate.trufflehog import run_trufflehog
from bounty_recon.recon import (
    check_live,
    enum_subdomains,
    parameterized,
    resolve_dns,
    surface_map,
)
from bounty_recon.recon.dns import check_dns_takeover
from bounty_recon.recon.params import classify_url
from bounty_recon.recon import jsintel
from bounty_recon.recon import forms as _forms


@dataclass
class ScanConfig:
    domain: str
    enum_subs: bool = True
    run_detectors: bool = True
    run_nuclei: bool = False
    harvest_urls: bool = False
    run_dalfox: bool = False
    active: bool = False          # enable payload-sending native detectors
    run_cve: bool = False         # version-aware CVE fingerprinting
    content: bool = False         # content discovery (ffuf / native brute)
    run_sqlmap: bool = False      # sqlmap over SQLi-class candidates
    run_jsluice: bool = False     # deep JS mining (endpoints + secrets)
    run_arjun: bool = False       # hidden HTTP param discovery
    run_kiterunner: bool = False  # API route brute-force
    kiterunner_timeout: int = 300  # per-run cap for kiterunner (seconds)
    run_trufflehog: bool = False  # verified secret scanning of JS
    import_files: list = field(default_factory=list)  # Burp XML / URL-list files
    post_targets: list = field(default_factory=list)  # request dicts (POST/JSON body SQLi)
    discover_forms: bool = True   # auto-find POST forms / JS posts for body-SQLi
    max_hosts: int = 25
    max_dalfox_urls: int = 150
    max_active_urls: int = 150
    max_sqlmap_urls: int = 3
    log: Callable[[str], None] = field(default=print)


def _log(cfg: ScanConfig, msg: str) -> None:
    if cfg.log:
        cfg.log(msg)


def run_scan(cfg: ScanConfig, sc: _scope.Scope) -> ScanResult:
    """Execute a full scan under an explicit, non-empty scope."""
    if sc.is_empty:
        raise _scope.ScopeError("refusing to scan with an empty scope")
    _scope.set_active(sc)

    result = ScanResult(target=cfg.domain, scope_source=sc.source)
    try:
        # 1. Subdomain enumeration (passive), filtered to in-scope only.
        if cfg.enum_subs:
            _log(cfg, "[*] Enumerating sub-domains (passive sources)...")
            subs = enum_subdomains(cfg.domain)
            result.subdomains = [s for s in subs if sc.allows(s)]
            dropped = len(subs) - len(result.subdomains)
            _log(cfg, f"    {len(result.subdomains)} in scope"
                      + (f" ({dropped} dropped as out-of-scope)" if dropped else ""))
        else:
            result.subdomains = [cfg.domain] if sc.allows(cfg.domain) else []

        # 2. DNS resolution.
        if result.subdomains:
            result.dns_records = resolve_dns(result.subdomains)

        # 2b. Dangling-CNAME / sub-domain takeover.
        for host, rec in result.dns_records.items():
            cnames = rec.get("CNAME") or []
            if not cnames:
                continue
            try:
                hit = check_dns_takeover(host, cnames)
            except Exception:
                hit = None
            if hit:
                result.add(Finding(
                    severity="High", title=f"Possible sub-domain takeover: {host}",
                    target=f"https://{host}", confidence="firm", detector="recon.takeover",
                    evidence=f"CNAME {hit['cname']} -> unclaimed {hit['service']} "
                             f"(fingerprint: {hit['fingerprint']!r}).",
                    remediation="Remove the dangling DNS record or reclaim the service.",
                    cwe="CWE-350", tags=["takeover", "dns"]))

        # 3. Live-host probing.
        _log(cfg, "[*] Probing for live hosts...")
        candidates = result.subdomains or [cfg.domain]
        live = check_live(candidates)
        result.live_hosts = live[: cfg.max_hosts]
        _log(cfg, f"    {len(result.live_hosts)} live host(s)")

        live_urls = [h["url"] for h in result.live_hosts]

        # 3b. URL harvest (gau + katana) -> param discovery -> surface map.
        param_urls: list[str] = []
        js_files: list[str] = []
        if cfg.harvest_urls and live_urls:
            _log(cfg, "[*] Harvesting URLs (gau + katana)...")
            urls, umeta = harvest_urls(cfg.domain, live_urls)
            result.tool_runs.append(umeta)
            result.endpoints = urls
            param_urls = parameterized(urls)
            result.parameters = param_urls
            result.surface = surface_map(urls)
            _log(cfg, f"    {len(urls)} URL(s), {len(param_urls)} with parameters; "
                      f"surface classes: {', '.join(result.surface) or 'none'}")

        # 3b2. Import authenticated / Burp URLs (the session-gated surface).
        imported: list[str] = []
        if cfg.import_files:
            imported, imeta = import_urls(cfg.import_files)
            result.tool_runs.append(imeta)
            if imported:
                result.endpoints = sorted(set(result.endpoints) | set(imported))
                ip = parameterized(imported)
                param_urls = list(dict.fromkeys(param_urls + ip))
                result.parameters = param_urls
                for u in imported:
                    for cls in classify_url(u):
                        result.surface.setdefault(cls, [])
                        if u not in result.surface[cls] and len(result.surface[cls]) < 25:
                            result.surface[cls].append(u)
            _log(cfg, f"[*] Imported {len(imported)} in-scope URL(s) from "
                      f"{len(cfg.import_files)} file(s); {len(parameterized(imported))} with params")

        # 3c. Content discovery (ffuf / native) — expand surface with hidden paths.
        probe_urls = list(dict.fromkeys(live_urls + imported))
        if cfg.content and live_urls:
            _log(cfg, "[*] Content discovery (brute-forcing hidden paths)...")
            discovered: list[str] = []
            for base in live_urls[:5]:
                urls, dmeta = run_ffuf(base)
                result.tool_runs.append(dmeta)
                discovered += urls
            discovered = sorted(set(discovered))
            result.endpoints = sorted(set(result.endpoints) | set(discovered))
            # discovered URLs become probe targets; param-bearing ones join the surface
            probe_urls = list(dict.fromkeys(live_urls + discovered))
            new_params = parameterized(discovered)
            if new_params:
                param_urls = list(dict.fromkeys(param_urls + new_params))
                for u in new_params:
                    for cls in classify_url(u):
                        result.surface.setdefault(cls, [])
                        if u not in result.surface[cls] and len(result.surface[cls]) < 25:
                            result.surface[cls].append(u)
            _log(cfg, f"    {len(discovered)} path(s) discovered")

        # 3d. JavaScript intelligence — mine JS for hidden API endpoints,
        #     Next.js routes and referenced cloud buckets (SPA surface expander).
        if cfg.harvest_urls and live_urls:
            ji = jsintel.harvest(live_urls)
            ji_endpoints = ji.get("endpoints", [])
            js_files = ji.get("js", [])
            if ji_endpoints:
                result.endpoints = sorted(set(result.endpoints) | set(ji_endpoints))
                probe_urls = list(dict.fromkeys(probe_urls + ji_endpoints))
                jp = parameterized(ji_endpoints)
                if jp:
                    param_urls = list(dict.fromkeys(param_urls + jp))
                    result.parameters = param_urls
                for u in ji_endpoints:
                    for cls in classify_url(u):
                        result.surface.setdefault(cls, [])
                        if u not in result.surface[cls] and len(result.surface[cls]) < 25:
                            result.surface[cls].append(u)
            for b in ji.get("buckets", []):
                result.add(Finding(
                    severity="Info", title="References external cloud bucket",
                    target=b, confidence="firm", detector="recon.jsintel",
                    evidence=f"Target content references cloud storage URL {b}. "
                             "Manually verify the bucket ACL is not public (out of "
                             "scope to probe automatically).",
                    remediation="Confirm the bucket denies public list/read.",
                    cwe="CWE-200", tags=["bucket", "info-leak", "manual"]))
            if ji_endpoints or ji.get("buckets"):
                _log(cfg, f"[*] JS intel: {len(ji_endpoints)} endpoint(s), "
                          f"{len(ji.get('buckets', []))} bucket ref(s)")

        # 3f. External discovery orchestrators (jsluice / kiterunner / arjun /
        #     trufflehog). Each skips cleanly if its binary (or wordlist) is
        #     missing. Everything they find is absorbed into the probe/active/param
        #     surface, so a discovered route or param is actually TESTED.
        def _absorb(new_urls):
            nonlocal probe_urls, param_urls
            if not new_urls:
                return
            result.endpoints = sorted(set(result.endpoints) | set(new_urls))
            probe_urls = list(dict.fromkeys(probe_urls + list(new_urls)))
            newp = parameterized(list(new_urls))
            if newp:
                param_urls = list(dict.fromkeys(param_urls + newp))
                result.parameters = param_urls
            for u in new_urls:
                for cls in classify_url(u):
                    result.surface.setdefault(cls, [])
                    if u not in result.surface[cls] and len(result.surface[cls]) < 25:
                        result.surface[cls].append(u)

        if cfg.run_jsluice and js_files:
            eps, secrets, meta = run_jsluice(js_files)
            result.tool_runs.append(meta)
            _absorb(eps)
            for f in secrets:
                result.add(f)
            _log(cfg, f"[*] jsluice: {meta.get('reason') or f'{len(eps)} endpoint(s), {len(secrets)} secret(s)'}")

        if cfg.run_kiterunner and live_urls:
            _log(cfg, f"[*] kiterunner: brute-forcing API routes on {len(live_urls)} "
                      f"host(s), up to {cfg.kiterunner_timeout}s — no output until it "
                      "finishes; Ctrl-C to skip.")
            routes, meta = run_kiterunner(live_urls, timeout=cfg.kiterunner_timeout)
            result.tool_runs.append(meta)
            _absorb(routes)
            _wl = f" [{meta['wordlist']}]" if meta.get("wordlist") else ""
            _log(cfg, f"[*] kiterunner{_wl}: {meta.get('reason') or f'{len(routes)} route(s)'}")

        if cfg.run_arjun and (probe_urls or live_urls):
            hidden, meta = run_arjun(probe_urls or live_urls)
            result.tool_runs.append(meta)
            _absorb(hidden)
            _log(cfg, f"[*] arjun: {meta.get('reason') or f'{len(hidden)} hidden-param URL(s)'}")

        if cfg.run_trufflehog and js_files:
            secrets, meta = run_trufflehog(js_files)
            result.tool_runs.append(meta)
            for f in secrets:
                result.add(f)
            _log(cfg, f"[*] trufflehog: {meta.get('reason') or f'{len(secrets)} secret(s)'}")

        # 3e. Auto-discover POST request shapes (HTML forms + JS fetch/axios) so
        #     body-SQLi testing needs no hand-captured request. Explicitly supplied
        #     --request-file targets are kept and take precedence.
        post_targets = list(cfg.post_targets or [])
        if cfg.discover_forms and cfg.active and probe_urls:
            try:
                discovered = _forms.discover(probe_urls)
            except Exception:
                discovered = []
            if discovered:
                have = {(r.get("url"), r.get("body")) for r in post_targets}
                for r in discovered:
                    if (r.get("url"), r.get("body")) not in have:
                        post_targets.append(r)
                _log(cfg, f"[*] Discovered {len(discovered)} POST request shape(s) "
                          f"(forms / JS); {len(post_targets)} total to body-test")

        # 4. Passive native detectors (header posture, CORS, secrets, exposures, ...).
        if cfg.run_detectors and probe_urls:
            _log(cfg, f"[*] Running passive detectors on {len(probe_urls)} URL(s)...")
            for name, fn in PASSIVE_DETECTORS.items():
                for url in probe_urls:
                    try:
                        for f in fn(url, result):
                            result.add(f)
                    except _scope.ScopeError:
                        raise
                    except Exception:
                        pass

        # 4a. Per-host detectors (GraphQL introspection, JWT weaknesses).
        if cfg.run_detectors and live_urls:
            for name, fn in HOST_DETECTORS.items():
                for url in live_urls:
                    try:
                        for f in fn(url, result):
                            result.add(f)
                    except _scope.ScopeError:
                        raise
                    except Exception:
                        pass

        # 4b. CVE fingerprinting (version-aware) per live host.
        if cfg.run_cve and live_urls:
            _log(cfg, "[*] Fingerprinting for known CVEs...")
            before = len(result.findings)
            for url in live_urls:
                try:
                    for f in cve_engine.run(url, result):
                        result.add(f)
                except _scope.ScopeError:
                    raise
                except Exception:
                    pass
            _log(cfg, f"    CVE: {len(result.findings) - before} finding(s)/lead(s)")

        # 4c-i. Active per-URL detectors (403 bypass, host-header, XXE) over URLs.
        if cfg.active and probe_urls:
            for name, fn in ACTIVE_URL_DETECTORS.items():
                before = len(result.findings)
                for url in probe_urls[: cfg.max_active_urls]:
                    try:
                        for f in fn(url, result):
                            result.add(f)
                    except _scope.ScopeError:
                        raise
                    except Exception:
                        pass
                added = len(result.findings) - before
                if added:
                    _log(cfg, f"    {name}: {added} finding(s)")

        # 4c-ii. Active injection detectors over parameterized URLs.
        if cfg.active and param_urls:
            targets = param_urls[: cfg.max_active_urls]
            _log(cfg, f"[*] Active injection testing on {len(targets)} URL(s): "
                      f"{', '.join(ACTIVE_DETECTORS)}")
            before = len(result.findings)
            for name, fn in ACTIVE_DETECTORS.items():
                for url in targets:
                    try:
                        for f in fn(url, result):
                            result.add(f)
                    except _scope.ScopeError:
                        raise
                    except Exception:
                        pass
            _log(cfg, f"    active: {len(result.findings) - before} finding(s)")

        # 4c-iii. Active SQLi over supplied request bodies (login/JSON-API POSTs).
        #         These reach the POST-body surface that URL crawling never sees.
        if cfg.active and post_targets:
            _log(cfg, f"[*] Active body-SQLi testing on {len(post_targets)} "
                      f"request(s) (supplied + discovered)...")
            before = len(result.findings)
            for req in post_targets:
                try:
                    for f in _sqli.run(req, result):
                        result.add(f)
                except _scope.ScopeError:
                    raise
                except Exception:
                    pass
            _log(cfg, f"    body-SQLi: {len(result.findings) - before} finding(s)")

        # 5. Orchestrated tooling (nuclei).
        if cfg.run_nuclei and live_urls:
            _log(cfg, "[*] Running nuclei...")
            findings, meta = run_nuclei(live_urls)
            result.tool_runs.append(meta)
            for f in findings:
                result.add(f)
            _log(cfg, f"    nuclei: {meta.get('reason') or f'{len(findings)} finding(s)'}")

        # 6. Active XSS testing on discovered parameterized URLs (dalfox).
        if cfg.run_dalfox and param_urls:
            targets = param_urls[: cfg.max_dalfox_urls]
            _log(cfg, f"[*] Running dalfox on {len(targets)} parameterized URL(s)...")
            findings, meta = run_dalfox(targets)
            result.tool_runs.append(meta)
            for f in findings:
                result.add(f)
            _log(cfg, f"    dalfox: {meta.get('reason') or f'{len(findings)} finding(s)'}")

        # 7. sqlmap over SQLi-class candidate URLs (capped, opt-in — intrusive).
        if cfg.run_sqlmap:
            sqli_urls = result.surface.get("sqli") or param_urls
            targets = sqli_urls[: cfg.max_sqlmap_urls]
            if targets:
                _log(cfg, f"[*] Running sqlmap on {len(targets)} SQLi-candidate URL(s)...")
                before = len(result.findings)
                for url in targets:
                    findings, meta = run_sqlmap(url)
                    result.tool_runs.append(meta)
                    for f in findings:
                        result.add(f)
                _log(cfg, f"    sqlmap: {len(result.findings) - before} finding(s)")
            # sqlmap over POST/JSON request bodies (supplied + discovered) via --data.
            if post_targets:
                before = len(result.findings)
                for req in post_targets[: cfg.max_sqlmap_urls]:
                    findings, meta = run_sqlmap(req.get("url", ""),
                                                data=req.get("body") or None)
                    result.tool_runs.append(meta)
                    for f in findings:
                        result.add(f)
                _log(cfg, f"    sqlmap (bodies): "
                          f"{len(result.findings) - before} finding(s)")
    finally:
        close_client()
        _scope.set_active(None)

    result.summary = {"counts": result.counts()}
    return result
