"""Scan orchestration: scope -> recon -> detect -> tool orchestration -> report."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from bounty_recon import scope as _scope
from bounty_recon.core.http import close_client
from bounty_recon.core.models import ScanResult
from bounty_recon import cve as cve_engine
from bounty_recon.detect import ACTIVE_DETECTORS, PASSIVE_DETECTORS
from bounty_recon.orchestrate.nuclei import run_nuclei
from bounty_recon.orchestrate.dalfox import run_dalfox
from bounty_recon.orchestrate.urls import harvest_urls
from bounty_recon.recon import (
    check_live,
    enum_subdomains,
    parameterized,
    resolve_dns,
    surface_map,
)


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
    max_hosts: int = 25
    max_dalfox_urls: int = 150
    max_active_urls: int = 150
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

        # 3. Live-host probing.
        _log(cfg, "[*] Probing for live hosts...")
        candidates = result.subdomains or [cfg.domain]
        live = check_live(candidates)
        result.live_hosts = live[: cfg.max_hosts]
        _log(cfg, f"    {len(result.live_hosts)} live host(s)")

        live_urls = [h["url"] for h in result.live_hosts]

        # 3b. URL harvest (gau + katana) -> param discovery -> surface map.
        param_urls: list[str] = []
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

        # 4. Passive native detectors (header posture, CORS, secrets, exposures).
        if cfg.run_detectors and live_urls:
            _log(cfg, "[*] Running passive detectors...")
            for name, fn in PASSIVE_DETECTORS.items():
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

        # 4c. Active (payload-sending) detectors over parameterized URLs.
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
    finally:
        close_client()
        _scope.set_active(None)

    result.summary = {"counts": result.counts()}
    return result
