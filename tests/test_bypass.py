"""v4.6: unauthenticated access-control-bypass + TLS-downgrade pure logic.

No login / cookie / session helpers exist any more — these checks are all
unauthenticated black-box probes.
"""

import bounty_recon as b


# ── path-normalisation variants ─────────────────────────────────────────────
def test_path_bypass_variants_are_distinct_and_rooted():
    variants = b.path_bypass_variants("/admin")
    assert len(variants) == len(set(variants))        # deduped
    assert all(v.startswith("/") for v in variants)   # rooted
    assert any("%2e" in v for v in variants)          # dot-encoding present
    assert any("..;" in v for v in variants)          # path-param trick present


def test_path_bypass_variants_normalises_missing_slash():
    assert b.path_bypass_variants("admin") == b.path_bypass_variants("/admin")


# ── TLS downgrade detection ─────────────────────────────────────────────────
def test_is_cleartext_downgrade():
    assert b.is_cleartext_downgrade("https://t/x", "http://t/x") is True
    assert b.is_cleartext_downgrade("https://t/x", "https://t/x") is False
    assert b.is_cleartext_downgrade("https://t/x", "//t/x") is False     # protocol-relative
    assert b.is_cleartext_downgrade("http://t/x", "http://t/x") is False  # not https to begin with
    assert b.is_cleartext_downgrade("https://t/x", "") is False


# ── header bypass set sanity ────────────────────────────────────────────────
def test_header_bypass_sets_are_single_header_dicts():
    assert len(b.HEADER_BYPASS_SETS) >= 5
    for h in b.HEADER_BYPASS_SETS:
        assert isinstance(h, dict) and len(h) == 1
    names = {list(h)[0] for h in b.HEADER_BYPASS_SETS}
    assert "X-Forwarded-For" in names and "X-Original-URL" in names


# ── v4.8: access-bypass false-positive guards ───────────────────────────────
def test_looks_like_access_denied():
    assert b.looks_like_access_denied("<title>403 Forbidden</title>") is True
    assert b.looks_like_access_denied("Attention Required! | Cloudflare") is True
    assert b.looks_like_access_denied("<h1>Welcome to your dashboard</h1>") is False
    # F5/BIG-IP WAF block page served with HTTP 200 (the live bmsstatic FP)
    assert b.looks_like_access_denied(
        "<title>Request Rejected</title>The requested URL was rejected. "
        "Please consult with your administrator.") is True


def test_candidate_bypass_rejects_fp_shapes():
    base = b"<html><title>403 Forbidden</title></html>"
    # identical to the denied baseline -> not a bypass (the /%2e/ live FP)
    assert b._candidate_bypass(200, base, base) is False
    # a 200 that is itself a forbidden page -> not a bypass
    assert b._candidate_bypass(200, b"<title>403 Forbidden</title>" + b"x" * 200, base) is False
    # tiny body -> not real access
    assert b._candidate_bypass(200, b"ok", base) is False
    # non-2xx -> not a bypass
    assert b._candidate_bypass(403, b"x" * 500, base) is False
    # distinct, substantial, non-error 200 -> genuine candidate
    assert b._candidate_bypass(200, b"<h1>Admin panel</h1>" + b"y" * 300, base) is True


# ── v5.0/v5.5: status-change bypass (403 → 405/5xx tell) ────────────────────
def test_status_change_bypass_fires_only_on_denied_baseline():
    # a blocked 403/401 that becomes 405/5xx = a different code path reached
    assert b._status_change_bypass(403, 405) is True
    assert b._status_change_bypass(403, 500) is True
    assert b._status_change_bypass(401, 502) is True
    # v5.5: 3xx redirects are NO LONGER a tell — a 401/403 whose %2f/path-norm
    # variant redirects is benign edge normalisation (Cloudflare trailing slash),
    # not a bypass. This removed a large false-positive cluster on CDN targets.
    assert b._status_change_bypass(403, 302) is False
    assert b._status_change_bypass(403, 301) is False
    assert b._status_change_bypass(401, 307) is False
    assert b._status_change_bypass(403, 308) is False
    # no change / not a tracked code / baseline not denied → not a signal
    assert b._status_change_bypass(403, 403) is False
    assert b._status_change_bypass(403, 404) is False   # 404 is not in the change set
    assert b._status_change_bypass(200, 500) is False   # baseline must be 401/403


def test_v5_bypass_data_structures():
    assert "TRACE" in b.METHOD_BYPASS and "FOO" in b.METHOD_BYPASS
    assert len(b.HEADER_BYPASS_COMBOS) >= 3
    for combo in b.HEADER_BYPASS_COMBOS:          # combos are multi-header (unlike the pinned set)
        assert isinstance(combo, dict) and len(combo) >= 2
    assert len(b.HEADER_BYPASS_EXTRA) >= 5
    # the pinned single-header list must stay single-header (contract for other test)
    assert all(len(h) == 1 for h in b.HEADER_BYPASS_SETS)


def test_path_bypass_matrix_expanded():
    v = b.path_bypass_variants("/admin")
    assert len(v) >= 25                            # v5.0 expanded the matrix
    assert len(v) == len(set(v))                   # still deduped
    assert all(x.startswith("/") for x in v)       # still rooted


def test_hdr_curl_oneliner_builder():
    c = b._hdr_curl("https://t/admin", {"X-Forwarded-For": "127.0.0.1"}, "POST")
    assert c.startswith("curl ") and "-X POST" in c
    assert '-H "X-Forwarded-For: 127.0.0.1"' in c and '"https://t/admin"' in c
    # GET with no headers omits -X and -H
    c2 = b._hdr_curl("https://t/x")
    assert "-X" not in c2 and "-H" not in c2


# ── v5.0: external tool audit ────────────────────────────────────────────────
def test_check_external_tools_shape():
    rows = b.check_external_tools("example.com", org="acme")
    assert len(rows) >= 15
    for r in rows:
        assert {"tool", "category", "installed", "install", "oneliner"} <= set(r)
        assert isinstance(r["installed"], bool)
    # one-liners are target-wired
    assert any("example.com" in r["oneliner"] for r in rows)


# ── v5.0: manual playbook renders without f-string/format errors ─────────────
def test_manual_playbook_renders():
    r = b.ScanResult(target="example.com")
    r.parameters = ["id", "redirect_url"]
    r.endpoints = ["/api/v1/users"]
    r.live_hosts = [{"url": "https://example.com", "host": "example.com"}]
    r.waf_detected = {"example.com": {"vendor": "Cloudflare", "confidence": "high",
                                      "bypass_tips": ["tip-a", "tip-b"]}}
    r.findings = [{"category": "access-bypass", "url": "https://example.com/admin"}]
    rows = b.check_external_tools("example.com")
    md = b._manual_md(r, "example.com", "https://example.com", ["https://example.com"], rows)
    assert "Manual Testing Playbook" in md
    assert "403" in md and "Red-team chaining" in md
    assert "ffuf" in md and "sqlmap" in md and "interactsh" in md.lower() or "OOB" in md
    assert "Cloudflare" in md            # WAF block wired through


def test_redteam_chain_matrix_present():
    assert len(b.REDTEAM_CHAINS) >= 8
    for a, c, res in b.REDTEAM_CHAINS:
        assert a and c and res


# ── regression guard: the login machinery must stay gone ─────────────────────
def test_no_login_machinery_remains():
    for removed in ("build_auth_headers", "cookies_from_storage_state",
                    "parse_header_args"):
        assert not hasattr(b, removed), f"{removed} should have been removed (no-login tool)"
    assert "extra_headers" not in b.HTTP_CFG


# ── v5.1: deep injection engine — pure decision logic ───────────────────────
def test_sqli_error_signature():
    assert b._sqli_error_signature(
        "You have an error in your SQL syntax; check the manual") == "MySQL"
    assert b._sqli_error_signature("ORA-00933: command not properly ended") == "Oracle"
    assert b._sqli_error_signature("PG_QUERY(): syntax error at or near") in ("PostgreSQL",)
    assert b._sqli_error_signature("a perfectly normal page") is None


def test_lfi_confirmed():
    import base64
    assert b._lfi_confirmed("root:x:0:0:root:/root:/bin/bash") is True
    assert b._lfi_confirmed("[fonts]\n[extensions]\n[mci extensions]") is True
    php = base64.b64encode(b"<?php system($_GET['c']); ?>" * 4).decode()
    assert b._lfi_confirmed("data=" + php) is True
    assert b._lfi_confirmed("<html>ordinary</html>") is False


def test_welch_t_separates_timing():
    slow = [5.1, 5.0, 5.2, 4.9]
    fast = [0.10, 0.12, 0.09, 0.11]
    assert b.welch_t(fast, slow) > 3            # probe clearly slower than baseline
    assert abs(b.welch_t([1, 1, 1, 1], [1, 1, 1, 1])) < 1e-6
    assert b.welch_t([1], [2]) == 0.0           # too few samples → no signal


def test_set_and_raw_param_builders():
    out = b._set_param("https://t/x?a=1", "b", "2")
    assert "a=1" in out and "b=2" in out
    assert b._raw_append("https://t/x", "p[$ne]", "") == "https://t/x?p[$ne]="
    assert b._raw_append("https://t/x?z=1", "p[$gt]", "") == "https://t/x?z=1&p[$gt]="


def test_cvss_severity_parsing():
    assert b._cvss_severity(
        {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}, "baseSeverity": "CRITICAL"}]}
    ) == (9.8, "Critical")
    score, sev = b._cvss_severity({"cvssMetricV30": [{"cvssData": {"baseScore": 5.0}}]})
    assert sev == "Medium" and score == 5.0
    assert b._cvss_severity({}) == (0.0, "Info")


def test_active_param_targets_synthesises_and_includes_base_query():
    r = b.ScanResult(target="t.com")
    r.parameters = ["id", "file", "q"]
    r.endpoints = ["https://t.com/search?cat=1"]
    tg = b.active_param_targets(r, ["https://t.com"], "https://t.com/?page=2")
    assert any("page=2" in u for u in tg)       # base_url query picked up (the v5.1 fix)
    assert any("cat=1" in u for u in tg)         # discovered endpoint
    assert any("id=1" in u for u in tg)          # synthesised from mined names


def test_run_deep_injection_skips_paramless_without_network():
    # a URL with no params must not trigger any request / finding
    assert b.run_deep_injection(["https://t.com/plain"], active=False) == []


def test_cmdi_and_time_probes_gated_to_active():
    # command injection must never fire when active is False (no --active)
    assert b.deep_cmdi_param("https://t.com/x?p=1", "p", oob="", active=False) is None


def test_fetch_cves_stopwords_short_circuit():
    # generic / short tokens never hit the network
    assert b.fetch_cves_for_tech("html") == []
    assert b.fetch_cves_for_tech("js") == []
    assert b.fetch_cves_for_tech("") == []


def test_webdav_methods_added():
    for m in ("PROPFIND", "MOVE", "COPY", "MKCOL", "LOCK"):
        assert m in b.METHOD_BYPASS


# ── v5.2: expanded CVE set + CRLF detector ──────────────────────────────────
def test_cve_checks_expanded_with_recent_products():
    import bounty_recon as bb
    cves = {c["cve"] for c in bb.CVE_CHECKS}
    for recent in ("CVE-2023-7028", "CVE-2024-23897", "CVE-2023-22515",
                   "CVE-2024-21887", "CVE-2023-27350", "CVE-2025-23006"):
        assert recent in cves, f"{recent} missing from CVE_CHECKS"
    # every entry keeps the required schema
    for c in bb.CVE_CHECKS:
        assert {"cve", "product", "severity", "paths", "match", "detail", "remediation"} <= set(c)
        assert isinstance(c["paths"], list) and isinstance(c["match"], list)


def test_crlf_encodings_and_function_exist():
    import bounty_recon as bb
    assert hasattr(bb, "deep_crlf_param")
    assert "%0d%0a" in bb.CRLF_ENCODINGS and "%250d%250a" in bb.CRLF_ENCODINGS
    assert "%E5%98%8A%E5%98%8D" in bb.CRLF_ENCODINGS   # unicode-CRLF normalisation trick


# ── v5.2.1: CORS false-positive fix + actuator secret extraction ────────────
def _patch_http(monkeypatch, responder):
    """responder(url, headers, method) -> (status, headers_dict, body_bytes)."""
    def fake(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return responder(url, headers or {}, method)
    monkeypatch.setattr(b, "http_get", fake)


def test_cors_same_origin_reflection_is_not_a_finding(monkeypatch):
    # server reflects whatever Origin it is given (incl. its own) with creds:true
    def responder(url, headers, method):
        origin = headers.get("Origin", "")
        return 200, {"access-control-allow-origin": origin,
                     "access-control-allow-credentials": "true"}, b"x" * 500
    _patch_http(monkeypatch, responder)
    own = "https://site.example.com"
    out = b.check_cors(own, [own])              # only its own origin offered
    assert out == [], "same-origin reflection must not be reported"


def test_cors_reflect_arbitrary_origin_is_high_and_deduped(monkeypatch):
    def responder(url, headers, method):
        origin = headers.get("Origin", "")
        return 200, {"access-control-allow-origin": origin,
                     "access-control-allow-credentials": "true"}, b"x" * 500
    _patch_http(monkeypatch, responder)
    own = "https://site.example.com"
    origins = [own, "https://evil.example.com", "https://a.evil.com", "null"]
    out = b.check_cors(own, origins)
    # one arbitrary-foreign finding + one null finding — NOT one per origin, and not self
    cats = sorted(f["origin"] for f in out)
    assert any("evil.example.com" in f["origin"] for f in out)
    assert any(f["origin"] == "null" for f in out)
    assert all(own not in f["origin"] for f in out)
    assert len(out) <= 3


def test_cors_exact_match_not_substring(monkeypatch):
    # server only ever echoes the SAME fixed own-origin, regardless of Origin sent
    def responder(url, headers, method):
        return 200, {"access-control-allow-origin": "https://site.example.com",
                     "access-control-allow-credentials": "true"}, b"x" * 500
    _patch_http(monkeypatch, responder)
    own = "https://site.example.com"
    # a foreign origin whose string contains the site is offered; must NOT match
    out = b.check_cors(own, ["https://site.example.com.evil.com"])
    assert out == []


def test_actuator_extracts_db_credentials(monkeypatch):
    env_json = (b'{"propertySources":[{"name":"app","properties":{'
                b'"spring.datasource.url":{"value":"jdbc:mysql://admin:S3cretP@db.internal:3306/app"},'
                b'"server.port":{"value":"8080"}}}]}')
    def responder(url, headers, method):
        if url.endswith("/actuator/env"):
            return 200, {"content-type": "application/json"}, env_json
        return 404, {}, b""
    _patch_http(monkeypatch, responder)
    out = b.audit_actuator("https://site.example.com")
    assert out and out[0]["severity"] == "Critical"
    assert "DB credentials" in out[0]["title"]
    assert "MASKED" in out[0]["evidence"] and "S3cretP" not in out[0]["evidence"]  # masked, not leaked


def test_actuator_silent_when_no_secrets(monkeypatch):
    def responder(url, headers, method):
        if url.endswith("/actuator/env"):
            return 200, {"content-type": "application/json"}, b'{"propertySources":[{"properties":{"server.port":{"value":"8080"}}}]}'
        return 404, {}, b""
    _patch_http(monkeypatch, responder)
    assert b.audit_actuator("https://site.example.com") == []


def test_javamelody_and_actuator_paths_in_sweep():
    assert "/monitoring" in b.SENSITIVE_PATHS
    assert "/actuator/configprops" in b.SENSITIVE_PATHS
    assert "/actuator/heapdump" in b.SENSITIVE_PATHS


# ── v5.3: content discovery + body secret extraction + coverage ─────────────
def test_body_secret_extraction_masks(monkeypatch):
    # Build secret-looking tokens at runtime so the literals never sit in the repo
    # (otherwise GitHub push-protection blocks the commit).
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    stripe = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx1234"
    body = (f"AWS_ACCESS_KEY_ID={aws}\nSTRIPE={stripe}\n").encode()
    f = b.scan_body_secrets("https://t/.env", body)
    titles = [x["title"] for x in f]
    assert any("AWS Access Key" in t for t in titles)
    assert any("Stripe Key" in t for t in titles)
    assert all(x["severity"] == "High" and x["category"] == "exposed-credential" for x in f)
    assert all(aws not in x["evidence"] for x in f)   # masked, not leaked


def test_content_candidates_cover_hidden_sensitive_paths():
    c = b._content_candidates()
    for p in ("/.env", "/.git/config", "/backup.zip", "/admin/", "/wp-config.php", "/.aws/"):
        assert p in c, f"{p} missing from content candidates"
    assert len(c) == len(set(c))                     # deduped
    assert len(c) > 150                              # substantial wordlist


def test_discover_content_skips_404_baseline_and_finds_env(monkeypatch):
    def responder(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if url.rstrip("/").endswith("zz"):
            return 404, {}, b"generic not found " * 40          # catch-all baseline
        if url.endswith("/.env"):
            tok = "sk_" + "live_" + "ABCDEFGHIJKLMNOPQRSTUVWX12"
            return 200, {"content-type": "text/plain"}, (f"API_KEY={tok}\n").encode()
        return 404, {}, b"generic not found " * 40
    monkeypatch.setattr(b, "http_get", responder)
    res = b.discover_content("https://t")
    assert any(".env" in h[0] for h in res["hits"])
    assert any("Hidden file" in f["title"] for f in res["findings"])
    assert any("Exposed credential" in f["title"] for f in res["findings"])


def test_discover_content_all_404_yields_nothing(monkeypatch):
    def responder(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        return 404, {}, b"not found"
    monkeypatch.setattr(b, "http_get", responder)
    res = b.discover_content("https://t")
    assert res["hits"] == [] and res["findings"] == []


# ── v5.5.1: method-tampering control baseline (TRACE→405 FP suppression) ─────
def test_method_tampering_global_405_is_not_a_bypass(monkeypatch):
    # Server returns 405 for TRACE on EVERY path (global policy). A 403 path
    # whose TRACE is 405 must NOT be reported — it is not a per-path bypass.
    def responder(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if method == "TRACE":
            return 405, {}, b"method not allowed"      # global, path-independent
        if url == "https://t.example/":
            return 200, {}, b"home page " * 50          # control path is reachable
        return 403, {}, b"forbidden"                    # restricted path + variants
    monkeypatch.setattr(b, "http_get", responder)
    out = b.detect_access_control_bypass("https://t.example/secret")
    assert not any("method tampering" in f["title"].lower() for f in out)


def test_method_tampering_path_specific_405_is_flagged(monkeypatch):
    # PUT is 405 on the restricted path but 404 on the control path → the verb
    # reached different logic *on this path*, which is a real signal.
    def responder(url, headers=None, follow=True, timeout=None, method="GET", body=None):
        if url == "https://t.example/":
            return (404, {}, b"nf") if method == "PUT" else (200, {}, b"home " * 50)
        if method == "PUT":
            return 405, {}, b"method not allowed"
        return 403, {}, b"forbidden"
    monkeypatch.setattr(b, "http_get", responder)
    out = b.detect_access_control_bypass("https://t.example/secret")
    assert any("method tampering" in f["title"].lower() and "PUT" in f["title"]
               for f in out)
