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


# ── v5.0: status-change bypass (the "403 → 302" signal) ─────────────────────
def test_status_change_bypass_fires_only_on_denied_baseline():
    # a blocked 403/401 that becomes 3xx/405/5xx = a different code path reached
    assert b._status_change_bypass(403, 302) is True
    assert b._status_change_bypass(403, 301) is True
    assert b._status_change_bypass(403, 405) is True
    assert b._status_change_bypass(403, 500) is True
    assert b._status_change_bypass(401, 307) is True
    # no change / not a tracked code / baseline not denied → not a signal
    assert b._status_change_bypass(403, 403) is False
    assert b._status_change_bypass(403, 404) is False   # 404 is not in the change set
    assert b._status_change_bypass(200, 302) is False   # baseline must be 401/403
    assert b._status_change_bypass(302, 200) is False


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
