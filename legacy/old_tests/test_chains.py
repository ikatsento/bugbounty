"""v5.4: auto-chaining engine — chains fire only when their prerequisites are present."""

import bounty_recon as b


def test_chains_json_loads():
    chains = b.load_attack_chains()
    assert isinstance(chains, list) and len(chains) >= 5
    for ch in chains:
        assert "id" in ch and "name" in ch and "severity" in ch
        assert ch.get("requires") or ch.get("requires_any")


def test_empty_findings_fire_no_chains():
    assert b.build_attack_chains([]) == []


def test_requires_all_must_be_present():
    # ssrf-cloud-rce requires exactly {ssrf}
    fired = {c["id"] for c in b.build_attack_chains([{"category": "ssrf"}])}
    assert "ssrf-cloud-rce" in fired


def test_requires_any_matches_one():
    # xss-ato uses requires_any [xss, xss-dalfox]
    fired = {c["id"] for c in b.build_attack_chains([{"category": "xss-dalfox"}])}
    assert "xss-ato" in fired


def test_confirmed_cve_chain_and_sort_order():
    findings = [{"category": "open-port"}, {"category": "cve-confirmed"}]
    chains = b.build_attack_chains(findings)
    ids = [c["id"] for c in chains]
    assert "confirmed-cve-exploit" in ids and "open-port-pivot" in ids
    # highest severity first (Critical before Medium)
    sevs = [b.SEV_ORDER[c["severity"]] for c in chains]
    assert sevs == sorted(sevs)


def test_matched_on_is_reported():
    chains = b.build_attack_chains([{"category": "idor"}])
    idor = [c for c in chains if c["id"] == "idor-mass-data"][0]
    assert idor["matched_on"] == ["idor"]
