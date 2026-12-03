"""v5.6 false-positive hardening regressions.

Each test pins a severity/confirmation decision that a live run (or the v5.6
audit) showed was previously overclaimed. One wrong answer here = a reintroduced
false positive, so these are deliberately strict.
"""

import bounty_recon as b


# ── SSRF: a dispatched OOB probe is Info, NOT High, until the listener fires ──
def test_ssrf_dispatch_is_info_not_high(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, {}, b""))
    f = b.deep_ssrf_param("https://t/?x=1", "x", "https://oob.test", active=True)
    assert f is not None
    assert f["severity"] == "Info"          # was High — pure dispatch is not a finding
    assert f["category"] == "ssrf"
    assert "CONFIRM" in f["title"]


def test_ssrf_inactive_returns_nothing(monkeypatch):
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (200, {}, b""))
    assert b.deep_ssrf_param("https://t/?x=1", "x", "https://oob.test", active=False) is None


# ── Prototype pollution: reflection alone is a Low LEAD, never a High ────────
def test_pp_reflection_only_is_low_lead(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", False)   # no behavioural oracle
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (
        200, {"content-type": "application/json"}, b'{"error":"unknown key bountytest"}'))
    f = b.detect_prototype_pollution("https://t/api")
    hit = [x for x in f if x["category"] == "prototype-pollution" and "echoed" in x["title"]]
    assert hit and hit[0]["severity"] == "Low"
    assert "NOT pollution" in hit[0]["title"]


# ── Prototype pollution: the json-spaces gadget is a CONFIRMED High ──────────
def test_pp_json_spaces_oracle_confirms_high(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    calls = {"n": 0}

    def fake_get(url, *a, **k):
        calls["n"] += 1
        # 1: baseline (minified, width 0) · 2: pollute · 3: clean re-fetch (width 7)
        if calls["n"] == 3:
            return (200, {"content-type": "application/json"},
                    b'{\n       "a": 1\n}')          # 7-space indent appeared
        return (200, {"content-type": "application/json"}, b'{"a":1}')

    monkeypatch.setattr(b, "http_get", fake_get)
    f = b.detect_prototype_pollution("https://t/api")
    hit = [x for x in f if x["category"] == "prototype-pollution" and x["severity"] == "High"]
    assert hit, "json-spaces indentation change must confirm server-side PP"
    assert "json spaces" in hit[0]["title"]
    assert "→7" in hit[0]["evidence"] or "0→7" in hit[0]["evidence"]


def test_pp_stable_formatting_is_not_flagged(monkeypatch):
    # Indentation that does NOT change after pollution = no finding (no FP).
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    monkeypatch.setattr(b, "http_get", lambda *a, **k: (
        200, {"content-type": "application/json"}, b'{"a":1}'))   # always minified
    f = b.detect_prototype_pollution("https://t/api")
    assert not [x for x in f if x["severity"] == "High"]


def test_json_indent_width():
    assert b._json_indent_width(b'{"a":1}') == 0
    assert b._json_indent_width(b'{\n       "a": 1\n}') == 7
    assert b._json_indent_width(b'{\n  "a": 1\n}') == 2
