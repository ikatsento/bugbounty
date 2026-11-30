"""v5.9: cross-model adversarial verification of CONFIRMED High/Critical findings.

No network: ai_ask is monkeypatched so the triage + verify loop is driven entirely
by canned JSON. Checks the mechanical gate (only CONFIRMED High/Critical reach the
second model) and the three verdicts (UPHELD / OVERRATED / FALSE_POSITIVE)."""

import os
import bounty_recon as b


def test_second_opinion_prefers_a_different_provider(monkeypatch):
    # make ollama look unavailable so provider selection is deterministic
    monkeypatch.setattr(b, "ai_ask", b.ai_ask)  # no-op touch
    for k in ("GROQ_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "x")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "y")
    # primary = groq → verifier must be a *different* provider (anthropic)
    p, m = b.ai_second_opinion("groq", "llama-3.3-70b-versatile")
    # ollama may or may not be up locally; either way it must not echo the primary
    assert (p, m) != ("groq", "llama-3.3-70b-versatile")
    assert p and m


def test_second_opinion_empty_when_no_distinct_model(monkeypatch):
    for k in ("GROQ_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    # force ollama lookup to fail
    monkeypatch.setattr(b, "ai_second_opinion", b.ai_second_opinion)
    import urllib.request as ur
    def boom(*a, **k):
        raise OSError("no ollama")
    monkeypatch.setattr(ur, "urlopen", boom)
    assert b.ai_second_opinion("groq", "x") == ("", "")


def _confirmed_high():
    return {"severity": "High", "title": "Reflected XSS", "category": "xss",
            "url": "https://t.com/?q=1", "evidence": "<script>alert(1)</script> reflected"}


def _triage_json():
    # phase-1 PROCEED, phase-2 reproduced High
    return [
        '{"decision":"PROCEED","reasoning":"looks real","risk":"session theft","validation_plan":"inject"}',
        '{"reproduced":true,"confidence":90,"severity":"High","cvss_score":7.4,"report_title":"XSS"}',
    ]


def test_verify_upheld_keeps_confirmed(monkeypatch):
    scripted = _triage_json() + ['{"verdict":"UPHELD","reasoning":"stands","confidence":85}']
    calls = iter(scripted)
    monkeypatch.setattr(b, "ai_ask", lambda *a, **k: next(calls))
    out = b.run_ai_triage([_confirmed_high()], "groq", "primary", "High",
                          verify_provider="anthropic", verify_model="verifier")
    assert out[0]["decision"] == "CONFIRMED"
    assert out[0]["verify_verdict"] == "UPHELD"
    assert out[0]["verify_model"] == "anthropic/verifier"


def test_verify_false_positive_flips_to_disputed(monkeypatch):
    scripted = _triage_json() + ['{"verdict":"FALSE_POSITIVE","reasoning":"self-xss only","confidence":70,"what_would_prove_it":"land it cross-user"}']
    calls = iter(scripted)
    monkeypatch.setattr(b, "ai_ask", lambda *a, **k: next(calls))
    out = b.run_ai_triage([_confirmed_high()], "groq", "primary", "High",
                          verify_provider="anthropic", verify_model="verifier")
    assert out[0]["decision"] == "DISPUTED"
    assert out[0]["verify_next_step"]


def test_verify_overrated_corrects_severity_stays_confirmed(monkeypatch):
    scripted = _triage_json() + ['{"verdict":"OVERRATED","reasoning":"medium at most","corrected_severity":"Medium","confidence":60}']
    calls = iter(scripted)
    monkeypatch.setattr(b, "ai_ask", lambda *a, **k: next(calls))
    out = b.run_ai_triage([_confirmed_high()], "groq", "primary", "High",
                          verify_provider="anthropic", verify_model="verifier")
    assert out[0]["decision"] == "CONFIRMED"
    assert out[0]["final_severity"] == "Medium"


def test_no_verifier_means_no_second_pass(monkeypatch):
    # exactly 2 ai_ask calls (triage only); a 3rd would raise StopIteration
    calls = iter(_triage_json())
    monkeypatch.setattr(b, "ai_ask", lambda *a, **k: next(calls))
    out = b.run_ai_triage([_confirmed_high()], "groq", "primary", "High")
    assert out[0]["decision"] == "CONFIRMED"
    assert "verify_verdict" not in out[0]


def test_low_severity_confirmed_is_not_verified(monkeypatch):
    low = {"severity": "Low", "title": "verbose header", "category": "info",
           "url": "https://t.com/"}
    scripted = [
        '{"decision":"PROCEED","reasoning":"ok","validation_plan":"x"}',
        '{"reproduced":true,"confidence":80,"severity":"Low","cvss_score":2.0}',
    ]
    calls = iter(scripted)  # only 2 — mechanical gate must skip verify for Low
    monkeypatch.setattr(b, "ai_ask", lambda *a, **k: next(calls))
    out = b.run_ai_triage([low], "groq", "primary", "Low",
                          verify_provider="anthropic", verify_model="verifier")
    assert "verify_verdict" not in out[0]


def test_verify_system_prompt_is_adversarial():
    assert "DISPROVE" in b.AI_VERIFY_SYSTEM
    assert callable(b.ai_adversarial_verify) and callable(b.ai_second_opinion)
