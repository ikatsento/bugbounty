"""jsluice / arjun / kiterunner / trufflehog orchestrators. All mocked."""

import json
import subprocess

from bounty_recon.orchestrate import jsluice, arjun, kiterunner, trufflehog


# ---- jsluice --------------------------------------------------------------

def test_jsluice_endpoints_and_secrets(monkeypatch):
    monkeypatch.setattr(jsluice, "find_tool", lambda n: "/bin/jsluice")
    monkeypatch.setattr(jsluice, "http_get",
                        lambda url, timeout=12, **kw: (200, {}, b"var x=1;"))

    def fake_run(cmd, capture_output, text, timeout):
        mode = cmd[1]
        if mode == "urls":
            out = json.dumps({"url": "/api/secret-route", "method": "GET"})
        else:
            out = json.dumps({"kind": "aws-key", "severity": "high", "data": {"k": "AKIA..."}})
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")
    monkeypatch.setattr(jsluice.subprocess, "run", fake_run)

    eps, findings, meta = run = jsluice.run_jsluice(["https://x.com/app.js"])
    assert meta["ran"] and meta["js_scanned"] == 1
    assert "https://x.com/api/secret-route" in eps
    assert findings and findings[0].cwe == "CWE-798" and findings[0].severity == "High"


def test_jsluice_absent_skips_cleanly(monkeypatch):
    monkeypatch.setattr(jsluice, "find_tool", lambda n: None)
    eps, findings, meta = jsluice.run_jsluice(["https://x.com/app.js"])
    assert eps == [] and findings == [] and meta["ran"] is False
    assert "not installed" in meta["reason"]


# ---- arjun ----------------------------------------------------------------

def test_arjun_builds_param_urls(monkeypatch):
    monkeypatch.setattr(arjun, "find_tool", lambda n: "/bin/arjun")

    def fake_run(cmd, capture_output, text, timeout):
        out_path = cmd[cmd.index("-oJ") + 1]
        with open(out_path, "w") as fh:
            json.dump({"https://x.com/search": {"params": ["q", "debug"], "method": "GET"}}, fh)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    monkeypatch.setattr(arjun.subprocess, "run", fake_run)

    urls, meta = arjun.run_arjun(["https://x.com/search"])
    assert meta["ran"]
    assert any("q=1" in u and "debug=1" in u for u in urls)


def test_arjun_absent_skips(monkeypatch):
    monkeypatch.setattr(arjun, "find_tool", lambda n: None)
    urls, meta = arjun.run_arjun(["https://x.com/a"])
    assert urls == [] and meta["ran"] is False


# ---- kiterunner -----------------------------------------------------------

def test_kiterunner_parses_routes(monkeypatch, tmp_path):
    wl = tmp_path / "routes-large.kite"
    wl.write_text("x")
    monkeypatch.setattr(kiterunner, "find_tool", lambda n: "/bin/kr")
    monkeypatch.setattr(kiterunner, "_find_wordlist", lambda: str(wl))

    def fake_run(cmd, capture_output, text, timeout):
        out = json.dumps({"url": "https://x.com/api/hidden"})
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")
    monkeypatch.setattr(kiterunner.subprocess, "run", fake_run)

    routes, meta = kiterunner.run_kiterunner(["https://x.com"])
    assert meta["ran"] and "https://x.com/api/hidden" in routes


def test_kiterunner_no_wordlist_skips(monkeypatch):
    monkeypatch.setattr(kiterunner, "find_tool", lambda n: "/bin/kr")
    monkeypatch.setattr(kiterunner, "_find_wordlist", lambda: None)
    routes, meta = kiterunner.run_kiterunner(["https://x.com"])
    assert routes == [] and "wordlist" in meta["reason"]


def test_kiterunner_timeout_keeps_partial_routes(monkeypatch, tmp_path):
    wl = tmp_path / "routes-small.kite"
    wl.write_text("x")
    monkeypatch.setattr(kiterunner, "find_tool", lambda n: "/bin/kr")
    monkeypatch.setattr(kiterunner, "_find_wordlist", lambda: str(wl))

    partial = json.dumps({"url": "https://x.com/api/early"}) + "\n"

    def fake_run(cmd, capture_output, text, timeout):
        # Simulate the cap firing mid-run with some output already emitted.
        raise subprocess.TimeoutExpired(cmd, timeout, output=partial)
    monkeypatch.setattr(kiterunner.subprocess, "run", fake_run)

    routes, meta = kiterunner.run_kiterunner(["https://x.com"], timeout=5)
    assert meta["ran"] and "timeout" in meta["reason"]
    assert routes == ["https://x.com/api/early"]          # partial kept
    assert meta["wordlist"] == "routes-small.kite"


# ---- trufflehog -----------------------------------------------------------

def test_trufflehog_verified_is_critical(monkeypatch):
    monkeypatch.setattr(trufflehog, "find_tool", lambda n: "/bin/trufflehog")
    monkeypatch.setattr(trufflehog, "http_get",
                        lambda url, timeout=12, **kw: (200, {}, b"const k='AKIA123';"))

    def fake_run(cmd, capture_output, text, timeout):
        out = json.dumps({"DetectorName": "AWS", "Verified": True, "Raw": "AKIA123"})
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")
    monkeypatch.setattr(trufflehog.subprocess, "run", fake_run)

    findings, meta = trufflehog.run_trufflehog(["https://x.com/app.js"])
    assert meta["ran"] and findings
    assert findings[0].severity == "Critical" and findings[0].confidence == "confirmed"


def test_trufflehog_absent_skips(monkeypatch):
    monkeypatch.setattr(trufflehog, "find_tool", lambda n: None)
    findings, meta = trufflehog.run_trufflehog(["https://x.com/app.js"])
    assert findings == [] and meta["ran"] is False
