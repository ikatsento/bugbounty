"""Tests for the CRLF, command-injection and NoSQLi active detectors (no network).

Every test monkeypatches the module's ``http_get`` (or, for cmdi, the timing
confirmer) so nothing leaves the process and no real timing is performed.
"""

from bounty_recon.detect import _active, cmdi, crlf, nosqli


# ----- CRLF ----------------------------------------------------------------
def test_crlf_confirmed_when_header_injected(monkeypatch):
    def fake_get(url, follow=True, timeout=8, **kw):
        # the CRLF split produced a real response header
        return 200, {"Content-Type": "text/html", "bbcrlf": "injected"}, b""

    monkeypatch.setattr(crlf, "http_get", fake_get)
    fs = crlf.run("https://x.com/go?redirect=home")
    assert fs
    assert fs[0].severity == "High"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.crlf"
    assert fs[0].cwe == "CWE-113"
    assert fs[0].tags == ["crlf", "header-injection"]


def test_crlf_no_finding_when_header_absent(monkeypatch):
    # value reflected nowhere useful; no injected response header
    monkeypatch.setattr(crlf, "http_get",
                        lambda url, follow=True, timeout=8, **kw:
                        (200, {"Content-Type": "text/html"}, b"<html>ok</html>"))
    fs = crlf.run("https://x.com/go?redirect=home")
    assert fs == []


def test_crlf_empty_without_query():
    assert crlf.run("https://x.com/go") == []


# ----- command injection ---------------------------------------------------
def test_cmdi_finding_when_timing_confirms(monkeypatch):
    monkeypatch.setattr(cmdi, "confirm_time_based",
                        lambda baseline_url, probe, delay=5, samples=4: True)
    fs = cmdi.run("https://x.com/ping?host=127.0.0.1")
    assert fs
    assert fs[0].severity == "Critical"
    assert fs[0].confidence == "confirmed"
    assert fs[0].detector == "detect.cmdi"
    assert fs[0].cwe == "CWE-78"
    assert fs[0].tags == ["cmdi", "rce"]


def test_cmdi_no_finding_when_timing_fails(monkeypatch):
    monkeypatch.setattr(cmdi, "confirm_time_based",
                        lambda baseline_url, probe, delay=5, samples=4: False)
    fs = cmdi.run("https://x.com/ping?host=127.0.0.1")
    assert fs == []


def test_cmdi_empty_without_query():
    assert cmdi.run("https://x.com/ping") == []


# ----- NoSQL operator injection --------------------------------------------
def test_nosqli_finding_on_large_length_delta(monkeypatch):
    def fake_get(url, timeout=8, **kw):
        if "[$" in url:                      # operator-injected request
            return 200, {}, b"x" * 5000      # materially larger response
        return 200, {}, b"x" * 100           # benign baseline

    monkeypatch.setattr(nosqli, "http_get", fake_get)
    monkeypatch.setattr(_active, "http_get", fake_get)   # baseline() lives in _active
    fs = nosqli.run("https://x.com/api?user=admin")
    assert fs
    assert fs[0].severity == "Medium"
    assert fs[0].confidence == "firm"
    assert fs[0].detector == "detect.nosqli"
    assert fs[0].cwe == "CWE-943"
    assert fs[0].tags == ["nosqli"]


def test_nosqli_no_finding_when_response_unchanged(monkeypatch):
    # operator response is identical to baseline → no differential signal
    same = lambda url, timeout=8, **kw: (200, {}, b"x" * 100)
    monkeypatch.setattr(nosqli, "http_get", same)
    monkeypatch.setattr(_active, "http_get", same)       # baseline() lives in _active
    fs = nosqli.run("https://x.com/api?user=admin")
    assert fs == []


def test_nosqli_empty_without_query():
    assert nosqli.run("https://x.com/api") == []
