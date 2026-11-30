"""Tests for the SQL-injection detector. No network: http_get is monkeypatched."""

from bounty_recon.detect import sqli


_MYSQL_ERROR = b"You have an error in your SQL syntax; check the manual near '1''' at line 1"


def test_error_based_confirmed(monkeypatch):
    """Single-quote probe raises a MySQL error; the balanced doubled quote
    returns a clean body -> confirmed error-based SQLi."""

    def fake_get(url, timeout=8, **kw):
        # balanced doubled-quote probe -> clean page (checked first)
        if url.endswith("''"):
            return 200, {}, b"normal page, nothing wrong here"
        # single-quote probe -> DB error
        if url.endswith("'"):
            return 200, {}, _MYSQL_ERROR
        # baseline / anything else
        return 200, {}, b"baseline page body"

    monkeypatch.setattr(sqli, "http_get", fake_get)

    fs = sqli.run("https://x.com/item?id=5")
    assert fs, "expected an error-based finding"
    f = fs[0]
    assert f.severity == "High"
    assert f.confidence == "confirmed"
    assert f.cwe == "CWE-89"
    assert f.detector == "detect.sqli"
    assert "error-based" in f.title
    assert "MySQL" in f.title
    assert "sqlmap" in f.evidence and "-p id" in f.evidence


def test_no_finding_when_error_is_static(monkeypatch):
    """The DB error appears for BOTH the single and the doubled quote, so it is
    static (not injection-triggered) -> no error-based finding. Boolean/time
    must not fire either."""

    def fake_get(url, timeout=8, **kw):
        # error present whether balanced or not -> static
        if url.endswith("'"):
            return 200, {}, _MYSQL_ERROR
        return 200, {}, b"baseline page body"

    monkeypatch.setattr(sqli, "http_get", fake_get)
    # keep time-based off the network and deterministic
    monkeypatch.setattr(sqli, "confirm_time_based", lambda *a, **k: False)

    fs = sqli.run("https://x.com/item?id=5")
    assert fs == []


def test_no_query_returns_empty(monkeypatch):
    def boom(*a, **k):  # must never be called
        raise AssertionError("http_get should not run for a URL with no query")

    monkeypatch.setattr(sqli, "http_get", boom)
    assert sqli.run("https://x.com/no/query/here") == []
