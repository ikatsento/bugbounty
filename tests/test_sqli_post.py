"""POST / JSON body SQL-injection tests. No network: http_get is monkeypatched.

Mirrors tests/test_sqli.py but exercises the request-dict (body) path added so
the detector can reach login/auth and JSON-API params.
"""

from bounty_recon.detect import sqli
from bounty_recon.detect import _active

_MYSQL_ERROR = b"You have an error in your SQL syntax; check the manual near ''' at line 1"
_CLEAN = b"welcome back, please sign in to continue to your dashboard area here"


def _odd_quotes(body: str) -> bool:
    """True when the body has an unbalanced number of single quotes."""
    return (body or "").count("'") % 2 == 1


def test_post_form_error_based_confirmed(monkeypatch):
    """A single quote in the form `username` raises a DB error that a balanced
    doubled quote removes -> confirmed error-based SQLi in the body param."""

    def fake_get(url, method="GET", headers=None, body=None, timeout=8, **kw):
        return (200, {}, _MYSQL_ERROR if _odd_quotes(body or "") else _CLEAN)

    monkeypatch.setattr(sqli, "http_get", fake_get)

    req = {"url": "https://app.example.com/api/login", "method": "POST",
           "body": "username=x&password=y",
           "content_type": "application/x-www-form-urlencoded"}
    fs = sqli.run(req)
    assert fs, "expected an error-based finding in the POST body"
    f = fs[0]
    assert f.severity == "High" and f.confidence == "confirmed"
    assert f.cwe == "CWE-89" and f.detector == "detect.sqli"
    assert "username" in f.title and "body param" in f.title
    assert "--data" in f.evidence and "-p username" in f.evidence
    assert "post" in f.tags


def test_post_json_error_based_confirmed(monkeypatch):
    def fake_get(url, method="GET", headers=None, body=None, timeout=8, **kw):
        return (200, {}, _MYSQL_ERROR if _odd_quotes(body or "") else _CLEAN)

    monkeypatch.setattr(sqli, "http_get", fake_get)

    req = {"url": "https://app.example.com/api/users", "method": "POST",
           "body": '{"username":"x","password":"y"}',
           "content_type": "application/json"}
    fs = sqli.run(req)
    assert fs and fs[0].confidence == "confirmed"
    assert "username" in fs[0].title


def test_post_no_finding_when_error_is_static(monkeypatch):
    """Error present whether balanced or not -> static, not injection. Boolean
    and time must not fire either."""

    def fake_get(url, method="GET", headers=None, body=None, timeout=8, **kw):
        return (200, {}, _MYSQL_ERROR)  # always errors -> static

    monkeypatch.setattr(sqli, "http_get", fake_get)
    monkeypatch.setattr(sqli, "confirm_time_based_req", lambda *a, **k: False)

    req = {"url": "https://app.example.com/api/login", "method": "POST",
           "body": "username=x&password=y",
           "content_type": "application/x-www-form-urlencoded"}
    assert sqli.run(req) == []


def test_post_time_based_confirmed(monkeypatch):
    """No DB error and no boolean signal, but the SLEEP probe is statistically
    confirmed -> time-based blind SQLi."""

    def fake_get(url, method="GET", headers=None, body=None, timeout=8, **kw):
        return (200, {}, _CLEAN)  # never errors, constant length

    monkeypatch.setattr(sqli, "http_get", fake_get)
    monkeypatch.setattr(sqli, "confirm_time_based_req", lambda *a, **k: True)

    req = {"url": "https://app.example.com/api/login", "method": "POST",
           "body": "username=x&password=y",
           "content_type": "application/x-www-form-urlencoded"}
    fs = sqli.run(req)
    assert fs and fs[0].severity == "High"
    assert "time-based" in fs[0].title and "username" in fs[0].title


def test_get_dict_delegates_to_query_path(monkeypatch):
    """A GET request dict with a query reuses the existing URL-query path."""
    def fake_get(url, timeout=8, **kw):
        if url.endswith("''"):       # balanced doubled quote (check first)
            return 200, {}, _CLEAN
        if url.endswith("'"):
            return 200, {}, _MYSQL_ERROR
        return 200, {}, b"baseline"
    monkeypatch.setattr(sqli, "http_get", fake_get)
    fs = sqli.run({"url": "https://x.com/item?id=5", "method": "GET"})
    assert fs and fs[0].confidence == "confirmed" and "id" in fs[0].title


# ----- body primitives (unit) ----------------------------------------------

def test_body_kind_sniff_and_header():
    assert _active.body_kind("application/json", None) == "json"
    assert _active.body_kind(None, '{"a":1}') == "json"
    assert _active.body_kind(None, "a=1&b=2") == "form"
    assert _active.body_kind("application/x-www-form-urlencoded", "a=1") == "form"


def test_body_params_form_and_json():
    assert _active.body_params("username=x&password=y", "form") == ["username", "password"]
    keys = _active.body_params('{"username":"x","nested":{"id":1}}', "json")
    assert "username" in keys and "nested.id" in keys


def test_set_body_param_roundtrip():
    assert _active.set_body_param("username=x&password=y", "username", "INJ", "form") \
        == "username=INJ&password=y"
    import json
    out = _active.set_body_param('{"username":"x","password":"y"}', "username", "INJ", "json")
    assert json.loads(out)["username"] == "INJ"
    nested = _active.set_body_param('{"a":{"id":"1"}}', "a.id", "INJ", "json")
    assert json.loads(nested)["a"]["id"] == "INJ"
