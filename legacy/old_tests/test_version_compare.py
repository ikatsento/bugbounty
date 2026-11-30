"""v5.4: version-aware CVE verification — parser, range logic, and the three
verdicts (confirmed / cleared / lead) that replace blind fingerprint over-claiming."""

import bounty_recon as b


# ── version parser ─────────────────────────────────────────────────────────────
def test_parse_version_formats():
    assert b.parse_version("16.6.4") is not None
    assert b.parse_version("v16.6.4") is not None
    assert b.parse_version("GitLab v16.6.4 Enterprise Edition") is not None
    assert b.parse_version("") is None
    assert b.parse_version(None) is None
    assert b.parse_version("no-version-here") is None


def test_version_ordering():
    lo = b.parse_version("8.3.0")
    hi = b.parse_version("8.3.1")
    assert b._ver_cmp(lo, hi) < 0
    assert b._ver_cmp(hi, lo) > 0
    assert b._ver_cmp(lo, b.parse_version("8.3.0")) == 0


# ── range membership ───────────────────────────────────────────────────────────
def test_version_in_range_basic():
    r = [{"ge": "8.0.0", "le": "8.3.0"}]
    assert b.version_in_range("8.2.0", r) is True
    assert b.version_in_range("8.3.0", r) is True       # inclusive le
    assert b.version_in_range("8.3.1", r) is False
    assert b.version_in_range("7.9.0", r) is False


def test_version_in_range_or_of_dicts():
    r = [{"lt": "20.1.7"}, {"ge": "21.0", "lt": "21.2.11"}]
    assert b.version_in_range("20.1.6", r) is True
    assert b.version_in_range("21.2.0", r) is True
    assert b.version_in_range("21.2.11", r) is False
    assert b.version_in_range("22.5.0", r) is False


def test_version_in_range_cannot_determine():
    assert b.version_in_range("1.2.3", None) is None     # not a version CVE
    assert b.version_in_range("1.2.3", []) is None       # range unknown
    assert b.version_in_range("", [{"lt": "2.0"}]) is None  # no version read


# ── full verdict path through check_cve_fingerprints ───────────────────────────
def _patch(monkeypatch, responder):
    monkeypatch.setattr(b, "http_get", lambda url, *a, **k: responder(url, **k))


def test_jenkins_vulnerable_version_is_confirmed(monkeypatch):
    def responder(url, **k):
        if "zz" in url:
            return (404, {}, b"nf")
        if "/login" in url or url.rstrip("/").endswith(".test"):
            return (200, {"X-Jenkins": "2.440"}, b"<title>Jenkins</title> jenkins-session")
        return (404, {}, b"nf")
    _patch(monkeypatch, responder)
    f = b.check_cve_fingerprints("https://ci.test", kev_ids=set())
    jk = [x for x in f if "Jenkins" in x["title"]]
    assert jk and jk[0]["category"] == "cve-confirmed"
    assert jk[0]["severity"] == "Critical"
    assert jk[0]["version"] == "2.440"


def test_jenkins_patched_version_is_cleared(monkeypatch):
    def responder(url, **k):
        if "zz" in url:
            return (404, {}, b"nf")
        return (200, {"X-Jenkins": "2.500"}, b"<title>Jenkins</title> jenkins-session")
    _patch(monkeypatch, responder)
    f = b.check_cve_fingerprints("https://ci.test", kev_ids=set())
    jk = [x for x in f if "Jenkins" in x["title"]]
    assert jk and jk[0]["category"] == "cve-cleared"
    assert jk[0]["severity"] == "Info"


def test_unknown_version_downgrades_to_lead(monkeypatch):
    # GitLab login page, NO version extractable → must NOT be Critical.
    def responder(url, **k):
        if "zz" in url:
            return (404, {}, b"nf")
        if "sign_in" in url or "password" in url:
            return (200, {}, b"<html>_gitlab_session GitLab sign in gon.</html>")
        return (404, {}, b"nf")
    _patch(monkeypatch, responder)
    f = b.check_cve_fingerprints("https://git.test", kev_ids={"CVE-2023-7028"})
    gl = [x for x in f if "GitLab" in x["title"]]
    assert gl and gl[0]["category"] == "cve-lead"
    assert gl[0]["severity"] == "Low"
    assert gl[0]["kev"] is True                 # KEV annotation still applied


def test_exposure_entries_unaffected(monkeypatch):
    def responder(url, **k):
        if "zz" in url:
            return (404, {}, b"nf")
        if "phpmyadmin" in url.lower():
            return (200, {}, b"phpMyAdmin pma_username login PMA_VERSION")
        return (404, {}, b"nf")
    _patch(monkeypatch, responder)
    f = b.check_cve_fingerprints("https://db.test", kev_ids=set())
    pm = [x for x in f if "phpMyAdmin" in x["title"]]
    assert pm and pm[0]["category"] == "exposed-panel"
    assert pm[0]["severity"] == "High"


# ── every CVE_CHECKS entry keeps a valid schema ────────────────────────────────
def test_cve_checks_schema_valid():
    for c in b.CVE_CHECKS:
        for key in ("cve", "product", "severity", "paths", "match", "detail", "remediation"):
            assert key in c, f"{c.get('cve')} missing {key}"
        assert c["severity"] in b.SEV_ORDER
        # ranges is None, [] or a list of dicts
        rng = c.get("ranges", [])
        assert rng is None or isinstance(rng, list)
        if isinstance(rng, list):
            for d in rng:
                assert isinstance(d, dict)
