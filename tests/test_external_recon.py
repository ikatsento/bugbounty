"""External-recon orchestration (katana/gau/waybackurls) — the depth multiplier.
Must merge tool output, scope-filter to the target apex, and surface params."""

import types
import bounty_recon as b


class _Proc:
    def __init__(self, out):
        self.stdout = out
        self.returncode = 0


def test_merges_and_scope_filters(monkeypatch):
    # katana/gau/waybackurls output, including an out-of-scope host that must drop.
    KATANA = "https://cody.fluttercee.com/a?x=1\nhttps://cody.fluttercee.com/b\n"
    GAU = "https://n8n.cody.fluttercee.com/api?id=2\nhttps://evil.com/x?p=1\n"
    WB = "https://cody.fluttercee.com/old?q=3\n"

    def fake_which(name):
        return f"/usr/bin/{name}" if name in ("katana", "gau", "waybackurls") else None

    def fake_run(cmd, capture_output=True, text=True, timeout=None, input=None):
        tool = cmd[0]
        return _Proc({"katana": KATANA, "gau": GAU, "waybackurls": WB}.get(tool, ""))

    import shutil
    monkeypatch.setattr(shutil, "which", fake_which)
    monkeypatch.setattr(b.subprocess, "run", fake_run)

    rec = b.run_external_recon("cody.fluttercee.com", "https://cody.fluttercee.com", deep=False)
    urls = set(rec["urls"])
    assert "https://cody.fluttercee.com/a?x=1" in urls
    assert "https://n8n.cody.fluttercee.com/api?id=2" in urls      # in-scope subdomain kept
    assert not any("evil.com" in u for u in urls)                  # out-of-scope dropped
    # parameterised set drives injection
    assert "https://cody.fluttercee.com/a?x=1" in rec["params"]
    assert "https://cody.fluttercee.com/b" not in rec["params"]    # no params → not in params list


def test_missing_tools_is_safe(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda n: None)           # nothing installed
    rec = b.run_external_recon("t.com", "https://t.com")
    assert rec == {"urls": [], "params": []}


def test_slow_tool_does_not_crash(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/" + n if n == "katana" else None)

    def boom(*a, **k):
        raise b.subprocess.TimeoutExpired(cmd="katana", timeout=1)
    monkeypatch.setattr(b.subprocess, "run", boom)
    rec = b.run_external_recon("t.com", "https://t.com")           # must swallow the timeout
    assert rec["urls"] == []


# ── WAF-bypass XSS no longer reports the useless HTML-entity "bypass" ─────────
def test_waf_bypass_xss_skips_html_entity(monkeypatch):
    monkeypatch.setitem(b.HTTP_CFG, "active", True)
    CF = (403, {"cf-ray": "x"}, b"Attention Required! | Cloudflare")

    def fake(url, headers=None, follow=True, timeout=None, **k):
        # ONLY the html-entity form reaches origin; everything else blocked.
        if "%26%23x" in url or "&#x" in url:
            return (200, {}, b"<html>ok</html>" + b"x" * 200)
        return CF
    monkeypatch.setattr(b, "http_get", fake)
    f = b.detect_waf_bypass("https://t/s")
    # the xss class must NOT be reported via the entity mutation
    assert not any(x["category"] == "waf-bypass" and "xss" in x["title"] for x in f)
