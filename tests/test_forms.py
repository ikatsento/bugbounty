"""Auto-discovery of POST request shapes (HTML forms + JS fetch/axios)."""

from bounty_recon.recon import forms
from bounty_recon.detect._active import body_params


_LOGIN_HTML = """
<html><body>
  <form action="/api/login" method="POST">
    <input type="text" name="username">
    <input type="password" name="password">
    <input type="hidden" name="csrf" value="abc">
    <button type="submit">Sign in</button>
  </form>
  <form action="/search" method="get">
    <input name="q">
  </form>
</body></html>
"""


def test_extract_forms_post_only():
    reqs = forms.extract_forms(_LOGIN_HTML, "https://site.example.com/login")
    assert len(reqs) == 1                       # the GET search form is skipped
    r = reqs[0]
    assert r["method"] == "POST"
    assert r["url"] == "https://site.example.com/api/login"
    assert r["content_type"] == "application/x-www-form-urlencoded"
    names = body_params(r["body"], "form")
    assert names == ["username", "password", "csrf"]  # submit button dropped


def test_extract_forms_relative_action_resolves():
    html = '<form method="post" action="do"><input name="x"></form>'
    r = forms.extract_forms(html, "https://h.example.com/a/b")[0]
    assert r["url"] == "https://h.example.com/a/do"


def test_extract_js_fetch_and_axios():
    js = """
      fetch("/api/users", {method:"POST", headers:{}, body: JSON.stringify({username: u, password: p})});
      axios.post("/api/login", {email: e, token: t});
    """
    reqs = forms.extract_js_posts(js, "https://site.example.com/app.js")
    urls = {r["url"] for r in reqs}
    assert "https://site.example.com/api/users" in urls
    assert "https://site.example.com/api/login" in urls
    users = next(r for r in reqs if r["url"].endswith("/api/users"))
    assert body_params(users["body"], "json") == ["username", "password"]


def test_discover_uses_injected_fetcher():
    def fake_fetch(url, timeout=10, **kw):
        return (200, {}, _LOGIN_HTML.encode())
    reqs = forms.discover(["https://site.example.com/login"], fetch=fake_fetch)
    assert len(reqs) == 1 and reqs[0]["url"].endswith("/api/login")


def test_discover_dedups_identical_forms():
    def fake_fetch(url, timeout=10, **kw):
        return (200, {}, _LOGIN_HTML.encode())
    # same form served on two pages -> deduped to one request shape
    reqs = forms.discover(
        ["https://site.example.com/a", "https://site.example.com/b"], fetch=fake_fetch)
    assert len(reqs) == 1
