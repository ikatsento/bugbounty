"""Tests for Burp XML / URL-list import (scope-filtered)."""

from bounty_recon import scope as S
from bounty_recon.orchestrate import burp


BURP_XML = """<?xml version="1.0"?>
<items>
  <item><url><![CDATA[https://example.com/api/user?id=1]]></url></item>
  <item><url>https://example.com/admin</url></item>
  <item><url>https://evil.com/steal</url></item>
</items>"""

URL_LIST = """# my proxy export
https://example.com/search?q=1
https://example.com/profile
https://out-of-scope.net/x
"""


def _scoped(fn):
    S.set_active(S.Scope.from_lines(["example.com"]))
    try:
        return fn()
    finally:
        S.set_active(None)


def test_parse_burp_xml_extracts_urls():
    urls = burp.parse_burp_xml(BURP_XML)
    assert "https://example.com/api/user?id=1" in urls
    assert "https://example.com/admin" in urls


def test_parse_url_list_skips_comments():
    urls = burp.parse_url_list(URL_LIST)
    assert "https://example.com/search?q=1" in urls
    assert not any(u.startswith("#") for u in urls)


def test_import_urls_scope_filters(tmp_path):
    xml = tmp_path / "burp.xml"
    xml.write_text(BURP_XML)
    lst = tmp_path / "urls.txt"
    lst.write_text(URL_LIST)

    def run():
        return burp.import_urls([str(xml), str(lst)])

    urls, meta = _scoped(run)
    assert "https://example.com/api/user?id=1" in urls
    assert "https://example.com/search?q=1" in urls
    assert not any("evil.com" in u or "out-of-scope" in u for u in urls)  # dropped
    assert meta["files"] == 2 and meta["count"] == len(urls)
