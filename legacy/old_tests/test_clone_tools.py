"""v5.5.1: git-clone tool detection — a checkout counts as installed."""

import os
import bounty_recon as b


def test_clone_tool_found_in_base(monkeypatch, tmp_path):
    (tmp_path / "SSRFmap").mkdir()
    (tmp_path / "SSRFmap" / "ssrfmap.py").write_text("# entry")
    monkeypatch.setattr(b, "_clone_search_bases", lambda: [str(tmp_path)])
    found = b.clone_tool_path("SSRFmap")
    assert found and found.endswith("SSRFmap/ssrfmap.py")


def test_clone_tool_case_insensitive_dir(monkeypatch, tmp_path):
    (tmp_path / "ssrfmap").mkdir()           # lowercase checkout dir
    (tmp_path / "ssrfmap" / "ssrfmap.py").write_text("# entry")
    monkeypatch.setattr(b, "_clone_search_bases", lambda: [str(tmp_path)])
    assert b.clone_tool_path("SSRFmap") is not None


def test_clone_tool_nested_entry(monkeypatch, tmp_path):
    # lfimap's entry is nested: lfimap/lfimap/lfimap.py
    nested = tmp_path / "lfimap" / "lfimap"
    nested.mkdir(parents=True)
    (nested / "lfimap.py").write_text("# entry")
    monkeypatch.setattr(b, "_clone_search_bases", lambda: [str(tmp_path)])
    assert b.clone_tool_path("lfimap") is not None


def test_clone_tool_absent(monkeypatch, tmp_path):
    monkeypatch.setattr(b, "_clone_search_bases", lambda: [str(tmp_path)])
    assert b.clone_tool_path("SSTImap") is None


def test_audit_counts_clone_as_installed(monkeypatch, tmp_path):
    (tmp_path / "commix").mkdir()
    (tmp_path / "commix" / "commix.py").write_text("# entry")
    monkeypatch.setattr(b, "_clone_search_bases", lambda: [str(tmp_path)])
    rows = b.check_external_tools("example.com")
    commix = [r for r in rows if r["tool"] == "commix"][0]
    assert commix["installed"] is True
    assert commix["optional"] is False            # found → not in the optional bucket
    assert "commix.py" in commix["oneliner"]


def test_retired_py2_tools_absent_from_catalog():
    # Gopherus + NoSQLMap replaced by native logic — must not reappear in the catalog
    names = {name for name, *_ in b.EXTERNAL_TOOLS}
    assert "Gopherus" not in names and "NoSQLMap" not in names
    assert "Gopherus" not in b.CLONE_TOOLS and "NoSQLMap" not in b.CLONE_TOOLS
