"""v5.5: PATH-robust tool detection — finds CLIs in ~/go/bin etc. even off PATH."""

import os
import stat
import bounty_recon as b


def test_tool_path_uses_path_first(monkeypatch):
    monkeypatch.setattr(b.shutil, "which", lambda n: "/usr/bin/" + n if n == "ongo" else None)
    assert b.tool_path("ongo") == "/usr/bin/ongo"


def test_tool_path_falls_back_to_standard_dirs(monkeypatch, tmp_path):
    # tool NOT on PATH, but present+executable in a "standard" dir
    monkeypatch.setattr(b.shutil, "which", lambda n: None)
    fake = tmp_path / "myscanner"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(b, "_tool_search_dirs", lambda: [str(tmp_path)])
    assert b.tool_path("myscanner") == str(fake)


def test_tool_path_missing_returns_none(monkeypatch, tmp_path):
    monkeypatch.setattr(b.shutil, "which", lambda n: None)
    monkeypatch.setattr(b, "_tool_search_dirs", lambda: [str(tmp_path)])
    assert b.tool_path("definitely-not-installed") is None


def test_tool_path_ignores_nonexecutable(monkeypatch, tmp_path):
    monkeypatch.setattr(b.shutil, "which", lambda n: None)
    (tmp_path / "plainfile").write_text("data")      # not executable
    monkeypatch.setattr(b, "_tool_search_dirs", lambda: [str(tmp_path)])
    assert b.tool_path("plainfile") is None


def test_search_dirs_only_existing(tmp_path):
    for d in b._tool_search_dirs():
        assert os.path.isdir(d)
