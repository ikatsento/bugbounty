"""v5.4: CISA KEV catalogue fetch/cache/parse (mocked — offline-safe)."""

import json
import bounty_recon as b

SAMPLE = {
    "vulnerabilities": [
        {"cveID": "CVE-2023-7028", "vendorProject": "GitLab"},
        {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto"},
        {"notACve": "x"},
    ]
}


def _reset_cache():
    b._KEV_CACHE.update(ids=None, ts=0.0)


def test_fetch_kev_parses_ids(monkeypatch, tmp_path):
    _reset_cache()
    monkeypatch.setattr(b, "http_get",
                        lambda url, *a, **k: (200, {}, json.dumps(SAMPLE).encode()))
    ids = b.fetch_kev_catalog(out_dir=str(tmp_path))
    assert "CVE-2023-7028" in ids and "CVE-2024-3400" in ids
    assert "" not in ids
    # cache file written
    assert (tmp_path / ".cache" / "kev.json").is_file()


def test_fetch_kev_offline_returns_empty(monkeypatch):
    _reset_cache()
    def boom(url, *a, **k):
        raise RuntimeError("no network")
    monkeypatch.setattr(b, "http_get", boom)
    assert b.fetch_kev_catalog() == set()


def test_fetch_kev_uses_disk_cache(monkeypatch, tmp_path):
    _reset_cache()
    cdir = tmp_path / ".cache"
    cdir.mkdir()
    (cdir / "kev.json").write_text(json.dumps(["CVE-1111-1"]))
    def boom(url, *a, **k):
        raise AssertionError("should not hit network when cache is fresh")
    monkeypatch.setattr(b, "http_get", boom)
    ids = b.fetch_kev_catalog(out_dir=str(tmp_path))
    assert ids == {"CVE-1111-1"}
