"""v5.4: in-process port scanner — spec parsing, verdict severity, banner handling.
Network probing is mocked so the suite stays offline and deterministic."""

import bounty_recon as b


def test_resolve_ports_specs():
    assert b._resolve_ports("top100") == b.TOP_100_PORTS
    assert b._resolve_ports("") == b.TOP_100_PORTS
    assert b._resolve_ports("top1000") == b.TOP_1000_PORTS
    assert b._resolve_ports("22,80,443") == [22, 80, 443]
    assert b._resolve_ports("80-82") == [80, 81, 82]
    # junk falls back to top100, out-of-range dropped
    assert b._resolve_ports("99999,abc") == b.TOP_100_PORTS


def test_scan_ports_open_banner_and_severity(monkeypatch):
    # 3306/mysql (risky, should never be public) and 8080/http-alt (not risky).
    async def fake_scan(host, ports, timeout, concurrency):
        return [(3306, "5.7.44-log mysql_native_password"), (8080, "")]
    monkeypatch.setattr(b, "_scan_host_ports", fake_scan)
    f = b.scan_ports("example.com", "3306,443,8080")
    by_port = {x["port"]: x for x in f}
    assert set(by_port) == {3306, 8080}
    assert by_port[3306]["severity"] == "Medium"     # mysql is in RISKY_PORTS
    assert by_port[3306]["service"] == "mysql"
    assert "mysql" in by_port[3306]["banner"]
    assert by_port[8080]["severity"] == "Info"       # http-alt not risky
    assert by_port[3306]["category"] == "open-port"


def test_scan_ports_none_open(monkeypatch):
    async def fake_scan(host, ports, timeout, concurrency):
        return []
    monkeypatch.setattr(b, "_scan_host_ports", fake_scan)
    assert b.scan_ports("example.com", "22,80") == []


def test_scan_ports_strips_scheme(monkeypatch):
    captured = {}
    async def fake_scan(host, ports, timeout, concurrency):
        captured["host"] = host
        return []
    monkeypatch.setattr(b, "_scan_host_ports", fake_scan)
    b.scan_ports("https://example.com:8443/path", "443")
    assert captured["host"] == "example.com"
