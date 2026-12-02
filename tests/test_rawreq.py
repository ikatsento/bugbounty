"""Raw HTTP request parsing (Burp 'Copy to file' -> request dict)."""

import pytest

from bounty_recon.core.rawreq import parse_raw_request


def test_parse_post_json():
    raw = (
        "POST /api/users HTTP/1.1\r\n"
        "Host: cody.fluttercee.com\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer abc123\r\n"
        "\r\n"
        '{"username":"x","password":"y"}'
    )
    req = parse_raw_request(raw)
    assert req["method"] == "POST"
    assert req["url"] == "https://cody.fluttercee.com/api/users"
    assert req["content_type"] == "application/json"
    assert req["headers"]["Authorization"] == "Bearer abc123"
    assert req["body"] == '{"username":"x","password":"y"}'


def test_parse_form_lf_only():
    raw = (
        "POST /login HTTP/1.1\n"
        "Host: app.example.com\n"
        "Content-Type: application/x-www-form-urlencoded\n"
        "\n"
        "username=admin&password=pw"
    )
    req = parse_raw_request(raw)
    assert req["url"] == "https://app.example.com/login"
    assert req["body"] == "username=admin&password=pw"


def test_port_80_is_http():
    raw = "GET /x HTTP/1.1\nHost: legacy.example.com:80\n\n"
    assert parse_raw_request(raw)["url"] == "http://legacy.example.com:80/x"


def test_absolute_uri_kept():
    raw = "POST https://api.example.com/v1/login HTTP/1.1\nHost: api.example.com\n\nq=1"
    assert parse_raw_request(raw)["url"] == "https://api.example.com/v1/login"


def test_malformed_raises():
    with pytest.raises(ValueError):
        parse_raw_request("")
    with pytest.raises(ValueError):
        parse_raw_request("GARBAGE\n\n")
    with pytest.raises(ValueError):
        parse_raw_request("GET /x HTTP/1.1\nContent-Type: text/plain\n\n")  # no Host
