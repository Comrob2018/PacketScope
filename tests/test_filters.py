from datetime import datetime, timezone
import pytest
from backend.filters.lexer import FilterSyntaxError
from backend.filters.parser import parse_display_filter


@pytest.mark.parametrize(
    "expr",
    [
        "tcp",
        "!tcp",
        "!dns",
        "not http",
        "dns",
        "http",
        "tls",
        "ssh",
        "ntp",
        "dhcp",
        "ip.addr == 10.0.0.10",
        "ip.addr == 10.0.0.0/8",
        "ip.src != 192.168.0.0/16",
        "tcp.port in {80, 443, 8080}",
        'protocol in {"HTTP", "TLS"}',
        "ip.src == 10.0.0.10 && tcp.port == 80",
        'dns.qry.name contains "example"',
        'dns.qry.name matches ".*\\.example\\.com$"',
        'http.request.method == "GET" or tls.sni contains "secure"',
        "tcp.flags.syn == 1 and not (frame.len > 1500)",
        "http.response.code == 200",
    ],
)
def test_valid_display_filters(expr):
    clause = parse_display_filter(expr)
    assert clause is not None


def test_relative_time_filter():
    t0 = datetime(2024, 1, 1, tzinfo=timezone.utc)
    clause = parse_display_filter("frame.time_relative > 1.5", capture_start_time=t0)
    assert clause is not None
    with pytest.raises(FilterSyntaxError):
        parse_display_filter("frame.time_relative > 1.5", capture_start_time=None)


@pytest.mark.parametrize(
    "expr",
    [
        "",
        "   ",
        "unknown.field == 1",
        "ip.addr ==",
        '(ip.addr == 10.0.0.10',
        '"unterminated',
        "tcp.port == notanumber",
    ],
)
def test_invalid_display_filters(expr):
    with pytest.raises(FilterSyntaxError):
        parse_display_filter(expr)
