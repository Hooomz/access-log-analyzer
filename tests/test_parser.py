from log_analyzer.parser import parse_log_line


def test_parse_combined_log_line() -> None:
    line = (
        '192.168.1.10 - alice [14/Dec/2026:20:15:00 +0100] '
        '"GET /api/v1/items HTTP/1.1" 200 1024 "https://example.com" "curl/8.5.0"'
    )
    entry = parse_log_line(line)
    assert entry is not None
    assert entry.ip == "192.168.1.10"
    assert entry.user == "alice"
    assert entry.timestamp == "14/Dec/2026:20:15:00 +0100"
    assert entry.method == "GET"
    assert entry.path == "/api/v1/items"
    assert entry.status == 200
    assert entry.bytes_sent == 1024
    assert entry.referer == "https://example.com"
    assert entry.user_agent == "curl/8.5.0"


def test_parse_common_log_line_with_dash_fields() -> None:
    line = '10.0.0.5 - - [14/Dec/2026:20:16:00 +0100] "POST /login" 401 -'
    entry = parse_log_line(line)
    assert entry is not None
    assert entry.user is None
    assert entry.method == "POST"
    assert entry.path == "/login"
    assert entry.status == 401
    assert entry.bytes_sent == 0


def test_parse_blank_and_malformed_lines() -> None:
    assert parse_log_line("   \n") is None
    assert parse_log_line("not a valid log line") is None