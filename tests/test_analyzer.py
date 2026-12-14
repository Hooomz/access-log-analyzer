from pathlib import Path

import pytest

from log_analyzer.analyzer import analyze_lines
from log_analyzer.cli import main


def test_analyze_lines_metrics_and_errors() -> None:
    sample_lines = [
        '1.1.1.1 - - [14/Dec/2026:09:00:00 +0000] "GET /home HTTP/1.1" 200 500 "-" "bot"',
        '1.1.1.1 - - [14/Dec/2026:09:01:00 +0000] "GET /missing HTTP/1.1" 404 120 "-" "bot"',
        '2.2.2.2 - - [14/Dec/2026:09:02:00 +0000] "POST /pay HTTP/1.1" 500 250 "-" "app"',
        "corrupted line without format",
    ]
    report = analyze_lines(sample_lines)
    assert report.total_lines == 4
    assert report.parsed_entries == 3
    assert report.malformed_lines == 1
    assert report.total_bytes == 870
    assert report.client_error_count == 1
    assert report.server_error_count == 1
    assert report.error_rate_percent == 66.67
    assert report.top_ips(1) == [("1.1.1.1", 2)]
    assert report.top_paths(2)[0][0] == "/home"


def test_invalid_top_limit_raises_value_error() -> None:
    report = analyze_lines([])
    with pytest.raises(ValueError):
        report.top_ips(0)
    with pytest.raises(ValueError):
        report.top_paths(-1)


def test_cli_file_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log_file = tmp_path / "access.log"
    log_file.write_text(
        '9.9.9.9 - - [14/Dec/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 64 "-" "check"\n',
        encoding="utf-8",
    )

    exit_code = main([str(log_file), "--json", "--top", "2"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert '"parsed_entries": 1' in captured.out
    assert '"9.9.9.9"' in captured.out


def test_cli_missing_file_returns_one(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["/nonexistent/path/access.log"])
    assert exit_code == 1
    captured = capsys.readouterr()
    assert "log file not found" in captured.err