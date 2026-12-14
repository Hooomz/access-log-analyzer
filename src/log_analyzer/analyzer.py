from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from log_analyzer.parser import LogEntry, parse_log_line


@dataclass
class AnalysisReport:
    total_lines: int = 0
    parsed_entries: int = 0
    malformed_lines: int = 0
    total_bytes: int = 0
    client_error_count: int = 0
    server_error_count: int = 0
    status_counts: Counter[int] = field(default_factory=Counter)
    ip_counts: Counter[str] = field(default_factory=Counter)
    path_counts: Counter[str] = field(default_factory=Counter)

    @property
    def error_rate_percent(self) -> float:
        if self.parsed_entries == 0:
            return 0.0
        errors = self.client_error_count + self.server_error_count
        return round((errors / self.parsed_entries) * 100, 2)

    def top_ips(self, limit: int = 5) -> list[tuple[str, int]]:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        return self.ip_counts.most_common(limit)

    def top_paths(self, limit: int = 5) -> list[tuple[str, int]]:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        return self.path_counts.most_common(limit)

    def to_dict(self, top_n: int = 5) -> dict[str, Any]:
        return {
            "total_lines": self.total_lines,
            "parsed_entries": self.parsed_entries,
            "malformed_lines": self.malformed_lines,
            "total_bytes": self.total_bytes,
            "client_error_count": self.client_error_count,
            "server_error_count": self.server_error_count,
            "error_rate_percent": self.error_rate_percent,
            "status_counts": {
                str(code): count for code, count in sorted(self.status_counts.items())
            },
            "top_ips": [{"ip": ip, "count": count} for ip, count in self.top_ips(top_n)],
            "top_paths": [{"path": path, "count": count} for path, count in self.top_paths(top_n)],
        }


def record_entry(report: AnalysisReport, entry: LogEntry) -> None:
    report.parsed_entries += 1
    report.total_bytes += entry.bytes_sent
    report.status_counts[entry.status] += 1
    report.ip_counts[entry.ip] += 1
    report.path_counts[entry.path] += 1

    if 400 <= entry.status < 500:
        report.client_error_count += 1
    elif entry.status >= 500:
        report.server_error_count += 1


def analyze_lines(lines: Iterable[str]) -> AnalysisReport:
    report = AnalysisReport()
    for line in lines:
        if not line.strip():
            continue
        report.total_lines += 1
        entry = parse_log_line(line)
        if entry is None:
            report.malformed_lines += 1
            continue
        record_entry(report, entry)
    return report