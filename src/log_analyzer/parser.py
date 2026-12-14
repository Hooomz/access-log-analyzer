from __future__ import annotations

import re
from dataclasses import dataclass

LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+)\s+"
    r"\S+\s+"
    r"(?P<user>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+\S+)?"\s+'
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes>\d+|-)"
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?$'
)


@dataclass(frozen=True)
class LogEntry:
    ip: str
    user: str | None
    timestamp: str
    method: str
    path: str
    status: int
    bytes_sent: int
    referer: str | None = None
    user_agent: str | None = None


def parse_log_line(line: str) -> LogEntry | None:
    stripped = line.strip()
    if not stripped:
        return None

    match = LOG_PATTERN.match(stripped)
    if match is None:
        return None

    raw_bytes = match.group("bytes")
    bytes_sent = 0 if raw_bytes == "-" else int(raw_bytes)
    raw_user = match.group("user")

    return LogEntry(
        ip=match.group("ip"),
        user=None if raw_user == "-" else raw_user,
        timestamp=match.group("timestamp"),
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        bytes_sent=bytes_sent,
        referer=match.group("referer"),
        user_agent=match.group("user_agent"),
    )