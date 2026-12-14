from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from pathlib import Path

from log_analyzer.analyzer import AnalysisReport, analyze_lines


def _iter_source_lines(file_path: Path | None) -> Iterable[str]:
    if file_path is None:
        return sys.stdin
    with file_path.open(encoding="utf-8", errors="replace") as handle:
        return list(handle)


def format_text_report(report: AnalysisReport, top_n: int) -> str:
    lines = [
        "Access Log Analysis Summary",
        "---------------------------",
        f"Total non-empty lines : {report.total_lines}",
        f"Parsed entries        : {report.parsed_entries}",
        f"Malformed lines       : {report.malformed_lines}",
        f"Total bytes sent      : {report.total_bytes}",
        f"4xx client errors     : {report.client_error_count}",
        f"5xx server errors     : {report.server_error_count}",
        f"Error rate (%)        : {report.error_rate_percent}",
        "",
        "Status codes:",
    ]
    for code, count in sorted(report.status_counts.items()):
        lines.append(f"  {code}: {count}")

    lines.append("")
    lines.append(f"Top {top_n} client IPs:")
    for ip, count in report.top_ips(top_n):
        lines.append(f"  {ip}: {count}")

    lines.append("")
    lines.append(f"Top {top_n} paths:")
    for path, count in report.top_paths(top_n):
        lines.append(f"  {path}: {count}")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Analyze HTTP access logs for status codes, error rate, IPs, and paths.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        type=Path,
        default=None,
        help="Path to access log file (reads stdin if omitted)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Number of top IPs and paths to display (default: 5)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.top < 1:
        parser.error("--top must be at least 1")

    if args.file is not None and not args.file.is_file():
        print(f"Error: log file not found: {args.file}", file=sys.stderr)
        return 1

    lines = _iter_source_lines(args.file)
    report = analyze_lines(lines)

    if args.as_json:
        print(json.dumps(report.to_dict(top_n=args.top), indent=2))
    else:
        print(format_text_report(report, top_n=args.top))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())