# Access Log Analyzer

A CLI tool in Python for parsing and summarizing HTTP access logs (Common/Combined log format), computing status code distributions, error rates, total bytes, top client IPs, and top paths, with text and JSON outputs.

## Features

- **Resilient Log Parsing:** Parses Common and Combined log lines while safely counting blank or malformed lines without aborting analysis.
- **Traffic & Error Metrics:** Tracks total lines, parsed entries, malformed lines, total bytes sent, 4xx/5xx error counts, and overall error rate percentage.
- **Top Rankings & JSON Output:** Supports `--top N` for client IPs and paths and `--json` for machine-readable output.
- **File & Stdin Support:** Reads from a file path or standard input (`stdin`).
- **Automated Quality Checks:** Linted with `ruff` and tested with `pytest` via GitHub Actions.

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
log-analyzer /path/to/access.log --top 5
```

## Docker Usage

```bash
docker build -t access-log-analyzer .
docker run --rm -v "$(pwd)/logs:/logs:ro" access-log-analyzer /logs/access.log --json
```

## Development & Testing

```bash
ruff check .
pytest -v
```