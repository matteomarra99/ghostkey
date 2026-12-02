from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .reporter import render_json_report, render_terminal_report
from .rules import Severity
from .scanner import run_audit


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghostkey",
        description="Ultra-fast local secrets, SSH key, and AI-agent (MCP) configuration auditor.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or file to scan (default: current directory)",
    )
    parser.add_argument(
        "--home",
        action="store_true",
        help="Also audit ~/.ssh keys, shell history, AWS credentials, and global AI/MCP configs",
    )
    parser.add_argument(
        "--reveal",
        action="store_true",
        help="Show full unmasked secrets in output (avoid when sharing screenshots)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings as structured JSON for CI/CD pipelines",
    )
    parser.add_argument(
        "--min-severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="LOW",
        help="Minimum severity level to report (default: LOW)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    target = Path(args.path).expanduser().resolve()
    if not target.exists():
        print(f"Error: target path '{target}' does not exist.", file=sys.stderr)
        sys.exit(2)

    min_sev = Severity[args.min_severity]
    result = run_audit(target_path=target, include_home=args.home, min_severity=min_sev)

    if args.json:
        render_json_report(result, reveal=args.reveal)
    else:
        render_terminal_report(result, target=str(target), reveal=args.reveal)

    # Exit with code 1 if HIGH or CRITICAL issues are detected (CI-friendly)
    has_severe = any(f.severity >= Severity.HIGH for f in result.findings)
    sys.exit(1 if has_severe else 0)


if __name__ == "__main__":
    main()
