"""Command-line entry point."""

import argparse
import json
import sys

from .discovery import run_recon
from .report import write_report
from .scope import ScopeError


def build_parser():
    parser = argparse.ArgumentParser(
        prog="whale-security",
        description="Bounded public-surface reconnaissance for nextm.me.",
    )
    parser.add_argument("--target", required=True, help="Authorized origin, e.g. https://nextm.me/")
    parser.add_argument("--max-assets", type=int, default=8, help="Maximum same-origin JS assets (0-8)")
    parser.add_argument("--delay", type=float, default=1.2, help="Delay between requests; minimum 1 second")
    parser.add_argument("--output-dir", default="reports", help="Directory for JSON and Markdown reports")
    return parser


def main():
    args = build_parser().parse_args()
    try:
        result = run_recon(args.target, args.max_assets, args.delay)
        json_path, md_path = write_report(result, args.output_dir)
    except (ScopeError, ValueError) as exc:
        print(f"Scope/configuration error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({
        "target": result["target"],
        "requests": result["request_policy"]["actual_requests"],
        "observations": len(result["observations"]),
        "json_report": str(json_path),
        "markdown_report": str(md_path),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
