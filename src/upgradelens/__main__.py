"""upgradelens command line interface."""
from __future__ import annotations

import argparse

from . import audit_files, passes, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="upgradelens", description="dependency upgrade risk decomposition")
    p.add_argument("--before", required=True, help="old lockfile JSON")
    p.add_argument("--after", required=True, help="new lockfile JSON")
    p.add_argument("--meta", help="optional maintainer / license / popular metadata")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low", "info"), default="high")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = audit_files(args.before, args.after, args.meta)
    print(render_json(report) if args.format == "json" else render_text(report))
    if report.errors:
        return 2
    return 0 if passes(report, args.fail_on) else 1


if __name__ == "__main__":
    raise SystemExit(main())
