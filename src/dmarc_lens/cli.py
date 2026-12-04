"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, load
from .analyze import SUSPICIOUS, CustomSender, analyze
from .render import to_csv, to_html, to_json, to_text

EPILOG = """examples:
  dmarc-lens ~/Downloads/dmarc/                 summary of every report in a folder
  dmarc-lens reports.mbox --format html -o dmarc.html
  dmarc-lens *.xml.gz --format csv > rows.csv
  dmarc-lens inbox/ --sender "Office relay=203.0.113.10/32" --resolve
  dmarc-lens inbox/ --fail-on-suspicious        exit 1 when spoofing is seen (for cron/CI)
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmarc-lens",
        description="Analyse DMARC aggregate (RUA) reports: .xml, .xml.gz, .zip, .eml, .mbox "
        "files or folders.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("paths", nargs="+", help="report files or folders")
    p.add_argument("-f", "--format", choices=["text", "json", "csv", "html"], default="text")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("-d", "--domain", action="append", default=[], help="only this domain")
    p.add_argument(
        "--sender",
        action="append",
        default=[],
        metavar="NAME=CIDR",
        help="declare one of your own sending servers or ranges (repeatable)",
    )
    p.add_argument("--resolve", action="store_true", help="reverse-DNS unknown IPs (network)")
    p.add_argument(
        "--max-loss",
        type=float,
        default=2.0,
        help="max %% of legitimate mail allowed to fail before a policy step (default 2)",
    )
    p.add_argument("--min-messages", type=int, default=100, help="default 100")
    p.add_argument("--min-days", type=float, default=7.0, help="default 7")
    p.add_argument("--top", type=int, default=10, help="sources listed per domain (text)")
    p.add_argument(
        "--fail-on-suspicious",
        action="store_true",
        help="exit with status 1 when any suspicious volume is found",
    )
    p.add_argument("-q", "--quiet", action="store_true", help="hide warnings")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        custom = [CustomSender.parse(s) for s in args.sender]
    except ValueError as exc:
        print(f"dmarc-lens: --sender: {exc}", file=sys.stderr)
        return 2
    missing = [p for p in args.paths if not Path(p).exists()]
    if missing:
        print(f"dmarc-lens: not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    reports, warnings = load(args.paths)
    if not args.quiet:
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
    if not reports:
        print("dmarc-lens: no DMARC aggregate reports found", file=sys.stderr)
        return 2
    result = analyze(
        reports,
        resolve=args.resolve,
        custom=custom,
        domain_filter=args.domain,
        max_loss=args.max_loss,
        min_messages=args.min_messages,
        min_days=args.min_days,
    )
    if args.format == "json":
        out = to_json(result)
    elif args.format == "csv":
        out = to_csv(result)
    elif args.format == "html":
        out = to_html(result)
    else:
        out = to_text(result, top=args.top)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        if not args.quiet:
            print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(out)
    if args.fail_on_suspicious and any(d.by_class[SUSPICIOUS] for d in result.domains):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
