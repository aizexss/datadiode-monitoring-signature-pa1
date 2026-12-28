"""Command-line entry point of C7 (PA2 v1.1): print a data quality report.

    python -m owtel.quality_report --db runs/demo.db [--source BOILER-01]
    python -m owtel.quality_report --input examples/ac15_out_of_range.json

Input file format (JSON): {"window": 64, "now": 100, "stale_after": 100, "stuck_tolerance": 0.1,
"samples": [[source, epoch, seq, received_at, payload], ...], "too_old": [...]}; payload is a JSON
object (or a string, sent as it is). Everything except "samples" is optional.
Exit codes: 0 report printed, 1 invalid stored data (GapInputError), 2 usage or unreadable
input, 3 unknown --source.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys

from .gap_analyzer import GapInputError
from .gap_reader import read_quality_snapshot
from .quality_analyzer import analyze_quality


def _payload(value) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m owtel.quality_report",
                                description="C7 data quality report (read-only).")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--db", help="receiver SQLite database (opened read-only)")
    src.add_argument("--input", help="prepared JSON input file")
    p.add_argument("--window", type=int, default=None, help="replay window W (default 64)")
    p.add_argument("--now", type=int, default=None,
                   help="receiver time of the report (default: latest received_at)")
    p.add_argument("--stale-after", type=int, default=None, help="default 100")
    p.add_argument("--max-findings", type=int, default=100)
    p.add_argument("--source", default=None, help="report only this source")
    p.add_argument("--stuck-tolerance", type=float, default=None,
                   help="STUCK: largest spread (max - min) of a frozen run (default 0)")
    args = p.parse_args(argv)

    opts = {"window": args.window, "now": args.now, "stale_after": args.stale_after,
            "stuck_tolerance": args.stuck_tolerance}
    rejected = None
    try:
        if args.db is not None:
            snap = read_quality_snapshot(args.db)
            samples, too_old, rejected = snap.samples, snap.too_old, snap.rejected
        else:
            with open(args.input, encoding="utf-8") as fh:
                data = json.load(fh)
            samples = [tuple(r[:4]) + (_payload(r[4]),) if isinstance(r, list) and len(r) == 5
                       else r for r in data["samples"]]
            too_old = [tuple(r) for r in data.get("too_old", [])]
            for key in opts:
                if opts[key] is None and key in data:
                    opts[key] = data[key]
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        p.error(f"cannot read input: {exc}")
    kwargs = {k: v for k, v in opts.items() if v is not None}
    try:
        report = analyze_quality(samples, too_old, max_findings=args.max_findings,
                                 rejected=rejected, **kwargs)
    except GapInputError as exc:
        print(f"invalid stored record: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        p.error(str(exc))
    if args.source is not None:
        if args.source not in report["sources"]:
            print(f"no stored records for source {args.source!r}", file=sys.stderr)
            return 3
        report["sources"] = {args.source: report["sources"][args.source]}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
