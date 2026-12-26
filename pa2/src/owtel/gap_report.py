"""Command-line entry point of C7: print a gap report for a database or a prepared input file.

    python -m owtel.gap_report --db runs/demo.db [--source BOILER-01] [--max-gaps 20]
    python -m owtel.gap_report --input examples/ac05_epoch_change.json

Input file format (JSON): {"window": 64, "records": [[source, epoch, seq], ...],
"too_old": [[source, epoch, seq], ...]}; "window" and "too_old" are optional.
Exit codes: 0 report printed, 1 invalid stored data (GapInputError), 2 usage or unreadable
input (including a file that is not a receiver database), 3 unknown --source.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys

from .gap_analyzer import GapInputError, analyze
from .gap_reader import read_snapshot


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m owtel.gap_report",
                                description="C7 gap report (read-only).")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--db", help="receiver SQLite database (opened read-only)")
    src.add_argument("--input", help="prepared JSON input file")
    p.add_argument("--window", type=int, default=None, help="replay window W (default 64)")
    p.add_argument("--max-gaps", type=int, default=100)
    p.add_argument("--source", default=None, help="report only this source")
    args = p.parse_args(argv)

    window = args.window
    try:
        if args.db is not None:
            snap = read_snapshot(args.db)
            records, too_old = snap.records, snap.too_old
        else:
            with open(args.input, encoding="utf-8") as fh:
                data = json.load(fh)
            records = [tuple(r) for r in data["records"]]
            too_old = [tuple(r) for r in data.get("too_old", [])]
            if window is None:
                window = data.get("window", 64)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        p.error(f"cannot read input: {exc}")
    try:
        report = analyze(records, too_old, window=64 if window is None else window,
                         max_gaps=args.max_gaps)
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
