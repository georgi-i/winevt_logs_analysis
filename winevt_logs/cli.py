"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .events import build_timeline
from .reader import find_logs, read_file
from .report import WRITERS, summarise


def _output(value: str) -> Path:
    path = Path(value)
    if path.suffix.lower() not in WRITERS:
        raise argparse.ArgumentTypeError(f"must end in {', '.join(WRITERS)}: {value}")
    return path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="winevt_logs_analysis",
        description="Find remote connections to a Windows machine in its event logs.")
    parser.add_argument("paths", nargs="*", type=Path, default=[Path("winevt/Logs")],
                        help=".evtx files or folders with them (default: winevt/Logs)")
    parser.add_argument("-o", "--output", action="append", type=_output, metavar="FILE",
                        help="report to write: .html, .csv or .json; may be repeated "
                             "(default: result.html)")
    parser.add_argument("--public-only", action="store_true",
                        help="keep only events with a public IP address")
    parser.add_argument("--all", action="store_true",
                        help="keep events without an IP address too (local logons)")
    parser.add_argument("--recover", action="store_true",
                        help="also look for old records in the unused space of the logs")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Return 0, 1 if some log was unreadable, or 2 if there was nothing to read."""
    args = _parser().parse_args(argv)
    try:
        files = find_logs(args.paths)
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    if not files:
        print("Error: no .evtx files found", file=sys.stderr)
        return 2

    collected, unreadable = [], 0
    for path in files:
        try:
            result = read_file(path, recover=args.recover)
        except (OSError, RuntimeError) as error:
            print(f"{path.name}: UNREADABLE: {error}", file=sys.stderr)
            unreadable += 1
            continue
        collected += result.events
        if result.events or result.errors:
            print(f"{path.name}: {result.records} records, {len(result.events)} relevant")
        if result.errors:
            print(f"{path.name}: skipped {len(result.errors)} damaged record(s), "
                  f"first: {result.errors[0]}", file=sys.stderr)
    if unreadable == len(files):
        return 2

    timeline = build_timeline(collected)
    if args.public_only:
        events = [e for e in timeline if e.scope == "public"]
    elif args.all:
        events = timeline
    else:
        events = [e for e in timeline if e.ip]

    print(f"\n{len(events)} events from {len(summarise(events))} addresses "
          f"({len(timeline) - len(events)} left out by the address filter)")
    for path in args.output or [Path("result.html")]:
        WRITERS[path.suffix.lower()](path, events)
        print(f"Wrote {path}")
    return 1 if unreadable else 0
