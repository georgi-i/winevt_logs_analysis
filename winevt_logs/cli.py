"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .events import MACHINE, Event, build_timeline, cleared_log, parse_ip
from .progress import ProgressBar
from .reader import count_records, find_logs, read_file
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
                        help="keep only events from or to a public IP address")
    parser.add_argument("--all", action="store_true",
                        help="keep local sessions too, i.e. every collected event")
    parser.add_argument("--recover", action="store_true",
                        help="also look for old records in the unused space of the logs")
    return parser


def _is_remote(event: Event) -> bool:
    return bool(event.ip or event.target) or event.log == "RDPClient"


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
    messages = []  # printed after the progress bar is done
    progress = ProgressBar(sum(map(count_records, files)))
    for path in files:
        try:
            result = read_file(path, args.recover, progress.advance)
        except (OSError, RuntimeError) as error:
            messages.append((sys.stderr, f"{path.name}: UNREADABLE: {error}"))
            unreadable += 1
            continue
        collected += result.events
        if result.events or result.errors:
            messages.append((sys.stdout, f"{path.name}: {result.records} records, "
                                         f"{len(result.events)} relevant"))
        if result.errors:
            messages.append((sys.stderr, f"{path.name}: skipped {len(result.errors)} "
                                         f"damaged record(s), first: {result.errors[0]}"))
    progress.finish()
    for stream, message in messages:
        print(message, file=stream, flush=True)
    if unreadable == len(files):
        return 2

    timeline = build_timeline(collected)
    if args.public_only:
        events = [e for e in timeline if e.scope == "public"
                  or parse_ip(e.target)[1] == "public"]
    elif args.all:
        events = timeline
    else:
        events = [e for e in timeline if _is_remote(e) or e.outcome == MACHINE]

    print(f"\n{len(events)} events from {len(summarise(events))} addresses "
          f"({len(timeline) - len(events)} left out by the filter)")
    for event in timeline:
        if log := cleared_log(event):
            print(f"Warning: {log} log cleared at {event.time[:19]}Z on {event.computer} "
                  f"by {event.user}; earlier sessions may be missing", file=sys.stderr)
    for path in args.output or [Path("result.html")]:
        WRITERS[path.suffix.lower()](path, events)
        print(f"Wrote {path}")
    return 1 if unreadable else 0
