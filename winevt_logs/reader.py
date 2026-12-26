"""Read .evtx files, skipping damaged records instead of losing the file."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from evtx import PyEvtxParser

from .events import Event, parse_event


@dataclass
class FileResult:
    path: Path
    records: int = 0
    events: list[Event] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def read_file(path: Path, recover: bool = False) -> FileResult:
    """Collect the events of one log. Raises OSError/RuntimeError if unreadable."""
    result = FileResult(path)
    records = iter(PyEvtxParser(str(path), recover_records=recover).records_json())
    while True:
        try:
            record = next(records)
        except StopIteration:
            return result
        except RuntimeError as error:  # one bad record or chunk; the next may be fine
            result.errors.append(str(error))
            continue
        result.records += 1
        try:
            event = parse_event(json.loads(record["data"]))
        except (KeyError, TypeError, ValueError) as error:
            result.errors.append(
                f"record {record['event_record_id']}: unexpected structure ({error!r})")
            continue
        if event is not None:
            result.events.append(event)


def find_logs(paths: list[Path]) -> list[Path]:
    """Expand folders to the .evtx files directly inside them."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files += sorted(p for p in path.iterdir() if p.suffix.lower() == ".evtx")
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"no such file or folder: {path}")
    return files
