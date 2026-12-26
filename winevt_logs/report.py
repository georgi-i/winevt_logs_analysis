"""Write the timeline as HTML, CSV or JSON."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .events import FAILURE, SUCCESS, Event

COLUMNS = {
    "time": "Time (UTC)", "event_id": "EventID", "info": "Info", "outcome": "Outcome",
    "ip": "IP", "scope": "Scope", "ip_inferred": "IP inferred", "user": "User",
    "workstation": "Workstation", "target": "Target",
    "logon_type": "Logon type", "detail": "Detail",
    "computer": "Computer", "log": "Log", "record_id": "Record ID",
}
TEMPLATE = Path(__file__).with_name("report.html")


def summarise(events: list[Event]) -> list[dict]:
    """One row per address, those with most events first. Expects sorted events."""
    rows: dict[str, dict] = {}
    for event in events:
        if event.ip is None:
            continue
        row = rows.setdefault(event.ip, {
            "ip": event.ip, "scope": event.scope, "events": 0, "success": 0,
            "failure": 0, "first": event.time, "last": event.time, "users": set()})
        row["events"] += 1
        row["last"] = event.time
        if event.outcome in (SUCCESS, FAILURE):
            row[event.outcome] += 1
        if event.user:
            row["users"].add(event.user)
    for row in rows.values():
        row["users"] = sorted(row["users"])
    return sorted(rows.values(), key=lambda row: -row["events"])


def _rows(events: list[Event]) -> list[dict]:
    return [{name: getattr(event, name) for name in COLUMNS} for event in events]


def _csv_cell(value: object) -> object:
    # User names of failed logons are chosen by the attacker; do not let a
    # spreadsheet run one as a formula.
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def write_csv(path: Path, events: list[Event]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(COLUMNS.values())
        for row in _rows(events):
            writer.writerow(_csv_cell(value) for value in row.values())


def write_json(path: Path, events: list[Event]) -> None:
    document = {"summary": summarise(events), "events": _rows(events)}
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")


def write_html(path: Path, events: list[Event]) -> None:
    data = json.dumps({
        "columns": COLUMNS,
        "summary": summarise(events),
        "events": [list(row.values()) for row in _rows(events)],
    }, separators=(",", ":"))
    # "<" could otherwise end the <script> element from inside a user name.
    data = data.replace("<", "\\u003c")
    page = TEMPLATE.read_text(encoding="utf-8").replace("__DATA__", data)
    path.write_text(page, encoding="utf-8")


WRITERS = {".html": write_html, ".csv": write_csv, ".json": write_json}
