"""Which events are collected, and how a raw record becomes an `Event`.

To support another event, add an `EventSpec` to `SPECS`.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Iterable

SECURITY = "Security"
RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
RDP_CORE = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"

LOG_NAMES = {
    SECURITY: "Security",
    RCM: "RemoteConnectionManager",
    LSM: "LocalSessionManager",
    RDP_CORE: "RdpCoreTS",
}

# What an event says about the connection.
ATTEMPT = "attempt"  # reached the machine; says nothing about a successful logon
SUCCESS = "success"
FAILURE = "failure"
END = "end"  # logoff or disconnect


@dataclass(frozen=True)
class EventSpec:
    """Describes an event; the last fields name the event's own data fields."""

    info: str
    outcome: str
    ip: str | None = None
    user: str | None = None
    domain: str | None = None
    workstation: str | None = None
    session: str | None = None
    closes_session: bool = False


def _logon(info: str, outcome: str, session: str | None) -> EventSpec:
    return EventSpec(info, outcome, "IpAddress", "TargetUserName", "TargetDomainName",
                     "WorkstationName", session)


def _logoff(info: str) -> EventSpec:
    # 4647 is followed by a 4634 for the same logon, so neither closes the session.
    return EventSpec(info, END, None, "TargetUserName", "TargetDomainName", None,
                     "TargetLogonId")


def _window_station(info: str, outcome: str) -> EventSpec:
    return EventSpec(info, outcome, "ClientAddress", "AccountName", "AccountDomain",
                     "ClientName", "LogonID")


def _session(info: str, outcome: str) -> EventSpec:
    return EventSpec(info, outcome, "Address", "User", session="SessionID")


SPECS: dict[tuple[str, int], EventSpec] = {
    # Logged when a client connects. Only with NLA does it also mean that the
    # credentials were accepted, so on its own it does not prove a logon.
    (RCM, 1149): EventSpec("RDP connection established (not proof of logon)", ATTEMPT,
                           "Param3", "Param1", "Param2"),

    (RDP_CORE, 131): EventSpec("RDP connection accepted by server", ATTEMPT, "ClientIP"),
    (RDP_CORE, 140): EventSpec("RDP connection failed: wrong user name or password",
                               FAILURE, "IPString"),

    (LSM, 21): _session("RDP session logon", SUCCESS),
    (LSM, 22): _session("RDP session shell start (desktop loaded)", SUCCESS),
    (LSM, 23): EventSpec("RDP session logoff", END, user="User", session="SessionID",
                         closes_session=True),
    (LSM, 24): _session("RDP session disconnected", END),
    (LSM, 25): _session("RDP session reconnected", SUCCESS),
    (LSM, 39): EventSpec("RDP session disconnected by a session", END,
                         session="TargetSession"),
    (LSM, 40): EventSpec("RDP session disconnected or reconnected (see reason)", END,
                         session="Session"),

    (SECURITY, 4624): _logon("Logon succeeded", SUCCESS, "TargetLogonId"),
    (SECURITY, 4625): _logon("Logon failed", FAILURE, None),
    (SECURITY, 4634): _logoff("Logoff"),
    (SECURITY, 4647): _logoff("Logoff initiated by user"),
    (SECURITY, 4778): _window_station("Session reconnected", SUCCESS),
    (SECURITY, 4779): _window_station("Session disconnected", END),
}

# Events that carry an address field, by the names used in `Event`.
WITH_IP = {(LOG_NAMES[channel], event_id)
           for (channel, event_id), spec in SPECS.items() if spec.ip}

LOGON_TYPES = {
    2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock",
    8: "NetworkCleartext", 9: "NewCredentials", 10: "RemoteInteractive (RDP)",
    11: "CachedInteractive", 12: "CachedRemoteInteractive", 13: "CachedUnlock",
}

FAILURE_REASONS = {
    0xC0000064: "user does not exist",
    0xC000006A: "wrong password",
    0xC000006D: "bad user name or password",
    0xC000006E: "account restriction",
    0xC000006F: "outside allowed hours",
    0xC0000070: "workstation not allowed",
    0xC0000071: "password expired",
    0xC0000072: "account disabled",
    0xC0000133: "clock skew with the domain controller",
    0xC000015B: "logon type not granted",
    0xC0000193: "account expired",
    0xC0000224: "password must be changed",
    0xC0000234: "account locked out",
}


@dataclass
class Event:
    time: str  # ISO 8601, UTC, microseconds
    event_id: int
    info: str
    outcome: str
    ip: str | None
    scope: str | None  # public / private / loopback / link-local
    user: str | None
    workstation: str | None
    logon_type: str | None
    detail: str | None
    computer: str
    log: str
    record_id: int
    ip_inferred: bool = False  # taken from an earlier event of the same session
    session: str | None = None
    closes_session: bool = False


def parse_ip(value: str | None) -> tuple[str | None, str | None]:
    """Return (address, scope), or (None, None) for "-", "LOCAL", host names, etc.

    Accepts IPv4 and IPv6, with or without a port ("1.2.3.4:5", "[::1]:5").
    """
    if not value:
        return None, None
    value = value.strip()
    if value.startswith("["):
        value = value[1:].partition("]")[0]
    elif value.count(":") == 1:
        value = value.partition(":")[0]
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None, None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_unspecified:
        return None, None
    if address.is_loopback:
        scope = "loopback"
    elif address.is_link_local:
        scope = "link-local"
    elif address.is_global:
        scope = "public"
    else:
        scope = "private"
    return str(address), scope


def _text(value: Any) -> str | None:
    """Field text, with Windows' placeholders for "empty" turned into None."""
    if isinstance(value, dict):
        value = value.get("#text")
    if value is None:
        return None
    text = str(value).strip()
    return None if text in ("", "-") else text


def _number(value: Any) -> int | None:
    text = _text(value)
    try:
        return int(text, 0) if text else None
    except ValueError:
        return None


def _normalise_time(value: str) -> str:
    """Give every timestamp the same width, so that text order is time order."""
    seconds, _, fraction = value.rstrip("Z").partition(".")
    return f"{seconds.replace(' ', 'T')}.{fraction[:6]:0<6}Z"


def _event_data(event: dict[str, Any]) -> dict[str, Any]:
    data = event.get("EventData") or {}
    if not data:
        # UserData holds one element (EventXML), which holds the fields.
        for key, value in (event.get("UserData") or {}).items():
            if key != "#attributes" and isinstance(value, dict):
                return value
    return data if isinstance(data, dict) else {}


def _detail(event_id: int, data: dict[str, Any]) -> str | None:
    if event_id == 4625:
        # SubStatus is the precise reason, but is 0 when Status already is.
        code = _number(data.get("SubStatus")) or _number(data.get("Status"))
        if code is None:
            return None
        code &= 0xFFFFFFFF
        return FAILURE_REASONS.get(code, f"status 0x{code:08X}")
    if event_id == 40 and (reason := _text(data.get("Reason"))):
        return f"reason code {reason}"
    if event_id == 39 and (source := _text(data.get("Source"))):
        return f"by session {source}"
    return None


def parse_event(record: dict[str, Any]) -> Event | None:
    """Convert a record (evtx JSON) to an `Event`; None if it is not collected."""
    event = record["Event"]
    system = event["System"]
    event_id = _number(system["EventID"])
    channel = _text(system.get("Channel")) or ""
    spec = SPECS.get((channel, event_id))
    if spec is None:
        return None

    data = _event_data(event)

    def field(name: str | None) -> str | None:
        return _text(data.get(name)) if name else None

    ip, scope = parse_ip(field(spec.ip))
    user, domain = field(spec.user), field(spec.domain)
    if user and domain:
        user = f"{domain}\\{user}"
    logon_type = _number(data.get("LogonType"))
    computer = _text(system.get("Computer")) or ""
    session = field(spec.session)

    return Event(
        time=_normalise_time(system["TimeCreated"]["#attributes"]["SystemTime"]),
        event_id=event_id,
        info=spec.info,
        outcome=spec.outcome,
        ip=ip,
        scope=scope,
        user=user,
        workstation=field(spec.workstation),
        logon_type=None if logon_type is None
        else f"{logon_type} {LOGON_TYPES.get(logon_type, '')}".strip(),
        detail=_detail(event_id, data),
        computer=computer,
        log=LOG_NAMES[channel],
        record_id=_number(system.get("EventRecordID")) or 0,
        session=session,
        closes_session=spec.closes_session,
    )


def build_timeline(events: Iterable[Event]) -> list[Event]:
    """Sort, drop copies, and give logoff events the address of their session.

    Logoff events have no address of their own, only the ID of the session that
    an earlier logon event opened.
    """
    unique = {(e.computer, e.log, e.record_id, e.time, e.event_id): e for e in events}
    timeline = sorted(unique.values(), key=lambda e: (e.time, e.log, e.record_id))

    addresses: dict[tuple[str, str, str], tuple[str | None, str | None]] = {}
    for event in timeline:
        if event.session is None:
            continue
        key = (event.computer, event.log, event.session)
        if (event.log, event.event_id) in WITH_IP:
            # Also stored when empty: a console logon may reuse a session ID.
            addresses[key] = (event.ip, event.scope)
        elif event.ip is None and key in addresses:
            event.ip, event.scope = addresses[key]
            event.ip_inferred = event.ip is not None
        if event.closes_session:
            addresses.pop(key, None)
    return timeline
