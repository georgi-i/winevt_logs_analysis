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
RDP_CLIENT = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
SYSTEM = "System"

LOG_NAMES = {
    SECURITY: "Security",
    RCM: "RemoteConnectionManager",
    LSM: "LocalSessionManager",
    RDP_CORE: "RdpCoreTS",
    RDP_CLIENT: "RDPClient",
    SYSTEM: "System",
}

# What an event says about the connection.
ATTEMPT = "attempt"  # reached the machine; says nothing about a successful logon
SUCCESS = "success"
FAILURE = "failure"
END = "end"  # logoff or disconnect
OUTGOING = "outgoing"  # from this machine to another one, named in `target`
INFO = "info"  # something else that happened in a session
MACHINE = "machine"  # start, stop or a cleared log: explains gaps in the sessions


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
    target: str | None = None
    provider: str | None = None  # needed where providers share a log and event IDs


def _logon(info: str, outcome: str, session: str | None) -> EventSpec:
    return EventSpec(info, outcome, "IpAddress", "TargetUserName", "TargetDomainName",
                     "WorkstationName", session)


def _logoff(info: str) -> EventSpec:
    return EventSpec(info, END, None, "TargetUserName", "TargetDomainName", None,
                     "TargetLogonId")


def _window_station(info: str, outcome: str) -> EventSpec:
    return EventSpec(info, outcome, "ClientAddress", "AccountName", "AccountDomain",
                     "ClientName", "LogonID")


def _lock(info: str) -> EventSpec:
    return EventSpec(info, INFO, None, "TargetUserName", "TargetDomainName", None,
                     "TargetLogonId")


def _cleared(info: str) -> EventSpec:
    return EventSpec(info, MACHINE, None, "SubjectUserName", "SubjectDomainName",
                     provider="Microsoft-Windows-Eventlog")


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
    (LSM, 23): EventSpec("RDP session logoff", END, user="User", session="SessionID"),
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
    (SECURITY, 4648): EventSpec("Logon attempted with explicit credentials", ATTEMPT,
                                "IpAddress", "TargetUserName", "TargetDomainName",
                                target="TargetServerName"),
    (SECURITY, 4800): _lock("Workstation locked"),
    (SECURITY, 4801): _lock("Workstation unlocked"),
    (SECURITY, 1102): _cleared("Security log cleared"),

    (SYSTEM, 104): _cleared("Event log cleared"),
    (SYSTEM, 1074): EventSpec("Shutdown or restart requested", MACHINE, user="param7",
                              provider="User32"),
    (SYSTEM, 6005): EventSpec("Windows started (event log service)", MACHINE,
                              provider="EventLog"),
    (SYSTEM, 6006): EventSpec("Windows shut down (event log service)", MACHINE,
                              provider="EventLog"),
    (SYSTEM, 6008): EventSpec("Previous shutdown was unexpected", MACHINE,
                              provider="EventLog"),
    (SYSTEM, 7001): EventSpec("User logged on (Winlogon)", SUCCESS,
                              provider="Microsoft-Windows-Winlogon"),
    (SYSTEM, 7002): EventSpec("User logged off (Winlogon)", END,
                              provider="Microsoft-Windows-Winlogon"),

    # Not tested with a real log yet.
    (RDP_CLIENT, 1024): EventSpec("Outgoing RDP connection to a server", OUTGOING,
                                  target="Value"),
    (RDP_CLIENT, 1102): EventSpec("Outgoing RDP connection to an address", OUTGOING,
                                  target="Value"),
    (RDP_CLIENT, 1026): EventSpec("Outgoing RDP connection ended", END),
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
    target: str | None = None  # the other machine, if this one connected to it
    sid: str | None = None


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


def _user(name: str | None, domain: str | None) -> str | None:
    return f"{domain}\\{name}" if name and domain else name


def _detail(event_id: int, data: dict[str, Any]) -> str | None:
    if event_id == 4648:
        subject = _user(_text(data.get("SubjectUserName")), _text(data.get("SubjectDomainName")))
        return f"by {subject}" if subject else None
    if event_id == 104 and (log := _text(data.get("Channel"))):
        return f"log {log}"
    if event_id == 1074:
        return f"{_text(data.get('param5')) or 'shutdown'} by {_text(data.get('param1'))}"
    if event_id == 1026 and (reason := _text(data.get("Value"))):
        return f"disconnect reason {reason}"
    if event_id in (7001, 7002) and (session := _text(data.get("TSId"))):
        return f"session {session}"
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


def _sid(channel: str, system: dict[str, Any], data: dict[str, Any]) -> str | None:
    if channel == RDP_CLIENT:  # logged by the user's own process
        return _text(((system.get("Security") or {}).get("#attributes") or {}).get("UserID"))
    return _text(data.get("TargetUserSid")) or _text(data.get("UserSid"))


def _other_machine(target: str | None, computer: str) -> str | None:
    """The target of a connection, or None if it is this machine itself."""
    if target is None:
        return None
    host = target.rstrip("$").partition(".")[0].lower()
    return None if host in ("localhost", computer.partition(".")[0].lower()) else target


def parse_event(record: dict[str, Any]) -> Event | None:
    """Convert a record (evtx JSON) to an `Event`; None if it is not collected."""
    event = record["Event"]
    system = event["System"]
    event_id = _number(system["EventID"])
    channel = _text(system.get("Channel")) or ""
    spec = SPECS.get((channel, event_id))
    if spec is None:
        return None
    if spec.provider:
        provider = (system.get("Provider") or {}).get("#attributes") or {}
        if provider.get("Name") != spec.provider:
            return None

    data = _event_data(event)

    def field(name: str | None) -> str | None:
        return _text(data.get(name)) if name else None

    ip, scope = parse_ip(field(spec.ip))
    logon_type = _number(data.get("LogonType"))
    computer = _text(system.get("Computer")) or ""
    session = field(spec.session)
    if channel == RDP_CLIENT:  # the events of one connection share an activity
        correlation = (system.get("Correlation") or {}).get("#attributes") or {}
        session = _text(correlation.get("ActivityID"))

    return Event(
        time=_normalise_time(system["TimeCreated"]["#attributes"]["SystemTime"]),
        event_id=event_id,
        info=spec.info,
        outcome=spec.outcome,
        ip=ip,
        scope=scope,
        user=_user(field(spec.user), field(spec.domain)),
        workstation=field(spec.workstation),
        logon_type=None if logon_type is None
        else f"{logon_type} {LOGON_TYPES.get(logon_type, '')}".strip(),
        detail=_detail(event_id, data),
        computer=computer,
        log=LOG_NAMES[channel],
        record_id=_number(system.get("EventRecordID")) or 0,
        session=session,
        target=_other_machine(field(spec.target), computer),
        sid=_sid(channel, system, data),
    )


def cleared_log(event: Event) -> str | None:
    """Name of the log this event says was cleared, if it is one that is read here."""
    if (event.log, event.event_id) == ("Security", 1102):
        return "Security"
    if (event.log, event.event_id) == ("System", 104):
        return LOG_NAMES.get((event.detail or "").removeprefix("log "))
    return None


def build_timeline(events: Iterable[Event]) -> list[Event]:
    """Sort, drop copies, and fill in what other events of the session know.

    Logoff events have no address of their own, only the ID of the session that
    an earlier logon event opened. Some events name the user only by SID.
    """
    unique = {(e.computer, e.log, e.record_id, e.time, e.event_id): e for e in events}
    timeline = sorted(unique.values(), key=lambda e: (e.time, e.log, e.record_id))

    addresses: dict[tuple[str, str, str], tuple[str | None, str | None]] = {}
    # A logoff does not end the lookup: Windows logs more events after it (4634
    # after 4647, 40 after 23). The next logon with the same ID replaces the entry.
    targets: dict[tuple[str, str], str] = {}
    names = {e.sid: e.user for e in timeline if e.sid and e.user}
    for event in timeline:
        if event.user is None and event.sid:
            event.user = names.get(event.sid, event.sid)
        if (event.log, event.event_id) == ("System", 6005):
            # Session IDs start over after a restart.
            for key in [k for k in addresses if k[0] == event.computer]:
                del addresses[key]
        if event.session is None:
            continue
        if event.log == LOG_NAMES[RDP_CLIENT]:
            connection = (event.computer, event.session)
            if event.target:
                targets[connection] = event.target
            event.target = targets.get(connection)
            continue
        key = (event.computer, event.log, event.session)
        if (event.log, event.event_id) in WITH_IP:
            # Also stored when empty: a console logon may reuse a session ID.
            addresses[key] = (event.ip, event.scope)
        elif event.ip is None and key in addresses:
            event.ip, event.scope = addresses[key]
            event.ip_inferred = event.ip is not None
    return timeline
