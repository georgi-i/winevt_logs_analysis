import contextlib
import csv
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from winevt_logs.cli import main
from winevt_logs.events import (LSM, RCM, RDP_CORE, SECURITY, SYSTEM, build_timeline,
                                cleared_log, parse_event, parse_ip)
from winevt_logs.progress import ProgressBar
from winevt_logs.reader import count_records, read_file
from winevt_logs.report import write_csv, write_html

# From https://github.com/omerbenamram/evtx (MIT / Apache-2.0).
SAMPLE = Path(__file__).parent / "data" / "Security_short_selected.evtx"


def record(channel, event_id, data, second=0, user_data=False, provider=None):
    body = {"UserData": {"EventXML": data}} if user_data else {"EventData": data}
    return {"Event": {"System": {
        "EventID": event_id, "Channel": channel, "Computer": "PC", "EventRecordID": second,
        "Provider": {"#attributes": {"Name": provider}}, "Security": None,
        "TimeCreated": {"#attributes": {"SystemTime": f"2024-01-01T00:00:{second:02}.1234567Z"}},
    }, **body}}


def lsm(event_id, second, **data):
    return parse_event(record(LSM, event_id, data, second, user_data=True))


def read_xml(path):
    """Records of an XML export, in the form the evtx parser gives them."""
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    for event in ET.parse(path).getroot().iter(ns + "Event"):
        system = {e.tag.removeprefix(ns): e.text or {"#attributes": e.attrib}
                  for e in event.find(ns + "System")}
        data = {e.get("Name"): e.text for e in event.find(ns + "EventData")}
        yield {"Event": {"System": system, "EventData": data}}


class ParseIp(unittest.TestCase):
    def test_forms(self):
        for text, expected in {
            "8.8.8.8": ("8.8.8.8", "public"),
            "8.8.8.8:50270": ("8.8.8.8", "public"),
            "[2001:4860:4860::8888]:3389": ("2001:4860:4860::8888", "public"),
            "::ffff:8.8.8.8": ("8.8.8.8", "public"),
            "10.0.0.1": ("10.0.0.1", "private"),
            "::1": ("::1", "loopback"),
            "fe80::1%4": ("fe80::1%4", "link-local"),
            "LOCAL": (None, None), "-": (None, None), "0.0.0.0": (None, None),
            "": (None, None), None: (None, None),
        }.items():
            self.assertEqual(parse_ip(text), expected, text)


class ParseEvent(unittest.TestCase):
    def test_1149(self):
        event = parse_event(record(RCM, 1149, {
            "Param1": "bob", "Param2": "CORP", "Param3": "8.8.8.8"}, user_data=True))
        self.assertEqual((event.ip, event.user, event.outcome),
                         ("8.8.8.8", "CORP\\bob", "attempt"))
        self.assertEqual(event.time, "2024-01-01T00:00:00.123456Z")

    def test_1149_without_address_is_kept(self):
        event = parse_event(record(RCM, 1149, {"Param1": None}, user_data=True))
        self.assertIsNone(event.ip)

    def test_rdp_core_failure(self):
        event = parse_event(record(RDP_CORE, 140, {"IPString": "8.8.8.8"}))
        self.assertEqual((event.ip, event.outcome), ("8.8.8.8", "failure"))

    def test_same_id_from_another_log_is_ignored(self):
        self.assertIsNone(parse_event(record("System", 21, {"Address": "8.8.8.8"})))

    def test_event_id_with_qualifiers(self):
        self.assertIsNotNone(parse_event(record(
            SECURITY, {"#attributes": {"Qualifiers": 0}, "#text": 4624}, {})))


    def test_system_ids_are_matched_by_provider(self):
        data = {"TSId": 1, "UserSid": "S-1-5-21-1"}
        self.assertIsNone(parse_event(record(
            SYSTEM, 7001, data, provider="Service Control Manager")))
        self.assertEqual(parse_event(record(
            SYSTEM, 7001, data, provider="Microsoft-Windows-Winlogon")).sid, "S-1-5-21-1")

    def test_cleared_log(self):
        for channel, expected in {LSM: "LocalSessionManager", "Other": None}.items():
            event = parse_event({"Event": {
                **record(SYSTEM, 104, {}, provider="Microsoft-Windows-Eventlog")["Event"],
                "UserData": {"LogFileCleared": {"Channel": channel}}}})
            self.assertEqual(cleared_log(event), expected)

    def test_target_is_only_another_machine(self):
        for target, expected in {"localhost": None, "pc$": None, "pc.corp.com": None,
                                 "SERVER": "SERVER", "8.8.8.8": "8.8.8.8"}.items():
            event = parse_event(record(SECURITY, 4648, {"TargetServerName": target}))
            self.assertEqual(event.target, expected, target)

    def test_outgoing_rdp(self):  # not confirmed with a real log
        path = Path(__file__).parent / "data" / "rdpclient_made_up.xml"
        start, end = build_timeline(map(parse_event, read_xml(path)))
        self.assertEqual((start.event_id, start.outcome, start.ip, start.target),
                         (1024, "outgoing", None, "192.168.116.74"))
        self.assertEqual((end.event_id, end.outcome, end.target, end.detail),
                         (1026, "end", "192.168.116.74", "disconnect reason 260"))
        self.assertEqual(start.user, "S-1-5-21-3471133136-2963561160-3931775028-1001")


class Timeline(unittest.TestCase):
    def test_restart_ends_sessions(self):
        logon = {"TargetLogonId": "0x99", "IpAddress": "8.8.8.8"}
        events = build_timeline(map(parse_event, [
            record(SECURITY, 4624, logon, 1),
            record(SYSTEM, 6005, {}, 2, provider="EventLog"),
            record(SECURITY, 4634, {"TargetLogonId": "0x99"}, 3)]))
        self.assertEqual([e.ip for e in events], ["8.8.8.8", None, None])

    def test_sid_is_resolved_from_other_events(self):
        events = build_timeline(map(parse_event, [
            record(SYSTEM, 7001, {"UserSid": "S-1-5-21-1"}, 1,
                   provider="Microsoft-Windows-Winlogon"),
            record(SECURITY, 4624, {"TargetUserSid": "S-1-5-21-1", "TargetUserName": "bob"}, 2)]))
        self.assertEqual(events[0].user, "bob")

    def test_logoff_gets_address_of_its_session(self):
        events = build_timeline([
            lsm(23, 3, SessionID=2),
            lsm(21, 1, SessionID=2, Address="8.8.8.8"),
            lsm(39, 2, TargetSession=2, Source=1),
            lsm(40, 4, Session=2, Reason=12),  # Windows logs it after the logoff
            lsm(40, 5, Session=3, Reason=0),
        ])
        self.assertEqual([(e.event_id, e.ip, e.ip_inferred) for e in events], [
            (21, "8.8.8.8", False), (39, "8.8.8.8", True), (23, "8.8.8.8", True),
            (40, "8.8.8.8", True), (40, None, False)])

    def test_console_logon_clears_a_reused_session(self):
        events = build_timeline([lsm(21, 1, SessionID=1, Address="8.8.8.8"),
                                 lsm(21, 2, SessionID=1, Address="LOCAL"),
                                 lsm(23, 3, SessionID=1)])
        self.assertEqual([e.ip for e in events], ["8.8.8.8", None, None])

    def test_copies_are_dropped(self):
        copies = [lsm(21, 1, SessionID=1, Address="8.8.8.8") for _ in range(2)]
        self.assertEqual(len(build_timeline(copies)), 1)


class Files(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main([str(a) for a in args])

    def test_real_failed_logon(self):
        [event] = read_file(SAMPLE).events
        self.assertEqual((event.event_id, event.ip, event.scope, event.logon_type, event.detail),
                         (4625, "23.94.153.202", "public", "10 RemoteInteractive (RDP)",
                          "wrong password"))

    def test_count_records(self):
        self.assertEqual(count_records(SAMPLE), read_file(SAMPLE).records)

    def test_progress_bar_only_in_a_terminal(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        for stream, drawn in ((Terminal(), True), (io.StringIO(), False)):
            bar = ProgressBar(1, stream)
            bar.advance()
            bar.finish()
            self.assertEqual("100%" in stream.getvalue(), drawn)

    def test_damaged_record_does_not_lose_the_rest(self):
        data = bytearray(SAMPLE.read_bytes())
        first = data.index(b"\x2a\x2a\x00\x00", 4096 + 512)
        data[first + 24:first + 28] = b"\xff\xff\xff\xff"  # start of the record's body
        path = self.folder / "damaged.evtx"
        path.write_bytes(data)
        result = read_file(path)
        self.assertTrue(result.errors)
        self.assertGreater(result.records, 0)

    def test_exit_codes(self):
        out = self.folder / "r.json"
        self.assertEqual(self.run_cli(SAMPLE, "-o", out), 0)
        self.assertEqual(json.loads(out.read_text("utf-8"))["summary"][0]["failure"], 1)
        bad = self.folder / "bad.evtx"
        bad.write_bytes(b"not a log")
        self.assertEqual(self.run_cli(SAMPLE, bad, "-o", out), 1)
        self.assertEqual(self.run_cli(bad, "-o", out), 2)
        self.assertEqual(self.run_cli(self.folder / "missing"), 2)

    def test_hostile_user_names_are_inert(self):
        event = parse_event(record(SECURITY, 4625, {
            "TargetUserName": "=1+1</script><script>alert(1)</script>", "IpAddress": "8.8.8.8"}))
        write_html(self.folder / "r.html", [event])
        self.assertNotIn("<script>alert", (self.folder / "r.html").read_text("utf-8"))
        write_csv(self.folder / "r.csv", [event])
        with (self.folder / "r.csv").open(encoding="utf-8-sig", newline="") as file:
            [row] = csv.DictReader(file)
        self.assertTrue(row["User"].startswith("'="))


if __name__ == "__main__":
    unittest.main()
