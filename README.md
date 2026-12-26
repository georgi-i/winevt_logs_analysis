## Winevt logs analysis (Remote connections)

Finds remote connections to a Windows machine in its event logs (`.evtx`): who connected, from which IP address, when, and whether the logon succeeded. It runs on Windows, Linux and macOS, and does not need the machine the logs came from.

### Usage

Requires Python 3.10 or newer.

```bash
pip install -r requirements.txt
```

```bash
python winevt_logs_analysis.py
```

Without arguments it reads `winevt/Logs` in the current folder and writes `result.html`, replacing an earlier one. Other examples:

```bash
python winevt_logs_analysis.py D:\evidence\Logs -o report.html -o report.csv
```

```bash
python winevt_logs_analysis.py Security.evtx --public-only -o public.json
```

| Option | Meaning |
| --- | --- |
| `-o FILE` | Report to write, `.html`, `.csv` or `.json`. May be repeated. |
| `--public-only` | Keep only events from or to a public IP address. |
| `--all` | Keep local sessions too, i.e. every collected event. |
| `--recover` | Also look for old records in the unused space of the logs, e.g. after a log was cleared. |

Logs are recognised by their content, so renamed, archived and forwarded logs work. Damaged records are skipped and reported. The exit code is 0 on success, 1 if some log was unreadable, and 2 if nothing could be read.

To collect the logs of a running machine, export them from an elevated prompt, e.g. `wevtutil epl Security Security.evtx`.

### Execution Example

The progress bar covers all logs together:

![Progress bar while the logs are read](progress.png)

When it is done, it prints how many records each log had and how many are relevant, and warns if a log was cleared:

![Terminal output of a finished run](search.png)

Two of the logs here contain damaged records; these are skipped and the rest is still used.

### Result Example

`result.html` opens in any browser, also offline. The upper table has one row per IP address, the lower one lists every event in time order:

![HTML report with a table of IP addresses and a timeline](result.png)

Click an address to see only its events. Here the network logon (type 3) and the RDP logon (type 10) of one address are followed by the logoff:

![Timeline filtered to one IP address](result_filtered.png)

The examples use public sample logs from [omerbenamram/evtx](https://github.com/omerbenamram/evtx/tree/master/samples).

### How it works

1. **Read** (`winevt_logs/reader.py`): opens each `.evtx` with the [evtx](https://pypi.org/project/evtx/) parser and skips damaged records.
2. **Select** (`winevt_logs/events.py`): keeps the events below, matched by log and event ID, and extracts the address, user, workstation, logon type and failure reason.
3. **Connect** (`winevt_logs/events.py`): merges all logs into one timeline in UTC, drops duplicates, and gives logoff events the address of their session.
4. **Report** (`winevt_logs/report.py`): writes HTML, CSV or JSON.

To collect another event, add a line to `SPECS` in `winevt_logs/events.py`.

### Events

| Log | Events |
| --- | --- |
| Security | 4624, 4625, 4634, 4647, 4648, 4778, 4779, 4800, 4801, 1102 (log cleared) |
| System | 7001, 7002 (logon, logoff), 6005, 6006, 6008, 1074 (start, stop), 104 (log cleared) |
| TerminalServices-RemoteConnectionManager | 1149 |
| TerminalServices-LocalSessionManager | 21, 22, 23, 24, 25, 39, 40 |
| RemoteDesktopServices-RdpCoreTS | 131, 140 |
| TerminalServices-RDPClient | 1024, 1102, 1026 (outgoing RDP and its end; **not tested with a real log yet**) |

LocalSessionManager 39 is also tested only with made-up records. Without options the report has remote connections plus starts, stops and cleared logs of the machine.

### Reading the results

- All times are UTC.
- **1149 is not proof of a logon.** It is logged when a client connects; look for a 4624 or 21 from the same address.
- **4624 is not only RDP.** Logon type 10 is RDP, 7 can be an RDP reconnect, and 3 is a network logon (file shares, but also the first step of RDP with NLA).
- **Target** is the other machine when the connection was made from this one (4648, RDPClient). For 1026 it is taken from the 1024 of the same connection.
- 4778, 4779, 4800 and 4801 are only logged if the audit policy asks for them, so their absence proves nothing.
- Logoff events contain no address. It is taken from the logon of the same session, and marked with `*` in HTML or `IP inferred` in CSV and JSON.

### Tests

```bash
python -m unittest
```
