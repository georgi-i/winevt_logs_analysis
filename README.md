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
| `--public-only` | Keep only events with a public IP address. |
| `--all` | Keep events without an IP address too (local logons). |
| `--recover` | Also look for old records in the unused space of the logs, e.g. after a log was cleared. |

Logs are recognised by their content, so renamed, archived and forwarded logs work. Damaged records are skipped and reported. The exit code is 0 on success, 1 if some log was unreadable, and 2 if nothing could be read.

To collect the logs of a running machine, export them from an elevated prompt, e.g. `wevtutil epl Security Security.evtx`.

### Events

| Log | Events |
| --- | --- |
| Security | 4624, 4625, 4634, 4647, 4778, 4779 |
| TerminalServices-RemoteConnectionManager | 1149 |
| TerminalServices-LocalSessionManager | 21, 22, 23, 24, 25, 39, 40 |
| RemoteDesktopServices-RdpCoreTS | 131, 140 |

### Reading the results

- All times are UTC.
- **1149 is not proof of a logon.** It is logged when a client connects; look for a 4624 or 21 from the same address.
- **4624 is not only RDP.** Logon type 10 is RDP, 7 can be an RDP reconnect, and 3 is a network logon (file shares, but also the first step of RDP with NLA).
- Logoff events contain no address. It is taken from the logon of the same session, and marked with `*` in HTML or `IP inferred` in CSV and JSON.

### Tests

```bash
python -m unittest
```
