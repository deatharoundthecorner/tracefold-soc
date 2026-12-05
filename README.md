# Tracefold SOC

A single-analyst authentication investigation workbench built with Codex. The operational workspace starts empty. A separate synthetic workspace includes 99 sign-ins and four alerts for interviews. Everything runs on the local computer.

## Start on Windows

1. Extract the entire ZIP to a folder. Install Python 3.10 or later if needed. The app uses only the standard library.
2. For file imports, double-click **Start-Workspace.cmd**. For ongoing collection from this Windows computer, double-click **Start-Windows-Live.cmd** instead. Run one launcher at a time. Changing modes uses the same saved database.
3. The launcher opens the dashboard in your browser. Keep its terminal open. If the browser does not appear, open the address shown in the terminal, normally http://127.0.0.1:8765/.
4. Choose **Operational** for real evidence or **Synthetic demo** for interview practice. Close the app with Ctrl+C in its terminal.

On macOS or Linux, run `python3 server.py --open` in the extracted folder to import and investigate files. The Windows collector runs on Windows only.

## Use real sign-ins from your Windows PC

### Option A · Import a snapshot

In Event Viewer, open **Windows Logs → Security**. Select **Filter Current Log**, enter **4624,4625** in the Event IDs field, and choose a time range. Select **Save Filtered Log File As** and choose **XML**. In Tracefold's operational workspace, select **Import evidence**, choose the XML file and click **Import file**. Review the added, duplicate, unrelated and invalid counts. Search the event explorer by account, host, event ID or source record.

The importer reads Event Viewer XML. Convert a saved EVTX by opening it in Event Viewer and saving the filtered events as XML. Imports accept UTF-8 or BOM-marked UTF-16 XML and up to 4 MiB or 10,000 events per file. Preserve your original file if you need the complete event payload.

### Option B · Collect continuously

Start in Windows live mode with an account permitted to read the Security channel. The collector performs read-only queries using the built-in Windows wevtutil.exe event query utility. The first poll takes the latest 200 matching events. Later polls resume from a SQLite checkpoint, normally every 30 seconds. During backlog catch-up it reads batches of 200. The dashboard refreshes about every 15 seconds while visible. Stop collection by closing the server.

Check the Windows collector panel for **Running**, a recent poll time and a count. Zero new events is a valid result. Open Event Viewer and compare a record number, hostname and timestamp in the explorer. Audit configuration determines which sign-ins Windows records. On an error, expand Windows diagnostic for the system message, then choose Retry collection after resolving the issue. Last attempt and last success are shown separately. Upgrading from a build that reported read-security.ps1 cannot be loaded removes that script dependency. Stop the old terminal, extract the new ZIP to a fresh folder and launch Start-Windows-Live.cmd from there. Existing cases and the collection checkpoint are in the same per-user database. An authorized XML export also works. The app does not change Windows audit policy.

The source is the Windows Security channel on this machine. A Microsoft account used to sign into Windows may appear there, but the app has no connector to Microsoft Entra, Microsoft 365 or Google account history. Normal desktop activity can produce many service logons. Check logon type and account before drawing conclusions.

## Investigate a case

1. Open an alert and read its time window. Inspect the source record references and available Windows fields such as failure status, substatus, authentication package and workstation.
2. Search the surrounding sign-ins in **Event explorer** by account, IP, host or Windows record. Use **Refresh** for an immediate update.
3. Choose **Investigating**, document the evidence and select **Save decision**. Close it as benign or escalated when you have a reason. Escalation is a recorded disposition for manual follow-up.
4. Use **Export saved case** to download JSON with the triggering records, rule, disposition, notes and revision history. Notes persist on this computer. The browser warns about unsaved edits when switching cases.
5. In the synthetic workspace, open **Success after repeated failures**. Explain the six source records and what you would ask the account owner before deciding whether the successful session was legitimate.

| Alert | Evidence |
| --- | --- |
| Repeated sign-in failures | Five failures for one account and source IP on one host within five minutes. |
| Failures across accounts | One IP failed against four distinct accounts on one host within ten minutes. |
| Success after repeated failures | A success after five failures for the same account, host and IP within ten minutes and since the previous success. |
| Repeated local sign-in failures | Five Windows interactive, unlock or cached interactive/unlock failures on one host for one account within five minutes, with a missing, loopback or unspecified IP. |

IP-based rules skip events without usable source IPs. The explorer still displays those events. Distinct data formats are correlated separately. Windows account matching is case-insensitive. Checks use UTC and inclusive time boundaries. A continuous threshold crossing produces a single burst alert until the rolling count drops below threshold. A late import may change which records first crossed a threshold. The **Superseded** filter preserves earlier alerts and their review histories.

## Import application sign-ins

Use UTF-8 JSON Lines with one object per line. Example:

```json
{"timestamp":"2026-12-01T08:00:00Z","host":"finance-app-01","user":"user@example.test","ip":"192.0.2.4","outcome":"failure"}
```

Use success or failure and an ISO timestamp with a timezone. Missing IPs appear in the explorer. The previous Tracefold JSONL format is supported. Including host allows related files to correlate. Records without host stay grouped within the original file. Exact JSONL reimports deduplicate by file hash and line. Overlapping, differently encoded or independently generated JSONL exports can contain duplicate observations. Windows records deduplicate across captures and live collection by computer, Security record ID and timestamp.

## Storage and scope

On Windows, data lives in %LOCALAPPDATA%\TracefoldSOC. On macOS/Linux, the default is ~/.local/share/TracefoldSOC. Set --data-dir to choose a different directory. The app binds to IPv4 loopback. It trusts local processes and the OS account and supplies no separate user login. SQLite files and JSON reports contain readable sign-in data. Use a private device and protect exports. For a backup, stop the server and copy the entire data directory. Keep demo data or synthetic exports in your public portfolio.

This edition supports one analyst, one local live collector and 50,000 events per workspace. Imports can include multiple hosts. There is no automatic retention, team access control, remote agent deployment, external ticketing, or tamper-evident storage. Labels and notes are revisioned in the local database. Rollover, channel clearing or prolonged downtime may leave gaps. Archive a full data folder before starting with a fresh one. Use an existing managed SIEM for organization-wide deployment.

## Verification

From the extracted project root, run `python -m unittest discover -s tests -v`. The tests use temporary databases and synthetic events. They cover time boundaries, source isolation, XML field parsing, local failures, deduplication, case history, stale edits, checkpoint replay and local HTTP checks. Collector tests use simulated Windows query results, including Unicode XML, denied access and checkpoint recovery.

The packaged browser workflow was exercised with imports, case editing, search, export and a server restart. Native Windows collection still needs an end-to-end check on the target PC. Compare the collector's result with Windows Event Viewer using the steps above.

## Windows references

- [Microsoft Learn · successful logon event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft Learn · failed logon event 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft Learn · Windows event utility](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)
