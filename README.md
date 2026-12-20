# FileWitness

*Built by **Parityfox Services LLP***

A single program you run on a Windows file server. It shows **who opened, edited, deleted, moved or renamed files and who changed permissions**, along with each user's client IP address, computer name and the time.

![FileWitness dashboard](docs/screenshots/01-dashboard.png)

- Nothing to install. It runs on Windows Server 2012 R2 and later, which already include .NET Framework 4.5 or newer.
- No agent, database or internet connection is needed. It uses Windows' own Security log and NTFS audit rules.
- One file of about 190 KB. The report template is built into the exe.

## Download

Get the latest **FileWitness.exe** from the [Releases page](https://github.com/vasireddysaisandeep/FileWitness/releases/latest). No build tools needed.

Windows may warn that the program is from an unknown publisher, because it isn't code-signed. Choose *More info → Run anyway*.

## Screenshots

*Taken in demo mode (`FileWitness.exe /demo`) with sample data.*

**Interactive HTML report:** one self-contained file you can email or archive. It works offline, including in Internet Explorer 11.

![HTML report](docs/screenshots/03-html-report.png)

**File history:** click any file to see everyone who opened, edited or tried to access it.

![File history](docs/screenshots/02-file-history.png)

<table>
<tr>
<td width="33%"><b>Reports</b>: any time range, filter by user or folder<br><img src="docs/screenshots/04-reports.png" alt="Reports"></td>
<td width="33%"><b>Setup</b>: choose folders and what to track<br><img src="docs/screenshots/05-setup.png" alt="Setup"></td>
<td width="33%"><b>Status</b>: audit health and the built-in self-test<br><img src="docs/screenshots/06-status.png" alt="Status"></td>
</tr>
</table>

## Using it

1. Copy `FileWitness.exe` to the file server and **double-click** it. Approve the administrator prompt.
2. **Setup:** click **Add folder…** for each shared folder you want to audit, then click **Enable auditing**. You only do this once.
3. **Dashboard:** open it any time to see who did what. Click **Open full report** to get the interactive HTML report.

The first time it runs, the program opens on Setup. After that it opens on the Dashboard.

> Windows only logs activity from the moment auditing is enabled.

**Try it without a server:** `FileWitness.exe /demo` opens the full window with sample data. It needs no admin rights and changes nothing, which makes it handy for showing to a customer.

### Dashboard

The Dashboard looks like the HTML report:

- **Time period:** Last 24 hours, 7 days or 30 days.
- **Summary tiles:** Activities, Users, Files, Modified, Deleted, Moved/renamed, Permission changes and Access denied. Click a coloured tile to show only that action.
- **Activity over time:** a stacked chart, per hour or per day. Hover over a bar for its breakdown.
- **Most active users** and **Most touched files:** click a name to filter everything by it.
- **Activity table:** action badges, file and folder, client IP and computer. Action chips at the top toggle each action on or off. Click a user or file to filter. A filter shows as a pill in the toolbar; click its **x** to clear it.
- **Open full report:** creates the interactive HTML report (with CSV export) for exactly what you are viewing.

For periods longer than the Security log covers, the Dashboard reads the saved history automatically.

### Reports

Choose any time range, including a custom one. Choose whether to read the Security log or the saved history, and optionally filter by user or folder. Click **Generate report**. **Recent reports** lists earlier reports; double-click one to open it. Reports are saved in `C:\ProgramData\FileWitness\Reports` as HTML and CSV.

### Setup

| Option | What it does |
|---|---|
| Folders to audit | Every subfolder and file inside each folder is covered. Each folder shows *Audited* or *Not applied yet* |
| Who opens files | Logs reads ("Opened"). Turn this off if the Security log fills up too quickly |
| Access-denied attempts | Also logs blocked attempts |
| Keep history | Installs an hourly scheduled task (runs as SYSTEM) that saves events to `C:\ProgramData\FileWitness\Archive`, so you keep months of history |
| Security log size | Raises the Security log's maximum size. The program never makes it smaller |

**Enable auditing** does the following:

- turns on the *Audit File System* and *Audit Logon* policies
- forces the advanced audit policy to apply
- makes the Security log bigger
- adds one audit rule (Everyone) to each folder
- with **Keep history**, copies the exe to `C:\Program Files\FileWitness\` and creates the scheduled task `FileWitness-Collector`

**Remove auditing from selected folders** removes the audit rules. If you remove the last folder, it also removes the scheduled task.

> **Group Policy:** if a domain GPO sets *Advanced Audit Policy* on this server, also enable **Audit File System** and **Audit Logon** (Success) in that GPO. Otherwise the next policy refresh turns them off again.

### Status

Shows a green, amber or red indicator for each check: the audit policies, the Security log's size and how far back it goes, the history collector's last and next run, and the audit rules on each folder.

**Run self-test** performs real file actions in a temporary audited folder: create, open, edit, rename, delete and permission change. It then checks that each one is detected, and cleans up afterwards. Run it once on every new server after enabling auditing. See `TESTING.md` for details.

The **Activity log** at the bottom shows what the program is doing. Use **Show / hide log** in the status bar to toggle it.

## Command line (optional)

Run these from an elevated command prompt:

```
FileWitness.exe /report /hours 8 /open
FileWitness.exe /report /days 30 /archive /user jdoe /path "D:\Shares\Finance"
FileWitness.exe /status
FileWitness.exe /demo             (sample data, no admin rights, no changes)
FileWitness.exe /selftest         (end-to-end check on this server; exit code 0 = passed)
FileWitness.exe /collect          (this is what the scheduled task runs)
FileWitness.exe /?
```

`/path` matches that folder or file and everything under it (`D:\Shares\HR` does not include `D:\Shares\HR2`); use a wildcard such as `D:\Shares\HR*` to match by prefix. `/user` with a domain (`CONTOSO\jdoe`) matches that account only; a bare name matches part of a name.

## What the actions mean

| Action | Meaning |
|---|---|
| **Opened** | The file's content was read |
| **Opened for edit** | The file was opened with write access. The user may not have saved anything |
| **Modified** | There is evidence the file was saved: its modified time matches, Office's save-by-replace pattern appeared, or the file was replaced by a new copy |
| **Deleted** | Windows confirmed the deletion (event 4660) |
| **Moved/Renamed** | The file is no longer at that path. This includes moving it to the Recycle Bin |
| **Permissions changed** | The NTFS permissions changed. The old and new values are shown in SDDL format |
| **Owner changed** | Someone took ownership |
| **Access denied** | An attempt was blocked. This needs *Track access-denied attempts* |

**What gets filtered out automatically:**

- Office and LibreOffice temp and lock files (`~$*`, `*.tmp`, `~WRL*` and so on), `Thumbs.db` and `desktop.ini`
- the Recycle Bin and System Volume Information
- computer accounts, SYSTEM and service accounts
- antivirus, search indexer and backup processes running on the server

When the same user does the same thing to the same file within 2 minutes, those events are merged into one row and the **Count** column shows how many there were.

## Limits of Windows auditing

- **Automatic reads count as "Opened."** Explorer previews, thumbnails and antivirus scans on the user's PC read files too, and Windows can't tell those apart from a person opening the file.
- **Renames record only the old name.** Windows doesn't log the new name.
- **The Security log overwrites old events.** Keep **Keep history** turned on if you need more than a few days of history.

## Opening reports

Reports open in **Edge, Chrome or Firefox** when one is installed. Otherwise they open in the default browser. The report also works in **Internet Explorer 11**, which is the default on Windows Server 2012 R2, 2016 and 2019. If IE shows *"Allow blocked content"*, click it.

## First run on a new server

The exe isn't code-signed, so Windows SmartScreen may say *"Windows protected your PC"*. Click **More info → Run anyway**. You can also right-click the exe, choose **Properties** and tick **Unblock**. Some antivirus products may want you to allow it.

To avoid these warnings across many servers, sign the exe with a code-signing certificate:

```
signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com /td SHA256 FileWitness.exe
```

## Files and locations

| Path | Contents |
|---|---|
| `C:\ProgramData\FileWitness\Reports` | Generated reports (HTML and CSV) |
| `C:\ProgramData\FileWitness\Archive` | Daily history CSV files, kept for 365 days |
| `C:\ProgramData\FileWitness\collector.log` | Log of the scheduled task |
| `C:\Program Files\FileWitness\FileWitness.exe` | The copy of the exe that the scheduled task runs |

## Building from source

The `src` folder holds the C# source (.NET Framework 4.5, WinForms). To build:

- **On Windows:** use Visual Studio or `csc.exe`. Add the source files, embed `report-template.html` as the resource `FileWitness.report-template.html`, and set `app.manifest` and `app.ico`.
- **On Linux:** run `build.sh`, which uses Mono `mcs` and `mingw windres`.
- **Tests:** `tests/Harness.cs` runs the audit engine on made-up events.

Event IDs used: 4663, 4660, 4670, 4656 (failure), 4624.
