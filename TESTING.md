# FileWitness: test report

*Built by **Parityfox Services LLP***

**Version:** 1.0.0  |  **Date:** 2026-11-28

## Summary

| Test suite | What it covers | Result |
|---|---|---|
| Engine tests (`tests/EngineTests.cs`) | Event parsing, every action rule, noise filters, client IP lookup, merging repeated events, filters, CSV history archive, HTML/JSON escaping, performance with 200,000 events | **57 / 57 passed** |
| Fix tests (`tests/FixTests.cs`) | Regression tests for issues #1-#17 found on a real Windows Server 2025: cleared-log detection, lean event parsing, folder and user filters, merging by client, task state on any language, command-line repair, replaced files, batch end, noise rules, RDP sessions | **37 / 37 passed** |
| Scenario test (`tests/Harness.cs`) | About 700 realistic events across 5 users and 12 files: Office saves, renames, deletes, permission changes, access denied | **16 / 16 passed** |
| IE11 compatibility (`tests/ie11_check.js`) | The report's script parses as ES5 and avoids CSS and JavaScript features that IE11 lacks | **passed** |
| Browser tests (`tests/report_browser_test.py`) | Every report feature in headless Chrome, malicious file names, an empty report, a 100,000-row report | **42 / 42 passed** |
| GUI tests (`tests/GuiTests.cs`) | The real window in demo mode: every view and button, rapid clicking, resizing, closing mid-load, handle leaks | **27 / 27 passed** |

To run everything: `tests/run-all.sh`. It needs Linux with Mono, Xvfb, Node and Python Playwright.

## Bugs found and fixed during testing

| # | Problem | Impact | Fix |
|---|---|---|---|
| 1 | The HTML report used CSS variables, CSS grid, `Math.log10` and `a.remove()` | Windows Server 2012 R2, 2016 and 2019 open reports in **IE11**, where the layout and colours broke and the chart failed | Rewrote the CSS and script to be IE11-safe (checked automatically). The exe now opens reports in Edge, Chrome or Firefox when one is installed |
| 2 | Chart dates were parsed with `new Date("yyyy-mm-ddThh:mm")` | IE11 treats that as UTC, so the hourly bars shifted by 5.5 hours on IST servers | Dates are now parsed as local time explicitly |
| 3 | Two reports created in the same second got the same file name | The second report silently overwrote the first | File names are now unique (`-2`, `-3` …) |
| 4 | Dashboard filters rebuilt the chip controls without disposing the old ones | Leaked Windows handles; heavy use could eventually crash the app | Old controls are now disposed (tested with 300 refreshes) |
| 5 | Switching the dashboard period quickly let an older, slower load finish last | The dashboard showed the wrong period's data | Results from older loads are ignored |
| 6 | Reading "Saved history" used only the archive | Up to the last hour (since the collector's last run) was missing | History now adds live Security-log events after the last collection |
| 7 | The audit policy check matched the English word "Success" | On non-English Windows the Status page showed red even when auditing was on | Reads the numeric setting from `auditpol /backup`, which is language independent |
| 8 | If UAC was off and the account wasn't an administrator, the app relaunched itself over and over | Endless restart loop | It tries to elevate once, then shows a clear message |
| 9 | One unreadable event aborted the whole read | A report could fail completely | Unreadable events are skipped and counted |
| 10 | Workstation and file names went into the report CSV unescaped | A crafted computer name such as `=HYPERLINK(…)` could run as a formula in Excel (CSV injection) | Report CSVs prefix risky cells with `'`. The history archive keeps raw values |
| 11 | No global error handler; background work could touch a closed window | Crash dialog on exit or after unexpected errors | Global handler (logs to `%TEMP%\FileWitness-error.log`) plus guards for a closed window |
| 12 | Status and other actions were blocked while the dashboard was loading | Clicking Status during a load showed nothing | Several operations can now run at once |
| 13 | The `auditpol` / `schtasks` output read could deadlock and had no timeout | Rare hang | Standard error is read in the background, with a 60-second timeout |
| 14 | "Saved history" with no history yet produced an empty report | Confusing | Shows a clear message telling you to turn on *Keep history* |

## Issues found on a real server (December 2026)

Testing on Windows Server 2025 (a domain controller with about 45,000 file events an hour) found the problems tracked as GitHub issues #1-#17. All are fixed except #11, which is improved (collection batches now end two minutes back) and should be re-checked on the server. The parts that only Windows can run (data-folder permissions, audit rules, task state, Setup reading the current settings, logon filtering) need a check with `/selftest` and the steps below.

## What this environment cannot test

The build and tests ran on Linux. These parts call Windows itself, so they can only be checked on a real Windows server:

- reading the real Security log (EventLogReader)
- `auditpol` (enabling and reading the audit policy)
- writing audit rules (SACLs) to folders
- the `schtasks` collector task
- the elevation (UAC) prompt and the exact look of standard Windows controls

To cover these, the exe has a built-in end-to-end **self-test** for real servers.

## Testing on a Windows server

1. Copy `FileWitness.exe` to a **test** file server and run it.
2. On the **Setup** page, add one test folder and click **Enable auditing**.
3. On the **Status** page, click **Run self-test**. You can also run `FileWitness.exe /selftest` from an Administrator command prompt.

The self-test checks:

- administrator rights, the embedded report template and that the data folder is writable
- that the Security log is readable and the audit policy is on (and warns if Logon auditing is off)
- **End to end:** it creates a temporary audited folder and performs real **create, open, edit, rename, delete and permission change** operations. It then reads the events back from the Security log, checks that each action is detected with the correct user, builds an HTML and CSV report and round-trips the history archive. Finally it deletes the temporary folder.

It prints PASS or FAIL for each check and ends with `SELF-TEST PASSED` or `SELF-TEST FAILED`. The exit code is 0 or 1, so you can script it.

4. Do a manual check from a workstation over the share:
   - open a Word file, edit it and save it
   - rename a file
   - delete a file
   - change a file's permissions

   Then check the **Dashboard**. Each action should appear with your user name, IP address and computer name.
5. Check history: wait for the hourly collector, or run `FileWitness.exe /collect`. Then generate a report from **Saved history**.
6. Optional: open a report on a server that has only IE11. The layout should match the screenshots. If IE shows *"Allow blocked content"*, click it.

If anything fails, send the self-test output and `%TEMP%\FileWitness-error.log` (if it exists).
