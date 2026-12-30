# HiveDesk

[![License MIT](https://img.shields.io/badge/license-MIT-007C78.svg)](LICENSE)

**Windows evidence collection for incident response and forensic triage**

Collect local Windows records, compare sources and trace each reported gap to the file or registry path involved. HiveDesk writes Excel workbooks and line-oriented JSON without requiring Microsoft Excel.

[Download v1.0.0](https://github.com/FarshidGhadimi/HiveDesk/releases/tag/v1.0.0) · [Collection guide](#what-each-collection-contains) · [Verify a case](#verify-a-case) · [Build from source](#build-from-source)

![HiveDesk reviewing a registry collection with three reported gaps](preview.png)

*Example case with synthetic data. The amber status indicates missing or incomplete records.*

## Download

| Windows | Standalone executable | Portable kit |
| --- | --- | --- |
| 64-bit | [HiveDesk x64](https://github.com/FarshidGhadimi/HiveDesk/releases/download/v1.0.0/HiveDesk-1.0.0-x64.exe) | [Portable x64 ZIP](https://github.com/FarshidGhadimi/HiveDesk/releases/download/v1.0.0/HiveDesk-1.0.0-x64-portable.zip) |
| 32-bit | [HiveDesk x86](https://github.com/FarshidGhadimi/HiveDesk/releases/download/v1.0.0/HiveDesk-1.0.0-x86.exe) | [Portable x86 ZIP](https://github.com/FarshidGhadimi/HiveDesk/releases/download/v1.0.0/HiveDesk-1.0.0-x86-portable.zip) |

Use the **x64** build on 64-bit Windows. Running x86 there can change registry and file system views. Both executables run without installation. Each portable ZIP adds this guide, a screenshot, the case verification script and the GitHub icon notice. The source archives are for developers.

Use Windows with .NET Framework 4.8 and an authorized administrator account. The binaries are unsigned. Compare the downloaded file with [SHA256SUMS.txt](https://github.com/FarshidGhadimi/HiveDesk/releases/download/v1.0.0/SHA256SUMS.txt) before launching it.

~~~powershell
Get-FileHash .\HiveDesk-1.0.0-x64.exe -Algorithm SHA256
~~~

## First collection

1. Extract the portable ZIP to a trusted local folder or run the standalone EXE. Check the Windows elevation prompt and confirm the account shown in the header.
2. Select a collection. For Registry, select individual roots or choose **Core roots** to exclude the merged HKCR view. **All** includes HKCR. Both presets enable file discovery and copying. Review these checkboxes before collecting.
3. Enter a case ID and select a private output folder with enough space for temporary files, raw data and workbooks. A blank ID generates a host-and-time identifier.
4. Choose **Create case** for the selected collection. To run every collection, configure the Registry tab and choose **Create all five**. The batch shares one case ID and creates five separate folders.
5. Check **Summary** and **Show errors** first. Search **Raw data** across saved JSONL records. Select any row for details or use **Open Excel**. Later, choose **Open existing case** and select the folder containing the JSONL files.

## What each collection contains

| Collection | Sources and output |
| --- | --- |
| **Registry** | Live registry API, loaded profiles and optional offline profile files. One sheet per selected or captured root, with key, value name, type, data, byte count, part number, key modification time and source reference. Empty keys use KEY. Profiles can appear on a separate sheet. |
| **Services** | Service Control Manager, WMI services and drivers, running processes, sc.exe and the Services registry tree. Rows include startup mode, configured account, live owner, PID, image command, DLL, recovery settings, triggers, security descriptor, available file hashes and signature results. Shared process creation time can differ from service start time. |
| **Scheduled tasks** | Scheduler COM, CIM, TaskCache, task files and retained Operational events. Includes actions, arguments, working directory, triggers, principal, run level, previous and next run, result, observed launches and history. Readable definitions are saved as numbered XML files. The XML file column maps each definition to its task. |
| **Installed applications** | Machine and loaded-user uninstall keys, 32-bit and native views, Windows Installer and AppX registrations. Includes name, publisher, version, installation path, product ID, scope and uninstall command where recorded. Updates and components may appear. Unregistered portable programs can be absent. |
| **Startup** | Run, RunOnce, top-level RunOnceEx values, Explorer policies, StartupApproved, current and common Startup folders and Win32_StartupCommand. Includes account scope, command, source path, approval state and available file hashes. An approval entry alone does not establish that a program ran. |

### Registry scope and file copies

When HKCU and HKU are both selected, the current user appears under HKCU. The summary records the SID and active control set. Matching merged Classes entries can be omitted from HKCR. Source registrations in distinct account scopes can remain separate. Raw records preserve source observations, so raw counts can exceed workbook counts.

**Profile hives + Config files** expands the scope beyond the selected roots. **Copy hives and logs** saves eligible files such as NTUSER.DAT, UsrClass.dat, SOFTWARE, DEFAULT and Amcache.hve with available companion logs. See Acquisition.jsonl for original paths, copy names, methods and hashes. The optional temporary VSS snapshot can help with eligible locked files on the system volume. It changes the live system during acquisition. Check Errors for snapshot creation or cleanup problems.

Raw SAM, SECURITY and SYSTEM copies are excluded. Protected stores, skipped links, access restrictions, locked files and unavailable providers can leave gaps. Live collection spans time and cannot guarantee a complete point-in-time image.

## Reading the output

Each workbook matches its parent folder name. Example layout for one collection, with additional files depending on available sources.

~~~text
HiveDesk_ScheduledTasks_20261229_155110/
    HiveDesk_ScheduledTasks_20261229_155110.xlsx
    Summary.jsonl
    ScheduledTasks.jsonl
    Task-000001.xml
    Task-xml.jsonl
    Task-history.jsonl
    Errors.jsonl
    SHA256SUMS.txt
~~~

- **Summary** records the case ID, host, user SID, administrator status, OS build, local addresses, gateways, DNS, time zone, collection interval, tool hash, source counts and gaps.
- **Errors** matches the application's error list. ERROR records a failed operation, PARTIAL marks incomplete data and SKIP identifies an intentional omission. A reference such as Sources.jsonl#12 points to line 12, counting from one. The sheet may contain just headers when no issues were recorded.
- **Data sheets** keep the collection records. Large sheets continue onto numbered sheets. Reassemble long registry values in Part order. For truncated cells consult the JSONL source. A missing event log means lifetime task counts are unknown.
- **Raw evidence** stays in the case folder. XML exports are serialized definitions. The original XML text is retained in Task-xml.jsonl when available. Preserve the entire folder.

## Verify a case

Run the supplied script in PowerShell against an unchanged case folder.

~~~powershell
.\Verify-Case.ps1 -CaseFolder 'D:\Cases\HiveDesk_Services_20261229_155110'
~~~

The script checks file membership and hashes against the case manifest. Keep an independent trusted copy of that manifest. Work on a duplicate when editing Excel files. A matching manifest alone does not prove origin.

**Privacy** — Collect only on authorized systems. Reports can include identifiers, command lines, registry contents and personal data. Store them in restricted folders. Never attach real cases to public GitHub issues. Report problems with synthetic examples, the application version, Windows build, architecture and a redacted error message.

## Build from source

Run these commands from the repository root in Windows PowerShell with .NET Framework 4.8 installed. The build uses the framework C# compiler and Windows libraries.

~~~powershell
.\build.ps1 -Platform x64 -Test
.\build.ps1 -Platform x86 -Test
~~~

Find the executables in bin\x64 and bin\x86. The tests exercise synthetic reports for all five modes, error parity, data splitting, duplicate registrations, XML export and worksheet structure. Tests also read local system metadata and remove their temporary test cases. Validate live acquisition separately on representative systems.

## License

Copyright (c) 2026 [Farshid Ghadimi](https://github.com/FarshidGhadimi).

HiveDesk is available under the [MIT License](LICENSE), including the original source and binaries of [v1.0.0](https://github.com/FarshidGhadimi/HiveDesk/releases/tag/v1.0.0). You may use, modify and redistribute it, including commercially. Include the copyright and permission notice with copies or substantial portions of the software.

The GitHub mark is covered by the separate [Octicons notice](Octicons-LICENSE.txt). Keep that notice when redistributing the embedded icon.
