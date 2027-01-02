# Mission 7: Audit a Windows host and capture the events that matter

Module 7: Windows

## Briefing

Northstar is preparing several Windows laptops for visiting scientists. Before the laptops are issued, the IT lead wants an inventory of local users and administrators, background startup locations, endpoint protections and a few baseline settings. The team also wants to understand which Windows events can support a later investigation and what those events actually prove.

Your assignment is to build a defensible snapshot of one Windows host, then review existing Windows event records and the real examples supplied in earlier lessons. You aren't running a penetration test, installing agents, changing audit policy, creating accounts or attempting an attack. You're collecting observations and explaining their limits. For a host without the expected logs, use the lesson excerpts and label them as supplied evidence. Don't present them as if they came from your machine.

Plan for **60 to 90 minutes**, depending on how many entries the host contains. The result should be readable by an IT lead who was not present during the audit. A good submission makes clear what is observed, what is inferred, what still needs checking, and which sources of evidence were unavailable.

## Before you start

Review [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1), [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2), [Windows permissions](07-03_windows-permissions.md) (Lesson 7.3), [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4), [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5), [Endpoint protection and application control](07-06_endpoint-protection.md) (Lesson 7.6), [Baselines, updates and server roles](07-07_windows-baselines.md) (Lesson 7.7), and [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).

Use your **own Windows PC** or a personally controlled Windows VM. Never inspect a work or school PC without explicit written authorization. A free 90-day Windows 11 Enterprise evaluation, downloaded from the Microsoft Evaluation Center and installed into a VM as the PC & lab setup page "Windows 11 lab VM" shows, is an alternative if you prefer not to study your everyday computer. This mission makes no intended configuration changes. Every task runs in a normal window except reading the Security log in task 6, which needs an Administrator window (task 3 also suggests an optional Administrator rerun of one line, and task 5 a read-only audit-policy check). Avoid running all commands as administrator without reason.

If you prefer to establish a restore point first, you may do so through Windows System Protection. Creating a restore point is itself a system change. If you use the `Checkpoint-Computer` cmdlet instead, it needs an Administrator window, works only on client Windows such as Windows 11, and by default refuses to create a second restore point within 24 hours of the last one. It is **not necessary** for this mission's read-only steps. Never disable protection or change audit policy to make this mission work. If you nevertheless change a setting while troubleshooting, stop, record the original value, revert it, and verify the result. This mission runs **no attack tools**.

Open **Windows PowerShell**. Some queries may fail if a Windows edition, local security policy, or third-party protection product changes what is accessible. Treat an error, or an empty result you can't explain, as an evidence limitation: record the exact message and whether the window was normal or Administrator. An empty result means "none" only when you know the command could read the source; task 6 shows the difference. Neither is ever permission to turn protections off. Protect private information in the outputs: usernames, hostnames, network details and the names of personal applications should not be submitted unredacted. Task 2 shows a one-line way to redact names and SIDs.

## Your tasks

1. **Identify the machine and yourself.** Record the Windows edition and build, your current identity and integrity level, and the local time at which you began collecting evidence. In **Windows PowerShell**, use these read-only queries:

    ```powershell
    # Read the Windows edition, version and build numbers
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR
    # Show the account you are signed in as
    whoami
    # List your token's groups; the Mandatory Label line is your integrity level
    whoami /groups
    # Print the current local time in round-trip format (includes the UTC offset)
    Get-Date -Format o
    # Show the time zone and its offset from UTC
    Get-TimeZone | Select-Object Id, BaseUtcOffset
    ```

    In the `whoami /groups` output, find the line that starts `Mandatory Label`: it names your integrity level ([Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2)). A normal window shows Medium and an Administrator window shows High. `Get-Date -Format o` prints the current date and time with your offset from UTC at the end, and `Get-TimeZone` names your time zone. Use them for your start time: the taskbar clock shows no time zone. On Windows 11 the `ProductName` value may still say Windows 10; trust `CurrentBuild` (22000 or higher is Windows 11) and record the mismatch. `DisplayVersion` gives the version name: 24H2 is build 26100, 25H2 is build 26200 and 26H2 is build 26300.

    Explain why timestamps and exact OS versions matter when another analyst reviews a finding. Don't assume the clock is right just because it shows a date. In your evidence note, distinguish the collection time from the event time.

2. **Who are the administrators?** Inventory local user accounts and the local Administrators group. In **Windows PowerShell**, run these read-only queries:

    ```powershell
    # List local accounts with enabled state, SID and last logon
    Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon
    # Show the members of the local Administrators group
    Get-LocalGroupMember -Group Administrators
    ```

    Record the number of enabled local accounts and the members of the local Administrators group, redacting personal names in the submitted copy. Explain whether the current user appears to have administrative membership. Membership alone does not prove a process is presently running with an elevated token. If a local-group command is unavailable, record the error and do not invent membership data. Do not remove or alter any account.

    In the `Get-LocalGroupMember` output, the `PrincipalSource` column says where each member comes from: the local PC, a Microsoft account, Active Directory or Microsoft Entra ID (Microsoft's cloud directory, which a later module covers). On some PCs, often ones joined to Entra ID or with a deleted account still in the group, the command stops with an error such as `Failed to compare two elements in the array` instead of listing members. That's a known problem with SIDs Windows can't resolve, not a sign of an attack. Record the exact error as an evidence limitation, then try the older read-only command `net localgroup Administrators`, which usually still lists the members. On a non-English Windows the group has a translated name; use `Get-LocalGroupMember -SID S-1-5-32-544` instead, the well-known SID for Administrators from [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2).

    Redact before you copy anything into your submission. In **Windows PowerShell**, this prints the user list with your computer name, your user name and the machine part of every local SID replaced:

    ```powershell
    # Print the account list as text with your computer name, user name and the machine part of every local SID replaced (-replace)
    (Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon | Out-String) -replace $env:COMPUTERNAME, 'HOST-A' -replace $env:USERNAME, 'USER-A' -replace 'S-1-5-21-\d+-\d+-\d+', 'S-1-5-21-X-Y-Z'
    ```

    ```text
    Name                 Enabled SID                                        LastLogon
    ----                 ------- ---                                        ---------
    Administrator          False S-1-5-21-X-Y-Z-500
    DefaultAccount         False S-1-5-21-X-Y-Z-503
    Guest                  False S-1-5-21-X-Y-Z-501
    USER-A                   True S-1-5-21-X-Y-Z-1001
    WDAGUtilityAccount     False S-1-5-21-X-Y-Z-504
    ```

    (Trimmed: three accounts created by installed software are left out. Captured on the course's test machine, November 12, 2026.)

    The account `nslab-user` in this Mission's timeline example was created and removed in [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5)'s lab, so it isn't in this list (checked November 14, 2026: `Get-LocalUser -Name nslab-user` answered `User nslab-user was not found.`).

    `Out-String` turns the table into plain text. `-replace` is an operator that finds every match of a pattern and swaps in the replacement, ignoring upper and lower case. `$env:COMPUTERNAME` and `$env:USERNAME` are environment variables holding your computer and user names. In the last pattern `\d+` means one or more digits, so it hides the machine part of each SID but keeps the RID at the end, and you can still tell the built-in Administrator (RID 500) from other accounts. Put any command in the parentheses in place of the `Get-LocalUser` part. The replace only catches what you list, so read the result and replace other people's names, email addresses, IP addresses and folder names under C:\Users by hand.

3. **What starts automatically?** Inventory service-host ancestry, service accounts, unquoted service paths, scheduled tasks, Run-key entries and WMI subscriptions. In **Windows PowerShell**, run these read-only queries:

    ```powershell
    # Group svchost.exe processes by parent PID and count each group
    Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" | Group-Object ParentProcessId | Select-Object Count, Name
    # Count services per account they run as, biggest first
    Get-CimInstance Win32_Service | Group-Object StartName | Sort-Object Count -Descending | Select-Object Count, Name
    # Find unquoted service paths that contain a space and are outside C:\Windows
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -match ' ' -and $_.PathName -notmatch '^(?i)C:\\Windows\\' } | Select-Object Name, StartMode, PathName
    # Count scheduled tasks per state
    Get-ScheduledTask | Group-Object State | Select-Object Name, Count
    # Show the machine-wide Run key entries
    Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
    # Show your own Run key entries
    Get-ItemProperty HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
    # Count the WMI event filters, consumers and bindings (errors hidden, so 0 can also mean the query failed)
    foreach ($c in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') { "$c count: " + (@(Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue)).Count }
    ```

    What each line does, top to bottom.

    - Line 1 groups the `svchost.exe` processes by parent PID; in its output, `Name` holds the parent PID and `Count` how many processes have it. Then run `Get-Process -Id <PID>` with that PID. On a healthy host every `svchost.exe` has `services.exe` as its parent; any other parent is a needs follow-up item. PIDs are reused, so check in the same session. The `-Filter` text is a WMI query condition (written in WQL, WMI's query language) that Windows applies before results reach PowerShell, so it's faster than filtering afterward with `Where-Object`.
    - Line 2 groups services by the account they run as (`StartName`).
    - Line 3 keeps a service only if every test passes: `$_` is the service currently in the pipeline, the `{ }` script block holds the tests, and `-and` joins them. `-match` and `-notmatch` test text against a pattern: `'^"'` means "starts with a quote", `' '` means "contains a space", and the last test drops paths under C:\Windows (`(?i)` means ignore case).
    - Line 4 counts scheduled tasks by state. To see the tasks worth reviewing, list the ones outside Microsoft's folder: `Get-ScheduledTask | Where-Object TaskPath -notlike '\Microsoft\*' | Select-Object TaskPath, TaskName, State`.
    - Lines 5 and 6 read the machine-wide (HKLM) and your own (HKCU) Run keys; ignore the properties that start with PS (`PSPath`, `PSParentPath`, `PSChildName`, `PSDrive`, `PSProvider`), which PowerShell adds itself, and count every other line as one entry. These two keys are not every autostart point. Also run `Get-ItemProperty HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, where 32-bit programs register, and list the Startup folders with `Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"`. Record what you did not check as a limit.
    - Line 7 is a `foreach` loop that runs once for each of the three WMI class names, held each time in the variable `$c`, and prints how many instances exist; `@( )` turns the result into a list so `.Count` works even for zero or one item, and `-ErrorAction SilentlyContinue` hides any error.

    Record which window, normal or Administrator, each count came from.

    The unquoted-path query also matches a space in a service's arguments; only a space inside the unquoted program path matters, so check each hit by eye. Count the results in each location and select one appropriate, nonpersonal example to discuss. Record the service's path, configured start mode and account if accessible. Explain why autostart configuration is not, on its own, an indicator of compromise. Consult [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4) for the distinction between a normal mechanism and suspicious use. Don't publish the names of third-party software from your own capture.

    About the WMI line: because `-ErrorAction SilentlyContinue` hides errors, a count of 0 can also mean the query failed. (On the course's test machine, a normal window could read these classes.) If you're allowed, rerun that line in an Administrator window and record both results. A count above 0 isn't suspicious on its own: Windows and some vendors register their own subscriptions, and published defender lists treat names such as `SCM Event Log Consumer` and `BVTFilter` as known-good. To see the names, in **Windows PowerShell**, run:

    ```powershell
    # List WMI event filters with name and query
    Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | Select-Object Name, Query
    # List WMI event consumers with name and type
    Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Select-Object Name, @{n='Type';e={$_.CimClass.CimClassName}}
    ```

    ```text
    Name                 Query
    ----                 -----
    SCM Event Log Filter select * from MSFT_SCMEventLogEvent

    Name                   Type
    ----                   ----
    SCM Event Log Consumer NTEventLogEventConsumer
    ```

    Mark any name you can't explain as **needs follow-up** rather than as malicious. The `Type` column is each consumer's class, taken from `CimClass.CimClassName` (the consumer output above is from the course's Windows 11 test VM, November 14, 2026). A consumer of type CommandLineEventConsumer or ActiveScriptEventConsumer runs a program or script, so an unexplained one is a priority follow-up. The Windows SCM consumer is an NTEventLogEventConsumer, which only writes to the event log.

4. **Are the protections on?** Inspect built-in antimalware and firewall configuration without changing either one. In **Windows PowerShell**, run:

    ```powershell
    # Show Defender's running mode, service and antivirus state, real-time protection and signature date
    Get-MpComputerStatus | Select-Object AMRunningMode, AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
    # Show each firewall profile's state and default actions actually in force
    Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
    ```

    Record the results for each returned firewall profile and note whether Microsoft Defender Antivirus is active or whether another security product appears to manage protection. The absence of a true value is a finding to investigate, not definitive proof that the host has no protection. Do not enable or disable a product for the assignment. If a property or cmdlet is absent, record that limitation.

    `AMRunningMode` reads Normal, Passive or EDR Block Mode when Defender Antivirus is enabled. On a home PC with another antivirus installed, Windows turns Defender Antivirus off automatically (or to Passive when Smart App Control is on), so false values or an error here are expected. To see which product is in charge, open Windows Security, select **Virus & threat protection**, then under **Who's protecting me?** select **Manage providers**, and record the antivirus listed.

    `-PolicyStore ActiveStore` asks for the firewall settings actually in force, including any management policy; without it, PowerShell shows only the settings saved locally, which can read `NotConfigured`, as [Endpoint protection and application control](07-06_endpoint-protection.md) (Lesson 7.6) shows. Windows' own defaults are Block for inbound and Allow for outbound traffic that no rule matches.

5. **Compare a short baseline.** The IT lead asks for a practical check, not a claim of complete compliance. Fill in the following table from your evidence. The expected condition is a starting point for this exercise, not a rule for every PC. Always consider the machine's management policy and purpose.

    | Control | Expected condition | Observed | Evidence / exception |
    |---|---|---|---|
    | Accounts | No unexplained privileged local account | | |
    | Startup configuration | Known purposes for reviewed high-impact autostart items | | |
    | Antivirus | Appropriate endpoint protection reported active | | |
    | Firewall | Appropriate firewall profiles enabled under approved policy | | |
    | Event collection | Available logs and collection limits documented | | |

    Give each row one of **consistent**, **needs follow-up**, or **cannot verify**. A device with a different security product may be consistent with an approved baseline even if Defender fields differ. A personal PC may also have no centrally approved baseline; state that instead of constructing an imaginary policy. Explain one follow-up action for each unresolved finding, without making changes.

    For the **Event collection** row, check how big each log may grow and what happens when it's full. In **Windows PowerShell**, run:

    ```powershell
    # Show whether each log is enabled, its full-log mode, maximum size and record count
    Get-WinEvent -ListLog Security, System | Select-Object LogName, IsEnabled, LogMode, MaximumSizeInBytes, RecordCount
    ```

    ```text
    Get-WinEvent : Could not retrieve information about the Security log. Error: Attempted to perform an unauthorized operation..

    LogName            : System
    IsEnabled          : True
    LogMode            : Circular
    MaximumSizeInBytes : 20971520
    RecordCount        : 37678
    ```

    (Trimmed: a normal window on the course's test machine, November 12, 2026; the error's position lines and a second error saying no log matches "Security" are left out.)

    `LogMode` Circular means the newest events overwrite the oldest once the log reaches `MaximumSizeInBytes`, so older evidence may already be gone. In a normal window the Security log can't be read: on the course's test machine (November 12, 2026) the command printed an error for it and listed only the System row, as above. Record that as a limit, as task 6 explains.

    To see what Windows is set to audit, run `auditpol /get /category:*` in an Administrator window. It only reads the policy. Record the lines for Logon, Process Creation and User Account Management; No Auditing explains a missing event better than a guess does.

6. **Review the events that matter.** Query events that already exist. In **Windows PowerShell**, start with:

    ```powershell
    # Sign-in success (4624), failure (4625) and process creation (4688) events from the last 7 days, first 30
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4688; StartTime=(Get-Date).AddDays(-7)} | Select-Object -First 30 TimeCreated, Id, Message
    # Service installation events (7045) from the last 30 days, first 20
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-30)} | Select-Object -First 20 TimeCreated, Id, Message
    ```

    `-FilterHashtable` takes a hash table, written `@{ }`: key=value pairs separated by semicolons. Here the keys tell `Get-WinEvent` which log, which event IDs and how far back to look, and the filtering happens inside the log, which is much faster than `Where-Object`. `(Get-Date).AddDays(-7)` runs `Get-Date` first because of the parentheses, then goes back seven days. `Get-WinEvent` returns the newest events first, so `Select-Object -First 30` keeps the newest 30. Windows stores event times in UTC, and `TimeCreated` shows them in the time zone of the PC running the query. Write every event time with its UTC offset, as the worked row does, or convert it with `.ToUniversalTime()`. The `Message` column is cut off in a table; to read every field of one event, in **Windows PowerShell**, run:

    ```powershell
    # Show the newest 7045 event in full, one property per line
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 1 | Format-List TimeCreated, Id, ProviderName, Message
    ```

    `-MaxEvents 1` stops after one event, and `Format-List` prints each property on its own line so nothing is cut off. If there's no 7045 event you get the same `No events were found` error explained below. Use the same pattern with `LogName='Security'` and `Id=4624` in an Administrator window to read a logon event. `Message` text can hold account names, computer names, paths and IP addresses: redact them as task 2 shows.

    Reading the Security log needs an Administrator window, and a normal window doesn't tell you so. On a clean Windows 11 test VM (November 9, 2026), the first query in a normal window printed the error `No events were found that match the specified selection criteria.`, while the same filter in an Administrator window matched hundreds of events (546 of ID 4624 and 91 of ID 4688 in seven days, and no 4625), of which the query prints the newest 30. So that message for the Security log in a normal window means **cannot verify**, not no events: record it as an evidence limit, or rerun the query in an Administrator window if you're allowed to.

    For the System log, which a normal window can read, the same message does mean no matching events in the period; record that too.

    The 91 events of ID 4688 don't mean process auditing was on. A recheck on the same clean VM on November 14, 2026 found `auditpol /get /subcategory:"Process Creation"` reporting `No Auditing`, and the log still held 91 of ID 4688 (with 540 of ID 4624 and no 4625): 80 dated the day Windows was installed, and 11 from the first seconds of the current start-up, beginning with `Registry` and `smss.exe` and ending with `lsass.exe`. Windows wrote those during setup and early start-up; none is a program someone ran after signing in. So read the policy with `auditpol`, not the count, before you say whether process creation is audited.

    Some hosts will not have process-creation auditing enabled, and event 4688 may be absent or limited to start-up records like these. Do not alter audit settings.

    - Event 4624 records a successful logon and 4625 a failed one; Windows 10 version 1809 and later audit both by default.
    - Event 4688 records process creation only when Audit Process Creation is turned on, which it is not by default, and its Process Command Line field stays empty unless a separate policy adds it.
    - Event 7045 from the Service Control Manager reports service installation. It is logged once, at install time, so a circular System log may already have overwritten it.
    - Event 4697 in the Security log records the same thing, but only when Audit Security System Extension is on.

    The event ID is only the starting point. Read fields such as event time, computer, logon type, account, process or service name, and supporting context where present. A 4625 is not automatically an attack, and a 7045 is not automatically a malicious service.

    Choose up to four real events from your machine, then compare their structure to the real redacted events shown in [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5) and [Endpoint protection and application control](07-06_endpoint-protection.md) (Lesson 7.6), as applicable. If a required event ID is unavailable locally, use the lesson's **actual** captured example and label the source **supplied lesson output**. If the lesson output itself is missing, enter **not available** and explain the gap. Never invent times, accounts, machine names, or event records.

    | Event ID | Event time | Source: own host or supplied lesson | Key fields | Narrow conclusion | Remaining uncertainty |
    |---|---|---|---|---|---|
    | | | | | | |
    | | | | | | |
    | | | | | | |
    | | | | | | |

    Answer these questions from the IT lead: Which finding is most useful for a future incident investigation? What can a log entry establish that a current process list cannot? What could be missing if auditing was disabled or events were overwritten? Which apparent problem needs more context before anyone changes a setting?

7. **Prove the scope stayed read-only.** Review your command history and the inventory evidence. If the windows you used are still open, in **Windows PowerShell**, run this in each one; it lists the commands typed in that window only, and a closed window's list is gone:

    ```powershell
    # List the commands typed in this window
    Get-History
    ```

    Confirm that you did not create test accounts, services or tasks; did not modify audit policy; and did not disable protection. Document the statement in your own words. This is a declaration based on what you did, not a cryptographic proof that the machine never changed for any reason.

    If you made an accidental configuration change, describe the original value, the reversal, and the subsequent verification. Never claim a cleanup occurred without checking the actual setting. For the planned read-only path, write **No intentional configuration changes; no cleanup required**, with any relevant exceptions. If using a VM snapshot, document the snapshot name only if you actually created one.

## What to hand in

1. **Host audit table.** Include the OS/build, collection time, account summary, administrator-membership summary, counts of services/tasks/autostart entries, protection status and a plain-language risk or follow-up note. Keep unredacted raw files local.
2. **Event evidence table.** For each event, include ID, timestamp, whether it came from your host or a lesson example, relevant fields, what it supports, and what remains unknown. Mark missing events accurately.
3. **Answers to the IT lead's questions.** Answer the four questions in task 6, two to four sentences each. Distinguish observed facts from hypotheses.
4. **Two evidence notes in the seven-field format** taught in [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6). One note should describe a host-configuration finding and the other an event or a documented logging gap. Include source, timestamp, interpretation and limits in the right fields.
5. **Three-sentence executive summary.** Sentence one states the audit scope. Sentence two states the most important finding with its evidence. Sentence three names the most useful next action or unresolved limitation. Don't claim the host is secure just because you found no obvious issue.

Fill in the host audit table below on the Mission page; it goes into your hand-in (in the Status column, use the three words from task 5: **consistent**, **needs follow-up** or **cannot verify**):

| Area | Observed result | Source / collection time | Status | Next step |
|---|---|---|---|---|
| Host and current user | | | | |
| Administrators | | | | |
| Services and tasks | | | | |
| Run keys and WMI | | | | |
| Endpoint protection | | | | |
| Baseline review | | | | |

### What a strong submission shows

One worked row for each table, taken from the lessons' real captures (the course test machine, October 30, 2026). Your rows come from your own machine where you have one.

| Area | Observed result | Source / collection time | Status | Next step |
|---|---|---|---|---|
| Services and tasks | 90 `svchost.exe` processes, all with parent PID 1536 (`services.exe`); three third-party services with unquoted paths containing spaces | [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4) capture, 2026-10-30 | needs follow-up (supplied lesson evidence) | Check each unquoted path by eye and the write permissions on its folders |

| Event ID | Event time | Source: own host or supplied lesson | Key fields | Narrow conclusion | Remaining uncertainty |
|---|---|---|---|---|---|
| 4720 | 2026-10-30 11:31:14 (UTC-07:00) | [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5) example | Subject `learner`, logon ID `0x1864F4`; new account `nslab-user`, RID 1006 | The account `learner`, in logon session `0x1864F4`, created `nslab-user` | Which person used the session, and why; the 4624 with logon ID `0x1864F4` would show the logon type and source |

If you have Windows, at least two rows in each table must come from your own machine, not from the lessons.

**Portfolio record.** Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. Reading online, where there is no `My_Work`? Keep them in a folder of your own.

The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish your report and evidence tables instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-07` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. Then copy your hand-in files to a folder named `module-07` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] Every factual finding is tied to real command output or explicitly identified lesson evidence.
- [ ] All inspection commands were read-only; any accidental change is documented, reversed, and checked.
- [ ] No testing was performed on a work, school, or third-party system without written permission.
- [ ] Usernames, machine identifiers, paths, and third-party application names have been redacted where appropriate.
- [ ] Results distinguish local evidence from supplied lesson records, and (if you have Windows) at least two rows per table are your own.
- [ ] Event interpretations are narrow and include one relevant limitation each.
- [ ] Every event time shows its UTC offset, and a Security-log query from a normal window is marked cannot verify, not none.
- [ ] Both evidence notes use all seven fields from Writing up your work.
- [ ] The baseline table includes explicit exceptions and never assumes a single correct configuration for every machine.
- [ ] Each of the four IT lead questions in task 6 has a two-to-four-sentence answer.
- [ ] The executive summary is exactly three sentences.
- [ ] The final task accurately states whether changes or cleanup occurred.

## If your computer can't run a VM

You do not need a virtual machine for the read-only audit. If you own a Windows computer and are comfortable inspecting its configuration, complete the inventory without changing settings. If you do not have Windows or cannot use Windows PowerShell, complete the analysis portion with the **real redacted captures** supplied in the lessons from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1) to [Baselines, updates and server roles](07-07_windows-baselines.md) (Lesson 7.7). This is a supplied-data exercise, not a live host audit. Mark unavailable direct observations clearly and write **supplied lesson evidence, host not independently verified** in the limitations field of each evidence note.

If you have Windows but would rather avoid inspecting your normal computer, a Windows 11 Enterprise evaluation VM offers a separate environment. The evaluation is time-limited and requires an appropriate virtualization setup. No one is required to disable security controls, enroll an employer-managed device, or create a test account to finish this mission.

---

[Module 7 overview](00_Module_overview.md)
