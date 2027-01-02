# Lesson 7.5: Windows logging and Sysmon

Module 7: Windows · about 130 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On a Monday morning, Northstar's IT lead finds a local account called `nslab-user` on a staff laptop. Nobody remembers creating it. Before anyone can decide whether this is a forgotten test or the first sign of an intruder, someone has to answer four questions: who created the account, when, what it was allowed to do, and whether anyone has logged on with it since.

On Windows, the answers live in the event logs, but only if the right auditing was switched on *before* the account appeared. Windows records some of this by default and silently skips the rest. Process creation, for example, wasn't audited at all on the course's Windows 11 Pro test machine until the lab switched it on, so a log that shows nothing about the programs an attacker ran proves nothing until you've checked what the machine records. That's why defenders set up logging deliberately, and why attackers often try to clear or disable it early. Clearing the Security log leaves its own record, event 1102, "The audit log was cleared".

Every example in this lesson is a real event, recorded on a Windows 11 Pro test machine in October 2026 while the course's lab account was created, used, and deleted. The computer is called `NSLAB-PC` and the person at the keyboard is `learner`; those names, and the machine's own IPv6 address, were replaced before publishing, and everything else is as Windows recorded it.

## Before you start

This lesson uses ideas from earlier lessons:

- Why logs answer "who did what, and when?", and how Linux records logons, from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5).
- Cmdlets, objects and filtering with `Where-Object` and `Select-Object`, from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1).
- SIDs, the machine SID and RIDs such as 1001, from [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2).
- Services and parent-child processes, from [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4).
- Writing times with a time zone, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).

You need a Windows 11 PC or a Windows 11 VM; Sysmon's download page lists Windows 11 and later as its supported client versions. Some commands work in a normal PowerShell window. The Security log, `auditpol` and Sysmon need a window opened with **Run as administrator**. A normal window doesn't say "access denied" when it can't read the Security log. On the course's Windows 11 Pro test VM (November 9, 2026), a Security log query in a normal window printed `No events were found that match the specified selection criteria.`, and with `-ErrorAction SilentlyContinue` added it quietly returned a count of 0. Both look like an empty log, and neither is one.

**If you have not read one of these, this is enough to start:**

- [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1): PowerShell commands output objects with named properties. The pipe `|` passes them on. `Where-Object` keeps the ones that match, and `Select-Object` keeps chosen properties. `@{n="Name";e={...}}` adds a column you define.
- [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2): A security identifier (SID) is the permanent value Windows uses to identify an account or group. Its last number is the RID. Accounts people create get RIDs of about 1000 and up. An elevated token means administrator rights.
- [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4): A Windows service is a program Windows runs and manages in the background, often from startup. A process that starts another is its parent. Persistence means software keeps running or keeps access after a restart. Attackers install services to get it.

**You already manage Windows audit policy at work?** Answer the Check your understanding questions in "Event logs and auditing" first. If they're easy, start at "Key security event IDs". The Sysmon steps use the folder `C:\NorthstarLab`, made in the first part.

## What you'll be able to do

- Name the main Windows event logs and query them with `Get-WinEvent`.
- Read and change the audit policy with `auditpol`, backing it up first and restoring it afterward.
- Interpret events 4624, 4625, 4688, 4720, 4732, 4726, 7045, 1102 and 104, including logon types and failure codes.
- Explain what PowerShell script block logging records, and why that is both useful and risky.
- Install Sysmon safely, write and test an include-only configuration, and read its process-creation events.

## Event logs and auditing

### The problem

A Windows machine generates thousands of records a day: services starting, drivers loading, updates installing, people logging on. If all of that went into one pile, you could never find the one record that matters. And if Windows recorded everything by default, the logs would fill up and overwrite themselves within hours. So Windows sorts events into separate logs, and lets an administrator choose which security actions are recorded at all.

### Logs, channels and providers

An **event log** is a file in which Windows and applications store records of things that happened, each with a time, a source and an ID number. Windows calls each log a **channel**. The three classic ones are:

- **Security**: logons, account changes, privilege use and anything else the audit policy asks for. Only administrators, and members of the Event Log Readers group, can read it.
- **System**: messages from Windows components and drivers, such as a service being installed.
- **Application**: messages from installed programs.

Newer components write to their own **operational logs**, named after the component, such as `Microsoft-Windows-PowerShell/Operational`. Each record comes from a **provider**, the component that wrote it, such as `Microsoft-Windows-Security-Auditing` or `Service Control Manager`. An **event ID** is the number a provider uses for one kind of event. The same number can mean different things from different providers, so always read the ID together with its log and provider.

The picture shows which component writes to which log, where the log files sit, and why forwarding matters once a circular log fills up.

![Where Windows events come from and where they go. The audit policy decides which security actions reach the Security log, such as 4624 logons and 4720 new accounts. The Service Control Manager writes 7045 service installs to the System log. Programs write to the Application log. PowerShell writes 4104 script blocks to its Operational log, and Sysmon, once installed, writes Event ID 1 and others to its own Operational log. Each log is an evtx file in Windows System32 winevt Logs with a maximum size; a circular log overwrites its oldest records when full. Get-WinEvent and Event Viewer read the logs, and forwarding events to a central collector keeps them after the local file wraps.](assets/07-05-event-flow.svg)

Here are the four logs this lesson uses on the test machine. `-ListLog` asks for each log's settings rather than its events:

**Windows PowerShell**

```powershell
# Show four logs' settings: enabled or not, maximum size, how many records, and what happens when full (LogMode)
Get-WinEvent -ListLog Security, System, Application, "Microsoft-Windows-PowerShell/Operational" | Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount, LogMode
```

```text
LogName                                  IsEnabled MaximumSizeInBytes RecordCount  LogMode
-------                                  --------- ------------------ -----------  -------
Security                                      True           20971520       33895 Circular
System                                        True           20971520       37837 Circular
Application                                   True           20971520       29107 Circular
Microsoft-Windows-PowerShell/Operational      True           15728640       34449 Circular
```

Read the last three columns carefully. The Security log has a maximum size of 20,971,520 bytes (20 MB) and holds 33,895 records. `Circular` means that when the log is full, Windows overwrites the oldest records. That's the default **retention** behavior, the rule for what happens to old records, and it means a busy machine can lose last week's evidence without anyone deleting anything. `wevtutil`, Windows' older command-line tool for event logs, shows the same settings from a different angle (`gl` means get log):

**Windows PowerShell**

```powershell
# Get the Security log's configuration (gl = get-log)
wevtutil gl Security
```

```text
name: Security
enabled: true
type: Admin
logging:
  logFileName: %SystemRoot%\System32\Winevt\Logs\Security.evtx
  retention: false
  autoBackup: false
  maxSize: 20971520
```

(trimmed) The log is a file, `Security.evtx`, in `C:\Windows\System32\Winevt\Logs`. `retention: false` and `autoBackup: false` confirm the circular behavior. Organizations that care about evidence either raise the size or, better, forward events to a central collector, which you'll meet in Module 14.

### Audit policy

The **audit policy** is the set of switches that decides which security actions Windows writes to the Security log. Modern Windows has **advanced audit policy**: about 60 subcategories, each set to record successes, failures, both or nothing. `auditpol` reads and changes them. This is what three categories looked like on the test machine during the lab:

**Windows PowerShell**

```powershell
# Show the audit policy setting of every subcategory in three categories
auditpol /get /category:"Logon/Logoff","Account Management","Detailed Tracking"
```

```text
Category/Subcategory                      Setting
Logon/Logoff
  Logon                                   Success and Failure
  Logoff                                  Success
  Account Lockout                         Success
  Special Logon                           Success
Detailed Tracking
  Process Termination                     No Auditing
  Process Creation                        Success
Account Management
  Security Group Management               Success
  User Account Management                 Success
  Other Account Management Events         No Auditing
```

(trimmed) One line in that output was switched on for the lab. Before the lab, and again after the cleanup restored the original settings, the same machine reported:

```text
Detailed Tracking
  Process Creation                        No Auditing
```

So in its original state, this Windows 11 Pro machine recorded logons and account changes but no record at all of which programs ran. Don't assume yours matches: an employer, a security tool or an earlier lab can change these settings. The course's Windows 11 Pro 26H2 test VM, after earlier labs had run on it, held 91 process-creation events from the previous seven days when it was checked on November 9, 2026. Only `auditpol` on the machine itself tells you.

**Before you change anything.** Changing audit policy needs an administrator PowerShell. Use your own PC or a Windows VM, never a work or school machine without permission. If you'd rather not touch your own PC, Microsoft's free 90-day Windows 11 Enterprise evaluation in a VM works for everything here; the PC & lab setup page "Windows 11 lab VM" builds it. Write its end date down: later modules use the same VM, and [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over) lists what to put back into a new one. Create a restore point first.

**Windows PowerShell**

```powershell
# Create a restore point (needs an Administrator window)
Checkpoint-Computer -Description "Before audit changes"
# Show the newest restore point; its date should be today's
Get-ComputerRestorePoint | Select-Object -Last 1
```

Windows makes at most one restore point per 24 hours. A second `Checkpoint-Computer` call in that time creates none and only prints a message saying so, which is why you check the date. If it fails with "the service cannot be started because it is disabled", System Protection is off on that drive. In a VM, take a snapshot with the VM powered off instead.

Save the current policy next, then turn on process creation:

**Windows PowerShell**

```powershell
# Create C:\NorthstarLab if missing (-Force); Out-Null hides the output
New-Item -ItemType Directory -Force -Path C:\NorthstarLab | Out-Null
# Save the whole current audit policy to a CSV file so it can be put back later
auditpol /backup /file:C:\NorthstarLab\auditpol-backup.csv
# Turn on success auditing for Process Creation (event 4688)
auditpol /set /subcategory:"Process Creation" /success:enable
```

`auditpol /backup` saves the whole audit policy to a CSV file. When you're finished with this lesson, put everything back exactly as it was:

**Windows PowerShell**

```powershell
# Put the audit policy back exactly as it was in the backup file
auditpol /restore /file:C:\NorthstarLab\auditpol-backup.csv
```

On the test machine the restore printed `The command was successfully executed.`

### Worked example: is Northstar's laptop recording what we need?

The IT lead wants to know whether the laptop would have recorded the mystery account's creation and any use of it. Reason through it with the evidence above.

1. **Would the account's creation be recorded?** User Account Management is `Success`, so yes: creating an account is a success event in that subcategory.
2. **Would logons with it be recorded, including failed guesses?** Logon is `Success and Failure`, so yes.
3. **Would we know what programs it ran?** Not before the lab: Process Creation was `No Auditing`. An investigator on the original laptop could show that `nslab-user` logged on, but not what it did.
4. **How far back can we look?** The Security log is 20 MB and circular. On a quiet laptop that may be weeks; on a busy server it can be hours. Check the oldest record; don't assume.

The finding for the IT lead: account changes and logons are covered, process activity isn't, and retention is limited by a 20 MB circular log.

### Check your understanding

1. The Security log on the test machine is `Circular` with a 20 MB maximum. What happens to evidence from three weeks ago on a busy machine, and what are two ways to keep it?
2. A colleague wants to change the audit policy straight away with `auditpol /set`. Explain why they should run `auditpol /backup` first.
3. An event ID 7045 means one thing in the System log. Why is "event 7045" on its own not a precise enough description?

## Key security event IDs

### The problem

The Security log on the test machine held 33,895 records. You can't read them all, so you need to know which few event IDs answer the questions investigators ask most: who logged on, who failed to, who created or changed accounts, what ran, and what was installed. The six IDs below, plus four companions, cover a large share of everyday Windows investigations.

### The events and what they mean

| Event ID | Log | Meaning |
| --- | --- | --- |
| 4624 | Security | An account successfully logged on |
| 4625 | Security | An account failed to log on |
| 4688 | Security | A new process was created |
| 4720 | Security | A user account was created |
| 4732 | Security | A member was added to a security-enabled local group |
| 4726 | Security | A user account was deleted |
| 7045 | System | A service was installed |
| 4104 | PowerShell/Operational | A PowerShell script block was recorded (next section) |
| 1102 | Security | The Security log was cleared |
| 104 | System | Another log was cleared |

You find events by filtering on the log, the ID and a start time. The lab saved its start time in `$start = Get-Date` before generating events, then counted the failed logons:

**Windows PowerShell**

```powershell
# Count Security events with ID 4625 (failed sign-in) since $start
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625; StartTime=$start} | Measure-Object
```

```text
Count
-----
    3
```

Three failures, one for each wrong password the lab tried. The lab produced them by asking Windows to check the test account's credentials with .NET's `ValidateCredentials` method: three wrong passwords returned `False`, and the right one returned `True`.

Two pieces of that command are new. `$start = Get-Date` stores the current date and time in a variable, a named container whose name starts with `$`, so later commands in the same window can use it. `@{ ... }` is a hash table: a list of `Name=Value` pairs separated by semicolons. `-FilterHashtable` hands those pairs to Windows' event log service, which returns only the matching events. That's much faster than fetching every event and filtering afterward with `Where-Object`. `Measure-Object` then counts what came back.

### Logon events and logon types

Every 4624 and 4625 has a **logon type**, a number that says *how* the logon happened. Microsoft's event documentation lists them, including:

| Type | Name | Meaning |
| --- | --- | --- |
| 2 | Interactive | A logon at this computer's own keyboard and screen |
| 3 | Network | A user or computer logged on from the network, such as a file share |
| 4 | Batch | A scheduled task ran as the account |
| 5 | Service | The Service Control Manager started a service |
| 7 | Unlock | Someone unlocked this computer |
| 8 | NetworkCleartext | A network logon in which the password reached Windows' sign-in component in readable form; the built-in packages still don't send it across the network that way |
| 9 | NewCredentials | A program kept its local identity but used different credentials for outgoing network connections |
| 10 | RemoteInteractive | A Remote Desktop logon |
| 11 | CachedInteractive | A logon with network credentials stored on this computer, without contacting the domain controller (Module 11 covers domains) |

**A type 2 row isn't always a person.** Windows also logs type 2 for accounts of its own, such as `DWM-1` in the domain `Window Manager`, and a program can ask for a type 2 logon. Read the account name before you say that somebody sat at the keyboard.

Here is one of the failures, from the event's message text (trimmed):

```text
An account failed to log on.
Logon Type:			3
Account For Which Logon Failed:
	Security ID:		S-1-0-0
	Account Name:		nslab-user
	Account Domain:		NSLAB-PC
Failure Information:
	Failure Reason:		Unknown user name or bad password.
	Status:			0xC000006D
	Sub Status:		0xC000006A
Network Information:
	Workstation Name:	NSLAB-PC
	Source Network Address:	fe80::2a1b:3c4d:5e6f:7081
Detailed Authentication Information:
	Logon Process:		NtLmSsp
	Authentication Package:	NTLM
```

And the success that followed:

```text
An account was successfully logged on.
Logon Information:
	Logon Type:		3
	Elevated Token:		No
New Logon:
	Security ID:		S-1-5-21-1000000001-2000000002-3000000003-1006
	Account Name:		nslab-user
	Logon ID:		0x2E0B341
Network Information:
	Source Network Address:	fe80::2a1b:3c4d:5e6f:7081
Detailed Authentication Information:
	Logon Process:		NtLmSsp
	Authentication Package:	NTLM
	Package Name (NTLM only):	NTLM V2
	Key Length:		128
```

Line by line:

- **Logon Type 3** is a network logon. Nobody sat at the keyboard as `nslab-user`; the credential check went through Windows' network authentication path, using NTLM (an older Windows sign-in protocol that proves you know a password without sending it; Module 10 covers it), to the machine's own address. That matters when you read real logs: type 3 from an unexpected address means "someone used this account over the network," not "someone was at the desk."
- **Status 0xC000006D** means a bad user name or bad authentication information, and **Sub Status 0xC000006A** narrows it to a bad password for a real account. Microsoft's 4625 page lists the codes. A different sub status, `0xC0000064`, means the account name itself doesn't exist, and a run of those suggests someone is guessing user names.
- **Security ID S-1-0-0** on a failure is the null SID: Windows doesn't record the SID of an account it didn't authenticate.
- In the success, the account's real SID ends in RID 1006, and **Logon ID 0x2E0B341** labels this session. Other events from the same session carry the same logon ID, which is how you tie them together.
- **Elevated Token: No** says the session didn't have administrator rights. Microsoft suggests watching `Elevated Token = Yes` to track administrator logons.
- **NTLM V2 with a 128-bit key** is what modern Windows should use. Microsoft's guidance is to investigate NTLM V1 or LM, or a key length other than 128.

### Account and group changes

Event 4720 recorded the test account's creation (trimmed):

```text
A user account was created.
Subject:
	Security ID:		S-1-5-21-1000000001-2000000002-3000000003-1001
	Account Name:		learner
	Logon ID:		0x1864F4
New Account:
	Security ID:		S-1-5-21-1000000001-2000000002-3000000003-1006
	Account Name:		nslab-user
Attributes:
	Password Last Set:	<never>
	New UAC Value:		0x15
	User Account Control:
		Account Disabled
		'Password Not Required' - Enabled
		'Normal Account' - Enabled
```

The **Subject** is who did it: `learner`, RID 1001, in logon session `0x1864F4`. The **New Account** is what was created. The flags look alarming (disabled, no password required), but `Get-LocalUser` a moment later showed the account `Enabled: True` with a password set in the same second. Windows creates the account first and applies its settings in following steps, which produce their own events. The lesson for investigations: one action can leave several events, and the first one isn't the final state.

Event 4732 recorded the group change:

```text
A member was added to a security-enabled local group.
Subject:
	Account Name:		learner
	Logon ID:		0x1864F4
Member:
	Security ID:		S-1-5-21-1000000001-2000000002-3000000003-1006
Group:
	Security ID:		S-1-5-32-555
	Group Name:		Remote Desktop Users
```

The member is identified only by SID, which you match to the 4720 above. The group SID `S-1-5-32-555` is the built-in Remote Desktop Users group. The cleanup's deletion appears as 4726, again with `learner` as the subject and RID 1006 as the target. With 4720, 4732 and 4726 you can tell the account's whole life story, all from one logon session.

### Process creation and command lines

Event 4688 recorded a test command after process auditing was switched on (trimmed):

```text
A new process has been created.
Creator Subject:
	Account Name:		learner
	Logon ID:		0x1864F4
Process Information:
	New Process Name:	C:\Windows\System32\cmd.exe
	Token Elevation Type:	TokenElevationTypeFull (2)
	Mandatory Label:		S-1-16-12288
	Creator Process Name:	C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
	Process Command Line:	"C:\Windows\system32\cmd.exe" /c "echo NorthstarLabMarker process test"
```

- **Creator Process Name** is the parent: PowerShell started `cmd.exe`. Unexpected parents are a classic detection signal, as Processes, services and persistence points explained.
- **Token Elevation Type 2** and **Mandatory Label S-1-16-12288** (High integrity) say it ran from an elevated administrator window. Don't be misled by the name `TokenElevationTypeFull`: Microsoft's 4688 page describes type 2 as the elevated token from **Run as administrator**, type 3 as the limited token an administrator's normal window gets, and type 1 as the token used when UAC is off or for the built-in Administrator and service accounts.
- **Process Command Line** is the most valuable field, and it's empty by default. Microsoft's 4688 page says it's filled only when the policy "Include command line in process creation events" is on. The lab turned it on with a registry value under `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, called `ProcessCreationIncludeCmdLine_Enabled`, set to 1. Without it you'd know `cmd.exe` ran, but not what it did. Microsoft's policy reference for this setting, which also names the registry value, warns that anyone who can read the Security log can then read every command line, and command lines can contain passwords.

If you turn that value on to practice, note whether it existed first. The lab's cleanup found it hadn't, so it removed it again:

**Windows PowerShell**

```powershell
# Keep the Audit policy registry key path in $k
$k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
# Create that key if it doesn't exist (-Force); Out-Null hides the output
New-Item -Path $k -Force | Out-Null
# Set the DWORD value 1 that tells Windows to include the command line in 4688 events
Set-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
# ...and afterward, if it wasn't there before:
Remove-ItemProperty -Path $k -Name ProcessCreationIncludeCmdLine_Enabled
```

### Service installation

Event 7045 is written to the System log, not the Security log, whenever a service is installed. The lab registered a harmless test service with `sc.exe create NSLabTestSvc ...` (it never ran, and `sc.exe delete NSLabTestSvc` removed it):

```text
A service was installed in the system.
Service Name:  Northstar lab test service
Service File Name:  C:\Windows\System32\cmd.exe /c exit 0
Service Type:  user mode service
Service Start Type:  demand start
Service Account:  LocalSystem
```

Two details matter. The event names the service by its *display name*, "Northstar lab test service", not its short name `NSLabTestSvc`, so a search for the short name misses it (the lab's own first search did exactly that). And **Service Account: LocalSystem** means the service would run with the highest privileges on the machine. A new service that runs `cmd.exe` as LocalSystem is exactly what attackers install for persistence, so 7045 is one of the first events defenders alert on. The Security log has a matching event, 4697 "A service was installed in the system", but only when the Security System Extension audit subcategory is turned on.

### Cleared logs: 1102 and 104

Attackers clear event logs to hide what they did. MITRE ATT&CK lists this as technique T1685.005, Clear Windows Event Logs, and names `wevtutil cl` (clear-log), PowerShell and Event Viewer as ways to do it, all needing administrator rights. Clearing removes the records but announces itself. The Eventlog provider's own list of events, read on the course's test PC with `Get-WinEvent -ListProvider Microsoft-Windows-Eventlog`, defines three that matter:

- **1102** in the Security log, "The audit log was cleared.", written into the freshly emptied Security log with a Subject: the security ID, account name, domain and logon ID of whoever cleared it.
- **104** in the System log, "The %3 log file was cleared.", for any other log, where %3 is the log's name (its `Channel` field), with the account that cleared it.
- **1100** in the Security log, "The event logging service has shut down."

You can make a 104 without touching a real log. In a **Run as administrator** window of Windows PowerShell 5.1 (`New-EventLog`, `Write-EventLog` and `Remove-EventLog` aren't in PowerShell 7), this block makes a lab-only log, clears it, reads the 104 and deletes the lab log:

**Windows PowerShell**

```powershell
# Create a lab-only log called NorthstarLab, with NorthstarTest as the source allowed to write to it
New-EventLog -LogName NorthstarLab -Source NorthstarTest
# Write one test event to it
Write-EventLog -LogName NorthstarLab -Source NorthstarTest -EventId 1 -EntryType Information -Message "Northstar lab event before clearing"
# Count the lab log's records
(Get-WinEvent -ListLog NorthstarLab).RecordCount
# Remember the time, so the search below starts here
$t = Get-Date
# Clear the lab log the way attackers clear real ones (cl = clear-log)
wevtutil cl NorthstarLab
# Count the lab log's records again
(Get-WinEvent -ListLog NorthstarLab).RecordCount
# Find the event the clearing left in the System log
$e = Get-WinEvent -FilterHashtable @{LogName="System"; Id=104; StartTime=$t}
# Print when it was written, by which provider, and its message
$e | Format-List TimeCreated, Id, ProviderName, Message
# Print the fields stored with it: who cleared which log
([xml]$e.ToXml()).Event.UserData.LogFileCleared | Format-List
# Delete the lab log and its source
Remove-EventLog -LogName NorthstarLab
```

Output on the test PC (December 2, 2026; blank lines trimmed, names replaced):

```text
1
0

TimeCreated  : 12/2/2026 8:00:37 PM
Id           : 104
ProviderName : Microsoft-Windows-Eventlog
Message      : The NorthstarLab log file was cleared.

xmlns                 : http://manifests.microsoft.com/win/2004/08/windows/eventlog
SubjectUserName       : learner
SubjectDomainName     : NSLAB-PC
Channel               : NorthstarLab
BackupPath            :
ClientProcessId       : 22640
ClientProcessStartKey : 245727654668411190
```

The record count fell from 1 to 0, so the event itself is gone. The 104 says which log was cleared, by which account, and `ClientProcessId` is the process that asked, which you can match to a 4688 if process auditing is on. A second 104 followed a tenth of a second later with a different process ID, when `Remove-EventLog` deleted the log: deleting a log leaves the same event as clearing it.

Two cautions. A clearing event isn't proof of an attack; administrators clear logs too. Microsoft's 1102 page says you typically shouldn't see the event and recommends finding out why it happened. And once the Security log is cleared, the 4624 that showed how the clearer logged on is gone with everything else, leaving only the 1102's logon ID, unless events were already forwarded to a collector, a defense MITRE also lists.

### Worked example: the mystery account's story

Back to the IT lead's four questions, answered from the lab's events in time order (all times on 2026-10-30, UTC-07:00):

1. **11:31:14, event 4720:** `learner` (logon ID `0x1864F4`) created `nslab-user` (RID 1006).
2. **11:31:14, event 4732:** the same session added RID 1006 to Remote Desktop Users. That's a meaningful privilege: this account could log on through Remote Desktop, if Remote Desktop is turned on for that PC.
3. **11:31:25 to 11:31:27, three 4625s:** network logons as `nslab-user` failed with sub status `0xC000006A`, a wrong password.
4. **11:31:29, event 4624:** a network logon as `nslab-user` succeeded with NTLM V2, not elevated.
5. **11:31:29, event 7045:** a service running `cmd.exe` as LocalSystem was installed. Taken alone, this would be the most worrying event on the list.
6. **11:32:34, event 4726:** `learner` deleted the account.

The account changes (4720, 4732, 4726) all carry the same Subject logon ID, `0x1864F4`, and the service install came in the same second as the network logon. That fits one scripted run by whoever held `learner`'s session. It doesn't rule out an intruder: someone who had taken over that session, or `learner`'s password, would leave the same events. Treat "planned lab activity" and "intruder" as competing hypotheses until other evidence, such as a change record or the person's own account, separates them. The network logons have their own new session (`0x2E0B341`) and 7045 records no logon ID, so those steps are tied in by time and account, not by logon ID. The honest limit: the events show *which account* acted, not which human was typing.

### Check your understanding

4. A 4625 shows Logon Type 3 and Sub Status `0xC0000064`. What happened, and what pattern of these would worry you?
5. A colleague is confused that the 4720 event says `Account Disabled` though the account was enabled a second later. Explain what happened.
6. A colleague searched the System log for 7045 events containing `NSLabTestSvc`, found none, and concluded no service was installed. Explain why they may be wrong.

## PowerShell logging and Sysmon

### The problem

Security event 4688 tells you a process started and, if you turned it on, its command line. That still leaves two blind spots. Attackers love PowerShell, and a single `powershell.exe` command line can hide a whole script, so you want the script itself. And 4688 doesn't give you a file hash (a short fingerprint calculated from a file's contents, so any change to the file changes it; Module 9 covers hashing), a stable process identifier or the parent's command line, which you need to tell a real Windows tool from an imposter with the same name. PowerShell script block logging covers the first gap and Sysmon covers the second.

### Script block logging

A **script block** is a unit of PowerShell code, from one line to a whole script. **Script block logging** records the text of every script block PowerShell runs as event 4104 in the `Microsoft-Windows-PowerShell/Operational` log. Microsoft's documentation for Windows PowerShell 5.1 describes it as recording "the content of all script blocks that it processes". The lab enabled it by setting `EnableScriptBlockLogging` to 1 under the policy key `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, and removed the key afterward. Even with it off, PowerShell automatically logs script blocks whose content is often used by malicious scripts, as a record of last resort, so an empty policy key doesn't mean an empty log.

The lab then looked for a one-line test command among the 4104 events. What it found instead was the lab's own capture script, logged in full (trimmed to the first lines):

```text
Creating Scriptblock text (1 of 3):
<#
Northstar Mission Academy: Module 7 capture script (authoring only).
...
-- EventData fields:
  MessageNumber = 1
  MessageTotal = 3
  ScriptBlockId = da3fbfc2-375f-43a9-a614-909842acbebc
  Path = C:\Users\learner\(folder redacted)\capture-module7.ps1
```

That surprise is the lesson. The whole script was recorded, split into three events (`1 of 3`) because it was long, with the file's path and an ID that ties the parts together. For a defender, that's ideal: an attacker's script is captured even if they delete the file. But it records *everything*, including any password a script contains. Microsoft recommends **Protected Event Logging**, which encrypts these events so only a central collector can read them, for exactly that reason.

### Sysmon

**Sysmon** (System Monitor) is a free Microsoft Sysinternals tool that installs a service and a driver and writes detailed events to the `Microsoft-Windows-Sysmon/Operational` log. The test machine used version 15.22. Microsoft published 15.31 on December 15, 2026, and the download always brings the newest version, so expect higher version numbers in your output. Its **Event ID 1** records process creation with more detail than 4688.

Windows 11 also carries Sysmon as an optional Windows feature, so it can be turned on without a download. Microsoft added it to versions 24H2 and 25H2 in the February 24, 2026 optional preview update, KB5077241, and the course's 26H2 test VM had it too. It's off by default: on an updated Windows 11 Pro 26H2 test VM (build 26300.9711, November 9, 2026), `Get-WindowsOptionalFeature -Online -FeatureName Sysmon` reported `State : Disabled`.

Microsoft's instructions are to enable it with `Enable-WindowsOptionalFeature -Online -FeatureName Sysmon` and then run `sysmon -i`. The KB5077241 notes also give a Settings route: **Settings > System > Optional features > More Windows features**, then **Sysmon**. Microsoft's page configures the built-in Sysmon with the same kind of XML file shown below, and its events appear in the same `Sysmon/Operational` log.

The built-in Sysmon and the downloaded one can't be installed together: Microsoft says to check with `Get-Service sysmon*` and uninstall the downloaded one first. The built-in route wasn't run for this lesson, so the steps below use the download from Sysinternals, whose page lists Windows 11 and later as the supported client versions. Use one or the other, never both.

**Before you install it.** Sysmon installs a driver, so the same rules apply as for audit changes: administrator PowerShell, your own PC or a VM, and a restore point first. If you made one for the audit changes today, Windows won't make another within 24 hours; that one is your rollback point.

Download Sysmon only from Microsoft, then check what you downloaded before running it:

**Windows PowerShell**

```powershell
# Move into the lab folder
Set-Location C:\NorthstarLab
# Download Sysmon.zip from Microsoft's Sysinternals site into this folder (-OutFile)
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip -UseBasicParsing
# Unzip it into C:\NorthstarLab\Sysmon
Expand-Archive Sysmon.zip -DestinationPath C:\NorthstarLab\Sysmon
# Move into the unzipped folder
Set-Location C:\NorthstarLab\Sysmon
# Check the program's digital signature: status, message, and who signed it
Get-AuthenticodeSignature .\Sysmon64.exe | Select-Object Status, StatusMessage, @{n="Signer";e={$_.SignerCertificate.Subject}}
```

```text
Status        : Valid
StatusMessage : Signature verified.
Signer        : CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
```

(Shown as a list. With three properties, a PowerShell window prints the same values as a table, with the Signer cut short.)

`Valid` means the file is signed by a certificate Windows trusts and hasn't changed since it was signed, and the signer is Microsoft. The commands work in `C:\NorthstarLab` (the folder you made in the audit section) so nothing lands in `C:\Windows\system32`, where an Administrator window starts, and the signature check and the install below run inside the extracted `C:\NorthstarLab\Sysmon` folder. `-UseBasicParsing` matters on Windows PowerShell 5.1: since the December 9, 2025 updates, `Invoke-WebRequest` without it asks a security question first, and pressing Enter cancels the download. Running a security tool without checking it would be its own security problem.

### Writing an include-only configuration

A **Sysmon configuration** is an XML file of rules that decides which events Sysmon records. An **include** rule records only what matches, which keeps the log small while you learn. The lab's configuration records process creations whose command line contains a marker word, or whose image is `whoami.exe`:

```xml
<Sysmon schemaversion="4.50">
  <EventFiltering>
    <RuleGroup name="Northstar lab" groupRelation="or">
      <ProcessCreate onmatch="include">
        <CommandLine condition="contains">NorthstarLabMarker</CommandLine>
        <Image condition="end with">\whoami.exe</Image>
      </ProcessCreate>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

How to read it: XML is text arranged as nested elements. An element opens with a tag such as `<EventFiltering>` and closes with the same name after a slash, `</EventFiltering>`; everything between the two sits inside it. A tag that ends in `/>`, such as `<ProcessTerminate onmatch="include" />`, opens and closes in one. Settings written inside an opening tag as `name="value"` are attributes. So `Sysmon` is the whole file, and its `schemaversion` attribute names the rule format. `EventFiltering` holds the rules. `RuleGroup` gives them a name that appears in each matching event as `RuleName`, and `groupRelation="or"` means a process matches if either rule inside matches. `ProcessCreate` says the rules are about Event ID 1, and `onmatch="include"` means record only what matches. Each rule names a field (`CommandLine`, `Image`), a `condition` (`contains`, `end with`) and the text to compare.

Save it as `C:\NorthstarLab\sysmon-northstar.xml` and install:

**Windows PowerShell**

```powershell
# Install Sysmon (-i) with the lab's configuration file, accepting the license (-accepteula)
.\Sysmon64.exe -accepteula -i C:\NorthstarLab\sysmon-northstar.xml
```

```text
Loading configuration file with schema version 4.50
Sysmon schema version: 4.91
Configuration file validated.
Sysmon64 installed.
SysmonDrv installed.
Starting SysmonDrv.
SysmonDrv started.
Starting Sysmon64..
Sysmon64 started.
```

(trimmed of the banner) The file says schema 4.50 and the program supports 4.91. Sysmon's documentation explains that the `schemaversion` attribute is independent of the program version and lets older configuration files be parsed. `Configuration file validated.` is your first test: the XML parsed and every rule was understood. `Sysmon64.exe -c` with no file prints the active configuration, which you should check matches what you meant:

```text
Rule configuration (version 4.50):
 - ProcessCreate                      onmatch: include   combine rules using 'Or'
	CommandLine                    filter: contains     value: 'NorthstarLabMarker'
	Image                          filter: end with     value: '\whoami.exe'
```

### Worked example: testing the configuration

A configuration is only proven when it records what it should *and* skips what it shouldn't. The lab ran three commands: one with the marker, `whoami`, and `cmd /c "echo unrelated command"`. Then it counted Sysmon's events by ID. `Group-Object Id` sorts the events into piles by event ID; in the output, `Name` is the ID and `Count` is how many events are in that pile:

**Windows PowerShell**

```powershell
# Count Sysmon's events per event ID
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | Group-Object Id | Select-Object Name, Count
```

```text
Name Count
---- -----
5        8
1        2
4        1
16       1
```

1. **Two Event ID 1s**: the marker command and `whoami`. The unrelated `cmd.exe` wasn't recorded, so the include rules worked both ways.
2. **One Event ID 4** (service state change: Sysmon itself starting) and **one Event ID 16** (configuration change).
3. **Eight Event ID 5s** (process terminated). The configuration never mentioned process termination, yet Sysmon recorded it. Sysmon's own sample configuration silences it with an empty `<ProcessTerminate onmatch="include" />`. The lesson: an event type your configuration doesn't mention isn't necessarily switched off. Test, don't assume.

Here is the `whoami` event (trimmed):

```text
Process Create:
RuleName: Northstar lab
UtcTime: 2026-10-30 18:31:46.696
ProcessGuid: {fea28ca7-e292-6ae4-2308-000000002203}
Image: C:\Windows\System32\whoami.exe
OriginalFileName: whoami.exe
CommandLine: "C:\Windows\system32\whoami.exe"
User: NSLAB-PC\learner
LogonId: 0x1864F4
IntegrityLevel: High
Hashes: SHA256=23240EF9F8B0A9A324110B1C2331DE31DC1B0E08F5359CB707E51A939AF56CD3
ParentImage: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
ParentCommandLine: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File .\capture-module7.ps1
```

Compare it with 4688:

- **UtcTime** is in UTC; the event header showed 11:31:46 local time (UTC-07:00). Same moment, two clocks.
- **ProcessGuid** is a GUID (globally unique identifier, a 128-bit number written in hex) for this process. Windows reuses process IDs, but Sysmon's documentation says the GUID lets you correlate events even when IDs are reused.
- **Hashes** is the program file's hash, calculated with the SHA-256 algorithm. An attacker can name malware `whoami.exe`; they can't make it hash the same as Microsoft's.
- **OriginalFileName** comes from inside the file, so a renamed copy still shows its real name.
- **ParentCommandLine** shows exactly how the parent was started, here a script run with `-ExecutionPolicy Bypass`.
- **LogonId 0x1864F4** matches the Security events above, tying Sysmon's view to the same session.

When you're done, uninstall:

**Windows PowerShell**

```powershell
# Move into the Sysmon folder
Set-Location C:\NorthstarLab\Sysmon
# Uninstall Sysmon (-u); force removes it even if parts are already gone
.\Sysmon64.exe -u force
```

```text
Stopping Sysmon64.
Sysmon64 stopped.
Sysmon64 removed.
Stopping SysmonDrv.
SysmonDrv stopped.
SysmonDrv removed.
Removing service files...............................
Failed to delete C:\WINDOWS\Sysmon64.exe
```

The service and driver are gone, but the program file was left behind. Delete it yourself with `Remove-Item C:\Windows\Sysmon64.exe` (if Windows says it's in use, or that access to the path is denied, restart and try again), and confirm `Get-Service Sysmon64` finds nothing. Cleanup isn't finished until you've checked it.

### Check your understanding

7. A manager asks whether to turn on PowerShell script block logging. Explain what defenders gain and what new risk it brings.
8. Explain to a colleague how two fields in Sysmon Event ID 1 help unmask an imposter program that uses a real Windows program's name.
9. The lab's configuration said nothing about process termination. What happened, and what does that teach about testing a configuration?

## Common mistakes

**Trusting an empty log.** No 4688 events doesn't mean nothing ran; on this machine, process creation wasn't audited by default. Check `auditpol` before concluding anything from silence, and check your window: a normal, non-administrator window reports `No events were found that match the specified selection criteria.` for the Security log instead of an access error.

**Searching by the wrong name.** Event 7045 uses the service's display name, and 4732 identifies the member only by SID. Search by every name and SID you have, or filter by ID and time first and read the results.

**Reading an event's ID without its log.** Event IDs are only unique within a provider. Always record the log, provider and ID together in your notes.

**Changing audit settings without a way back.** Run `auditpol /backup` and note every registry value before you change it. The lab restored the audit policy from its backup and removed the two registry values it had added.

**Assuming an uninstall cleaned up.** Sysmon's own uninstall left `Sysmon64.exe` behind on the test machine. Verify that every change you made is really gone.

## Try it

This exercise takes about 60 minutes if you do every part. Parts 1 and 2 run in a normal PowerShell window. Part 3 needs an Administrator window but only reads. Part 4 needs no computer. Parts 5 and 6 change your system, so they're optional and for your own PC or a Windows VM only. On a work or school PC, do Parts 1, 2 and 4, and use the lesson's captured outputs in place of the rest.

**Part 1: list your logs and their limits**

Purpose: name the main logs and see how much history each one can hold.

Do: in a normal PowerShell window, run:

**Windows PowerShell**

```powershell
# Show maximum size, record count and full-log mode of three logs
Get-WinEvent -ListLog System, Application, "Microsoft-Windows-PowerShell/Operational" | Select-Object LogName, MaximumSizeInBytes, RecordCount, LogMode
```

```text
LogName                                  MaximumSizeInBytes RecordCount  LogMode
-------                                  ------------------ -----------  -------
System                                             20971520       37678 Circular
Application                                        20971520       27943 Circular
Microsoft-Windows-PowerShell/Operational           15728640       25388 Circular
```

Expected: three rows, one per log. Compare `MaximumSizeInBytes` and `LogMode` with the test machine's table in Logs, channels and providers (20971520 bytes for System and Application, 15728640 for the PowerShell log, all `Circular`). Write each size down in MB: divide by 1048576.

If it differs: a bigger size or a different `LogMode` usually means someone configured the PC on purpose, often an employer. That's a real finding, not a mistake. An error that names one log usually means a typo in its name or a missing pair of quotes.

**Part 2: find service installs with a filter**

Purpose: practice `-FilterHashtable`, `-MaxEvents` and reading one field of an event, on a log that a normal window can read.

Do: in the same normal window, run:

**Windows PowerShell**

```powershell
# Show the 5 newest service-installation events (7045) with time and service name (first data field)
Get-WinEvent -FilterHashtable @{LogName="System"; Id=7045} -MaxEvents 5 | Select-Object TimeCreated, @{n="Service";e={$_.Properties[0].Value}}
```

Every event carries its data fields in a list called `Properties`. `[0]` picks the first item (counting starts at 0) and `.Value` is its content. For 7045 the first field is the service name the event displays, so the calculated property `Service` shows just that, without printing account names. `-MaxEvents 5` keeps only the five newest matches.

Expected: up to five rows, newest first, each with a time and a service name. On the course's Windows 11 Pro 26H2 test VM, the System log held eleven 7045 events from the previous 30 days, because updates and drivers install services too. Most of what you see will be normal.

If it differs: `No events were found that match the specified selection criteria.` is a real answer here, because a normal window can read the System log: no service installs are left in it. If a name means nothing to you, look it up before you call it suspicious, and remember that a search for a service's short name can miss it.

**Part 3: check your audit policy and Security log**

Purpose: find out what your PC would record, and how far back it can look.

Do: open PowerShell with **Run as administrator**. These two commands only read:

**Windows PowerShell**

```powershell
# Show the Detailed Tracking audit settings (Process Creation is in here)
auditpol /get /category:"Detailed Tracking"
# Show the Security log's maximum size, record count and full-log mode
Get-WinEvent -ListLog Security | Select-Object LogName, MaximumSizeInBytes, RecordCount, LogMode
```

On a clean Windows 11 Pro 26H2 test VM (November 12, 2026), in an Administrator window:

```text
System audit policy

Category/Subcategory                      Setting
Detailed Tracking
  Process Termination                     No Auditing
  DPAPI Activity                          No Auditing
  RPC Events                              No Auditing
  Plug and Play Events                    No Auditing
  Token Right Adjusted Events             No Auditing
  Process Creation                        No Auditing

LogName  MaximumSizeInBytes RecordCount  LogMode
-------  ------------------ -----------  -------
Security           20971520       19565 Circular
```

(Trimmed: `auditpol` printed a blank line after each subcategory.)

Then count the logon types among your 50 most recent successful logons. This also only reads, but it's for an Administrator window on your own PC or a Windows VM only:

**Windows PowerShell**
```
# Count the logon types among the 50 newest successful logons
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624} -MaxEvents 50 | Group-Object { $_.Properties[8].Value } | Select-Object Name, Count
```

On the same VM:

```text
Name Count
---- -----
5       42
2        8
```

The part in braces, `{ $_.Properties[8].Value }`, is a script block that runs once for each event. `$_` is the event being handled, and the ninth data field of a 4624 is its logon type, so `Group-Object` piles the events up by logon type. `Name` is the logon type number and `Count` is how many of the 50 had it.

Expected: `Process Creation` shows `No Auditing` unless someone changed it. The Security log shows its size and `Circular`, as on the test machine, unless someone changed it. The logon-type table shows one or more rows whose numbers you can name from the logon-type table in this lesson. On the clean test VM, 42 of the 50 were type 5 (Service) and 8 were type 2 (Interactive). Type 2 alone doesn't prove that a person sat there: Windows' own accounts, such as `DWM-1`, get it too, so check the account name. On a PC that has been running for a while, all 50 can be type 5: the course's own PC showed a single row, `5 50`, on November 20, 2026.

If it differs: if `auditpol` prints an error instead of a table, or the Security log query finds no events, your window isn't elevated. On a managed work PC, the employer may already audit process creation and use a bigger log, which is normal, and you may not be allowed an Administrator window at all: answer from the lesson's outputs instead. If Windows is set to a language other than English, the category names are translated, so `auditpol /get /category:*` (all categories) is the way to find the Detailed Tracking lines. Windows 11 Home has `auditpol` and `Get-WinEvent` too, but no Local Group Policy Editor, which is one reason this lesson uses `auditpol` and the registry.

**Part 4: build the timeline (no computer needed)**

Purpose: turn separate events into one story, using logon IDs, accounts and time.

Do: using only the events shown in this lesson, write a table with one row per event: time in UTC, event ID, log, account, and one sentence of meaning. Include the events in "Worked example: the mystery account's story" (their times are UTC-07:00, so add 7 hours), the 4688, and the Sysmon Event ID 1 for `whoami`. The lesson doesn't show the 4688's time, so write "not shown" and place it by its logon ID. Then answer:

1. Which single field links the 4720, 4732, 4688 and 4726 events to one administrator session?
2. Which event in the timeline would you alert on first in a real environment, and why?
3. The successful 4624 is logon type 3. Write one sentence that would mislead a manager about it, then rewrite it accurately.

Expected: eight rows (ten if you give each 4625 its own row), running from 18:31:14 UTC to 18:32:34 UTC, with the Sysmon row at 18:31:46 UTC.

If it differs: if your times aren't in the 18:00 hour, recheck the conversion: UTC-07:00 means local time is 7 hours behind UTC, so you add 7. If you put an account name on the 7045 row, look again: LocalSystem is the account the service would run as, and the event doesn't say who installed it.

**Part 5: turn on process auditing and prove it works (optional)**

Purpose: practice the whole change, test and restore cycle with `auditpol`.

Do: on your own PC or a Windows VM only, in an Administrator window, make and confirm a restore point, then run the three commands under "Before you change anything" in Event logs and auditing (make the folder, back up the policy, turn on Process Creation). Then, in the same window, save the time and start a harmless test process:

**Windows PowerShell**

```powershell
# Remember the current time, so the search can start from here
$start = Get-Date
# Run a cmd.exe child process (/c: run this, then exit) that prints a marker you can search for
cmd /c "echo NorthstarLabMarker try-it test"
```

```text
NorthstarLabMarker try-it test
```

Count the new process-creation events for `cmd.exe`. This only reads, but it's for an Administrator window on your own PC or a Windows VM only:

**Windows PowerShell**
```
# Wait ten seconds: Windows writes the event a moment after the process starts
Start-Sleep -Seconds 10
# Count the cmd.exe processes started since $start
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4688; StartTime=$start} | Where-Object { $_.Properties[5].Value -like "*\cmd.exe" } | Measure-Object
```

On a clean Windows 11 Pro 26H2 test VM (November 12, 2026), in an Administrator window, after the three `auditpol` commands:

```text
Count    : 1
Average  :
Sum      :
Maximum  :
Minimum  :
Property :
```

The sixth data field of a 4688, `Properties[5]`, is the new process's full path. `-like` compares text with a pattern in which `*` matches anything, so this keeps only events for programs named `cmd.exe`. Finally, run the `auditpol /restore` command from the same section, then `auditpol /get /category:"Detailed Tracking"` again.

Expected: a `Count` of at least 1. After the restore, the Process Creation line reads exactly as it did in Part 3.

If it differs: Windows can write the event a few seconds late, so on a count of 0 run the last command once more. In one of the course's runs the count was 0 at first and 1 six seconds later. If it stays 0, either Process Creation isn't `Success` (run the `auditpol /get` command to check) or `$start` is empty because you used a different window; variables disappear when a window closes. If you don't have a PC or VM you're allowed to change, skip this part and read the lesson's 4688 instead.

**Part 6: test an include-only Sysmon configuration (optional)**

Purpose: prove a configuration records what it should and skips what it shouldn't.

Do: on your own PC or a Windows VM only, follow the Sysmon section: download, check that the signature is `Valid` and the signer is Microsoft, save the XML file and install it. Then run three test commands in the same Administrator window:

**Windows PowerShell**

```powershell
# Start a cmd.exe child that prints the marker (Sysmon logs it as process creation)
cmd /c "echo NorthstarLabMarker sysmon test"
# Start whoami.exe and hide its output (another process to find)
whoami | Out-Null
# Start a cmd.exe child without the marker (it should not match the search)
cmd /c "echo unrelated command"
```

```text
NorthstarLabMarker sysmon test
unrelated command
```

`| Out-Null` throws away what `whoami` prints, so your user name doesn't appear on screen; Sysmon still sees `whoami.exe` start. Now run the counting command from "Worked example: testing the configuration". It counts every event the Sysmon log holds, so on a machine that has run Sysmon before, older events are counted too: on the course's Windows 11 lab VM, which had run Sysmon in an earlier lab, it showed 2,117 Event ID 1s. In that case, count only this test's events with a start time, as in Part 5: run `$s6 = Get-Date` before the three test commands, then count with `Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-Sysmon/Operational"; StartTime=$s6} | Group-Object Id | Select-Object Name, Count`. On that VM it printed two Event ID 1s and four Event ID 5s; the Event ID 4 and 16 come from the install, before `$s6`. Then uninstall Sysmon and delete the leftover file as that section shows.

Expected: two Event ID 1s (the marker command and `whoami`) and none for the unrelated command, plus an Event ID 4, an Event ID 16 and some Event ID 5s, as in the lab. After the uninstall, `Get-Service Sysmon64` finds nothing.

If it differs: more than two Event ID 1s: something else matched a rule; `Sysmon64.exe -c` prints the rules Sysmon is really using. None: the install didn't finish or your XML differs from the lesson's, so read the install output again for `Configuration file validated.` If a third-party antivirus warns about or blocks Sysmon's driver, don't add an exclusion to get past it; use the lesson's captured outputs instead. If you'd rather use the built-in Sysmon, check `Get-Service sysmon*` first and never run both.

## Summary

- Windows sorts events into logs (channels) such as Security, System, Application and operational logs; read every event ID together with its log and provider.
- The Security log on the test machine was 20 MB and circular, so old evidence is overwritten unless you enlarge or forward it.
- The audit policy decides what reaches the Security log. Process creation wasn't audited by default on this Windows 11 Pro machine; `auditpol /backup` before any change, `/restore` after.
- 4624 and 4625 record logons with a logon type and, for failures, status codes; 4720, 4732 and 4726 tell an account's life story; 4688 records processes, with command lines only if enabled; 7045 records service installs.
- The logon ID ties events from one session together, across both the Security log and Sysmon.
- Clearing a log leaves 1102 (Security) or 104 (System), naming the account; only forwarded copies keep what was cleared.
- Script block logging (4104) records whole PowerShell scripts, which catches attackers and also captures secrets.
- Sysmon adds hashes, process GUIDs, original file names and parent command lines. Verify its signature, start with include rules, and test that it records what it should and skips what it shouldn't.

### Key terms

- **Event log:** A file in which Windows and applications store records of things that happened, each with a time, a source and an ID.
- **Channel:** Windows' name for one event log, such as Security or Microsoft-Windows-PowerShell/Operational.
- **Operational logs:** Logs named after a single Windows component, such as PowerShell or Sysmon.
- **Provider:** The component that wrote an event, such as Microsoft-Windows-Security-Auditing.
- **Event ID:** The number a provider uses for one kind of event; it's only unique within that provider.
- **Retention:** The rule for what happens to old records when a log is full; circular logs overwrite the oldest.
- **Audit policy:** The switches that decide which security actions Windows records in the Security log.
- **Advanced audit policy:** Windows' set of about 60 audit subcategories, each set to success, failure, both or none.
- **Logon type:** The number in a logon event that says how the logon happened, such as 2 (interactive) or 3 (network).
- **Script block:** A unit of PowerShell code, from one line to a whole script.
- **Script block logging:** A PowerShell feature that records the text of every script block it runs as event 4104.
- **Protected Event Logging:** A Windows feature that encrypts logged content such as script blocks so only a collector with the private key can read it.
- **Sysmon:** A free Microsoft Sysinternals tool that records detailed process, network and file activity in its own event log.
- **Sysmon configuration:** An XML file of rules that decides which events Sysmon records.

## Check your answers

1. **It's overwritten.** A circular log discards its oldest records when full, so on a busy machine three-week-old events are likely gone. Keep them by raising the log's maximum size or, better, forwarding events to a central collector.
2. **So you can put it back exactly.** The backup saves the whole policy, including settings you didn't mean to touch. `auditpol /restore` from that file returns the machine to its original state, as the lab's cleanup did.
3. **Because IDs are unique only within a provider.** Another provider can use the same number for something unrelated. "System log, Service Control Manager, 7045" is precise; "7045" alone isn't.
4. **Someone tried to log on over the network with a user name that doesn't exist.** One is a typo. Many in a row, with different names, suggest someone is guessing user names to find real accounts.
5. **Windows creates the account first and applies its settings afterward.** The 4720 captures the account at the instant of creation; `Get-LocalUser` a moment later showed it enabled with a password set. One action can produce several events, and the first isn't the final state.
6. **Because 7045 records the display name.** The test service's event says "Northstar lab test service", not `NSLabTestSvc`. Filter by ID and time first, then read the results, or search for every name you know.
7. **It records whole scripts, even ones later deleted.** That shows defenders exactly what an attacker ran. The risk is that it also records secrets, such as passwords inside scripts, so the log itself becomes sensitive; Protected Event Logging addresses that.
8. **Hashes and OriginalFileName** (ParentImage and ParentCommandLine also help). A renamed or fake program has a different hash from Microsoft's file, and OriginalFileName is read from inside the file, not from its name on disk.
9. **Sysmon recorded eight process-termination events anyway.** Silence in a configuration isn't the same as "off". Test a configuration by generating known events and counting what's recorded and what isn't; suppress unwanted types explicitly, as Sysmon's sample configuration does.

**Try it answers.**

- **Part 1.** Answers vary by PC. A good answer gives each log's size in MB (20971520 bytes is 20 MB; 15728640 is 15 MB) and its `LogMode`, and says that `Circular` means the oldest records are overwritten when the log is full.
- **Part 2.** Answers vary. A good answer names the newest service install and its time, and notes that the name shown is the display name, so a search for the short name could miss it. "No events were found" is also a valid answer.
- **Part 3.** Answers vary. A good answer quotes the real `Process Creation` line, the Security log's size and mode, and the most common logon type with its name from this lesson's table. The test machine showed `No Auditing`, 20971520 bytes and `Circular`.
- **Part 4, the table.** 18:31:14, 4720, Security, `learner`, created `nslab-user` (RID 1006). 18:31:14, 4732, Security, `learner`, added RID 1006 to Remote Desktop Users. 18:31:25 to 18:31:27, three 4625s, Security, `nslab-user`, network logons failed with a wrong password. 18:31:29, 4624, Security, `nslab-user`, network logon succeeded with NTLM V2. 18:31:29, 7045, System, no installer recorded, a service running `cmd.exe` as LocalSystem was installed. Time not shown, 4688, Security, `learner` (`0x1864F4`), elevated PowerShell started `cmd.exe` with the marker. 18:31:46, Sysmon Event ID 1, Microsoft-Windows-Sysmon/Operational, `learner`, `whoami.exe` ran. 18:32:34, 4726, Security, `learner`, deleted the account.

1. **The logon ID `0x1864F4`** (the Subject's logon session). It appears in 4720, 4732, 4688 and 4726, and in the Sysmon event as `LogonId`.
2. **The 7045.** A new service that runs `cmd.exe` as LocalSystem is a common persistence technique. The 4732 adding an account to Remote Desktop Users is a close second.
3. **Misleading:** "Someone logged on to the laptop as nslab-user at 11:31." **Accurate:** "At 11:31:29 (18:31:29 UTC), nslab-user's password was accepted in a network logon (type 3) from the machine's own address; nobody logged on at the keyboard." Any answer that says network, not interactive, and gives the time zone is good.

- **Part 5.** A `Count` of 1 or more proves Process Creation auditing recorded your test. After `auditpol /restore`, the Process Creation line matches Part 3; if your PC already had `Success` before, it stays `Success`.
- **Part 6.** Two Event ID 1s, for the marker command and `whoami`, and none for `cmd /c "echo unrelated command"`, so the include rules worked both ways. Event ID 5s appear even though the configuration never mentions process termination. After cleanup, `Get-Service Sysmon64` finds nothing and `C:\Windows\Sysmon64.exe` is gone.

## Sources and further reading

Sources and facts checked as of October 30, 2026, except where a line gives a later date. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Microsoft Learn, [4624(S): An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624): logon types, Elevated Token, NTLM package and key length, accessed October 30, 2026.
- Microsoft Learn, [4625(F): An account failed to log on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625): status and sub status codes, monitoring guidance, accessed October 30, 2026.
- Microsoft Learn, [4688(S): A new process has been created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688): command-line policy, token elevation types, mandatory labels, accessed October 30, 2026.
- Microsoft Learn, [4720(S): A user account was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720): UAC value and monitoring, accessed October 30, 2026.
- Microsoft Learn, [ADMX_AuditSettings Policy CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-auditsettings): "Include command line in process creation events", its registry key and the value ProcessCreationIncludeCmdLine_Enabled, and the warning that command lines can contain passwords, accessed November 12, 2026.
- Microsoft Learn, [1102(S): The audit log was cleared](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102): the Subject fields and the advice to investigate why it happened, accessed October 30 and December 2, 2026.
- Microsoft-Windows-Eventlog provider manifest, read on the course's Windows 11 Pro test PC (build 26300) with `Get-WinEvent -ListProvider Microsoft-Windows-Eventlog`, December 2, 2026: events 104 (System, "The %3 log file was cleared.", fields SubjectUserName, SubjectDomainName, Channel, BackupPath, ClientProcessId), 1100 and 1102 (Security). No current Microsoft Learn page covers event 104.
- MITRE ATT&CK, [Clear Windows Event Logs (T1685.005)](https://attack.mitre.org/techniques/T1685/005/) (`wevtutil cl`, PowerShell, Event Viewer; mitigations including remote log storage), accessed December 2, 2026.
- Microsoft Learn, [4697(S): A service was installed in the system](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697): generated by the Audit Security System Extension subcategory, accessed November 12, 2026.
- Microsoft Learn, [auditpol backup](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-backup), accessed October 30, 2026.
- Microsoft Support, [PowerShell 5.1: Invoke-WebRequest: Preventing script execution from web content](https://support.microsoft.com/help/5074596): the confirmation prompt added with the December 9, 2025 updates, which cancels on Enter, and -UseBasicParsing, accessed November 12, 2026.
- Microsoft Learn, [about_Logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1) (Windows PowerShell 5.1): script block logging, event 4104 in Microsoft-Windows-PowerShell/Operational, the EnableScriptBlockLogging policy key and Protected Event Logging, accessed November 12, 2026. The about_Logging_Windows page covers PowerShell 7, which uses a different log and key.
- Microsoft PowerShell Team blog, [PowerShell (heart symbol) the Blue Team](https://devblogs.microsoft.com/powershell/powershell-the-blue-team/), June 9, 2015: automatic logging of suspicious script blocks, accessed November 12, 2026.
- Microsoft Sysinternals, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (read at v15.22 on November 12, 2026; v15.31 followed on December 15, 2026, so your output shows a newer number): event IDs, ProcessGuid, configuration and schema version, command-line options, supported versions (client: Windows 11 and higher).
- Microsoft Learn, [4634(S): An account was logged off](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4634): the sample event shows the account `DWM-1`, domain `Window Manager`, with logon type 2.
- Microsoft Learn, [Enable and configure Sysmon in Windows](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon): built-in Sysmon is disabled by default, the enable and install commands, no coexistence with standalone Sysmon (page updated February 24, 2026), accessed November 9, 2026.
- Microsoft Support, [February 24, 2026-KB5077241 (OS Builds 26200.7922 and 26100.7922) Preview](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/02/february-24-2026-kb5077241-os-builds-26200-7922-and-26100-7922-preview): built-in Sysmon for Windows 11 24H2 and 25H2, off by default, the Settings and DISM routes, accessed November 12, 2026.
- Microsoft Learn, [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information): version 26H2 is OS build 26300, available September 29, 2026, accessed November 12, 2026.
- Further reading: MITRE ATT&CK, [Create or Modify System Process: Windows Service (T1543.003)](https://attack.mitre.org/techniques/T1543/003/).

---

Previous: [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4)

[Module 7 overview](00_Module_overview.md)

Next: [Endpoint protection and application control](07-06_endpoint-protection.md) (Lesson 7.6)
