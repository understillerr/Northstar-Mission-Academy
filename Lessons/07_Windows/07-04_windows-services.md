# Lesson 7.4: Processes, services and persistence points

Module 7: Windows · about 145 minutes · status: reviewed · facts checked 2026-11-14

## Why this matters

A visiting scientist opens a file attached to a convincing email. Soon afterward, their Northstar laptop begins behaving oddly. A suspicious program may have ended, but the symptoms return after every reboot. To investigate, a responder must learn what started the program, what normally starts with Windows, and which background components are configured to run again. Deleting an unfamiliar file at random is not a reliable investigation.

A **process** is a running instance of a program. A service carries out background work, as it does on Linux. A **scheduled task** can execute an action when a time or condition is met. Registry autostart entries and Windows Management Instrumentation subscriptions are other places where recurring execution can be configured. Legitimate software uses all of them. So can unwanted software seeking **persistence**, meaning continued execution or access across restarts or other interruptions.

This lesson teaches the defender's view: identify what is normal, inventory the current configuration, correlate findings, and distinguish an interesting clue from proof of compromise. You will inspect only your own Windows computer or a lab machine you are authorized to use. The practical exercise is read-only. Do not delete services, change startup settings, or remove a task simply because its name is unfamiliar.

## Before you start

Recall from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3) that each process has an identifier (PID), consumes resources, and may have a parent process. On Linux, [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4) showed services as background programs managed by systemd; Windows has its own service manager. A service account, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), is the identity a service runs as. Familiarity with [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1) and [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2) is helpful but not required.

## What you'll be able to do

- Read process and parent-PID information and recognize important Windows startup relationships.
- Inventory Windows services and interpret service accounts, executable paths, states, and start types.
- List scheduled tasks and inspect common Windows logon autostart registry locations.
- Check for permanent Windows Management Instrumentation event subscriptions and describe how to investigate an unexpected entry.

## Processes and parent-child relationships

### The problem

The investigator sees a process named `svchost.exe` and another process with an unfamiliar name. Which is more suspicious? The name alone doesn't tell you. `svchost.exe` normally hosts Windows services, but you also need the path, parent, command line, account and surrounding activity. A process tree gives you context that a flat list of names can't.

### Follow the ancestry, not just the filename

A **parent process** is the process recorded as creating another process, its **child process**. Windows tracks a process ID and a parent-process ID, although the parent may exit or its PID may be reused. This means a snapshot gives valuable clues but is not a complete historical record.

During a typical Windows startup, the System process (PID 4) starts `smss.exe`, the Session Manager. For session 0, where services run, a temporary copy of `smss.exe` starts `csrss.exe` and `wininit.exe` and then exits; `wininit.exe` then starts `services.exe` and `lsass.exe`. For the session a person signs in to, another temporary copy starts a second `csrss.exe` and `winlogon.exe`; after sign-in, `winlogon.exe` starts `userinit.exe`, which starts `explorer.exe`, the desktop, and then exits. `services.exe` is the Service Control Manager process; many service-host processes named `svchost.exe` are its children. The real tree varies with the Windows version, the services that are set up, and time. Don't assume every legitimate Windows process always has the same parent, or that a matching name proves a process is genuine.

Read the process **executable path** to see which file is running and review the **command line** when available. Compare the image's location with expected Windows directories, and investigate unexpected parent-child relationships using logs, digital signatures, and known-good baselines. A process named like a Windows component but running from someone's Downloads folder is worth a closer look. A normal path doesn't prove it's safe, either.

A process tree is a point-in-time view. If a suspected parent has exited, a snapshot may fail to explain the original launch. Event logs or endpoint telemetry can help reconstruct activity, but the availability of those sources depends on the machine's configuration.

### Reading the CIM queries in this lesson

Most commands in this lesson use `Get-CimInstance`. It asks Windows Management Instrumentation, Windows' built-in management database, for objects of one class; the Registry and WMI section below explains WMI properly. CIM, short for Common Information Model, is the standard that WMI's classes follow, which is where the cmdlet's name comes from. `Win32_Process` is the class for running processes and `Win32_Service` is the class for services. You can name the class with `-ClassName Win32_Process` or just put it first, as the examples do.

`-Filter` hands WMI a condition written in WQL, WMI's small query language, which looks like the WHERE part of an SQL query. Put the whole condition in double quotes and each text value in single quotes: `-Filter "Name='lsass.exe'"`. `OR` and `AND` join conditions, and `LIKE` with `%` as a wildcard matches part of a value, as in `-Filter "Name LIKE 'svc%'"`. With `-Filter`, WMI sends back only the matching objects. `Where-Object`, which the Services section uses, filters in PowerShell after every object has arrived: slower, but it understands any PowerShell test.

The rest comes from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1). `Select-Object` keeps the properties you name, `Group-Object` counts objects that share a property value, and `Format-List` prints one property per line. In the parent walk below, `$PID` is a built-in variable that holds the PID of the current PowerShell window. Inside double quotes, `$( )` runs an expression and inserts its result, which is how the parent's PID gets into the next filter. `-f` is the format operator: `{0,-28}` means "the first value, padded to 28 characters". `-ErrorAction SilentlyContinue` tells a command not to print an error when it finds nothing, which happens when a parent has exited.

Older guides use `Get-WmiObject` or the `wmic` command for the same queries. `Get-WmiObject` still works in Windows PowerShell 5.1 but was removed from PowerShell 7. Since August 2026, Microsoft has removed WMIC from Windows 11 version 24H2 and later, and points to `Get-CimInstance` instead, so use the CIM commands.

### Worked example: reading the captured process tree

All output in this lesson comes from a Windows 11 Pro test machine, captured in October and November 2026. The computer and user names were replaced (`NSLAB-PC`, `learner`), and third-party software on that machine is left out where noted.

**Windows PowerShell**

```powershell
# Ask WMI for four core system processes and show each one's ID and its parent's ID
Get-CimInstance Win32_Process -Filter "Name='lsass.exe' OR Name='services.exe' OR Name='wininit.exe' OR Name='smss.exe'" | Select-Object Name, ProcessId, ParentProcessId
```

```text
Name         ProcessId ParentProcessId
----         --------- ---------------
smss.exe           964               4
wininit.exe       1420            1320
services.exe      1536            1420
lsass.exe         1604            1420
```

Read it from the bottom up. `services.exe` (PID 1536) and `lsass.exe` (PID 1604) both have parent 1420, which is `wininit.exe`. That matches the expected chain. `smss.exe` has parent 4, which is the System process on Windows. `wininit.exe` has parent 1320, and no process with PID 1320 appears in this list. That's normal: during boot, a temporary copy of the Session Manager starts `wininit.exe` and then exits, so the parent PID points at a process that no longer exists. This is the snapshot limit from earlier, seen on a real machine.

Next, check who started all the service hosts:

**Windows PowerShell**

```powershell
# Group all svchost.exe processes by parent ID and count each group (they should share one parent)
Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" | Group-Object ParentProcessId | Select-Object Count, Name
```

```text
Count Name
----- ----
   90 1536
```

All 90 `svchost.exe` processes have the same parent, 1536, which is `services.exe`. The count is high because, since Windows 10 version 1703, PCs with more than 3.5 GB of RAM run most services in an `svchost.exe` of their own instead of grouping several into one; a VM with 3.5 GB or less shows far fewer. The parent matters, not the count. One group is the healthy result. A `svchost.exe` with any other parent would deserve a closer look, because that name is a common disguise.

Finally, the tree for the PowerShell window itself, walked upward one parent at a time. The loop asks CIM for this window's process (`$PID`), prints it, then asks for its parent, up to ten steps:

**Windows PowerShell**

```powershell
# Start from this PowerShell's own process ($PID is its process ID)
$p = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
# A counter so the loop stops after 10 steps at most
$guard = 0
# Repeat while there is a process to print and fewer than 10 steps have run
while ($p -and $guard -lt 10) {
    # Print the process name, its ID and its parent's ID in columns
    '{0,-28} PID {1,-7} parent {2}' -f $p.Name, $p.ProcessId, $p.ParentProcessId
    # Move up to the parent process (silently nothing if the parent has already exited)
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)" -ErrorAction SilentlyContinue
    # Add one to the step counter
    $guard++
}
```

```text
powershell.exe               PID 17732   parent 8676
powershell.exe               PID 8676    parent 15196
explorer.exe                 PID 15196   parent 15124
```

The capture ran in a PowerShell that was started from another PowerShell, which was started from `explorer.exe`, the desktop shell. That's what you'd expect when a person opens PowerShell from the Start menu. The loop stops at `explorer.exe` because no process with its parent PID, 15124, exists any more: normally that parent was `userinit.exe`, which exits once the desktop has started. The same view would also expose an odd chain, such as a document editor starting PowerShell, which is worth investigating rather than deleting.

### Check your understanding

1. A new analyst wants to call a process malicious because its parent looks unfamiliar. Explain why that's a lead, not proof, and what to check.
2. A process snapshot lists an unknown parent PID. Name two reasons why its actual parent may be hard to identify from that snapshot.

## Services and scheduled tasks

### The problem

A responder finds a process that runs under a highly privileged account and returns after a restart. That could be an important system component, a legitimate maintenance application, or a harmful change. The investigator must ask how the process is configured to start, who runs it, and whether its configuration matches the host's purpose.

### Inventory what Windows is configured to launch

A **Windows service** is a managed background component. Its configuration typically includes a service name, executable or hosting details, start behavior, account and status. A **start type** can be automatic, manual, or disabled; some automatic services use delayed start, and trigger-start behavior can further affect when they run. A running state is different from the start type. One tells you the current condition; the other describes configured startup behavior.

The service account is the identity under which a service executes. `LocalSystem` has extensive local privileges. `LocalService` has a more limited local identity, while `NetworkService` has a limited local identity and typically presents the computer's credentials to remote servers. In WMI output the last two appear as `NT AUTHORITY\LocalService` and `NT AUTHORITY\NetworkService`. A name of the form `NT SERVICE\<service name>` is a virtual account: a local identity that Windows creates and manages for that one service, with no password for anyone to manage, and it uses the computer's credentials on a network. The risk of a service depends partly on the identity, the executable, the path permissions, and what the service actually does. An external path is not automatically malicious; legitimate applications also install outside `C:\Windows`.

Two read-only permission checks belong in a service review: `sc.exe sdshow <ServiceName>` shows, in SDDL, who may reconfigure the service, and `icacls` on its program's folder shows who can replace the file. Ordinary users holding either right is a finding (MITRE T1574.011 and T1574.010); record it and leave changes to the system's owner.

A **Service Control Manager** query lets the investigator inspect the service's configured binary path and startup values. For example, `sc.exe qc <ServiceName>` reports configuration rather than just current status. In Windows PowerShell, `sc` on its own is an alias for `Set-Content`, so always type `sc.exe`. Typing `sc qc EventLog` queries nothing: it writes the word EventLog into a new file named `qc` in the current folder.

A **scheduled task** has one or more triggers and actions. A trigger may be a schedule or a system event; an action specifies what runs. Legitimate Windows maintenance often uses tasks. Inventory both the task's name and its action, rather than classifying by a familiar display name alone. During an investigation, run the inventory as administrator, since a normal window may not list every task. On the course's Windows 11 test VM (November 14, 2026), `(Get-ScheduledTask).Count` returned 185 in a normal window and 250 in an Administrator window. A task can also be hidden from `Get-ScheduledTask` while its entry under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree` and its file in `C:\Windows\System32\Tasks` remain, so compare those lists. MITRE ATT&CK, a public catalog of attacker techniques that Module 12 covers, files creating or changing a Windows service to run unwanted code under [T1543.003, Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/), a persistence and privilege-escalation technique, and abuse of the Task Scheduler under [T1053.005, Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/).

A **service executable path** that contains spaces but lacks the necessary quotation marks can create an **unquoted service path** concern in certain configurations. The path alone is not proof of exploitability. Here is why the quotes matter. When a command line isn't quoted, Windows can't tell where the program name ends, so it tries each space in turn. For the unquoted string `c:\program files\sub dir\program name`, Windows tries `c:\program.exe`, then `c:\program files\sub.exe`, then `c:\program files\sub dir\program.exe`, and only then `c:\program files\sub dir\program name.exe`. If an attacker can put a file at one of the earlier spots, such as `C:\program.exe`, that file runs instead, under the service's account. Quotes around the program path, as in `"C:\Program Files\Sub Dir\program name.exe"`, remove the guessing. So the real question is who can write to those earlier folders, which you check with the permissions from [Windows permissions](07-03_windows-permissions.md) (Lesson 7.3). MITRE describes this as [T1574.009](https://attack.mitre.org/techniques/T1574/009/). Defenders should document and escalate confirmed configuration weaknesses rather than test them on production hosts without approval.

The picture shows where a service's settings live and how the Service Control Manager uses them, with the event log service from the worked example below.

![Where a service's settings live and how they are used. The service's registry key, HKLM SYSTEM CurrentControlSet Services EventLog, holds ImagePath, the program to run, here svchost.exe with arguments; Start, the start type, here 2 for automatic; and ObjectName, the account, here NT AUTHORITY LocalService. The Service Control Manager, services.exe, reads that configuration and, for an automatic service, starts it at boot as a child process running under that account. The start type is configuration; the state, such as Running, is the current condition. Get-Service shows state and start type, Get-CimInstance Win32_Service adds the account and path, and sc.exe qc reads the same configuration from the Service Control Manager.](assets/07-04-service-config.svg)

### Worked example: inspecting a service and a task

Start with three services: the event log, Microsoft Defender, and the course's test service.

**Windows PowerShell**

```powershell
# Show status and start type of the lab service and two built-in services
Get-Service -Name NSLabTestSvc, EventLog, WinDefend | Select-Object Name, Status, StartType
```

```text
Name          Status StartType
----          ------ ---------
EventLog     Running Automatic
NSLabTestSvc Stopped    Manual
WinDefend    Running Automatic
```

`Get-Service` shows state and start type, but not the account or path. For those, ask WMI:

**Windows PowerShell**

```powershell
# Show start mode, the account it runs as (StartName) and the program path for three services
Get-CimInstance Win32_Service -Filter "Name='NSLabTestSvc' OR Name='EventLog' OR Name='Spooler'" | Select-Object Name, StartMode, StartName, PathName
```

```text
Name      : EventLog
StartMode : Auto
StartName : NT AUTHORITY\LocalService
PathName  : C:\WINDOWS\System32\svchost.exe -k LocalServiceNetworkRestricted -p

Name      : Spooler
StartMode : Auto
StartName : LocalSystem
PathName  : C:\WINDOWS\System32\spoolsv.exe

Name      : NSLabTestSvc
StartMode : Manual
StartName : LocalSystem
PathName  : C:\Windows\System32\cmd.exe /c exit 0
```

The event log runs inside a shared `svchost.exe` as the limited LocalService account. The print spooler runs its own program as LocalSystem. The test service would also run as LocalSystem, the most powerful local identity, and its "program" is `cmd.exe` running a single command. A real service whose path is a command shell is a strong lead in an investigation.

On the test machine, the course's capture script created `NSLabTestSvc` with `sc.exe create NSLabTestSvc binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand DisplayName= "Northstar lab test service"`. The service never ran. Creating a service changes the machine, so it isn't part of this lesson's exercise. The configuration query is read-only:

**Windows PowerShell**

```powershell
# Query the service's configuration (qc) from the Service Control Manager
sc.exe qc NSLabTestSvc
```

```text
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: NSLabTestSvc
        TYPE               : 10  WIN32_OWN_PROCESS
        START_TYPE         : 3   DEMAND_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : C:\Windows\System32\cmd.exe /c exit 0
        LOAD_ORDER_GROUP   :
        TAG                : 0
        DISPLAY_NAME       : Northstar lab test service
        DEPENDENCIES       :
        SERVICE_START_NAME : LocalSystem
```

`DEMAND_START` is the Service Control Manager's name for a manual start type. [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5) shows the Event ID 7045 that Windows recorded when this service was installed. Anyone who reproduces it on their own PC or a Windows VM must remove it straight afterward:

**Windows PowerShell** (administrator only, cleanup)

```powershell
# Remove the lab service from the Service Control Manager
sc.exe delete NSLabTestSvc
```

To see which accounts services use across the whole machine, group them:

**Windows PowerShell**

```powershell
# Count services per account they run as, biggest group first
Get-CimInstance Win32_Service | Group-Object StartName | Sort-Object Count -Descending | Select-Object Count, Name
```

```text
Count Name
----- ----
  227 LocalSystem
   70 NT AUTHORITY\LocalService
   24
   23 NT AUTHORITY\NetworkService
    1 NT SERVICE\McmSvc
```

Most services on this machine are configured to run as LocalSystem. Another 24 report no account at all in this view; if one of them matters to an investigation, query it individually with `sc.exe qc`. The single `NT SERVICE\McmSvc` line is one service running as its own virtual account. LocalSystem services outside `C:\Windows` are the ones worth knowing by name.

The check for unquoted service paths lists services outside `C:\Windows` whose path contains a space and doesn't start with a quote:

**Windows PowerShell**

```powershell
# Find services whose path has no opening quote, contains a space and is not under C:\Windows (the unquoted path pattern)
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -match ' ' -and $_.PathName -notmatch '^(?i)C:\\Windows\\' } | Select-Object Name, StartMode, PathName
```

Reading the filter: `Where-Object { ... }` keeps only the objects for which the script block in braces is true, and `$_` stands for the service being tested. `-and` means every test must pass. The first test, `$_.PathName`, skips services with no path. `-match` and `-notmatch` test text against a regular expression, a small pattern language: `^"` means "starts with a double quote", `' '` means "contains a space", and `^(?i)C:\\Windows\\` means "starts with C:\Windows\", with each backslash doubled and `(?i)` ignoring upper and lower case.

On the test machine it returned three third-party services, which aren't shown here. A space in the arguments also matches (for example `D:\tool\svc.exe -k one`); only a space inside the unquoted program path matters, so check each hit by eye. Each one is a finding to record and check for writable folders, not proof of a problem.

Now the scheduled tasks:

**Windows PowerShell**

```powershell
# Count scheduled tasks per state (Ready, Disabled, ...)
Get-ScheduledTask | Group-Object State | Select-Object Name, Count
# Show what the ScheduledDefrag task runs (program and arguments)
(Get-ScheduledTask -TaskName ScheduledDefrag).Actions | Format-List Execute, Arguments
# Show which account the task runs as and at what run level
(Get-ScheduledTask -TaskName ScheduledDefrag).Principal | Format-List UserId, RunLevel
```

```text
Name     Count
----     -----
Ready      237
Running      3
Disabled    46

Execute   : %windir%\system32\defrag.exe
Arguments : -c -h -o -$

UserId   : SYSTEM
RunLevel : Highest
```

The machine has 286 scheduled tasks, most of them Windows maintenance. `ScheduledDefrag` runs `defrag.exe` from the Windows folder as SYSTEM at the highest run level. Its name, action and account all agree, which is what a legitimate task looks like. The same three fields are where a disguised task would give itself away.

### Check your understanding

3. A colleague assumes a service set to Automatic must be running right now. Explain the difference between its state and its start type.
4. A responder skips a scheduled task because its name looks like a Windows updater. Explain why they should read its action and trigger instead.

## Registry and WMI

### The problem

A laptop's processes and services look ordinary, but a program appears every time the user signs in. It might be configured through a registry logon entry rather than as a service. A different laptop may use an event-based management subscription. The responder needs an inventory of several mechanisms, not a single startup checklist.

### Look at common autostart configuration, then verify

The **Windows Registry** stores system and user configuration in organized keys and values. `HKEY_LOCAL_MACHINE` (`HKLM`) typically represents machine-wide configuration, while `HKEY_CURRENT_USER` (`HKCU`) represents the current user's settings. The `Run` keys are common locations for applications to launch at sign-in, not at boot: an entry under `HKLM` runs for every user who signs in, and one under `HKCU` runs only for that user. The `RunOnce` keys next to them run each value once, and Windows deletes the value before running it. The machine-wide `HKLM` RunOnce key runs only when a member of the Administrators group signs in, so a standard user's sign-in won't trigger it. On 64-bit Windows, a 32-bit program that writes to `HKLM\SOFTWARE` is redirected to `HKLM\SOFTWARE\WOW6432Node`, so also check `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`. The Startup folders do the same job with shortcuts instead of registry values: one per user under `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`, and one for all users under `%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp`. These are still not the only autostart mechanisms; Sysinternals Autoruns (`autorunsc` on the command line) checks far more of them at once and can verify signatures (`-s`).

A **Run key** entry can identify the executable command configured for a user's logon. Review the value name, data, expected publisher and path. Compare it against the device's approved software inventory. MITRE documents this class of startup behavior as [T1547.001](https://attack.mitre.org/techniques/T1547/001/). Services also have configuration under `HKLM\SYSTEM\CurrentControlSet\Services`, one subkey per service. Read it too: a service can be written there directly, or hidden from normal enumeration by its permissions, and the key still shows it. Inspect it; don't edit it during an investigation.

**Windows Management Instrumentation (WMI)** offers standardized system-management information. PowerShell's CIM commands provide a convenient way to query much of that information. A **permanent WMI event subscription** can consist of an event filter describing a condition, a consumer specifying an action, and a binding connecting them. Organizations may use these for administration. Attackers can misuse them to trigger unwanted execution. MITRE documents this behavior as [T1546.003](https://attack.mitre.org/techniques/T1546/003/). An empty result is a finding about the queried location at that moment, not proof that a machine has no persistence mechanisms.

The defensive workflow is consistent across these places: enumerate, establish expected behavior, compare publisher and paths, correlate timestamps with reported symptoms, and escalate unexplained changes. Do not delete registry values or WMI subscriptions during an initial evidence collection.

A snapshot shows what is configured now, not when it changed. The System log records Event ID 7045 when a service is installed ([Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5) covers it). The Security log records 4697 for a new service, 4698 for a new task and 4657 for a changed Run key value only when the matching audit settings are on, so check before you count on them: run `auditpol /get /category:*` as administrator. The WMI-Activity/Operational log records event 5861 when a filter is bound to a consumer, the step that completes a permanent subscription; Windows' own description of the event names the namespace, the filter and the consumer, and you can read it with `(Get-WinEvent -ListProvider Microsoft-Windows-WMI-Activity).Events | Where-Object Id -eq 5861`. A missing log entry doesn't clear a finding.

### Worked example: checking the autostart locations

**Windows PowerShell**

```powershell
# Show the machine-wide Run key: programs started at every user's sign-in
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
# Show your own Run key: programs started at your sign-in
Get-ItemProperty HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
```

```text
SecurityHealth          : C:\WINDOWS\system32\SecurityHealthSystray.exe

OneDrive                                                 : "C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background
Teams                                                    : "C:\Users\learner\AppData\Local\Microsoft\WindowsApps\MSTeams_8wekyb3d8bbwe\ms-teams.exe" msteams:system-initiated
MicrosoftEdgeAutoLaunch_C2560D5A7B6C36EC1BC6467CFFF49671 : "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start
```

(Trimmed to Microsoft entries. The machine-wide key held 8 values and the user's key held 12; the third-party ones are left out.)

On your own PC, `Get-ItemProperty` also prints five lines whose names start with `PS`, such as `PSPath` and `PSChildName`. PowerShell adds those to say where the values came from; they aren't Run entries. Each real entry is a value name on the left and the command it runs on the right, so read the right-hand side: that's what starts. The long hexadecimal tail on `MicrosoftEdgeAutoLaunch_...` only makes the value name unique. Random-looking names turn up in legitimate software and in malware alike, so judge an entry by the program and path it runs, not by its name.

The machine-wide `HKLM` key starts the Windows Security tray icon for every user. The user's `HKCU` key starts OneDrive, Teams and Edge for this user only. Teams' path points into the user's own profile, at `AppData\Local\Microsoft\WindowsApps`, the folder where Windows keeps launch aliases for apps installed as packages from the Microsoft Store; the app itself is installed elsewhere. Some legitimate apps also install entirely inside the profile, so a user-profile path alone isn't suspicious. On a real machine, every remaining entry should map to software someone installed on purpose.

The registry also holds each service's configuration. Here is the test service's key:

**Windows PowerShell**

```powershell
# Read the lab service's registry entry: display name, program path, start value, type and account
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\NSLabTestSvc | Select-Object DisplayName, ImagePath, Start, Type, ObjectName
```

```text
DisplayName : Northstar lab test service
ImagePath   : C:\Windows\System32\cmd.exe /c exit 0
Start       : 3
Type        : 16
ObjectName  : LocalSystem
```

These are the raw values behind `sc.exe qc`: `Start` 3 is a manual start and `Type` 16 is a service running in its own process; `sc.exe qc` printed the same value in hexadecimal, 10.

For a service hosted in `svchost.exe`, such as EventLog, `ImagePath` names only the host. The code that runs is the DLL in the `ServiceDll` value, usually in the service's `Parameters` subkey: `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Parameters | Select-Object ServiceDll`. A `ServiceDll` outside `C:\Windows\System32`, or an unsigned one, deserves the same scrutiny as an odd `ImagePath`.

Last, the WMI subscriptions. This loop counts each of the three object types and shows their names. `-Namespace root\subscription` points the query at the part of WMI where permanent subscriptions live. `foreach` runs the commands in braces once for each class name in the list, with `$c` holding the current one, and `@( )` makes the result a list so `.Count` works even when one object or none comes back:

**Windows PowerShell**

```powershell
# For each of the three WMI subscription classes, print how many exist, then list their name, query and command line
foreach ($c in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') { "$c count: " + (@(Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue)).Count; Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue | Select-Object Name, Query, CommandLineTemplate | Format-List }
```

```text
__EventFilter count: 1

Name                : SCM Event Log Filter
Query               : select * from MSFT_SCMEventLogEvent
CommandLineTemplate :

__EventConsumer count: 1

Name                : SCM Event Log Consumer
Query               :
CommandLineTemplate :

__FilterToConsumerBinding count: 1

Name                :
Query               :
CommandLineTemplate :
```

The machine isn't empty: it has one filter, one consumer and one binding. Read them as a set. The filter watches Service Control Manager events, the consumer is named for writing those to the event log, and its `CommandLineTemplate` is blank, so it runs no program. Incident response tools such as Velociraptor list "SCM Event Log Consumer" as known good. A defender's baseline should therefore expect this entry and look hard at anything else, especially a consumer with a command line or script.

Two things this view doesn't show. The binding's three lines are blank because a binding has no `Name`, `Query` or `CommandLineTemplate`; it holds two links instead, `Filter` and `Consumer`, which Try it part 8 reads. And `CommandLineTemplate` only applies to a `CommandLineEventConsumer`, which runs a program. An `ActiveScriptEventConsumer` keeps its script in `ScriptText` or `ScriptFileName`, so it would show a blank `CommandLineTemplate` and still run code. A name can be copied, so check each consumer's type as well.

### Check your understanding

5. Explain to a new responder what the HKCU and HKLM Run keys each cover and why you check both.
6. Why do investigators need to connect a WMI filter, consumer and binding rather than treating one object as proof of persistent execution?

## Common mistakes

**Treating every autostart entry as malicious.** Services, tasks and Run keys are normal components of Windows. Compare against the computer's purpose and an approved baseline before drawing a conclusion.

**Trusting names without context.** A familiar name can be copied. Paths, publishers, service accounts, actions and parent relationships make the evidence more meaningful.

**Changing the machine before recording evidence.** Deleting a suspicious entry can destroy useful context and interrupt legitimate applications. Start with a read-only inventory and document exactly what you observed.

## Try it

Allow about 85 minutes, on your own Windows PC or an authorized Windows VM. Use the read-only commands from the worked examples. Do not use them on an employer's or school's machine without written approval. These commands can expose personal paths and third-party product details. Keep your results private, and redact usernames, network names and third-party identifiers before submitting anything.

Work through the parts in order and write down what you see. Every part uses a normal (not Administrator) Windows PowerShell window and changes nothing. If a query fails or lacks access, write **not available** and the reason. Don't change anything to make a result look cleaner. If you have no Windows PC or VM, answer each part from the lesson's captured outputs instead.

One note before you start: `NSLabTestSvc` exists only on the course's test machine. On your PC, the worked examples' commands that name it print an error or skip it. That's expected; the parts below use services every Windows 11 PC has.

**Part 1: Who starts the service hosts?**

Purpose: read parent PIDs and confirm the normal `services.exe` to `svchost.exe` link.

Do: group the service hosts by parent, then look up the PID of `services.exe`.

**Windows PowerShell**

```powershell
# Count svchost.exe processes per parent ID
Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" | Group-Object ParentProcessId | Select-Object Count, Name
# Show the process ID of services.exe (it should match that parent ID)
Get-CimInstance Win32_Process -Filter "Name='services.exe'" | Select-Object Name, ProcessId
```

```text
Count Name
----- ----
   93 1628

Name         ProcessId
----         ---------
services.exe      1628
```

Expected: one group, and its `Name` (the parent PID) equals the `ProcessId` of `services.exe`.

If it differs: a VM with 3.5 GB of RAM or less shows far fewer `svchost.exe` processes, which is normal. If you see a second group, write down its parent PID and look it up with `Get-CimInstance Win32_Process -Filter "ProcessId=1234" | Select-Object Name, ExecutablePath`, putting your number in place of 1234. Record the result; don't stop the process.

**Part 2: Walk your own window's ancestry.**

Purpose: see a live parent chain and the snapshot limit.

Do: paste the parent-walk loop from "Worked example: reading the captured process tree" into your window and press Enter.

Expected: two or three lines ending at `explorer.exe` if you opened PowerShell from the Start menu. The last line's parent PID belongs to a process that has already exited, so the loop stops.

If it differs: if you started PowerShell from Windows Terminal, a shortcut or another program, that program appears in the chain; record it. On a managed work PC, management software may appear too. A chain that runs through a document editor or a browser is worth noting for follow-up, not deleting.

**Part 3: Who do your services run as?**

Purpose: inventory service accounts and read one service's state, start mode, account and path.

Do:

**Windows PowerShell**

```powershell
# Count services per account they run as, biggest group first
Get-CimInstance Win32_Service | Group-Object StartName | Sort-Object Count -Descending | Select-Object Count, Name
# Show state, start mode, account and path for EventLog and Spooler as a list
Get-CimInstance Win32_Service -Filter "Name='EventLog' OR Name='Spooler'" | Select-Object Name, State, StartMode, StartName, PathName | Format-List
```

```text
Count Name
----- ----
  223 LocalSystem
   70 NT AUTHORITY\LocalService
   29
   23 NT AUTHORITY\NetworkService

Name      : EventLog
State     : Running
StartMode : Auto
StartName : NT AUTHORITY\LocalService
PathName  : C:\WINDOWS\System32\svchost.exe -k LocalServiceNetworkRestricted -p

Name      : Spooler
State     : Running
StartMode : Auto
StartName : LocalSystem
PathName  : C:\WINDOWS\System32\spoolsv.exe
```

Expected: LocalSystem is the largest group, followed by `NT AUTHORITY\LocalService` and `NT AUTHORITY\NetworkService`. A blank group and a few `NT SERVICE\...` virtual accounts are normal. EventLog shows `Running`, `Auto` and `NT AUTHORITY\LocalService`.

If it differs: Windows Home has fewer services than Pro. Third-party antivirus, VPN and printer software add services of their own, often as LocalSystem; record their names. Some organizations disable the print spooler, so `Spooler` may show `Disabled` or be missing on a managed PC.

**Part 4: Compare the Service Control Manager's view.**

Purpose: read a service's configuration with `sc.exe` and check that it agrees with WMI.

Do:

**Windows PowerShell**

```powershell
# Query the EventLog service's configuration from the Service Control Manager
sc.exe qc EventLog
```

```text
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: EventLog
        TYPE               : 20  WIN32_SHARE_PROCESS
        START_TYPE         : 2   AUTO_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : C:\WINDOWS\System32\svchost.exe -k LocalServiceNetworkRestricted -p
        LOAD_ORDER_GROUP   : Event Log
        TAG                : 0
        DISPLAY_NAME       : Windows Event Log
        DEPENDENCIES       :
        SERVICE_START_NAME : NT AUTHORITY\LocalService
```

Expected: `SERVICE_START_NAME` matches the `StartName` from Part 3, `BINARY_PATH_NAME` matches `PathName`, and `START_TYPE` names an automatic start.

If it differs: if you typed `sc` without `.exe`, PowerShell ran `Set-Content` and wrote a file named `qc` in your current folder. Delete that one file you just made, then run the command again with `sc.exe`.

**Part 5: Check for unquoted service paths.**

Purpose: run the unquoted-path check and tell a real hit from a false alarm.

Do: run the unquoted-path command from "Worked example: inspecting a service and a task". For each hit, find the first space in `PathName`. Is it before `.exe` (inside the program path) or after it (in the arguments)?

Expected: zero or a few hits, all from third-party software.

If it differs: several hits from one vendor usually mean one installer wrote its paths the same way; record the vendor once. A hit is a finding to record, not something to fix or test on your own.

**Part 6: Read a scheduled task by what it does.**

Purpose: inspect a task's action, account, trigger and run history instead of trusting its name.

Do:

**Windows PowerShell**

```powershell
# Count scheduled tasks per state
Get-ScheduledTask | Group-Object State | Select-Object Name, Count
# Show the program and arguments the defrag task runs
(Get-ScheduledTask -TaskName ScheduledDefrag).Actions | Format-List Execute, Arguments
# Show the account and run level the defrag task uses
(Get-ScheduledTask -TaskName ScheduledDefrag).Principal | Format-List UserId, RunLevel
# Show what starts the defrag task (its triggers)
(Get-ScheduledTask -TaskName ScheduledDefrag).Triggers
# Show when the task last ran, its result code and its next run time
Get-ScheduledTaskInfo -TaskName ScheduledDefrag -TaskPath \Microsoft\Windows\Defrag\ | Select-Object LastRunTime, LastTaskResult, NextRunTime
```

```text
Name     Count
----     -----
Ready      179
Running      3
Disabled    34

Execute   : %windir%\system32\defrag.exe
Arguments : -c -h -o -$

UserId   : SYSTEM
RunLevel : Highest

LastRunTime           LastTaskResult NextRunTime
-----------           -------------- -----------
11/12/2026 3:55:17 PM     2147943467
```

`.Triggers` lists what starts the task. `Get-ScheduledTaskInfo` adds its history: when it last ran, its result code (0 means success) and when it runs next.

Expected: the action is `defrag.exe` in the Windows folder and the account is SYSTEM, as in the worked example. Write down what the trigger and history lines show.

If it differs: If the trigger line prints nothing, record that: the name and action alone still don't tell you when the task runs. ScheduledDefrag normally has no triggers and no next run time, because Windows Automatic Maintenance starts it. For other tasks, an empty trigger list means something else starts the task, so find out what.

**Part 7: Count your logon autostart entries.**

Purpose: inventory the Run keys, RunOnce keys and Startup folders without printing paths that contain your user name.

Do:

**Windows PowerShell**

```powershell
# For each of five Run and RunOnce keys, print how many values (startup entries) it holds
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce') { '{0} : {1}' -f $k, (Get-Item -Path $k -ErrorAction SilentlyContinue).ValueCount }
# Count the items in your own Startup folder
(Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue | Measure-Object).Count
# Count the items in the all-users Startup folder
(Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" -ErrorAction SilentlyContinue | Measure-Object).Count
```

```text
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run : 8
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce : 0
HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run : 2
HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run : 13
HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce : 0
0
3
```

Each key line shows how many values that key holds. The last two lines count the items in your own Startup folder and the all-users one. Then pick one entry from your HKCU Run key, look at it with the worked example's `Get-ItemProperty` command, and check that its value name, program path and publisher agree.

Expected: a handful of values in each Run key, RunOnce keys that are often empty because Windows deletes their values as they run, and few or no items in the Startup folders.

If it differs: a blank number means that key doesn't exist on your PC, which is fine. Managed PCs often have extra HKLM entries from management and security agents, and third-party antivirus usually adds one. Don't copy paths that include your user name into your notes.

**Part 8: Check WMI event subscriptions.**

Purpose: read filters, consumers and bindings as a set, and check each consumer's type instead of trusting its name.

Do: run the WMI loop from "Worked example: checking the autostart locations", then:

**Windows PowerShell**

```powershell
# List WMI event consumers with their name and type (the class each belongs to)
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Select-Object Name, @{Name='Type'; Expression={$_.CimClass.CimClassName}}
# List the bindings that link a filter to a consumer
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Select-Object Filter, Consumer | Format-List
```

```text
Name                   Type
----                   ----
SCM Event Log Consumer NTEventLogEventConsumer

Filter   : __EventFilter (Name = "SCM Event Log Filter")
Consumer : NTEventLogEventConsumer (Name = "SCM Event Log Consumer")
```

The first line uses a calculated property, from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1), to show each consumer's class. The second shows which filter each binding connects to which consumer.

Expected: on a clean Windows 11 install, one filter, one consumer and one binding, matching the worked example. Write down the consumer's type.

If it differs: some management and security products add subscriptions of their own. Record each extra entry's name, type and, for a `CommandLineEventConsumer`, its `CommandLineTemplate`. For an entry you can't explain, write down the read-only steps you'd take next: find which product created it, compare with a known-good machine, and escalate. Don't delete it. If the query prints an access error, write **not available**.

**Part 9: Write the evidence note.**

Purpose: turn your snapshot into a careful written finding.

Do: write five sentences. What did you run? What did you observe, with your real counts? Which finding deserves follow-up? How would you investigate it without changing the machine? What can you **not** conclude from this snapshot?

Expected: every number in the note traces back to output you saw.

If it differs: if a sentence can't be traced to output, remove it or run the command again.

## Summary

- A process tree shows which process started which, but a snapshot has limits.
- Common Windows startup includes `smss.exe`, `wininit.exe`, `services.exe`, `lsass.exe` and service-host processes; the details vary between systems.
- Services have identities, binary paths, startup configurations and current states.
- Scheduled tasks launch actions based on triggers; their names alone do not establish safety.
- Registry Run entries are one common logon autostart location, not a complete inventory.
- Permanent WMI subscriptions connect event conditions to consumers and bindings.
- Document unexpected configurations and corroborate them before recommending remediation.
- Read-only inspection and privacy-safe evidence handling come before system changes.

### Key terms

- **Scheduled task:** A task that Windows runs when a time or condition is met.
- **Persistence:** A way for a program or a person to keep running, or keep getting in, after a restart or sign-out.
- **Parent process:** The process recorded as having started another process.
- **Child process:** A process started by another process, its parent.
- **Executable path:** Where the program's file sits on disk.
- **Command line:** The command and arguments that started a program.
- **Windows service:** A background program that Windows starts, stops and watches.
- **Start type:** The setting that says how a service starts.
- **Service Control Manager:** The part of Windows that starts, stops and tracks services.
- **Service executable path:** The path set for a service's program or host.
- **Unquoted service path:** A service path with spaces and no quotes, which Windows can read in more than one way.
- **Windows Registry:** The tree of keys where Windows and applications keep their settings.
- **Run key:** A Registry location often used to start programs when a user signs in.
- **Windows Management Instrumentation (WMI):** The Windows framework for asking about, and acting on, the system.
- **Permanent WMI event subscription:** A saved filter, consumer and binding that act when a matching event happens.

## Check your answers

1. **Because unusual does not mean malicious.** Software, updates and system versions vary. Confirm the path, account, signature and surrounding activity.
2. **The parent may have exited, or its ID may have been reused.** Permissions or an incomplete collection can also hide it.
3. **State is what the service is doing now; start type is how it's set to start.** A manual service can be running, and an automatic one can be stopped.
4. **The action says what runs, and the trigger says when.** A familiar name can hide a different command or condition.
5. **The HKLM Run key starts programs for every user who signs in; the HKCU one only for that user.** Check both, because a program can be set to start in either.
6. **Only the binding connects a filter to a consumer.** A filter or consumer on its own may be unused, incomplete or legitimate, so read all three together.

**Try it answers.**

Your numbers will differ from the test machine's; check the pattern, then your own output. The worked examples and the Try it sample outputs were captured on different days, so the test machine's own counts differ between them. Each answer below quotes the sample output for its part.

1. **One group whose parent is `services.exe` is the healthy result.** The group's `Name` should equal the `ProcessId` of `services.exe`. The sample output in Part 1 shows one group: 93 processes under PID 1628, which was `services.exe`. The worked example's capture showed 90 under PID 1536; PIDs change at every boot. Any other parent deserves a closer look.
2. **If you opened PowerShell from the Start menu, the chain ends at `explorer.exe`.** The test machine showed powershell.exe, powershell.exe, explorer.exe. The loop stops because `explorer.exe`'s parent has already exited, so a snapshot can't show it. A different chain, such as a document editor starting PowerShell, is worth recording.
3. **LocalSystem is normally the largest group.** The sample output in Part 3 shows 223 LocalSystem services, 70 LocalService, 29 with no account shown and 23 NetworkService, with no virtual account listed. The worked example's capture showed 227, 70, 24, 23 and one virtual account. EventLog should show `Running`, `Auto`, `NT AUTHORITY\LocalService` and an `svchost.exe -k` path.
4. **The two views should agree.** `SERVICE_START_NAME` matches `StartName` and `BINARY_PATH_NAME` matches `PathName`, because both tools read the same configuration from the Service Control Manager.
5. **Zero hits is a fine result.** The test machine had three third-party services. A hit is a finding to record and check for writable folders, not proof of a problem, and a hit caused only by a space in the arguments is a false alarm.
6. **Name, action, account and trigger together describe a task.** The sample output in Part 6 shows 216 tasks (179 Ready, 3 Running, 34 Disabled); the worked example's capture showed 286. ScheduledDefrag's action and account should match the worked example. The trigger and history tell you when it runs and whether its last run succeeded. `LastTaskResult` 0 means success. Convert any other number to hexadecimal with `'{0:X}' -f 2147943467` before looking it up: 2147943467 is 0x8007042B, Windows error 1067, "The process terminated unexpectedly." A few non-zero codes aren't errors: 0x41301 means the task is running, and 0x41303 means it hasn't run yet. On November 12, 2026 the test machine showed 2147943467 for ScheduledDefrag, and its trigger line printed nothing.
7. **Every entry should map to software someone installed on purpose.** The sample output in Part 7 shows 8 values in the HKLM Run key and 13 in the HKCU one; the worked example's earlier capture had 12 in HKCU. A good check names the entry and says whether its name, path and publisher agree; a value you can't match to installed software is the one to follow up.
8. **A clean install shows only the SCM Event Log filter, consumer and binding.** The binding should link the SCM Event Log Filter to the SCM Event Log Consumer. An extra consumer of type `CommandLineEventConsumer` or `ActiveScriptEventConsumer` is the kind to look at first, because those run a program or a script.
9. **A strong note quotes your real counts and names one entry to follow up.** It says how you'd check that entry read-only (publisher, path, timestamps, comparison with a known-good machine, escalation) and what the snapshot can't show, such as what ran earlier or whether an entry is malicious. If you can, compare your answers with your raw output a day later: anything you can't trace back to output doesn't belong in the note.

## Sources and further reading

Sources and facts checked as of November 14, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- [Microsoft Learn: Win32_Process class](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process).
- [Microsoft Learn: Service host grouping in Windows 10](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring).
- [Microsoft Learn: Win32_Service class](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-service).
- [Microsoft Learn: Service accounts in Windows Server (virtual accounts)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts).
- [Microsoft Learn: CreateProcessA function (how an unquoted path with spaces is read)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessa).
- [Microsoft Learn: Get-ScheduledTask](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask).
- [Microsoft Learn: Get-CimInstance](https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance).
- [Microsoft Learn: LIKE Operator (WQL)](https://learn.microsoft.com/en-us/windows/win32/wmisdk/like-operator).
- [Microsoft Learn: Differences between Windows PowerShell 5.1 and PowerShell 7.x](https://learn.microsoft.com/en-us/powershell/scripting/whats-new/differences-from-windows-powershell).
- [Microsoft Learn: Removed features in Windows client](https://learn.microsoft.com/en-us/windows/whats-new/removed-features) (WMIC, version 24H2 and above, August 2026), and [Microsoft Support: Windows Management Instrumentation Command-line (WMIC) removal from Windows](https://support.microsoft.com/en-us/kb/5067470).
- [Microsoft Learn: Run and RunOnce Registry Keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys).
- [Microsoft Learn: Registry Redirector](https://learn.microsoft.com/en-us/windows/win32/winprog64/registry-redirector).
- [MITRE ATT&CK T1543.003, Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/).
- [MITRE ATT&CK T1053.005, Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/).
- [MITRE ATT&CK T1547.001, Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/).
- [MITRE ATT&CK T1546.003, Event Triggered Execution: Windows Management Instrumentation Event Subscription](https://attack.mitre.org/techniques/T1546/003/).
- [MITRE ATT&CK T1574.009, Hijack Execution Flow: Path Interception by Unquoted Path](https://attack.mitre.org/techniques/T1574/009/).
- [Velociraptor artifact exchange, SuspiciousWMIConsumers (its known-good consumer list)](https://docs.velociraptor.app/exchange/artifacts/pages/suspiciouswmiconsumers), accessed October 30, 2026.
- [Microsoft Learn: Sc sdshow](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/cc742133%28v=ws.11%29) (accessed November 14, 2026).
- [MITRE ATT&CK T1574.011, Hijack Execution Flow: Services Registry Permissions Weakness](https://attack.mitre.org/techniques/T1574/011/) (accessed November 14, 2026).
- [MITRE ATT&CK T1574.010, Hijack Execution Flow: Services File Permissions Weakness](https://attack.mitre.org/techniques/T1574/010/) (accessed November 14, 2026).
- [Microsoft Security Blog: Tarrask malware uses scheduled tasks for defense evasion (hidden tasks, TaskCache, event 4698)](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/) (accessed November 14, 2026).
- [Microsoft Learn: Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) (accessed November 14, 2026).
- [Elastic Security: Unusual Persistence via Services Registry (ImagePath and ServiceDLL)](https://www.elastic.co/guide/en/security/current/unusual-persistence-via-services-registry.html) (accessed November 14, 2026).
- [Microsoft Learn: Using SCOM to detect service creation (Event ID 7045)](https://learn.microsoft.com/en-nz/archive/blogs/nathangau/using-scom-to-detect-service-creation) (accessed November 14, 2026).
- [Microsoft Learn: 4697(S) A service was installed in the system](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697) (accessed November 14, 2026).
- [Microsoft Learn: Audit Other Object Access Events (4698)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events) (accessed November 14, 2026).
- [Microsoft Learn: 4657(S) A registry value was modified](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657) (accessed November 14, 2026).
- [SigmaHQ rule via detection.fyi: WMI Persistence (event 5861)](https://detection.fyi/sigmahq/sigma/windows/builtin/wmi/win_wmi_persistence/) (accessed November 14, 2026).
- [Microsoft Learn: Task Scheduler Error and Success Constants](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-error-and-success-constants) (accessed November 14, 2026).
- [Microsoft Learn: System Error Codes (1000-1299)](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1000-1299-) (accessed November 14, 2026).
- [Microsoft Learn: MaintenanceSettings element (Automatic Maintenance tasks)](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-maintenancesettings-maintenancesettingstype-element) (accessed November 14, 2026).

---

Previous: [Windows permissions](07-03_windows-permissions.md) (Lesson 7.3)

[Module 7 overview](00_Module_overview.md)

Next: [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5)
