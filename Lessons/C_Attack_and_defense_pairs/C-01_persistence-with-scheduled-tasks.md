# Lesson C.1: Persistence with scheduled tasks

Elective C: Attack and defense pairs · about 90 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

An intruder who gets one command to run on a workstation wants a second chance after the user logs off, the machine reboots or the first foothold is cleaned up. A scheduled task is one of the oldest ways to get it. MITRE ATT&CK lists it as technique T1053.005, Scheduled Task, under execution, persistence and privilege escalation, and notes that adversaries create tasks with the `schtasks` utility, the Task Scheduler window, .NET wrappers, WMI and PowerShell cmdlets. Every one of those routes ends in the same place: a task registered with the Task Scheduler service.

This elective runs each technique as a pair. In this lesson you attack first: an ordinary domain user creates a task with an Atomic Red Team test in a lab VM. Then you defend: you find what the attack left in the logs, write a detection that names the person and the program, apply a control that makes the same attack fail, and run the attack again to prove it. The last step is the one most teams skip, and in this lab it found a gap the control alone didn't close.

## Before you start

This lesson builds on these:

- Scheduled tasks as persistence points, where Windows keeps them and how to list them, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Sysmon process-creation events, the Security log and `auditpol`, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Atomic Red Team, Invoke-AtomicRedTeam and the rules for running tests safely in a snapshotted, isolated VM, from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5). This lesson uses the same install and the same test 2 that [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) ran, and goes further.

If you want to run the lab yourself, you also need a Windows 11 Enterprise evaluation VM, which the PC & lab setup page "Windows 11 lab VM" builds, joined to a lab domain or set up with an ordinary local user, Sysmon installed, a snapshot taken, and the network cable disconnected after the install. Everything in the worked examples was run in that kind of VM, and every output shown is copied from the run. Check the VM's end date before you start this elective: the evaluation lasts 90 days, and [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over) lists what to put back into a new one. If you have no Windows VM, Try it Parts 1 and 2 use the same events as supplied data in WSL.

If you switched the Windows hypervisor off to speed up VirtualBox, switch it back on and restart before Try it Parts 1 and 2, which run in WSL. The note in [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (Before you start) has the command and what it costs.

## What you'll be able to do

- Run a scheduled-task atomic test as an ordinary user in a lab VM and say what the user could and couldn't do.
- Find the task's trail in Sysmon (process creation and file creation) and in Security event 4698, and say which one needs an audit policy turned on.
- Write a detection on event 4698 that names who created the task and what it runs, with an allowlist for administrators.
- Block `schtasks.exe` for ordinary users with an AppLocker path exception, test the policy before enforcing it, and prove the attack fails afterward.
- Explain why blocking one program doesn't stop the technique, and what still catches the other routes.

## Creating a scheduled task as an attacker and the trail it leaves

### The problem

Northstar's help desk issues workstations to staff with no local administrator rights. The security lead's assumption is that a standard user, or malware running as one, can't set up anything that survives a reboot. Is that true for scheduled tasks? And if a standard user can create one, what does it leave behind for the SOC to find?

### Who can create a task

A scheduled task, as [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4) put it, has triggers (a time, a logon, a system event) and actions (what runs). [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4) inventoried the tasks already on a machine; the question here is who may add one. This lab answered it by trying: an ordinary user could create a task that runs as that same user, with no prompt, and the same user's request for a task that runs as the Administrators group was refused (test 4, later in this lesson). So a standard user's task can't do more than the user already can, but it runs again and again without the user lifting a finger, which is exactly what persistence means.

The atomic test for this is the one [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) read: T1053.005 test 2, "Scheduled task Local". Its command, from the test definition, is `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10`: create a task named `spawn` that runs `cmd.exe` once at 20:10. Its definition says no elevation is required, and its cleanup is `SCHTASKS /Delete /TN spawn /F`.

### Worked example: the attack and the evidence

The run was on November 26, 2026, in the Win11-Eval lab VM joined to the course's NSLAB lab domain, with Sysmon and the Module 14 Wazuh agent installed (the VM's clock reads one hour behind real time, and the times below are the VM's). Invoke-AtomicRedTeam 2.3.0 and the atomics folder were installed exactly as [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) shows, with the NAT network on; then the VM's network cable was disconnected. Two PowerShell windows were open: one as the ordinary user `NSLAB\jlee` (the attacker's foothold) and one as administrator (the defender).

First, the attacker's window confirms who it is. `whoami /groups` listed Everyone, BUILTIN\Users, Authenticated Users and the other default groups, no Administrators, and `Mandatory Label\Medium Mandatory Level`: an ordinary user at medium integrity. Then the attack, in Jordan Lee's (`jlee`) window:

**Windows PowerShell**

```powershell
# Run Atomic Red Team test 2 for T1053.005: create the task "spawn" with schtasks.exe
Invoke-AtomicTest T1053.005 -TestNumbers 2
# Show the task's name, next run, status, author, program and account
schtasks /query /tn spawn /v /fo list | Select-String 'TaskName:|Next Run Time:|Status:|Task To Run:|Run As User:|Author:'
```

```text
Executing test: T1053.005-2 Scheduled task Local
SUCCESS: The scheduled task "spawn" has successfully been created.
Exit code: 0
Done executing test: T1053.005-2 Scheduled task Local

TaskName:                             \spawn
Next Run Time:                        11/26/2026 8:10:00 PM
Status:                               Ready
Author:                               NSLAB\jlee
Task To Run:                          C:\windows\system32\cmd.exe
Run As User:                          jlee
```

The assumption is wrong: a standard user created a persistent task in one command, with no prompt. Now the defender's side. Sysmon's **Event ID 1** records each process creation with its full command line. This function, typed once in the administrator window, pulls the fields that matter out of each event (reading the Sysmon log needs administrator rights):

**Windows PowerShell**

```powershell
# Define Get-Sysmon1: Sysmon process creations in the last N minutes whose text matches a pattern, as objects
function Get-Sysmon1 ($Pattern, $Minutes = 20) { Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddMinutes(-$Minutes)} | Where-Object { $_.Message -match $Pattern } | ForEach-Object { $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; [pscustomobject]@{ Time = $_.TimeCreated; User = $d.User; Integrity = $d.IntegrityLevel; CommandLine = $d.CommandLine; Parent = $d.ParentImage } } }
# Show every process in the last 20 minutes that mentions schtasks
Get-Sysmon1 'schtasks' | Format-List
```

```text
Time        : 11/26/2026 1:58:42 AM
User        : NSLAB\jlee
Integrity   : Medium
CommandLine : "C:\Windows\system32\schtasks.exe" /query /tn spawn /v /fo list
Parent      : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Time        : 11/26/2026 1:58:41 AM
User        : NSLAB\jlee
Integrity   : Medium
CommandLine : SCHTASKS  /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
Parent      : C:\Windows\System32\cmd.exe

Time        : 11/26/2026 1:58:41 AM
User        : NSLAB\jlee
Integrity   : Medium
CommandLine : "cmd.exe" /c SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
Parent      : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

Read it from the bottom up: PowerShell started `cmd.exe /c SCHTASKS /Create ...` (that's how the atomic framework runs a `command_prompt` test), `cmd.exe` started `schtasks.exe` with the create command, and a second later the attacker's own query ran. `-match` treats its pattern as a regular expression and ignores case, so `'schtasks'` matched `SCHTASKS` too.

Sysmon logged one more event about `spawn`. Grouping every Sysmon event of the last 20 minutes that mentions it by event ID gave three of ID 1 and one of ID 11. **Event ID 11** is FileCreate, written when a file is created or overwritten:

```text
Id     : 11
Image  : C:\Windows\system32\svchost.exe
Target : C:\Windows\System32\Tasks\spawn
```

The file was written by `svchost.exe`, the host process of the Task Scheduler service, not by Jordan's `schtasks.exe`. That's the useful part: the service writes the task file whichever program asked for the task.

Then the Security log. Windows Security **event 4698**, "A scheduled task was created", records the account that asked, the task's name and the task's full XML. Microsoft's page for it says it comes from the **Audit Other Object Access Events** subcategory. On this VM that subcategory was off:

**Windows PowerShell**

```powershell
# Show the current setting of the subcategory that produces 4698
auditpol /get /subcategory:"Other Object Access Events"
# Count 4698 events from the last 20 minutes
(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698; StartTime=(Get-Date).AddMinutes(-20)} -ErrorAction SilentlyContinue | Measure-Object).Count
```

```text
System audit policy
Category/Subcategory                      Setting
Object Access
  Other Object Access Events              No Auditing
0
```

No auditing, no event. So with the default audit policy, the SOC's view of this attack is Sysmon or nothing. The defender turned the subcategory on with `auditpol /set /subcategory:"Other Object Access Events" /success:enable`. The command printed "The command was successfully executed", and the setting then read Success. Then Jordan ran the test's cleanup and test 2 again, and the second creation produced a 4698 event. The next section turns that event into a detection.

### Check your understanding

1. Why could Jordan, a standard user, create `spawn` without a UAC prompt, and what limits what the task can do?
2. Which program wrote the task file `C:\Windows\System32\Tasks\spawn`, and why does that matter for detection?
3. Why did the first query find no 4698 event even though the task was created?

## Detecting new scheduled tasks and blocking schtasks.exe

### The problem

The Sysmon trail names `schtasks.exe`, so the obvious rule is "alert when `schtasks.exe /create` runs". [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) already warned that a rule like that misses tasks created any other way. The defender needs a detection that sees the task itself, whatever created it. The help desk also wants a control: something that stops an ordinary user's task from being created in the first place, not just reported.

### A detection on 4698, with an allowlist

Event 4698's fields include the subject's account name and domain, `TaskName`, and `TaskContent` (the task's XML, which holds the program the task runs). Administrators create tasks too, so a rule that alerts on every 4698 would drown the queue on a managed estate. This detection keeps the creator, the task and its program, and drops the accounts that are expected to create tasks: the lab's domain administrator and computer accounts (names ending in `$`):

**Windows PowerShell**

```powershell
# Define Find-NewScheduledTask: 4698 events in the last N minutes, minus allowed creators
function Find-NewScheduledTask { param([int]$Minutes = 60, [string]$Allowed = '^NSLAB\\Administrator$')
  # Read the 4698 events of the window, one at a time
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698; StartTime=(Get-Date).AddMinutes(-$Minutes)} -ErrorAction SilentlyContinue | ForEach-Object {
    # Collect the event's named fields in $d
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    # Parse the task's own XML and reach its action
    $exec = ([xml]$d.TaskContent).Task.Actions.Exec
    # Build one row: time, creator, task name and the program it runs
    [pscustomobject]@{ Time = $_.TimeCreated; Creator = "$($d.SubjectDomainName)\$($d.SubjectUserName)"; Task = $d.TaskName; Runs = "$($exec.Command) $($exec.Arguments)".Trim() }
  } | Where-Object { $_.Creator -notmatch $Allowed -and $_.Creator -notmatch '\$$' } }
# Run it over the last hour
Find-NewScheduledTask | Format-List
```

```text
Time    : 11/26/2026 2:06:26 AM
Creator : NSLAB\jlee
Task    : \spawn
Runs    : C:\windows\system32\cmd.exe
```

The pieces: `$d` collects the event's named fields, `[xml]$d.TaskContent` parses the task's own XML, and `.Task.Actions.Exec` reaches its command and arguments (PowerShell's XML navigation ignores the task XML's namespace, so the dotted path works). `'^NSLAB\\Administrator$'` is a regular expression: the doubled backslash matches one real backslash. `'\$$'` means "ends with a dollar sign". One alert, one line a SOC analyst can act on: who, which task, which program.

### Blocking schtasks.exe with AppLocker

AppLocker is Windows' built-in application control, from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6): rules that say which users may run which programs, by path, publisher or file hash. Microsoft's requirements page says every Windows 11 edition can enforce AppLocker policies. Rules in an enforced collection work as an allowlist: a program that no allow rule matches is denied by default. A rule can carry a **path exception**: a carve-out from its scope. Microsoft's own example is "Allow Everyone to run Windows except Registry Editor", with `%WINDIR%\regedit.exe` as a path exception, plus a second rule that lets the help desk run it. Microsoft also warns why that design beats a deny rule: a deny rule for everyone would override the help desk's allow rule.

The same shape blocks `schtasks.exe` for ordinary users and leaves it to administrators. The policy has three executable rules: Everyone may run anything under Program Files; Everyone may run anything under the Windows folder except the two `schtasks.exe` copies (64-bit in `System32`, 32-bit in `SysWOW64`, because blocking only one leaves the other); the Administrators group (SID `S-1-5-32-544`) may run anything. It was saved to a file and tested before it was enforced, with `Test-AppLockerPolicy`, which reports what a policy file would decide for a given user and file:

**Windows PowerShell**

```powershell
# Write the policy: three Exe rules, the Windows-folder rule with two path exceptions
$xml = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePathRule Id="3f1d2c55-7a3e-4b8f-9c61-0a5e2d7b4c11" Name="Everyone: Program Files" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions></FilePathRule>
    <FilePathRule Id="8b6e0f42-1d9c-4e7a-b3f5-6c2a9d8e7f22" Name="Everyone: Windows folder except schtasks.exe" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions><Exceptions><FilePathCondition Path="%SYSTEM32%\schtasks.exe" /><FilePathCondition Path="%WINDIR%\SysWOW64\schtasks.exe" /></Exceptions></FilePathRule>
    <FilePathRule Id="c4a7e913-5b2d-4f60-8e1c-7d3b0a6f5e33" Name="Administrators: all files" Description="" UserOrGroupSid="S-1-5-32-544" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
'@
# Save the policy to a file
$xml | Out-File C:\Windows\Temp\northstar-applocker.xml -Encoding utf8
# Test it for jlee before enforcing anything
Test-AppLockerPolicy -XmlPolicy C:\Windows\Temp\northstar-applocker.xml -Path C:\Windows\System32\schtasks.exe, C:\Windows\SysWOW64\schtasks.exe, C:\Windows\System32\cmd.exe -User NSLAB\jlee | Format-Table FilePath,PolicyDecision,MatchingRule -AutoSize
# Test it for the administrator
Test-AppLockerPolicy -XmlPolicy C:\Windows\Temp\northstar-applocker.xml -Path C:\Windows\System32\schtasks.exe -User NSLAB\Administrator | Format-Table FilePath,PolicyDecision,MatchingRule -AutoSize
```

```text
FilePath                          PolicyDecision MatchingRule
--------                          -------------- ------------
C:\Windows\System32\schtasks.exe DeniedByDefault
C:\Windows\SysWOW64\schtasks.exe DeniedByDefault
C:\Windows\System32\cmd.exe              Allowed Everyone: Windows folder except schtasks.exe

FilePath                          PolicyDecision MatchingRule
--------                          -------------- ------------
C:\Windows\System32\schtasks.exe        Allowed Administrators: all files
```

`DeniedByDefault` means no allow rule matched, which is exactly what the exception does; `cmd.exe` and the rest of Windows stay allowed. The VM had no local AppLocker rules before (`Get-AppLockerPolicy -Local` listed no rule collections), which matters because `Set-AppLockerPolicy` overwrites the existing policy unless you add `-Merge`. AppLocker needs the Application Identity service: Microsoft's page says stopping it prevents AppLocker policies from being enforced. Then the policy was applied:

**Windows PowerShell**

```powershell
# Set the local AppLocker policy from the file (overwrites; this VM had none)
Set-AppLockerPolicy -XmlPolicy C:\Windows\Temp\northstar-applocker.xml
# Start the Application Identity service that enforces it
Start-Service AppIDSvc
# Show its state
Get-Service AppIDSvc | Format-Table Name,Status,StartType -AutoSize
# Refresh policy now instead of waiting
gpupdate /force
```

```text
Name      Status StartType
----      ------ ---------
AppIDSvc Running    Manual

Updating policy...

Computer Policy update has completed successfully.
User Policy update has completed successfully.
```

That first run only started the service and never restarted the VM. A second run on November 27, 2026 filled the gaps and found three things the first run had missed.

**How fast it applies, and whether it survives a restart.** `Set-AppLockerPolicy` ran at 14:24:43 by the VM's clock, the compiled policy file `C:\Windows\System32\AppLocker\Exe.AppLocker` was rewritten at 14:24:44, and at 14:24:58 Jordan's `schtasks.exe` was refused. That is 15 seconds after the cmdlet, and `gpupdate` had not been run, so on this VM the refresh line was not what switched enforcement on. The block was still there after a restart with the service left on Manual (after the restart the service was Running again, start type still Manual), and after a second restart with `sc.exe config appidsvc start=auto`, the setting Microsoft's page gives for Windows 10 and later. `Get-AppLockerPolicy -Effective` listed the Exe collection with 3 rules each time.

**A change needs the domain controller.** The VM is joined to a domain. With the domain controller switched off, a changed policy file was applied with the same cmdlet. The cmdlet reported success, but 85 seconds later the compiled file still carried its 14:24:44 time and Jordan was still refused under the old rules. An earlier session that began with the domain controller off set the lesson's policy the same way, and it was never enforced at all, through two restarts. So on this domain-joined VM a local AppLocker change took effect only while the domain controller could be reached, and the policy already in force kept working without it. Microsoft's pages for the cmdlet don't mention this; it is reported here as observed, not explained.

**What else it blocked.** The policy is an allowlist, and an allowlist blocks everything it doesn't name. For Jordan the AppLocker log held 8004 events for `OneDrive.exe` and `OneDriveStandaloneUpdater.exe` under `C:\Users\jlee\AppData`, and for `DefenderSessionHelper.exe` under `C:\ProgramData\Microsoft\Windows Defender\Platform`: none of them is under the Windows folder or Program Files. Windows Terminal would not open at all ("This app has been blocked by your system administrator"). The **Packaged app-Execution** log gave the reason as event **8027**: "No packaged apps can be executed while Exe rules are being enforced and no Packaged app rules have been configured." Terminal is a packaged app. PowerShell started from the Run box still worked. A policy written to stop one program had also taken away the user's terminal, OneDrive and a Defender helper, and the first run never noticed. A real policy needs packaged app rules and rules for whatever legitimately runs outside those two folders, and Microsoft's event page describes an audit mode that logs what a policy would block without blocking it. Use it first.

### Worked example: prove it fails, then find the gap

In Jordan's window, after running the test's cleanup while it was still allowed (afterward `schtasks /delete` would be blocked too), the same attack again:

**Windows PowerShell**

```powershell
# Run the same atomic test against the enforced policy
Invoke-AtomicTest T1053.005 -TestNumbers 2
# Try both copies of schtasks.exe directly
schtasks /query /tn spawn; C:\Windows\SysWOW64\schtasks.exe /query /tn spawn
```

```text
Executing test: T1053.005-2 Scheduled task Local
This program is blocked by group policy. For more information, contact your system administrator.
Exit code: 1
Done executing test: T1053.005-2 Scheduled task Local
Program 'schtasks.exe' failed to run: This program is blocked by group policy. For more information, contact your system administrator
```

The same "failed to run" error appeared for the `SysWOW64` copy (not shown above). The **AppLocker - EXE and DLL** log records a block as event **8004**, "*file* was prevented from running". Grouping the last 20 minutes' 8004 events by message gave `7 %SYSTEM32%\SCHTASKS.EXE was prevented from running.`, and the user SID in them translated to `NSLAB\jlee`. The message names `%SYSTEM32%` even when the `SysWOW64` copy was the one refused. The November 27 run ran only the `SysWOW64` copy and read the event's fields: `FilePath` was `%SYSTEM32%\SCHTASKS.EXE` and `FullFilePath` was `C:\Windows\SysWOW64\schtasks.exe`, with three events for each refused attempt, so don't read a count of events as a count of attempts. `%SYSTEM32%` here is an AppLocker path variable, not the Windows environment variable: Microsoft's path-rule page lists it as standing for "System32 and sysWOW64". Read `FullFilePath` when you need to know which copy ran. (It also means the policy's first exception may cover both copies by itself; the lab didn't test the policy with only one exception.) The control works and leaves its own evidence.

Now the part most write-ups stop before. ATT&CK lists more than one way to create a task, and [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) pointed at test 4, which uses PowerShell's `Register-ScheduledTask` instead of `schtasks.exe`. As `jlee`, test 4 printed `Register-ScheduledTask : Access is denied.` and then, misleadingly, `Exit code: 0`. Read the test's commands: it asks for a task that runs as the Administrators group at the highest run level, which a standard user may not create. So test 4 failing proves nothing about the control. The question is whether a standard user can register an ordinary task for themselves with the cmdlet. This isn't an atomic test; it's one line of built-in PowerShell, and it answers the question:

**Windows PowerShell**

```powershell
# Register a logon task for yourself with the cmdlet instead of schtasks.exe
Register-ScheduledTask -TaskName Updater -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c whoami') -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $env:USERDOMAIN\$env:USERNAME) | Format-Table TaskName,State -AutoSize
```

```text
TaskName State
-------- -----
Updater  Ready
```

The task exists. The cmdlets talk to the Task Scheduler service without starting `schtasks.exe`, so blocking the program blocked one procedure, not the technique. Back in the administrator window, the 4698 detection, `Find-NewScheduledTask`, didn't care how the task was made (shown here as a table):

```text
Time                  Creator    Task     Runs
----                  -------    ----     ----
11/26/2026 2:12:53 AM NSLAB\jlee \Updater cmd.exe /c whoami
11/26/2026 2:06:26 AM NSLAB\jlee \spawn   C:\windows\system32\cmd.exe
```

The picture puts the two routes side by side: what the policy stopped, what it never saw, and the one place both routes end.

![Two routes to one service, from the lab run of November 26, 2026. NSLAB\jlee, an ordinary user at medium integrity, asks for a scheduled task in two ways. Route 1 is schtasks.exe /Create, Atomic Red Team test T1053.005-2: before the control it reaches the Task Scheduler service and creates the task spawn; after the AppLocker policy it is stopped, with the message This program is blocked by group policy and AppLocker event 8004. Route 2 is the PowerShell cmdlet Register-ScheduledTask: it never starts schtasks.exe, so the policy does not touch it, and the task Updater is created. Whatever asked, the Task Scheduler service, svchost.exe, writes the task file under C:\Windows\System32\Tasks, which Sysmon records as Event ID 11, and Windows writes Security event 4698 if Audit Other Object Access Events is on. The detection on 4698 listed both tasks, spawn and Updater, with jlee as the creator](assets/c-01-task-routes.svg)

That's the shape of most real pairs: the **control** shrinks the attack surface and generates its own evidence, and the **detection** on the thing the attack must produce (here, a registered task) covers the routes the control missed. The `Updater` task was removed with `Unregister-ScheduledTask`, which the policy doesn't block, and the VM was reverted to its pre-run snapshot, which also removed the audit setting and the AppLocker policy.

### After you close it: what a real alert sets off

In the lab, undoing the test was the end. If this alert came from a real workstation, removing the task would close very little: somebody is running commands in `jlee`'s session, and the task was only their way back. This lab didn't run the response. In a real case, do it in this order:

1. **Isolate the workstation and leave it on.** That cuts the intruder off while you look, and powering off would lose what's in memory. Do this before the slow work below.
2. **Save the evidence.** Copy the memory, the running processes and connections, the Security and Sysmon logs, the task's XML and the program or script it starts. Copying memory takes time, and the account still works from other machines. So let a second person do step 3 now. If you're alone, disable the account first, then copy. That changes nothing on this machine.
3. **Disable the task and the account.** Disable the task first instead of deleting it. Disable `jlee`, then set a new password, which Jordan gets by phone or in person.
4. **End the sessions.** A new password doesn't end a session that is already open, on this machine, on a file server or in the cloud.
5. **Close the other ways in.** Look for a second task, a new service, a Run key or an added account.
6. **Search for past use.** Look for the same task name, program and creator on every other machine, and for `jlee`'s sign-ins since the task's first day. Then ask how the intruder got the session: a stolen password, an attachment, or someone at the unlocked screen. Until you know, they can do it again.

[Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3) teaches steps 1 to 5 and when to take them all at once. [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) teaches the rest, including when to rebuild the machine.

### Check your understanding

4. Why does the detection read event 4698 instead of Sysmon's process creation for `schtasks.exe`?
5. The policy blocks `schtasks.exe` with an exception on the Windows-folder allow rule. What would go wrong with a deny rule for Everyone instead?
6. Test 4 failed as `jlee`. Why doesn't that show the AppLocker policy stopped the cmdlet route?

## Common mistakes

**Trusting the atomic framework's exit code.** Test 4 printed "Access is denied" and then "Exit code: 0". Read the output and check the result (`schtasks /query`, `Get-ScheduledTask`), not the framework's summary.

**Testing a block on one copy of a program.** 64-bit Windows has `schtasks.exe` in both `System32` and `SysWOW64`. Try both copies after any block: a rule that names one folder says nothing about the other.

**Enforcing an application control policy you haven't tested.** `Test-AppLockerPolicy` shows what a policy file decides for a user before anything is blocked. An untested policy that misses the Administrators rule can lock admins out of their own tools.

**Calling a technique blocked because one procedure fails.** The control stopped `schtasks.exe`, not scheduled tasks. Try at least one other route before you write "mitigated" in a report.

**Writing a 4698 detection without turning on its audit policy.** With Other Object Access Events off, the rule is silent and looks like a quiet week.

## Try it

This exercise takes about 45 minutes. Parts 1 and 2 run in WSL as your ordinary user, in the folder `~/mClab/tasks`. They use `jq` (from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5)) on events copied from this lesson's run. Part 3 is optional and needs a Windows lab VM.

**Part 1: Find the creation, not the query**

Purpose: tell an attacker's `schtasks /create` command apart from harmless use of the same program in Sysmon process events.

Do: write the three Sysmon events from the worked example to a file as JSON lines, plus two ordinary ones (an administrator's query and a system update task, made up for this exercise and labeled `sample`). Then filter them:

**Linux**

```bash
# Make the folder and move into it
mkdir -p ~/mClab/tasks && cd ~/mClab/tasks
# Write five process events: three from the lab run, two made-up samples
cat > proc.jsonl <<'EOF'
{"src":"run","time":"01:58:41","user":"NSLAB\\jlee","integrity":"Medium","cmd":"\"cmd.exe\" /c SCHTASKS /Create /SC ONCE /TN spawn /TR C:\\windows\\system32\\cmd.exe /ST 20:10","parent":"powershell.exe"}
{"src":"run","time":"01:58:41","user":"NSLAB\\jlee","integrity":"Medium","cmd":"SCHTASKS  /Create /SC ONCE /TN spawn /TR C:\\windows\\system32\\cmd.exe /ST 20:10","parent":"cmd.exe"}
{"src":"run","time":"01:58:42","user":"NSLAB\\jlee","integrity":"Medium","cmd":"\"C:\\Windows\\system32\\schtasks.exe\" /query /tn spawn /v /fo list","parent":"powershell.exe"}
{"src":"sample","time":"03:10:00","user":"NSLAB\\Administrator","integrity":"High","cmd":"schtasks.exe /query /fo csv","parent":"powershell.exe"}
{"src":"sample","time":"03:15:00","user":"NT AUTHORITY\\SYSTEM","integrity":"System","cmd":"schtasks.exe /create /tn PatchCheck /xml C:\\Deploy\\patch.xml","parent":"svchost.exe"}
EOF
# Print every event whose command line creates a task (any case)
jq -r 'select(.cmd | test("schtasks.*/create"; "i")) | [.time, .user, .integrity, .cmd] | join("  ")' proc.jsonl
```

```text
01:58:41  NSLAB\jlee  Medium  "cmd.exe" /c SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
01:58:41  NSLAB\jlee  Medium  SCHTASKS  /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
03:15:00  NT AUTHORITY\SYSTEM  System  schtasks.exe /create /tn PatchCheck /xml C:\Deploy\patch.xml
```

Expected: three lines: Jordan's two create lines (the `cmd.exe` wrapper and `schtasks.exe` itself) and SYSTEM's `PatchCheck`, but neither query. Now change the filter so it also drops events at `System` integrity, run it, and decide: is one alert per attack better than two here, and how would you get one?

If it differs: no output at all usually means the heredoc was pasted with changed quotes; `jq . proc.jsonl` shows whether each line parses.

**Part 2: Allowlist the creators**

Purpose: tune the 4698 detection's allowlist without hiding the attack.

Do: write the two 4698 creations from the run plus two made-up ones (`sample`) to a file, then apply the allowlist:

**Linux**

```bash
# Move into the lab folder
cd ~/mClab/tasks
# Write four task-creation events: two from the lab run, two made-up samples
cat > t4698.jsonl <<'EOF'
{"src":"run","time":"02:06:26","creator":"NSLAB\\jlee","task":"\\spawn","runs":"C:\\windows\\system32\\cmd.exe"}
{"src":"run","time":"02:12:53","creator":"NSLAB\\jlee","task":"\\Updater","runs":"cmd.exe /c whoami"}
{"src":"sample","time":"04:00:00","creator":"NSLAB\\Administrator","task":"\\Northstar\\Backup","runs":"C:\\Tools\\backup.exe"}
{"src":"sample","time":"04:05:00","creator":"NSLAB\\WS17$","task":"\\Microsoft\\Windows\\Defrag","runs":"defrag.exe -c"}
EOF
# Keep creators that are not the domain administrator and not computer accounts (ending in $)
jq -r 'select((.creator | test("^NSLAB\\\\Administrator$") | not) and (.creator | test("\\$$") | not)) | [.time, .creator, .task, .runs] | join("  ")' t4698.jsonl
```

```text
02:06:26  NSLAB\jlee  \spawn  C:\windows\system32\cmd.exe
02:12:53  NSLAB\jlee  \Updater  cmd.exe /c whoami
```

Expected: the two Jordan tasks, nothing else. Then answer: an attacker who has stolen the `NSLAB\Administrator` password creates `\Updater2` as that account. What does this detection show, and what second rule from Microsoft's 4698 page (tasks at the root of the library, or a stored password in the task XML) would still flag it?

If it differs: inside a `jq` string, one literal backslash in a regular expression is written as four (`\\\\`); compare your line with the one above character by character.

**Part 3: Run the pair yourself (optional, Windows lab VM)**

Purpose: reproduce the whole pair in your own isolated VM.

Do: in a snapshotted Windows 11 lab VM with Sysmon and Invoke-AtomicRedTeam installed as in [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5), and its network disconnected, run the worked examples in order: the attack as an ordinary user; the Sysmon and 4698 checks as administrator (turning on Other Object Access Events first); the cleanup; the AppLocker test, policy and service; the attack again; the cmdlet route; the detection. Then run both cleanups and revert the snapshot.

Expected: the same shape as the lesson: success, then "blocked by group policy" with 8004 events, then `Updater` created anyway and both tasks in the detection's output. Your times, SIDs and counts will differ.

If it differs: if `Invoke-AtomicTest` isn't found, the execution policy line from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) wasn't run in this window. If the block doesn't happen, check that `AppIDSvc` is Running and that `Test-AppLockerPolicy` says `DeniedByDefault` for your user. `Test-AppLockerPolicy -User` with a domain account needs the domain controller running: with it off, the cmdlet failed with `The specified domain either does not exist or could not be contacted`. On a domain-joined VM, apply the policy while the domain controller is running: with it off, the lab's policy was set and never enforced (see "A change needs the domain controller" above). If Windows Terminal stops opening once the policy is on, that is event 8027: start PowerShell from the Run box (Win+R, `powershell`) instead.

## Summary

- A standard user can create a scheduled task that runs as themselves, with no prompt: Atomic test T1053.005-2 did it as `NSLAB\jlee` at medium integrity.
- Sysmon Event ID 1 shows the program and command line that asked; Event ID 11 shows the Task Scheduler service (`svchost.exe`) writing the task file.
- Security event 4698 records the creator, the task name and its XML, but only with the Other Object Access Events audit subcategory turned on.
- A detection on 4698 with an allowlist of administrators and computer accounts sees every task, whichever tool created it.
- An AppLocker path exception on the Windows-folder allow rule blocks both `schtasks.exe` copies for ordinary users and leaves them to administrators; test the policy first and keep the Application Identity service running. On the domain-joined lab VM it enforced within 15 seconds, survived two restarts, and would not change while the domain controller was off.
- The same policy blocked every packaged app (event 8027) and programs in the user's profile. Test an allowlist for what it breaks, not only for what it stops.
- Blocking one program stops one procedure: `Register-ScheduledTask` still worked, and only the detection caught it.
- A real alert starts a response: isolate the workstation, save the evidence, disable the task and the account, end the sessions, look for other ways in, and search the other machines.

### Key terms

- **Event ID 1:** Sysmon's process-creation event, with the full command line, user, integrity level and parent.
- **Event ID 11:** Sysmon's file-creation event, written when a file is created or overwritten.
- **Event 4698:** The Windows Security event "A scheduled task was created", produced by the Audit Other Object Access Events subcategory.
- **Audit Other Object Access Events:** The audit policy subcategory that has to be on for 4698 to be written.
- **Path exception:** A carve-out from an AppLocker rule's scope, such as one program excluded from a folder rule.
- **Control:** A change that prevents or limits an attack, as opposed to a detection that reports it.

## Check your answers

1. **An ordinary user may create a task that runs as that same user,** so no elevation was needed. The task runs with Jordan's own rights, so it can't do more than Jordan can; it can only keep doing it, which is what makes it persistence.
2. **`svchost.exe`, the Task Scheduler service.** The service writes the task file no matter which program asked for the task, so a file-creation or task-creation signal covers routes a rule on `schtasks.exe` misses.
3. **The Other Object Access Events subcategory was set to No Auditing,** and 4698 comes from that subcategory. No auditing, no event; the count was 0.
4. **Because 4698 records the task itself,** whatever created it. The `schtasks.exe` process signal disappears when an attacker uses the cmdlets, .NET, WMI or the Task Scheduler window; the worked example's `Updater` task proved it.
5. **A deny rule overrides allow rules for everyone it covers,** as Microsoft's exception page warns, so administrators would lose `schtasks.exe` too. The exception removes it from the Everyone rule only, and the Administrators rule still allows it.
6. **Test 4 asks for a task that runs as the Administrators group at the highest run level,** which a standard user isn't allowed to create, so it failed with "Access is denied" whether or not AppLocker was on. The same cmdlet with Jordan's own account as the principal succeeded under the policy.

**Try it answers.**

1. Part 1: the filter printed `jlee`'s two create lines and SYSTEM's `PatchCheck`. Adding `(.integrity != "System")` inside the `select` (joined with `and`) drops `PatchCheck`, leaving Jordan's two lines. One alert per attack is easier to work: keep only the line whose command line starts with `schtasks` (or whose parent isn't `cmd.exe`), or group the two lines by user and time, because the `cmd.exe /c` wrapper is how the framework launched the command, not a second attack.
2. Part 2: only the two Jordan tasks print. An attacker using the stolen administrator account is hidden by this allowlist, because it trusts the account name, not the person. Microsoft's 4698 page suggests two more checks that don't depend on who created the task: alert on tasks created in the root of the Task Scheduler library (a name with no folder in front of it, such as `\Updater2`), and alert when the task XML contains `<LogonType>Password</LogonType>`, because the password is then stored on the machine.
3. Part 3: the shape should match the worked examples; the counts, times and SIDs will be your own. If the attack still succeeds after the policy, check `AppIDSvc` first: Microsoft says stopping it prevents enforcement.

## Sources and further reading

Sources and facts checked as of November 27, 2026. The lab run was on November 26, 2026 in the course's Win11-Eval VM (Windows 11; its registry read DisplayVersion 26H2, build 26300.9711; Windows PowerShell 5.1, domain NSLAB, Sysmon from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)'s setup); every output above is copied from its screenshots. A second run on November 27, 2026 on the same VM, with the domain controller running, repeated the control: the timing, two restarts, the 8004 fields, the packaged app log, and a changed policy applied with the domain controller off.

- MITRE ATT&CK, [Scheduled Task/Job: Scheduled Task, T1053.005](https://attack.mitre.org/techniques/T1053/005/) (Enterprise ATT&CK v20.1 data, version 1.8 of the technique): the ways to create a task (schtasks, the GUI, .NET wrappers, WMI, PowerShell's `Invoke-CimMethod`) and the listed mitigations.
- Red Canary, [Atomic Red Team T1053.005](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1053.005/T1053.005.yaml) (checked November 22 and 26, 2026): test 2 "Scheduled task Local" (command, cleanup, `elevation_required: false`) and test 4 "Powershell Cmdlet Scheduled Task" (principal `BUILTIN\Administrators`, `RunLevel Highest`).
- Red Canary, [Invoke-AtomicRedTeam wiki](https://github.com/redcanaryco/invoke-atomicredteam/wiki): install and safety guidance (Invoke-AtomicRedTeam 2.3.0 and powershell-yaml 0.4.12 were installed for this run).
- Microsoft Learn, [4698(S): A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698): Audit Other Object Access Events; the Account Name, TaskName and TaskContent fields; monitoring advice for tasks in the library root and for `<LogonType>Password</LogonType>`.
- Microsoft Learn, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): Event ID 1 (process creation, full command line) and Event ID 11 (FileCreate, created or overwritten files).
- Microsoft Learn, [Understanding AppLocker rule exceptions](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-applocker-rule-exceptions): the Registry Editor example and the warning about deny rules.
- Microsoft Learn, [Requirements to use AppLocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker): policies supported on all Windows 11 editions.
- Microsoft Learn, [Configure the Application Identity service](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/configure-the-application-identity-service): stopping it prevents enforcement; `sc.exe config appidsvc start=auto`.
- Microsoft Learn, [Test-AppLockerPolicy](https://learn.microsoft.com/en-us/powershell/module/applocker/test-applockerpolicy) and [Set-AppLockerPolicy](https://learn.microsoft.com/en-us/powershell/module/applocker/set-applockerpolicy): the policy decisions, including DeniedByDefault; local policy by default; overwrite unless `-Merge`.
- Microsoft Learn, [Using Event Viewer with AppLocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/using-event-viewer-with-applocker): events 8001 (policy applied), 8002 (allowed), 8004 (prevented from running) and 8027 (no packaged apps while Exe rules are enforced and no packaged app rules exist), and the audit-mode event for a file that would be blocked.
- Microsoft Learn, [Understanding the path rule condition in AppLocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-path-rule-condition-in-applocker): the AppLocker path variables; `%SYSTEM32%` stands for System32 and sysWOW64, and path variables are not environment variables.

---

[Elective C overview](00_Module_overview.md)

Next: [Ransomware precursors: inhibiting recovery](C-02_ransomware-precursors-inhibiting-recovery.md) (Lesson C.2)
