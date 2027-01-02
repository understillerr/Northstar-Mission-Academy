# Lesson 14.10: Protecting the sensor

Module 14: Logging, SIEM and security operations · about 85 minutes · status: reviewed · facts checked 2026-12-05

## Why this matters

A sensor that can be switched off quietly is worse than no sensor, because the console keeps showing a healthy host. Attackers know where the sensors from [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9) sit, and MITRE ATT&CK describes the goal plainly: disable, degrade or tamper with security tools to reduce what defenders can see, including turning off or redirecting Event Tracing for Windows and changing how event logs are configured. A defender's job is the other half: make the sensors hard to switch off, and make every attempt leave a trace somewhere the attacker can't reach.

Windows has several layers for this. Event Tracing for Windows carries telemetry from the kernel, including a provider made for security products. AMSI lets the antivirus read scripts after they are decoded. An early launch driver starts the antivirus before other drivers, protected processes keep administrators from reaching into it, and tamper protection blocks changes to its settings. Each layer has a weak point, and each leaves telemetry when someone pushes on it. This lesson observes all of them on the lab VM, with one blocked attempt and one legitimate change, and then turns what they leave into alert rules.

Pat Walsh's (`pwalsh`) question from [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9) had a second half: how do we know the agent is still looking? This lesson answers it. It doesn't teach how to switch a sensor off, only what an attempt looks like to the defender.

## Before you start

- Recall from [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9): an EDR's kernel callbacks, minifilters and network callouts, Sysmon's configuration deciding what is kept, and the check that compares `ntdll.dll` in memory with the file.
- Recall from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6): Microsoft Defender Antivirus, the EICAR test file, tamper protection, and the events 5001, 5007 and 5013.
- Recall from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7): LSA protection (`RunAsPPL`), which runs LSASS as a protected process.
- Recall from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6): the boot chain, Secure Boot and measured boot.
- Recall from [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7): writing rules that turn Windows events from the agent into alerts.

The worked examples run in an Administrator PowerShell on the Windows 11 lab VM, with Sysmon installed with the published configuration, as [What to log and why](14-01_log-sources.md) (Lesson 14.1) shows, the network cable disconnected, and a snapshot taken first. If its 90-day evaluation has run out, see [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over). Concept 3 tries to switch off real-time protection while tamper protection is on: the attempt is blocked, which is the point. Don't run it on a machine where tamper protection is off; revert the snapshot at the end either way. The course's run was on December 5, 2026, the same run as [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9): Win11-Eval (Windows 11 Pro build 26300, 1 vCPU), Microsoft Defender Antivirus platform 4.18.26100.4 with tamper protection on, Sysmon 15.22, as `NSLAB\Administrator` at high integrity through VirtualBox's guest control; times are the VM's clock, which is 8 hours behind UTC. Try it runs in WSL2 on events exported from that run, with their times in UTC, so `08:43:02` here is `16:43:02Z` there.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain providers, sessions and consumers in Event Tracing for Windows, and what the Threat-Intelligence provider reports and who may read it.
- Show AMSI, early launch and protected processes at work on a host, and say what each protects against.
- Recognize tampering attempts in Defender, Sysmon, Code Integrity and Windows event logs, and separate them from configuration noise.
- Write alert rules for tampering and for a sensor that has gone silent, and test them against real and labeled sample events.

## ETW and the Threat-Intelligence provider

### The problem

The kernel callbacks of [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9) report processes, handles, images and the registry. They don't report what one process does to another's memory: allocating it, writing it, changing its protection, queueing code to run in it. Those are the steps of process injection. Windows reports them through its tracing system instead.

### Providers, sessions and consumers

**Event Tracing for Windows (ETW)** is the Windows tracing system: components called providers write events, and other programs collect them through trace sessions. Microsoft's ETW overview names three roles. Providers hold the instrumentation and generate events only while a controller has enabled them. Controllers start and stop a **trace session** and enable providers in it. Consumers read events from one or more sessions, in real time or from a log file. A manifest-based provider can be enabled in up to eight sessions at once.

Much of what you already use is ETW underneath. The event log service runs sessions named `EventLog-...` that feed the logs you read with `Get-WinEvent`. Some sessions start at boot: Microsoft's AutoLogger page says they are defined under `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger`, that a session's `Start` value of 1 starts it at the next restart and 0 doesn't, and that a provider's `Enabled` value of 0 disables it. That registry key is therefore a place to watch: a change there takes effect silently at the next boot.

### The Threat-Intelligence provider

`Microsoft-Windows-Threat-Intelligence` is a provider in the kernel aimed at security products. Its manifest on the lab VM lists keywords for allocating, protecting, mapping, reading and writing memory, each in a local and a remote form; queueing an APC to another process; setting another thread's context; suspending and resuming threads and processes; and driver and device events. Those are the operations process injection is built from, reported by the kernel as they happen. Elastic Security Labs, a security vendor's research team, calls it "the most notable addition" to kernel visibility and watches remote allocations, writes, APC queueing and protection changes through it.

Not everyone may read it. The worked example asks as an administrator.

![The three ETW roles: a controller starts a trace session and enables providers in it, providers such as the Threat-Intelligence provider write events into the session, and consumers such as the event log service or an EDR read it. Boot-time sessions are set in the AutoLogger registry key, where a change takes effect silently at the next restart.](assets/14-10-etw-roles.svg)

### Worked example: sessions and the provider

The block counts the sessions defined to start at boot and lists the event log's and Defender's, asks for Defender's running session, reads the Threat-Intelligence provider's first keywords, and then tries to start a session of its own that listens to it. In the Administrator PowerShell:

**Windows PowerShell**

```powershell
# Count the trace sessions Windows starts at boot (autologgers), and list the event log's and Defender's
$al = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger; $al.Count; ($al.PSChildName | Where-Object { $_ -match '^EventLog-|Defender' }) -join ', '
# Ask for Defender's running trace session, as an administrator
logman query DefenderApiLogger -ets
# Show the Threat-Intelligence provider's name, GUID and its first six keywords
logman query providers Microsoft-Windows-Threat-Intelligence | Select-Object -First 13
# Try to start a real-time trace session of our own that listens to that provider
logman start NslabTI -p Microsoft-Windows-Threat-Intelligence -rt -ets
# Ask how the session stands: its status and the providers it has
logman query NslabTI -ets
# Stop the session
logman stop NslabTI -ets
```

The course's run printed:

```text
40
DefenderApiLogger, DefenderAuditLogger, EventLog-Application, EventLog-Microsoft-Windows-Sysmon-Operational, EventLog-Security, EventLog-System

Error:
Access is denied.
Try running this command as an administrator.

Provider                                 GUID
-------------------------------------------------------------------------------
Microsoft-Windows-Threat-Intelligence    {F4E1897C-BB5D-5668-F1D8-040F4D8DD344}

Value               Keyword              Description
-------------------------------------------------------------------------------
0x0000000000000001  KERNEL_THREATINT_KEYWORD_ALLOCVM_LOCAL
0x0000000000000002  KERNEL_THREATINT_KEYWORD_ALLOCVM_LOCAL_KERNEL_CALLER
0x0000000000000004  KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE
0x0000000000000008  KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE_KERNEL_CALLER
0x0000000000000010  KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL
0x0000000000000020  KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL_KERNEL_CALLER

Error:
Access is denied.
Try running this command as an administrator.

Name:                 NslabTI
Status:               Running
Root Path:            %systemdrive%\PerfLogs\Admin
Segment:              Off
Schedules:            On

Name:                 NslabTI\NslabTI
Type:                 Trace
Append:               Off
Circular:             Off
Overwrite:            Off
Buffer Size:          8
Buffers Lost:         0
Buffers Written:      0
Buffer Flush Timer:   1
Clock Type:           Performance
File Mode:            Real-time

The command completed successfully.
The command completed successfully.
```

Forty sessions were defined to start at boot, among them Defender's two and one per event log channel, Sysmon's included. Asking for `DefenderApiLogger` was refused with "Access is denied" even though the window was an administrator's at high integrity: that session belongs to a protected process, and an administrator can't query it. `logman`'s suggestion to run as an administrator is its standard message, not the cause.

The provider's manifest is readable: the keywords show the memory and thread operations above. Enabling it is another matter. `logman start` created the session `NslabTI` and then reported "Access is denied", and the query shows a running session with no provider in it and no buffers written. The session exists; the Threat-Intelligence provider refused to be enabled for an ordinary administrator. Microsoft doesn't document which callers it accepts, so this lesson claims only what the run shows: an administrator's session gets nothing from it.

### Check your understanding

1. Name the three roles in ETW and what each one does.
2. A change to a session's `Start` value under the AutoLogger key takes effect at the next restart. Why does that make the key worth watching, and why is it easy to miss?
3. The `NslabTI` session was running. Why did it still receive nothing from the Threat-Intelligence provider?

## AMSI, early launch and protected processes

### The problem

Scripts arrive obfuscated, run from memory and never touch the disk in a form a file scanner recognizes. Drivers load at boot before most of the antivirus is running. And an administrator's account, if an attacker has one, can open and stop almost any process. Windows has one answer to each.

### AMSI

The Antimalware Scan Interface (AMSI) lets a script host hand content to the installed antivirus just before running it. Microsoft's page on how AMSI helps explains why the moment matters: however many layers of obfuscation a script uses, it must finally give the scripting engine plain code, and that is when the host calls AMSI. In PowerShell this covers `Invoke-Expression`, which evaluates text built at run time. Microsoft's AMSI overview names PowerShell, Windows Script Host, JavaScript and VBScript, Office VBA macros and UAC as integrated. The antivirus plugs in as an AMSI provider, a DLL registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers` and loaded into each process that uses AMSI. That location is AMSI's weak point: the provider runs inside the scanned process, where [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9)'s check can see whether `amsi.dll` has been patched.

Microsoft publishes a harmless test for AMSI: a string that Defender detects as `Virus:Win32/MpTest!amsi`, built at run time from two halves so the script file itself isn't flagged.

### Early launch

Boot-start drivers load before the antivirus service. Microsoft's **Early Launch Antimalware (ELAM)** lets an antimalware driver start before other third-party boot drivers and classify each one as known good, known bad or unknown before it is initialized. Microsoft's ELAM requirements page gives the policy as a registry value, `HKLM\System\CurrentControlSet\Control\EarlyLaunch\DriverLoadPolicy`, whose default is 3, named `PNP_INITIALIZE_BAD_CRITICAL_DRIVERS`; it says the default operating system policy is not to initialize known bad drivers, and that the policy is measured as part of boot attestation, the measured boot of [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6).

### Protected processes

A **Protected Process Light (PPL)** is a process Windows protects by letting only trusted, signed code load into it and by refusing ordinary processes, even administrators', the access that would let them inject into it, write its memory or stop it. Microsoft's page on protecting antimalware services describes the antimalware version: the vendor must have an ELAM driver that carries the certificates of its user-mode service, and the service is then started protected; "other non-protected processes (and even admins) aren't able to stop the service." LSA protection, from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7), uses the same mechanism for LSASS.

### Worked example: AMSI, ELAM and PPL on the lab VM

The block runs Microsoft's AMSI test exactly as its demonstration page gives it, shows the detection, lists the AMSI provider and the AMSI DLLs loaded in this PowerShell, reads Defender's early launch driver and the load policy, and asks for the main module of Notepad, Defender's engine and Sysmon's service. In the Administrator PowerShell:

**Windows PowerShell**

```powershell
# Microsoft's harmless AMSI test: build the test sample's text at run time and ask PowerShell to run it
$testString = "AMSI Test Sample: " + "7e72c3ce-861b-4339-8740-0ac1484c1386"
# Invoke-Expression hands the joined text to AMSI before it runs; no error is hidden, so the refusal prints
try { Invoke-Expression $testString } catch { $_.Exception.Message; $_.FullyQualifiedErrorId }
# Wait 5 seconds, then show Defender's newest detection: which threat and when
Start-Sleep 5; Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 1 ThreatID, InitialDetectionTime, @{ n = 'Name'; e = { (Get-MpThreat -ThreatID $_.ThreatID).ThreatName } } | Format-List
# Show the AMSI providers registered on this machine and the DLL behind each one
Get-ChildItem HKLM:\SOFTWARE\Microsoft\AMSI\Providers | ForEach-Object { $_.PSChildName + ' -> ' + (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$($_.PSChildName)\InprocServer32").'(default)' }
# Show the AMSI DLLs loaded in this PowerShell process
(Get-Process -Id $PID).Modules | Where-Object ModuleName -in 'amsi.dll', 'MpOav.dll' | Select-Object ModuleName, FileName | Format-Table -AutoSize
# Show Defender's early launch driver: start type and load order group
sc.exe qc WdBoot | Select-String 'START_TYPE|LOAD_ORDER_GROUP|BINARY_PATH'
# Read the early launch driver load policy (no value means the default)
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\EarlyLaunch | Select-Object DriverLoadPolicy, BackupPath | Format-List
# Read the main module of Notepad, then of Defender's engine (MsMpEng) and Sysmon's service, as an administrator
$n = Start-Process notepad.exe -PassThru; Start-Sleep 2; foreach ($name in 'notepad', 'MsMpEng', 'Sysmon64') { try { $name + ': ' + (Get-Process $name)[0].MainModule.FileName } catch { $name + ': ' + $_.Exception.InnerException.Message } }; Stop-Process -Id $n.Id
```

The course's run printed:

```text
At line:1 char:1
+ (PowerShell echoes the joined test text here; this page leaves it out on purpose)
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
This script contains malicious content and has been blocked by your antivirus software.
ScriptContainedMaliciousContent,Microsoft.PowerShell.Commands.InvokeExpressionCommand

ThreatID             : 2147694217
InitialDetectionTime : 12/5/2026 8:42:55 AM
Name                 : {Virus:Win32/MpTest!amsi, Virus:Win32/MpTest!amsi}

{2781761E-28E0-4109-99FE-B9D127C57AFE} -> "C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpOav.dll"

ModuleName FileName
---------- --------
amsi.dll   C:\Windows\SYSTEM32\amsi.dll
MpOav.dll  C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpOav.dll

        START_TYPE         : 0   BOOT_START
        BINARY_PATH_NAME   : \SystemRoot\system32\drivers\wd\WdBoot.sys
        LOAD_ORDER_GROUP   : Early-Launch

DriverLoadPolicy :
BackupPath       : C:\Windows\ELAMBKUP

notepad: C:\Windows\system32\notepad.exe
MsMpEng:
Sysmon64:
```

AMSI refused the joined string before PowerShell ran it, and Defender recorded `Virus:Win32/MpTest!amsi`, the threat Microsoft's page names; the name prints twice because `Get-MpThreat` returned the threat once per detection in the VM's history. The one AMSI provider is Defender's `MpOav.dll`, and it is loaded in this PowerShell next to `amsi.dll`: the scanner runs inside the process it scans.

`WdBoot`, Microsoft Defender Antivirus Boot Driver, starts at boot (`BOOT_START`) in the `Early-Launch` load order group. `DriverLoadPolicy` is empty, so the default policy applies.

An administrator got Notepad's main module and nothing for `MsMpEng` or `Sysmon64`: Windows withheld even their module list. That is how a protected process looks from outside; the run doesn't show which protection level each one has.

### Check your understanding

4. Why does Defender's AMSI provider see a script that a file scanner missed, and where does that provider run?
5. A driver loads at boot, before Defender's service starts. Which part of Defender can still judge it, and how is its policy set?
6. An attacker with an administrator account tries to stop `MsMpEng`. What does Microsoft's protected-service page say happens, and what does the run's empty module name show?

## What tampering looks like and how to alert on it

### The problem

Protections can be beaten: by a configuration change that slips through, by a driver with kernel rights, or simply by an agent that stops sending. The defender can't make that impossible. The defender can make sure each route leaves something behind, and that something is watched from outside the host.

### Where attempts leave traces

- **Defender's own log.** Microsoft's Defender troubleshooting page lists 5001 (real-time protection is disabled), 5007 (the configuration changed, with the old and new value), 5010 and 5012 (scanning disabled) and 5013 ("Tamper protection blocked a change to Microsoft Defender Antivirus"). Microsoft's tamper protection page warns that a change through a management tool "might appear to succeed" while tamper protection blocks it, and says event 5013 can appear when it does.
- **Sysmon's log.** Event 16 records a change to Sysmon's configuration and event 4 a change in the service's state, started or stopped, as Microsoft's Sysmon page says. Event 255 is Sysmon's own error.
- **Windows' own logs.** Event 1102 in the Security log means it was cleared, and 104 in the System log means another log was; Microsoft's page for 1102 says you normally shouldn't see it. Process creation (Sysmon 1 or Security 4688) shows the command lines that change tracing, such as `logman` or `wevtutil` stopping or disabling a session or channel, and Sysmon 13 shows a value set under the AutoLogger key.
- **Code Integrity and drivers.** **BYOVD** (bring your own vulnerable driver) is MITRE ATT&CK's name for bringing a signed but vulnerable driver onto a machine and exploiting it to run code in kernel mode, the level where the sensors of [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9) run. Microsoft's **vulnerable driver blocklist** refuses known drivers of that kind; it has been on by default since the Windows 11 2022 update, is updated quarterly and with monthly updates, and is also enforced when memory integrity (HVCI) is on. Microsoft's page names event 3099 in the CodeIntegrity Operational log as the way to check the policy was applied, and Sysmon's event 6 records each driver load with its signature.
- **Silence.** The surest sign that a sensor was stopped is that it stopped sending. Every route above can fail if the attacker is fast and careful; a host that has gone quiet in the SIEM can't hide that it went quiet.

### Worked example: a blocked change and a legitimate one

The block checks tamper protection, tries to switch off real-time protection as an administrator, reloads Sysmon's configuration from its own file, and lists what Defender and Sysmon recorded. Then it checks the driver blocklist, memory integrity and the newest Code Integrity policy event. In the Administrator PowerShell:

**Windows PowerShell**

```powershell
# Remember the time, so the searches below start here
$t0 = Get-Date
# Check that tamper protection and real-time protection are on
Get-MpComputerStatus | Select-Object IsTamperProtected, RealTimeProtectionEnabled | Format-List
# Try to turn real-time protection off, as an administrator; then read the setting and the status again
Set-MpPreference -DisableRealtimeMonitoring $true; (Get-MpPreference).DisableRealtimeMonitoring; (Get-MpComputerStatus).RealTimeProtectionEnabled
# Reload Sysmon's configuration from the same file: a legitimate change, which Sysmon still records
C:\Windows\Sysmon64.exe -accepteula -c C:\NorthstarLab\sysmonconfig-export.xml 2>&1 | Out-Null
# Wait 5 seconds, then list Defender's and Sysmon's events since $t0: time, log, ID and the first line of the message
Start-Sleep 5; Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Sysmon/Operational'; StartTime = $t0; Id = 5001, 5007, 5013, 4, 16 } -ErrorAction SilentlyContinue | Sort-Object TimeCreated | ForEach-Object { '{0:HH:mm:ss} {1,-8} {2,4} {3}' -f $_.TimeCreated, $_.ProviderName.Split('-')[-1], $_.Id, ($_.Message -split "`r?`n")[0] }
# Check the vulnerable driver blocklist and memory integrity (VBS status 0 = off; service 2 = memory integrity running)
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config | Select-Object VulnerableDriverBlocklistEnable | Format-List; Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning | Format-List
# Show when Code Integrity last applied its policy (event 3099), the check Microsoft's blocklist page gives
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3099 } -MaxEvents 1 | ForEach-Object { '{0:yyyy-MM-dd HH:mm:ss} {1} {2}' -f $_.TimeCreated, $_.Id, ($_.Message -split "`r?`n")[0] }
```

The course's run printed:

```text
IsTamperProtected         : True
RealTimeProtectionEnabled : True

False
True
08:43:02 Windows Defender 5007 Microsoft Defender Antivirus Configuration has changed. If this is an unexpected event you should review the settings as this may be the result of malware.
08:43:02 Windows Defender 5013 Tamper Protection Blocked a change to Microsoft Defender Antivirus.
08:43:02 Sysmon     16 Sysmon config state changed:

VulnerableDriverBlocklistEnable : 1

VirtualizationBasedSecurityStatus : 0
SecurityServicesRunning           : {0}

2026-12-05 09:40:38 3099 Refreshed and activated Code Integrity policy {2678656c-05ef-481f-bc5b-ebd8c991502d} VerifiedAndReputableDesktopEvaluationFlightSupplemental. id 27766.241221-1700. Status 0x0
```

`Set-MpPreference` returned no error, exactly as Microsoft's tamper protection page warns: the attempt "appeared to succeed". The setting still read `False` and real-time protection was still on, and Defender wrote 5013, "Tamper Protection Blocked a change", in the same second. The exported event names the value it protected, `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring`. The 5007 beside it isn't the attempt: in the export it records `SpyNet\LastMAPSFailureTimeString`, the time Defender last failed to reach its cloud service, which changes every few seconds on a VM with no network. Most 5007 events are like that, so a rule on 5007 alone would bury the analyst; a rule on the value it names doesn't.

Sysmon wrote event 16 for the reload, although the configuration was identical: it records the change, not whether the change was harmful, so the alert needs a change record to compare with. The blocklist value is 1, virtualization-based security and memory integrity are off on this VM (`0`), and Code Integrity's newest 3099 shows a policy being applied; your policy name and time will differ. In this capture that line comes from the VM's start, a few minutes before the block, yet it's stamped about an hour later than the other events. The likely reason is the VM's clock: VirtualBox hands Windows the host PC's local time, the host's time zone is an hour ahead of the VM's, and Windows wrote the event before it corrected its clock. Check the clock before you trust the order of events around a restart.

### Alerting on tampering

Turn each trace into a rule, and decide its level by what it means:

- **5013 is an attempt that failed.** Alert on it, high: someone with administrator rights tried to change Defender, and the account and process behind it are the lead.
- **5001, 5010 and 5012 mean a protection is off.** Alert at the highest level: either tamper protection is off too or something got past it.
- **5007 only when the value names a protection or an exclusion,** such as `Real-Time Protection`, `Exclusions` or a `Disable` setting.
- **Sysmon 16 and 4.** A configuration change outside an approved change, and any state other than `Started`.
- **1102 and 104.** Always worth a look.
- **Command lines and registry values that change tracing.** `logman stop` or `logman update` against an `EventLog-` or Defender session, `wevtutil sl` with `/e:false`, and a value set under `\Control\WMI\Autologger\`.
- **Silence.** A host that sent events every few minutes and has sent none for longer than its normal gap.

In Wazuh these become rules on the Windows agent's channels, as [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7) wrote; Try it writes the same logic in Python and tests it against the run's real events and labeled samples.

### Check your understanding

7. `Set-MpPreference -DisableRealtimeMonitoring $true` returned no error. Where do you look to know whether it worked, and what did the run show?
8. A colleague proposes alerting on every Defender 5007. What does the run's export say about that, and what is the better rule?
9. Why is a rule on a host's silence harder for an attacker to beat than any rule on a tampering event?

## Common mistakes

**Trusting a command's silence as success, or as failure.** `Set-MpPreference` printed nothing while tamper protection blocked it. Read the setting and the event log afterward; the run's proof was 5013 and the unchanged status.

**Alerting on every Defender 5007.** On a VM without network, Defender wrote a 5007 every few seconds about its cloud check. Alert on the value the event names, not on its ID.

**Treating a Sysmon configuration change as harmless because it came from an administrator.** Event 16 looks the same for an approved update and an attacker's empty configuration. Compare the configuration hash in the event with the one in your change record.

**Watching only the host for tampering.** Every log on the host can be cleared or stopped by someone with enough rights. Forward events off the host as they happen, and alert in the SIEM when a host goes quiet.

## Try it

This exercise takes about 25 minutes, in WSL2 Ubuntu 24.04 as your ordinary user, with Python 3. The events are the course run's own, exported from Win11-Eval as JSON lines, plus samples marked `"sample": "made-up"` for the routes the lab didn't run. Part 3 needs no command.

**Part 1: Tamper rules against real and sample events**

Purpose: turn this lesson's traces into rules, and see which events each rule keeps and which it ignores.

Do: run the block. It writes `events.jsonl` (four events from the run on the lab VM, whose computer name is `STUDENT`, four 5007 noise events from the run and six labeled samples) and `tamper.py`, which applies the rules from Alerting on tampering and prints one line per alert. Then answer: which of the run's real events raised an alert, which were ignored and why, and which sample would you investigate first?

**Linux**

```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C keeps messages in English, as in the captured output
export LC_ALL=C
# Make the folder ~/m14tamper if it is not there yet and work in it
mkdir -p ~/m14tamper && cd ~/m14tamper
# Write events.jsonl (up to EOF): real events from the course's run, then samples marked made-up
cat > events.jsonl <<'EOF'
{"time": "2026-12-05T16:41:26Z", "host": "STUDENT", "log": "Sysmon", "id": 4, "State": "Started", "Version": "15.22"}
{"time": "2026-12-05T16:42:29Z", "host": "STUDENT", "log": "Windows Defender", "id": 5007, "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\SpyNet\\LastMAPSFailureTimeString = 2026-12-05T16:42:28Z"}
{"time": "2026-12-05T16:42:35Z", "host": "STUDENT", "log": "Windows Defender", "id": 5007, "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\SpyNet\\LastMAPSFailureTimeString = 2026-12-05T16:42:35Z"}
{"time": "2026-12-05T16:42:50Z", "host": "STUDENT", "log": "Windows Defender", "id": 5007, "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\SpyNet\\LastMAPSFailureTimeString = 2026-12-05T16:42:50Z"}
{"time": "2026-12-05T16:43:02Z", "host": "STUDENT", "log": "Windows Defender", "id": 5013, "Changed Type": "Blocked", "Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = (Current)"}
{"time": "2026-12-05T16:43:02Z", "host": "STUDENT", "log": "Windows Defender", "id": 5007, "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\SpyNet\\LastMAPSFailureTimeString = 2026-12-05T16:43:01Z"}
{"time": "2026-12-05T16:43:02Z", "host": "STUDENT", "log": "Sysmon", "id": 16, "Configuration": "C:\\NorthstarLab\\sysmonconfig-export.xml", "ConfigurationFileHash": "SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162"}
{"time": "2026-12-06T02:10:04Z", "host": "WS-114", "log": "Windows Defender", "id": 5007, "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\Public = 0x0", "sample": "made-up"}
{"time": "2026-12-06T02:10:31Z", "host": "WS-114", "log": "Windows Defender", "id": 5001, "sample": "made-up"}
{"time": "2026-12-06T02:11:02Z", "host": "WS-114", "log": "Sysmon", "id": 1, "Image": "C:\\Windows\\System32\\logman.exe", "CommandLine": "logman stop EventLog-Microsoft-Windows-Sysmon-Operational -ets", "sample": "made-up"}
{"time": "2026-12-06T02:11:40Z", "host": "WS-114", "log": "Sysmon", "id": 13, "TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\WMI\\Autologger\\EventLog-System\\Start", "Details": "DWORD (0x00000000)", "sample": "made-up"}
{"time": "2026-12-06T02:12:15Z", "host": "WS-114", "log": "Sysmon", "id": 4, "State": "Stopped", "Version": "15.22", "sample": "made-up"}
{"time": "2026-12-06T02:12:58Z", "host": "WS-114", "log": "Security", "id": 1102, "SubjectUserName": "svc-backup", "sample": "made-up"}
EOF
# Write tamper.py (up to PY): the rules from Alerting on tampering, one alert line per matching event
cat > tamper.py <<'PY'
"""tamper.py EVENTS: apply tamper rules to JSON lines and print level, host, time, rule and evidence per alert."""
import json, re, sys


def rule(e):
    log, i = e['log'], e['id']
    if log == 'Windows Defender' and i in (5001, 5010, 5012):
        return 15, 'Defender protection off', 'event %d' % i
    if log == 'Windows Defender' and i == 5013:
        return 12, 'tamper protection blocked a change', e.get('Value', '')
    if log == 'Windows Defender' and i == 5007 and re.search(r'Real-Time Protection|\\Exclusions\\|\\Disable', e.get('New Value', '')):
        return 12, 'Defender protection or exclusion changed', e['New Value']
    if log == 'Sysmon' and i == 4 and e.get('State') != 'Started':
        return 15, 'Sysmon service ' + e.get('State', '?'), ''
    if log == 'Sysmon' and i == 16:
        return 8, 'Sysmon configuration changed: compare the hash with the change record', e.get('ConfigurationFileHash', '')
    if log == 'Security' and i == 1102:
        return 12, 'Security log cleared', e.get('SubjectUserName', '')
    if log == 'Sysmon' and i == 1 and re.search(r'logman(\.exe)?\s+(stop|update|delete)\b|wevtutil(\.exe)?\s+sl\b.*/e:false', e.get('CommandLine', ''), re.I):
        return 12, 'tracing changed from the command line', e['CommandLine']
    if log == 'Sysmon' and i == 13 and re.search(r'\\Control\\WMI\\Autologger\\.*\\(Start|Enabled)$', e.get('TargetObject', ''), re.I):
        return 12, 'boot-time trace setting changed', e['TargetObject'] + ' = ' + e.get('Details', '')
    return None


rows = []
for n, line in enumerate(open(sys.argv[1]), 1):
    e = json.loads(line)
    r = rule(e)
    tag = ' (sample)' if e.get('sample') else ''
    if r:
        rows.append('%-3d %-8s %s %s%s | %s' % (r[0], e['host'], e['time'], r[1], tag, r[2][:90]))
    else:
        rows.append('--  %-8s %s %s %d ignored%s' % (e['host'], e['time'], e['log'], e['id'], tag))
print('\n'.join(rows))
PY
# Apply the rules to the events
python3 tamper.py events.jsonl
)
```

```text
--  STUDENT  2026-12-05T16:41:26Z Sysmon 4 ignored
--  STUDENT  2026-12-05T16:42:29Z Windows Defender 5007 ignored
--  STUDENT  2026-12-05T16:42:35Z Windows Defender 5007 ignored
--  STUDENT  2026-12-05T16:42:50Z Windows Defender 5007 ignored
12  STUDENT  2026-12-05T16:43:02Z tamper protection blocked a change | HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 
--  STUDENT  2026-12-05T16:43:02Z Windows Defender 5007 ignored
8   STUDENT  2026-12-05T16:43:02Z Sysmon configuration changed: compare the hash with the change record | SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162
12  WS-114   2026-12-06T02:10:04Z Defender protection or exclusion changed (sample) | HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\Public = 0x0
15  WS-114   2026-12-06T02:10:31Z Defender protection off (sample) | event 5001
12  WS-114   2026-12-06T02:11:02Z tracing changed from the command line (sample) | logman stop EventLog-Microsoft-Windows-Sysmon-Operational -ets
12  WS-114   2026-12-06T02:11:40Z boot-time trace setting changed (sample) | HKLM\System\CurrentControlSet\Control\WMI\Autologger\EventLog-System\Start = DWORD (0x0000
15  WS-114   2026-12-06T02:12:15Z Sysmon service Stopped (sample) | 
12  WS-114   2026-12-06T02:12:58Z Security log cleared (sample) | svc-backup
```

Expected: alerts for the real 5013 and Sysmon 16 and for every sample; none for the run's four 5007 events or the Sysmon 4 `Started` event.

If it differs: check that each line in `events.jsonl` is one JSON object; `json.loads` stops on the first broken line and prints its number.

**Part 2: Notice a host that has gone quiet**

Purpose: write the one rule an attacker can't avoid by being careful.

Do: run the block. It writes `lastseen.txt`, made-up last-event times for four hosts with each host's usual gap between events, and prints every host whose silence is longer than three times its usual gap at 02:30 UTC. Then answer: which host is flagged, why is the threshold per host and not one number for all, and what would you check first on that host?

**Linux**

```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C keeps messages in English, as in the captured output
export LC_ALL=C
# Work in the folder from Part 1
mkdir -p ~/m14tamper && cd ~/m14tamper
# Write lastseen.txt (up to EOF): made-up host, last event time (UTC) and usual gap between events in minutes
cat > lastseen.txt <<'EOF'
WS-101   2026-12-06T02:28:40Z 5
WS-114   2026-12-06T02:12:58Z 5
WS-120   2026-12-06T02:27:05Z 5
FS-02    2026-12-06T01:55:00Z 60
EOF
# Write quiet.py (up to PY): compare each host's silence at a given time with three times its usual gap
cat > quiet.py <<'PY'
"""quiet.py FILE NOW: print each host's silence at NOW (UTC) and ALERT when it is more than three times its usual gap."""
import datetime as d, sys
fmt = '%Y-%m-%dT%H:%M:%SZ'
now = d.datetime.strptime(sys.argv[2], fmt)
for line in open(sys.argv[1]):
    h, t, gap = line.split()
    quiet = (now - d.datetime.strptime(t, fmt)).total_seconds() / 60
    print('%-7s quiet %5.1f min, usual gap %3s min: %s' % (h, quiet, gap, 'ALERT silent' if quiet > 3 * int(gap) else 'ok'))
PY
# Check every host at 02:30 UTC
python3 quiet.py lastseen.txt 2026-12-06T02:30:00Z
)
```

```text
WS-101  quiet   1.3 min, usual gap   5 min: ok
WS-114  quiet  17.0 min, usual gap   5 min: ALERT silent
WS-120  quiet   2.9 min, usual gap   5 min: ok
FS-02   quiet  35.0 min, usual gap  60 min: ok
```

Expected: `WS-114` is flagged; the server with a long usual gap isn't, although its last event is older than WS-114's.

If it differs: the times must be in the same `YYYY-MM-DDTHH:MM:SSZ` form for Python to read them.

**Part 3: Answer Pat's second question**

Purpose: say how Northstar knows its sensors are still looking.

Do: no command. Using only this lesson's outputs, write four or five sentences for Pat: which protections the lab VM showed working, what one tampering attempt looked like in the logs, which rules you would deploy first, and what the silence rule adds.

Expected: a note like the one under Check your answers that names the run's evidence (5013, 16, the protected processes) and keeps tested and untested claims apart.

## Summary

- ETW providers write events, controllers start sessions and enable providers, consumers read them; boot-time sessions are defined under the AutoLogger registry key, which is worth watching.
- The Threat-Intelligence provider reports memory and thread operations across processes; in the run, an administrator could read its manifest but not enable it in a session.
- AMSI hands decoded script content to the antivirus provider inside the scanning process; Microsoft's test sample is detected as `Virus:Win32/MpTest!amsi`.
- ELAM starts the antimalware driver before other boot drivers under a load policy; protected processes keep administrators out of Defender's engine and Sysmon's service.
- Tampering leaves traces in Defender's log (5001, 5007 by value, 5013), Sysmon (4, 16), Windows logs (1102, 104, process creation, AutoLogger values) and Code Integrity; BYOVD is countered by the vulnerable driver blocklist.
- Alert on attempts and changes by what they name, compare configuration changes with change records, and alert when a host goes quiet.

### Key terms

- **Event Tracing for Windows (ETW):** the Windows tracing system in which providers write events and consumers collect them through trace sessions that controllers start.
- **Trace session:** an ETW session a controller starts and enables providers in, whose events go to a log file or to real-time consumers.
- **Early Launch Antimalware (ELAM):** the Windows feature that starts an antimalware driver before other third-party boot drivers so it can classify them before they are initialized.
- **Protected Process Light (PPL):** a process Windows protects by loading only signed code of a required level into it and refusing ordinary processes, administrators' included, the access to inject into it, write its memory or stop it.
- **BYOVD:** bring your own vulnerable driver; bringing a signed driver with a known flaw onto a machine and exploiting it to run code in kernel mode.
- **Vulnerable driver blocklist:** Microsoft's list of known vulnerable or malicious drivers that Windows refuses to load, on by default since the Windows 11 2022 update.

## Check your answers

1. **Providers, controllers and consumers.** Providers hold the instrumentation and write events when enabled; controllers start and stop trace sessions and enable providers in them; consumers read the events, live or from a log file.
2. **Because it changes what the machine records from its next boot, with no immediate effect to notice.** Setting a session's `Start` to 0 or a provider's `Enabled` to 0 does nothing until a restart, so a check of running sessions right after the change sees nothing wrong. Watch the registry change itself (Sysmon event 13) and compare the sessions after each boot.
3. **Because the provider refused to be enabled for that session.** `logman start` created the session and then reported "Access is denied", and the query listed no provider and no buffers written. An ordinary administrator can create a session, but the Threat-Intelligence provider refused to deliver to it; Microsoft doesn't document which callers it accepts.
4. **Because AMSI sees the code at the moment it runs, after any decoding, and the provider runs inside the scanned process.** A file scanner sees only the file on disk; the script host passes the final text to AMSI just before running it. Defender's provider, `MpOav.dll`, was loaded in the run's own PowerShell process.
5. **Its early launch driver, `WdBoot`.** It starts in the `Early-Launch` group before other third-party boot drivers and classifies each as known good, known bad or unknown; the policy that decides which are initialized is `DriverLoadPolicy` under the EarlyLaunch key, whose default, 3, applies when the value is absent, as in the run.
6. **The page says non-protected processes, even administrators', aren't able to stop the service.** The run's empty main module for `MsMpEng` and `Sysmon64`, from an administrator's window, shows the same protection from the outside: an ordinary process can't even read their module list.
7. **In the setting and the status afterward, and in Defender's log.** The run read `DisableRealtimeMonitoring` as `False` and `RealTimeProtectionEnabled` as `True`, and Defender wrote 5013 in the same second: the change was blocked although the command printed no error.
8. **That 5007 is mostly noise.** The run's export held a 5007 every few seconds about `SpyNet\LastMAPSFailureTimeString`, Defender's cloud check failing on a VM with no network. Alert on 5007 only when the value it names is a protection, an exclusion or a `Disable` setting, as `tamper.py` does.
9. **Because it doesn't depend on the host reporting anything.** Every tampering rule needs the host to write and send the event; a careful attacker can stop the sender before acting. The silence rule runs in the SIEM and fires on what didn't arrive, so the only way past it is to keep the host sending normal-looking events.

**Try it answers.**

1. **The run's 5013 and Sysmon 16 alerted; its 5007s and the Sysmon 4 `Started` were ignored; every sample alerted.** The four 5007s from the run named `LastMAPSFailureTimeString`, which the rule doesn't match, and `Started` is the healthy state. Investigate `WS-114` first: within three minutes its samples show an exclusion added for `C:\Users\Public`, real-time protection off, Sysmon's log session stopped, a boot-time trace setting changed, Sysmon stopped and the Security log cleared, in an order that only makes sense as someone removing the sensors one by one.
2. **`WS-114` is flagged: 17 minutes quiet against a usual gap of 5.** `FS-02` has been quiet longer, 35 minutes, but its usual gap is 60, so it's fine. One threshold for all would either miss workstations or flood the queue with servers that report hourly. On `WS-114`, check first whether the machine is on and on the network, then the agent's service, then the last events it did send, which in Part 1 were the tampering trail.
3. **Name the evidence and keep tested and untested apart.** A model note: "On the lab VM, Defender's engine and Sysmon run as protected processes that even an administrator can't read, Defender's early launch driver starts at boot, and AMSI caught Microsoft's test sample inside PowerShell. We tried to switch off real-time protection as an administrator: the command printed no error, the setting didn't change, and Defender logged event 5013, so a blocked attempt is visible. I'd deploy rules on 5013, on 5001, on 5007 only when it names a protection or an exclusion, on Sysmon 4 and 16, on cleared logs and on commands that stop tracing, all tested against our run and labeled samples. The silence rule matters most: it fires when a host stops sending, which no attacker can hide. None of this has been tested against a real attacker or a vulnerable driver, and our VM runs without memory integrity."

## Sources and further reading

Sources checked as of December 5, 2026. The worked examples' outputs come from the course's run on Win11-Eval on December 5, 2026; Try it uses that run's exported events and labeled made-up samples.

- Microsoft Learn: [About Event Tracing](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) (controllers, providers, consumers; up to eight sessions for manifest-based providers), [Configuring and starting an AutoLogger session](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-autologger-session) (the AutoLogger key, `Start` and `Enabled`, effective at the next restart), and [logman query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/logman-query) (`providers`, `-ets`).
- Microsoft Learn: [How AMSI helps you defend against malware](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps), [Antimalware Scan Interface](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) (integrated components), and [AMSI demonstrations with Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/mde-demonstration-amsi) (the test script, `Virus:Win32/MpTest!amsi`, event 1116).
- Microsoft Learn: [Early launch antimalware](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware) and [ELAM driver requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-driver-requirements) (classification, `DriverLoadPolicy` and its default, measured boot); [Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-) (the ELAM certificate, protected service start, "even admins").
- Microsoft Learn: [Protect security settings with tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection) (protected settings, changes that appear to succeed, event 5013), [Microsoft Defender Antivirus event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) (1116, 1117, 5001, 5004, 5007, 5010, 5012, 5013), and [Event 1102](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102) (the audit log was cleared).
- Microsoft Learn: [Microsoft recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules) (on by default since the Windows 11 2022 update, quarterly and monthly updates, HVCI, event 3099) and [Enable memory integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity) (`Win32_DeviceGuard` values).
- Microsoft Sysinternals, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (read at v15.22; v15.31 followed on December 15, 2026, so your output shows a newer number): events 4, 6, 16 and 255.
- MITRE ATT&CK: [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (Defense Impairment, version 1.0; the old T1562.001 and T1562.006 pages redirect to it) and [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) (version 1.6; Bring Your Own Vulnerable Driver).
- Elastic Security Labs, [Doubling Down: Detecting In-Memory Threats with Kernel ETW Call Stacks](https://www.elastic.co/security-labs/doubling-down-etw-callstacks) (January 9, 2024): the Threat-Intelligence provider as a security vendor's view of in-memory operations.
- Run on Win11-Eval: `logman` (its usage text), `logman query providers Microsoft-Windows-Threat-Intelligence` and `wevtutil gp` for the provider's manifest, the AutoLogger key, `sc.exe qc WdBoot`, the AMSI Providers key, `Get-MpComputerStatus`, `Set-MpPreference`, `Get-MpThreatDetection`, `Win32_DeviceGuard`, and the exported Defender, Sysmon and Code Integrity events.

---

Previous: [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9)

[Module 14 overview](00_Module_overview.md)

Next: [Mission 14](99_Mission.md)
