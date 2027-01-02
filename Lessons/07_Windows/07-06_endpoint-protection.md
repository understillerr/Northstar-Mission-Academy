# Lesson 7.6: Endpoint protection and application control

Module 7: Windows · about 100 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

A Northstar researcher opens an email attachment called `grant-budget-final.xlsx.exe`. Nothing visible happens. What happens next depends almost entirely on three pieces of software already running on her laptop. The antivirus decides whether the file looks like known malware. Application control decides whether an unknown program is allowed to run at all. The host firewall decides whether that program can talk to the network.

The picture maps where each of those defenses acts on the researcher's file; the rest of the lesson takes them one at a time.

![The defenses a downloaded program meets on a Windows laptop. Downloaded files and attachments are scanned. When the file is written or opened, real-time protection compares it with security intelligence, the signatures. When it tries to run, application control, if a policy is enforced, allows only approved programs. While it runs, behavior monitoring watches what it does and cloud protection can return a verdict on a new file. Windows Firewall blocks unsolicited inbound connections. Tamper protection guards Defender's key settings, while every exclusion is a place Defender doesn't scan.](assets/07-06-defense-layers.svg)

These three are the laptop's own defenses, and they are the last ones between an attacker and the data on the machine. They also fail quietly. A real-time scanner someone switched off, an exclusion an attacker added, or a firewall that logs nothing will all look fine until the day they matter. Attackers know this: disabling or tampering with security tools is a technique MITRE ATT&CK tracks on its own, and it includes adding antivirus exclusions.

This lesson shows you how to read the state of each defense on a real Windows 11 machine, how to prove one works with a safe test, and what each one can and can't stop.

## Before you start

This lesson builds on earlier ones:

- A firewall allows or blocks traffic by rule, and Windows applies rules per Domain, Private or Public profile, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- Reading PowerShell objects with `Get-Member` and `Select-Object`, from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1).
- Administrator accounts and integrity levels, from [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2).
- Least privilege and least functionality as design principles, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).

All output in this lesson comes from a Windows 11 Pro test machine (computer `NSLAB-PC`, user `learner`), captured in October 2026. Your values will differ; the fields will be the same.

## What you'll be able to do

- Read Microsoft Defender Antivirus status and settings in PowerShell and say which values would worry you.
- Prove that real-time protection works with the EICAR test file, and read the detection and action events it produces.
- Explain the difference between blocklisting and allowlisting, and name the Windows tools for each.
- Interpret virtualization-based security and code integrity status from `Win32_DeviceGuard`.
- Check which firewall profile a network gets, what that profile logs, and add and remove a test rule.

## Microsoft Defender Antivirus

### The problem

Every Windows 11 computer ships with an antivirus product turned on. That creates a dangerous assumption: "Windows has antivirus, so we're protected." Antivirus can be disabled, crippled by exclusions, left with old signatures, or switched into a mode where it watches but doesn't act. A defender's job is to check its actual state, not assume it.

### How Defender protects a machine

**Microsoft Defender Antivirus** is the antivirus built into Windows. It uses several layers, and each catches something the others miss:

- Signature-based detection, which you met in [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6), compares files against descriptions of known malware. Microsoft calls Defender's signature files **security intelligence**. They're updated constantly, and a machine with week-old security intelligence misses a week of new threats.
- **Real-time protection** scans files as they are written, opened or run, instead of waiting for a scheduled scan.
- **Behavior monitoring** watches what processes, files and services *do* while they run. Microsoft describes it as catching suspicious activity from known behavior patterns and anomalies, so it can detect threats that match no signature.
- **Cloud-delivered protection** (Microsoft also calls it MAPS) sends information about suspicious files to Microsoft's cloud service, which can return a verdict in near real time, often before a signature exists.

Two more ideas matter for defenders:

- **Tamper protection** stops changes to key Defender settings, such as real-time protection and cloud protection, even from administrators and from the registry. It exists because malware that gains administrator rights will try to switch Defender off. It protects exclusions only on devices managed by Intune or Configuration Manager with extra settings; on a personal PC an administrator, or malware running as one, can still add exclusions. That is why the exclusion count matters.
- An **exclusion** is a file, folder, process or file type that Defender is told not to scan. Exclusions exist for good reasons, such as a database whose files are constantly locked. But every exclusion is a place where malware is invisible, which is why attackers add them. Microsoft's own guidance is that you usually don't need any.

### Worked example: reading Defender's state

On Northstar's test machine, the first question is simply "is it on, and is it current?"

**Windows PowerShell**

```powershell
# Ask Defender for its status: which protections are on, tamper protection, running mode, signature date and version
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AMRunningMode, AntivirusSignatureLastUpdated, AntivirusSignatureVersion, AMProductVersion
```

```text
AMServiceEnabled              : True
AntivirusEnabled              : True
RealTimeProtectionEnabled     : True
BehaviorMonitorEnabled        : True
IoavProtectionEnabled         : True
IsTamperProtected             : True
AMRunningMode                 : Normal
AntivirusSignatureLastUpdated : 10/30/2026 3:19:34 AM
AntivirusSignatureVersion     : 1.463.41.0
AMProductVersion              : 4.18.26100.4
```

Read it top to bottom:

1. **The engine and antivirus are on** (`AMServiceEnabled`, `AntivirusEnabled`).
2. **All three live protections are on.** Real-time protection, behavior monitoring, and `IoavProtectionEnabled`, which Microsoft defines as scanning all downloaded files and attachments.
3. **Tamper protection is on.** Malware with admin rights can't simply switch real-time protection off, but on an unmanaged PC it can still add exclusions.
4. **`AMRunningMode : Normal`** means Defender is the active antivirus. Microsoft documents two other values you should recognize: `Passive`, when another vendor's antivirus is primary and Defender still scans and reports but doesn't remove threats, and `EDR Block Mode`. Passive mode is mainly a business setup: Microsoft documents it for devices enrolled in Microsoft Defender for Endpoint, the company version of Defender. On an ordinary home PC with another vendor's antivirus installed, Defender normally turns itself off instead, which Microsoft calls disabled mode, unless Smart App Control is on or in evaluation, which puts it in passive mode. Either way, a machine in passive mode with no other antivirus running is unprotected.
5. **Security intelligence was updated at 3:19 AM the same day** the output was captured. If this date were weeks old, that would be a finding.
6. **Two version numbers.** `AntivirusSignatureVersion` (1.463.41.0) is the version of the security intelligence itself, and it changes with every update. `AMProductVersion` (4.18.26100.4) is the version of the antimalware platform, the Defender program that uses that intelligence. Microsoft releases platform updates monthly, so a platform version many months old is also a finding.

Next, the settings that change how much it protects, and how many exclusions exist. Run this one in an Administrator window. It only reads, but a normal window can't see the exclusion lists: on the course's test machine (November 12, 2026), `$m.ExclusionPath` in a normal window held one line of text, `N/A: Must be an administrator to view exclusions`, which the count below would report as 1. Organizations can also hide exclusions from administrators with a setting called `HideExclusionsFromLocalAdmins`, so on a managed PC an empty list doesn't prove there are none.

The block uses some PowerShell syntax you haven't needed yet:

- `$m = Get-MpPreference` stores the settings object in a variable named `$m`, so the next lines can use it without running the cmdlet again.
- `$m.ExclusionPath` reads one property of that object: the list of excluded paths.
- `Where-Object { $_ }` keeps only items that aren't empty. The braces hold a small piece of code that runs once for each item, and `$_` means "the current item." When there are no exclusions the property is empty, and without this filter Windows PowerShell 5.1 would still count one item.
- `@( ... )` makes sure the result is a list even when it holds zero or one item, and `.Count` gives the number of items in it.
- `"ExclusionPath count: " + ...` joins a label and the number into one line of text.

**Windows PowerShell**

```powershell
# Read Defender's settings into $m
$m = Get-MpPreference
# Show six settings: real-time off or not, PUA blocking, network protection, controlled folder access, cloud reporting, sample submission
$m | Select-Object DisableRealtimeMonitoring, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess, MAPSReporting, SubmitSamplesConsent
# Count the excluded paths (Where-Object { $_ } drops empty entries)
"ExclusionPath count: " + @($m.ExclusionPath | Where-Object { $_ }).Count
# Count the excluded processes
"ExclusionProcess count: " + @($m.ExclusionProcess | Where-Object { $_ }).Count
```

```text
DisableRealtimeMonitoring    : False
PUAProtection                : 1
EnableNetworkProtection      : 0
EnableControlledFolderAccess : 0
MAPSReporting                : 2
SubmitSamplesConsent         : 1
ExclusionPath count: 11
ExclusionProcess count: 1
```

- `PUAProtection : 1` means blocking of potentially unwanted applications (adware and bundled junk) is on.
- `EnableNetworkProtection : 0` and `EnableControlledFolderAccess : 0` mean two extra protections are off: network protection (blocking connections to malicious sites) and controlled folder access (stopping untrusted programs from changing protected folders, a ransomware defense). Both are optional, and off is the default on a personal machine.
- `MAPSReporting : 2` is Advanced cloud protection, which sends file details to Microsoft. `SubmitSamplesConsent : 1` means "send safe samples automatically," per the `Set-MpPreference` reference. Together, cloud protection and automatic sample submission are what Microsoft's block at first sight feature needs to stop brand-new malware within seconds; with sample submission set to never send, it can't work.
- **Eleven path exclusions and one process exclusion.** This is the line to investigate. The command deliberately prints only counts, because exclusion paths tell an attacker exactly where to hide. On a real investigation you'd list them on the machine itself, then ask of each one: who added it, when, and why? An exclusion nobody can explain is treated as a possible compromise.

### Worked example: proving it works with EICAR

Reading settings tells you what Defender *should* do. A test tells you what it *does*. The safe way to test antivirus is the **EICAR test file**: a short text string published by the European Institute for Computer Antivirus Research (EICAR) and the Computer Antivirus Research Organization (CARO). It is not malware and can't harm anything, but antivirus products agree to treat it exactly like a virus.

> **This step changes your machine.** It needs an Administrator PowerShell. Use your own PC or a Windows VM, never a work or school computer without permission. Microsoft's free 90-day Windows 11 Enterprise evaluation in a VM is the safer alternative; the PC & lab setup page "Windows 11 lab VM" builds it. Expect a Windows Security "Threats found" notification: that's the test working. Create a restore point first.

**Windows PowerShell**

```powershell
# Create a restore point (needs an Administrator window)
Checkpoint-Computer -Description "Before EICAR test"
# Show the newest restore point; its date should be today's
Get-ComputerRestorePoint | Select-Object -Last 1
```

Windows makes at most one restore point per 24 hours. A second `Checkpoint-Computer` call in that time creates none and only prints a message saying so, which is why you check the date. If it fails with "the service cannot be started because it is disabled", System Protection is off on that drive. In a VM, take a snapshot with the VM powered off instead.

The string is split in two below, and joined only when the command runs. If the lesson printed the whole string, antivirus would flag this lesson file itself.

**Windows PowerShell**

```powershell
# Create C:\NorthstarLab if missing; Out-Null hides the output
New-Item -ItemType Directory -Force -Path C:\NorthstarLab | Out-Null
# First half of the EICAR test string (single quotes: $ and ^ stay literal)
$part1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$'
# Second half of the EICAR test string
$part2 = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
# Join the halves and write them to eicar-test.txt as plain ASCII
Set-Content -Path C:\NorthstarLab\eicar-test.txt -Value ($part1 + $part2) -Encoding ascii
# Wait 5 seconds to give Defender time to act
Start-Sleep -Seconds 5
# Check whether the file still exists (False means Defender removed it)
Test-Path C:\NorthstarLab\eicar-test.txt
```

```text
True
```

The write succeeded, and five seconds later the file was still there. Now ask Defender what it saw. The first line takes every detection Defender remembers, sorts them newest first (`Sort-Object ... -Descending`) and keeps only the first one (`Select-Object -First 1`) with the listed properties. The second line keeps only threats whose name matches the pattern `*EICAR*`: `-like` compares text against a pattern, and `*` means "any characters."

**Windows PowerShell**

```powershell
# Show the newest detection: threat ID, time, whether the action worked, the file, and the process that wrote it
Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 1 ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName
# Show the threat entry whose name contains EICAR, with severity and whether it is still active
Get-MpThreat | Where-Object ThreatName -like "*EICAR*" | Select-Object ThreatID, ThreatName, SeverityID, IsActive
```

```text
ThreatID             : 2147519003
InitialDetectionTime : 10/30/2026 11:32:21 AM
ActionSuccess        : True
Resources            : {file:_C:\NorthstarLab\eicar-test.txt}
ProcessName          : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

ThreatID   : 2147519003
ThreatName : Virus:DOS/EICAR_Test_File
SeverityID : 5
IsActive   : True
```

(The second command's output is shown as a list. With four properties, a PowerShell window prints the same values as a table.)

Defender detected the file at 11:32:21, identified it by name, and recorded which process wrote it: PowerShell. That last field is what an investigator wants. It points to *who* dropped the file, not just *what* the file was.

Defender also writes events to its own log, `Microsoft-Windows-Windows Defender/Operational`. Microsoft documents event 1116 as "malware detected" and event 1117 as "action taken." Here are the two messages from this test, trimmed to the useful lines. The command reuses `Get-WinEvent -FilterHashtable` from [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5): the `@{ }` hash table names the log and the event ID to match. `-MaxEvents 1` returns only the newest matching event, and wrapping the command in parentheses and adding `.Message` prints just that event's message text.

**Windows PowerShell**

```powershell
# Print the message text of the newest Defender detection event (1116)
(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116} -MaxEvents 1).Message
```

```text
Microsoft Defender Antivirus has detected malware or other potentially unwanted software.
 	Name: Virus:DOS/EICAR_Test_File
 	Severity: Severe
 	Path: file:_C:\NorthstarLab\eicar-test.txt
 	Detection Source: Real-Time Protection
 	User: NSLAB-PC\learner
 	Process Name: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
 	Security intelligence Version: AV: 1.463.41.0, AS: 1.463.41.0, NIS: 1.463.41.0
```

The matching 1117 event (the same command with `Id=1117`) was logged at 11:32:38, 17 seconds after the detection:

```text
Microsoft Defender Antivirus has detected malware or potentially unwanted software using Defender security intelligence and applied the remediation action defined in the security settings.
 	Name: Virus:DOS/EICAR_Test_File
 	Path: file:_C:\NorthstarLab\eicar-test.txt
 	Detection Source: Real-Time Protection
 	User: NT AUTHORITY\SYSTEM
 	Action: Quarantine
 	Error description: The operation completed successfully.
```

**Quarantine** means Defender moved the file somewhere it can't run, instead of deleting it, so it can be restored if the detection was wrong.

Notice what the evidence does and doesn't say. The file still existed five seconds after it was written, and the quarantine was logged 17 seconds after detection. Those are both real observations from this run. They show that detection and action are separate steps that happen asynchronously. They don't tell you why it took 17 seconds, and you shouldn't guess. What you can say is: detected by real-time protection at 11:32:21, quarantined at 11:32:38, written by PowerShell under the `learner` account. That's a complete, defensible evidence note. In a company, these same detections feed an endpoint detection and response (EDR) platform and a SIEM, which you'll meet in Module 14.

**Cleanup.** Remove the lab folder when you're done:

**Windows PowerShell**

```powershell
# Delete the lab folder and its contents without asking
Remove-Item C:\NorthstarLab -Recurse -Force
```

The detection stays in Defender's protection history and the event log. That's normal, and it's harmless.

### Evidence of tampering

Detections aren't the only events worth knowing. The same log records changes to Defender itself, which is where an attacker who switches protection off or adds an exclusion leaves a trace. Microsoft documents these three:

- **5001**: real-time protection was disabled.
- **5007**: Defender's configuration changed. The event records the old and new value, and Microsoft says an unexpected one should be reviewed because it might be the result of malware.
- **5013**: tamper protection blocked a change to Defender, and the event says which setting.

This command counts how many of each are among the newest 200 matching events. It prints counts only, because the messages can contain exclusion paths:

**Windows PowerShell**

```powershell
# Count Defender's 5001 (real-time off), 5007 (config changed) and 5013 (tamper blocked) events among the newest 200; no error if none
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=5001,5007,5013} -MaxEvents 200 -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count
```

```text
Name Count
---- -----
5007   200
```

The `-ErrorAction SilentlyContinue` part stops `Get-WinEvent` from printing an error when no event matches; you then see no output at all. `Group-Object Id` puts events with the same ID into one group and counts each group, so `Name` is the event ID. On the course's test machine (November 12, 2026, normal window), all 200 of the newest matching events were 5007s, so a high 5007 count on its own isn't a finding; and with `-MaxEvents 200`, 200 is the most this command can report. A 5001 nobody can explain, or a 5007 close to the time of a detection, is worth opening and reading in full on the machine itself.

### Check your understanding

1. `Get-MpComputerStatus` on a laptop shows `AMRunningMode : Passive`, and no other antivirus product is installed. What does that mean, and is the laptop protected?
2. Why does the worked example print only the number of exclusions, and what three questions do you ask about each one?
3. Which two fields in the 1116 event would you put first in an incident note, and why?

## Application control

### The problem

Antivirus is a **blocklist**: it lets everything run except what it recognizes as bad. That works well against known malware and poorly against anything new. An attacker who builds a fresh program, or slightly changes an old one, can slip past every signature until one is written.

### Allowlisting instead of blocklisting

**Application control** flips the model. Instead of "run everything except known bad," it says "run only what's approved." This is **application allowlisting**, and it's the least functionality principle applied to software: a laptop that only needs Office, a browser and the research tools shouldn't run anything else. A brand-new piece of malware fails not because anyone recognized it, but because nobody approved it.

Windows has three ways to do this, and you need to recognize all of them:

- **App Control for Business** (formerly Windows Defender Application Control, WDAC) controls which drivers and applications can run. Microsoft says it was designed as a security feature, its policies apply to the whole device, and it can be used on any client edition of Windows 10 or 11. It is Microsoft's recommended choice.
- **AppLocker** is older (Windows 7 era). Its rules can target individual users and groups, which is useful on shared computers. Microsoft says it doesn't meet the bar for a security feature, receives security fixes but no new features, and on Windows 11 it works on all editions.
- **Smart App Control** is the consumer version, built into Windows 11. It asks a Microsoft cloud service whether an app is predicted safe. If there's no confident answer, it allows only programs with a valid signature. It has three modes: Off, On (enforcing) and Evaluation (watching without blocking). Microsoft notes it turns itself off for some users, such as developers, who'd have a poor experience with it.

Underneath application control sits **virtualization-based security (VBS)**. Microsoft describes it as using the Windows hypervisor to create an isolated environment that stays trustworthy even if the main kernel is compromised. **Hypervisor-protected code integrity (HVCI)**, shown in Windows Security as "memory integrity," runs the kernel's code-integrity checks inside that environment, so malware in the kernel can't simply switch them off.

### Worked example: what is this laptop enforcing?

Start with VBS and code integrity:

**Windows PowerShell**

```powershell
# Ask WMI for virtualization-based security status, which security services run, and code integrity enforcement
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus
```

```text
VirtualizationBasedSecurityStatus SecurityServicesRunning CodeIntegrityPolicyEnforcementStatus UsermodeCodeIntegrityPolicyEnforcementStatus
--------------------------------- ----------------------- ------------------------------------ --------------------------------------------
                                2 {0}                                                        2                                            0
```

Microsoft documents what each number means:

- **`VirtualizationBasedSecurityStatus : 2`**: VBS is enabled and running.
- **`SecurityServicesRunning : {0}`**: no VBS security services are running. Value 1 would mean Credential Guard, and 2 memory integrity (HVCI). So the isolated environment exists, but memory integrity isn't using it. That's worth a note: Microsoft says memory integrity is on by default on many new Windows 11 devices that meet its hardware and compatibility requirements, and Windows 11 22H2 and later show a warning in Windows Security when it's off.
- **`CodeIntegrityPolicyEnforcementStatus : 2`**: a code integrity policy for kernel-mode code (drivers) is enforced. Microsoft's table only says 0 Off, 1 Audit, 2 Enforced; it doesn't say which policy. On Windows 11 a likely one is Microsoft's vulnerable driver blocklist, which blocks drivers known to be abused and has been on by default since the Windows 11 2022 update.
- **`UsermodeCodeIntegrityPolicyEnforcementStatus : 0`**: user-mode code integrity is off. No App Control policy restricts which ordinary programs can run.

Both code integrity fields use the same scale, and the middle value matters. Audit (1) means a policy is loaded but only logs what it would have blocked; nothing is stopped. Organizations run a new policy in audit mode first to see what it would break, so a 1 on a laptop means "being tested," not "protected." Only Enforced (2) blocks.

An enforced user-mode policy also changes PowerShell. Microsoft documents that App Control puts interactive PowerShell into Constrained Language Mode, which you met in [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1), when a user-mode policy is enforced and script enforcement is on. You can check which mode your window is in:

**Windows PowerShell**

```powershell
# Show this session's language mode
$ExecutionContext.SessionState.LanguageMode
```

```text
FullLanguage
```

`FullLanguage` means nothing is restricting PowerShell; `ConstrainedLanguage` usually means an application control policy is.

Next, Smart App Control. Its state is stored in the registry value `VerifiedAndReputablePolicyState`, which Microsoft's developer documentation maps as 0 Off, 1 On and 2 Evaluation:

**Windows PowerShell**

```powershell
# Read Smart App Control's state value (0 Off, 1 On, 2 Evaluation)
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name VerifiedAndReputablePolicyState | Select-Object VerifiedAndReputablePolicyState
```

```text
VerifiedAndReputablePolicyState
-------------------------------
                              0
```

Smart App Control is off. Microsoft's support page now says recent Windows updates let you turn it on without a clean installation of Windows, which older versions required. Finally, AppLocker:

**Windows PowerShell**

```powershell
# Show the AppLocker policy in force, as XML
Get-AppLockerPolicy -Effective -Xml
```

The output is XML, a text format of nested tags, and any rules would sit inside `<RuleCollection>` tags. On this machine the effective policy contained no rule collections at all, so the command reported no rules. AppLocker isn't configured.

Put the three results together and you get an honest one-line finding for this laptop: **no application control is enforced.** Kernel drivers must be signed, but any user-mode program that Defender doesn't recognize as malicious will run. That's typical for a personal or developer machine, and it's exactly why the researcher's `grant-budget-final.xlsx.exe` depends entirely on antivirus. A managed Northstar laptop should show an App Control policy in enforcement and memory integrity running.

### Check your understanding

4. A manager asks why you want application allowlisting when the laptops already run antivirus. Explain what allowlisting catches that signature-based antivirus can miss, such as a program nobody has seen before.
5. A colleague asks what `VirtualizationBasedSecurityStatus : 2` with `SecurityServicesRunning : {2}` means on their laptop. Explain what's running there that wasn't on the test machine.
6. Why does Microsoft recommend App Control for Business over AppLocker, and when might AppLocker still be the better fit?

## Windows Defender Firewall in practice

### The problem

[Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1) taught how the Windows firewall works: inbound blocked unless solicited or allowed by a rule, outbound allowed unless a rule blocks it, with rules applied per profile. On a real machine, two questions decide whether that design protects you: which profile is actually in use right now, and does the firewall keep any record of what it blocks? Microsoft's current documentation calls the product Windows Firewall; older pages and some screens still say Windows Defender Firewall. It's the same firewall.

### Worked example: profiles, logging and a test rule

First, the network the machine is on, and the profiles:

**Windows PowerShell**

```powershell
# Show whether this network is Public or Private, and its IPv4 connectivity
Get-NetConnectionProfile | Select-Object NetworkCategory, IPv4Connectivity
# Show each firewall profile: on or off, default inbound and outbound actions, and logging of blocked traffic
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogFileName
```

```text
NetworkCategory IPv4Connectivity
--------------- ----------------
         Public         Internet

Name                  : Domain
Enabled               : True
DefaultInboundAction  : NotConfigured
DefaultOutboundAction : NotConfigured
LogBlocked            : False
LogFileName           : %systemroot%\system32\LogFiles\Firewall\pfirewall.log

Name                  : Private
Enabled               : True
DefaultInboundAction  : NotConfigured
DefaultOutboundAction : NotConfigured
LogBlocked            : False
LogFileName           : %systemroot%\system32\LogFiles\Firewall\pfirewall.log

Name                  : Public
Enabled               : True
DefaultInboundAction  : NotConfigured
DefaultOutboundAction : NotConfigured
LogBlocked            : False
LogFileName           : %systemroot%\system32\LogFiles\Firewall\pfirewall.log
```

Four things to read here:

1. **The network's category is Public**, so the Public profile applies. Windows assigns a **network category** (Public or Private) to each network; unidentified networks default to Public. Public is the strictest, which is the safe choice even at home.
2. **All three profiles are enabled.** A disabled profile would be the first finding.
3. **`NotConfigured`** means no explicit default action is stored for that profile, so Windows uses its built-in defaults. Microsoft documents those as Block inbound and Allow outbound when managing a computer directly.
4. **`LogBlocked : False` on every profile.** The firewall is blocking connections and writing nothing down. If someone asks next month "did anything try to reach this laptop?", the firewall can't answer. On a Northstar laptop you'd turn blocked-connection logging on so the evidence exists.

`Get-NetFirewallProfile` reads the locally stored settings by default, which is why item 3 shows `NotConfigured`. To see the values actually in force, ask for the active store, which Microsoft describes as the sum of every policy that applies to the computer, local settings included:

**Windows PowerShell**

```powershell
# Show the defaults actually in force (the active store), not just what is configured locally
Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, DefaultInboundAction, DefaultOutboundAction, LogBlocked
```

```text
Name    DefaultInboundAction DefaultOutboundAction LogBlocked
----    -------------------- --------------------- ----------
Domain                 Block                 Allow      False
Private                Block                 Allow      False
Public                 Block                 Allow      False
```

Turning on blocked-connection logging is one setting per profile. Entries go to the `pfirewall.log` file shown above, which Microsoft documents as limited to 4096 KB by default, so it holds only a limited amount of history.

The next command is for an Administrator window on your own PC or a Windows VM only:

**Windows PowerShell**
```
# Log blocked connections in all three profiles
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True
```

To undo it, run the same command with `-LogBlocked False`.

How many rules are there?

**Windows PowerShell**

```powershell
# Count firewall rules per direction, action and enabled state
Get-NetFirewallRule | Group-Object Direction, Action, Enabled | Select-Object Count, Name
```

```text
Count Name
----- ----
  243 Outbound, Allow, True
   85 Outbound, Allow, False
  146 Inbound, Allow, False
  430 Inbound, Allow, True
   16 Inbound, Block, True
    3 Outbound, Block, True
```

`Group-Object` sorts the rules into groups that share the same direction, action and enabled state, and counts each group. There are 430 enabled inbound allow rules on a personal laptop, added by Windows features and installed apps. A count like this is why firewall review is done by asking "which of these listens on a port I didn't expect?", not by reading 900 rules.

Now add a rule and prove it exists. This one blocks outbound traffic to a single documentation address, 203.0.113.50, which belongs to no real host, so it can't break anything:

> **This step changes your machine.** Use an Administrator PowerShell on your own PC or a VM, and remove the rule afterward.

**Windows PowerShell**

```powershell
# Add a rule that blocks outbound traffic to 203.0.113.50 on every profile
New-NetFirewallRule -DisplayName "Northstar lab test block" -Direction Outbound -RemoteAddress 203.0.113.50 -Action Block -Profile Any
# Show the address filter of the new rule
Get-NetFirewallRule -DisplayName "Northstar lab test block" | Get-NetFirewallAddressFilter
```

```text
DisplayName : Northstar lab test block
Direction   : Outbound
Action      : Block
Enabled     : True
Profile     : Any

RemoteAddress : 203.0.113.50
LocalAddress  : Any
```

The output above is trimmed to the useful lines; yours will show more fields. The rule is enabled for every profile and matches only that one remote address. Remove it:

**Windows PowerShell**

```powershell
# Delete the lab rule
Remove-NetFirewallRule -DisplayName "Northstar lab test block"
```

### Check your understanding

7. A traveler's laptop on a coffee shop's Wi-Fi shows `NetworkCategory : Private`. Explain to them why that's a problem and what it should be.
8. What does `LogBlocked : False` cost you during an investigation, and what would you change?

## Common mistakes

**Assuming "Windows has antivirus" means protected.** Defender can be in passive mode, have old security intelligence, or be full of exclusions. Check `AMRunningMode`, the security intelligence date and the exclusion count, not just the green tick in Windows Security.

**Treating exclusions as harmless housekeeping.** Every exclusion is a blind spot, and adding them is a documented attacker technique. Keep a reason and an owner for every one, and investigate any you can't explain.

**Testing antivirus with real malware.** It's never necessary, and it's dangerous. The EICAR test file exists so you can prove detection safely. Use it, and only on a machine you own or are authorized to test.

**Thinking antivirus and application control are the same thing.** Antivirus blocks known bad; application control allows only known good. On a machine with no App Control policy, new malware that no signature matches simply runs.

**Leaving firewall logging off.** A firewall that blocks silently protects you today but leaves no evidence tomorrow. Turn on logging of dropped connections where you need to investigate.

## Try it

This takes about 45 minutes on your own Windows 11 PC or a Windows 11 VM. Parts 1 to 5 and Part 7 only read settings, and all of them except Part 2 work in a normal PowerShell window. Parts 6 and 8 are optional and change your machine. If you don't have Windows, use the output in this lesson as your supplied data for every part.

**Part 1: Read Defender's status.**

Purpose: find out whether Defender is on, current and the active antivirus.

Do: in a normal PowerShell window, run:

**Windows PowerShell**

```powershell
# Show Defender's protections, tamper protection, mode, signature date and version
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AMRunningMode, AntivirusSignatureLastUpdated, AntivirusSignatureVersion, AMProductVersion
```

Expected: `True` for the first six fields, `AMRunningMode : Normal`, a security intelligence date from the last day or two, and an `AMProductVersion` starting with 4.18.

If it differs: Windows 11 Home shows the same fields. If another vendor's antivirus is installed, Defender is normally in disabled mode, so you may see `False` values or a running mode other than `Normal`; check that product's own status screen instead. On a managed work PC, `Passive` or `EDR Block Mode` can be the company's choice: note it and ask IT rather than changing anything. `RealTimeProtectionEnabled : False` on a PC with no other antivirus is a finding.

**Part 2: Check settings and count exclusions.**

Purpose: see how much protection is switched on and how many blind spots exist.

Do: open PowerShell as Administrator (this part only reads, but exclusions can be hidden from a normal window) and run:

**Windows PowerShell**

```powershell
# Read Defender's settings into $m
$m = Get-MpPreference
# Show the six key settings
$m | Select-Object DisableRealtimeMonitoring, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess, MAPSReporting, SubmitSamplesConsent
# Count the non-empty excluded paths
"ExclusionPath count: " + @($m.ExclusionPath | Where-Object { $_ }).Count
# Count the non-empty excluded processes
"ExclusionProcess count: " + @($m.ExclusionProcess | Where-Object { $_ }).Count
```

On a clean Windows 11 Pro 26H2 test VM (November 12, 2026), in an Administrator window:

```text
DisableRealtimeMonitoring    : False
PUAProtection                : 2
EnableNetworkProtection      : 0
EnableControlledFolderAccess : 0
MAPSReporting                : 2
SubmitSamplesConsent         : 1

ExclusionPath count: 0
ExclusionProcess count: 0
```

Expected: `DisableRealtimeMonitoring : False`, `MAPSReporting` of 2 and `SubmitSamplesConsent` of 1, and exclusion counts that are often 0 on a personal PC.

If it differs: if a count is above 0, run `$m.ExclusionPath` in the same window to see the paths, and for each one write down which program it belongs to and why it might be needed. Don't paste the paths into shared notes. If you ran the block in a normal window, rerun it as Administrator before trusting the counts. On a managed PC, exclusions can be hidden even from administrators, so 0 proves nothing there. With no Administrator access, use the lesson's counts (11 and 1).

**Part 3: Look for evidence of tampering.**

Purpose: practice finding the events that record Defender being switched off or reconfigured.

Do: run:

**Windows PowerShell**

```powershell
# Count 5001, 5007 and 5013 events among the newest 200
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=5001,5007,5013} -MaxEvents 200 -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count
```

Expected: a short table of event IDs (`Name`) and how many of each were found, or no output at all if there were none.

If it differs: it ran in a normal window on the course's test machine; if you get an access error, run it in an Administrator window. With another vendor's antivirus installed, Defender may have logged very little.

Write down any 5001 or 5013 and the date of the newest one.

**Part 4: Find out what application control is enforcing.**

Purpose: decide whether your machine relies on antivirus alone, and practice the blocklist versus allowlist idea.

Do: run these four commands:

**Windows PowerShell**

```powershell
# Show VBS status, running security services and code integrity enforcement
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus
# Show Smart App Control's state value
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name VerifiedAndReputablePolicyState | Select-Object VerifiedAndReputablePolicyState
# Show the AppLocker policy in force as XML
Get-AppLockerPolicy -Effective -Xml
# Show this session's language mode
$ExecutionContext.SessionState.LanguageMode
```

Then write one sentence: would application control on your machine have stopped `grant-budget-final.xlsx.exe` if Defender had no signature for it, and which Windows tool would you use to change that?

Expected: on a typical personal PC, `UsermodeCodeIntegrityPolicyEnforcementStatus : 0`, a Smart App Control value of 0, 1 or 2, an AppLocker policy with no rule collections, and `FullLanguage`.

If it differs: if `Win32_DeviceGuard` gives an access error, run it in an Administrator window; Microsoft's example uses one. If the registry command says the property doesn't exist, record Smart App Control as "not present". On a managed work PC, a user-mode value of 1 means a policy in audit mode and 2 means one is enforced; `ConstrainedLanguage` and AppLocker rules are also normal there.

**Part 5: Check the firewall profile and logging.**

Purpose: confirm which profile protects you right now and whether blocked connections are recorded.

Do: run:

**Windows PowerShell**

```powershell
# Show the network category and IPv4 connectivity
Get-NetConnectionProfile | Select-Object NetworkCategory, IPv4Connectivity
# Show each firewall profile's state, default actions and logging
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogFileName
# Show the defaults actually in force
Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, DefaultInboundAction, DefaultOutboundAction, LogBlocked
```

Expected: a `Public` or `Private` category, `Enabled` True for all three profiles, and `LogBlocked` False unless someone turned logging on. The active store shows the actions in force rather than `NotConfigured`.

If it differs: a work PC joined to a company domain shows `DomainAuthenticated`, and that's normal. Several rows mean several networks, such as a VPN or a VM's virtual adapter; each gets its own category. `Private` on your own home network is a choice you made, but on any network you don't control it's a finding.

**Part 6: Add and remove a test rule (optional, Administrator, changes your machine).**

Purpose: practice adding a firewall rule, proving it exists, and removing it cleanly.

Do: on your own PC or a Windows VM only, in an Administrator window, run the `New-NetFirewallRule` and `Get-NetFirewallRule` block from "Worked example: profiles, logging and a test rule," then the `Remove-NetFirewallRule` command. Then prove the rule is gone:

**Windows PowerShell**

```powershell
# Count rules with the lab rule's name (0 means it is gone); no error if none
Get-NetFirewallRule -DisplayName "Northstar lab test block" -ErrorAction SilentlyContinue | Measure-Object | Select-Object Count
```

```text
Count
-----
    0
```

Expected: the rule shows `Outbound`, `Block`, `Enabled : True` and `RemoteAddress : 203.0.113.50`, and after removal the count is 0.

If it differs: "Access is denied" means the window isn't elevated. On a managed work PC, don't run this part; company policy may override local rules. Without a PC you're allowed to change, read the lesson's captured output and say what each of its two parts shows.

**Part 7: Record your findings.**

Purpose: turn the values from Parts 1 to 5 into findings, the way you would on a real review.

Do: fill in this table on the page (type straight into its empty cells; it saves as you type):

| Check | Your value | Good, or a finding? |
| --- | --- | --- |
| Real-time protection | | |
| Tamper protection | | |
| Running mode | | |
| Security intelligence age (days) | | |
| Exclusion count (paths and processes) | | |
| Tampering events (5001, 5013) | | |
| Memory integrity running? | | |
| User-mode code integrity | | |
| Smart App Control | | |
| Current network category | | |
| Blocked-connection logging | | |

Then write two sentences: the most serious finding on your machine, and what you'd change first.

Expected: every row filled in, with each "finding" tied to a specific value.

If it differs: if a row is empty because a command failed, write the error in the row. That is a result too.

**Part 8: Prove detection with EICAR (optional, Administrator, changes your machine).**

Purpose: prove real-time protection acts, and read the detection and action events.

Do: on your own PC or a Windows VM only, create and confirm a restore point as described before the EICAR worked example, then run that example's blocks in order: the file creation, `Get-MpThreatDetection` and `Get-MpThreat`, and the 1116 event. For the 1117 event, run:

**Windows PowerShell**

```powershell
# Print the message of the newest 1117 event (Defender took action)
(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1117} -MaxEvents 1).Message
```

Record the detection time, the 1116 and 1117 event times, the action taken and the process that wrote the file. Then run the cleanup command.

Expected: a Windows Security "Threats found" notification, a threat named `Virus:DOS/EICAR_Test_File`, a 1116 event from real-time protection, a 1117 event with `Action: Quarantine`, and PowerShell as the process.

If it differs: `Test-Path` may print `False` if Defender quarantined the file within five seconds, or `True`, as on a clean Windows 11 Pro 26H2 test VM (November 12, 2026), where the detection still followed within seconds; either is a pass. On that VM, no 1117 event had appeared 15 seconds after the detection, so if the 1117 command says `No events were found`, wait a minute and run it again. If `Set-Content` itself fails with an error, Defender blocked the write, which is also detection. No detection at all means real-time protection is off or another vendor's antivirus handled the file; look in that product's history. If `Checkpoint-Computer` fails because System Protection is off, take a VM snapshot instead or skip this part. On a work or school PC, don't run it: it raises a real alert for the security team.

## Summary

- Microsoft Defender Antivirus layers signature-based detection, real-time protection, behavior monitoring and cloud-delivered protection.
- Check its real state: running mode, security intelligence date, tamper protection and the number of exclusions.
- Exclusions are blind spots and an attacker target; every one needs a reason and an owner.
- The EICAR test file proves detection safely; events 1116 (detected) and 1117 (action taken) record what happened.
- Application control allows only approved software, which stops new malware that signatures miss. App Control for Business is Microsoft's recommended tool, with AppLocker and Smart App Control as alternatives.
- `Win32_DeviceGuard` shows whether VBS, memory integrity and code integrity policies are actually running.
- The network category picks the firewall profile, and blocked-connection logging is off unless you turn it on.

### Key terms

- **Microsoft Defender Antivirus:** The antivirus built into Windows.
- **Security intelligence:** Microsoft's name for Defender's signature files.
- **Real-time protection:** Scanning files as they are written, opened or run.
- **Behavior monitoring:** Watching what running processes, files and services do, to catch threats that match no signature.
- **Cloud-delivered protection:** Sending details of suspicious files to Microsoft's cloud service for a near real-time verdict.
- **Tamper protection:** A Defender feature that blocks changes to key security settings, even from administrators; exclusions are covered only on managed devices.
- **Exclusion:** A file, folder, process or file type that antivirus is told not to scan.
- **EICAR test file:** A harmless standard text string that antivirus products treat as a virus, used to test detection safely.
- **Quarantine:** Moving a detected file somewhere it can't run, so it can be restored if the detection was wrong.
- **Blocklist:** A list of what is forbidden; everything else is allowed.
- **Application control:** Software that decides which programs are allowed to run on a device.
- **Application allowlisting:** Allowing only approved programs to run; everything else is blocked.
- **App Control for Business:** Microsoft's recommended application control feature (formerly WDAC), applied to the whole device.
- **AppLocker:** An older Windows application control feature whose rules can target individual users and groups.
- **Smart App Control:** Windows 11's built-in application control, which uses a cloud verdict and code signatures.
- **Virtualization-based security (VBS):** Using the Windows hypervisor to create an isolated environment that stays trusted even if the kernel is compromised.
- **Hypervisor-protected code integrity (HVCI):** Kernel code-integrity checks run inside VBS; called memory integrity in Windows Security.
- **Network category:** The Public or Private label Windows gives a network, which decides the firewall profile.

## Check your answers

1. **Defender isn't acting as the antivirus, so the laptop is unprotected.** Passive mode means Defender expects another product to be primary: it doesn't remediate threats itself. With no other antivirus installed, nothing is blocking malware.
2. **Because exclusion paths tell an attacker exactly where to hide**, so you don't copy them into notes or tickets casually. For each one, ask who added it, when, and why. An exclusion nobody can explain is treated as a possible sign of compromise.
3. **The path and the process name** (or the user). The path tells you what was found and where; the process name tells you what put it there, which leads to how it arrived. The user account tells you whose session to look at.
4. **Because allowlisting doesn't need to recognize the program.** It blocks anything that wasn't approved, so a brand-new program fails simply for being unknown.
5. **Memory integrity (HVCI).** Value 2 in `SecurityServicesRunning` means memory integrity is running inside VBS. The test machine showed `{0}`: VBS running with no security services using it.
6. **App Control was designed as a security feature, applies to the whole device and is still getting new features**, while AppLocker only receives security fixes and doesn't meet the bar for a security feature. AppLocker can still fit when you need different rules for different users or groups on a shared computer, or the same controls on older Windows versions.
7. **Because Private is meant for trusted networks and applies looser rules**, so the laptop exposes more to everyone on the coffee shop's network. An untrusted network should be Public, the strictest profile.
8. **You lose the evidence of what was blocked**, so you can't say whether anything tried to reach the machine. Turn on logging of dropped connections for the profiles you care about, and make sure the log is kept long enough.

**Try it answers.**

1. **Part 1**: on a healthy personal PC every field is `True`, the mode is `Normal` and the security intelligence is a day or two old at most, as on the test machine. Real-time protection or tamper protection off, or a mode other than `Normal` with no other antivirus, is a finding.
2. **Part 2**: the test machine had 11 path exclusions and 1 process exclusion, each of which needs a reason and an owner. `MAPSReporting : 0` or `SubmitSamplesConsent : 2` is also a finding, because it switches off cloud protection or sample submission, and block at first sight needs both.
3. **Part 3**: counts only tell you where to look. A 5001 means real-time protection was turned off at some point, and a 5013 means something tried to change Defender and tamper protection stopped it. Read any of those in full and find out who or what did it.
4. **Part 4**: the test machine showed VBS running, no security services, an enforced kernel policy, user-mode code integrity off, Smart App Control off and no AppLocker rules: no application control. If yours looks the same, the answer to the sentence is no, because only antivirus stands in the way; App Control for Business (or Smart App Control on a personal PC) would change that. A user-mode value of 1 means audit only, which blocks nothing.
5. **Part 5**: the test machine was on a `Public` network with all profiles enabled and `LogBlocked : False` everywhere, which is a finding. The active store should show the documented defaults, Block inbound and Allow outbound, unless a policy changed them.
6. **Part 6**: the rule blocks outbound traffic to one documentation address on every profile, so it can't break real traffic. After `Remove-NetFirewallRule`, a count of 0 proves the cleanup worked.
7. **Part 7**: compared with the test machine, these are findings: real-time protection off, tamper protection off, a running mode other than Normal with no other antivirus, security intelligence more than a few days old, any exclusion you can't explain, an unexplained 5001 or 5013, memory integrity not running, Smart App Control off with no App Control policy, a Private category on a network you don't control, and logging off. The test machine itself had four findings: 12 exclusions (11 path, 1 process) to justify, memory integrity not running, no application control, and no firewall logging. A strong two-sentence answer names one specific value and one specific change, for example: "My most serious finding is that real-time protection is off. I'd turn it on and enable tamper protection so it can't be switched off again."
8. **Part 8**: a strong record shows detection by real-time protection, a 1116 event at the detection time, a 1117 event with `Action: Quarantine`, and PowerShell as the process. Your gap between detection and action will differ; record it as you saw it, without guessing the cause.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Microsoft Learn, [Microsoft Defender Antivirus compatibility](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility): active, passive and EDR block modes, and `AMRunningMode` values, accessed October 30, 2026.
- Microsoft Learn, [MSFT_MpComputerStatus class](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpcomputerstatus): status property definitions, accessed October 30, 2026.
- Microsoft Learn, [Behavior monitoring in Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/behavior-monitor), accessed October 30, 2026.
- Microsoft Learn, [Cloud protection and Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-defender-antivirus), accessed October 30, 2026.
- Microsoft Learn, [Protect security settings with tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection), accessed October 30, 2026.
- Microsoft Learn, [Set-MpPreference](https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference): MAPSReporting, SubmitSamplesConsent and other setting values, accessed October 30, 2026.
- Microsoft Learn, [Configure custom exclusions for Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/configure-exclusions-microsoft-defender-antivirus), accessed October 30, 2026.
- Microsoft Learn, [Review event logs and error codes to troubleshoot Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus): events 1116, 1117, 5001, 5007 and 5013, accessed November 12, 2026.
- EICAR, [Anti-malware test file](https://www.eicar.org/download-anti-malware-testfile/), accessed October 30, 2026.
- MITRE ATT&CK, [Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/): tampering with security tools, including adding Defender exclusions, accessed October 30, 2026.
- Microsoft Learn, [App Control for Business and AppLocker overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview), and [Requirements to use AppLocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker), accessed October 30, 2026.
- Microsoft Support, [What is Smart App Control?](https://support.microsoft.com/en-us/topic/what-is-smart-app-control-285ea03d-fa88-4d56-882e-6698afdb7003), and Microsoft Learn, [Test your app with Smart App Control](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/test-your-app-with-smart-app-control) (the `VerifiedAndReputablePolicyState` values), accessed October 30, 2026.
- Microsoft Learn, [Enable memory integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity): VBS, HVCI and the `Win32_DeviceGuard` values, accessed October 30, 2026.
- Microsoft Learn, [Windows Firewall overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/) and [Set-NetFirewallProfile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile): profiles, default actions and `NotConfigured`, accessed October 30, 2026.
- Microsoft Learn, [Get-NetFirewallProfile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile): the `PolicyStore` values, including `ActiveStore`, accessed November 12, 2026.
- Microsoft Learn, [Microsoft recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules): the vulnerable driver blocklist, on by default since the Windows 11 2022 update, accessed November 17, 2026.
- Microsoft Learn, [Understand App Control script enforcement](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement): App Control and PowerShell Constrained Language Mode, accessed November 12, 2026.
- Microsoft Learn, [Configure block at first sight in Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus): block at first sight and the settings it depends on, accessed November 12, 2026.
- Microsoft Learn, [Microsoft Defender Antivirus security intelligence and product updates and support](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates): monthly platform updates, accessed November 12, 2026.
- Microsoft Learn, [Windows security book: application and driver control](https://learn.microsoft.com/en-us/windows/security/book/application-security-application-and-driver-control): App Control for Business was previously called Windows Defender Application Control, accessed November 17, 2026.
- Microsoft Learn (Windows Server 2012 R2 archive), [Configure the Windows Firewall Log](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/jj717291%28v=ws.11%29): the log's default maximum size is 4,096 KB; on the course's test machine, `Get-NetFirewallProfile` showed `LogMaxSizeKilobytes` 4096 for all three profiles on November 17, 2026, accessed November 17, 2026.

---

Previous: [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5)

[Module 7 overview](00_Module_overview.md)

Next: [Baselines, updates and server roles](07-07_windows-baselines.md) (Lesson 7.7)
