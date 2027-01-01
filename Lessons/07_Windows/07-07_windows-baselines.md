# Lesson 7.7: Baselines, updates and server roles

Module 7: Windows · about 100 minutes · status: reviewed · facts checked 2026-11-22

## Why this matters

On May 12, 2017, WannaCry spread across the world through a Windows file-sharing flaw that Microsoft had fixed two months earlier. Every machine it reached was a machine where nobody had installed that fix. You met the full story in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5). The lesson for this module is simpler and harder: most Windows compromises don't need anything clever. They need one missing update or one setting left at an unsafe value.

Northstar has about forty Windows 11 laptops and a few Windows servers. The IT lead can't hand-inspect each one every week, so she needs two things. First, a reliable way to answer "is this machine up to date?" Second, a written standard for how every machine should be configured, so a check is a comparison, not a guess. That standard is a security baseline.

Servers add a third question: what is this machine *for*? A Windows Server can be a domain controller, a DNS server, a file server, a web server or all of them at once. Each role you add opens ports and runs services an attacker can aim at. This lesson teaches you to read a machine's update state, check it against a baseline, record what doesn't match, and choose server roles with the smallest attack surface that still does the job.

## Before you start

This lesson uses ideas from earlier modules:

- Reading PowerShell output as objects and choosing properties with `Select-Object`, from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1).
- The built-in Administrator and Guest accounts and what their well-known RIDs mean, from [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2).
- Least functionality: a system should provide only the capabilities it needs, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Hardening reduces attack surface, and updates on Linux, from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6).
- SMB, SMBv1 and SMB signing, from [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5), and RDP with Network Level Authentication, from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4).

**If you have not read one of these, this is enough to start:**

- [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5): SMB is the protocol Windows uses to share files over a network. SMB signing adds a cryptographic check to each message, so the receiver can tell if someone changed it on the way. It doesn't hide the contents.
- [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1): PowerShell commands output objects with named fields called properties. The pipe `|` passes the objects to the next command. `Select-Object` keeps only the properties you name.

## What you'll be able to do

- Explain how Microsoft ships Windows updates, including Patch Tuesday, cumulative updates and optional preview updates.
- Read a machine's update state with `Get-HotFix`, Windows Update history and the build number, and know the limits of each.
- Explain what a security baseline is and name the main published ones.
- Check a Windows machine against a short baseline and record each deviation with a reason.
- Choose Windows Server roles and an installation option that keep a server's attack surface small.

## Patching and security baselines

### The problem

"Is this laptop patched?" sounds like a yes-or-no question. In practice it has three parts: what Microsoft has released, what this machine has installed, and whether the tools you used to check are telling the whole truth. Then there's a fourth question nobody asks until it's too late: even if the software is current, is it *configured* safely? A fully patched machine with SMBv1 turned on and Remote Desktop open to everyone is still an easy target.

### How Windows updates arrive

A **patch** is a software update that fixes a bug or a vulnerability. Microsoft's release cycle documentation describes a regular rhythm for Windows:

- The **monthly security update** comes out on the second Tuesday of each month, usually at 10:00 AM Pacific Time. Microsoft's release cycle page lists its common names as **Patch Tuesday**, Update Tuesday and "B week" release; this course says Patch Tuesday. In October 2026 that was October 13.
- Monthly security updates are **cumulative updates**: each one includes all earlier fixes, not just the new ones. Microsoft's documentation explains why: "Reliability and vulnerability issues can occur when only a subset of fixes is installed." So you never need last month's update if you have this month's.
- An **optional non-security preview update** usually follows in the fourth week. It previews non-security fixes that the next security update will include. Most organizations treat the security update as mandatory and the preview as optional.
- An **out-of-band** update arrives off schedule, only when a fix can't wait for the next month, and it's cumulative too. On October 26, 2026, for example, Microsoft released a non-security out-of-band update, KB5134133 (build 26300.9725), mainly for machines that can't download certificate updates on their own.

Each update has a Knowledge Base number, such as KB5127648. Installing it raises the machine's build number. Windows 11 version 26H2 has build 26300; the part after the dot, called the update build revision (UBR), goes up with each cumulative update. Microsoft's Windows release health page lists which update produces which build, so the build number is the quickest honest answer to "how current is this machine?" Some managed Enterprise PCs also receive hotpatch updates in the months between baseline updates, which install without a restart; the release information page marks the months that need a restart as "Baseline (Restart)". That's a different use of the word "baseline" from the security baselines below.

Updates also stop. Each Windows 11 version gets monthly updates for a fixed time: 24 months from release for Home and Pro, 36 months for Enterprise and Education. After that, a machine on that version gets no more security fixes until you install a newer version. As of November 2026, Windows 11 version 24H2 Home and Pro have reached end of updates (the October 2026 update was their last), 25H2 Home and Pro get updates until October 12, 2027, and 26H2 Home and Pro until October 10, 2028. So "is this machine up to date?" starts with "is this version still getting updates?"

### Security baselines

Updates fix code. Settings are a separate problem. Windows has thousands of configurable settings, and Microsoft notes there are over 3,000 Group Policy settings for Windows 10 alone. Nobody can reason about each one from scratch.

A **security baseline** is a published set of recommended configuration settings, each with its security reason, that you use as the standard every machine is checked against. Microsoft defines its own baselines as "a group of Microsoft-recommended configuration settings that explains their security implication." The main ones you'll meet:

- **Microsoft Security Baselines**, downloaded in the Security Compliance Toolkit as Group Policy backups you can apply or compare against. Group Policy is Windows's built-in way to push settings to many machines at once; Module 11 covers it. The newest one for Windows 11 is the version 26H2 security baseline, published September 29, 2026. Microsoft enforces a setting in its baseline only "if it mitigates a contemporary security threat and doesn't cause operational issues that are worse than the risks they mitigate." From the October 2026 security update, Microsoft's Windows 11 baselines also turn on Administrator protection, the just-in-time admin token described in [Windows permissions](07-03_windows-permissions.md) (Lesson 7.3).
- **CIS Benchmarks**, consensus-built configuration guides from the Center for Internet Security, including ones for Windows 11 and Windows Server.
- **DISA STIGs** (Security Technical Implementation Guides), configuration guides published by the U.S. Defense Information Systems Agency for Department of Defense systems.

Microsoft recommends starting from a well-known, well-tested baseline rather than inventing your own. You then adjust it for real business needs, and every adjustment gets written down.

A **baseline deviation** is a setting that doesn't match the baseline. A deviation isn't automatically a problem: some are deliberate, with a business reason and an owner. The problem is a deviation nobody knows about. Over time, machines drift: someone enables Remote Desktop to help a colleague and never turns it off, or a software installer changes a setting. That gradual divergence from the baseline is called **configuration drift**, and the only cure is checking again on a schedule.

The picture shows the cycle a baseline sets up: a published standard, your adjusted version, machines that drift, and a check on a schedule.

![The baseline cycle. A published baseline, such as the Microsoft security baseline, a CIS Benchmark or a DISA STIG, becomes the organization's standard, with each exception written down with a reason and an owner. Machines are configured to that standard. Over time they drift: someone turns Remote Desktop on, an installer changes a setting, and each Patch Tuesday moves the update level the standard expects. A check on a schedule reads the real settings and the build, compares them with the standard and records each row as Pass or Deviation. Each deviation gets a next step: fix it, testing first where a change can break things, or accept it as a documented exception. Then the cycle repeats.](assets/07-07-baseline-cycle.svg)

### Worked example: checking NSLAB-PC

These commands ran on a Windows 11 Pro test machine on October 30, 2026, in an Administrator PowerShell window. Every command in this worked example only reads; none changes anything.

**Step 1: what's installed?**

**Windows PowerShell**

```powershell
# List installed updates, newest first, and show the first 8 with ID, type and install date
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 8 HotFixID, Description, InstalledOn
```

```text
HotFixID  Description     InstalledOn
--------  -----------     -----------
KB5121794 Update          10/15/2026 12:00:00 AM
KB5127648 Security Update 10/15/2026 12:00:00 AM
KB5127694 Update          10/15/2026 12:00:00 AM
KB5127647 Security Update 10/14/2026 12:00:00 AM
KB5054156 Update          10/17/2025 12:00:00 AM
```

`Sort-Object InstalledOn -Descending` puts the newest install date first, and `Select-Object -First 8` keeps at most eight rows. Only five came back, so this machine lists just five updates here. Every time reads 12:00:00 AM, so treat `InstalledOn` as a date only.

`Get-HotFix` dates the security update KB5127648 October 15, two days after Patch Tuesday. That looks good, but `Get-HotFix` has a documented blind spot. It reads the Win32_QuickFixEngineering class, which Microsoft says "returns only the updates supplied by Component Based Servicing (CBS)." Updates installed by Windows Installer or the Windows Update site aren't listed. A missing KB here doesn't prove the update is missing, so check a second source.

**Step 2: the Windows Update history.** PowerShell has no built-in cmdlet for this, but the Windows Update programming interface is available to any script. The first line creates a Windows Update session object and stores it in the variable `$s`. A variable is a named holder for an object, and its name starts with `$`. The second line asks that session for an update searcher and stores it in `$q`. `QueryHistory(0, 8)` calls a method on the searcher: start at the first entry and return eight. `Format-Table -AutoSize -Wrap` sizes the columns to fit and wraps long titles instead of cutting them off.

**Windows PowerShell**

```powershell
# Open a Windows Update session through its COM object
$s = New-Object -ComObject Microsoft.Update.Session
# Get the searcher that can read update history
$q = $s.CreateUpdateSearcher()
# Read the 8 newest history entries and show date, result code and title (-Wrap: long titles wrap)
$q.QueryHistory(0, 8) | Select-Object Date, ResultCode, Title | Format-Table -AutoSize -Wrap
```

```text
Date                  ResultCode Title
----                  ---------- -----
10/30/2026 5:49:26 PM          2 Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.41.0) - Current Channel (Broad)
10/30/2026 3:54:29 PM          2 Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.39.0) - Current Channel (Broad)
10/30/2026 1:01:51 PM          2 Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.36.0) - Current Channel (Broad)
10/30/2026 5:44:53 AM          2 Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.33.0) - Current Channel (Broad)
10/30/2026 2:47:06 AM          2 9NRZT3Q9R3DL-Microsoft.WindowsAppRuntime.2
```

(trimmed: three more identical WindowsAppRuntime lines)

`ResultCode` is a number from Microsoft's OperationResultCode list: 0 not started, 1 in progress, **2 succeeded**, 3 succeeded with errors, 4 failed, 5 aborted. Every line here is a 2. The recent entries are Defender's antivirus definitions, which update several times a day, so the operating system's monthly update has scrolled out of the last eight. When you audit for real, ask for more history or filter the titles.

One more detail is worth noticing. These commands ran at about 11:32 AM local time, on a machine seven hours behind UTC, yet the newest entry says 5:49 PM. That pattern fits UTC times. Microsoft's documentation for this property doesn't state a time zone, so confirm it on your own machine before you put these times in a timeline.

**Step 3: the build number, and a trap.**

**Windows PowerShell**

```powershell
# Read the Windows edition, version and build numbers from the CurrentVersion key (UBR = update build revision)
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR
```

```text
ProductName    : Windows 10 Pro
EditionID      : Professional
DisplayVersion : 26H2
CurrentBuild   : 26300
UBR            : 9711
```

The registry says "Windows 10 Pro" on a Windows 11 machine. The same machine's `Get-CimInstance Win32_OperatingSystem` reported `Caption : Microsoft Windows 11 Pro`. This is a long-standing quirk: the registry name was never updated for Windows 11. On Microsoft's Q&A site, a user relaying an answer from Microsoft Developer Support reports that the Windows team kept the old value for compatibility and that Microsoft recommends system APIs such as WMI rather than this registry value.

The build number is the reliable part. Build 26300.9711 is the build that Windows release health lists for the October 2026 security update, KB5127648, which matches Step 1. Release health also lists a newer optional preview, 26300.9818, released October 28. This machine doesn't have it, which is normal for an optional update.

You'll also meet the number 26100 on a 26H2 machine: on this one and on a clean 26H2 test VM, `$PSVersionTable.BuildVersion` and the version of the kernel file `C:\Windows\System32\ntoskrnl.exe` both read `10.0.26100.9711`. The reason is that Microsoft services 24H2, 25H2 and 26H2 together: the same update, KB5127648, is titled "OS Builds 26300.9711, 26200.9711 and 26100.9711", and many files carry the 26100 number on all three versions. The registry build, 26300, is the one that tells you which version is installed, and the one release health lists for it.

**Step 4: check settings against a baseline.** Here is a small set of baseline checks, each tied to something you've already studied.

**Windows PowerShell**

```powershell
# Check whether the SMB1 feature is installed on this running Windows (-Online)
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Select-Object FeatureName, State
# Show the SMB server's protocol, signing and encryption settings
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData, RejectUnencryptedAccess
# Show the SMB client's signing settings and whether insecure guest logons are allowed
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature, EnableInsecureGuestLogons
```

```text
FeatureName : SMB1Protocol
State       : Disabled

EnableSMB1Protocol       : False
EnableSMB2Protocol       : True
RequireSecuritySignature : False
EnableSecuritySignature  : False
EncryptData              : False
RejectUnencryptedAccess  : True

RequireSecuritySignature EnableSecuritySignature EnableInsecureGuestLogons
------------------------ ----------------------- -------------------------
                   False                    True                     False
```

SMBv1, the protocol WannaCry abused, is off: the optional feature's state is Disabled and the server's `EnableSMB1Protocol` is False. Microsoft says Windows 11 doesn't contain the SMBv1 server or client after a clean installation. Insecure guest logons are off.

In these outputs, `RequireSecuritySignature` says whether signing is required and `EnableSecuritySignature` whether it's enabled; a baseline checks the Require setting, because only that one forces signing. `EncryptData : False` means the server doesn't encrypt its sessions by default, and `RejectUnencryptedAccess` only matters when a share is encrypted: it turns away clients that can't encrypt.

SMB signing is the surprise. Microsoft's SMB signing page says Windows 11 version 24H2 Pro, Enterprise and Education "require both outbound and inbound SMB signing," yet this 26H2 Pro machine requires it in neither direction. The output can't tell you why: it could be an upgrade from an older version, a changed setting, or a policy. A baseline check doesn't need to know yet. It records the deviation and someone investigates.

**Windows PowerShell**

```powershell
# Read fDenyTSConnections (1 = Remote Desktop connections refused)
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections | Select-Object fDenyTSConnections
# Show the Remote Desktop firewall rules and whether each is enabled
Get-NetFirewallRule -DisplayGroup "Remote Desktop" | Select-Object DisplayName, Enabled, Direction, Profile
# Check whether the built-in Guest and Administrator accounts are enabled
Get-LocalUser -Name Guest, Administrator | Select-Object Name, Enabled
```

```text
fDenyTSConnections
------------------
                 1

DisplayName                         Enabled Direction Profile
-----------                         ------- --------- -------
Remote Desktop - User Mode (TCP-In)   False   Inbound     Any
Remote Desktop - User Mode (UDP-In)   False   Inbound     Any
Remote Desktop - Shadow (TCP-In)      False   Inbound     Any

Name          Enabled
----          -------
Guest           False
Administrator   False
```

`fDenyTSConnections` set to 1 means Remote Desktop connections are denied, which Microsoft documents as the default, and the matching firewall rules are disabled. The built-in Guest and Administrator accounts are both disabled, so an attacker can't guess their way into accounts whose names everyone knows. Where an organization does need a local administrator account, Windows LAPS, built into Windows since the April 11, 2023 updates, rotates its password automatically on domain-joined or Microsoft Entra-joined machines; Module 11 covers it.

**Windows PowerShell**

```powershell
# Read three LSA settings: no LM hash stored, LM/NTLM level, and LSA protection (RunAsPPL)
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Select-Object NoLMHash, LmCompatibilityLevel, RunAsPPL
# Show drive C:'s BitLocker encryption status, protection and method
Get-BitLockerVolume -MountPoint C: | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod
```

```text
NoLmHash LmCompatibilityLevel RunAsPPL
-------- -------------------- --------
       1                             0

MountPoint       : C:
VolumeStatus     : FullyEncrypted
ProtectionStatus : On
EncryptionMethod : XtsAes128
```

- `NoLmHash : 1` means Windows doesn't store the old LAN Manager hash of passwords, which Microsoft calls "relatively weak and prone to attack." This is the default.
- `LmCompatibilityLevel` controls which versions of NTLM this machine sends and accepts. NTLM is an older Windows challenge-response login protocol, and LAN Manager (LM) is its even older ancestor; Module 10 covers both. The value is empty: nobody has set it on this machine. Microsoft's documentation describes levels 0 to 5, recommends at least 3 ("Send NTLMv2 response only"), and lists the client default simply as "Not defined." A baseline closes that ambiguity by setting it explicitly. Microsoft is also moving away from NTLM: NTLMv1 is removed starting in Windows 11 version 24H2 and Windows Server 2025, all NTLM versions are deprecated, and in early 2026 Microsoft announced a phased plan in which a future major Windows release turns off network NTLM by default.
- `RunAsPPL : 0` means LSA protection is off. The LSA (Local Security Authority) is the Windows process, lsass.exe, that checks logons and holds credentials in memory. LSA protection runs it as a protected process, one that unprotected processes can't read or inject code into, "blocking untrusted LSA code injection and process memory dumping." Microsoft turns it on automatically only for new installations of Windows 11 version 22H2 or later (not upgrades) that are enterprise joined, meaning joined to an organization's Active Directory or Microsoft Entra directory (Module 11), and capable of HVCI. Microsoft also turns on audit mode by default on Windows 11 22H2 and later, which logs plug-ins that would fail to load without blocking them. Don't assume either way: a clean Windows 11 Pro 26H2 test VM that wasn't joined to anything showed `RunAsPPL` 2, LSA protection on (Try it Part 4), so read the value on each machine.
- The system drive is fully encrypted with BitLocker, and protection is on. You'll learn how disk encryption works in Module 9.

**Step 5: record the result.** A baseline check ends in a short table, not a feeling:

| Check | Baseline expects | Found | Result |
| --- | --- | --- | --- |
| Latest security update | October 2026 (26300.9711 or later) | 26300.9711 | Pass |
| SMBv1 | Disabled | Disabled | Pass |
| SMB signing required (server and client) | Required | Not required | **Deviation: investigate** |
| Remote Desktop | Off unless needed | Off, rules disabled | Pass |
| Guest and built-in Administrator | Disabled | Disabled | Pass |
| LM hash storage | Off | Off | Pass |
| LM authentication level | Set to 3 or higher | Not set | **Deviation: set by policy** |
| LSA protection | On | Off | **Deviation: test, then enable** |
| BitLocker on C: | On | On | Pass |

The first row's expected value moves every Patch Tuesday, so a baseline states a rule, not a KB number: the newest monthly security update for the machine's version, read from Microsoft's release history on the day of the check. At the time of writing, for example, that was KB5132061 from November 10, 2026 (build 26300.9974), so this same machine fails the row until it installs that update or a later one.

Three deviations, each with a next step. "Test, then enable" matters: LSA protection can block older drivers and plug-ins, which is exactly the kind of operational issue Microsoft weighs before putting a setting in its baseline. You'll go deeper into rolling updates out in stages, and into handling exceptions, in [Prioritizing and patching](../18_Vulnerability_management/18-04_patching.md) (Lesson 18.4).

### Check your understanding

1. `Get-HotFix` doesn't list a particular update. Why can't you conclude the update is missing, and what would you check instead?
2. Why does Microsoft make monthly security updates cumulative, and what does that mean if a laptop missed last month's update?
3. On NSLAB-PC, SMB signing isn't required even though Microsoft's documentation says Windows 11 Pro 24H2 requires it. What should a baseline review do with that finding?

## Server roles and features

### The problem

Northstar needs a new Windows Server to hold shared research folders. The setup wizard offers dozens of roles, and it's tempting to tick a few extra "in case we need them later." Every one of those ticks adds services that start at boot, ports that listen on the network and code that needs patching every Patch Tuesday, all on a machine whose only job is to share files.

### Roles, role services and features

On Windows Server, functionality comes in three sizes:

- A **server role** is a major job the server performs for other computers on the network, such as being a DNS server or a web server.
- A **role service** is an optional part of a role. The web server role, for example, has separate role services for different kinds of web applications and authentication.
- A **feature** is supporting functionality that isn't a job for other machines, such as a programming framework or a management tool.

Common roles, and what each one exposes:

| Role | What it does | What it exposes |
| --- | --- | --- |
| Active Directory Domain Services (AD DS) | Holds the organization's accounts and passwords; makes the server a domain controller | Kerberos, LDAP, SMB and DNS traffic; the most valuable target on the network (Module 11) |
| DNS Server | Answers name lookups | Port 53; a poisoned or hijacked DNS server misdirects everyone ([DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1)) |
| DHCP Server | Hands out addresses | Ports 67 and 68; a wrong setting misroutes every client ([DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)) |
| File Server | Shares folders over SMB | Port 445; share and file permissions decide who reads what |
| Web Server (IIS) | Hosts websites and web applications | Ports 80 and 443; every web application flaw lives here (Module 21) |
| Hyper-V | Runs virtual machines | Anyone who controls the host controls every guest |
| Remote Desktop Services | Lets many users run desktops on the server | Port 3389; RDP is a common ransomware entry point ([Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4)) |

The rule for choosing is the least-functionality principle from Module 1: install the roles the server's job needs and nothing else. One role per server is a common design because it keeps each server's attack surface small and makes a compromise easier to contain. A file server that's also a domain controller turns a file-sharing flaw into control of every account.

### Server Core

Windows Server offers two installation options. Server with Desktop Experience includes the full graphical desktop. **Server Core** is a minimal installation with no desktop. Microsoft describes it this way: "Server Core has a smaller disk footprint, and therefore a smaller attack surface due to a smaller code base." You manage a Server Core machine remotely or with PowerShell. For servers that don't need a desktop, and most don't, Server Core applies least functionality to the operating system itself.

### Managing roles with PowerShell

On Windows Server, the ServerManager module manages roles. `Get-WindowsFeature` lists roles, role services and features with whether each is installed, and `Install-WindowsFeature` and `Uninstall-WindowsFeature` add and remove them. Microsoft documents `Get-WindowsFeature` for computers "running Windows Server." On a Windows 11 test machine, it doesn't exist:

**Windows PowerShell**

```powershell
# Try the Windows Server feature command (on Windows 11 it doesn't exist and errors)
Get-WindowsFeature
```

PowerShell answers with an error: the term 'Get-WindowsFeature' is not recognized as the name of a cmdlet, function, script file, or operable program. Windows PowerShell prints it in red, with the line and character where it failed.

On a Windows Server, these are the commands you'd use. They aren't shown with output here, because they need a server to run on:

- `Get-WindowsFeature | Where-Object Installed` lists every installed role, role service and feature: `Where-Object Installed` keeps only the objects whose Installed property is True. An installed item that nobody can explain is a finding.
- `Install-WindowsFeature -Name FS-FileServer` adds only the file server role service.
- `Uninstall-WindowsFeature -Name Web-Server` removes the web server role from a server that shouldn't have it.

If you have a Windows Server evaluation VM (Microsoft offers a free 180-day evaluation), try `Get-WindowsFeature | Where-Object Installed` there and compare what you see with the job the server is meant to do.

### Worked example: planning Northstar's file server

The IT lead's request: "A server for shared research folders. Staff need to read and write their team's folder. We'll manage it from the admin workstation."

**Step 1: list the jobs.** One job: share files over SMB to staff. Management happens remotely from the admin workstation at 10.20.30.5.

**Step 2: choose the roles.** File Server only. Not DNS or DHCP, which other servers already provide. Not IIS: nobody asked for a website, and "we might want a web page for the folders" is how unused web servers end up on the internet. Not Remote Desktop Services: administrators manage it remotely with PowerShell, so nobody needs a desktop session on it.

**Step 3: choose the installation option.** Server Core. Nobody sits at this server, and a smaller code base means fewer components to patch and attack.

**Step 4: write it down.** The server's baseline record says: role File Server; installation Server Core; SMBv1 disabled and SMB signing required (from the file-sharing lesson); management from 10.20.30.5 only (enforced by the firewall, as in [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1)). Next month's check runs `Get-WindowsFeature | Where-Object Installed` and compares it with this record. Any extra role is drift.

**Step 5: plan for recovery.** A file server holds data people can't lose, so it needs backups designed for it. Two things on the client test machine show why Windows's built-in recovery features aren't backups. A system restore point is a saved copy of system files and settings that Windows can roll back to. Restore points exist only on client Windows, and Windows allows one per day: when `Checkpoint-Computer`, the cmdlet that creates one, ran again within a day, it printed: "A new system restore point cannot be created because one has already been created within the past 1440 minutes."

Volume shadow copies are point-in-time snapshots of a disk that restore points use, and `vssadmin list shadowstorage`, a command that reports their space, showed them using about 12 GB of the same disk they protect (trimmed output):

```text
   Used Shadow Copy Storage space: 12.1 GB (1%)
   Allocated Shadow Copy Storage space: 12.5 GB (1%)
   Maximum Shadow Copy Storage space: 18.6 GB (1%)
```

Copies kept on the same disk don't survive a failed disk or ransomware that deletes them, so they don't count as backups. You'll design real backups, with recovery targets, in [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).

### Check your understanding

4. Why is "one role per server" a security decision and not just tidiness?
5. A colleague says, "Install the web server role on the file server too; it might be handy later." Using least functionality, explain why not.
6. What does Server Core remove, and why does that matter for patching and attack surface?

## Common mistakes

**Trusting one source for update state.** `Get-HotFix` only lists updates installed through Component Based Servicing, and the registry product name still says Windows 10 on Windows 11. Compare the build number against Microsoft's release health page, and use the update history as a second view.

**Treating a baseline as a one-time project.** A machine that passed in January drifts by June: someone enables Remote Desktop to fix a problem, or an installer changes a setting. Re-run the same checks on a schedule and compare with the written baseline.

**Hiding deviations instead of recording them.** Some deviations are legitimate. A deviation with a reason, an owner and a review date is a decision; an unrecorded one is a weakness nobody knows about. Write every one in the table.

**Applying every baseline setting at once in production.** Settings like LSA protection or requiring SMB signing can break old drivers, devices or file shares. Test on a few machines first, then roll out in stages.

**Installing roles "just in case."** Every unused role is still a set of running services and listening ports that need patching. Install what the server's job needs, choose Server Core where you can, and remove roles nobody can explain.

## Try it

This exercise takes about 40 minutes and has seven parts. Every command only reads; none changes a setting. Parts 1 and 3 run in a normal PowerShell window. Part 4 needs an Administrator window on your own PC or a Windows VM. If you don't have Windows, or you're on a managed work PC where you can't open an Administrator window, use the outputs in this lesson's worked example as your supplied data and do every part on paper.

**Part 1: Read your version and build**

Purpose: find out exactly which Windows 11 version and build you have, from sources that don't mislead you about the name.

Do: in a normal PowerShell window, run:

**Windows PowerShell**

```powershell
# Read version, build and update build revision
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" | Select-Object DisplayVersion, CurrentBuild, UBR
# Show the operating system's full name (Caption)
Get-CimInstance Win32_OperatingSystem | Select-Object Caption
```

Expected: three values like Step 3 of the worked example (there: `26H2`, `26300` and `9711`) and a Caption that says Windows 11 and your edition. Write your build as CurrentBuild.UBR, for example 26300.9711.

If it differs: `25H2` with build 26200, or `24H2` with build 26100, is a different version, not an error; use your own numbers in Part 2. A Caption with "Home" changes some results in Part 4. A Caption that says Windows 10 means this lesson's version facts don't apply: Windows 10 reached end of support on October 14, 2025.

**Part 2: Compare with Microsoft's list**

Purpose: find the newest monthly security update for your version on the day you check, decide whether your build has it, and check that your version still gets updates.

Do: open Microsoft's Windows 11 release information page (listed under Sources). In the top table, find your version and the end-of-updates date for your edition. Then open your version's release history and find the newest row whose update type ends in "B", the monthly security update. Write down its KB number and its build. Then open Microsoft's Security Update Guide (also under Sources), which Microsoft calls "the authoritative source of information for Microsoft security updates." It is organized by CVE and KB numbers and needs no sign-in: search it for that KB number to see the security fixes listed under it.

Expected: one KB number and one build for your version, read from the page on the day you check. Your build is current if its UBR is that row's UBR or higher. Rows marked "D" are optional previews and "OOB" rows are out-of-band updates; you don't need them to count as current. As a worked example, at the time of writing (November 12, 2026) the newest B row for 24H2, 25H2 and 26H2 was KB5132061 from November 10, 2026 (builds 26100.9974, 26200.9974 and 26300.9974). Every Patch Tuesday adds a new B row, so expect a different KB and a higher UBR on your page; the method stays the same. Part 3 then checks that the KB is installed.

If it differs: a lower UBR means your machine is behind: record it as a deviation. On 24H2 Home or Pro the page shows end of updates; that machine got its last update in October 2026, and the fix is to install a newer version, not to wait.

**Part 3: Read the update record two ways**

Purpose: see what each update source shows and what it misses.

Do: in a normal PowerShell window, run:

**Windows PowerShell**

```powershell
# Show the 3 newest installed updates
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 3 HotFixID, Description, InstalledOn
```

```text
HotFixID  Description     InstalledOn
--------  -----------     -----------
KB5132061 Security Update 11/11/2026 12:00:00 AM
KB5132688 Security Update 11/11/2026 12:00:00 AM
KB5127694 Update          10/15/2026 12:00:00 AM
```

Then run the update history query again, this time filtered:

**Windows PowerShell**

```powershell
# Open a Windows Update session
$s = New-Object -ComObject Microsoft.Update.Session
# Get its history searcher
$q = $s.CreateUpdateSearcher()
# Read the whole update history, keep titles like "YYYY-MM Security Update...", and show the newest 3
$q.QueryHistory(0, $q.GetTotalHistoryCount()) | Where-Object Title -like '????-?? Security Update*' | Select-Object -First 3 Date, ResultCode, Title | Format-Table -AutoSize -Wrap
```

```text
Date                   ResultCode Title
----                   ---------- -----
11/11/2026 10:07:04 PM          2 2026-11 Security Update (KB5132061) (26300.9974)
10/14/2026 5:14:29 PM           2 2026-10 Security Update (KB5127648) (26300.9711)
9/16/2026 5:34:27 AM            2 2026-09 Security Update (KB5129195) (26200.9457)
```

The September line ends in build 26200, which is version 25H2: the machine moved to 26H2, build 26300, between those two updates. `GetTotalHistoryCount()` returns how many entries the history holds, so `QueryHistory` reads all of them instead of eight. `Where-Object Title -like '????-?? Security Update*'` keeps only entries whose title starts with a year and month, such as `2026-11`, followed by `Security Update`: `-like` compares text with a pattern, `?` matches exactly one character and `*` matches any characters. That skips the many Defender and app lines you saw in Step 2, and the .NET Framework updates, whose titles put other words before Security Update.

Expected: `Get-HotFix` lists up to three KB numbers, newest first, and one of them should be the security update that matches your build in Part 2. The history shows up to three monthly security updates, each with a KB number and a build in its title and `ResultCode` 2 (succeeded), as on the course's test machine.

If it differs: if the history query prints nothing, the filter matched no titles; run it without the `Where-Object` part to see how your machine words them. On the test machine, entries from 2025 were titled Cumulative Update instead. A `ResultCode` of 4 means an install failed: record it. A KB that appears in the history but not in `Get-HotFix` is the blind spot from Step 1, not a missing update. Remember that the `Date` times may be UTC (Step 2). The two sources can also disagree by a day: this machine's history dates KB5127648 October 14 and `Get-HotFix` said October 15 in Step 1. In a report, say which source a date came from.

**Part 4: Read the baseline settings**

Purpose: collect the settings your baseline check compares.

Do: open PowerShell as Administrator, on your own PC or a Windows VM only, because `Get-WindowsOptionalFeature` doesn't run without elevation: in a normal window it stops with `The requested operation requires elevation.` Every command here still only reads. Run:

**Windows PowerShell**

```powershell
# Check the SMB1 feature's state
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Select-Object State
# Show whether the SMB client requires signing and allows insecure guest logons
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableInsecureGuestLogons
# Read fDenyTSConnections (Remote Desktop refused or not)
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
# Check whether Guest and Administrator are enabled
Get-LocalUser -Name Guest, Administrator | Select-Object Name, Enabled
# Read the LSA protection setting (RunAsPPL)
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Select-Object RunAsPPL
```

On a clean Windows 11 Pro 26H2 test VM (November 12, 2026), in an Administrator window:

```text
   State
   -----
Disabled

RequireSecuritySignature EnableInsecureGuestLogons
------------------------ -------------------------
                    True                     False

fDenyTSConnections : 1
PSPath             : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server
PSParentPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control
PSChildName        : Terminal Server
PSDrive            : HKLM
PSProvider         : Microsoft.PowerShell.Core\Registry

Name          Enabled
----          -------
Guest           False
Administrator   False

RunAsPPL
--------
       2
```

Two values differ from the worked example's test machine, which was upgraded rather than freshly installed: the clean VM requires client signing (`True`), and its `RunAsPPL` is 2, which Microsoft's LSA protection page defines as on without a UEFI lock.

Expected: one result per line, read the same way as Step 4 of the worked example: the SMB1Protocol state; client signing required or not and insecure guest logons; `fDenyTSConnections`, printed with a few extra lines whose names start with PS, because that line has no `Select-Object`; Guest and Administrator with Enabled True or False; and `RunAsPPL`.

If it differs: an error saying the operation requires elevation means the window isn't an Administrator window. On Home edition, `RequireSecuritySignature : False` is Microsoft's documented default, so record it as a deviation with that reason. A blank `RunAsPPL` means nobody set the value: record "not set" rather than guessing. On a managed work PC, your organization's policy may set values that differ from the defaults; that's the policy working, so record them and change nothing. None of these checks reads your antivirus, so a third-party antivirus doesn't change them.

**Part 5: Record the result**

Purpose: turn the readings into a baseline check.

Do: build a table with the same columns as Step 5 of the worked example, one row per check from Parts 2 and 4. In the "Baseline expects" column use the worked example's values, and name the published baseline you'd base a real check on.

Expected: six rows (update level, SMBv1, SMB client signing, Remote Desktop, Guest and Administrator, LSA protection), each marked Pass or Deviation and each backed by a value you captured.

If it differs: a row you can't fill because a command failed gets "Not checked" and the reason. Don't mark it Pass.

**Part 6: Decide the next steps**

Purpose: practice handling deviations the way the worked example does.

Do: for each deviation, write one sentence: what you'd do next, who owns it, and whether you'd test it first.

Expected: every deviation has a next step, and any setting that can break drivers, devices or file shares is tested first.

If it differs: if you found no deviations, write the next step for the worked example's three instead.

**Part 7: Plan a server**

Purpose: practice choosing roles and an installation option.

Do: Northstar wants a server with one job: hand out IP addresses to the lab network with DHCP. Administrators manage it from the admin workstation at 10.20.30.5. Write its baseline record the way Step 4 of the file server worked example does: the roles, the installation option, two roles you'd leave out and why, and the command next month's check runs.

Expected: a record with one role, Server Core, two rejected roles each with a reason, and a check command.

If it differs: if you have a Windows Server evaluation VM, run `Get-WindowsFeature | Where-Object Installed` there and compare the list with your record. On Windows 11 that command doesn't exist, as you saw earlier, so do this part on paper.

## Summary

- Microsoft releases cumulative Windows security updates on the second Tuesday of each month (Patch Tuesday), plus optional preview updates later in the month.
- The build number, checked against Windows release health, is the most reliable answer to "how current is this machine?" `Get-HotFix` misses some updates, and the registry product name says Windows 10 on Windows 11.
- A security baseline is a published standard of recommended settings, such as Microsoft Security Baselines, CIS Benchmarks or DISA STIGs.
- A baseline check compares real settings with the baseline and records every deviation with a reason and a next step.
- Configuration drift means baselines must be re-checked on a schedule.
- Server roles add services and ports; install only what the server's job needs, ideally one role per server.
- Server Core removes the desktop and shrinks the attack surface for servers nobody sits at.

### Key terms

- **Patch:** A software update that fixes a bug or a vulnerability.
- **Patch Tuesday:** Microsoft's monthly security update release on the second Tuesday of each month; also called Update Tuesday or the B week release.
- **Monthly security update:** Microsoft's regular second-Tuesday Windows update containing security and earlier non-security fixes.
- **Cumulative updates:** Updates that include all earlier fixes, so the latest one alone brings a machine up to date.
- **Optional non-security preview update:** A later-month Windows update that previews non-security fixes before the next security update.
- **Security baseline:** A published set of recommended configuration settings, with their security reasons, used as the standard machines are checked against.
- **Baseline deviation:** A setting on a machine that doesn't match the security baseline.
- **Configuration drift:** The gradual divergence of a machine's settings from its baseline over time.
- **Server role:** A major job a Windows Server performs for other computers, such as DNS Server or File Server.
- **Role service:** An optional component of a server role.
- **Feature:** Supporting functionality on Windows Server that isn't a job for other computers.
- **Server Core:** A minimal Windows Server installation option with no desktop and a smaller attack surface.

## Check your answers

1. **Because `Get-HotFix` only shows part of the picture.** It reads Win32_QuickFixEngineering, which lists only updates installed through Component Based Servicing; updates installed by Windows Installer or the Windows Update site aren't returned. Check the build number against Windows release health, and look at the Windows Update history.
2. **Because installing only some fixes causes reliability and security problems.** Each monthly security update contains all earlier fixes, so a laptop that missed last month's update gets those fixes by installing this month's. You don't need to install the missed one first.
3. **Record it as a deviation and investigate.** The output shows what is configured, not why. The review notes the gap between the documented default and what's there, assigns someone to find the cause (an upgrade, a changed setting or a policy), and decides whether to require signing after testing.
4. **Because it limits what one compromise can reach.** A server with one role runs fewer services and listens on fewer ports, so there's less to attack and patch. If it's compromised, the attacker gets that one job, not, for example, the domain controller sharing the same machine.
5. **The server's job is sharing files, and a web server isn't part of that job.** Least functionality says a system should provide only the capabilities it needs. An unused web server is extra code, extra listening ports and extra monthly patches for no benefit, and "handy later" roles are often the ones nobody remembers to secure.
6. **It removes the graphical desktop and other components that common server roles don't need.** Less code means fewer components that can have vulnerabilities, fewer things to patch each month and a smaller attack surface. You manage the server remotely instead.

**Try it answers.**

Your values depend on your machine. Using the worked example's output as supplied data:

1. Version 26H2, build 26300.9711, Caption "Microsoft Windows 11 Pro", while the registry product name says Windows 10.
2. 26H2 Pro gets updates until October 10, 2028, so the version is still serviced. 26300.9711 is the October 2026 security update, KB5127648, which was current when the data was captured on October 30, 2026. Checked later, it's behind whatever the newest B row shows on that day; at the time of writing that was KB5132061 (26300.9974) from November 10, 2026, so it's a deviation: install the newest security update. The missing October preview (26300.9818) and out-of-band update (26300.9725) don't matter.
3. In the supplied data, `Get-HotFix` lists KB5127648 as a Security Update installed October 15, 2026. The eight-entry history in Step 2 shows only Defender and app updates, which is exactly why this part filters for the monthly security updates. On your own machine, the KB in your newest security update title should match the build from Part 1.
4. SMBv1 Disabled, client signing not required, insecure guest logons off, `fDenyTSConnections` 1, Guest and Administrator disabled, `RunAsPPL` 0.
5. Passes: SMBv1, Remote Desktop, Guest and Administrator. Deviations: SMB signing not required, LSA protection off, and, checked after any later Patch Tuesday, the update level. A good "Baseline expects" column names a published source, such as the Microsoft Windows 11 security baseline or the CIS Benchmark for Windows 11.
6. A strong answer tests SMB signing and LSA protection before changing them on every machine: requiring SMB signing can break old file servers or devices, and LSA protection can block old drivers and plug-ins. The update deviation needs no long test cycle, because monthly security updates are the normal, mandatory path. Each deviation gets an owner and a date.
7. Role: DHCP Server only. Installation: Server Core, because nobody sits at it. Left out: DNS Server, because another server already provides it; Web Server (IIS), because nobody asked for a website; Remote Desktop Services, because administrators manage it remotely with PowerShell. Management from 10.20.30.5 only, enforced by the firewall. Next month's check runs `Get-WindowsFeature | Where-Object Installed` and treats any extra role as drift.

On your own PC, a good result is a complete table where every row is backed by output you captured, and every deviation has a next step.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Microsoft Learn, [Windows monthly updates release cycle](https://learn.microsoft.com/en-us/windows/deployment/update/release-cycle): second-Tuesday security updates, cumulative updates and optional preview updates, accessed October 30, 2026.
- Microsoft Learn, [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information): version 26H2 is build 26300; October 2026 security update KB5127648 (26300.9711), out-of-band KB5134133 (26300.9725), preview KB5127936 (26300.9818), November 2026 security update KB5132061 (26300.9974), and end-of-updates dates for each version, accessed November 12, 2026.
- Microsoft Learn, [Windows lifecycle FAQ](https://learn.microsoft.com/en-us/lifecycle/faq/windows): Windows 11 versions are serviced 24 months (Home, Pro) or 36 months (Enterprise, Education) from release, accessed November 12, 2026.
- Microsoft Support, [October 13, 2026 - KB5127648 (OS Builds 26300.9711, 26200.9711 and 26100.9711)](https://support.microsoft.com/help/5127648): one update for 24H2, 25H2 and 26H2; Administrator protection enabled in the Windows 11 security baselines; 24H2 Home and Pro end of updates, accessed November 12, 2026.
- Microsoft Learn, [Get-HotFix](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-hotfix): Win32_QuickFixEngineering returns only CBS updates, accessed October 30, 2026.
- Microsoft Security Response Center, [Security Update Guide FAQs](https://www.microsoft.com/en-us/msrc/faqs-security-update-guide): the [Security Update Guide](https://msrc.microsoft.com/update-guide) is "the authoritative source of information for Microsoft security updates", is organized by CVE and KB numbers, filters by date and product category, and its dashboard needs no sign-in, accessed November 22, 2026.
- Microsoft Learn, [OperationResultCode enumeration](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-operationresultcode): result codes 0 to 5, accessed October 30, 2026.
- Microsoft Q&A, [Windows 11 Product Name in registry](https://learn.microsoft.com/en-us/answers/questions/555857/windows-11-product-name-in-registry): a user relays Microsoft Developer Support's answer that the registry still reports Windows 10 and that WMI or system APIs should be used instead (not official documentation), accessed November 12, 2026.
- Microsoft Learn, [Security baselines](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines): definition, selection criteria and the Security Compliance Toolkit, accessed October 30, 2026.
- Microsoft Security Baselines Blog, [Windows 11, version 26H2 security baseline](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382): published September 29, 2026; the 24H2, 25H2 and 26H2 baselines include settings that enable Administrator protection, accessed November 12, 2026.
- Center for Internet Security, [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks): consensus-based configuration recommendations, including Windows 11 and Windows Server, accessed October 30, 2026.
- Microsoft Learn, [Overview of SMB signing](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing): Windows 11 24H2 Pro, Enterprise and Education require inbound and outbound signing, accessed October 30, 2026.
- Microsoft Learn, [SMBv1 is not installed by default in Windows](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows): no SMBv1 by default since version 1709; Windows 11 has no SMBv1 server or client after a clean installation, accessed November 12, 2026.
- Microsoft Learn, [Set-SmbServerConfiguration](https://learn.microsoft.com/en-us/powershell/module/smbshare/set-smbserverconfiguration) and [Set-SmbClientConfiguration](https://learn.microsoft.com/en-us/powershell/module/smbshare/set-smbclientconfiguration): meanings of the SMB settings shown, accessed October 30, 2026.
- Microsoft Learn, [fDenyTSConnections](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-terminalservices-localsessionmanager-fdenytsconnections): true denies Remote Desktop connections and is the default, accessed October 30, 2026.
- Microsoft Learn, [Network security: LAN Manager authentication level](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level) and [Do not store LAN Manager hash value on next password change](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change), accessed October 30, 2026.
- Microsoft Learn, [Deprecated features in the Windows client](https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features): all NTLM versions deprecated; NTLMv1 removed starting in Windows 11 24H2 and Windows Server 2025, accessed November 12, 2026.
- Windows IT Pro Blog, [Advancing Windows security: Disabling NTLM by default](https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526): Microsoft's phased plan to turn off network NTLM by default in a future major release, accessed November 12, 2026.
- Microsoft Learn, [Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection): RunAsPPL values, when it's enabled automatically, and audit mode, accessed November 12, 2026.
- Microsoft Learn, [Windows LAPS overview](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview): built into Windows since the April 11, 2023 updates; rotates the local administrator password, accessed November 12, 2026.
- Microsoft Learn, [Checkpoint-Computer](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/checkpoint-computer): one restore point per day, client Windows only, accessed October 30, 2026.
- Microsoft Evaluation Center, [Windows Server 2025 evaluation](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025): free 180-day evaluation, accessed October 30, 2026.
- Microsoft Learn, [Get-WindowsFeature](https://learn.microsoft.com/en-us/powershell/module/servermanager/get-windowsfeature) and [What is the Server Core installation option?](https://learn.microsoft.com/en-us/windows-server/administration/server-core/what-is-server-core), accessed October 30, 2026.

---

Previous: [Endpoint protection and application control](07-06_endpoint-protection.md) (Lesson 7.6)

[Module 7 overview](00_Module_overview.md)

Next: [Mission 7](99_Mission.md)
