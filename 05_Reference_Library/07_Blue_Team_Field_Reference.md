# Blue team field reference

This page gathers the defensive commands the course already teaches and arranges them by task: identify what you have, protect it, detect trouble, respond to it and recover. Every command below is copied word for word from a lesson, with the comment line the lesson puts above it, and each block names the lesson that teaches it, so you can go back to the full explanation and the lab where you ran it. It is a reference, not a lesson: it adds no new commands, quiz or Mission.

Three parts at the end are written for this page: honey techniques, hex and decoding tips, and the analysis distributions you will meet in the field (SIFT, REMnux and Security Onion). They describe tools and ideas from the sources listed at the bottom; any command there comes from a lesson too.

**How to use it.** Run these only on machines you own or are allowed to examine, such as your own PC and the course's lab VMs ([Safe lab setup](Orientation/01_Safe_Lab_Setup.md)). Many blocks need an administrator PowerShell or `sudo`; the lesson says which. Names like `NAME`, `DC01` or `NSLabTestSvc` come from the lesson's lab: change them to your own. When a block is read-only, it changes nothing; the few that change settings say so in their comment and show the way back.

## Identify: what is on the network and who is on it

### Windows: addresses, names and ports

```powershell
# Show each adapter's link state, address, mask, gateway, DHCP server and DNS servers
ipconfig /all | Select-String "adapter","Description","DHCP Enabled","IPv4 Address","Subnet Mask","Default Gateway","DHCP Server","DNS Servers","Media State"
```

Taught in [Lesson 0.6: Network problems from the help desk chair](../08_Lessons/00_IT_support_fundamentals/00-06_help-desk-network.md), section "From symptom to layer: ipconfig, ping and the order of checks".

```powershell
# Ask DNS for the address of a well-known name
Resolve-DnsName learn.microsoft.com
```

Taught in [Lesson 0.6: Network problems from the help desk chair](../08_Lessons/00_IT_support_fundamentals/00-06_help-desk-network.md), section "Try it".

```powershell
# Test the server's file-sharing port (445), then its remote desktop port (3389), and show the key fields
Test-NetConnection DC01 -Port 445; Test-NetConnection DC01 -Port 3389 -WarningAction SilentlyContinue | Format-List ComputerName, RemotePort, TcpTestSucceeded
```

Taught in [Lesson 0.6: Network problems from the help desk chair](../08_Lessons/00_IT_support_fundamentals/00-06_help-desk-network.md), section "Names, shares and ports: nslookup, net use and Test-NetConnection".

### Windows: the PC, its accounts and its files

```powershell
# Show the PC's name, the signed-in account, its sign-in name, and the systeminfo lines a ticket needs
hostname; whoami; whoami /upn; systeminfo | Select-String "^OS Name","^OS Version","^System Manufacturer","^System Model","^Total Physical Memory","^Domain"
```

Taught in [Lesson 0.5: Windows support tools](../08_Lessons/00_IT_support_fundamentals/00-05_windows-support-tools.md), section "Seeing what a PC is doing: Task Manager, Event Viewer and system information".

```powershell
# List the local accounts with enabled state, SID and last logon time
Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon
```

Taught in [Lesson 7.2: Windows identity: users, SIDs and tokens](../08_Lessons/07_Windows/07-02_windows-identity.md), section "Users, groups and SIDs".

```powershell
# Record its SHA-256 so you can say later exactly which version you installed
Get-FileHash sysmonconfig-export.xml -Algorithm SHA256 | Format-List Algorithm, Hash
```

Taught in [Lesson 14.1: What to log and why](../08_Lessons/14_Logging_SIEM_and_security_operations/14-01_log-sources.md), section "Event-source coverage".

### Active Directory inventory

```powershell
# On a real domain: show jlee's account with its distinguished name and SID
Get-ADUser jlee -Properties DistinguishedName, SID
```

Taught in [Lesson 11.1: Active Directory structure](../08_Lessons/11_Enterprise_directories/11-01_active-directory.md), section "AD DS, domains and forests".

```powershell
# On a real domain: list every member of Domain Admins, following nested groups (-Recursive), by account name
Get-ADGroupMember "Domain Admins" -Recursive | Select-Object SamAccountName
```

Taught in [Lesson 11.1: Active Directory structure](../08_Lessons/11_Enterprise_directories/11-01_active-directory.md), section "Organizational units and groups".

### Linux: addresses, names and hashes

```bash
# One line per interface: name, state, IP addresses
ip -br addr
```

Taught in [Lesson 3.8: Storage, kernel, network and services](../08_Lessons/03_Linux_fundamentals/03-08_linux-system.md), section "Network settings from the shell".

```bash
# Show the order this machine tries name sources in (files = /etc/hosts first, then dns)
grep '^hosts:' /etc/nsswitch.conf
# Show which DNS server this machine asks
grep '^nameserver' /etc/resolv.conf
```

Taught in [Lesson 5.1: DNS](../08_Lessons/05_Core_network_services/05-01_dns.md), section "DNS resolution and records".

```bash
# Read the saved capture: no timestamps (-t), hardware addresses shown (-e), numbers not names (-nn)
tcpdump -t -e -nn -r find-router.pcap 2>/dev/null
```

Taught in [Lesson 4.3: Local networks and switching](../08_Lessons/04_How_data_moves/04-03_switching.md), section "MAC, ARP and Neighbor Discovery".

```bash
# Write one line of release notes to notes.txt
printf 'logtriage 1.0 release notes\n' > notes.txt
# Print the file's SHA-256 digest (64 hex digits) and its name
sha256sum notes.txt
```

Taught in [Lesson 9.1: Encoding, hashing and encryption](../08_Lessons/09_Cryptography_and_PKI/09-01_hashing.md), section "Encoding, hashing and encryption".

The Windows side has no `dig` in the course; `Resolve-DnsName` and `nslookup` (Lesson 0.6) do that job there. On Linux, the [DNS lesson](../08_Lessons/05_Core_network_services/05-01_dns.md) runs `dig` against its own lab server, inside a throwaway network namespace; copy its blocks from there, because they need the lab it builds.

## Protect: settings worth checking before anything happens

### Windows baseline checks

```powershell
# Read the Windows edition, version and build numbers from the CurrentVersion key (UBR = update build revision)
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR
```

Taught in [Lesson 7.7: Baselines, updates and server roles](../08_Lessons/07_Windows/07-07_windows-baselines.md), section "Patching and security baselines".

```powershell
# List installed updates, newest first, and show the first 8 with ID, type and install date
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 8 HotFixID, Description, InstalledOn
```

Taught in [Lesson 7.7: Baselines, updates and server roles](../08_Lessons/07_Windows/07-07_windows-baselines.md), section "Patching and security baselines".

```powershell
# Check whether the SMB1 feature is installed on this running Windows (-Online)
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Select-Object FeatureName, State
# Show the SMB server's protocol, signing and encryption settings
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData, RejectUnencryptedAccess
```

Taught in [Lesson 7.7: Baselines, updates and server roles](../08_Lessons/07_Windows/07-07_windows-baselines.md), section "Patching and security baselines".

```powershell
# Read fDenyTSConnections (1 = Remote Desktop connections refused)
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections | Select-Object fDenyTSConnections
# Check whether the built-in Guest and Administrator accounts are enabled
Get-LocalUser -Name Guest, Administrator | Select-Object Name, Enabled
```

Taught in [Lesson 7.7: Baselines, updates and server roles](../08_Lessons/07_Windows/07-07_windows-baselines.md), section "Patching and security baselines".

```powershell
# Read three LSA settings: no LM hash stored, LM/NTLM level, and LSA protection (RunAsPPL)
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Select-Object NoLMHash, LmCompatibilityLevel, RunAsPPL
# Show drive C:'s BitLocker encryption status, protection and method
Get-BitLockerVolume -MountPoint C: | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod
```

Taught in [Lesson 7.7: Baselines, updates and server roles](../08_Lessons/07_Windows/07-07_windows-baselines.md), section "Patching and security baselines".

### Windows: make sure the logs will be there

```powershell
# Show four logs' settings: enabled or not, maximum size, how many records, and what happens when full (LogMode)
Get-WinEvent -ListLog Security, System, Application, "Microsoft-Windows-PowerShell/Operational" | Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount, LogMode
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Event logs and auditing".

```powershell
# Show the audit policy setting of every subcategory in three categories
auditpol /get /category:"Logon/Logoff","Account Management","Detailed Tracking"
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Event logs and auditing".

This one changes a setting, and saves the old policy first so it can go back (see Recover):

```powershell
# Create C:\NorthstarLab if missing (-Force); Out-Null hides the output
New-Item -ItemType Directory -Force -Path C:\NorthstarLab | Out-Null
# Save the whole current audit policy to a CSV file so it can be put back later
auditpol /backup /file:C:\NorthstarLab\auditpol-backup.csv
# Turn on success auditing for Process Creation (event 4688)
auditpol /set /subcategory:"Process Creation" /success:enable
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Event logs and auditing".

```powershell
# Check the program's digital signature: status, message, and who signed it
Get-AuthenticodeSignature .\Sysmon64.exe | Select-Object Status, StatusMessage, @{n="Signer";e={$_.SignerCertificate.Subject}}
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "PowerShell logging and Sysmon".

### Linux: listening ports, accounts and services

```bash
# List listening (-l) TCP (-t) sockets, with port numbers instead of names (-n)
ss -tln
```

Taught in [Lesson 3.6: Hardening Linux](../08_Lessons/03_Linux_fundamentals/03-06_linux-hardening.md), section "Try it".

```bash
# Show your user ID, your main group and every group you belong to
id
```

Taught in [Lesson 3.2: Users, groups and permissions](../08_Lessons/03_Linux_fundamentals/03-02_linux-permissions.md), section "Users, groups and ordinary permissions".

```bash
# Print the service's hardening settings, with an overall exposure score at the end
systemd-analyze security NAME.service --no-pager
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Try it".

## Detect: questions to ask the logs

### Windows event log queries

```powershell
# Remember the current time, so the search can start from here
$start = Get-Date
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Try it".

```powershell
# Count Security events with ID 4625 (failed sign-in) since $start
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625; StartTime=$start} | Measure-Object
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Key security event IDs".

```powershell
# Show the 5 newest service-installation events (7045) with time and service name (first data field)
Get-WinEvent -FilterHashtable @{LogName="System"; Id=7045} -MaxEvents 5 | Select-Object TimeCreated, @{n="Service";e={$_.Properties[0].Value}}
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Try it".

```powershell
# Count Sysmon's events per event ID
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | Group-Object Id | Select-Object Name, Count
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "PowerShell logging and Sysmon".

```powershell
# Show the newest 6 Critical (1) and Error (2) events in the System log, with their messages
Get-WinEvent -FilterHashtable @{LogName="System"; Level=1,2} -MaxEvents 6 | Format-Table TimeCreated, Id, ProviderName, Message -AutoSize -Wrap
```

Taught in [Lesson 0.5: Windows support tools](../08_Lessons/00_IT_support_fundamentals/00-05_windows-support-tools.md), section "Seeing what a PC is doing: Task Manager, Event Viewer and system information".

The IDs these lessons lean on are 4624 and 4625 (sign-in succeeded and failed), 4688 (process created), 7045 (service installed), and 1102 and 104 (a log was cleared); [Lesson 7.5](../08_Lessons/07_Windows/07-05_windows-logging.md) explains each one, and [Lesson 17.4](../08_Lessons/17_Digital_forensics/17-04_windows-artifacts.md) adds 4698 (a scheduled task was created) in its portal01 case.

### Linux log queries

```bash
# Count the failed password attempts
grep -c "Failed password" sample-auth.log
# Keep the failed lines, print the 4th field from the end ($(NF-3): the address), then sort and count each address
grep "Failed password" sample-auth.log | awk '{print $(NF-3)}' | sort | uniq -c
```

Taught in [Lesson 3.5: Linux logging and auditing](../08_Lessons/03_Linux_fundamentals/03-05_linux-logging.md), section "Linux logs and the journal".

```bash
# Print the last 20 log lines (-n 20) of that service (-u picks the unit)
journalctl -u NAME.service -n 20 --no-pager
# Show the service's state, its unit file and the timer that triggers it
systemctl status NAME.service --no-pager
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Try it".

Before a query becomes an alert, measure it: [Lesson 15.3](../08_Lessons/15_Detection_engineering/15-03_precision-and-recall.md) shows how a threshold trades missed attacks against false alerts, and why a rare event makes even a good rule noisy.

## Respond: live triage

Live triage means looking at a running machine before you decide what to collect or contain. Look first, change nothing, and write down the time and what each command showed. The two tables say where each area is taught; the blocks under them are the commands.

### Windows live triage

| Area | What to look at | Lesson |
|---|---|---|
| System | Name, account, OS and build | 0.5, 7.7 |
| Users | Local accounts, the Administrators group | 7.2 |
| Network | Listening ports, SMB connections | 1.3, 0.6 |
| Processes | Parent and child, the svchost family | 7.4 |
| Services | Account, path, the unquoted path pattern | 7.4 |
| Scheduled tasks | What runs, as whom | 7.4 |
| Autoruns | Run keys, WMI subscriptions | 7.4 |
| Policy and patches | Audit policy, updates | 7.5, 7.7 |
| Logs | Event queries above | 0.5, 7.5 |
| Files and shares | Shares and their paths | 7.3 |

```powershell
# Show who is in the local Administrators group: name, kind of account, where it comes from (PrincipalSource) and SID
Get-LocalGroupMember -Group Administrators | Select-Object Name, ObjectClass, PrincipalSource, SID
```

Taught in [Lesson 7.2: Windows identity: users, SIDs and tokens](../08_Lessons/07_Windows/07-02_windows-identity.md), section "Users, groups and SIDs".

```powershell
# List TCP connections in the Listen state (a program waiting for someone to connect); show only the first 5
Get-NetTCPConnection -State Listen | Select-Object -First 5
```

Taught in [Lesson 1.3: Controls and how defenders think](../08_Lessons/01_Security_orientation/01-03_security-controls.md), section "Try it".

```powershell
# Ask WMI for four core system processes and show each one's ID and its parent's ID
Get-CimInstance Win32_Process -Filter "Name='lsass.exe' OR Name='services.exe' OR Name='wininit.exe' OR Name='smss.exe'" | Select-Object Name, ProcessId, ParentProcessId
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Processes and parent-child relationships".

```powershell
# Group all svchost.exe processes by parent ID and count each group (they should share one parent)
Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" | Group-Object ParentProcessId | Select-Object Count, Name
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Processes and parent-child relationships".

```powershell
# Count services per account they run as, biggest group first
Get-CimInstance Win32_Service | Group-Object StartName | Sort-Object Count -Descending | Select-Object Count, Name
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Services and scheduled tasks".

```powershell
# Find services whose path has no opening quote, contains a space and is not under C:\Windows (the unquoted path pattern)
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -match ' ' -and $_.PathName -notmatch '^(?i)C:\\Windows\\' } | Select-Object Name, StartMode, PathName
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Services and scheduled tasks".

```powershell
# Count scheduled tasks per state (Ready, Disabled, ...)
Get-ScheduledTask | Group-Object State | Select-Object Name, Count
# Show what the ScheduledDefrag task runs (program and arguments)
(Get-ScheduledTask -TaskName ScheduledDefrag).Actions | Format-List Execute, Arguments
# Show which account the task runs as and at what run level
(Get-ScheduledTask -TaskName ScheduledDefrag).Principal | Format-List UserId, RunLevel
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Services and scheduled tasks".

```powershell
# Show the machine-wide Run key: programs started at every user's sign-in
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
# Show your own Run key: programs started at your sign-in
Get-ItemProperty HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Registry and WMI".

```powershell
# List WMI event consumers with their name and type (the class each belongs to)
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Select-Object Name, @{Name='Type'; Expression={$_.CimClass.CimClassName}}
# List the bindings that link a filter to a consumer
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Select-Object Filter, Consumer | Format-List
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Try it".

```powershell
# List every share on this PC with its path and description
Get-SmbShare | Select-Object Name, Path, Description
```

Taught in [Lesson 7.3: Windows permissions](../08_Lessons/07_Windows/07-03_windows-permissions.md), section "Share permissions and UAC".

### Linux live triage

| Area | What to look at | Lesson |
|---|---|---|
| System | Kernel, interfaces | 3.8 |
| Users | Your groups, the account database | 3.2 |
| Network | Listening sockets | 1.3, 3.6 |
| Processes | One process's parent, state and age | 3.4 |
| Services and timers | What starts, and when | 3.4 |
| Autoruns | Timer links, cron folders, crontabs | 3.4 |
| Packages | What is installed, which package owns a file | 3.3, 3.4 |
| Logs | journalctl, auth log counts above | 3.4, 3.5 |
| Files | Recently changed files, hashes | 26.3, 9.1 |

```bash
# Print the running kernel's release
uname -r
```

Taught in [Lesson 3.8: Storage, kernel, network and services](../08_Lessons/03_Linux_fundamentals/03-08_linux-system.md), section "Devices, storage and the kernel".

```bash
# Print root's line from the user account database (seven fields separated by colons)
getent passwd root
```

Taught in [Lesson 3.2: Users, groups and permissions](../08_Lessons/03_Linux_fundamentals/03-02_linux-permissions.md), section "Users, groups and ordinary permissions".

```bash
# Show the process: PID, parent PID, state, elapsed time and program name
ps -o pid,ppid,stat,etime,comm -p $P
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Processes, signals and resources".

```bash
# List the timers set to start at boot
ls /etc/systemd/system/timers.target.wants/
# List the timers waiting right now
systemctl list-timers --no-pager
# List every timer, inactive ones too (--all)
systemctl list-timers --all --no-pager
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Try it".

```bash
# List the units and links added in the administrator's folder
ls /etc/systemd/system/
# List your own user units (this folder may not exist)
ls ~/.config/systemd/user/
# List the cron job folders
ls /etc/cron.d/ /etc/cron.daily/
# List your own crontab, if you have one
crontab -l
# List every installed timer unit file and its enabled state
systemctl list-unit-files --type=timer --no-pager
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Try it".

```bash
# Print the unit file systemd really uses for the timer, under a comment giving its path, plus any drop-ins
systemctl cat logrotate.timer --no-pager
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Services, timers and the journal".

```bash
# Count the installed packages (one per line)
apt list --installed 2>/dev/null | wc -l
```

Taught in [Lesson 3.3: Software and package trust](../08_Lessons/03_Linux_fundamentals/03-03_linux-packages.md), section "Packages and package managers".

```bash
# Ask the package database which package installed logrotate.timer
dpkg -S logrotate.timer
```

Taught in [Lesson 3.4: Processes and services](../08_Lessons/03_Linux_fundamentals/03-04_linux-services.md), section "Services, timers and the journal".

```bash
# List files changed after the marker was made, sorted
find . -newer marker -type f | sort
```

Taught in [Lesson 26.3: Malware behaviors](../08_Lessons/26_Malware_analysis/26-03_malware-behaviors.md), section "Try it".

### Keep the evidence sound

When triage turns into collection, copy first and check the copy, as the acquisition lesson does with a lab image:

```bash
# Copy the source (if=) to a new file (of=), 1 MiB at a time; excl refuses to overwrite, fsync writes to storage before finishing, status=none hides the speed report
dd if=source.img of=working.img bs=1M conv=excl,fsync status=none
# Hash both
sha256sum source.img working.img
```

Taught in [Lesson 17.2: Acquiring disks and memory](../08_Lessons/17_Digital_forensics/17-02_acquisition.md), section "Disk images and write protection".

```bash
# Check the source and the copy against their records
sha256sum -c source.sha256 working-before.sha256
```

Taught in [Lesson 17.2: Acquiring disks and memory](../08_Lessons/17_Digital_forensics/17-02_acquisition.md), section "Try it".

[Lesson 17.2](../08_Lessons/17_Digital_forensics/17-02_acquisition.md) also covers volatile evidence and the order to collect it in, and [Lesson 17.4](../08_Lessons/17_Digital_forensics/17-04_windows-artifacts.md) reads tasks, services, events and network snapshots as evidence.

## Recover: put things back and check them

```powershell
# Put the audit policy back exactly as it was in the backup file
auditpol /restore /file:C:\NorthstarLab\auditpol-backup.csv
```

Taught in [Lesson 7.5: Windows logging and Sysmon](../08_Lessons/07_Windows/07-05_windows-logging.md), section "Event logs and auditing".

```powershell
# Remove the lab service from the Service Control Manager
sc.exe delete NSLabTestSvc
```

Taught in [Lesson 7.4: Processes, services and persistence points](../08_Lessons/07_Windows/07-04_windows-services.md), section "Services and scheduled tasks".

```powershell
# Check the component store for corruption without repairing anything
DISM /Online /Cleanup-Image /CheckHealth
```

Taught in [Lesson 0.5: Windows support tools](../08_Lessons/00_IT_support_fundamentals/00-05_windows-support-tools.md), section "Repair and policy tools: DISM, sfc, chkdsk and gpupdate".

```powershell
# Check every protected system file without repairing anything
sfc /verifyonly
```

Taught in [Lesson 0.5: Windows support tools](../08_Lessons/00_IT_support_fundamentals/00-05_windows-support-tools.md), section "Repair and policy tools: DISM, sfc, chkdsk and gpupdate".

```powershell
# Scan the C: volume online, without taking it offline or fixing anything
chkdsk C: /scan
```

Taught in [Lesson 0.5: Windows support tools](../08_Lessons/00_IT_support_fundamentals/00-05_windows-support-tools.md), section "Repair and policy tools: DISM, sfc, chkdsk and gpupdate".

```powershell
# Reapply all Group Policy settings for this computer and user
gpupdate /force
```

Taught in [Lesson 0.5: Windows support tools](../08_Lessons/00_IT_support_fundamentals/00-05_windows-support-tools.md), section "Repair and policy tools: DISM, sfc, chkdsk and gpupdate".

```bash
# Check (-c): rehash every file listed in SHA256SUMS and compare
sha256sum -c SHA256SUMS
```

Taught in [Lesson 9.1: Encoding, hashing and encryption](../08_Lessons/09_Cryptography_and_PKI/09-01_hashing.md), section "Hashes and HMAC".

A matching checksum proves only that the file matches the reference you hold. [Lesson 9.1](../08_Lessons/09_Cryptography_and_PKI/09-01_hashing.md) shows an attacker rewriting both the file and its checksum, which is why the reference must come from somewhere the attacker can't reach.

## Hex and decoding

Logs and alerts are full of encoded text and raw bytes. These are the conversions the course uses; [CyberChef](Lab_Setup/28_cyberchef.md) does the same jobs in a browser.

```bash
# Run one line of Python (-c): show 200 in binary and hex, and read hex c8 back as a decimal number
python3 -c "print(bin(200), hex(200), int('c8', 16))"
```

Taught in [Lesson 2.1: How computers represent data](../08_Lessons/02_How_computers_work/02-01_data-representation.md), section "Binary and hexadecimal".

```bash
# Take the first 16 bytes (-c 16) of the program file /bin/ls and show them in hex with xxd
head -c 16 /bin/ls | xxd
```

Taught in [Lesson 2.1: How computers represent data](../08_Lessons/02_How_computers_work/02-01_data-representation.md), section "Binary and hexadecimal".

```bash
# Show 2 bytes at offset 1,080 (-s), where ext4 keeps its magic number 0xEF53
xxd -s 1080 -l 2 renamed-source.E01
```

Taught in [Lesson 17.2: Acquiring disks and memory](../08_Lessons/17_Digital_forensics/17-02_acquisition.md), section "Try it".

```bash
# Decode (-d) the Base64 text back to the original; echo only adds a line break after it
printf 'Tm9ydGhzdGFy' | base64 -d; echo
```

Taught in [Lesson 2.1: How computers represent data](../08_Lessons/02_How_computers_work/02-01_data-representation.md), section "Encodings and endianness".

```bash
# Percent-decode the text once, then twice, to see what a double-encoded path hides
python3 -c "import urllib.parse as u; s='%252e%252e%252fconfig.txt'; print(u.unquote(s)); print(u.unquote(u.unquote(s)))"
```

Taught in [Lesson 2.1: How computers represent data](../08_Lessons/02_How_computers_work/02-01_data-representation.md), section "Try it".

```bash
# Pack the number 0x0A000001 as 4 bytes, first little-endian ('<I') then big-endian ('>I'), and print each in hex
python3 -c "import struct; print(struct.pack('<I', 0x0A000001).hex(' ')); print(struct.pack('>I', 0x0A000001).hex(' '))"
```

Taught in [Lesson 2.1: How computers represent data](../08_Lessons/02_How_computers_work/02-01_data-representation.md), section "Encodings and endianness".

```bash
# The same search for UTF-16 little-endian text (-e l), how Windows stores most strings
strings -a -t d -e l portal01-mem.bin | grep -E '203\.0\.113\.|PortalSync'
```

Taught in [Lesson 17.5: Memory forensics](../08_Lessons/17_Digital_forensics/17-05_memory-forensics.md), section "Analyzing a memory image with Volatility 3".

Three habits from these lessons: Base64 is an encoding, not encryption, so anyone can reverse it ([Lesson 9.1](../08_Lessons/09_Cryptography_and_PKI/09-01_hashing.md)); a file's first bytes say what it is better than its name does; and text that has been encoded twice needs decoding twice before you judge it.

## Honey techniques

A honeypot is a system, or a resource on one, built to attract intruders: RFC 4949's definition, which NIST's glossary repeats, gives a web server or a file on a server as examples. Nobody has a real reason to touch it, so any touch is worth a look. That is the property that makes honey useful to a defender: the alert from it has almost no false positives, which is exactly the quality [Lesson 15.3](../08_Lessons/15_Detection_engineering/15-03_precision-and-recall.md) measures.

The same idea works at every size:

- **A decoy file.** MITRE D3FEND (D3-DF) describes a file made available as a local or network resource whose accesses are monitored; its example is a CSV file of decoy credentials placed on a system. D3FEND adds that the file's details (checksums, dates, size, owner) may be adjusted so it looks believable.
- **A decoy credential.** D3FEND (D3-DUC) describes a username and password, local or domain, made to deceive an attacker, with a detection that fires when anyone uses it. Its advice is to tie decoy credentials to a monitored decoy asset and to keep that decoy environment up to date, or it stops looking real.
- **A honeytoken service.** Thinkst's Canarytokens describes its tokens as "like motion sensors" for networks, computers and clouds: you place them where nobody should be looking and get an alert if one is opened.
- **A honeypot sensor.** Security Onion lists intrusion detection honeypots among its features (see below).

The course has not built a honeypot yet. Two lessons hold the pieces: [Lesson 5.4](../08_Lessons/05_Core_network_services/05-04_ssh-and-rdp.md) runs `nc -l` as a pretend server that saves whatever a client sends, inside a throwaway network namespace, and [Lesson 7.5](../08_Lessons/07_Windows/07-05_windows-logging.md) shows how to find one process or one event among thousands. Keep any decoy inside your lab, like every other exercise in the course ([Safe lab setup](Orientation/01_Safe_Lab_Setup.md)): this page describes the idea, and building one is not part of the course yet.

## Analysis distributions

Three free Linux distributions bundle the tools an analyst needs, so you do not have to install them one by one. Each one is large and changes often: check its own page for the current download, its published hash and its system needs before you build it, and verify the hash as [Lesson 9.1](../08_Lessons/09_Cryptography_and_PKI/09-01_hashing.md) shows.

| Distribution | What it is for | Where it fits in the course |
|---|---|---|
| SIFT Workstation (SANS) | Free, open-source incident response and forensic tools for detailed examinations: file systems, evidence image formats, memory images and network evidence. Ships as a VM appliance or installs on Ubuntu, including under WSL. | Module 17 (forensics) |
| REMnux | A Linux toolkit for reverse-engineering and analyzing malicious software: static properties, code analysis, memory forensics, network interactions and malicious documents. Ships as a virtual appliance, an install on Ubuntu, or Docker containers. | Module 26; setup in [REMnux setup](Lab_Setup/30_remnux.md) |
| Security Onion | A free and open platform "built by defenders for defenders": network visibility, host visibility, intrusion detection honeypots, log management and case management, set up with a wizard. | Modules 14 to 16; setup in [Security Onion setup](Lab_Setup/38_securityonion.md) |

Treat each one as a lab machine: keep it on the lab network, take a snapshot before you change it, and never run a malware sample outside the isolated setup its course lesson describes.

## Sources

- IETF RFC 4949 definition of honeypot, as given in the NIST CSRC glossary entry "honeypot" (csrc.nist.gov/glossary/term/honeypot), read December 11, 2026.
- MITRE D3FEND 1.6.0, Decoy File (D3-DF) and Decoy User Credential (D3-DUC) pages (d3fend.mitre.org), read December 11, 2026.
- Thinkst Canarytokens documentation, Introduction (docs.canarytokens.org/guide), read December 11, 2026.
- SANS, SIFT Workstation page (sans.org/tools/sift-workstation), read December 11, 2026.
- REMnux documentation home page (docs.remnux.org), read December 11, 2026.
- Security Onion 2.4 documentation, About (docs.securityonion.net/en/2.4/about.html), read December 11, 2026.
- Every command block: the lesson linked under it.
