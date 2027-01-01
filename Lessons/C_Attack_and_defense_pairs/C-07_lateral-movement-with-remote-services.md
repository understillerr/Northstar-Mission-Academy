# Lesson C.7: Lateral movement with remote services

Elective C: Attack and defense pairs · about 90 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

An attacker who lands on one workstation rarely wants that workstation. [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6) defined the next step, lateral movement, as moving from one compromised system to others inside a network, usually with stolen credentials and normal remote-administration protocols. MITRE ATT&CK files it under Remote Services, T1021: adversaries use valid accounts to log into a service that accepts remote connections, then act as the logged-on user. Two of its sub-techniques are built into every Windows server: SMB and the Windows administrative shares (T1021.002) and Windows Remote Management (T1021.006).

Nothing in this attack is malware. The attacker uses the file-sharing protocol and the remote PowerShell feature that administrators use every day, with a real account's real password. That is why this lesson's question is never "was the tool blocked?" but "who signed in, from where, and should that host ever do that?"

This lesson runs the move as a pair. An ordinary user on the Windows 11 VM holds one stolen credential: the password of `srvadmin`, an account that administers a file server. With it, the user maps the server's `C$` share, drops a file there and runs commands on the server over WinRM. You read the trail on both machines, find two events that were missing and why, write a detection, take the stolen password out of use, and then narrow where that account works. The first version of the control fails, and finding out why is part of the lesson.

## Before you start

This lesson builds on these:

- Lateral movement, the protocols it uses and what it looks like in connection logs, from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6).
- Attack paths through a domain and why one administrator's credential on the wrong machine matters, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).
- Event 4624, logon types and the audit policy, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Host firewall rules, profiles and logging dropped packets, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- Atomic Red Team and the rules for running tests safely, from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5).

How an attacker gets an administrator's password in the first place is [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) (credential dumping) and [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) (Kerberoasting). Here you simply type it, as its owner would.

To run the lab yourself you need the lab domain from Mission 11 (the domain controller and the Windows 11 VM joined to it, with an ordinary user), a second Windows machine joined to the domain to move to, Sysmon on both with the configuration from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1), Invoke-AtomicRedTeam installed as [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) shows, and powered-off snapshots of all three VMs. The run used a Windows Server 2025 evaluation as a member server named `NSLAB-SRV01`, with 4 GB of memory, and a domain account `srvadmin` that is in that server's local Administrators group and nowhere else. The domain controller is an unactivated evaluation that shuts itself down after an hour of running ([Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) explains why), so start it last and fit its part into the hour. If you have no VMs, Try it Parts 1 and 2 use the run's records as supplied data in WSL.

**If you turned the Windows hypervisor off to speed up VirtualBox.** Three Windows VMs are slow through the Windows hypervisor ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7)), and some learners switch it off for a lab session. That is optional, and it has a cost: WSL will not start until you switch it back on and restart. Microsoft's BCDEdit page lists the setting as `hypervisorlaunchtype` with the values `Off` and `Auto`, says any change to a boot option requires a restart to take effect, and warns that you might need to suspend BitLocker and Secure Boot before setting BCDEdit options. If you switched it off, switch it back on before Try it Parts 1 and 2, in an Administrator PowerShell window on your own PC:

**Windows PowerShell**

```powershell
# Turn the Windows hypervisor back on at the next start (WSL needs it)
bcdedit /set "{current}" hypervisorlaunchtype auto
# Restart the PC so the boot option takes effect
Restart-Computer
```

After the restart, `(Get-CimInstance Win32_ComputerSystem).HypervisorPresent` prints `True` when the hypervisor is running.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Use a credential over SMB and WinRM as an ordinary user, with an Atomic Red Team test, and say what each gave the attacker.
- Read events 4624, 4672, 4648 and 5140 and Sysmon's process events for the move, on the server and on the workstation, and explain two events that were missing.
- Write a detection for administrator network logons from a host that should never make them, and say what it cannot see.
- Take a stolen administrator password out of use before anything else, and find where it was used.
- Scope a host firewall rule by source address, find out why a control did not hold, and remove the administrative shares without breaking the server's real share.

## Moving to a server with a stolen credential and the trail on both machines

### The problem

Northstar's help desk reset a workstation last week after a malware alert. The security lead wants to know what the intruder could have reached from it before the reset. The workstation's user, Jordan Lee (`jlee`), is an ordinary user. But the person who fixed a printer queue on that workstation a month ago signed in with `srvadmin`, the account that administers the file server. If that password was taken from the workstation, what could it do, and what would the file server's logs say?

### Two built-in doors and one credential

Windows shares every drive with administrators automatically. ATT&CK's description of T1021.002 calls these hidden network shares that are accessible only to administrators, and names `C$`, `ADMIN$` and `IPC$`. `C$` is the whole C: drive. With an administrator's credential, an attacker can read and write any file on the server from across the network, which is also how many tools copy themselves to a target before running.

WinRM is the second door. ATT&CK's T1021.006 describes it as both a Windows service and a protocol that lets a user interact with a remote system, for example run an executable or modify services. PowerShell's `Invoke-Command -ComputerName` uses it. Microsoft's `Enable-PSRemoting` page says PowerShell remoting is enabled by default on Windows Server, and that on servers the firewall rules allow remote access on private and domain networks and, on public networks, only from computers in the same local subnet.

A fresh Windows Server 2025 member server in the lab showed exactly that split in its firewall rules. Before anything was configured, with the server joined to the domain:

```text
Name                           Enabled         Profile Action
----                           -------         ------- ------
WINRM-HTTP-In-TCP                 True Domain, Private  Allow
WINRM-HTTP-In-TCP-PUBLIC          True          Public  Allow
RemoteDesktop-UserMode-In-TCP    False             Any  Allow
ComPlusNetworkAccess-DCOM-In     False             Any  Allow
FPS-SMB-In-TCP                   False             Any  Allow
```

(trimmed of one row, a second SMB rule that was also off) WinRM was reachable from the first minute. Remote Desktop, DCOM and inbound SMB were not: the firewall rule for file sharing was off, so a copy to `\\NSLAB-SRV01\C$` failed with "The network name cannot be found." A server only becomes reachable over SMB when someone makes it a file server. In the lab that was one share, `Reports`, readable by every domain user, and one enabled rule, `FPS-SMB-In-TCP`. That rule opens port 445 for all shares at once, the administrative ones included.

### Worked example: the move

The run was on November 26, 2026. On the Windows 11 VM, `NSLAB\jlee` (medium integrity, no administrator groups) could reach ports 445 and 5985 on the server and could read the `Reports` share, as any user should:

**Windows PowerShell**

```powershell
# Try the server's C: drive share and a remote command as jlee, with no other credential
Get-ChildItem '\\NSLAB-SRV01\C$\Users\Public'; Invoke-Command -ComputerName NSLAB-SRV01 -ScriptBlock { whoami }
```

```text
Get-ChildItem : Access is denied
[NSLAB-SRV01] Connecting to remote server NSLAB-SRV01 failed with the following error message : ...
    + FullyQualifiedErrorId : AccessDenied,PSSessionStateBroken
```

Both doors refuse an ordinary user. Then the stolen credential. `Get-Credential` asks for the password in a box, so it never appears in a command:

**Windows PowerShell**

```powershell
# Hold srvadmin's user name and password in a credential object (the password is typed into a prompt)
$c = Get-Credential NSLAB\srvadmin
# Run Atomic Red Team T1021.002 test 1, "Map admin share", against the server's C$ with that account
Invoke-AtomicTest T1021.002 -TestNumbers 1 -InputArgs @{computer_name='NSLAB-SRV01'; share_name='C$'; user_name='NSLAB\srvadmin'; password=$c.GetNetworkCredential().Password}
# Write a small marker file and copy it onto the server through the mapped share
'stolen-credential test file (FAKE)' | Set-Content $env:TEMP\note.txt; Copy-Item $env:TEMP\note.txt '\\NSLAB-SRV01\C$\Users\Public\note.txt'
# Run commands on the server over WinRM as srvadmin and read the file back
Invoke-Command -ComputerName NSLAB-SRV01 -Credential $c -ScriptBlock { whoami; hostname; Get-Content C:\Users\Public\note.txt }
```

```text
Executing test: T1021.002-1 Map admin share
The command completed successfully.
Exit code: 0
Done executing test: T1021.002-1 Map admin share

nslab\srvadmin
NSLAB-SRV01
stolen-credential test file (FAKE)
```

(trimmed of blank lines) The test's own command is `net use \\NSLAB-SRV01\C$ <password> /u:NSLAB\srvadmin`. The `Invoke-Command` line is the one from Atomic Red Team's T1021.006 test 2, aimed at the server with a credential; as written, that test only targets the machine it runs on. In a few seconds an ordinary user's session wrote a file to a server's system drive and ran programs there as an administrator. Defender had nothing to say: there was no tool to refuse.

### Worked example: the trail on the server

[Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) read event 4624 for a local test account. Here it is the center of the trail. Microsoft's page for 4624 describes logon type 3 as a user or computer logged on to this computer from the network, the Source Network Address as the IP address of the machine from which the logon attempt was performed, and the Elevated Token field as a flag: if "Yes", the session is elevated and has administrator privileges. In the event's raw data the flag is stored as a code, and every elevated logon in this run carried `%%1842`. A second run on November 27, 2026 put the two values side by side: Jordan's ordinary read of the `Reports` share was a type 3 logon carrying `%%1843`, which the event's message text renders as `Elevated Token: No`, and the domain Administrator's connection from the same workstation carried `%%1842`, rendered `Elevated Token: Yes`. As an administrator on the server:

**Windows PowerShell**

```powershell
# Read the last 10 minutes of successful logons and keep srvadmin's: time, type, source address, package, elevated flag
$t = (Get-Date).AddMinutes(-10); Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$t} | ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{T=$_.TimeCreated.ToString('HH:mm:ss'); User=$d.TargetUserName; Type=$d.LogonType; Ip=$d.IpAddress; Pkg=$d.AuthenticationPackageName; Elev=$d.ElevatedToken} } | Where-Object User -eq 'srvadmin' | Sort-Object T | Format-Table -AutoSize
```

```text
T        User     Type Ip             Pkg      Elev
-        ----     ---- --             ---      ----
23:11:11 srvadmin 3    192.168.56.109 Kerberos %%1842
23:11:11 srvadmin 3    192.168.56.109 Kerberos %%1842
23:11:13 srvadmin 3    192.168.56.109 Kerberos %%1842
23:11:14 srvadmin 3    192.168.56.109 Kerberos %%1842
23:11:16 srvadmin 3    192.168.56.109 Kerberos %%1842
23:11:16 srvadmin 3    192.168.56.109 Kerberos %%1842
```

One short action, six logons: an administrator account, over the network, from `192.168.56.109`, which is the workstation. The same ten minutes held six 4672 events for `srvadmin`. Microsoft's page says 4672 is generated for new logons when sensitive privileges are assigned to the session, such as `SeDebugPrivilege` and `SeBackupPrivilege`; it is the server saying "this logon is powerful." Sysmon recorded what the WinRM session ran:

```text
T        Image           Parent          User           Cmd
-        -----           ------          ----           ---
23:11:13 wsmprovhost.exe svchost.exe     NSLAB\srvadmin C:\WINDOWS\system32\wsmprovhost.exe -Embedding
23:11:14 whoami.exe      wsmprovhost.exe NSLAB\srvadmin "C:\WINDOWS\system32\whoami.exe"
23:11:15 HOSTNAME.EXE    wsmprovhost.exe NSLAB\srvadmin "C:\WINDOWS\system32\HOSTNAME.EXE"
```

(one row trimmed: a second `whoami.exe`, with `/groups`, that the run's command also started) `wsmprovhost.exe` is the process the remote PowerShell session ran in, and every program the attacker started is its child. A process tree under `wsmprovhost.exe` is what remote PowerShell looks like on the receiving end.

One event was missing. The count of **Event ID 5140** in those ten minutes was 0, although a share had plainly been used. Microsoft's page titles 5140 "A network share object was accessed" and puts it in the Audit File Share subcategory. On this server `auditpol` showed why:

```text
Object Access
  File Share                              No Auditing
```

Auditing was switched on with `auditpol /set /subcategory:"File Share" /success:enable /failure:enable` and the attack was run again. Still no 5140. The `C$` mapping from the first run was still connected, so the second run made no new connection to the share. Microsoft's page gives two descriptions of when the event is written, "every time network share object was accessed" and "once per session, when first access attempt was made"; the lab matched the second. After `net use \\NSLAB-SRV01\C$ /delete` and a third run:

```text
Count Name
----- ----
    1 srvadmin, 192.168.56.109, \\*\C$
```

The share name is written as `\\*\C$`, the format Microsoft's page gives, with the account and the client's address beside it. Two lessons in one missing event: a log you never enabled records nothing, and a log that writes once per session is silent for an attacker who is already connected when you turn it on.

### Worked example: the trail on the workstation

The workstation has its own account of the same minute. **Event ID 4648** is "A logon was attempted using explicit credentials"; Microsoft's page says it is generated when a process attempts an account logon by explicitly specifying that account's credentials. As an administrator on the Windows 11 VM, the Security log held rows like these for the three runs:

```text
22:11:15 jlee srvadmin NSLAB-SRV01 powershell.exe
22:11:17 jlee srvadmin NSLAB-SRV01 powershell.exe
```

Each row reads: Jordan's `powershell.exe` signed in to `NSLAB-SRV01` as srvadmin. An ordinary user's process presenting an administrator's credential to a server is the attack stated in one line, recorded on the machine it started from.

The two VMs' clocks differed by an hour, 22:11 here and 23:11 on the server for the same seconds. The November 27 run found why. The workstation and the server are set to Pacific time and the domain controller to US Mountain Standard Time, the host's zone, and VirtualBox gives each VM a hardware clock that runs on the host's local time. A machine set to Pacific time takes that for Pacific time, so its clock is an hour fast in UTC until something corrects it. On the server that was the Windows time service, which stepped the clock back one hour about seven minutes after the domain controller came up. Compare order and seconds within a machine, and fix time zones and time sync before you correlate across machines.

Across the three runs, Sysmon's network events on the workstation showed `powershell.exe`, running as `NSLAB\jlee`, connecting to `192.168.56.30` on port 5985 twelve times and on port 445 once. And Sysmon's process events held the Atomic test's command line, shown here with one field replaced:

```text
22:11:12 NSLAB\jlee cmd.exe  /c "net use \\NSLAB-SRV01\C$ <password> /u:NSLAB\srvadmin"
```

In the log itself the password is there in clear text. A password typed on a command line is copied into every log that records command lines, on this machine and in the SIEM it forwards to. The query that produced this output replaced the password before printing it; the log did not. A password that reached a log counts as stolen: everyone who can read the log can use it. Change it.

### Check your understanding

1. As `jlee`, both the share and the remote command were refused. What changed between those refusals and the successful run, and what did not change?
2. The server logged no event 5140 on the first run and none on the second. Give the reason for each.
3. Which single event on the workstation states the attack most directly, and what are its three key fields?

## Detecting admin logons from the wrong host and narrowing where they work

### The problem

The file server has to keep serving the `Reports` share to every user, and its administrators have to keep managing it. So the SOC can't alert on "someone used SMB" or "someone used WinRM", and the server team can't close the ports. ATT&CK's mitigations for these techniques point at where to cut instead: use the host firewall to restrict file sharing communications such as SMB, restrict WinRM to allow communication only to and from specific devices, and consider disabling the Windows administrative shares.

### A detection on who signs in from where

Administrators should manage servers from a small number of known machines. Call each one an **admin host**. Everything the attack did arrived as a network logon with an elevated token from an address that is not an admin host, so that is the rule: event 4624, logon type 3, Elevated Token yes, not a computer account, and a source address outside the list. In the lab the only admin host is the domain controller, `192.168.56.10`. On the server:

**Windows PowerShell**

```powershell
# The addresses administrators are expected to manage this server from
$adminHosts = @('192.168.56.10')
# Last hour of logons: keep network logons (type 3) with an elevated token, by people, from an IPv4 address
$e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddMinutes(-60)} | ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{T=$_.TimeCreated; User=$d.TargetUserName; Type=$d.LogonType; Ip=$d.IpAddress; Elev=$d.ElevatedToken} } | Where-Object { $_.Type -eq '3' -and $_.Elev -eq '%%1842' -and $_.User -notlike '*$' -and $_.Ip -match '^\d+\.\d+\.\d+\.\d+$' }
# Alert on every account and source pair that is not an admin host
$e | Where-Object Ip -notin $adminHosts | Group-Object User,Ip | ForEach-Object { 'ALERT admin network logon from a non-admin host: {0} count={1}' -f $_.Name, $_.Count }
# List the pairs that did come from an admin host, as expected
$e | Where-Object Ip -in $adminHosts | Group-Object User,Ip | ForEach-Object { 'ok   admin network logon from an admin host: {0} count={1}' -f $_.Name, $_.Count }
```

Run at the end of the session, over everything below, it printed:

```text
ALERT admin network logon from a non-admin host: srvadmin, 192.168.56.109 count=23
ALERT admin network logon from a non-admin host: Administrator, 192.168.56.109 count=1
ok   admin network logon from an admin host: srvadmin, 192.168.56.10 count=6
```

(The run's version of the script also printed first and last times; they are left out here because the server's clock was stepped back an hour during the session, as the note on clocks above explains.) The first line is the attack. The second is a true finding nobody planned: while building the lab, the course's own setup copied Sysmon to the server from the workstation, signed in as the domain Administrator. The rule can't tell a careless administrator from an attacker, and it shouldn't: a domain administrator's credential used on a workstation is the exact habit that puts credentials where [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)'s attacker finds them. Account names ending in `$` are computer accounts and are left out. The third line is discussed below, because it is the rule's limit.

### First: take the stolen password out of use

The rule says `srvadmin` was used from Jordan's workstation. Someone else has that password, so the account comes first and the firewall second. In the lab it's the other way round: every test below still uses `srvadmin`'s old password, so you see what each control does by itself. **In the lab, read these blocks now and run them last, after "What stays open". In a real case, run them first.** The order matters:

1. **Save the evidence.** Export the Security and Sysmon logs of the server and the workstation. Keep a copy of `note.txt`.
2. **Disable the account, then give it a new password.** Disabling works at once. A new password alone can leave a short gap: Microsoft says the old one can still work over the network through NTLM for five minutes after a change.
3. **Take the workstation off the network, then end the account's sessions.** A new password doesn't close a connection that is already open. A Kerberos ticket issued earlier can also keep working until it expires, 10 hours after the sign-in by default, and it can open a closed session again.
4. **Close the other ways in.** The attacker was an administrator on the server. Look there for new services, scheduled tasks and accounts. Give the server's local Administrator, Jordan, and every account that was signed in on the server a new password too: an administrator there could have taken them.
5. **Search for past use.** List every machine where `srvadmin` signed in since the workstation was infected, and check each one.

On the domain controller:

**Windows PowerShell**

```powershell
# Stop new sign-ins with the stolen password now
Disable-ADAccount srvadmin
# Set a new long random password, typed into a prompt so it reaches no log
Set-ADAccountPassword srvadmin -Reset -NewPassword (Read-Host -AsSecureString 'New password for srvadmin')
# Show the result: Enabled should be False and PasswordLastSet should be now
Get-ADUser srvadmin -Properties PasswordLastSet | Format-List SamAccountName,Enabled,PasswordLastSet
# List where srvadmin went in the last 45 days (start before the day it signed in on the workstation): every service ticket, by target and source address
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddDays(-45)} | ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{User=$d.TargetUserName; Target=$d.ServiceName; From=$d.IpAddress -replace '^::ffff:',''} } | Where-Object User -like 'srvadmin@*' | Group-Object Target,From | Format-Table Count,Name -AutoSize
```

Output, from a third lab run on December 31, 2026, with the blank lines removed. The step was run last there, after both controls and the setting in "What stays open":

```text
SamAccountName  : srvadmin
Enabled         : False
PasswordLastSet : 12/31/2026 6:41:31 PM
Count Name                        
----- ----                        
    4 NSLAB-SRV01$, 192.168.56.109
```

Four tickets, all for the file server, all from the workstation. On the file server, and on every other machine in that list:

**Windows PowerShell**

```powershell
# End srvadmin's open SMB sessions
Get-SmbSession | Where-Object ClientUserName -like '*\srvadmin' | Close-SmbSession -Force
# End its remote PowerShell sessions
Get-Process wsmprovhost -IncludeUserName -ErrorAction SilentlyContinue | Where-Object UserName -like '*\srvadmin' | Stop-Process -Force
# List the services installed in the last 45 days (event 7045): each one needs an owner who knows it
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-45)} -ErrorAction SilentlyContinue | Format-List TimeCreated,Message
```

In the run, a connection to `IPC$` as `srvadmin` was open when this block ran. Before it, the server's session list named `NSLAB\srvadmin` from `192.168.56.109`. After it, the name was gone, and `net use` on the workstation changed from `OK` to `Disconnected`. The block printed seven services. Here are the first two, with the blank lines removed:

```text
TimeCreated : 11/26/2026 9:44:49 PM
Message     : A service was installed in the system.
              Service Name:  SysmonDrv
              Service File Name:  C:\WINDOWS\SysmonDrv.sys
              Service Type:  kernel mode driver
              Service Start Type:  boot start
              Service Account:  
TimeCreated : 11/26/2026 9:44:49 PM
Message     : A service was installed in the system.
              Service Name:  Sysmon64
              Service File Name:  C:\WINDOWS\Sysmon64.exe
              Service Type:  user mode service
              Service Start Type:  auto start
              Service Account:  LocalSystem
```

Those two are the course's own Sysmon. The other five were drivers and services of Windows and Edge, so none needed a question.

Then the old password was tried again. From the workstation, `net use` answered `System error 1331 has occurred. This user can't sign in because this account is currently disabled.` From the admin host, `Invoke-Command` answered `The user name or password is incorrect.` `Reports` still opened for Jordan.

The ticket list covers Kerberos only, one domain controller's log, and only as far back as that log reaches, so also search the SIEM for 4624 with `srvadmin` on every machine. Then follow up what was done on the server: every program Sysmon shows under `wsmprovhost.exe`, and every file written through `C$`, `note.txt` here. Delete them only after they are saved. Switch the account on again when the search is done, and have its owner use it from the admin host only.

In a real case the password is already dead by now, and the controls below limit what the next stolen one can do.

### The control, first attempt: scope WinRM to the admin host

A firewall rule's **remote address scope** is the set of source addresses the rule applies to. The WinRM rule allowed any source. Before narrowing it, the check that comes first: who really manages this server over WinRM, and from where? The 4624 table above is that inventory. Then, on the server, with dropped packets logged as [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5) did:

**Windows PowerShell**

```powershell
# Allow WinRM only from the admin host, and log dropped packets on every profile
Set-NetFirewallRule -Name WINRM-HTTP-In-TCP -RemoteAddress 192.168.56.10; Set-NetFirewallProfile -All -LogBlocked True
```

The same attack, again, from the workstation:

```text
nslab\srvadmin
```

It still worked. The firewall log agreed: `drops from 192.168.56.109 to port 5985: 0`. A control that was applied without error and changed nothing is the most dangerous kind, because the change ticket says "done." Listing every enabled rule that covers the port, with the profile the network was actually on, showed why:

**Windows PowerShell**

```powershell
# Show which network profile is in force, then every firewall rule for local port 5985 with its profiles and remote addresses
Get-NetConnectionProfile | Format-Table InterfaceAlias,NetworkCategory -AutoSize; Get-NetFirewallPortFilter | Where-Object { $_.LocalPort -contains '5985' } | ForEach-Object { $r = $_ | Get-NetFirewallRule; [pscustomobject]@{Name=$r.Name; Enabled=$r.Enabled; Profile=$r.Profile; Remote=(($r | Get-NetFirewallAddressFilter).RemoteAddress -join ',')} } | Format-Table -AutoSize
```

```text
InterfaceAlias NetworkCategory
-------------- ---------------
Ethernet                Public

Name                     Enabled         Profile Remote
----                     -------         ------- ------
WINRM-HTTP-In-TCP           True Domain, Private 192.168.56.10
WINRM-HTTP-In-TCP-PUBLIC    True          Public LocalSubnet
```

Two rules, not one. The rule that was scoped applies on the Domain and Private profiles. But in that session the server had been started before the domain controller, and its network was on the Public profile, where the second rule applies: the one Microsoft's page describes, allowing remote access from computers in the same local subnet. The workstation is in the same subnet. When the server was first built, with the domain controller already up, the same adapter had read `DomainAuthenticated`. The November 27 run repeated both cases on purpose. Started before the domain controller, the server's adapter read `Unidentified network`, Public, and it still read Public 24 minutes after the domain controller had come up. Restarted with the domain controller running, it read `ad.lab.test`, DomainAuthenticated. In this lab the profile didn't correct itself while the server stayed up: a server that starts while its domain controller is unreachable stays on the Public rules until its network is identified again, here by a restart.

### The control, fixed, and the second door

**Windows PowerShell**

```powershell
# Scope both WinRM rules, whatever profile the network is on, to the admin host
Get-NetFirewallRule -Name WINRM-HTTP-In-TCP* | Set-NetFirewallRule -RemoteAddress 192.168.56.10
```

The attack again:

```text
[NSLAB-SRV01] Connecting to remote server NSLAB-SRV01 failed with the following error message : WinRM cannot
complete the operation. ...
    + FullyQualifiedErrorId : WinRMOperationTimeout,PSSessionStateBroken
```

```text
drops from 192.168.56.109 to port 5985: 5
2026-11-26 22:20:50 DROP TCP 192.168.56.109 192.168.56.30 64842 5985 52 S 2020521824 0 65535 - - - RECEIVE 4
```

WinRM from the workstation now times out, and each try is a `DROP` line with the workstation's address. But the same command also listed `\\NSLAB-SRV01\C$\Users\Public`, `note.txt` included. SMB is a separate door, and its port can't be scoped the same way: every user needs port 445 for `Reports`. What can go is the administrative shares themselves. Microsoft's article on removing them gives the registry value `AutoShareServer` under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, type `REG_DWORD`: when it is 0, Windows does not automatically create administrative shares, and the Server service must be stopped and started. The same article says this does not apply to `IPC$` or to shares you create manually, and that Microsoft generally recommends you don't modify these special shares, so test what depends on them first. Software deployment, backup agents and some management tools use `C$` and `ADMIN$`.

**Windows PowerShell**

```powershell
# Tell the Server service not to create C$ and ADMIN$, restart it, and list the shares that remain
New-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters -Name AutoShareServer -PropertyType DWord -Value 0 -Force | Out-Null; Restart-Service LanmanServer -Force; Get-SmbShare | Format-Table Name,Path -AutoSize
```

```text
Name    Path
----    ----
IPC$
Reports C:\Shares\Reports
```

The Atomic test once more, then the real share:

```text
Executing test: T1021.002-1 Map admin share
System error 67 has occurred.
The network name cannot be found.
Exit code: 2

Q3 report (FAKE lab data)
```

The two paths tested, `C$` and WinRM, are closed to the workstation, and the server still does its job. But `IPC$` is not closed, and it is still open to an administrator.

### What stays open: the service manager behind IPC$

The share list above still shows `IPC$`. It holds no files. Windows uses it to reach **named pipes**, which let a program on one machine talk to a program on another over SMB. One of them matters here. Microsoft's protocol document for the service manager, the part of Windows that starts and creates services, gives its address as `\PIPE\svcctl`. Microsoft's page on services says the service manager can be reached over TCP and over named pipes, and that a client falls back to the pipe when a firewall lets only that through. An administrator who reaches it can create a service, and a service can run any program as SYSTEM. So with port 445 open, the stolen password can still be enough to take over the server.

Microsoft's page names a setting for this: the registry value `DisableRemoteScmEndpoints`, type `REG_DWORD`, under `HKLM\SYSTEM\CurrentControlSet\Control`. Set to 1, and after a restart, it turns off remote access to the service manager over both TCP and named pipes. The same page says remote administration and monitoring tools use that access, so find out which of yours do before you change it. It also closes the service manager only. Other remote management answers over named pipes too, so the server is still not closed to this password. Both were tested in the third lab run, on December 31, 2026. From the workstation, in Jordan's session, with `srvadmin` enabled and both controls in place:

**Windows PowerShell**

```powershell
# Sign in to IPC$ as srvadmin; the * makes net use ask for the password
net use \\NSLAB-SRV01\IPC$ * /user:NSLAB\srvadmin
# Ask the server's service manager for one service; this only reads
sc.exe \\NSLAB-SRV01 query LanmanServer
# Show the result code: 0 means the service manager answered
"exit code: $LASTEXITCODE"
# Close the connection again
net use \\NSLAB-SRV01\IPC$ /delete
```

Output, with the blank lines removed. In the run a script put the lab password in place of the `*`, so no prompt appeared and the prompt itself wasn't tested. Don't do that with a real password: it ends up in every log that holds command lines.

```text
The command completed successfully.
SERVICE_NAME: LanmanServer 
        TYPE               : 20  WIN32_SHARE_PROCESS  
        STATE              : 4  RUNNING 
                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0
exit code: 0
\\NSLAB-SRV01\IPC$ was deleted successfully.
```

The service manager answered the stolen account from the workstation, with `C$` gone and WinRM closed. The answer can take more than 20 seconds, while the client gives up on TCP.

If yours prints access denied (5), don't conclude that the path is closed. Microsoft's page says TCP doesn't carry the account you gave to `net use`. So TCP got through, and the query went in as Jordan. The page shows how to make the client use the pipe, with the registry value `SCMApiConnectionParam`. The run didn't need it, so this lesson hasn't tested it.

Now set the value on the server and repeat the test:

**Windows PowerShell**

```powershell
# Turn off remote access to the service manager, over TCP and over named pipes
New-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control -Name DisableRemoteScmEndpoints -PropertyType DWord -Value 1 -Force | Out-Null
# Restart the server so the setting takes effect
Restart-Computer
```

Output of the same test after the restart, with the blank lines removed:

```text
The command completed successfully.
[SC] OpenSCManager FAILED 1722:
The RPC server is unavailable.
exit code: 1722
\\NSLAB-SRV01\IPC$ was deleted successfully.
```

`IPC$` still accepts `srvadmin`, but the service manager no longer answers. `Reports` still opened for Jordan. Last, run the blocks from "First: take the stolen password out of use".

That is why the account came first. Once the account is disabled and its sessions are ended, none of these paths opens for the stolen password. A ticket the intruder already holds can still open them until it expires, 10 hours at most by default. That is why the workstation comes off the network before the sessions are ended.

### Worked example: what still works, and what is still seen

Task 6 of the Mission asks for a procedure the lesson's control wasn't built for. Here it is the simplest one: the same stolen credential, used from the admin host. On the domain controller, as its administrator, with srvadmin's password typed into the prompt:

**Windows PowerShell**

```powershell
# From the allowed admin host, run a command on the server as srvadmin
$c = Get-Credential NSLAB\srvadmin; Invoke-Command -ComputerName NSLAB-SRV01 -Credential $c -ScriptBlock { whoami; hostname }
```

```text
nslab\srvadmin
NSLAB-SRV01
```

It works, as it must: this is the path real administrators use. Those are the six logons the detection marked `ok`. The control did not make the credential safe, so a stolen password has to be changed now, whatever the firewall does. What the control did is move the question from "which of 500 workstations can use it" to "who can reach the one admin host", which is a smaller and better-guarded place to defend. It is why admin hosts get the strictest rules in the building.

And the blocked workstation is still visible. In the five minutes after both controls, the server logged seven more network logons for srvadmin from `192.168.56.109` and a 5140 for `\\*\IPC$`: SMB still authenticates the account before it finds there is no `C$` to give. The November 27 run looked for an event that names the refused share and found none. With File Share auditing on for success and failure, each refused `C$` attempt (system error 67 on the client) left one success 5140 for `\\*\IPC$` and one SMBServer Connectivity event 4000 for `IPC$`: no failure event, and no line naming `C$`. That run made the attempt as the domain Administrator from the workstation, not as srvadmin. The detection kept alerting, and it was right to. Here the seven logons were this lesson's own tests. In a real case, treat an elevated logon and a 5140 for `IPC$` from a host that is not an admin host as an active use of the credential. The `sc.exe` query of December 31 left the same two, so this is also what someone reaching the service manager through `IPC$` looks like. Check that the account is disabled, and look for new services on the server (event 7045, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)). One more detail from the same query: the 5140 events for `Reports` in the run named `srvadmin`, not `jlee`. Once the workstation had a connection to the server as srvadmin, its reads of the ordinary share traveled under that identity too.

The picture puts the three machines, the two doors and the three changes on one page.

![The three machines of the lateral movement lab run of November 26, 2026, the two doors into the server, and what each control changed. On the left the workstation, 192.168.56.109, where jlee's PowerShell holds the stolen srvadmin credential. In the middle the file server NSLAB-SRV01, 192.168.56.30, with two doors. Door 1 is SMB on port 445, which serves the Reports share to every user and, for administrators, the hidden shares C$ and ADMIN$. Door 2 is WinRM on port 5985, which has two firewall rules: one for the Domain and Private profiles and one for the Public profile that allows the local subnet. On the right the admin host, the domain controller DC01 at 192.168.56.10. Before the controls, both doors let srvadmin in from the workstation. The first control scoped only the Domain and Private WinRM rule to the admin host and changed nothing, because the server's network was on the Public profile. Scoping both WinRM rules made the workstation's WinRM time out, with DROP lines in the firewall log. Setting AutoShareServer to 0 removed C$ and ADMIN$ and left Reports working. IPC$ stays, and it is still open to an administrator. On December 31, 2026, DisableRemoteScmEndpoints set to 1 closed the service manager behind it. The same credential still works from the admin host. In a real case the account is disabled and gets a new password before any of these changes. The server's log kept showing type 3 logons with an elevated token from the workstation's address after both controls](assets/c-07-two-doors.svg)

The cleanup restored all three VMs to their snapshots, which undid the firewall scopes, the audit setting and the registry value.

### Check your understanding

4. The first control was applied without an error and the attack still worked. What was the cause, and which command would have shown it before the change?
5. Why can't port 445 on this server be scoped to the admin host the way port 5985 was?
6. The stolen credential still works from the domain controller and the detection prints `ok`. Is the control worthless? Explain.

## Common mistakes

**Looking for an attack tool.** Nothing here was malware. `net use`, `Copy-Item` and `Invoke-Command` are what administrators run. The signal is the pairing of account, source and destination, not the program.

**Closing doors and leaving the password alive.** The firewall limits where a stolen password works. Only disabling the account or setting a new password ends it. Do that first, then end its sessions and look for where else it was used.

**Trusting a control because the command succeeded.** `Set-NetFirewallRule` returned no error and changed nothing that mattered, because WinRM had a second rule for the Public profile. List every enabled rule for the port, check `Get-NetConnectionProfile`, run the attack again after every control, and read the drop log for proof.

**Expecting a share event without the audit setting.** File Share auditing was "No Auditing" on a fresh server. Even when on, 5140 was written once per session here, so an existing connection stays quiet.

**Putting a password on a command line.** The Atomic test's `net use` line went into Sysmon's log with the password in it. Use a credential prompt, treat any log that holds command lines as holding secrets, and change every password you find in one.

## Try it

This exercise takes about 40 minutes. Parts 1 and 2 run in WSL as your ordinary user, in the folder `~/mClab/lateral`. They use Python 3 and `jq` (from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5)) on records copied from this lesson's run plus a few made-up ones. Part 3 is optional and needs the lab domain and a second Windows machine.

**Part 1: Find the administrator who signed in from the wrong place**

Purpose: run the lesson's detection on a small set of logon records and see what it flags, what it passes and what it ignores.

Do: write the detector and fifteen records. Seven are from the run (marked `run`); eight are made up to exercise the filter (marked `sample`).

**Linux**

```bash
# Make the folder and move into it
mkdir -p ~/mClab/lateral && cd ~/mClab/lateral
# Write lateral.py: elevated network logons by account and source, alerting when the source is not an admin host
cat > lateral.py <<'EOF2'
import json, sys
from collections import defaultdict
# Network logons (type 3) with an elevated token, by account and source address.
# An administrator signing in over the network from a host that is not an admin host is the alert.
ADMIN_HOSTS = {'192.168.56.10'}
seen = defaultdict(list)
for line in open(sys.argv[1]):
    e = json.loads(line)
    if e['id'] != 4624 or e['type'] != 3 or not e['elevated'] or e['user'].endswith('$'):
        continue
    seen[(e['user'], e['ip'])].append(e['t'])
for (user, ip), times in sorted(seen.items()):
    flag = 'ok   ' if ip in ADMIN_HOSTS else 'ALERT'
    print(f'{flag} {user} from {ip} count={len(times)} first={min(times)} last={max(times)}')
EOF2
# Write fifteen logon records: seven from the lab run, eight made-up samples
cat > logons.jsonl <<'EOF2'
{"src":"run","t":"23:11:11","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"run","t":"23:11:11","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"run","t":"23:11:13","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"run","t":"23:11:14","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"run","t":"23:11:16","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"run","t":"23:11:16","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"run","t":"21:43:48","id":4624,"user":"Administrator","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
{"src":"sample","t":"23:40:02","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.10","pkg":"Kerberos","elevated":true}
{"src":"sample","t":"23:40:03","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.10","pkg":"Kerberos","elevated":true}
{"src":"sample","t":"23:40:05","id":4624,"user":"srvadmin","type":3,"ip":"192.168.56.10","pkg":"Kerberos","elevated":true}
{"src":"sample","t":"23:30:10","id":4624,"user":"jlee","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":false}
{"src":"sample","t":"23:30:41","id":4624,"user":"jlee","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":false}
{"src":"sample","t":"23:31:00","id":4624,"user":"NSLAB-WS07$","type":3,"ip":"192.168.56.115","pkg":"Kerberos","elevated":true}
{"src":"sample","t":"23:32:15","id":4624,"user":"srvadmin","type":2,"ip":"127.0.0.1","pkg":"Negotiate","elevated":true}
{"src":"sample","t":"23:33:20","id":4672,"user":"srvadmin","type":3,"ip":"192.168.56.109","pkg":"Kerberos","elevated":true}
EOF2
# Run the detector
python3 lateral.py logons.jsonl
```

```text
ALERT Administrator from 192.168.56.109 count=1 first=21:43:48 last=21:43:48
ok    srvadmin from 192.168.56.10 count=3 first=23:40:02 last=23:40:05
ALERT srvadmin from 192.168.56.109 count=6 first=23:11:11 last=23:11:16
```

Expected: the three lines above. Fifteen records went in and ten were counted. Name the five that were skipped and the test in the code that skipped each. Which output line would you be least able to judge from this file alone, and what would you go and ask?

If it differs: `KeyError` means a record lost a field while pasting; if Jordan appears, check that `"elevated":false` has no quotes around `false`.

**Part 2: Why the first control did nothing**

Purpose: model the two WinRM rules and the profile in force, and see the gap as a table.

Do: write the three states of the server's rules from the lesson and a script that asks, for each profile and source, which rule (if any) lets the connection in.

**Linux**

```bash
# Move into the lab folder
cd ~/mClab/lateral
# Write fw.py: for each state, profile and source, list the enabled rules that allow the connection
cat > fw.py <<'EOF2'
import ipaddress, json, sys
# Which sources may reach a port, given the firewall rules and the network profile in force?
SERVER_NET = ipaddress.ip_network('192.168.56.0/24')
def matches(remote, src):
    if remote == 'Any':
        return True
    if remote == 'LocalSubnet':
        return ipaddress.ip_address(src) in SERVER_NET
    return src == remote
def allowed(rules, profile, src):
    # A connection is allowed if any enabled rule for this profile matches its source
    return [r['name'] for r in rules if r['enabled'] and profile in r['profiles'] and matches(r['remote'], src)]
states = json.load(open(sys.argv[1]))
for state in states:
    print(state['label'])
    for profile in ('Domain', 'Public'):
        for src in ('192.168.56.10', '192.168.56.109'):
            by = allowed(state['rules'], profile, src)
            print(f'  profile={profile:6} source={src:14} ' + ('ALLOWED by ' + ', '.join(by) if by else 'blocked'))
EOF2
# Write the rules as the server had them at three moments of the run
cat > winrm-rules.json <<'EOF2'
[
 {"label": "1. As installed",
  "rules": [
   {"name": "WINRM-HTTP-In-TCP", "enabled": true, "profiles": ["Domain", "Private"], "remote": "Any"},
   {"name": "WINRM-HTTP-In-TCP-PUBLIC", "enabled": true, "profiles": ["Public"], "remote": "LocalSubnet"}]},
 {"label": "2. After scoping the first rule",
  "rules": [
   {"name": "WINRM-HTTP-In-TCP", "enabled": true, "profiles": ["Domain", "Private"], "remote": "192.168.56.10"},
   {"name": "WINRM-HTTP-In-TCP-PUBLIC", "enabled": true, "profiles": ["Public"], "remote": "LocalSubnet"}]},
 {"label": "3. After scoping both rules",
  "rules": [
   {"name": "WINRM-HTTP-In-TCP", "enabled": true, "profiles": ["Domain", "Private"], "remote": "192.168.56.10"},
   {"name": "WINRM-HTTP-In-TCP-PUBLIC", "enabled": true, "profiles": ["Public"], "remote": "192.168.56.10"}]}
]
EOF2
# Print the table
python3 fw.py winrm-rules.json
```

```text
1. As installed
  profile=Domain source=192.168.56.10  ALLOWED by WINRM-HTTP-In-TCP
  profile=Domain source=192.168.56.109 ALLOWED by WINRM-HTTP-In-TCP
  profile=Public source=192.168.56.10  ALLOWED by WINRM-HTTP-In-TCP-PUBLIC
  profile=Public source=192.168.56.109 ALLOWED by WINRM-HTTP-In-TCP-PUBLIC
2. After scoping the first rule
  profile=Domain source=192.168.56.10  ALLOWED by WINRM-HTTP-In-TCP
  profile=Domain source=192.168.56.109 blocked
  profile=Public source=192.168.56.10  ALLOWED by WINRM-HTTP-In-TCP-PUBLIC
  profile=Public source=192.168.56.109 ALLOWED by WINRM-HTTP-In-TCP-PUBLIC
3. After scoping both rules
  profile=Domain source=192.168.56.10  ALLOWED by WINRM-HTTP-In-TCP
  profile=Domain source=192.168.56.109 blocked
  profile=Public source=192.168.56.10  ALLOWED by WINRM-HTTP-In-TCP-PUBLIC
  profile=Public source=192.168.56.109 blocked
```

Expected: the three headings and twelve result lines above. Which single line is the gap the lab hit? In state 2, would the control have looked like it worked if the server had been on the Domain profile that day, and what does that say about testing a control once? A workstation at `10.20.30.17`, outside the server's subnet, is not in this table: what would state 1 do with it on each profile?

If it differs: an `ipaddress` error means an address was mistyped; a line that should be `blocked` but isn't usually means `"remote"` kept its old value in state 2 or 3.

**Part 3: Run the pair yourself (optional, lab domain and a second Windows machine)**

Purpose: reproduce the move, both trails, the failed and fixed control and the second procedure on your own lab.

Do: take powered-off snapshots of the domain controller, the Windows VM and the member server. Create a domain account that is in the member server's local Administrators group only, share one folder on the server for all users and enable the SMB firewall rule. As your ordinary user on Windows, confirm `C$` and `Invoke-Command` are refused, then put the administrator's credential in `$c` with `Get-Credential`, run T1021.002 test 1 with it, copy a file through `C$` and run `Invoke-Command` with `-Credential $c`. On the server, read 4624 and 4672 for the account, Sysmon's children of `wsmprovhost.exe`, and count 5140; switch File Share auditing on, disconnect the mapping, run again and read 5140. On the workstation, read 4648. Run the detection. Check `Get-NetConnectionProfile` and every rule for port 5985, scope them to your admin host with drop logging on, and run the attack again. Set `AutoShareServer` to 0, restart the Server service and run it again. Then use the credential from the admin host. Last, disable the account, set a new password and try the old one once more from both machines. Shut the domain controller down from its console and restore all three snapshots.

Expected: refusals as the ordinary user; success with the credential; type 3 elevated logons from the workstation's address; no 5140 until auditing is on and the connection is new; a timeout and `DROP` lines after the WinRM scope; error 67 after the shares are removed; success from the admin host; a refusal from both machines once the account is disabled.

If it differs: if the scoped WinRM rule changes nothing, you have found this lesson's gap: check the profile and the second rule. If `C$` is refused even with the credential, the server's SMB rule may still be off; `Test-NetConnection` to port 445 tells you.

## Summary

- With one administrator's password, an ordinary user mapped a server's `C$` share with an Atomic Red Team test, wrote a file there and ran commands over WinRM as that administrator. No malware was involved.
- The server recorded type 3 logons with an elevated token from the workstation's address, a 4672 for each, and `wsmprovhost.exe` starting the attacker's programs.
- Event 5140 was missing twice: first because File Share auditing was off, then because the share was already connected.
- The workstation recorded event 4648, an ordinary user's process using an administrator's credential, and Sysmon logged the `net use` command line with the password in it.
- The detection alerts on elevated network logons from any host that is not an admin host. It also caught the lab's own setup, and it is blind to an attacker on an admin host.
- A stolen password is dealt with first: disable the account, set a new password, end its sessions, and check every machine where it signed in.
- Scoping one WinRM rule did nothing, because the server was on the Public profile and a second rule applied. Scoping both produced a timeout and logged drops.
- Removing the administrative shares made the SMB test fail while the real share kept working. `IPC$` stays, and the stolen account still reached the service manager over port 445 until `DisableRemoteScmEndpoints` was set. The credential also still worked from the admin host.

### Key terms

- **Admin host:** A machine administrators are expected to manage servers from; this lesson's detection and firewall scope both take a list of them.
- **Event ID 4648:** The Security event "A logon was attempted using explicit credentials", written on the machine where a process presents another account's credentials.
- **Event ID 5140:** The Security event "A network share object was accessed", in the Audit File Share subcategory, naming the account, the source address and the share.
- **Remote address scope:** The set of source addresses a firewall rule applies to, set with `Set-NetFirewallRule -RemoteAddress`.

## Check your answers

1. **The credential changed; the user, the workstation and the tools did not.** The same commands from the same medium-integrity session succeeded once they presented srvadmin's password.
2. **First, File Share auditing was set to No Auditing, so the event could not be written. Second, the share was still connected from the first run, and the event was written once per session.** It appeared after the mapping was deleted and made again.
3. **Event 4648: the account that ran the process (`jlee`), the account whose credentials were used (srvadmin) and the target server (NSLAB-SRV01).** The process name, `powershell.exe`, is there too.
4. **The server's network was on the Public profile, where a second rule, `WINRM-HTTP-In-TCP-PUBLIC`, allowed the local subnet; the scoped rule only covers Domain and Private.** `Get-NetConnectionProfile` and a list of every enabled rule for port 5985 would have shown both.
5. **Every user needs port 445 to reach the `Reports` share, so the port must stay open to them.** The control has to remove the administrative shares instead of closing the port.
6. **No. It reduces the places the credential works from every machine in the subnet to the admin hosts, which are few and can be guarded more strictly.** It does not protect a credential used from an admin host, and the detection cannot see that case, so admin hosts need their own controls. It also doesn't make the stolen password safe: disable the account or set a new password first, end its sessions, and check where else it was used.

**Try it answers.**

1. Part 1: skipped were the two Jordan logons (not elevated), the computer account `NSLAB-WS07$` (name ends in `$`), the type 2 logon at the console, and the 4672 record (not a 4624). The hardest line to judge is `Administrator from 192.168.56.109`: one logon, hours before the attack. You would ask who was working on that workstation at 21:43 and what they were doing; in the lab it was the setup copying Sysmon to the server.
2. Part 2: the gap is state 2, `profile=Public source=192.168.56.109 ALLOWED by WINRM-HTTP-In-TCP-PUBLIC`. On the Domain profile state 2 blocks the workstation, so a single test that day would have passed and the gap would have waited for the next time the server came up on Public: test a control under every condition its rules depend on. In state 1, `10.20.30.17` is allowed on the Domain profile (remote `Any`) and blocked on Public (not in the local subnet).
3. Part 3: the shape should match. Your names, times, counts and addresses will differ.

## Sources and further reading

Sources and facts checked as of November 27, 2026, and January 1, 2027 where a source says so. The lab run was on November 26, 2026 on the course's lab domain (DC01: Windows Server 2025 Standard Evaluation; the Windows 11 VM joined to it; NSLAB-SRV01: Windows Server 2025 Standard Evaluation, version 24H2, build 26100, built that day; Sysmon v15.22 with the published configuration on both); every output above is copied from its screenshots, and the Try it outputs come from running the blocks in WSL on the course's test PC. A second run on November 27, 2026 on the same three VMs read the network profile with the server started before and after the domain controller, the clocks and time zones, a non-elevated logon's token value, and the events left by a refused `C$` connection. A third run on December 31, 2026, on the same three VMs, tested the service manager before and after `DisableRemoteScmEndpoints`, then the account step. A script gave the passwords: at the PowerShell prompts, and for `net use` on the command line in place of `*`, so that prompt was not tested. `srvadmin` had a new lab password set for the test. Its output is copied from the saved text.

- MITRE ATT&CK, [Remote Services, T1021](https://attack.mitre.org/techniques/T1021/), [SMB/Windows Admin Shares, T1021.002](https://attack.mitre.org/techniques/T1021/002/) and [Windows Remote Management, T1021.006](https://attack.mitre.org/techniques/T1021/006/) (Enterprise ATT&CK v20.1 data; technique versions 1.6, 1.3 and 1.2): descriptions and mitigations (Filter Network Traffic, Limit Access to Resource Over Network, Network Segmentation).
- Red Canary, [Atomic Red Team T1021.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1021.002/T1021.002.yaml) and [T1021.006](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1021.006/T1021.006.yaml) (checked November 26, 2026): test 1 "Map admin share" and its `net use` command; test 2's `Invoke-Command` line.
- Microsoft Learn, [4624(S): An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624): logon type 3, Source Network Address, Elevated Token.
- Microsoft Learn, [4648(S): A logon was attempted using explicit credentials](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648).
- Microsoft Learn, [4672(S): Special privileges assigned to new logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672).
- Microsoft Learn, [5140(S, F): A network share object was accessed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5140): subcategory, the share name format, and the two descriptions of how often it is written.
- Microsoft Learn, [Enable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting): remoting enabled by default on Windows Server; the public-network rule limited to the local subnet; `Set-NetFirewallRule -RemoteAddress`.
- Microsoft Learn, [How to remove administrative shares in Windows](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/remove-administrative-shares): `AutoShareServer`, restarting the Server service, `IPC$` and manually created shares.
- Microsoft Learn, [Services and RPC/TCP](https://learn.microsoft.com/en-us/windows/win32/services/services-and-rpc-tcp) and [MS-SCMR, Transport](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/4c8b7701-b043-400c-9350-dc29cfaa5e7a) (checked January 1, 2027): the service manager over TCP and over the named pipe `\PIPE\svcctl`, the fallback to the pipe, the account TCP carries, `SCMApiConnectionParam`, and `DisableRemoteScmEndpoints`.
- Microsoft Learn, [Setting in NTLM network authentication behavior](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/new-setting-modifies-ntlm-network-authentication) (checked January 1, 2027): the old password's five minutes.
- Microsoft Learn, [Maximum lifetime for user ticket](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket) (checked January 1, 2027): 10 hours by default, and tickets issued before an account was disabled.
- Microsoft Learn, [BCDEdit /set](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set): `hypervisorlaunchtype`, the restart requirement and the BitLocker and Secure Boot note.

---

Previous: [Command and control beaconing over DNS](C-06_command-and-control-beaconing-over-dns.md) (Lesson C.6)

[Elective C overview](00_Module_overview.md)

Next: [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8)
