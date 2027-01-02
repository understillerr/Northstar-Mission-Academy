# Lesson C.9: Closing name fallback and NTLM relay

Elective C: Attack and defense pairs · about 80 minutes · status: reviewed · facts checked 2026-12-07

## Why this matters

[Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) described NTLM relay: an attacker who gets a victim's computer to authenticate to them passes that authentication on to a real server and is let in as the victim. [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) named the most common way the first half happens on a Windows network: a user mistypes a server name, DNS has no answer, and Windows asks the whole local network instead, using LLMNR, NetBIOS name service (NBT-NS) or mDNS. Anything on that network may answer "that's me". MITRE ATT&CK lists the pair as technique T1557.001, now titled Name Resolution Poisoning and SMB Relay, and its mitigations are the two this lesson applies: turn the three protocols off where they aren't needed, and require SMB signing. CISA lists turning LLMNR off as a countermeasure in its eviction guidance, and Microsoft has said since 2022 that it is moving Windows toward mDNS and away from NetBIOS name resolution and LLMNR.

The earlier pairs in this elective ran an attack and then blocked it. This one runs no attack tool. The attacker's tools for this technique answer other machines' broadcasts and pass on their sign-ins, and on a shared network that is not something to practice. You don't need to, because both halves of the attack depend on something you can measure from the defender's side. Poisoning needs a victim that asks the network. Relay to SMB needs a server that accepts an unsigned session. This lesson measures both on the course's lab domain, closes both with one Group Policy object tested on one workstation first, and then looks for what the policy left open.

## Before you start

This lesson builds on these:

- How a name becomes an address, and what happens when DNS has no answer, from [DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1).
- SMB and SMB signing, from [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5).
- Capturing packets and reading them, from [Packet capture](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- GPOs, links, scope and `gpupdate`, from [Group Policy](../11_Enterprise_directories/11-02_group-policy.md) (Lesson 11.2).
- NTLM and why a relayed authentication works, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- Poisoning and relay described as attacks, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab yourself you need the lab domain from Mission 11 Part 2 (the domain controller and the Windows 11 VM joined to it) and the member server from [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (`NSLAB-SRV01`, Windows Server 2025, joined to the domain, with the `Reports` share). Take powered-off snapshots of all three VMs before you start; restoring them is the undo for everything here. Every command runs in a PowerShell window opened as Administrator on the machine its block names, signed in as a domain administrator. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies: an evaluation copy that was never activated shuts itself down after an hour. The whole run below took about 20 minutes once the three VMs were up.

## What you'll be able to do

- Read a Windows computer's name-resolution and SMB signing settings and say what each one means for poisoning and relay.
- Capture, with Windows' built-in `pktmon`, what one mistyped name sends to the local network, and count it per protocol and sender.
- Show whether an SMB session between two lab machines is signed, and explain why it is or isn't from the two sides' settings.
- Build one GPO that turns off LLMNR, NetBIOS name resolution and mDNS and requires SMB server signing, apply it to one test workstation first, prove it there, then widen it.
- Find what that policy leaves open and close it.

## Name fallback and unsigned SMB, measured without an attack tool

### The problem

Northstar's internal audit found the phrase "LLMNR/NBT-NS poisoning" in a penetration test report from another company and asked a direct question: could it happen here? The security lead wants evidence, not a tool demonstration on the office network. Two facts decide it. Does a Northstar workstation ask the local network when DNS fails? And will a Northstar server accept a session that isn't signed, which is what a relay needs?

### Three ways Windows asks the neighbors

When a program asks Windows for an address, the DNS client asks the DNS server first. If the server says the name doesn't exist, Windows doesn't stop. It tries three older or local methods, each sent to everyone on the local network segment. This is **name-resolution fallback**:

- **LLMNR** (Link-Local Multicast Name Resolution) sends the question to the multicast address `224.0.0.252` (and `ff02::1:3` for IPv6) on UDP port 5355.
- **mDNS** (multicast DNS) adds `.local` to the name and sends it to `224.0.0.251` (and `ff02::fb`) on UDP port 5353. Printers and other devices use it to be found without a DNS server.
- **NBT-NS** (the NetBIOS name service) broadcasts to the segment's broadcast address on UDP port 137.

None of the three has a way to check who is answering. The first reply wins. A poisoner is simply a machine that replies to every question with its own address, so that the victim then connects to it and offers a sign-in. That is the whole of the poisoning half, and the only thing a defender controls in it is whether the victim asks.

### What makes a relay possible

The second half is the relay. The victim's computer signs in to the attacker with NTLM, and the attacker forwards each message to a real server, which lets the attacker in as the victim. [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) explained why signing stops this. In a signed SMB session every message carries a signature made with a key that comes out of the real authentication, and the attacker in the middle never learns that key, so they can't sign their own messages.

Signing happens if either end requires it. Microsoft's table for SMB 2 and 3 has two settings that matter, `RequireSecuritySignature` on the client and on the server. The session is signed when either side has it set to 1, and unsigned only when both have 0. Windows 11 24H2 and Windows Server 2025 changed the defaults. Microsoft's SMB hardening page says that, starting with those versions, all outbound and inbound SMB connections must be signed by default, where before it was required only for the `SYSVOL` and `NETLOGON` shares and for clients of domain controllers. The detail matters: Microsoft's page on controlling SMB signing says Windows 11 24H2 Pro, Enterprise and Education require signing both ways, but Windows Server 2025 requires it on outbound connections only. A Server 2025 file server, by default, will accept an unsigned session from any client that doesn't insist.

![Name fallback, then a relay: after DNS fails the victim asks the whole segment over LLMNR, mDNS and NBT-NS, a poisoner answers first, the victim offers an NTLM sign-in, and the attacker relays it to a real server. Turning fallback off stops the asking, and required SMB signing on either end stops the relay.](assets/c-09-fallback-relay.svg)

### Worked example: the workstation's settings and one mistyped name

The run was on December 7, 2026 on the lab domain: the domain controller `DC01` (192.168.56.10), the member server `NSLAB-SRV01` (192.168.56.30) and the Windows 11 VM, whose computer name is `STUDENT` (192.168.56.109), all on the host-only network with no route out.

On the workstation, the first block makes the lesson's folder, writes a small script, `fallback.ps1`, reads the settings and makes one mistake on purpose. `pktmon` is the packet monitor built into Windows 10 and 11. With filters for the three ports and `--comp nics` it logs each packet once, at the network card. The script empties the DNS client's cache so that an earlier result can't answer for the new lookup, makes the traffic, stops the capture, converts it to text with `pktmon etl2txt`, and counts the packets by protocol and sender.

On the workstation:

**Windows PowerShell**

```powershell
# Make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force -Path ~\c09lab | Out-Null; Set-Location ~\c09lab
# Write fallback.ps1: it captures name-resolution fallback traffic at the network card and prints one count per protocol and sender
@'
# fallback.ps1: run as Administrator. -Name looks a name up once, -Unc opens a share path once, -Seconds sets how long to listen
param([string]$Name, [string]$Unc, [int]$Seconds = 5)
# Stop any capture left running and clear old filters
pktmon stop 2>&1 | Out-Null; pktmon filter remove | Out-Null
# Keep only the three fallback protocols: LLMNR (UDP 5355), NetBIOS name service (UDP 137) and mDNS (UDP 5353)
foreach ($f in @(('LLMNR', 5355), ('NBNS', 137), ('MDNS', 5353))) { pktmon filter add $f[0] -t UDP -p $f[1] | Out-Null }
# Capture whole packets at the network card only, so each packet is logged once
pktmon start --capture --comp nics --pkt-size 0 --file-name "$PWD\fallback.etl" | Out-Null
# Empty the DNS client's cache first, so an earlier answer or failure can't stand in for a new lookup
ipconfig /flushdns | Out-Null
# Make the traffic: one lookup through the normal resolver, or one share path, as a user who mistyped a server name would
if ($Name) { try { [System.Net.Dns]::GetHostAddresses($Name) | Out-Null; "lookup: $Name resolved" } catch { "lookup: $Name not found" } }
if ($Unc) { "share path: $Unc reachable: $(Test-Path -LiteralPath $Unc)" }
# Listen for the rest of the time, then stop and turn the capture into text
Start-Sleep $Seconds; pktmon stop | Out-Null
pktmon etl2txt "$PWD\fallback.etl" --out "$PWD\fallback.txt" | Out-Null; pktmon filter remove | Out-Null
# One object per packet: the protocol (from the destination port), the sending address and the destination
$pk = Select-String -Path "$PWD\fallback.txt" -Pattern '^\s+\S+ > \S+, ethertype .*: (\S+)\.\d+ > (\S+): ' | ForEach-Object {
  $g = $_.Matches[0].Groups; $d = $g[2].Value
  $p = if ($d -match '\.5355$') { 'LLMNR' } elseif ($d -match '\.(137|netbios-ns)$') { 'NBNS' } else { 'mDNS' }
  [pscustomobject]@{ Protocol = $p; Sender = $g[1].Value; To = $d } }
# Print the total, then a count for each protocol and sender
"packets: $(@($pk).Count)"
$pk | Group-Object Protocol, Sender | Sort-Object Name | ForEach-Object { '{0,-40} {1}' -f $_.Name, $_.Count }
'@ | Set-Content -Encoding ASCII fallback.ps1
# Show the three name-resolution policies (an empty line means no policy is set, so Windows uses its defaults)
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue | Select-Object EnableMulticast, EnableNetbios, EnableMDNS
# Show the NetBIOS over TCP/IP setting on each connected card (0 means "use the DHCP server's setting")
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | Select-Object Description, IPAddress, TcpipNetbiosOptions | Format-List
# Look up a server name that doesn't exist and count what went out
.\fallback.ps1 -Name fileserv-typo
```

Output:

```text
Description         : Intel(R) PRO/1000 MT Desktop Adapter #2
IPAddress           : {192.168.56.109, fe80::1963:d3a:c1cd:9580}
TcpipNetbiosOptions : 0

lookup: fileserv-typo not found
packets: 23
LLMNR, 192.168.56.109                    4
LLMNR, fe80::1963:d3a:c1cd:9580          4
mDNS, 192.168.56.109                     6
mDNS, fe80::1963:d3a:c1cd:9580           6
NBNS, 192.168.56.109                     3
```

The policy line printed nothing: no LLMNR, NetBIOS or mDNS policy is set, so Windows uses its defaults. `TcpipNetbiosOptions` is 0, which means "use the setting from the DHCP server", and with no DHCP option for it NetBIOS over TCP/IP is on. Then one lookup for a name that doesn't exist sent 23 packets to the whole segment: 8 LLMNR, 12 mDNS and 3 NetBIOS broadcasts, from both the IPv4 and the IPv6 address. Every one of them was an invitation for any machine on the segment to answer. Nothing answered, because this lab has no poisoner, and that is the point: the exposure is the asking, and it is measured without one.

### Worked example: an unsigned session to the member server

The second half is the server. The workstation itself requires signing on its outbound connections, as Windows 11 24H2 does by default, so any session it opens is signed whatever the server says. A real network also has older clients, scanners and appliances that sign only when asked. To see what the server does for them, the next block turns the workstation's requirement off for the length of the test, then opens the member server's `Reports` share.

On the workstation:

**Windows PowerShell**

```powershell
# Show this workstation's SMB client signing settings
Get-SmbClientConfiguration | Format-List RequireSecuritySignature, EnableSecuritySignature
# Stand in for an older client that signs only when asked: stop requiring signing on outbound connections
Set-SmbClientConfiguration -RequireSecuritySignature $false -Confirm:$false
# List the Reports share on the member server, which opens an SMB connection to it
Get-ChildItem \\NSLAB-SRV01\Reports | Select-Object -First 3 Name
# Show that connection: server, share, SMB dialect and whether it is signed
Get-SmbConnection -ServerName NSLAB-SRV01 | Format-Table ServerName, ShareName, Dialect, Signed -AutoSize
```

Output:

```text
RequireSecuritySignature : True
EnableSecuritySignature  : True

Name
----
q3-report.txt

ServerName  ShareName Dialect Signed
----------  --------- ------- ------
NSLAB-SRV01 IPC$      3.1.1    False
NSLAB-SRV01 Reports   3.1.1    False
```

`Signed` is `False` on both connections: the hidden `IPC$` share Windows opens first, and `Reports`. On the member server, the same moment looks like this:

**Windows PowerShell**

```powershell
# On the member server: show its SMB server signing settings
Get-SmbServerConfiguration | Format-List RequireSecuritySignature, EnableSecuritySignature
# Show the sessions clients hold on it right now: from where, as whom, and the SMB dialect
Get-SmbSession | Format-Table ClientComputerName, ClientUserName, Dialect -AutoSize
```

Output:

```text
RequireSecuritySignature : False
EnableSecuritySignature  : False

ClientComputerName ClientUserName      Dialect
------------------ --------------      -------
192.168.56.109     NSLAB\Administrator 3.1.1
```

The server's `RequireSecuritySignature` is `False`, Windows Server 2025's default for inbound, and its session list shows the workstation's administrator connected with SMB 3.1.1. With neither side requiring signing, Microsoft's table says the session is unsigned, and `Get-SmbConnection` agrees. An unsigned session is the condition an SMB relay needs, measured here without one. The domain controller is different: it printed `RequireSecuritySignature : True` for its own server side when the run started, as domain controllers always have.

### Check your understanding

1. The lookup was for one name. Why did it produce packets on three different ports, from two different source addresses?
2. Nothing on the lab network answered any of those packets. Why is the result still evidence of exposure?
3. The workstation's own client setting was `RequireSecuritySignature : True`. Why did the run turn it off before opening the share, and what does that stand for on a real network?

## Turning fallback off and requiring signing, tested before it is applied

### The problem

The security lead accepts the evidence and asks for the fix with two conditions from the change board: prove it on one machine before it touches the others, and show afterward that it did what it says. They also want to know what a defender would watch for once it is in place.

### The four settings

Each fix is a policy that already exists in Windows. The administrative templates on the domain controller name them under **Computer Configuration, Administrative Templates, Network, DNS Client**, and every one writes a value under the same registry key, `HKLM\Software\Policies\Microsoft\Windows NT\DNSClient`. The run read their definitions from `C:\Windows\PolicyDefinitions\DnsClient.admx` on DC01:

- **Turn off multicast name resolution** writes `EnableMulticast = 0`: no LLMNR.
- **Configure NetBIOS settings** writes `EnableNetbios`, with four choices: 0 "Disable NetBIOS name resolution", 1 "Allow NetBIOS name resolution", 2 "Disable NetBIOS name resolution on public networks" and 3 "NetBIOS learning mode", which uses NetBIOS only after mDNS and LLMNR have failed.
- **Configure multicast DNS (mDNS) protocol**, set to Disabled, writes `EnableMDNS = 0`.
- **Microsoft network server: Digitally sign communications (always)** is a security option, and its registry value is `RequireSecuritySignature = 1` under `HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters`.

Turning mDNS off has a cost: devices that announce themselves with it, such as some printers, stop being found by name. On a managed network those devices should be in DNS. Test it with the people who use them before you roll it out widely, which is what the test ring below is for.

### The control, tested before it is applied

A **test ring** is a first, small set of machines that gets a change before everyone else. Here it is one workstation. Both machines are in the default Computers container, which can't have a GPO linked to it, so the GPO is linked at the top of the domain, but the right to apply it is taken away from Authenticated Users (they keep the right to read it, which every computer needs) and given to the workstation's computer account alone. This is security filtering, from [Group Policy](../11_Enterprise_directories/11-02_group-policy.md) (Lesson 11.2), and it lets the link exist while only the test ring obeys it.

`Set-GPRegistryValue` writes the four values straight into the GPO. The fourth is a security option, so the Group Policy editor shows it under Administrative Templates as an "extra registry setting" rather than in its usual place; the computer reads the same value either way.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: load the Group Policy cmdlets
Import-Module GroupPolicy
# The policy's name, used by every command below
$gpo = 'NSLAB Name resolution and SMB signing'
# Make an empty GPO
New-GPO -Name $gpo -Comment 'LLMNR, NetBIOS and mDNS name resolution off; SMB server signing required' | Select-Object DisplayName, Id
# Turn off multicast name resolution (LLMNR): the policy writes EnableMulticast = 0
Set-GPRegistryValue -Name $gpo -Key 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient' -ValueName EnableMulticast -Type DWord -Value 0 | Out-Null
# Configure NetBIOS settings: Disable NetBIOS name resolution (EnableNetbios = 0)
Set-GPRegistryValue -Name $gpo -Key 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient' -ValueName EnableNetbios -Type DWord -Value 0 | Out-Null
# Configure multicast DNS (mDNS) protocol: Disabled (EnableMDNS = 0)
Set-GPRegistryValue -Name $gpo -Key 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient' -ValueName EnableMDNS -Type DWord -Value 0 | Out-Null
# Microsoft network server: Digitally sign communications (always), as its registry value
Set-GPRegistryValue -Name $gpo -Key 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters' -ValueName RequireSecuritySignature -Type DWord -Value 1 | Out-Null
# Test ring: Authenticated Users may read the GPO but not apply it; only the workstation STUDENT applies it for now
Set-GPPermission -Name $gpo -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead -Replace | Out-Null
# Give the workstation STUDENT the right to apply it
Set-GPPermission -Name $gpo -TargetName 'STUDENT' -TargetType Computer -PermissionLevel GpoApply | Out-Null
# Link it to the top of the domain
New-GPLink -Name $gpo -Target 'DC=ad,DC=lab,DC=test' | Out-Null
# Show the GPOs linked at the top of the domain, in order
(Get-GPInheritance -Target 'DC=ad,DC=lab,DC=test').GpoLinks | Format-Table DisplayName, Enabled, Order -AutoSize
# Show the three name-resolution values the GPO sets
Get-GPRegistryValue -Name $gpo -Key 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient' | Format-Table ValueName, Value -AutoSize
# Show which accounts apply it
Get-GPPermission -Name $gpo -All | Where-Object Permission -eq 'GpoApply' | ForEach-Object { $_.Trustee.Name }
```

Output:

```text
DisplayName                           Id
-----------                           --
NSLAB Name resolution and SMB signing 6ae822c4-dccd-4ef3-b29b-8ad4a394d5ce

DisplayName                           Enabled Order
-----------                           ------- -----
Default Domain Policy                    True     1
NSLAB Name resolution and SMB signing    True     2

ValueName       Value
---------       -----
EnableMulticast     0
EnableNetbios       0
EnableMDNS          0

STUDENT$
```

One computer applies it: `STUDENT$`, the workstation's account. Now the workstation picks the policy up and tries a new mistyped name:

**Windows PowerShell**

```powershell
# On the workstation: apply computer policy now
gpupdate /target:computer /force | Select-String 'completed'
# Show the three name-resolution policies again
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' | Select-Object EnableMulticast, EnableNetbios, EnableMDNS
# Read the newest Group Policy event 5312: the list of GPOs this computer applied
(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 5312 } -MaxEvents 1).Message -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }
# Look up a new mistyped name (one this computer hasn't tried before) and count what goes out now
Set-Location ~\c09lab; .\fallback.ps1 -Name fileserv-typo2
```

Output:

```text
Computer Policy update has completed successfully.

EnableMulticast : 0
EnableNetbios   : 0
EnableMDNS      : 0

List of applicable Group Policy objects:
NSLAB Name resolution and SMB signing
Default Domain Policy
lookup: fileserv-typo2 not found
packets: 1
NBNS, 192.168.56.109                     1
```

All three policy values are 0, and Group Policy's own event 5312 lists the new GPO among the ones this computer applied. That event is the record that the change reached this machine, which the board asked for. The same kind of mistake that sent 23 packets before sent 1: a single NetBIOS broadcast, from a lookup made a few seconds after `gpupdate` finished, and no LLMNR or mDNS at all. Every later lookup in the run sent nothing, as the share-path test further down shows. The name still wasn't found, because it doesn't exist; the difference is that the workstation almost stopped telling the whole network it was looking, and then stopped entirely.

The block deliberately looks up a name the workstation hasn't tried before. In this lesson's first full run the same block reused `fileserv-typo` from the first block, and right after the policy applied, with all three values already reading 0, that lookup still sent 36 fallback packets. A separate check that used a new name every time, with the cache emptied first, got 0 packets at every lookup from 7 seconds after `gpupdate` to more than six minutes after. Why the repeated name behaved differently, and why the first lookup above still sent one broadcast, wasn't established in the run. The safe habit for any before-and-after test of name resolution is a new name and an empty cache each time, more than one test, and a short wait after the policy applies.

### Widening it to the server

The test ring passed, so the member server goes in next. On a real network the next ring would be a larger group of workstations, then the rest. Signing is the part most likely to break something, because an old device that can't sign will be refused, so the servers whose clients you know come before the ones you don't.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: the test ring passed, so let the member server apply the GPO too
Set-GPPermission -Name 'NSLAB Name resolution and SMB signing' -TargetName 'NSLAB-SRV01' -TargetType Computer -PermissionLevel GpoApply | Out-Null
# Show who applies it now
Get-GPPermission -Name 'NSLAB Name resolution and SMB signing' -All | Where-Object Permission -eq 'GpoApply' | ForEach-Object { $_.Trustee.Name }
```

Output:

```text
STUDENT$
NSLAB-SRV01$
```

On the member server:

**Windows PowerShell**

```powershell
# On the member server: apply computer policy now
gpupdate /target:computer /force | Select-String 'completed'
# Show its SMB server signing settings again
Get-SmbServerConfiguration | Format-List RequireSecuritySignature, EnableSecuritySignature
# Close every open session, so each client connects again under the new rule
Get-SmbSession | Close-SmbSession -Force
```

Output:

```text
RequireSecuritySignature : True
EnableSecuritySignature  : False
```

The server now requires signing. `EnableSecuritySignature` still shows `False`, which doesn't matter: Microsoft's signing overview says SMB 2 and later ignore that setting, and it does nothing unless you use SMB 1. `Close-SmbSession` ends the sessions clients already hold, because a session keeps the terms it started with. The workstation is still standing in for the older client that doesn't require signing:

**Windows PowerShell**

```powershell
# On the workstation, still standing in for the older client: open the share again
Get-ChildItem \\NSLAB-SRV01\Reports | Select-Object -First 3 Name
# Show the new connection
Get-SmbConnection -ServerName NSLAB-SRV01 | Format-Table ServerName, ShareName, Dialect, Signed -AutoSize
# Put this workstation's own requirement back
Set-SmbClientConfiguration -RequireSecuritySignature $true -Confirm:$false; Get-SmbClientConfiguration | Format-List RequireSecuritySignature
```

Output:

```text
Name
----
q3-report.txt

ServerName  ShareName Dialect Signed
----------  --------- ------- ------
NSLAB-SRV01 Reports   3.1.1     True

RequireSecuritySignature : True
```

Same client, same settings, same share: this time `Signed` is `True`, because the server insisted. No service restart was needed; the server read the new value when the policy applied. The last line puts the workstation's own requirement back.

### What a defender watches for

Once the fallback protocols are off, any LLMNR, NBT-NS or mDNS traffic on a managed network is itself worth a look: either a machine the policy didn't reach, or something answering that shouldn't be. `fallback.ps1` is the start of that check. Pointed at a capture of a segment, it lists every sender of a fallback question. A sensor such as Zeek or Suricata (Modules 14 and 15) can do the same continuously, and a reply to one of these protocols from a machine that isn't a known server is the shape a poisoner leaves on the wire. For signing, `Get-SmbConnection` on a client and the server's `RequireSecuritySignature` are what an audit reads; Microsoft also added audit events in 2025 for SMB servers that want to find clients that can't sign before they require it (see Sources).

### Worked example: looking for what the policy missed

A control is finished when you have looked for its edges. The first places to look are other ways of making the same mistake, and other machines.

On the workstation:

**Windows PowerShell**

```powershell
# On the workstation: the second procedure. Another typo, as a share path, the way a user types it in File Explorer
Set-Location ~\c09lab; .\fallback.ps1 -Unc \\fileserv-typo3\share
# Then listen for 60 seconds without doing anything, to see who else on this network still sends fallback queries
.\fallback.ps1 -Seconds 60
```

Output:

```text
share path: \\fileserv-typo3\share reachable: False
packets: 0
packets: 0
```

A third mistyped name, as a share path the way a user types it in File Explorer, sent nothing. Sixty seconds of listening heard no other machine on the host-only network asking either. In this lab that is enough, because you know every machine. On a real network, a silent minute shows only that nobody asked in that minute: a printer asks when somebody uses a wrong name. Listen for a day or more, from a machine or sensor on the same segment, to find the devices the GPO can't reach.

The DNS client policy stops this computer asking. It says nothing about whether the computer still answers NetBIOS questions about itself. The next block asks the workstation for its NetBIOS name table from the domain controller, as any machine on the segment can try:

**Windows PowerShell**

```powershell
# On the domain controller: ask the workstation's address for its NetBIOS name table, as any machine on the network can
nbtstat -A 192.168.56.109
```

Output:

```text
Ethernet:
Node IpAddress: [192.168.56.10] Scope Id: []

    Host not found.
```

"Host not found" looks like the end of the story. It isn't. On the workstation:

**Windows PowerShell**

```powershell
# On the workstation: show what still listens on UDP 137, the NetBIOS name service
Get-NetUDPEndpoint -LocalPort 137 -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, OwningProcess -AutoSize
# Show the firewall rule that decides whether other machines reach it: File and Printer Sharing (NB-Name-In)
Get-NetFirewallRule -Name 'FPS-NB_Name-In-UDP*' | Format-Table Name, Profile, Enabled, Action -AutoSize
# Turn NetBIOS over TCP/IP off on every connected card (2 = disable; 0 means "use DHCP", 1 means on)
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } | Select-Object ReturnValue
# Show the setting again
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | Select-Object Description, TcpipNetbiosOptions | Format-List
# Show the listener again
Get-NetUDPEndpoint -LocalPort 137 -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, OwningProcess -AutoSize
```

Output:

```text
LocalAddress   LocalPort OwningProcess
------------   --------- -------------
192.168.56.109       137             4

Name                               Profile Enabled Action
----                               ------- ------- ------
FPS-NB_Name-In-UDP         Private, Public   False  Allow
FPS-NB_Name-In-UDP-NoScope          Domain   False  Allow

ReturnValue
-----------
          0

Description         : Intel(R) PRO/1000 MT Desktop Adapter #2
TcpipNetbiosOptions : 2
```

That is the gap. With the policy applied, the System process (PID 4) was still listening on UDP 137 on the workstation's address. The only reason DC01's question went unanswered is the firewall: the File and Printer Sharing rules for NetBIOS names are present but not enabled. The day someone turns on File and Printer Sharing on that machine, its name service answers anyone again. Setting NetBIOS over TCP/IP to 2 (off) on the card closed the listener itself. `ReturnValue 0` is success, and the second listing printed no endpoint at all.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: ask the workstation for its name table again
nbtstat -A 192.168.56.109
```

Output:

```text
Ethernet:
Node IpAddress: [192.168.56.10] Scope Id: []

    Host not found.
```

The answer from outside is the same as before, which is why the listener check from inside matters: the outside view couldn't tell a closed service from a firewalled one. In a domain, the per-card setting is usually pushed through a DHCP option or a startup script, because no administrative template sets it. Restoring the three snapshots undid everything in the run: the GPO, its link, the server's requirement and the card setting.

### Check your understanding

4. Why was the GPO's apply right given to `STUDENT$` and taken from Authenticated Users, instead of linking the GPO only where the workstation sits?
5. After the GPO, the same client with the same settings got a signed session. Which side's setting made the difference, and why did the run close the server's sessions first?
6. `nbtstat -A` from the domain controller said "Host not found" both before and after the card change. What did the workstation's own listener check show that the outside view couldn't?

## Common mistakes

**Turning off LLMNR and stopping there.** NBT-NS and mDNS ask the same question on other ports. The run's one lookup used all three, and the policy needs all three.

**Trusting the client default for signing.** Windows 11 24H2 requires signing outbound, so every test from it looks signed. Windows Server 2025 doesn't require it inbound. Test the server with a client that doesn't insist, or read the server's own setting.

**Rolling the GPO to everything at once.** Requiring server signing refuses old clients and NAS devices that can't sign, and turning off mDNS hides devices that relied on it. A test ring finds them while only one machine is affected.

**Reading "Host not found" as closed.** A firewall rule hid the workstation's name service; the service was still running. Check what listens on the machine itself.

**Retesting with the name you already tried.** Right after the policy applied, a repeat of the first block's name still sent 36 packets, while new names sent none. Use a new name and an empty cache for every before-and-after test, or a passing control can look like a failing one.

## Try it

This exercise takes about 40 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/fallback`, on this run's results plus a few made-up lines labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: Who is still asking?**

Purpose: turn a capture summary into a list of machines a policy missed.

Do: write the `fallback.ps1`-style counts below to a file and summarize them. They come from four captures: the run's before and after, and two made-up ones from a larger network. Each line is capture, protocol, sender and count. Which senders would you chase after the policy, and how?

**Linux**

```bash
# Make the folder and move into it
mkdir -p ~/mClab/fallback && cd ~/mClab/fallback
# Write the counts as capture,protocol,sender,packets: run-before is this lesson's first capture (run-after had no packets,
# so it has no rows); sample-before and sample-after are made up, from a larger network before and after the same GPO
cat > counts.csv <<'EOF2'
capture,protocol,sender,packets
run-before,LLMNR,192.168.56.109,4
run-before,LLMNR,fe80::1963:d3a:c1cd:9580,4
run-before,mDNS,192.168.56.109,6
run-before,mDNS,fe80::1963:d3a:c1cd:9580,6
run-before,NBNS,192.168.56.109,3
sample-before,LLMNR,192.168.20.41,4
sample-before,mDNS,192.168.20.41,6
sample-before,NBNS,192.168.20.41,3
sample-before,LLMNR,192.168.20.57,4
sample-before,mDNS,192.168.20.57,6
sample-before,mDNS,PRN-3F,4
sample-after,mDNS,PRN-3F,4
sample-after,LLMNR,192.168.20.41,4
sample-after,mDNS,192.168.20.41,6
sample-after,NBNS,192.168.20.41,3
EOF2
# For each capture and sender: the protocols it used and its total packets
awk -F, 'NR > 1 { k = $1 " " $3; t[k] += $4; if (index(p[k], $2) == 0) p[k] = p[k] (p[k] ? "+" : "") $2 } END { for (k in t) print k, p[k], t[k] }' counts.csv | sort
# Only the senders still asking after a policy was applied
awk -F, 'NR > 1 && $1 ~ /after$/ { print $3 }' counts.csv | sort -u
```

Expected:

```text
run-before 192.168.56.109 LLMNR+mDNS+NBNS 13
run-before fe80::1963:d3a:c1cd:9580 LLMNR+mDNS 10
sample-after 192.168.20.41 LLMNR+mDNS+NBNS 13
sample-after PRN-3F mDNS 4
sample-before 192.168.20.41 LLMNR+mDNS+NBNS 13
sample-before 192.168.20.57 LLMNR+mDNS 10
sample-before PRN-3F mDNS 4
192.168.20.41
PRN-3F
```

If it differs: a missing line usually means the paste lost part of the file. Rerun the whole block, which rewrites `counts.csv`.

**Part 2: Signed or not?**

Purpose: predict a session's signing from the two settings, then check the prediction against what the run saw.

Do: write a table of client and server `RequireSecuritySignature` values, including the two the run used, and let a short script apply Microsoft's rule. Which rows match what the run saw?

**Linux**

```bash
# Move into the exercise folder
cd ~/mClab/fallback
# Write the table: the client's and the server's RequireSecuritySignature, and where each pair of values comes from
cat > signing.csv <<'EOF2'
client,server,note
1,1,both require
0,0,the first session: test client and Server 2025 default
0,1,the session after the fix: test client after the GPO
1,0,Windows 11 24H2 default client and Server 2025 default
EOF2
# Apply Microsoft's rule for SMB 2 and 3: signed when either side requires it
awk -F, 'NR > 1 { s = ($1 == 1 || $2 == 1) ? "signed" : "NOT signed"; printf "client=%s server=%s  %-10s %s\n", $1, $2, s, $3 }' signing.csv
```

Expected:

```text
client=1 server=1  signed     both require
client=0 server=0  NOT signed the first session: test client and Server 2025 default
client=0 server=1  signed     the session after the fix: test client after the GPO
client=1 server=0  signed     Windows 11 24H2 default client and Server 2025 default
```

If it differs: check that each line of `signing.csv` has only two commas, then rerun the block.

**Part 3: Run the pair yourself (optional, lab domain)**

Purpose: reproduce the measurement, the test ring, the widening and the gap on your own domain.

Do: take powered-off snapshots of the domain controller, the member server and the Windows 11 VM, start them, and run the lesson's blocks in order on the machine each names. Then restore all three snapshots.

Expected: the same shape: fallback packets on all three protocols before the GPO, and none after it (or one stray NetBIOS broadcast in the first seconds); `Signed False` before the server requires signing and `True` after, and a NetBIOS listener on UDP 137 until the card setting removes it. Your counts may differ slightly with the IPv6 setup and timing, and your addresses and computer names will differ.

If it differs: if `pktmon` prints nothing, check that you are in an elevated window. If the server's `RequireSecuritySignature` is already `True`, someone has set it before you; the test then shows `Signed True` both times. If `gpupdate` doesn't list the GPO in event 5312, check that `Get-GPPermission` shows your workstation's account with `GpoApply`.

## Summary

- One mistyped name on a default Windows 11 workstation sent 23 packets to the whole segment, on LLMNR, mDNS and NBT-NS. A poisoner needs only one of them, and no attack tool is needed to measure them.
- Windows Server 2025 doesn't require SMB signing inbound by default. A client that didn't insist got an unsigned session to the member server, the condition an SMB relay needs.
- One GPO set four existing policies: LLMNR off, NetBIOS name resolution off, mDNS off and SMB server signing required. Security filtering applied it to one workstation first. There event 5312 recorded the GPO, a new mistyped name seconds later sent 1 NetBIOS broadcast instead of 23 packets, and every later lookup sent none.
- Widened to the server, the same weak client got `Signed True`, with no service restart.
- The policy left the workstation's NetBIOS name service listening on UDP 137, hidden only by a firewall rule. Turning NetBIOS over TCP/IP off on the card removed the listener.

### Key terms

- **LLMNR:** Link-Local Multicast Name Resolution, which asks the local network for a name on UDP 5355 when DNS fails; turned off by the "Turn off multicast name resolution" policy.
- **NBT-NS:** The NetBIOS name service, which broadcasts name questions on UDP 137; its use for name resolution is controlled by "Configure NetBIOS settings".
- **mDNS:** Multicast DNS, which asks for `name.local` on UDP 5353; controlled by "Configure multicast DNS (mDNS) protocol".
- **Name-resolution fallback:** Windows asking every machine on the local network for a name, with LLMNR, mDNS or NBT-NS, after DNS has no answer.
- **Test ring:** The first small set of machines that gets a change, here applied with security filtering, before it is widened.

## Check your answers

1. **Because Windows tried three fallback methods, each over IPv4 and IPv6.** LLMNR (5355) and mDNS (5353) are multicast on both address families; NBT-NS (137) is an IPv4 broadcast. The workstation has an IPv4 and a link-local IPv6 address, so each multicast question went out from both.
2. **Because the risk is the question, not the answer.** Any machine on the segment could have replied first, and the workstation would have believed it. Measuring that the question is sent shows the exposure; a poisoner would only show that someone took advantage of it.
3. **Because the workstation requires signing by default, so every session it opens is signed whatever the server does.** Turning its requirement off stands in for an older client, scanner or appliance that signs only when asked, which is the client the server has to protect.
4. **Because the workstation and the server were both in the default Computers container, which can't have a GPO linked to it, and security filtering lets one link reach exactly the machines in the ring.** Authenticated Users keep the read right every computer needs; only `STUDENT$` had the apply right until the ring passed.
5. **The server's `RequireSecuritySignature = 1`.** The client still didn't require signing, so the server's requirement alone made the session signed. Its existing sessions were closed because a session keeps the terms it started with.
6. **That UDP 137 was still open, owned by System (PID 4).** From outside, a firewall drop and a closed port look the same. The listener check showed the service was still running and only the disabled firewall rules kept it from answering; after the card change, no listener was left.

**Try it answers.**

1. Part 1: the run's "before" capture lists the workstation's IPv4 address on all three protocols and its IPv6 address on LLMNR and mDNS (NBT-NS has no IPv6), and the run's "after" capture has no rows at all. In the made-up network, `192.168.20.57` stopped asking, but two senders are still there after the policy: `PRN-3F` on mDNS only (a printer, which the GPO can't reach and which should get a DNS record instead), and `192.168.20.41` on all three, exactly as before (a computer the GPO didn't apply to: check its security filtering and run `gpresult /r` on it).
2. Part 2: only the row where both sides are 0 is unsigned. The run's two cases are the second row (client 0, server 0: `False`, as the unsigned-session example saw) and the third (client 0, server 1: `True`, as the run after the GPO saw).
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 7, 2026. The lab run was on December 7, 2026 on the course's lab domain: DC01 (Windows Server 2025 Standard Evaluation, build 26100), NSLAB-SRV01 (Windows Server 2025 Standard Evaluation, build 26100) and the Windows 11 VM (Windows 11 Pro, build 26300), on the host-only network with no route out. Every block above ran word for word from powered-off snapshots, and every output is copied from that run. The policy names, registry value names and NetBIOS choices were read from `DnsClient.admx` and its English `.adml` file on DC01.

- MITRE ATT&CK, [Adversary-in-the-Middle: Name Resolution Poisoning and SMB Relay, T1557.001](https://attack.mitre.org/techniques/T1557/001/) (version 2.0, last modified May 12, 2026; read December 21, 2026): replies to LLMNR (UDP 5355), NBT-NS (UDP 137) and mDNS (UDP 5353) questions, relay of the sign-in, and the mitigations M1042 (turn the features off) and M1037 (including SMB signing).
- CISA, [Disable Link-Local Multicast Name Resolution (LLMNR) Service, CM0053](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0053) (created March 14, 2025): LLMNR as a man-in-the-middle and poisoning path, and the "Turn off multicast name resolution" policy as the countermeasure.
- Microsoft Networking Blog, [Aligning on mDNS: ramping down NetBIOS name resolution and LLMNR](https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816) (April 22, 2022): Microsoft's plan, the "Configure NetBIOS settings" policy and its values (0 disabled, 1 allowed, 2 disabled on public networks, 3 learning mode).
- Microsoft Learn, [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening): signing required by default for outbound and inbound connections from Windows 11 24H2 and Windows Server 2025, previously only for `SYSVOL`, `NETLOGON` and domain controllers.
- Microsoft Learn, [Control SMB signing behavior](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing): Windows 11 24H2 Pro, Enterprise and Education require signing both ways, Windows Server 2025 outbound only; the "Digitally sign communications (always)" policies; `Get-SmbServerConfiguration` and `Get-SmbClientConfiguration`.
- Microsoft Learn, [Overview of Server Message Block signing](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing) (last updated February 12, 2026; read December 21, 2026): the `RequireSecuritySignature` table (signed when either side requires it, unsigned only when both are 0) and `EnableSecuritySignature` ignored by SMB 2 and later.
- Microsoft Learn, [MSFT_SmbConnection class](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/smb/msft-smbconnection): the `Signed` property `Get-SmbConnection` reads.
- Microsoft Support, [KB5066913: audit events for SMB server signing and EPA](https://support.microsoft.com/help/5066913) (September 9, 2025): auditing clients that don't support signing before requiring it.

---

Previous: [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8)

[Elective C overview](00_Module_overview.md)

Next: [LAPS and administrative tiers](C-10_laps-and-administrative-tiers.md) (Lesson C.10)
