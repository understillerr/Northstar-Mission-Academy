# Lesson C.12: Replication rights and the krbtgt key

Elective C: Attack and defense pairs · about 85 minutes · status: reviewed · facts checked 2026-12-07

## Why this matters

[Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) described the two moves that usually end a domain. **DCSync** uses the directory's replication rights from an account that isn't a domain controller to ask for password hashes, the krbtgt account's among them. A **golden ticket** is a TGT forged with that krbtgt key, which the KDC accepts for any user and any groups. Both start from something a defender can read and control: who holds the replication rights on the domain object, and when the krbtgt key last changed.

This lesson works from that side only. It runs no attack tool and nothing that replicates or forges. It reads the replication rights with the same tools [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) used (`Get-Acl` on the `AD:` drive, `dsacls`, `Get-ADObject`), plants two bad grants inside a snapshot, finds them, removes them and proves them gone. Then it reads the krbtgt account, resets its password twice the way Microsoft documents it, and watches what the domain controller's own log records while a real ticket sealed with the old key meets each reset. That record is the evidence a defender has when a forged ticket is the worry.

## Before you start

This lesson builds on these:

- Security descriptors, DACLs and SACLs, from [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3), and [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11)'s sweep of the access lists on Tier 0 objects.
- The Security log, audit subcategories and reading events with `Get-WinEvent`, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- TGTs, service tickets and the krbtgt account, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- Replication and the rights that control it, from [Trusts and certificate services](../11_Enterprise_directories/11-05_ad-trusts-and-adcs.md) (Lesson 11.5).
- DCSync, golden tickets and event 4662, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab you need the lab domain from Mission 11 Part 2: the domain controller and the Windows 11 VM joined to it. Take powered-off snapshots of both before you start; restoring them is the undo for everything here. Blocks marked for the domain controller run in a PowerShell window opened as Administrator, signed in as a domain administrator. Blocks marked for the workstation run in an ordinary PowerShell window, signed in as `hd-ana`, the help desk user the first block makes: no admin rights and no extra tools installed.

The section "The krbtgt key" resets the krbtgt password twice. That changes the key that seals every TGT in the domain. Do it only on this lab domain, inside the snapshot, and restore both VMs when you finish. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the three replication rights on the domain object by display name and GUID, and the broader rights that include them or let their holder grant them.
- Sweep the domain object for anyone outside Tier 0 who holds or can grant the replication rights, see the same entries from an ordinary user's seat, search the log for past use (event 4662), remove a bad grant and prove it gone, with event 5136 as the record.
- Read the krbtgt account's `pwdLastSet` and `msDS-KeyVersionNumber`, reset its password twice as Microsoft documents it, check that each reset reached every writable domain controller, and say what the double reset doesn't undo after a theft.
- Read events 4768, 4769, 4770 and 4724 for what a reset did to a real ticket, and say what a forged ticket would and wouldn't change in the domain controller's own log.

## Who may replicate the directory's secrets, and who may grant that right

### The problem

Northstar once ran a directory sync project. It left behind a group with a name nobody recognizes and, according to an old ticket, "the rights the sync tool needed". The security lead wants a list of every account that can pull password hashes from the directory, or give itself the right to. Group membership reports show nothing unusual. The domain object's access list hasn't been read.

### Replication rights on the domain object

Every writable domain controller holds a copy of the domain, and they keep their copies equal by replication ([Trusts and certificate services](../11_Enterprise_directories/11-05_ad-trusts-and-adcs.md) (Lesson 11.5)). Asking a domain controller for changes is guarded by **replication rights**: three extended rights granted on the **domain object**, the head of the domain's partition. The domain controller lists them in its configuration partition, and Microsoft's pages give the same names and GUIDs:

- **Replicating Directory Changes** (`DS-Replication-Get-Changes`, `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`): replicate changes from the partition.
- **Replicating Directory Changes All** (`DS-Replication-Get-Changes-All`, `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`): Microsoft describes it as the right that allows the replication of secret domain data, which is what DCSync needs.
- **Replicating Directory Changes In Filtered Set** (`89e95b76-444d-4c62-991a-0facbeda640c`), the third one.

Granting one of them by name isn't the only way to hold it. [MS-ADTS] says an entry that grants control access with no GUID covers every control access right on the object, so "all extended rights" includes all three. GenericAll includes control access too. And two rights hand over the power to grant them: **WriteDacl** (rewrite the access list) and **WriteOwner** (take ownership, and an owner may rewrite the list). A sweep that only looks for the three GUIDs sees the first kind and misses the rest.

### Worked example: the audit list and two grants nobody wrote down

The first block looks before it changes anything. It prints the audit list (SACL) the domain object already has and the four audit subcategories this lesson reads, then turns on two of them: Directory Service Changes (event 5136, which isn't configured by default) and failure auditing for Kerberos, whose success events are already on. Then it builds the scene: the help desk user `hd-ana`, a disabled sync account `svc-sync`, and two groups. **A** gives `SyncOps` both replication rights, by their display names. **B** gives `DirDelegates`, whose one member is `hd-ana`, WriteDacl on the domain object.

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force "$HOME\c12" | Out-Null; Set-Location "$HOME\c12"
# The domain's distinguished name, used below
$dom = (Get-ADDomain).DistinguishedName
# The audit list (SACL) the domain object already has: who is audited, for which rights
(Get-Acl "AD:$dom" -Audit).Audit | Format-Table IdentityReference, ActiveDirectoryRights, AuditFlags, ObjectType -AutoSize | Out-String -Width 220
# The four audit subcategories this lesson reads, as they are now
auditpol /get /subcategory:"Directory Service Access","Directory Service Changes","Kerberos Authentication Service","Kerberos Service Ticket Operations"
# Record changes to directory objects (event 5136), which is not configured by default
auditpol /set /subcategory:"Directory Service Changes" /success:enable | Out-Null
# Record failed Kerberos requests too (4768 and 4769 failures); success is already on
auditpol /set /subcategory:"Kerberos Authentication Service","Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null
# One help desk user (an ordinary domain user; you type its password)
New-ADUser -Name 'hd-ana' -SamAccountName 'hd-ana' -UserPrincipalName 'hd-ana@ad.lab.test' -AccountPassword (Read-Host -AsSecureString 'Password for hd-ana') -Enabled $true -Path "OU=Lab,$dom"
# A sync service account, created disabled with no password: it only needs to exist for the grant
New-ADUser -Name 'svc-sync' -SamAccountName 'svc-sync' -Enabled $false -Path "OU=Lab,$dom"
# Two groups an old project left behind
New-ADGroup -Name 'SyncOps' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$dom"
# The second group, for a delegation nobody wrote down
New-ADGroup -Name 'DirDelegates' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$dom"
# Members: the sync account in SyncOps, the help desk user in DirDelegates
Add-ADGroupMember -Identity 'SyncOps' -Members 'svc-sync'
# hd-ana joins DirDelegates
Add-ADGroupMember -Identity 'DirDelegates' -Members 'hd-ana'
# Misconfiguration A: SyncOps may replicate changes, secrets included (CA = control access, by the rights' display names)
dsacls $dom /G 'NSLAB\SyncOps:CA;Replicating Directory Changes' | Select-Object -Last 1
# The second half of A: the right that covers secret attributes
dsacls $dom /G 'NSLAB\SyncOps:CA;Replicating Directory Changes All' | Select-Object -Last 1
# Misconfiguration B: DirDelegates may rewrite the domain object's access list (WD = write DACL)
dsacls $dom /G 'NSLAB\DirDelegates:WD' | Select-Object -Last 1
# Show the new accounts and groups with their members
foreach ($g in 'SyncOps', 'DirDelegates') { "$($g): $((Get-ADGroupMember $g).SamAccountName -join ', ')" }
```

```text
IdentityReference                     ActiveDirectoryRights AuditFlags ObjectType
-----------------                     --------------------- ---------- ----------
Everyone               WriteProperty, WriteDacl, WriteOwner    Success 00000000-0000-0000-0000-000000000000
BUILTIN\Administrators                        ExtendedRight    Success 00000000-0000-0000-0000-000000000000
NSLAB\Domain Users                            ExtendedRight    Success 00000000-0000-0000-0000-000000000000
Everyone                                      WriteProperty    Success f30e3bbf-9ff0-11d1-b603-0000f80367c1
Everyone                                      WriteProperty    Success f30e3bbe-9ff0-11d1-b603-0000f80367c1

System audit policy

Category/Subcategory                      Setting
DS Access
  Directory Service Changes               No Auditing

  Directory Service Access                Success

Account Logon
  Kerberos Service Ticket Operations      Success

  Kerberos Authentication Service         Success

The command completed successfully
The command completed successfully
The command completed successfully
SyncOps: svc-sync
DirDelegates: hd-ana
```

Read the audit list first. Windows already audits writes to the domain object's access list for Everyone, and every extended right used by Administrators or Domain Users. The last two rows audit writes to two attributes identified by GUID. So a DCSync from an ordinary account would write event 4662 with no change here, provided Directory Service Access auditing is on, as the `auditpol` lines show it is on this domain controller. Then the three "completed successfully" lines, one per grant, and the membership lines: nothing a membership report would flag.

### Worked example: the first sweep

`replsweep.ps1` reads the domain object's access list and keeps every Allow entry that grants one of the three replication rights by GUID. It marks the holders Windows gives these rights by default as `expected` (Administrators, Domain Controllers, Enterprise Domain Controllers, Enterprise Read-only Domain Controllers) and everyone else as `FINDING`. Between the two stands `reviewed`, for holders a person has checked; that list is empty here.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c12"
# Write replsweep.ps1: every Allow entry on the domain object that hands out replication (or, with -Grantors, the power to grant it)
Set-Content -Encoding ASCII replsweep.ps1 @'
param([switch]$Grantors)
$dom = (Get-ADDomain).DistinguishedName
$rep = @{ [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes'; [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes All'; [guid]'89e95b76-444d-4c62-991a-0facbeda640c' = 'Replicating Directory Changes In Filtered Set' }
$default = 'BUILTIN\Administrators', 'NSLAB\Domain Controllers', 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS', 'NSLAB\Enterprise Read-only Domain Controllers'
$tier0 = $default + 'NT AUTHORITY\SYSTEM', 'NSLAB\Domain Admins', 'NSLAB\Enterprise Admins'
$reviewed = @()
$acl = Get-Acl "AD:$dom"
foreach ($a in $acl.Access) {
  if ($a.AccessControlType -ne 'Allow' -or "$($a.PropagationFlags)" -match 'InheritOnly') { continue }
  $r = "$($a.ActiveDirectoryRights)"; $gives = @()
  if ($r -match 'ExtendedRight' -and $rep.ContainsKey($a.ObjectType)) { $gives += $rep[$a.ObjectType] }
  if ($Grantors -and $r -match 'GenericAll') { $gives += 'GenericAll' }
  if ($Grantors -and $r -match 'ExtendedRight' -and $a.ObjectType -eq [guid]::Empty) { $gives += 'all extended rights' }
  if ($Grantors -and $r -match 'WriteDacl') { $gives += 'WriteDacl' }
  if ($Grantors -and $r -match 'WriteOwner') { $gives += 'WriteOwner' }
  if (-not $gives) { continue }
  $t = "$($a.IdentityReference)"; $ok = if ($Grantors) { $tier0 -contains $t } else { $default -contains $t }
  $members = ''
  if ($Grantors) { $g = Get-ADGroup -Filter "Name -eq '$(($t -split '\\')[-1])'" -ErrorAction SilentlyContinue; if ($g) { $members = (Get-ADGroupMember $g -Recursive | Where-Object objectClass -eq 'user' | ForEach-Object SamAccountName | Sort-Object) -join ' ' } }
  [pscustomobject]@{ Trustee = $t; Gives = $gives -join ', '; Verdict = $(if ($ok) { 'expected' } elseif ($reviewed -contains $t) { 'reviewed' } else { 'FINDING' }); Users = $members }
}
'@
# The first sweep: who holds one of the three replication rights by name (the rights' GUIDs)
.\replsweep.ps1 | Sort-Object Trustee, Gives | Format-Table Trustee, Gives, Verdict -AutoSize | Out-String -Width 220
```

```text
Trustee                                       Gives                                         Verdict
-------                                       -----                                         -------
BUILTIN\Administrators                        Replicating Directory Changes                 expected
BUILTIN\Administrators                        Replicating Directory Changes All             expected
BUILTIN\Administrators                        Replicating Directory Changes In Filtered Set expected
NSLAB\Domain Controllers                      Replicating Directory Changes All             expected
NSLAB\Enterprise Read-only Domain Controllers Replicating Directory Changes                 expected
NSLAB\SyncOps                                 Replicating Directory Changes                 FINDING
NSLAB\SyncOps                                 Replicating Directory Changes All             FINDING
NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS    Replicating Directory Changes                 expected
NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS    Replicating Directory Changes In Filtered Set expected
```

2 findings, both `SyncOps`: plant A. **`FINDING` means not explained yet. It doesn't mean remove it.** On a real domain the first one is often a program that needs the right: Entra Connect, which copies accounts and password hashes to Microsoft's cloud, uses an account whose name starts with `MSOL_`. Northstar's is `MSOL_sync01` ([Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)). The section on removing A asks the questions that tell the two apart.

Notice who isn't in the table. Domain Admins and Enterprise Admins hold no entry naming any of the three GUIDs, yet [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) and MITRE both list them among the groups that can run DCSync. Plant B isn't there either. The second sweep covers what this one misses.

### Worked example: the help desk's view

An attacker with `hd-ana`'s password needs no admin rights to read any of this. The block runs on the workstation as `hd-ana`, reads the domain object's access list through ADSI, keeps the entries that replicate or let their holder rewrite the list, and marks with `ME` the ones that name `hd-ana` or one of its groups. Then it reads the krbtgt account's `pwdLastSet` and **key version number** (`msDS-KeyVersionNumber`, which counts the account's password changes).

**Windows PowerShell**

```powershell
# On the workstation, signed in as hd-ana (an ordinary domain user, no admin rights, no RSAT): who am I and which groups
whoami; (whoami /groups /fo csv | ConvertFrom-Csv | Where-Object 'Group Name' -like 'NSLAB\*').'Group Name' -join ', '
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# The three replication rights' GUIDs, and the names this block prints for them
$rep = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Get-Changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Get-Changes-All'; '89e95b76-444d-4c62-991a-0facbeda640c' = 'In-Filtered-Set' }
# The groups this user is in, to mark entries that name one of them
$mine = @((whoami /groups /fo csv | ConvertFrom-Csv).'Group Name') + (whoami)
# Read the domain object's access list as this user, and keep the entries that replicate or rewrite the list
foreach ($a in ([adsi]"LDAP://$dom").ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.NTAccount])) {
  # Replication rights by GUID, or rights that let the holder change the access list
  $what = if ("$($a.ActiveDirectoryRights)" -match 'ExtendedRight' -and $rep.ContainsKey("$($a.ObjectType)")) { $rep["$($a.ObjectType)"] } elseif ("$($a.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner') { 'can rewrite the list' } else { $null }
  # Print each kept entry, with ME where it names this user or one of its groups
  if ($what) { '{0} {1} {2}' -f $(if ($mine -contains "$($a.IdentityReference)") { 'ME ' } else { '   ' }), "$($a.IdentityReference)", $what }
}
# The krbtgt account as this user sees it: when its password was last set, and its key version number
$s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=krbtgt,CN=Users,$dom", '(objectClass=*)', @('pwdLastSet', 'msDS-KeyVersionNumber'), 'Base')
# One base search on the account
$k = $s.FindOne().Properties
# Print both values
'krbtgt pwdLastSet {0:u} key version {1}' -f [datetime]::FromFileTimeUtc([long]$k['pwdlastset'][0]), $k['msds-keyversionnumber'][0]
```

```text
nslab\hd-ana
NSLAB\DirDelegates
    NT AUTHORITY\SYSTEM can rewrite the list
    BUILTIN\Administrators can rewrite the list
    NSLAB\Domain Admins can rewrite the list
    NSLAB\Enterprise Admins can rewrite the list
ME  NSLAB\DirDelegates can rewrite the list
    NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS Get-Changes
    NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS In-Filtered-Set
    BUILTIN\Administrators Get-Changes-All
    BUILTIN\Administrators Get-Changes
    BUILTIN\Administrators In-Filtered-Set
    NSLAB\Enterprise Read-only Domain Controllers Get-Changes
    NSLAB\Domain Controllers Get-Changes-All
    NSLAB\SyncOps Get-Changes
    NSLAB\SyncOps Get-Changes-All
krbtgt pwdLastSet 2026-11-15 19:11:36Z key version 2
```

One `ME` row: `DirDelegates`, plant B. An ordinary user can see that it may rewrite the domain object's access list, and so grant itself the replication rights. It can also see when the krbtgt password was last set: on the day the domain was built, at key version 2.

### Worked example: was the right used?

`SyncOps` has held both rights since the old project. Before you remove them, ask the log whether anyone used them. If the hashes were already taken, removing the right changes nothing about that, and this is an incident, not a clean-up.

The block first saves the whole Security log to a file, because the log overwrites its oldest events. Then it prints the oldest event the log still holds and lists every 4662 with access mask `0x100` and one of the three replication GUIDs. It leaves out the domain controllers, by name: a rule that skips every account ending in `$` would miss an ordinary computer account that holds the right ([Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)).

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c12"
# Save the whole Security log first, under a new name each time; the live log overwrites its oldest events
wevtutil epl Security "$HOME\c12\security-$(Get-Date -Format yyyyMMdd-HHmmss).evtx"
# The oldest event the log still holds: the search can't see anything before it
'log starts {0:u}' -f (Get-WinEvent -LogName Security -Oldest -MaxEvents 1).TimeCreated.ToUniversalTime()
# The domain controllers' own accounts, by name: they replicate all the time
$dcs = @(Get-ADDomainController -Filter * | ForEach-Object { "$($_.Name)$" })
# The three replication rights' GUIDs, as one pattern
$rep = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c'
# Every 4662 with access mask 0x100 (control access) and a replication GUID, from any account that isn't a domain controller
$used = @(foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4662 } -ErrorAction SilentlyContinue) {
  # Turn the event's data fields into a name-to-value table
  $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  # Keep the event only if all three conditions hold
  if ($d.AccessMask -eq '0x100' -and $d.Properties -match $rep -and $dcs -notcontains $d.SubjectUserName) { [pscustomobject]@{ TimeUtc = $e.TimeCreated.ToUniversalTime(); Account = $d.SubjectUserName; LogonId = $d.SubjectLogonId; Object = $d.ObjectName } }
})
# How many, then each one
"replication rights used by accounts that aren't domain controllers: $($used.Count)"; $used | Sort-Object TimeUtc | Format-Table -AutoSize | Out-String -Width 220
```

Output, from a second lab run on December 31, 2026, with the blank lines removed:

```text
log starts 2026-11-15 19:47:16Z
replication rights used by accounts that aren't domain controllers: 0
```

Zero is right here: `SyncOps` got its rights minutes earlier, and nobody has used them. A zero can also mean that the search is broken, so the run tested it. As the domain's Administrator, `repadmin /showchanges DC01 DC=ad,DC=lab,DC=test /statistics` read the domain's changes. That is a normal tool of Microsoft's, and it uses a replication right. Then the block ran again:

```text
log starts 2026-11-15 19:47:16Z
replication rights used by accounts that aren't domain controllers: 3
TimeUtc             Account       LogonId Object                                 
-------             -------       ------- ------                                 
1/1/2027 2:01:00 AM Administrator 0x69df0 %{f8322f22-1eec-4bf1-8791-9498e527aa4e}
1/1/2027 2:01:00 AM Administrator 0x69df0 %{f8322f22-1eec-4bf1-8791-9498e527aa4e}
1/1/2027 2:01:00 AM Administrator 0x69df0 %{f8322f22-1eec-4bf1-8791-9498e527aa4e}
```

The search works. Each row it lists is an account to explain. `LogonId` ties the row to the 4624 of the same logon, which names the address it came from. Here the explanation is the test itself.

**Zero rows doesn't mean nobody did it.** It means: not since the oldest event, not in this domain controller's log, and not by an account the audit list covers.

- Each domain controller writes its own events. With more than one, run the search on every one of them, or in the SIEM, which also keeps events longer.
- The audit list you printed covers members of Administrators and Domain Users. Computer accounts are in Domain Computers instead, so a server holding the right could use it and write no 4662. A managed service account, which modern sync tools may run under, may be missed the same way; this lab didn't test one. A domain administrator can close the gap with one more audit entry on the domain object: Domain Computers, extended rights, success. That leaves out the domain controllers, which replicate all the time. [Group Policy rights and managed passwords](C-14_group-policy-rights-and-managed-passwords.md) (Lesson C.14) shows how such an entry is added. This lab didn't add this one, so test it: use the right once from an account you expect to see, and look for the event.
- The block leaves out the domain controllers' own accounts, so it wouldn't show an intruder who uses one. Check that their 4662 events come from a domain controller's address: the 4624 with the same `LogonId` names it.

**One row you can't explain is a suspected theft of every password hash in the domain.** Keep the saved log, disable that account, end its sessions, then remove the right with the next block. After that, follow "What the double reset doesn't undo" below. Before you disable it, make sure a second domain administrator can sign in. If the account is the one you work with, sign in with the second one, from a clean machine, and disable it from there.

Apart from that test, this lab writes no such event: it has one domain controller and no intruder. So try the rule on [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)'s made-up 4662 samples, plus two made-up rows: an ordinary server's account, and a 4662 that isn't about replication.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/replkey && cd ~/mClab/replkey
# Write e4662.jsonl: made-up 4662 events, with simplified field names
cat > e4662.jsonl <<'EOF'
{"id": 4662, "time": "09:31:02", "account": "dc02$", "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}
{"id": 4662, "time": "09:33:47", "account": "jdoe-t1", "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}
{"id": 4662, "time": "10:05:40", "account": "MSOL_sync01", "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}
{"id": 4662, "time": "10:12:09", "account": "srv01$", "access_mask": "0x100", "properties": "89e95b76-444d-4c62-991a-0facbeda640c"}
{"id": 4662, "time": "10:15:30", "account": "jdoe-t1", "access_mask": "0x20", "properties": "bf967a86-0de6-11d0-a285-00aa003049e2"}
EOF
# The same rule: mask 0x100, one of the three GUIDs, and not a domain controller by name
jq -r --argjson dcs '["dc01$","dc02$"]' 'select(.id == 4662 and .access_mask == "0x100" and (.properties | test("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c")) and (.account as $a | $dcs | index($a) | not)) | "\(.time) \(.account) used a replication right"' e4662.jsonl
```

```text
09:33:47 jdoe-t1 used a replication right
10:05:40 MSOL_sync01 used a replication right
10:12:09 srv01$ used a replication right
```

`dc02$` is a domain controller and stays out. `srv01$` is a computer too, but not a domain controller, so it stays in. `MSOL_sync01` has the name of a directory sync account, which may be doing its job: check that it's the real one, on its usual server, at its usual time. `jdoe-t1` has no reason to replicate.

### Worked example: removing A

Ask four questions before you take a replication right away:

- **Who owns it?** Find a person who answers for the account or group, and what it was made for.
- **Does the program behind it still run?** Look at the service on its server.
- **When was the right last used?** That's the search you just ran.
- **What stops without it?** If the holder is Entra Connect's account, password changes stop reaching the cloud, and people can't sign in there with a new password.

If the right is still needed, keep it and put the holder's name in the script's `$reviewed` list. The row then says `reviewed` and stays in sight. Treat the account and the server it runs on as Tier 0, because whoever holds either one can pull every hash in the domain.

Here the answers are clear. The project is over, `svc-sync` is disabled, no 4662 names it, and nothing stops. So the right goes.

`dsacls /R` removes every entry a principal holds on one object. The block removes `SyncOps` and runs the first sweep again.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c12"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# Fix A: remove every entry SyncOps holds on the domain object (/R = revoke)
dsacls $dom /R 'NSLAB\SyncOps' | Select-Object -Last 1
# The first sweep again
.\replsweep.ps1 | Sort-Object Trustee, Gives | Format-Table Trustee, Gives, Verdict -AutoSize | Out-String -Width 220
```

```text
The command completed successfully

Trustee                                       Gives                                         Verdict
-------                                       -----                                         -------
BUILTIN\Administrators                        Replicating Directory Changes                 expected
BUILTIN\Administrators                        Replicating Directory Changes All             expected
BUILTIN\Administrators                        Replicating Directory Changes In Filtered Set expected
NSLAB\Domain Controllers                      Replicating Directory Changes All             expected
NSLAB\Enterprise Read-only Domain Controllers Replicating Directory Changes                 expected
NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS    Replicating Directory Changes                 expected
NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS    Replicating Directory Changes In Filtered Set expected
```

By the first sweep's measure the job is done: only the default holders are left.

### Worked example: the second sweep

The same script with `-Grantors` also keeps GenericAll, "all extended rights", WriteDacl and WriteOwner, treats only Tier 0 as expected, and lists the users behind each group (nested groups included). The block also prints the domain object's owner.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c12"
# Who owns the domain object (an owner may rewrite its access list)
"Owner: $((Get-Acl "AD:$((Get-ADDomain).DistinguishedName)").Owner)"
# The second sweep: also every entry that lets its holder grant itself the rights, and the users behind each group
.\replsweep.ps1 -Grantors | Sort-Object Trustee | Format-Table Trustee, Gives, Verdict, Users -AutoSize -Wrap | Out-String -Width 220
```

```text
Owner: BUILTIN\Administrators

Trustee                                       Gives                                         Verdict  Users
-------                                       -----                                         -------  -----
BUILTIN\Administrators                        Replicating Directory Changes All             expected Administrator labadmin
BUILTIN\Administrators                        Replicating Directory Changes In Filtered Set expected Administrator labadmin
BUILTIN\Administrators                        Replicating Directory Changes                 expected Administrator labadmin
BUILTIN\Administrators                        all extended rights, WriteDacl, WriteOwner    expected Administrator labadmin
NSLAB\DirDelegates                            WriteDacl                                     FINDING  hd-ana
NSLAB\Domain Admins                           all extended rights, WriteDacl, WriteOwner    expected Administrator
NSLAB\Domain Controllers                      Replicating Directory Changes All             expected
NSLAB\Enterprise Admins                       GenericAll                                    expected Administrator
NSLAB\Enterprise Read-only Domain Controllers Replicating Directory Changes                 expected
NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS    Replicating Directory Changes                 expected
NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS    Replicating Directory Changes In Filtered Set expected
NT AUTHORITY\SYSTEM                           GenericAll                                    expected
```

Plant B is found: `DirDelegates` with WriteDacl, and the `Users` column says who that means: `hd-ana`. The table also answers the question the first sweep raised. Domain Admins hold "all extended rights" and Enterprise Admins GenericAll, and each of those includes the three replication rights. The `Users` column matters for Tier 0 too: `labadmin` can replicate secrets because it's in Administrators, not because it's a domain admin.

### Worked example: removing B, and the record

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c12"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# Fix B: remove every entry DirDelegates holds on the domain object
dsacls $dom /R 'NSLAB\DirDelegates' | Select-Object -Last 1
# The second sweep again: only the FINDING rows, which should now be none
$f = @(.\replsweep.ps1 -Grantors | Where-Object Verdict -eq 'FINDING'); "FINDING rows: $($f.Count)"
# And the first sweep, for the record
.\replsweep.ps1 | Where-Object Verdict -eq 'FINDING' | Measure-Object | ForEach-Object { "first sweep FINDING rows: $($_.Count)" }
# Give the Security log a few seconds to write the last change
Start-Sleep -Seconds 5
# Every 5136 (a directory object was modified) the log holds, oldest first
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5136 } -ErrorAction SilentlyContinue | Sort-Object TimeCreated) {
  # Turn the event's data fields into a name-to-value table
  $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  # Keep only changes to the domain object's nTSecurityDescriptor (its access list)
  if ($d.ObjectDN -ne $dom -or $d.AttributeLDAPDisplayName -ne 'nTSecurityDescriptor') { continue }
  # Which planted group's SID the new or old value names
  $who = foreach ($g in 'SyncOps', 'DirDelegates') { if ($d.AttributeValue -match (Get-ADGroup $g).SID.Value) { $g } }
  # Time, who made the change, value added or deleted, and the planted groups named in that value
  '{0:HH:mm:ss} {1} {2} names: {3}' -f $e.TimeCreated, $d.SubjectUserName, $(if ($d.OperationType -eq '%%14674') { 'value added  ' } else { 'value deleted' }), $(if ($who) { $who -join ' ' } else { 'none' })
}
```

```text
The command completed successfully
FINDING rows: 0
first sweep FINDING rows: 0
20:01:42 Administrator value deleted names: none
20:01:42 Administrator value added   names: SyncOps
20:01:42 Administrator value deleted names: SyncOps
20:01:42 Administrator value added   names: SyncOps
20:01:42 Administrator value deleted names: SyncOps
20:01:42 Administrator value added   names: SyncOps DirDelegates
20:01:51 Administrator value deleted names: SyncOps DirDelegates
20:01:51 Administrator value added   names: DirDelegates
20:02:00 Administrator value deleted names: DirDelegates
20:02:00 Administrator value added   names: none
```

Both sweeps report no findings. The 5136 lines are the record a defender would alert on: each change to the domain object's access list is written as the old value deleted and the new value added, and the lines show which planted group each value names. The three grants in the first block and the two removals all appear, made by Administrator. Now the proof from the help desk's seat:

**Windows PowerShell**

```powershell
# On the workstation as hd-ana again: the domain's distinguished name, through ADSI
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# The three replication rights' GUIDs
$rep = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c'
# The groups this user is in, as before
$mine = @((whoami /groups /fo csv | ConvertFrom-Csv).'Group Name') + (whoami)
# Entries naming this user or its groups that replicate, rewrite the list, or give every extended right
$hits = @(([adsi]"LDAP://$dom").ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.NTAccount]) | Where-Object { $mine -contains "$($_.IdentityReference)" -and ("$($_.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner' -or ("$($_.ActiveDirectoryRights)" -match 'ExtendedRight' -and ($rep -contains "$($_.ObjectType)" -or $_.ObjectType -eq [guid]::Empty))) })
# How many, and each one
"entries giving hd-ana or its groups replication or control of the list: $($hits.Count)"; $hits | ForEach-Object { '{0} {1}' -f $_.IdentityReference, $_.ActiveDirectoryRights }
```

```text
entries giving hd-ana or its groups replication or control of the list: 0
```

No entry gives `hd-ana` or its groups replication or control of the list.

### Check your understanding

1. The first sweep listed Administrators but not Domain Admins. Why can Domain Admins still replicate secrets?
2. Why is WriteDacl on the domain object as dangerous as the replication rights themselves?
3. What did `hd-ana`, with no admin rights and no RSAT, learn from the workstation?

## The krbtgt key: two resets, and what a forged ticket leaves in the logs

### The problem

The security lead's next question: if someone did pull the krbtgt key at some point, how would we know, what would undo a forged ticket, and what would undo the theft? Those last two have different answers. Nobody has touched the krbtgt account since the domain was built, and nobody on the team has reset it before.

### The krbtgt key, its versions, and why twice

[Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) showed that the krbtgt account's key seals every TGT in the domain. The account is disabled; no one signs in as it. Each password change makes a new key and raises the account's key version number by one. Microsoft's forest recovery guide gives the procedure and the reasons for each step:

- Reset the password in Active Directory Users and Computers (Reset Password on the krbtgt account). The password you type isn't significant: the system generates a strong password of its own. This lesson does the same reset with `Set-ADAccountPassword -Reset`.
- Do it **twice**. The account's password history is 2: the two most recent passwords both still work, so after one reset a ticket sealed with the old key is still accepted. Only a **double reset** takes the old key out of the history.
- **In both cases below, check replication between the two resets.** The guide's note says why: no domain controller should be left replicating with an old password. Microsoft's krbtgt reset script checks that the new keys have replicated to every writable domain controller, and MITRE's mitigation says to force replication between the two resets.

How long to wait between the two depends on why you reset:

- **Planned change: wait 10 hours.** That's the default maximum lifetime of a user ticket and of a service ticket; if your policy sets a longer one, wait longer. Tickets sealed with the old key expire by themselves, and few people notice.
- **Suspected theft: the sources differ, and the incident lead decides.** Until the second reset the stolen key still works. Microsoft Incident Response's ransomware guide says to reset "twice in rapid succession", and Microsoft's krbtgt FAQ says the 10-hour gap lowers the impact but "may not add any benefit" for security. CISA's countermeasure says to wait at least 10 hours, so the first reset reaches every domain controller. A fast second reset has a price: everybody needs new tickets at once, and the FAQ says some non-Windows clients can't get them until their old ones expire.

After a theft, the order matters more than the speed. First take away the intruder's access and replication rights, or the new key is stolen too. Then reset, force replication and check it on every writable domain controller, and reset again.

Microsoft documents this for writable domain controllers. A read-only domain controller has its own krbtgt account (named `krbtgt_` and a number), which this lab doesn't have.

![The krbtgt password history holds two keys, so after one reset the old key still works and only a second reset removes it. In a planned change, wait 10 hours between the resets; after a suspected theft, the incident lead decides. In both cases check that the new key reached every writable domain controller. Other stolen password hashes still work after both resets.](assets/c-12-double-reset.svg)

### Worked example: reading the key

**Windows PowerShell**

```powershell
# On the domain controller: the domain's distinguished name and DNS name
$dom = (Get-ADDomain).DistinguishedName; $dns = (Get-ADDomain).DNSRoot
# The krbtgt account: disabled (no one signs in as it), when its password was last set, and its key version number
Get-ADUser krbtgt -Properties PasswordLastSet, msDS-KeyVersionNumber | Format-List Enabled, PasswordLastSet, msDS-KeyVersionNumber | Out-String -Width 220
# The replication metadata of its password attribute: local USN, the DC that made the change, version
repadmin /showobjmeta localhost "CN=krbtgt,CN=Users,$dom" | Select-String 'unicodePwd'
# How long tickets live here: the Kerberos settings in the Default Domain Policy (hours for TGTs, minutes for service tickets, days for renewal)
Select-String -Path "\\$dns\SYSVOL\$dns\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf" -Pattern 'MaxTicketAge|MaxServiceAge|MaxRenewAge' | ForEach-Object Line
# Every domain controller in the domain, and whether it is writable (each writable one holds the krbtgt key)
Get-ADDomainController -Filter * | Format-Table Name, IsReadOnly -AutoSize | Out-String -Width 220
```

```text
Enabled               : False
PasswordLastSet       : 11/15/2026 12:11:36 PM
msDS-KeyVersionNumber : 2

  12327              Default-First-Site-Name\DC01     12327 2026-11-15 12:11:36    2 unicodePwd
MaxTicketAge = 10
MaxRenewAge = 7
MaxServiceAge = 600

Name IsReadOnly
---- ----------
DC01      False
```

Key version 2, set when the domain was built. The `repadmin` line is the replication metadata of the password attribute, `unicodePwd`: the domain controller that made the last change, when, and a version number that matches the key version. The Default Domain Policy sets `MaxTicketAge` to 10 hours, so Microsoft's 10-hour wait for a planned change applies unchanged here. One writable domain controller holds the key.

### Worked example: a ticket that meets two resets

This is the one place the lesson runs a workstation block and domain controller blocks at the same time. Start this block on the workstation as `hd-ana` and leave its window open. It empties the session's ticket cache, gets a fresh TGT, asks for one service ticket, then reads krbtgt's key version every five seconds without asking for anything else. When it sees two resets, it asks for one more ticket with the TGT it has held since the start.

**Windows PowerShell**

```powershell
# On the workstation as hd-ana, in a window you leave open: start this session with no Kerberos tickets
klist purge | Out-Null
# The domain's distinguished name (this first directory read gets a fresh TGT and an LDAP service ticket)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# A function that reads krbtgt's key version number, which any domain user may read
function Get-Kvno { [int](New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=krbtgt,CN=Users,$dom", '(objectClass=*)', @('msDS-KeyVersionNumber'), 'Base')).FindOne().Properties['msds-keyversionnumber'][0] }
# A function that prints when this session's TGT was issued (the KDC's clock), in UTC like the domain controller's lines below
function Get-TgtStart { '{0:HH:mm:ss} UTC' -f [datetime]::Parse(((klist tgt | Select-String 'StartTime').Line -replace '^\s*StartTime\s*:\s*', '' -replace '\s*\(local\)', '')).ToUniversalTime() }
# A function that asks the KDC for one service ticket with the TGT this session holds, and prints the result
function Get-Ticket($spn) { $r = klist get $spn 2>&1 | Out-String; '{0}: {1}' -f $spn, $(if ($r -match 'retrieved successfully') { 'ticket issued' } else { ($r -split "`n" | Where-Object { $_ -match '0x' } | Select-Object -First 1).Trim() }) }
# The key version now, and when this session's TGT was issued
$start = Get-Kvno; 'krbtgt key version {0}, TGT issued {1}' -f $start, (Get-TgtStart)
# A first service ticket, before any reset
Get-Ticket 'host/dc01.ad.lab.test'
# The last key version this window has seen
$seen = $start
# Watch the key version for up to 15 minutes without asking for any ticket; after the second reset, ask for one
for ($i = 0; $i -lt 180; $i++) {
  # Read the key version again (the LDAP ticket from the start is reused, so the TGT is not touched)
  $v = Get-Kvno
  # Print each change of key version as it is seen
  if ($v -ne $seen) { "krbtgt key version $v"; $seen = $v }
  # Two resets after this TGT was issued: ask for a ticket with it, then stop watching
  if ($v -ge $start + 2) { Get-Ticket 'cifs/dc01.ad.lab.test'; break }
  # Wait five seconds between reads
  Start-Sleep -Seconds 5
}
# When the TGT this session holds now was issued: compare with the first line
'TGT now issued {0}' -f (Get-TgtStart)
```

While it watches, run the first reset on the domain controller, in a PowerShell window you opened before the reset. The block shows when that window's own TGT was issued, resets the password, asks for a service ticket with that old TGT, and reads the `unicodePwd` metadata on every writable domain controller, which is how you check that the reset has reached each one before the second.

**Windows PowerShell**

```powershell
# On the domain controller, in a PowerShell window opened before the reset: the domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# When this window's own TGT was issued (before the reset)
(klist tgt | Select-String 'StartTime').Line.Trim()
# Reset 1, as Microsoft documents it: the password you type is not used; the system generates a strong one
Set-ADAccountPassword krbtgt -Reset -NewPassword (Read-Host -AsSecureString 'Any password (the system generates its own)')
# The key version and the time of the reset
Get-ADUser krbtgt -Properties PasswordLastSet, msDS-KeyVersionNumber | Format-Table PasswordLastSet, msDS-KeyVersionNumber -AutoSize | Out-String -Width 220
# This window's TGT was sealed with the old key: ask for a service ticket with it now
klist get cifs/dc01.ad.lab.test | Select-String 'retrieved|Error|failed'
# Before a second reset: has the first reached every writable domain controller? Each should show the same version
foreach ($dc in Get-ADDomainController -Filter 'IsReadOnly -eq $false') { repadmin /showobjmeta $dc.HostName "CN=krbtgt,CN=Users,$dom" | Select-String 'unicodePwd' | ForEach-Object { "$($dc.Name): $($_.Line.Trim())" } }
```

```text
StartTime          : 12/7/2026 20:08:32 (local)

PasswordLastSet      msDS-KeyVersionNumber
---------------      ---------------------
12/7/2026 8:08:35 PM                     3

A ticket to cifs/dc01.ad.lab.test has been retrieved successfully.
DC01: 49259              Default-First-Site-Name\DC01     49259 2026-12-07 20:08:35    3 unicodePwd
```

Key version 3. The window's TGT was issued before the reset, sealed with the old key, and the KDC still issued a service ticket with it: one reset doesn't cut off a ticket sealed with the old key. On a real domain, a planned change waits the 10 hours here. After a suspected theft, you force replication here (`repadmin /syncall /AdeP`) and the incident lead says when to go on. In both cases, check the metadata on every writable domain controller again before the second reset. With one domain controller the lab goes straight on.

**Windows PowerShell**

```powershell
# On the domain controller. In a planned change, wait at least 10 hours after reset 1; always check replication again; in this one-DC lab, go on
# Reset 2: the same reset again, so the key from before reset 1 leaves the two-key history
Set-ADAccountPassword krbtgt -Reset -NewPassword (Read-Host -AsSecureString 'Any password (the system generates its own)')
# The key version and the time again
Get-ADUser krbtgt -Properties PasswordLastSet, msDS-KeyVersionNumber | Format-Table PasswordLastSet, msDS-KeyVersionNumber -AutoSize | Out-String -Width 220
```

```text
PasswordLastSet      msDS-KeyVersionNumber
---------------      ---------------------
12/7/2026 8:08:51 PM                     4
```

Key version 4. The workstation's window has finished:

```text
krbtgt key version 2, TGT issued 03:07:49 UTC
host/dc01.ad.lab.test: ticket issued
krbtgt key version 3
krbtgt key version 4
cifs/dc01.ad.lab.test: ticket issued
TGT now issued 03:08:53 UTC
```

The TGT the session held was issued before both resets. When the session asked for `cifs` with it, the ticket was issued anyway, and the last line shows why: the session now holds a TGT issued at the moment of the request. Windows got a new one with the password it already had, and the user saw nothing. The domain controller's log says what happened in between.

### Worked example: what the domain controller recorded

**Windows PowerShell**

```powershell
# On the domain controller, after the workstation's window has printed its last line: the two krbtgt resets in the last hour
$resets = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4724; StartTime = (Get-Date).AddHours(-1) } | Where-Object { $_.Properties[0].Value -eq 'krbtgt' } | Sort-Object TimeCreated)
# Read the log from five minutes before the first reset
$since = $resets[0].TimeCreated.AddMinutes(-5)
# All Kerberos ticket events since then: 4768 TGT issued, 4769 service ticket, 4770 TGT renewed
$ev = foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4768, 4769, 4770; StartTime = $since }) {
  # Turn each event's data fields into a name-to-value table, and keep the event with it
  $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; [pscustomobject]@{ E = $e; D = $d }
}
# The addresses hd-ana's requests came from
$addr = @($ev | Where-Object { $_.D.TargetUserName -like 'hd-ana*' } | ForEach-Object { $_.D.IpAddress } | Sort-Object -Unique)
# Print hd-ana's events, and any event from those addresses with no account name at all, oldest first
foreach ($x in $ev | Sort-Object { $_.E.TimeCreated }, { $_.E.RecordId }) {
  # Keep hd-ana's events and nameless events from its addresses
  if (-not ($x.D.TargetUserName -like 'hd-ana*' -or (-not $x.D.TargetUserName -and $addr -contains $x.D.IpAddress))) { continue }
  # Time in UTC, event ID, success or failure, account (or none), service, result code (4770 has none)
  '{0:HH:mm:ss} UTC {1} {2,-13} {3,-19} {4,-8} result {5}' -f $x.E.TimeCreated.ToUniversalTime(), $x.E.Id, ($x.E.KeywordsDisplayNames -join ''), $(if ($x.D.TargetUserName) { $x.D.TargetUserName } else { '(no account name)' }), $(if ($x.D.ServiceName) { $x.D.ServiceName } else { '-' }), $(if ($x.D.Status) { $x.D.Status } else { '-' })
}
# The resets themselves: 4724 (an attempt was made to reset an account's password) on krbtgt, and who made them
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4724; StartTime = $since } | Sort-Object TimeCreated) {
  # The event's data fields again
  $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  # Time, target and the account that reset it
  '{0:HH:mm:ss} UTC 4724 target {1} by {2}' -f $e.TimeCreated.ToUniversalTime(), $d.TargetUserName, $d.SubjectUserName
}
```

```text
03:07:47 UTC 4768 Audit Success hd-ana              krbtgt   result 0x0
03:07:47 UTC 4769 Audit Success hd-ana@AD.LAB.TEST  STUDENT$ result 0x0
03:07:48 UTC 4768 Audit Success hd-ana              krbtgt   result 0x0
03:07:48 UTC 4769 Audit Success hd-ana@AD.LAB.TEST  STUDENT$ result 0x0
03:07:48 UTC 4768 Audit Success hd-ana              krbtgt   result 0x0
03:07:48 UTC 4769 Audit Success hd-ana@AD.LAB.TEST  STUDENT$ result 0x0
03:07:49 UTC 4768 Audit Success hd-ana              krbtgt   result 0x0
03:07:49 UTC 4769 Audit Success hd-ana@AD.LAB.TEST  DC01$    result 0x0
03:07:50 UTC 4770 Audit Success hd-ana@AD.LAB.TEST  krbtgt   result -
03:07:50 UTC 4769 Audit Success hd-ana@AD.LAB.TEST  DC01$    result 0x0
03:08:53 UTC 4769 Audit Failure (no account name)   -        result 0x1f
03:08:53 UTC 4768 Audit Success hd-ana              krbtgt   result 0x0
03:08:53 UTC 4769 Audit Success hd-ana@AD.LAB.TEST  DC01$    result 0x0
03:08:35 UTC 4724 target krbtgt by Administrator
03:08:51 UTC 4724 target krbtgt by Administrator
```

Read it in order:

- 03:07:47 to 03:07:48: `hd-ana`'s sign-in on the workstation, TGTs and tickets for the workstation itself (`STUDENT$`). If you signed in long before the first reset, these lines fall outside the five-minute window.
- 03:07:49 to 03:07:50: the watcher's fresh TGT after `klist purge` (4768), the LDAP ticket it reads krbtgt with (4769 for `DC01$`), a **TGT renewal** (4770: the client handed its TGT back to the KDC and got it renewed) and the `host` ticket (4769). The renewal came before any reset, so the TGT stayed sealed with key version 2.
- Nothing from the workstation during either reset. The two 4724 lines at the end (03:08:35 and 03:08:51) were made by Administrator.
- 03:08:53: a 4769 **failure**, result `0x1f`, with no account name and no service. Microsoft's 4769 reference gives `0x1F` as KRB_AP_ERR_BAD_INTEGRITY, "Integrity check on decrypted field failed". The KDC couldn't open the TGT, because the key that sealed it had left the history, so it couldn't read whose ticket it was. Only the client address, which this block matched to `hd-ana`'s other events, ties the failure to a user.
- In the same second, a new 4768 for `hd-ana` and the `cifs` ticket with it.

### What a forged ticket would and wouldn't change

A golden ticket is a TGT made outside the KDC with a stolen krbtgt key. Compare it with what the run recorded for a real one:

- **No 4768.** A real TGT is issued by the KDC, and the KDC writes 4768 when it does. A forged one never passes through the KDC, so its first trace is the 4769 for the first service ticket asked for with it. Microsoft Defender for Identity's golden ticket alerts use this: one of them describes a service request with no Kerberos authentication request associated with it.
- **Nothing in the directory.** Forging writes nothing to the krbtgt account. Its `pwdLastSet`, key version and `unicodePwd` metadata change only when someone resets it, and each reset writes a 4724, as this run's two did. A key version that hasn't moved since the domain was built says the key is old, not that it's safe.
- **Ordinary-looking 4769s before the double reset.** The KDC accepts any TGT it can open with a key in the history, so a forged ticket's service-ticket requests are logged as successes for whatever account the ticket names. Defender for Identity looks for anomalies in them instead; its golden ticket alerts include "time anomaly", "nonexistent account" and "encryption downgrade".
- **A nameless failure after the double reset.** A ticket sealed with a key that has left the history fails exactly as `hd-ana`'s did: a 4769 failure, `0x1f`, with no account name. A real user's session recovers at once with a new 4768 from the same address. A forged ticket has no account password behind it for Windows to fall back on, so it can't recover the way `hd-ana`'s session did. That's why the double reset is the remedy Microsoft and MITRE give for forged tickets.

### What the double reset doesn't undo

The double reset stops forged TGTs. It doesn't undo the theft. Whoever could pull the krbtgt key could pull every other password hash in the domain with the same right, and each of those works until that account's password changes. Microsoft's FAQ says the same: resetting krbtgt "is only one part of a recovery strategy".

So ask what [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) asks: what could the intruder have read, not what did they use? After a DCSync the answer is every account. Work in this order:

1. **Save the evidence:** the Security logs of every domain controller, before they overwrite themselves.
2. **Shut out the intruder:** disable the account that used the right, end its sessions, and remove the right.
3. **Give every Tier 0 account a new password:** members of Administrators, Domain Admins and Enterprise Admins, and any other account that may replicate. Give every domain controller's own computer account a new one too, twice, one controller at a time, and check with `repadmin /replsum` that replication works before the next one. Those accounts replicate, so they count as Tier 0. With one of those hashes the intruder simply pulls the next krbtgt key.
4. **Reset krbtgt twice**, as above.
5. **Replace the rest:** service accounts, trusts with other domains, the other computer accounts, then all users.
6. **Close other ways in:** run both sweeps again, and look for new accounts, new group members and new grants.
7. **Search for past use:** sign-ins with the stolen accounts since the theft, from machines their owners don't use.

The order is this course's, built on that lesson's. For a proven theft, don't do it alone: Microsoft's FAQ says to open a case with Microsoft's Incident Response team, and the incident lead may decide to rebuild the domain instead.

### What a defender watches for

- Event 5136 on the domain object's `nTSecurityDescriptor`, from Directory Service Changes, which isn't configured by default. Every change to the access list that holds the replication rights shows up there.
- Event 4662 with access mask `0x100` and the replication GUIDs from any account that isn't a domain controller ([Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)). This domain object's default audit list covers Administrators and Domain Users. It misses computer accounts, and maybe managed service accounts, until you add an entry for them. Domain controllers replicate all the time, so this is a check on everyone else.
- Event 4724 on krbtgt from anyone, outside a planned change.
- 4769 and 4770 failures with result `0x1f` and no account name. Expect a burst right after a planned double reset; at any other time, follow the client address.
- The two sweeps for replication rights, on a schedule, compared with the last reviewed result, and krbtgt's `pwdLastSet`: Microsoft Defender for Identity flags a krbtgt password set more than 180 days ago.

### Check your understanding

4. Why does Microsoft say to reset the krbtgt password twice, what did the run show after the first reset, and what does an intruder who pulled the key by DCSync still hold after the second?
5. Why did the 4769 failure have no account name, and how did the block that reads the domain controller's log tie it to `hd-ana`?
6. Name two things a forged TGT would leave out of the domain controller's log that a real one put there.

## Common mistakes

**Sweeping for the three GUIDs only, or stopping at group names.** That sweep missed Domain Admins, Enterprise Admins and plant B. "All extended rights" and GenericAll include the replication rights, and WriteDacl or WriteOwner lets the holder grant them. Sweep for all of them. `labadmin` can replicate secrets through Administrators, and `hd-ana` could grant itself the rights through `DirDelegates`. List the users behind every group, nested groups included.

**Filtering Kerberos failures by account name.** The failure that showed an old TGT being refused had no account name. Filter by result code and client address too.

**Resetting krbtgt once, or calling two resets the recovery.** After one reset, a TGT sealed with the old key still got a service ticket. Only the second reset took that key out of the history. And two resets stop forged TGTs only: every other hash taken in the same theft works until that account gets a new password, Tier 0 first.

**Using one waiting time for every case.** In a planned change, wait 10 hours between the resets, or longer if your ticket lifetime is longer. After a suspected theft, every hour of waiting is an hour the stolen key still works, so the incident lead decides. Skipping the replication check is a mistake in both cases. The lab went straight on because it has one domain controller and a snapshot to restore.

**Removing the grant without asking anyone.** Search for 4662 first: if an intruder used the right, removing it is one step of an incident, not the end of a clean-up. And ask the owner: if a sync service uses it, removing it stops password changes from reaching the cloud.

## Try it

This exercise takes about 30 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/replkey`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: What does each grant let its holder do?**

Purpose: turn the sweeps' rows into findings a person can act on.

Do: the `run` rows are entries the two sweeps reported on the domain object; five made-up rows follow. A short script says what each grant lets its holder do with the directory, whether the holder is Tier 0, and whether a person has reviewed it.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/replkey && cd ~/mClab/replkey
# Write grants.csv: rows the run's two sweeps reported on the domain object (rows labeled run), plus made-up rows labeled sample
cat > grants.csv <<'CSV'
source,trustee,gives
run,NSLAB\SyncOps,Replicating Directory Changes
run,NSLAB\SyncOps,Replicating Directory Changes All
run,NSLAB\DirDelegates,WriteDacl
run,NSLAB\Domain Admins,all extended rights; WriteDacl; WriteOwner
run,NSLAB\Enterprise Admins,GenericAll
run,NSLAB\Domain Controllers,Replicating Directory Changes All
sample,NSLAB\Domain Users,Replicating Directory Changes
sample,NSLAB\svc-backup,WriteOwner
sample,NSLAB\Helpdesk-L2,all extended rights
sample,NSLAB\Web-Admins,ReadProperty
sample,NSLAB\MSOL_sync01,Replicating Directory Changes All
CSV
# Write repcheck.py: what each grant on the domain object lets its trustee do, and whether the trustee is Tier 0
cat > repcheck.py <<'PY'
#!/usr/bin/env python3
"""Read grants.csv (entries a sweep found on the domain object); say what each lets its trustee do with the directory."""
import csv
WHAT = {"Replicating Directory Changes All": "may replicate secret domain data",
        "Replicating Directory Changes": "may replicate directory changes",
        "Replicating Directory Changes In Filtered Set": "holds a replication right (filtered set)",
        "all extended rights": "holds every extended right, the replication rights included",
        "GenericAll": "holds every right, the replication rights included",
        "WriteDacl": "can grant itself the replication rights",
        "WriteOwner": "can take ownership, then grant itself the replication rights"}
TIER0 = {"BUILTIN\\Administrators", "NSLAB\\Domain Admins", "NSLAB\\Enterprise Admins", "NSLAB\\Domain Controllers",
         "NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS", "NSLAB\\Enterprise Read-only Domain Controllers", "NT AUTHORITY\\SYSTEM"}
# Holders a person has checked: owner known, service running, right still needed
REVIEWED = {"NSLAB\\MSOL_sync01"}
for r in csv.DictReader(open("grants.csv")):
    found = [WHAT[g.strip()] for g in r["gives"].split(";") if g.strip() in WHAT]
    if not found:
        verdict = "not in this script's list (" + r["gives"] + "): read it by hand"
    elif r["trustee"] in TIER0:
        verdict = "Tier 0, expected: " + found[0] + "; keep its membership small"
    elif r["trustee"] in REVIEWED:
        verdict = "reviewed: " + found[0] + "; still needed, so protect it as Tier 0"
    else:
        verdict = "PATH: " + found[0]
    print("%-7s %-26s %s" % (r["source"], r["trustee"], verdict))
PY
# Run it
python3 repcheck.py
```

Expected result:

```text
run     NSLAB\SyncOps              PATH: may replicate directory changes
run     NSLAB\SyncOps              PATH: may replicate secret domain data
run     NSLAB\DirDelegates         PATH: can grant itself the replication rights
run     NSLAB\Domain Admins        Tier 0, expected: holds every extended right, the replication rights included; keep its membership small
run     NSLAB\Enterprise Admins    Tier 0, expected: holds every right, the replication rights included; keep its membership small
run     NSLAB\Domain Controllers   Tier 0, expected: may replicate secret domain data; keep its membership small
sample  NSLAB\Domain Users         PATH: may replicate directory changes
sample  NSLAB\svc-backup           PATH: can take ownership, then grant itself the replication rights
sample  NSLAB\Helpdesk-L2          PATH: holds every extended right, the replication rights included
sample  NSLAB\Web-Admins           not in this script's list (ReadProperty): read it by hand
sample  NSLAB\MSOL_sync01          reviewed: may replicate secret domain data; still needed, so protect it as Tier 0
```

Success check: the three run rows that aren't Tier 0 (`SyncOps` twice and `DirDelegates`) are paths, and the Tier 0 rows are expected. `MSOL_sync01` says `reviewed`.

What to try next: add a row for `BUILTIN\Administrators` with `Replicating Directory Changes All` and decide whether "expected" is the end of the review. Who is in Administrators on your domain?

**Part 2: Which service tickets have no TGT behind them?**

Purpose: apply the check a defender has when a forged TGT is the worry, and see where it fails.

Do: write the two files below, then run the script. `events.csv` holds this run's Kerberos events for `hd-ana`'s address, read from the domain controller's log, plus made-up rows labeled `sample`. The script looks for a 4768 (TGT issued) for the same account in the 10 hours before each successful 4769 or 4770, and explains nameless `0x1f` failures by the next TGT from the same address.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/replkey && cd ~/mClab/replkey
# Write events.csv: hd-ana's Kerberos events from the domain controller's log (rows labeled run, all from the workstation), plus made-up rows labeled sample
cat > events.csv <<'CSV'
source,time,event,result,account,client
run,03:07:47,4768,0x0,hd-ana,workstation
run,03:07:47,4769,0x0,hd-ana,workstation
run,03:07:48,4768,0x0,hd-ana,workstation
run,03:07:48,4769,0x0,hd-ana,workstation
run,03:07:48,4768,0x0,hd-ana,workstation
run,03:07:48,4769,0x0,hd-ana,workstation
run,03:07:49,4768,0x0,hd-ana,workstation
run,03:07:49,4769,0x0,hd-ana,workstation
run,03:07:50,4770,0x0,hd-ana,workstation
run,03:07:50,4769,0x0,hd-ana,workstation
run,03:08:53,4769,0x1f,,workstation
run,03:08:53,4768,0x0,hd-ana,workstation
run,03:08:53,4769,0x0,hd-ana,workstation
sample,09:00:00,4768,0x0,jlee,10.20.30.42
sample,09:00:01,4769,0x0,jlee,10.20.30.42
sample,11:15:00,4769,0x0,jdoe,10.20.30.77
sample,11:15:02,4769,0x0,jdoe,10.20.30.77
sample,11:20:00,4769,0x1f,,10.20.30.90
sample,11:20:00,4769,0x1f,,10.20.30.42
sample,11:20:00,4768,0x0,jlee,10.20.30.42
CSV
# Write tgtgap.py: which service tickets and renewals have no TGT issued to the same account before them, and what each nameless 0x1f failure was
cat > tgtgap.py <<'PY'
#!/usr/bin/env python3
"""Read events.csv (4768 TGT issued, 4769 service ticket, 4770 TGT renewed). Times are seconds of one day, in UTC."""
import csv
secs = lambda t: sum(int(x) * m for x, m in zip(t.split(":"), (3600, 60, 1)))
rows = sorted(csv.DictReader(open("events.csv")), key=lambda r: secs(r["time"]))
# The time each account was last issued a TGT (4768 success)
issued = {}
for i, r in enumerate(rows):
    t, acct, ok = secs(r["time"]), r["account"], r["result"] == "0x0"
    if r["event"] == "4768" and ok:
        issued[acct] = (t, r["time"])
    elif r["event"] in ("4769", "4770") and ok:
        if acct in issued and t - issued[acct][0] <= 10 * 3600:
            print("ok          %-7s %s %s %s: TGT issued %s" % (r["source"], r["time"], r["event"], acct, issued[acct][1]))
        else:
            print("LOOK CLOSER %-7s %s %s %s: no TGT issued to this account in the 10 hours before, in this log" % (r["source"], r["time"], r["event"], acct))
    elif not ok and not acct:
        nxt = [x for x in rows[i + 1:] if x["client"] == r["client"] and x["event"] == "4768" and x["result"] == "0x0" and secs(x["time"]) - t <= 5]
        if nxt:
            print("ok          %-7s %s %s refused TGT from %s, then a new TGT for %s" % (r["source"], r["time"], r["result"], r["client"], nxt[0]["account"]))
        else:
            print("LOOK CLOSER %-7s %s %s refused TGT from %s with no new TGT after it" % (r["source"], r["time"], r["result"], r["client"]))
PY
# Run it
python3 tgtgap.py
```

Expected result:

```text
ok          run     03:07:47 4769 hd-ana: TGT issued 03:07:47
ok          run     03:07:48 4769 hd-ana: TGT issued 03:07:48
ok          run     03:07:48 4769 hd-ana: TGT issued 03:07:48
ok          run     03:07:49 4769 hd-ana: TGT issued 03:07:49
ok          run     03:07:50 4770 hd-ana: TGT issued 03:07:49
ok          run     03:07:50 4769 hd-ana: TGT issued 03:07:49
ok          run     03:08:53 0x1f refused TGT from workstation, then a new TGT for hd-ana
ok          run     03:08:53 4769 hd-ana: TGT issued 03:08:53
ok          sample  09:00:01 4769 jlee: TGT issued 09:00:00
LOOK CLOSER sample  11:15:00 4769 jdoe: no TGT issued to this account in the 10 hours before, in this log
LOOK CLOSER sample  11:15:02 4769 jdoe: no TGT issued to this account in the 10 hours before, in this log
LOOK CLOSER sample  11:20:00 0x1f refused TGT from 10.20.30.90 with no new TGT after it
ok          sample  11:20:00 0x1f refused TGT from 10.20.30.42, then a new TGT for jlee
```

Success check: every run row is `ok`, the run's failure is matched to the new TGT that followed it, and the three `LOOK CLOSER` lines are all samples: the two `jdoe` tickets, and a refused TGT from `10.20.30.90` that got no new one.

What to try next: the check has blind spots. A TGT issued by another domain controller, or before the log's oldest event, looks exactly like a forged one here. Write down what you'd check next for `jdoe` before calling it a golden ticket.

**Part 3: Run it on your domain**

Purpose: see the same results on your own lab (optional).

Do: from powered-off snapshots of the domain controller and the workstation, run the worked examples in order, the workstation blocks signed in as `hd-ana`. Start the workstation block that watches the key version before the domain controller block that does the first reset, and leave it running until it prints its last line. Restore both snapshots when you finish: the resets changed the lab domain's krbtgt key.

Success check: the shape matches the run: A in the first sweep, B only in the second, 5136 lines for every change, a service ticket from the old TGT after reset 1, and after reset 2 a nameless 4769 failure `0x1f` followed by a new 4768. Times and counts will differ.

## Summary

- Two planted grants gave non-Tier 0 groups the directory's secrets: A, both replication rights to `SyncOps`; B, WriteDacl on the domain object to `DirDelegates`, whose member `hd-ana` could read that from an ordinary seat.
- The first sweep, three GUIDs only, found A and missed B, Domain Admins and Enterprise Admins. The second sweep added the rights that let a holder grant them, with the users behind each group, and found B. Event 5136 recorded each change once its auditing was on.
- Before a grant goes, ask its owner what stops without it. A sync account such as `MSOL_sync01` keeps the right and is Tier 0. A search for event 4662 asks whether the right was used; an empty result covers only that log, its time span and the accounts the audit list names.
- The krbtgt key had version 2 since the domain was built. Two resets, took it to 4, each recorded as a 4724.
- After one reset a TGT sealed with the old key still got a service ticket. After two, the same kind of TGT failed with a 4769 failure `0x1f` and no account name.
- A forged TGT leaves no 4768 and changes nothing on the krbtgt account. Before the double reset its 4769s look ordinary; after it, it fails like the run's old TGT.
- Between the two resets, a planned change waits 10 hours. After a suspected theft the incident lead decides, because the stolen key works until the second reset. Both check replication first.
- The double reset doesn't undo the theft. Every other hash taken with it still works: shut out the intruder, then new passwords for Tier 0, the domain controllers' own accounts included, krbtgt twice, then service accounts, trusts, the other computer accounts and users.

### Key terms

- **Replication rights:** The three extended rights on the domain object (Replicating Directory Changes, Replicating Directory Changes All, Replicating Directory Changes In Filtered Set) that control asking a domain controller for directory changes; the second covers secret data.
- **Domain object:** The object at the head of a domain's partition (`DC=ad,DC=lab,DC=test` in this lab), whose access list holds the replication rights.
- **TGT renewal:** A request that hands a TGT back to the KDC to have it renewed, logged as event 4770.
- **Key version number:** `msDS-KeyVersionNumber`, which goes up by one with each password change; on krbtgt it says which key seals new TGTs.
- **Double reset:** Resetting the krbtgt password twice, so a key from before the first reset is no longer in the account's two-password history.

## Check your answers

1. **Because Domain Admins hold "all extended rights" on the domain object.** An entry granting control access with no GUID covers every extended right, the three replication rights included. The first sweep only looked for entries naming the three GUIDs.
2. **Because the holder can rewrite the access list and grant itself the replication rights.** It's one step away, and the step needs no other permission.
3. **That `DirDelegates`, its own group, could rewrite the domain object's access list**, and when the krbtgt password was last set and its key version. Any domain user can read both.
4. **Because the krbtgt account's password history is 2: after one reset the previous key still works.** The run showed it: a TGT issued before reset 1 still got a service ticket after it. Only after reset 2 was a TGT sealed with the original key refused. After the second reset the intruder still holds every other password hash in the domain, because the same right gives them all, and each works until that account's password changes. Tier 0 accounts come first, the domain controllers' own computer accounts included: with one of their hashes the intruder can pull the new krbtgt key too. Then service accounts, trusts, the other computer accounts and users.
5. **Because the KDC couldn't open the TGT, so it couldn't read whose it was.** The block collected the client addresses of `hd-ana`'s own events and kept nameless events from those addresses.
6. **A 4768 for the TGT, and any change on the krbtgt account** (a 4724, a new `pwdLastSet` or key version). A forged TGT never passes through the KDC's AS exchange and writes nothing to the directory.

**Try it answers.**

1. Part 1: `SyncOps` may replicate directory changes and secret domain data and `DirDelegates` can grant itself the rights: three paths. Domain Admins, Enterprise Admins and Domain Controllers are Tier 0 and expected. In the samples, `Domain Users` with a replication right is a path from every account in the domain, `svc-backup` with WriteOwner and `Helpdesk-L2` with all extended rights are paths, and `ReadProperty` isn't in the script's list, so a person reads it. `MSOL_sync01`, the sync account, holds the right for its work: it's on the reviewed list, stays in sight and is protected as Tier 0.
2. Part 2: every run row is accounted for: each service ticket and renewal follows a TGT issued to `hd-ana`, and the run's `0x1f` failure is followed in the same second by a new TGT from the workstation. In the samples, `jlee` is fine and so is its refused TGT, which got a new one; the two `jdoe` tickets have no TGT in this log, and the refused TGT from `10.20.30.90` got no new one: three rows to look at more closely, not three golden tickets.
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 7, 2026. The search for event 4662, the two cases for the waiting time and the part on what the double reset doesn't undo were added on January 1, 2027. The PowerShell search ran on December 31, 2026 on the same domain controller, from the same snapshot, after the blocks before it. The run saved the log under a fixed file name; the date in the name was added afterward and hasn't run on Windows. Its rule was also run on made-up samples in WSL. The questions before a removal, the `reviewed` verdict and the note on accounts the audit list misses were added on January 1, 2027 too. The changed `replsweep.ps1` ran in PowerShell 7.5.4 on Linux with stand-ins for the directory cmdlets, with `MSOL_sync01` on the reviewed list and off it; it hasn't run on a domain since. The lab run was on December 7, 2026 on the course's lab domain: DC01 (Windows Server 2025 Standard Evaluation, domain and forest functional level 2025) and the Windows 11 VM (Windows 11 Pro, no RSAT), on the host-only network with no route out. Every other PowerShell block above ran from powered-off snapshots and every output is copied from that run. The replication rights' names and GUIDs, the domain object's access and audit lists, the audit policy, the Kerberos policy and the krbtgt account's state were read from DC01 itself.

- Microsoft Learn, [DS-Replication-Get-Changes-All extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all) and [DS-Replication-Get-Changes-In-Filtered-Set extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-in-filtered-set) (read December 21, 2026): display names, GUIDs, and Get-Changes-All as the right that allows the replication of secret domain data.
- Microsoft, [MS-ADTS 5.1.3.2.1 Control Access Rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/1522b774-6464-41a3-87a5-1e5633c3fbbb) (read December 21, 2026): an entry granting control access with no GUID covers every control access right.
- Microsoft Learn, [AD Forest Recovery: Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password) (read December 21, 2026): the procedure, the typed password not being significant, twice, 10 hours between, a password history of 2, writable domain controllers only.
- Microsoft Learn, [Microsoft Incident Response ransomware approach and best practices](https://learn.microsoft.com/en-us/security/ransomware/incident-response-playbook-dart-ransomware-approach) (read January 1, 2027): in containment, reset the krbtgt password twice in rapid succession, with all domain controllers you keep online.
- Microsoft Community Hub, [FAQs from the Field on KRBTGT Reset](https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/faqs-from-the-field-on-krbtgt-reset/2367838) (read January 1, 2027): only one part of a recovery strategy, what a 10-hour gap does and doesn't add, the impact on clients, and the advice to open a case when an attack is suspected.
- CISA, [Reset Kerberos Ticket Granting Ticket (KRBTGT) Password Twice, CM0050](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0050) (read January 1, 2027): at least 10 hours before the second reset, so the first one fully propagates.
- Microsoft Learn, [Active Directory forest recovery: perform the initial recovery](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-perform-initial-recovery) (checked January 1, 2027): the domain controller's computer account password twice, then krbtgt twice, and trust passwords after a breach.
- Microsoft Learn, [Synchronize replication with all partners](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc816915(v=ws.10)), [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) and [Active Directory security groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups) (read January 1, 2027): `repadmin /syncall` and its flags, saving a log with `epl`, and Domain Computers as the default group of computer accounts.
- Microsoft Learn, [Microsoft Entra Connect: accounts and permissions](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) (read January 1, 2027): the sync account's name starts with `MSOL_`, and password hash sync needs Replicate Directory Changes and Replicate Directory Changes All.
- Microsoft Security blog, [krbtgt account password reset scripts](https://www.microsoft.com/en-us/security/blog/2015/02/11/krbtgt-account-password-reset-scripts-now-available-for-customers/) (read December 21, 2026): a script that resets the krbtgt password and validates replication of its keys to every writable domain controller.
- Microsoft Learn, [4769(S, F): A Kerberos service ticket was requested](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) (read December 21, 2026): failure code `0x1F` KRB_AP_ERR_BAD_INTEGRITY, the Renew ticket option, account name optional; [4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768), [4770](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4770), [4662](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662) and [Audit Kerberos Service Ticket Operations](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-kerberos-service-ticket-operations) (read December 21, 2026).
- Microsoft Learn, [Microsoft Defender for Identity classic alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) (read December 21, 2026): the golden ticket alert names and the encryption downgrade alert's missing authentication request; [Change password for krbtgt account](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts) (read December 21, 2026): krbtgt passwords set more than 180 days ago, reset twice.
- MITRE ATT&CK, [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/) and [T1558.001 Golden Ticket](https://attack.mitre.org/techniques/T1558/001/) (read December 21, 2026): the IDs, the groups that can run DCSync by default and the double-reset mitigation.

---

Previous: [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11)

[Elective C overview](00_Module_overview.md)

Next: [Certificate templates and ESC1](C-13_certificate-templates-and-esc1.md) (Lesson C.13)
