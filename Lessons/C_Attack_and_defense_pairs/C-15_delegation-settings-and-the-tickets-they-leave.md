# Lesson C.15: Delegation settings and the tickets they leave

Elective C: Attack and defense pairs · about 90 minutes · status: reviewed · facts checked 2026-12-10

## Why this matters

[Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4) described Kerberos delegation from the outside: a front-end server that reaches a back end *as the user*, in three kinds, unconstrained, constrained and resource-based. Each kind is a setting on an account, and each setting is a promise the domain makes about who may act as whom. Two things make those settings dangerous. The first is who can write them: resource-based delegation is set on the back end's own computer object, so anyone with a write right there can name a front end of their choosing. The second is what the setting leaves behind: a server trusted for unconstrained delegation keeps a copy of the ticket-granting ticket (TGT) of every user who connects to it, including an administrator who opens one of its shares.

Attack tools exist that request and replay these tickets. This lesson doesn't run any of them. It plants three delegation settings inside snapshots of the lab domain, finds them with a short sweep written with the tools a domain controller already has, reads one of them from the help desk user's seat, and then does what an administrator does every day: opens a share on the delegating server. You'll see, with Windows' own `klist`, the forwarded TGT that visit left there, and the event that says so. Then the controls go on one at a time, and each is checked the same way.

## Before you start

This lesson builds on these:

- Security descriptors and access control entries, from [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3), and [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11)'s sweep of the access lists on Tier 0 objects.
- The Security log and reading events with `Get-WinEvent`, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Computer and user objects, distinguished names and the privileged groups, from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).
- TGTs, service tickets, SPNs and `klist`, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- The three kinds of delegation, the sensitive flag and Protected Users, from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4).
- Attack graphs and paths, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab you need the lab domain from Mission 11 Part 2: the domain controller, the member server and the Windows 11 VM joined to it. Take powered-off snapshots of all three before you start; restoring them is the undo for everything here. Blocks marked for the domain controller run in a PowerShell window opened as Administrator, signed in as a domain administrator. The member server's blocks were run from the domain controller with `Invoke-Command`; you can paste them into an Administrator window on the member server instead. Blocks marked for the workstation say which account to sign in as: `hd-ana`, the help desk user the first block makes, with no admin rights and no extra tools installed, or the domain's administrator, for the two blocks that play an administrator at work. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the three delegation settings and the attribute or flag that holds each, and say which of them an account outside Tier 0 can be given the right to write.
- Sweep a domain for every delegation setting, every non-admin who can set resource-based delegation, the computer account quota, and the admins a delegating server could act as.
- Show with `klist` and event 4624 what an unconstrained delegation server holds after an administrator visits, and what changes when the account is marked sensitive.
- Remove each setting in an order that leaves no ticket behind, and prove each path is gone.

## Which accounts can act as another user, and who can set that

### The problem

Northstar's reporting server was set to "trust this computer for delegation to any service" years ago, when a report needed to reach a file share as the person reading it. The intranet's service account, `svc-web`, was given constrained delegation to the reporting server's file service "with any authentication protocol" so a scheduled job could run as different users. And the help desk was given a write right on the reporting server's computer object "to fix its description". Nobody has read these settings since.

### Three settings, three places

Each kind of delegation lives in a different place, and that decides who can set it.

- **Unconstrained delegation** is a bit in the front-end account's `userAccountControl`: `TRUSTED_FOR_DELEGATION`, 0x80000. Domain controllers have it by design. On any other account it means a client that gets a service ticket for that account also sends it a forwarded copy of the user's TGT.
- **Constrained delegation** is a list of SPNs in the front end's `msDS-AllowedToDelegateTo` attribute. On its own, the front end can act only as users who signed in to it with Kerberos, and only to the services on its list. A second bit, `TRUSTED_TO_AUTH_FOR_DELEGATION` (0x1000000), adds **protocol transition**: the front end may ask the domain controller for a ticket to itself in any user's name, without that user signing in at all, and then pass it on to the listed services. Active Directory Users and Computers calls that "Use any authentication protocol".
- **Resource-based constrained delegation** is stored on the back end, in `msDS-AllowedToActOnBehalfOfOtherIdentity`, a security descriptor that names the front ends it accepts. PowerShell shows it as `PrincipalsAllowedToDelegateToAccount`. Microsoft's overview notes that the domain controller always allows protocol transition for it.

The first two need the user right "Enable computer and user accounts to be trusted for delegation" (`SeEnableDelegationPrivilege`), which on domain controllers only Administrators hold by default. The third needs no special right at all: whoever can write the attribute on the back end's computer object can set it. That attribute is part of the Account Restrictions property set, so a right on the whole set reaches it too. One more setting turns a write right into a path. A resource-based entry has to name an account with an SPN, and by default every authenticated user can create up to ten computer accounts in the domain, a limit called the **computer account quota** (`ms-DS-MachineAccountQuota`). Computer accounts carry SPNs. A user who can write the back end's attribute and can add a computer holds both halves.

Nothing about this requires an exploit. These are the settings working as designed for an account nobody meant to have them. MITRE ATT&CK files the abuse under T1558, Steal or Forge Kerberos Tickets, and using a stolen TGT under T1550.003, Pass the Ticket. This lesson stops at reading the settings and the tickets they leave.

![Three kinds of delegation in three places: unconstrained and constrained delegation on the front end, both needing SeEnableDelegationPrivilege, and resource-based delegation on the back end, which needs only write access to one attribute; the default computer account quota supplies the account with an SPN it must name.](assets/c-15-three-settings.svg)

### Worked example: three settings planted in the snapshot

The first block makes the scene inside the snapshot: a `HelpDesk` group with one ordinary user, `hd-ana`, and three misconfigurations. **U** trusts the member server, `NSLAB-SRV01`, for unconstrained delegation. **K** gives the existing service account `svc-web` constrained delegation to the member server's file service (`cifs`), with protocol transition. **R** gives HelpDesk write on the member server's resource-based delegation attribute, written with `dsacls` as write property (`WP`) on that one attribute.

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force "$HOME\c15" | Out-Null; Set-Location "$HOME\c15"
# The domain's distinguished name, used below
$dom = (Get-ADDomain).DistinguishedName
# The help desk group, in the Lab OU
New-ADGroup -Name 'HelpDesk' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$dom"
# One help desk user (an ordinary domain user; you type its password)
New-ADUser -Name 'hd-ana' -SamAccountName 'hd-ana' -UserPrincipalName 'hd-ana@ad.lab.test' -AccountPassword (Read-Host -AsSecureString 'Password for hd-ana') -Enabled $true -Path "OU=Lab,$dom"
# Put hd-ana in HelpDesk
Add-ADGroupMember -Identity 'HelpDesk' -Members 'hd-ana'
# Misconfiguration U: the member server trusted for unconstrained delegation ("the reporting app needed it once")
Set-ADAccountControl -Identity 'NSLAB-SRV01$' -TrustedForDelegation $true
# Misconfiguration K: svc-web may delegate to the member server's file service...
Set-ADUser -Identity 'svc-web' -Add @{ 'msDS-AllowedToDelegateTo' = 'cifs/NSLAB-SRV01', 'cifs/NSLAB-SRV01.ad.lab.test' }
# ...for any user, without that user signing in to it (protocol transition, "use any authentication protocol")
Set-ADAccountControl -Identity 'svc-web' -TrustedToAuthForDelegation $true
# Misconfiguration R: HelpDesk may write the member server's resource-based delegation list (WP = write property)
dsacls "CN=NSLAB-SRV01,CN=Computers,$dom" /G 'NSLAB\HelpDesk:WP;msDS-AllowedToActOnBehalfOfOtherIdentity' | Select-Object -Last 1
# Show the two account settings as the directory now holds them
Get-ADComputer 'NSLAB-SRV01' -Properties TrustedForDelegation | ForEach-Object { 'NSLAB-SRV01$: trusted for delegation ' + $_.TrustedForDelegation }
# svc-web's delegation list and its protocol transition flag
Get-ADUser 'svc-web' -Properties msDS-AllowedToDelegateTo, TrustedToAuthForDelegation | ForEach-Object { "svc-web: delegates to $($_.'msDS-AllowedToDelegateTo' -join ', '); any protocol $($_.TrustedToAuthForDelegation)" }
```

```text
The command completed successfully
NSLAB-SRV01$: trusted for delegation True
svc-web: delegates to cifs/NSLAB-SRV01.ad.lab.test, cifs/NSLAB-SRV01; any protocol True
```

One "completed successfully" from `dsacls`, and both account settings read back from the directory. No group membership changed, and HelpDesk still looks like an ordinary group in every membership report.

### Worked example: the sweep

`delegsweep.ps1` reads the whole domain, not only the accounts this lesson planted settings on. It reports six kinds of row. `unconstrained`: any account trusted for delegation that isn't a domain controller (primary group 516). `constrained`: any account with a delegation list, and whether it may use any protocol. `rbcd`: any computer whose own list names front ends. `can-set-rbcd`: any allow entry outside Tier 0 on a non-DC computer that writes the resource-based attribute, by name, through the Account Restrictions property set, through all properties, or through full control, generic write, or the right to rewrite the access list or take ownership. `quota`: the computer account quota, if it is above 0. `exposed`: enabled users in Domain Admins, Enterprise Admins or Administrators, nested groups included, who are neither marked sensitive nor in Protected Users. If the built-in Administrator is missing from these rows, check that it has the flag and isn't only in the group.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c15"
# Write delegsweep.ps1: every delegation setting in the domain, who outside Tier 0 can add one, and which admins are exposed
@'
# delegsweep.ps1: delegation settings, who can set resource-based delegation, the computer quota, and exposed admins
$d = Get-ADDomain; $dom = $d.DistinguishedName
# Tier 0 and the system principals whose rights are by design
$t0 = 'NSLAB\Domain Admins', 'NSLAB\Enterprise Admins', 'BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', 'NSLAB\Domain Controllers', 'NT AUTHORITY\SELF', 'NSLAB\Key Admins', 'NSLAB\Enterprise Key Admins', 'CREATOR OWNER'
# The schema GUID of the resource-based delegation list, and the Account Restrictions property set that holds it
$rb = (Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=msDS-AllowedToActOnBehalfOfOtherIdentity)' -Properties schemaIDGUID).schemaIDGUID -as [guid]
$ar = [guid](Get-ADObject -SearchBase "CN=Extended-Rights,$((Get-ADRootDSE).configurationNamingContext)" -LDAPFilter '(cn=User-Account-Restrictions)' -Properties rightsGuid).rightsGuid
$rows = @()
# Unconstrained: any account trusted for delegation that is not a domain controller (primary group 516)
foreach ($o in Get-ADObject -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)' -Properties sAMAccountName, primaryGroupID) {
  # Domain controllers are trusted for delegation by design
  if ($o.primaryGroupID -ne 516) { $rows += [pscustomobject]@{ Kind = 'unconstrained'; Account = $o.sAMAccountName; Detail = 'receives the TGT of every user who connects' } }
}
# Constrained: accounts with a delegation list, and whether they may use any authentication protocol
foreach ($o in Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties sAMAccountName, msDS-AllowedToDelegateTo, userAccountControl) {
  # 0x1000000 is TRUSTED_TO_AUTH_FOR_DELEGATION (protocol transition)
  $any = [bool]($o.userAccountControl -band 0x1000000)
  # One row per account
  $rows += [pscustomobject]@{ Kind = 'constrained'; Account = $o.sAMAccountName; Detail = "to $($o.'msDS-AllowedToDelegateTo' -join ', '); any protocol $any" }
}
# Resource-based: computers whose own list names front ends that may delegate to them
foreach ($o in Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties PrincipalsAllowedToDelegateToAccount) {
  # One row per computer
  $rows += [pscustomobject]@{ Kind = 'rbcd'; Account = $o.SamAccountName; Detail = "accepts $(($o.PrincipalsAllowedToDelegateToAccount | ForEach-Object { ($_ -split ',')[0] }) -join ', ')" }
}
# Who outside Tier 0 can write a computer's resource-based list (by name, through the property set, through all properties, or by owning the object)
foreach ($c in Get-ADComputer -Filter * -Properties primaryGroupID | Where-Object primaryGroupID -ne 516) {
  # The computer object's access list and owner
  $acl = Get-Acl "AD:$($c.DistinguishedName)"
  # Allow entries on the computer object that reach the list
  foreach ($a in $acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.IdentityReference)" -notin $t0 }) {
    # The rights as text, for the tests below
    $r = "$($a.ActiveDirectoryRights)"
    # A write on the list itself, on its property set, or on every property
    $wp = $r -match 'WriteProperty' -and ($a.ObjectType -in $rb, $ar, [guid]::Empty)
    # Full control, generic write, or the right to rewrite the access list or take ownership
    $full = $r -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner'
    # Account Operators' full control is the schema default (keep the group empty, as Lesson C.11 says)
    $note = if ("$($a.IdentityReference)" -eq 'BUILTIN\Account Operators') { 'schema default' } elseif ("$($a.IdentityReference)" -eq $acl.Owner) { 'owner of the object; can set who may delegate to it' } else { 'can set who may delegate to it' }
    # One row per entry
    if ($wp -or $full) { $rows += [pscustomobject]@{ Kind = 'can-set-rbcd'; Account = "$($a.IdentityReference) on $($c.SamAccountName)"; Detail = "$r; $note" } }
  }
}
# The computer account quota: an RBCD path needs an account with an SPN, and by default any user can create ten computers
$q = (Get-ADObject $dom -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
# A row only if ordinary users may add computers
if ($q -gt 0) { $rows += [pscustomobject]@{ Kind = 'quota'; Account = 'Authenticated Users'; Detail = "may each add $q computer accounts" } }
# Privileged users a delegating server could act as: not marked sensitive and not in Protected Users
$pu = @((Get-ADGroupMember 'Protected Users' -Recursive).SamAccountName)
foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Administrators') {
  # Each enabled user in the group, nested groups included
  foreach ($m in Get-ADGroupMember $g -Recursive | Where-Object objectClass -eq 'user') {
    # Read the sensitive flag and whether the account is enabled
    $u = Get-ADUser $m -Properties AccountNotDelegated
    # One row per exposed admin, once
    if ($u.Enabled -and -not $u.AccountNotDelegated -and $u.SamAccountName -notin $pu -and $u.SamAccountName -notin $rows.Account) { $rows += [pscustomobject]@{ Kind = 'exposed'; Account = $u.SamAccountName; Detail = "in $g; can be delegated" } }
  }
}
# Print the rows
$rows | Format-Table -AutoSize | Out-String -Width 200
'@ | Set-Content -Encoding UTF8 .\delegsweep.ps1
# Run the sweep
.\delegsweep.ps1
```

```text
Kind          Account                                   Detail
----          -------                                   ------
unconstrained NSLAB-SRV01$                              receives the TGT of every user who connects
constrained   svc-web                                   to cifs/NSLAB-SRV01.ad.lab.test, cifs/NSLAB-SRV01; any protocol True
can-set-rbcd  BUILTIN\Account Operators on STUDENT$     GenericAll; schema default
can-set-rbcd  BUILTIN\Account Operators on NSLAB-SRV01$ GenericAll; schema default
can-set-rbcd  NSLAB\labadmin on NSLAB-SRV01$            WriteProperty; owner of the object; can set who may delegate to it
can-set-rbcd  NSLAB\HelpDesk on NSLAB-SRV01$            WriteProperty; can set who may delegate to it
quota         Authenticated Users                       may each add 10 computer accounts
exposed       Administrator                             in Domain Admins; can be delegated
exposed       labadmin                                  in Administrators; can be delegated
```

The sweep found all three plants: U as the `unconstrained` row, K as the `constrained` row with "any protocol True", and R as HelpDesk's `can-set-rbcd` row. There is no `rbcd` row, because no computer accepts anyone yet; R is a right to make one. It also found four things nobody planted. Account Operators holds full control on both computers, which is the schema default [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) met (keep that group empty). `labadmin` owns the member server's computer object and holds write on its Account Restrictions: the rights an object's creator keeps. Microsoft's domain join hardening notes (KB5020276) warn that a computer account can keep "potentially risky, unwanted permissions for the original owner" unless someone reviews them. Here `labadmin` is in Administrators, so it is already Tier 0; in a domain where a help desk account joins computers, the same row would be a path to every computer it joined. The quota is the default 10, and two admins are exposed: any server trusted for delegation could act as either of them.

### Worked example: the help desk's view

From `hd-ana`'s seat the same right looks like this. She has no admin tools, but any user can ask the domain controller for `allowedAttributesEffective`, the attributes it says the caller may write on an object. The block asks for both planted accounts, keeps only the three attributes that hold delegation settings, and reads the quota and the member server's SPNs, which every user may read.

**Windows PowerShell**

```powershell
# On the workstation, signed in as hd-ana (an ordinary domain user, no admin rights, no RSAT): who am I
whoami
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# The two accounts to ask about
$targets = [ordered]@{ 'NSLAB-SRV01$' = "CN=NSLAB-SRV01,CN=Computers,$dom"; 'svc-web' = "CN=svc-web,OU=Lab,$dom" }
# Ask the domain controller which delegation attributes this user may write on each
foreach ($k in $targets.Keys) {
  # A base search for the constructed attribute allowedAttributesEffective (computed for the caller)
  $b = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$($targets[$k])", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # Keep the attributes that hold delegation settings
  $w = @($b.FindOne().Properties['allowedattributeseffective'] | Where-Object { $_ -in 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-AllowedToDelegateTo', 'userAccountControl' })
  # Print what she may write
  '{0}: may write {1}' -f $k, $(if ($w) { $w -join ' ' } else { 'none of the delegation attributes' })
}
# Any user may read the domain's computer account quota
"computer account quota: $(([adsi]"LDAP://$dom").Properties['ms-DS-MachineAccountQuota'])"
# Any user may also read a computer's SPNs (a front end named in a resource-based list needs an account with SPNs)
'NSLAB-SRV01$ SPNs: ' + ([adsi]"LDAP://$($targets['NSLAB-SRV01$'])").Properties['servicePrincipalName'].Count
```

```text
nslab\hd-ana
NSLAB-SRV01$: may write msDS-AllowedToActOnBehalfOfOtherIdentity
svc-web: may write none of the delegation attributes
computer account quota: 10
NSLAB-SRV01$ SPNs: 6
```

On the member server she may write exactly `msDS-AllowedToActOnBehalfOfOtherIdentity`; on `svc-web`, nothing. The quota says she may add 10 computers, each an account with SPNs she would control. Together those are R's path: add a computer, name it in the member server's list, and that computer may then ask for tickets to the member server in the name of any user who isn't protected. This lesson doesn't take either step. Asking the questions changed nothing.

### Check your understanding

1. Unconstrained and constrained delegation need `SeEnableDelegationPrivilege` to set. Why doesn't resource-based delegation?
2. The sweep found no `rbcd` row, yet HelpDesk's `can-set-rbcd` row is a path. What else in the sweep's output does that path use?
3. What does "any protocol True" on `svc-web`'s row add to its delegation list?

## What a delegating server holds, and the accounts it must never get

### The problem

The settings are only half the story. A setting decides what a server *may* do; the tickets decide what it *holds* right now. An administrator who opens a share on the reporting server to check a log file hands it more than a service ticket, and nothing on the administrator's screen says so.

### Forwarded TGTs and the ok_as_delegate flag

When the domain controller issues a service ticket for an account trusted for delegation, it sets the **ok_as_delegate** flag on that ticket; Microsoft's ticket flags table says it must. RFC 4120 describes the flag as the realm's way of telling the client that the server "has been determined by the policy of the realm to be a suitable recipient of delegation". Windows clients take the hint: they ask the domain controller for a **forwarded TGT**, a copy of their TGT marked `forwarded`, and send it to the server inside the authentication. The server's logon session for that user now holds a TGT it can use to ask for tickets to any service, as that user, until it expires.

Event 4624 records the difference in its **impersonation level** field. A logon whose session can act as the user on other machines is logged as Delegation; one that can act as the user only on this machine is logged as Impersonation.

Two controls stop this for the accounts that matter. Marking an account "Account is sensitive and cannot be delegated" (`NOT_DELEGATED`, 0x100000 in `userAccountControl`) stops any server from receiving or using that account's delegated identity, as [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4) said; the worked examples show what it does to the TGT itself. Putting a user in Protected Users does the same, along with other limits, among them no TGT renewal past four hours and AES only. Don't rely on the group alone for the domain's built-in Administrator, the account whose SID ends in 500. A test published in March 2023 could still delegate that account while it was in Protected Users, and the sensitive flag stopped it. So set the flag on that one. Microsoft says never to put service or computer accounts in Protected Users: for them membership protects nothing, because their password is always on the host.

### Worked example: an administrator checks the server

On the workstation, signed in as the domain's administrator, the block clears this session's tickets, lists the member server's `C$` share as an administrator checking a server would, and prints the names and flags of the tickets it now holds.

**Windows PowerShell**

```powershell
# On the workstation as a domain administrator (here NSLAB\Administrator): drop this session's tickets so the next ones are new
klist purge | Out-Null
# Open the member server's admin share, as an admin checking a server would
(Get-ChildItem \\NSLAB-SRV01\C$ | Select-Object -First 1).Name
# The tickets this session now holds: names and flags only
klist | Select-String 'Server:|Ticket Flags'
```

```text
inetpub

    Server: krbtgt/AD.LAB.TEST @ AD.LAB.TEST
    Ticket Flags 0x60a10000 -> forwardable forwarded renewable pre_authent name_canonicalize
    Server: krbtgt/AD.LAB.TEST @ AD.LAB.TEST
    Ticket Flags 0x40e10000 -> forwardable renewable initial pre_authent name_canonicalize
    Server: cifs/NSLAB-SRV01 @ AD.LAB.TEST
    Ticket Flags 0x40a50000 -> forwardable renewable pre_authent ok_as_delegate name_canonicalize
```

Three tickets. The cifs ticket for the member server carries `ok_as_delegate`, because U is set. Below it is the TGT this sign-in got from the domain controller (`initial`). The first one is new: a second TGT, flagged `forwarded`, that the client asked for only so it could send it to the member server. Listing a folder was all it took.

### Worked example: what the server holds

On the member server, the block matches the last 10 minutes of 4624 events for Administrator to the logon sessions `klist sessions` lists, and asks `klist -li` whether each session holds a TGT and whether it was forwarded. It prints only names and flags, never a ticket.

**Windows PowerShell**

```powershell
# On the member server (the lab ran this from the domain controller with Invoke-Command, itself a network logon)
# The workstation's address, to tell its logons from the domain controller's
$ws = ([Net.Dns]::GetHostAddresses('STUDENT') | Where-Object AddressFamily -eq 'InterNetwork')[0].IPAddressToString
# This server's 4624 events for Administrator in the last 10 minutes, by logon ID: source address and impersonation level
$ev = @{}
# Read each matching event
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddMinutes(-10) } | Where-Object { $_.Properties[5].Value -eq 'Administrator' }) {
  # The event's named fields
  $h = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
  # %%1840 is Delegation, %%1833 Impersonation
  $ev[$h.TargetLogonId] = '{0} {1}' -f $(if ($h.IpAddress -eq $ws) { 'workstation' } else { $h.IpAddress }), $(switch ($h.ImpersonationLevel) { '%%1840' { 'Delegation' } '%%1833' { 'Impersonation' } default { $h.ImpersonationLevel } })
}
# Administrator's logon sessions on this server, and which of them hold a ticket-granting ticket
foreach ($l in klist sessions | Select-String 'NSLAB\\Administrator') {
  # The session's logon ID
  if ("$l" -match '0:(0x[0-9a-f]+)') { $id = $Matches[1] } else { continue }
  # Does the session hold a TGT (krbtgt), and was it forwarded
  $tgt = klist -li $id | Select-String 'krbtgt/' -Context 0, 2 | ForEach-Object { if ("$($_.Context.PostContext)" -match 'forwarded') { 'holds a forwarded TGT' } else { 'holds a TGT' } }
  # One line per session seen in the last 10 minutes
  if ($ev[$id]) { '{0}  {1,-28} {2}' -f $id, $ev[$id], $(if ($tgt) { $tgt | Select-Object -First 1 } else { 'no TGT' }) }
}
```

```text
0x99dbb  192.168.56.10 Delegation     holds a forwarded TGT
0x997af  192.168.56.10 Delegation     holds a forwarded TGT
0x98bfd  workstation Delegation       holds a forwarded TGT
0x98ca9  192.168.56.10 Delegation     no TGT
0x3a964  192.168.56.10 Impersonation  no TGT
```

The `workstation` row is the visit from the last block: a logon at the Delegation level whose session on the member server holds a forwarded TGT, the administrator's, usable anywhere in the domain. The rows from 192.168.56.10 are the domain controller, from which the run started these member-server blocks with `Invoke-Command`. Those administrator sessions forwarded TGTs too: any Kerberos client that sees `ok_as_delegate` may forward, not only a person opening a share. The one Impersonation row is an earlier session that holds no TGT. Each administrator who touched the server while U was set left a key to the whole domain on it.

### Worked example: the events, and the first control

Back on the domain controller, the block reads the 4742 (computer account changed) and 4738 (user account changed) events the plants left, keeping those that change a delegation flag or a delegation list. Then it applies the first control to every enabled user in the admin groups: the sensitive flag.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c15"
# What the plants left in the Security log: 4742 (computer account changed) and 4738 (user account changed) from this lab
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4742, 4738; StartTime = (Get-Date).AddMinutes(-30) } | Sort-Object TimeCreated) {
  # The event's named fields
  $h = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = "$($_.'#text')".Trim() }
  # The delegation flags this event says changed, as the event's own text words them
  $uac = ($e.Message -split "`r?`n" | Where-Object { $_ -match "'(Trusted For Delegation|Trusted To Authenticate For Delegation|Not Delegated)'" } | ForEach-Object { $_.Trim() }) -join '; '
  # Keep the changes to delegation: one of those flags, or the delegation list
  if ($uac -or ($h.AllowedToDelegateTo -and $h.AllowedToDelegateTo -ne '-')) { '{0:HH:mm:ss} {1} {2} by {3}: {4} delegate-to {5}' -f $e.TimeCreated, $e.Id, $h.TargetUserName, $h.SubjectUserName, $(if ($uac) { $uac } else { 'no flag change' }), ($h.AllowedToDelegateTo -replace '\s+', ' ') }
}
# The first control: mark every enabled user in the domain's admin groups sensitive, so no server can receive or use their delegated identity
foreach ($n in 'Domain Admins', 'Enterprise Admins', 'Administrators' | ForEach-Object { (Get-ADGroupMember $_ -Recursive | Where-Object objectClass -eq 'user').SamAccountName } | Sort-Object -Unique) {
  # Set the flag ("Account is sensitive and cannot be delegated")
  Set-ADAccountControl -Identity $n -AccountNotDelegated $true
  # Show it
  "${n}: cannot be delegated $((Get-ADUser $n -Properties AccountNotDelegated).AccountNotDelegated)"
}
```

```text
15:40:41 4742 NSLAB-SRV01$ by Administrator: 'Trusted For Delegation' - Enabled delegate-to -
15:40:41 4738 svc-web by Administrator: no flag change delegate-to cifs/NSLAB-SRV01 cifs/NSLAB-SRV01.ad.lab.test
15:40:41 4738 svc-web by Administrator: 'Trusted To Authenticate For Delegation' - Enabled delegate-to -
Administrator: cannot be delegated True
labadmin: cannot be delegated True
```

Three events, one per planted setting that sits on an account. The 4742 records U in the event's own words, "'Trusted For Delegation' - Enabled". The two 4738s record K: one the delegation list, one "'Trusted To Authenticate For Delegation' - Enabled", the protocol transition flag. Microsoft's page for 4738 recommends watching for each of these flags turning on. R left nothing here: it is a change to an access list, which Directory Service Changes auditing (event 5136) would record, and the lab's domain controller has that subcategory off. Then both admins in the admin groups are marked sensitive.

### Worked example: the same visit again

On the workstation the administrator clears the session's tickets again, so the next TGT is issued after the flag, and repeats the same check of the server. Then the member server is asked the same question as before.

**Windows PowerShell**

```powershell
# On the workstation as Administrator again, after the account is marked sensitive: new tickets, the same share
klist purge | Out-Null
# Open the member server's admin share, as an admin checking a server would
(Get-ChildItem \\NSLAB-SRV01\C$ | Select-Object -First 1).Name
# The tickets this session now holds: names and flags only
klist | Select-String 'Server:|Ticket Flags'
```

```text
inetpub

    Server: krbtgt/AD.LAB.TEST @ AD.LAB.TEST
    Ticket Flags 0xe10000 -> renewable initial pre_authent name_canonicalize
    Server: cifs/NSLAB-SRV01 @ AD.LAB.TEST
    Ticket Flags 0xa50000 -> renewable pre_authent ok_as_delegate name_canonicalize
```

**Windows PowerShell**

```powershell
# On the member server again: the sessions and logons of the last 10 minutes
# The workstation's address, to tell its logons from the domain controller's
$ws = ([Net.Dns]::GetHostAddresses('STUDENT') | Where-Object AddressFamily -eq 'InterNetwork')[0].IPAddressToString
# This server's 4624 events for Administrator in the last 10 minutes, by logon ID: source address and impersonation level
$ev = @{}
# Read each matching event
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddMinutes(-10) } | Where-Object { $_.Properties[5].Value -eq 'Administrator' }) {
  # The event's named fields
  $h = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
  # %%1840 is Delegation, %%1833 Impersonation
  $ev[$h.TargetLogonId] = '{0} {1}' -f $(if ($h.IpAddress -eq $ws) { 'workstation' } else { $h.IpAddress }), $(switch ($h.ImpersonationLevel) { '%%1840' { 'Delegation' } '%%1833' { 'Impersonation' } default { $h.ImpersonationLevel } })
}
# Administrator's logon sessions on this server, and which of them hold a ticket-granting ticket
foreach ($l in klist sessions | Select-String 'NSLAB\\Administrator') {
  # The session's logon ID
  if ("$l" -match '0:(0x[0-9a-f]+)') { $id = $Matches[1] } else { continue }
  # Does the session hold a TGT (krbtgt), and was it forwarded
  $tgt = klist -li $id | Select-String 'krbtgt/' -Context 0, 2 | ForEach-Object { if ("$($_.Context.PostContext)" -match 'forwarded') { 'holds a forwarded TGT' } else { 'holds a TGT' } }
  # One line per session seen in the last 10 minutes
  if ($ev[$id]) { '{0}  {1,-28} {2}' -f $id, $ev[$id], $(if ($tgt) { $tgt | Select-Object -First 1 } else { 'no TGT' }) }
}
```

```text
0xa1ad9  192.168.56.10 Impersonation  no TGT
0xa110a  workstation Impersonation    no TGT
0x98bfd  workstation Delegation       holds a forwarded TGT
0xa20e8  192.168.56.10 Impersonation  no TGT
0xa1236  192.168.56.10 Impersonation  no TGT
0x3a964  192.168.56.10 Impersonation  no TGT
```

The new TGT has lost `forwardable`, and there is no second, forwarded TGT. The cifs ticket still carries `ok_as_delegate`, because U is still set, but the client has nothing it may forward. On the server, the new visit from the workstation is an Impersonation logon with no TGT, and so are the domain controller's new sessions. One row hasn't changed: `0x98bfd`, the visit from before the flag, still holds its forwarded TGT. The flag stops new tickets; it doesn't reach into a session that already has one.

### Worked example: removing U, K and R

The fixes go in this order. U: turn off unconstrained delegation on the member server. K: keep `svc-web`'s list but turn off protocol transition, so it can act only for users who sign in to it with Kerberos. R: remove every entry HelpDesk holds on the member server's computer object with `dsacls /R`. Then the quota goes to 0, so ordinary users can't add computers (joins go through a delegated group instead). Last, the member server restarts, because a TGT it already holds stays until its session ends, and the sweep runs again.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c15"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# Fix U: the member server no longer trusted for unconstrained delegation
Set-ADAccountControl -Identity 'NSLAB-SRV01$' -TrustedForDelegation $false
# Fix K: svc-web keeps its delegation list but only for users who signed in to it with Kerberos (no protocol transition)
Set-ADAccountControl -Identity 'svc-web' -TrustedToAuthForDelegation $false
# Fix R: remove every entry HelpDesk holds on the member server's computer object
dsacls "CN=NSLAB-SRV01,CN=Computers,$dom" /R 'NSLAB\HelpDesk' | Select-Object -Last 1
# Ordinary users may no longer add computer accounts (computers are joined by a delegated group instead)
Set-ADDomain -Identity $dom -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }
# A TGT already left on the server stays until it expires or its session ends: restart the server and wait for it
Restart-Computer -ComputerName 'NSLAB-SRV01' -Wait -For PowerShell -Timeout 600 -Force
# Sweep again
.\delegsweep.ps1
```

```text
The command completed successfully

Kind         Account                                   Detail
----         -------                                   ------
constrained  svc-web                                   to cifs/NSLAB-SRV01.ad.lab.test, cifs/NSLAB-SRV01; any protocol False
can-set-rbcd BUILTIN\Account Operators on STUDENT$     GenericAll; schema default
can-set-rbcd BUILTIN\Account Operators on NSLAB-SRV01$ GenericAll; schema default
can-set-rbcd NSLAB\labadmin on NSLAB-SRV01$            WriteProperty; owner of the object; can set who may delegate to it
```

After the fixes the sweep is short. `svc-web` keeps its list with "any protocol False": it can still pass on the identity of a user who signs in to the intranet with Kerberos, which is what the list was for. The `unconstrained`, HelpDesk, `quota` and `exposed` rows are gone. What remains is by design or already Tier 0: Account Operators' schema default and `labadmin`'s owner rights. From her seat again, and on the restarted server:

**Windows PowerShell**

```powershell
# On the workstation as hd-ana again, after the fixes: the same checks
whoami
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# The two accounts to ask about
$targets = [ordered]@{ 'NSLAB-SRV01$' = "CN=NSLAB-SRV01,CN=Computers,$dom"; 'svc-web' = "CN=svc-web,OU=Lab,$dom" }
# Ask the domain controller which delegation attributes this user may write on each
foreach ($k in $targets.Keys) {
  # A base search for the constructed attribute allowedAttributesEffective (computed for the caller)
  $b = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$($targets[$k])", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # Keep the attributes that hold delegation settings
  $w = @($b.FindOne().Properties['allowedattributeseffective'] | Where-Object { $_ -in 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-AllowedToDelegateTo', 'userAccountControl' })
  # Print what she may write
  '{0}: may write {1}' -f $k, $(if ($w) { $w -join ' ' } else { 'none of the delegation attributes' })
}
# Any user may read the domain's computer account quota
"computer account quota: $(([adsi]"LDAP://$dom").Properties['ms-DS-MachineAccountQuota'])"
# Any user may also read a computer's SPNs (a front end named in a resource-based list needs an account with SPNs)
'NSLAB-SRV01$ SPNs: ' + ([adsi]"LDAP://$($targets['NSLAB-SRV01$'])").Properties['servicePrincipalName'].Count
```

```text
nslab\hd-ana
NSLAB-SRV01$: may write none of the delegation attributes
svc-web: may write none of the delegation attributes
computer account quota: 0
NSLAB-SRV01$ SPNs: 6
```

**Windows PowerShell**

```powershell
# On the member server after the restart: the sessions and logons of the last 10 minutes
# The workstation's address, to tell its logons from the domain controller's
$ws = ([Net.Dns]::GetHostAddresses('STUDENT') | Where-Object AddressFamily -eq 'InterNetwork')[0].IPAddressToString
# This server's 4624 events for Administrator in the last 10 minutes, by logon ID: source address and impersonation level
$ev = @{}
# Read each matching event
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddMinutes(-10) } | Where-Object { $_.Properties[5].Value -eq 'Administrator' }) {
  # The event's named fields
  $h = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
  # %%1840 is Delegation, %%1833 Impersonation
  $ev[$h.TargetLogonId] = '{0} {1}' -f $(if ($h.IpAddress -eq $ws) { 'workstation' } else { $h.IpAddress }), $(switch ($h.ImpersonationLevel) { '%%1840' { 'Delegation' } '%%1833' { 'Impersonation' } default { $h.ImpersonationLevel } })
}
# Administrator's logon sessions on this server, and which of them hold a ticket-granting ticket
foreach ($l in klist sessions | Select-String 'NSLAB\\Administrator') {
  # The session's logon ID
  if ("$l" -match '0:(0x[0-9a-f]+)') { $id = $Matches[1] } else { continue }
  # Does the session hold a TGT (krbtgt), and was it forwarded
  $tgt = klist -li $id | Select-String 'krbtgt/' -Context 0, 2 | ForEach-Object { if ("$($_.Context.PostContext)" -match 'forwarded') { 'holds a forwarded TGT' } else { 'holds a TGT' } }
  # One line per session seen in the last 10 minutes
  if ($ev[$id]) { '{0}  {1,-28} {2}' -f $id, $ev[$id], $(if ($tgt) { $tgt | Select-Object -First 1 } else { 'no TGT' }) }
}
```

```text
0x62c01  192.168.56.10 Impersonation  no TGT
0x4e687  192.168.56.10 Impersonation  no TGT
0x63343  192.168.56.10 Impersonation  no TGT
0x61e56  192.168.56.10 Impersonation  no TGT
```

`hd-ana` may write none of the delegation attributes and may add 0 computers. On the member server, every session in the last 10 minutes is the domain controller's, at the Impersonation level, with no TGT; the session that held the administrator's forwarded TGT ended with the restart.

### What a defender watches for

Three kinds of signal, in the order you can collect them.

- **Settings changes.** 4742 and 4738 on a domain controller (Audit Computer Account Management and Audit User Account Management) record "'Trusted For Delegation' - Enabled", "'Trusted To Authenticate For Delegation' - Enabled" and changes to `AllowedToDelegateTo`. Each should match a change ticket. A write to `msDS-AllowedToActOnBehalfOfOtherIdentity` is an attribute change, so it needs Directory Service Changes auditing and an audit entry on computer objects to show up as 5136; this lab had neither, which is why the sweep matters.
- **Delegated logons.** 4624 on a server with an impersonation level of Delegation means the session can act as the user elsewhere. On a server that shouldn't be delegating, any such logon is a finding; for an admin account it is an incident to scope.
- **The sweep itself.** Settings that nobody changed recently never raise an event. Run `delegsweep.ps1`, or a scheduled copy of it, and compare its rows with the last run's. Any new `unconstrained`, `constrained` with "any protocol True", `rbcd` or `can-set-rbcd` row, and any admin in `exposed`, needs an owner and a reason.

### Check your understanding

4. The client asked for a forwarded TGT without being told to. What in the service ticket made it do so?
5. After the sensitive flag went on, one session on the member server still held a forwarded TGT. Why, and what removed it?
6. Why does the lesson mark admins sensitive instead of adding the member server's account to Protected Users?

## Common mistakes

**Reading only group membership.** HelpDesk held no admin group and its right sat on a computer object. Membership reports never show delegation settings or the rights to write them.

**Turning off unconstrained delegation and stopping there.** The setting stops new TGTs from arriving. The ones already there stay until their sessions end, which is why the fix restarts the server.

**Treating constrained delegation as safe.** With protocol transition, the front end needs no sign-in from the user it acts as. Turn it on only for a service that can't use Kerberos from the client, and keep its list short.

**Leaving the quota at 10.** On its own it is harmless; next to a write right on a computer's resource-based attribute it supplies the other half of the path.

**Adding service or computer accounts to Protected Users.** Microsoft says never to, because the account's password is always on its host, so membership protects nothing. Use the sensitive flag or Protected Users for admin users, and fix the server's setting itself.

## Try it

This exercise takes about 30 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/delegation`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: What does each row hand over?**

Purpose: turn the sweep's rows into findings with one fix each.

Do: write the rows and the script below, then run it. The `run` rows are what this run's sweep reported before the fixes; four made-up rows follow. The script says what each row hands over and how to fix it.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/delegation && cd ~/mClab/delegation
# Write rows.csv: the rows this run's sweep reported before the fixes (rows labeled run), plus made-up rows labeled sample
cat > rows.csv <<'CSV'
source,kind,account,detail
run,unconstrained,NSLAB-SRV01$,receives the TGT of every user who connects
run,constrained,svc-web,"to cifs/NSLAB-SRV01.ad.lab.test, cifs/NSLAB-SRV01; any protocol True"
run,can-set-rbcd,BUILTIN\Account Operators on STUDENT$,GenericAll; schema default
run,can-set-rbcd,BUILTIN\Account Operators on NSLAB-SRV01$,GenericAll; schema default
run,can-set-rbcd,NSLAB\labadmin on NSLAB-SRV01$,WriteProperty; owner of the object; can set who may delegate to it
run,can-set-rbcd,NSLAB\HelpDesk on NSLAB-SRV01$,WriteProperty; can set who may delegate to it
run,quota,Authenticated Users,may each add 10 computer accounts
run,exposed,Administrator,in Domain Admins; can be delegated
run,exposed,labadmin,in Administrators; can be delegated
sample,constrained,svc-sql,to MSSQLSvc/db01.ad.lab.test:1433; any protocol False
sample,rbcd,FILE02$,accepts APP01$
sample,can-set-rbcd,NSLAB\Server-Builders on FILE02$,WriteProperty; can set who may delegate to it
sample,unconstrained,PRINT01$,receives the TGT of every user who connects
CSV
# Write rowcheck.py: what each row lets someone do, and the one fix for it
cat > rowcheck.py <<'PY'
#!/usr/bin/env python3
"""Read rows.csv (rows delegsweep.ps1 reports); say what each row hands over and how to fix it."""
import csv
for r in csv.DictReader(open("rows.csv")):
    k, a, d = r["kind"], r["account"], r["detail"]
    if k == "unconstrained":
        verdict = "PATH: every visitor leaves a TGT on %s; turn delegation off, then restart it" % a
    elif k == "constrained" and d.endswith("any protocol True"):
        verdict = "PATH: %s can act as almost any user to its list unasked; make it Kerberos only" % a
    elif k == "constrained":
        verdict = "limited: acts only for users who signed in to %s; review the list" % a
    elif k == "rbcd":
        verdict = "check: %s %s; confirm each front end is one you meant" % (a, d)
    elif "schema default" in d:
        verdict = "schema default: keep Account Operators empty"
    elif "owner" in d:
        verdict = "owner: keeps its creator's rights; the owner must be a Tier 0 account"
    elif k == "can-set-rbcd":
        verdict = "PATH: can name its own front end; remove the entry with dsacls /R"
    elif k == "quota":
        verdict = "ingredient: any user can make a front end; set the quota to 0"
    elif a == "Administrator":
        verdict = "exposed: mark Administrator sensitive; for this account Protected Users isn't enough"
    else:
        verdict = "exposed: mark %s sensitive or add it to Protected Users" % a
    print("%-7s %-13s %s" % (r["source"], k, verdict))
PY
# Run it
python3 rowcheck.py
```

Expected result:

```text
run     unconstrained PATH: every visitor leaves a TGT on NSLAB-SRV01$; turn delegation off, then restart it
run     constrained   PATH: svc-web can act as almost any user to its list unasked; make it Kerberos only
run     can-set-rbcd  schema default: keep Account Operators empty
run     can-set-rbcd  schema default: keep Account Operators empty
run     can-set-rbcd  owner: keeps its creator's rights; the owner must be a Tier 0 account
run     can-set-rbcd  PATH: can name its own front end; remove the entry with dsacls /R
run     quota         ingredient: any user can make a front end; set the quota to 0
run     exposed       exposed: mark Administrator sensitive; for this account Protected Users isn't enough
run     exposed       exposed: mark labadmin sensitive or add it to Protected Users
sample  constrained   limited: acts only for users who signed in to svc-sql; review the list
sample  rbcd          check: FILE02$ accepts APP01$; confirm each front end is one you meant
sample  can-set-rbcd  PATH: can name its own front end; remove the entry with dsacls /R
sample  unconstrained PATH: every visitor leaves a TGT on PRINT01$; turn delegation off, then restart it
```

Success check: the nine run rows match the lesson (three paths, two schema defaults, the owner's row, the quota and two exposed admins), and the sample constrained row without protocol transition is called limited, not a path.

What to try next: the `rbcd` sample says `FILE02$` accepts `APP01$`. Decide which two other rows you would look for before calling it a path, and why.

**Part 2: Paths before and after each fix**

Purpose: see the run's fixes as edges removed from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)'s graph.

Do: write and run the script below. Its graph holds the membership, the three planted settings, the quota and the TGT the administrator's visit left. Breadth-first search runs from `hd-ana` and from `svc-web` (as if its password leaked) to the member server and to Domain Admins: as found, after the sensitive flag and a restart, and after the fixes.

**Linux**

```bash
# Work in the exercise folder
cd ~/mClab/delegation
# Write paths.py: the run's accounts and delegation settings as an attack graph (Lesson 11.7's model), searched as found, after the flag and after the fixes
cat > paths.py <<'PY'
#!/usr/bin/env python3
"""Edges A -[type]-> B from the run. Breadth-first search from hd-ana and from svc-web to NSLAB-SRV01 and to
Domain Admins: as found, after the sensitive flag on Administrator plus a restart of NSLAB-SRV01, and after the fixes.
Edge R stands for two settings together: the join quota gives hd-ana a computer account, and HelpDesk's write lets
hd-ana name that account in NSLAB-SRV01's resource-based delegation list, so removing either one removes R."""
from collections import deque
Q = ("hd-ana", "JoinsComputer", "new-pc$")
R = ("new-pc$", "ActsAsAdminTo", "NSLAB-SRV01")
K = ("svc-web", "ActsAsAdminTo", "NSLAB-SRV01")
U = ("NSLAB-SRV01", "HoldsForwardedTGTOf", "Administrator")
EDGES = [("hd-ana", "MemberOf", "HelpDesk"), ("Administrator", "MemberOf", "Domain Admins"), Q, R, K, U]
def shortest(start, target, edges):
    q, seen = deque([[start]]), {start}
    while q:
        path = q.popleft()
        if path[-1] == target:
            return path
        for a, t, b in edges:
            if a == path[-1] and b not in seen:
                seen.add(b)
                q.append(path + ["-" + t + "->", b])
    return None
def show(label, edges):
    print(label)
    for start in ("hd-ana", "svc-web"):
        for target in ("NSLAB-SRV01", "Domain Admins"):
            p = shortest(start, target, edges)
            print("  %-8s to %-14s %s" % (start, target + ":", " ".join(p) if p else "no path"))
show("as found", EDGES)
after_flag = [e for e in EDGES if e != U]
show("after the flag on Administrator and a restart of NSLAB-SRV01", after_flag)
show("after the fixes (quota 0, HelpDesk entry removed, svc-web Kerberos only, delegation off on NSLAB-SRV01)",
     [e for e in after_flag if e not in (Q, R, K)])
PY
# Run it
python3 paths.py
```

Expected result:

```text
as found
  hd-ana   to NSLAB-SRV01:   hd-ana -JoinsComputer-> new-pc$ -ActsAsAdminTo-> NSLAB-SRV01
  hd-ana   to Domain Admins: hd-ana -JoinsComputer-> new-pc$ -ActsAsAdminTo-> NSLAB-SRV01 -HoldsForwardedTGTOf-> Administrator -MemberOf-> Domain Admins
  svc-web  to NSLAB-SRV01:   svc-web -ActsAsAdminTo-> NSLAB-SRV01
  svc-web  to Domain Admins: svc-web -ActsAsAdminTo-> NSLAB-SRV01 -HoldsForwardedTGTOf-> Administrator -MemberOf-> Domain Admins
after the flag on Administrator and a restart of NSLAB-SRV01
  hd-ana   to NSLAB-SRV01:   hd-ana -JoinsComputer-> new-pc$ -ActsAsAdminTo-> NSLAB-SRV01
  hd-ana   to Domain Admins: no path
  svc-web  to NSLAB-SRV01:   svc-web -ActsAsAdminTo-> NSLAB-SRV01
  svc-web  to Domain Admins: no path
after the fixes (quota 0, HelpDesk entry removed, svc-web Kerberos only, delegation off on NSLAB-SRV01)
  hd-ana   to NSLAB-SRV01:   no path
  hd-ana   to Domain Admins: no path
  svc-web  to NSLAB-SRV01:   no path
  svc-web  to Domain Admins: no path
```

Success check: the three steps match the lab. After the flag and the restart, both starts still reach the member server but no longer Domain Admins; after the fixes, nothing.

What to try next: leave out the restart. The session opened before the flag still held its forwarded TGT, so add `U` back to the second step's edges (`after_flag = EDGES`) and see which paths come back.

**Part 3: Run it on your domain**

Purpose: see the same results on your own lab (optional).

Do: from powered-off snapshots of all three VMs, run the worked examples in order, the workstation blocks signed in as the account each names. Restore all three snapshots when you finish.

Success check: the shape matches the run: the three plants in the sweep, `hd-ana` able to write only the resource-based attribute, a forwarded TGT on the client and a Delegation logon holding a TGT on the server, no forwardable TGT after the flag, and nothing left after the fixes and the restart. Times and logon IDs will differ.

## Summary

- Three delegation settings were planted on the lab domain inside snapshots: unconstrained delegation on the member server (U), constrained delegation with protocol transition on `svc-web` (K), and HelpDesk's write on the member server's resource-based attribute (R).
- `delegsweep.ps1` found all three, plus Account Operators' schema default, the owner's rights `labadmin` kept on the member server, the default quota of 10, and two admins not marked sensitive. From `hd-ana`'s seat the domain controller confirmed R: she could write exactly that one attribute.
- An administrator listing the member server's `C$` sent it a forwarded TGT. On the server, `klist` showed sessions holding forwarded TGTs and 4624 logged them at the Delegation level, including the run's own administrator sessions.
- U and K left 4742 and 4738 events naming each flag; R left nothing, because Directory Service Changes auditing was off.
- After the sensitive flag, the administrator's new TGT wasn't forwardable and new sessions held no TGT, but the session from before the flag kept its ticket until the server restarted.
- The fixes turned off U, removed protocol transition from K, removed HelpDesk's entry, and set the quota to 0. After a restart, no session held a TGT and `hd-ana` could write nothing.

### Key terms

- **Protocol transition:** Constrained delegation with "use any authentication protocol" (`TRUSTED_TO_AUTH_FOR_DELEGATION`): the front end may get a ticket in any user's name without that user signing in to it.
- **Forwarded TGT:** A copy of a user's TGT, flagged `forwarded`, that a client sends to a server trusted for unconstrained delegation; the server can use it as the user anywhere.
- **ok_as_delegate:** The service ticket flag by which the domain controller tells a client that a server is trusted to receive its delegated credentials.
- **Impersonation level:** The field in event 4624 that says whether a logon's session can act as the user on other machines (Delegation) or only on this one (Impersonation).
- **Computer account quota:** `ms-DS-MachineAccountQuota`, the number of computer accounts each authenticated user may create in the domain (10 by default).

## Check your answers

1. **Because it is set on the back end's own computer object.** Whoever can write `msDS-AllowedToActOnBehalfOfOtherIdentity` there can set it, so the risk is in the object's access list, which is why the sweep reads write rights.
2. **The `quota` row.** The resource-based list has to name an account with SPNs. With a quota of 10, `hd-ana` could create a computer account of her own and name it.
3. **Protocol transition.** `svc-web` could get a ticket to itself in any user's name, without that user signing in, and pass it on to the listed `cifs` services. Without it, it acts only for users who signed in to it with Kerberos.
4. **The `ok_as_delegate` flag on the cifs ticket**, which the domain controller sets for a server trusted for unconstrained delegation. The client took it as the realm's go-ahead to forward.
5. **Because the flag stops new forwardable TGTs; it doesn't touch a ticket a session already holds.** The restart in the fixes ended that session.
6. **Because Microsoft says never to add service or computer accounts to Protected Users:** their password is always on the host, so membership protects nothing. The protection belongs on the users who must never be delegated, and the fix belongs on the server's own setting.

**Try it answers.**

1. Part 1: the nine run rows are U, K and R as paths, the two Account Operators defaults, `labadmin`'s owner row, the quota and the two exposed admins. In the samples, `svc-sql` without protocol transition is limited; the `rbcd` row is only a path if someone outside Tier 0 controls `APP01$` (look for a `can-set-rbcd` row on `FILE02$` and who owns `APP01$`); `Server-Builders` writing `FILE02$` is a path; `PRINT01$` is the same finding as U.
2. Part 2: as found, both starts reach the member server and, through the administrator's forwarded TGT, Domain Admins. After the flag and the restart, only the member server. After the fixes, nothing. Leaving out the restart brings the Domain Admins paths back.
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 10, 2026. The lab run was on December 10, 2026 on the course's lab domain: DC01 (Windows Server 2025), the member server NSLAB-SRV01 and the Windows 11 VM, on the host-only network with no route out. Every block above ran from powered-off snapshots in one fresh run and every output is copied from that run. The member server's clock is set to Pacific time, so its event times read an hour earlier than the domain controller's; the lesson prints none of them.

- Microsoft Learn, [Kerberos Constrained Delegation Overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview): resource-based delegation controlled by the administrator who owns the resource, and the domain controller always allowing protocol transition for it as though the bit were set.
- Microsoft, [MS-ADTS 2.2.16 userAccountControl Bits](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/dd302fd1-0aa7-406b-ad91-2a6b35738557): `TRUSTED_FOR_DELEGATION`, `NOT_DELEGATED` and `TRUSTED_TO_AUTH_FOR_DELEGATION`.
- Microsoft Learn, [Enable computer and user accounts to be trusted for delegation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/enable-computer-and-user-accounts-to-be-trusted-for-delegation): `SeEnableDelegationPrivilege`, held by Administrators on domain controllers.
- Microsoft Learn, [Default limit to number of workstations a user can join to the domain](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain): `ms-DS-MachineAccountQuota` and its default of 10.
- Microsoft Support, [KB5020276 Netjoin: Domain join hardening changes](https://support.microsoft.com/en-us/help/5020276): computer account creators and owners, and owners' permissions that stay unless reviewed and removed.
- Microsoft Learn, [Protected Users security group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group): members can't delegate with unconstrained or constrained delegation, no renewal past four hours, AES only, and never service or computer accounts.
- SensePost, [Protected Users: you thought you were safe uh?](https://sensepost.com/blog/2023/protected-users-you-thought-you-were-safe-uh/) (March 31, 2023, a third party, read January 2, 2027): the built-in Administrator stayed delegable inside the group, and the sensitive flag stopped it. This lesson didn't test it.
- IETF, [RFC 4120 The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120.html): forwardable and forwarded tickets (2.6) and `OK-AS-DELEGATE` (2.8).
- Microsoft Learn, [4624(S): An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624): the impersonation level field, Delegation and Impersonation.
- Microsoft Learn, [4738(S): A user account was changed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738): the delegation flags in User Account Control and the advice to monitor them.
- Microsoft Learn, [4769(S, F): A Kerberos service ticket was requested](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769): the ticket flags table, where the domain controller must set OK-AS-DELEGATE if the service account is trusted for delegation.
- MITRE ATT&CK, [T1558 Steal or Forge Kerberos Tickets](https://attack.mitre.org/techniques/T1558/) and [T1550.003 Pass the Ticket](https://attack.mitre.org/techniques/T1550/003/).

---

Previous: [Group Policy rights and managed passwords](C-14_group-policy-rights-and-managed-passwords.md) (Lesson C.14)

[Elective C overview](00_Module_overview.md)

Next: [DSRM and LSA packages on a domain controller](C-16_dsrm-and-lsa-packages-on-a-domain-controller.md) (Lesson C.16)
