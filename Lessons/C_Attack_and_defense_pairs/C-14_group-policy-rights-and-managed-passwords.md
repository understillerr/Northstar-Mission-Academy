# Lesson C.14: Group Policy rights and managed passwords

Elective C: Attack and defense pairs · about 85 minutes · status: reviewed · facts checked 2026-12-10

## Why this matters

[Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) read the access lists on Tier 0 accounts, groups and domain controllers. Two kinds of path don't show up there, because the right sits on a different object. A Group Policy Object (GPO) is code every domain controller runs. Whoever can edit a GPO that applies to the domain controllers, or link a GPO they control to the place where the domain controllers live, can make Tier 0 run their settings. A group managed service account (gMSA) has a password nobody types, but the domain controller hands it to every principal on the account's reader list. Whoever is on that list, or can write it, holds the service's password.

BloodHound draws both kinds of edge. This lesson doesn't run it or any other attack tool. It plants two GPO rights and two gMSA rights inside a snapshot, finds them with two short sweeps written with the tools a domain controller already has, looks at each one from the help desk user's seat, removes them, and proves each path is gone. The help desk user reads the gMSA's password attribute once, the way a gMSA host does, so you can see the exposure and the event it leaves; the lesson prints only the length and header of what came back, never the password.

## Before you start

This lesson builds on these:

- Security descriptors, DACLs and SACLs, from [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3), and [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11)'s sweep of the access lists on Tier 0 objects.
- The Security log, audit subcategories and reading events with `Get-WinEvent`, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- OUs, distinguished names and the privileged groups at the top of a domain, from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).
- GPOs, links, scope and the order policy applies in, from [Group Policy](../11_Enterprise_directories/11-02_group-policy.md) (Lesson 11.2).
- gMSAs and the tier model, from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4).
- Attack graphs and paths, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab you need the lab domain from Mission 11 Part 2: the domain controller and the Windows 11 VM joined to it. Take powered-off snapshots of both before you start; restoring them is the undo for everything here, including the KDS root key the managed-password half adds. Blocks marked for the domain controller run in a PowerShell window opened as Administrator, signed in as a domain administrator. Blocks marked for the workstation run in an ordinary PowerShell window, signed in as `hd-ana`, the help desk user the first block makes: no admin rights and no extra tools installed. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the three rights that let someone change what Tier 0 runs through Group Policy: edit a GPO that applies there, write its files in SYSVOL, and link a GPO where Tier 0 lives.
- Sweep the GPOs and containers that reach Tier 0 for anyone outside Tier 0 who holds one of those rights, and confirm each finding from an ordinary user's seat.
- Read a gMSA's reader list and the rights to change it, and say who can take its password.
- Audit reads of a gMSA's password with event 4662, and explain why a password already read stays good until the account is replaced.

## Who can change the policy Tier 0 runs, and who can link it

### The problem

Northstar's help desk runs a workstation baseline GPO, and someone gave it more over the years: edit rights on the domain controllers' policy "to fix a password setting once", and the right to link GPOs on the Domain Controllers OU "for a test". Group membership reports say the help desk holds no admin group. Nobody has read who may edit or link which GPO.

### Three rights over one GPO

A GPO is stored twice. Its directory object, `CN={GUID},CN=Policies,CN=System` in the domain, holds its name, version and which settings types it uses. Its folder in SYSVOL, `\\domain\SYSVOL\domain\Policies\{GUID}`, holds the settings themselves. GPMC's **Edit settings** level grants read, write, create child and delete child on the directory object, and GPMC sets the matching write rights on the SYSVOL folder at the same time; "Edit settings, delete, and modify security" adds delete, modify permissions and modify owner. `Get-GPPermission` and `Set-GPPermission` call these levels GpoEdit and GpoEditDeleteModifySecurity.

A GPO does nothing until it is linked. The **link right** is a right on the container, not on the GPO: read and write on its `gPLink` and `gPOptions` attributes, which GPMC calls Link GPOs. By default only Domain Admins and Enterprise Admins hold it. A group that can link GPOs on the Domain Controllers OU and edit any GPO at all can make the domain controllers apply that GPO.

So three rights reach Tier 0: edit a GPO that already applies to Tier 0, write that GPO's files, or link a GPO you control where Tier 0 lives. MITRE ATT&CK lists the abuse as T1484.001, Group Policy Modification. This lesson stops at reading the rights.

![A GPO is stored as a directory object and a SYSVOL folder, and is linked through a container's gPLink attribute. Three rights reach Tier 0: edit a GPO that applies there, write its files, or link a GPO you control where Tier 0 lives.](assets/c-14-three-gpo-rights.svg)

### Worked example: two rights the help desk should never hold

The first block makes the scene: a `HelpDesk` group with one ordinary user, `hd-ana`, a `Workstation Baseline` GPO linked to the Lab OU that the help desk is meant to edit, and two misconfigurations. A gives HelpDesk GpoEdit on Default Domain Controllers Policy. B gives HelpDesk the link right on the Domain Controllers OU, written with `dsacls` as read and write property (`RPWP`) on `gPLink` and `gPOptions`.

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force "$HOME\c14" | Out-Null; Set-Location "$HOME\c14"
# The domain's distinguished name, used below
$dom = (Get-ADDomain).DistinguishedName
# The help desk group, in the Lab OU
New-ADGroup -Name 'HelpDesk' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$dom"
# One help desk user (an ordinary domain user; you type its password)
New-ADUser -Name 'hd-ana' -SamAccountName 'hd-ana' -UserPrincipalName 'hd-ana@ad.lab.test' -AccountPassword (Read-Host -AsSecureString 'Password for hd-ana') -Enabled $true -Path "OU=Lab,$dom"
# Put hd-ana in HelpDesk
Add-ADGroupMember -Identity 'HelpDesk' -Members 'hd-ana'
# A GPO the help desk is meant to run: a baseline for the workstations in the Lab OU, linked there
New-GPO -Name 'Workstation Baseline' -Comment 'Help desk owned settings for Lab workstations' | Out-Null
# Link it to the Lab OU
New-GPLink -Name 'Workstation Baseline' -Target "OU=Lab,$dom" | Out-Null
# Delegation 1 (intended): HelpDesk may edit the settings of Workstation Baseline
Set-GPPermission -Name 'Workstation Baseline' -TargetName 'HelpDesk' -TargetType Group -PermissionLevel GpoEdit | Out-Null
# Misconfiguration A: HelpDesk may also edit Default Domain Controllers Policy, which every domain controller applies
Set-GPPermission -Name 'Default Domain Controllers Policy' -TargetName 'HelpDesk' -TargetType Group -PermissionLevel GpoEdit | Out-Null
# Misconfiguration B: HelpDesk may link GPOs to the Domain Controllers OU (read and write gPLink and gPOptions, what GPMC calls Link GPOs)
dsacls "OU=Domain Controllers,$dom" /G 'NSLAB\HelpDesk:RPWP;gPLink' 'NSLAB\HelpDesk:RPWP;gPOptions' | Select-Object -Last 1
# Show the help desk's level on both GPOs
foreach ($g in 'Workstation Baseline', 'Default Domain Controllers Policy') { "$($g): HelpDesk $((Get-GPPermission -Name $g -TargetName 'HelpDesk' -TargetType Group).Permission)" }
# Show which GPOs are linked where
foreach ($c in $dom, "OU=Domain Controllers,$dom", "OU=Lab,$dom") { "$(($c -split ',')[0]): $(((Get-GPInheritance -Target $c).GpoLinks.DisplayName) -join ', ')" }
```

```text
The command completed successfully
Workstation Baseline: HelpDesk GpoEdit
Default Domain Controllers Policy: HelpDesk GpoEdit
DC=ad: Default Domain Policy
OU=Domain Controllers: Default Domain Controllers Policy
OU=Lab: Workstation Baseline
```

One "completed successfully" from `dsacls`, the help desk's level on both GPOs, and where each GPO is linked. Nothing in the domain's group memberships changed.

### Worked example: the sweep

`gposweep.ps1` starts from where Tier 0 lives: the domain root, the Domain Controllers OU, and any OU that holds a domain admin or a domain controller (here, only the first two, because the lab's admins sit in `CN=Users`, a container that can't take GPO links). For each place it reports three kinds of row. `link`: an entry outside Tier 0 that may write `gPLink` there, either by name or through a write right on all properties. `edit`: anyone outside Tier 0 with GpoEdit or more on a GPO that applies there, linked there or inherited from above. `files`: anyone outside Tier 0 with a write right on that GPO's SYSVOL folder. Read and apply rights, which every user holds on most GPOs, aren't paths and are left out.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c14"
# Write gposweep.ps1: who, outside Tier 0, can change a GPO that Tier 0 applies, or link a GPO where Tier 0 lives
Set-Content -Encoding ASCII gposweep.ps1 @'
$dom = (Get-ADDomain).DistinguishedName; $nb = (Get-ADDomain).NetBIOSName
$tier0 = 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS', 'BUILTIN\Administrators', 'CREATOR OWNER', "$nb\Domain Admins", "$nb\Enterprise Admins", "$nb\Schema Admins", "$nb\Key Admins", "$nb\Enterprise Key Admins"
# Where Tier 0 lives: the domain root, the Domain Controllers OU, and every OU that holds a Tier 0 account or domain controller
$t0objs = @(Get-ADGroupMember 'Domain Admins' -Recursive | ForEach-Object { $_.distinguishedName }) + @(Get-ADDomainController -Filter * | ForEach-Object { $_.ComputerObjectDN })
$where = @($dom, "OU=Domain Controllers,$dom") + @($t0objs | ForEach-Object { $_ -replace '^.+?(?<!\\),' } | Where-Object { $_ -like 'OU=*' })
$where = $where | Sort-Object -Unique
$gplink = (Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=gPLink)' -Properties schemaIDGUID).schemaIDGUID
$gpos = @{}
foreach ($c in $where) {
  # 1. Who may link a GPO here: write rights on the container that cover gPLink (all properties or gPLink itself)
  foreach ($a in (Get-Acl "AD:$c").Access) {
    if ($a.AccessControlType -ne 'Allow' -or $tier0 -contains "$($a.IdentityReference)") { continue }
    if ("$($a.ActiveDirectoryRights)" -notmatch 'GenericAll|GenericWrite|WriteProperty|WriteDacl|WriteOwner') { continue }
    if ($a.ObjectType -ne [guid]::Empty -and $a.ObjectType -ne [guid]$gplink) { continue }
    [pscustomobject]@{ Where = ($c -split ',')[0]; Kind = 'link'; GPO = ''; Trustee = "$($a.IdentityReference)"; Right = "$($a.ActiveDirectoryRights)" }
  }
  # Every GPO that applies here, linked here or inherited from above
  foreach ($l in (Get-GPInheritance -Target $c).InheritedGpoLinks) { $gpos["$($l.GpoId)"] = $l.DisplayName }
}
foreach ($id in $gpos.Keys) {
  # 2. Who may edit the GPO in the directory (GPMC's Edit settings or more)
  foreach ($p in (Get-GPPermission -Guid $id -All)) {
    $t = "$($p.Trustee.Domain)\$($p.Trustee.Name)".TrimStart('\')
    if ($tier0 -contains $t -or "$($p.Permission)" -notmatch 'GpoEdit|GpoCustom') { continue }
    [pscustomobject]@{ Where = 'GPO'; Kind = 'edit'; GPO = $gpos[$id]; Trustee = $t; Right = "$($p.Permission)" }
  }
  # 3. Who may write its files in SYSVOL (the settings themselves live there)
  foreach ($a in (Get-Acl "$env:SystemRoot\SYSVOL\domain\Policies\{$id}").Access) {
    if ($a.AccessControlType -ne 'Allow' -or $tier0 -contains "$($a.IdentityReference)") { continue }
    if ("$($a.FileSystemRights)" -notmatch 'Write|Modify|FullControl|CreateFiles|AppendData|Delete|ChangePermissions|TakeOwnership') { continue }
    [pscustomobject]@{ Where = 'SYSVOL'; Kind = 'files'; GPO = $gpos[$id]; Trustee = "$($a.IdentityReference)"; Right = "$($a.FileSystemRights)" }
  }
}
'@
# The places the sweep treats as Tier 0, and the GPOs that apply there
$dom = (Get-ADDomain).DistinguishedName
# For each place, the GPOs that apply there (linked there or inherited from above)
foreach ($c in $dom, "OU=Domain Controllers,$dom") { "$(($c -split ',')[0]) applies: $(((Get-GPInheritance -Target $c).InheritedGpoLinks.DisplayName) -join ', ')" }
# Run the sweep
.\gposweep.ps1 | Format-Table -AutoSize | Out-String -Width 220
```

```text
DC=ad applies: Default Domain Policy
OU=Domain Controllers applies: Default Domain Controllers Policy, Default Domain Policy

Where                 Kind  GPO                               Trustee        Right
-----                 ----  ---                               -------        -----
OU=Domain Controllers link                                    NSLAB\HelpDesk ReadProperty, WriteProperty
GPO                   edit  Default Domain Controllers Policy NSLAB\HelpDesk GpoEdit
SYSVOL                files Default Domain Controllers Policy NSLAB\HelpDesk DeleteSubdirectoriesAndFiles, Write, ReadAndExecute, Synchronize
```

Two GPOs apply to the domain controllers: their own and the domain's. The sweep found A twice, as an `edit` row on the directory object and a `files` row on its SYSVOL folder, because `Set-GPPermission` wrote both. It found B as a `link` row. `Workstation Baseline` doesn't appear: the help desk may edit it, but it applies only to the Lab OU, so the right is the intended delegation. With B, though, that intended right became a path: the help desk could link its own GPO to the Domain Controllers OU.

### Worked example: the help desk's view

The same rights look different from the other seat. `hd-ana` has no admin tools, but every user can read GPOs and their SYSVOL folders. The block asks the domain controller for `allowedAttributesEffective`, the attributes it says this caller may write, on both GPOs and on the Domain Controllers OU, and reads each GPO folder's access list in SYSVOL.

**Windows PowerShell**

```powershell
# On the workstation, signed in as hd-ana (an ordinary domain user, no admin rights, no RSAT): who am I and which groups
whoami; (whoami /groups /fo csv | ConvertFrom-Csv | Where-Object 'Group Name' -like 'NSLAB\*').'Group Name' -join ', '
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# Find each GPO's directory object by its display name (every user may read GPOs)
$s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=Policies,CN=System,$dom", '(objectClass=groupPolicyContainer)', @('displayName', 'distinguishedName', 'gPCFileSysPath'))
# Index the GPOs by display name
$gp = @{}; foreach ($r in $s.FindAll()) { $gp["$($r.Properties['displayname'])"] = $r }
# For the two GPOs and the Domain Controllers OU, ask the domain controller which attributes this user may write
$targets = [ordered]@{ 'Workstation Baseline' = "$($gp['Workstation Baseline'].Properties['distinguishedname'])"; 'Default Domain Controllers Policy' = "$($gp['Default Domain Controllers Policy'].Properties['distinguishedname'])"; 'OU=Domain Controllers' = "OU=Domain Controllers,$dom" }
# Ask about each of the three objects in turn
foreach ($k in $targets.Keys) {
  # A base search that asks for the constructed attribute allowedAttributesEffective (computed for the caller)
  $b = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$($targets[$k])", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # The attributes the domain controller says this caller may write, sorted
  $w = @($b.FindOne().Properties['allowedattributeseffective'] | Sort-Object)
  # Print how many attributes, and the ones that matter for Group Policy
  '{0}: {1} writable attributes {2}' -f $k, $w.Count, (($w | Where-Object { $_ -in 'gPLink', 'gPOptions', 'versionNumber', 'gPCMachineExtensionNames', 'displayName' }) -join ' ')
}
# The files: read each GPO folder's access list in SYSVOL and keep the entries naming the help desk
foreach ($n in 'Workstation Baseline', 'Default Domain Controllers Policy') { (Get-Acl "$($gp[$n].Properties['gpcfilesyspath'])").Access | Where-Object IdentityReference -eq 'NSLAB\HelpDesk' | ForEach-Object { '{0} files: {1}' -f $n, $_.FileSystemRights } }
```

```text
nslab\hd-ana
NSLAB\HelpDesk
Workstation Baseline: 64 writable attributes displayName gPCMachineExtensionNames versionNumber
Default Domain Controllers Policy: 64 writable attributes displayName gPCMachineExtensionNames versionNumber
OU=Domain Controllers: 2 writable attributes gPLink gPOptions
Workstation Baseline files: DeleteSubdirectoriesAndFiles, Write, ReadAndExecute, Synchronize
Default Domain Controllers Policy files: DeleteSubdirectoriesAndFiles, Write, ReadAndExecute, Synchronize
```

From her seat, both GPOs report 64 writable attributes, among them `versionNumber`, which clients check to decide whether a GPO has changed, and `gPCMachineExtensionNames`, which says which kinds of settings it carries. The OU reports exactly `gPLink` and `gPOptions`. Both folders give HelpDesk write and delete. Nothing here changed anything: the domain controller answered questions any user may ask.

### Worked example: removing A and B

Fix A with the same cmdlet that made it: `-PermissionLevel None -Replace` removes HelpDesk's level from the GPO instead of adding one. Fix B with `dsacls /R`, which removes every entry a principal holds on an object. The intended delegation on `Workstation Baseline` stays.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c14"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# Fix A: take HelpDesk off Default Domain Controllers Policy (-Replace with None removes its level instead of adding one)
Set-GPPermission -Name 'Default Domain Controllers Policy' -TargetName 'HelpDesk' -TargetType Group -PermissionLevel None -Replace | Out-Null
# Fix B: remove every entry for HelpDesk from the Domain Controllers OU (/R removes all of a principal's entries on that object)
dsacls "OU=Domain Controllers,$dom" /R 'NSLAB\HelpDesk' | Select-Object -Last 1
# The intended delegation stays: HelpDesk on both GPOs now
foreach ($g in 'Workstation Baseline', 'Default Domain Controllers Policy') { "$($g): HelpDesk $((Get-GPPermission -Name $g -TargetName 'HelpDesk' -TargetType Group -ErrorAction SilentlyContinue).Permission)" }
# Run the sweep again
.\gposweep.ps1 | Format-Table -AutoSize | Out-String -Width 220
```

```text
The command completed successfully
Workstation Baseline: HelpDesk GpoEdit
Default Domain Controllers Policy: HelpDesk
```

The help desk's level on Default Domain Controllers Policy is now empty, and the sweep printed no rows at all. From her seat again:

**Windows PowerShell**

```powershell
# On the workstation as hd-ana again, after fixes A and B: the same checks
whoami; (whoami /groups /fo csv | ConvertFrom-Csv | Where-Object 'Group Name' -like 'NSLAB\*').'Group Name' -join ', '
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# Find each GPO's directory object by its display name (every user may read GPOs)
$s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=Policies,CN=System,$dom", '(objectClass=groupPolicyContainer)', @('displayName', 'distinguishedName', 'gPCFileSysPath'))
# Index the GPOs by display name
$gp = @{}; foreach ($r in $s.FindAll()) { $gp["$($r.Properties['displayname'])"] = $r }
# For the two GPOs and the Domain Controllers OU, ask the domain controller which attributes this user may write
$targets = [ordered]@{ 'Workstation Baseline' = "$($gp['Workstation Baseline'].Properties['distinguishedname'])"; 'Default Domain Controllers Policy' = "$($gp['Default Domain Controllers Policy'].Properties['distinguishedname'])"; 'OU=Domain Controllers' = "OU=Domain Controllers,$dom" }
# Ask about each of the three objects in turn
foreach ($k in $targets.Keys) {
  # A base search that asks for the constructed attribute allowedAttributesEffective (computed for the caller)
  $b = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$($targets[$k])", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # The attributes the domain controller says this caller may write, sorted
  $w = @($b.FindOne().Properties['allowedattributeseffective'] | Sort-Object)
  # Print how many attributes, and the ones that matter for Group Policy
  '{0}: {1} writable attributes {2}' -f $k, $w.Count, (($w | Where-Object { $_ -in 'gPLink', 'gPOptions', 'versionNumber', 'gPCMachineExtensionNames', 'displayName' }) -join ' ')
}
# The files: read each GPO folder's access list in SYSVOL and keep the entries naming the help desk
foreach ($n in 'Workstation Baseline', 'Default Domain Controllers Policy') { (Get-Acl "$($gp[$n].Properties['gpcfilesyspath'])").Access | Where-Object IdentityReference -eq 'NSLAB\HelpDesk' | ForEach-Object { '{0} files: {1}' -f $n, $_.FileSystemRights } }
```

```text
nslab\hd-ana
NSLAB\HelpDesk
Workstation Baseline: 64 writable attributes displayName gPCMachineExtensionNames versionNumber
Default Domain Controllers Policy: 0 writable attributes
OU=Domain Controllers: 0 writable attributes
Workstation Baseline files: DeleteSubdirectoriesAndFiles, Write, ReadAndExecute, Synchronize
```

0 writable attributes on the domain controllers' GPO and on the OU, and only `Workstation Baseline`'s folder still grants the help desk write. `Set-GPPermission` removed the SYSVOL entry along with the directory one, which is why the sweep checks both: a folder changed by hand, outside GPMC, would leave one without the other.

### Check your understanding

1. The help desk could edit `Workstation Baseline` before and after the fixes. Why was that right harmless after fix B, and a path before it?
2. Why does the sweep look at a GPO's SYSVOL folder as well as its directory object?
3. What does the link right let its holder write, and where does the right sit?

## Who can read a managed password, and who can add themselves

### The problem

The intranet runs on a gMSA, `gmsa-web`, so nobody knows its password and the domain changes it every 30 days. When the service broke last year, someone added the help desk to the account's readers "so they can test it", and gave the help desk the right to change that list "so they don't need to ask next time". The security lead wants to know who can take the password.

### Readers, the KDS root key and rollover

A gMSA's password is computed by the domain controllers from a **KDS root key**, a secret stored in the configuration partition, and the account's own identity. A domain needs one KDS root key before it can make gMSAs. By default the domain controllers wait up to 10 hours after the key is made before using it; Microsoft's documented shortcut for a test domain with one domain controller dates the key 10 hours back.

The domain controller returns the password as the constructed attribute `msDS-ManagedPassword`, a blob holding the current password, the previous one if there is one, and how long the current one stays unchanged. Before it answers, it checks two things: that the connection is encrypted, and that the caller has read access granted by the security descriptor in the account's `msDS-GroupMSAMembership` attribute. `New-ADServiceAccount` and `Set-ADServiceAccount` show that list as `PrincipalsAllowedToRetrieveManagedPassword`. Those principals are the account's **password readers**. Microsoft's guidance is to put the computer accounts of the hosts that run the service in a security group and make that group the reader.

That gives two ways for a person to take the password: be a reader (or be in a reader group), or be able to write `msDS-GroupMSAMembership` and add yourself. The password changes on a schedule, the **password rollover**, set by `msDS-ManagedPasswordInterval` (30 days by default, fixed when the account is made). A gMSA's password can't be reset by hand: `Reset-ADServiceAccountPassword` works for standalone managed service accounts only.

### Worked example: a gMSA with two extra readers

The block makes the KDS root key, a `WebServers` group holding the member server's computer account, and `gmsa-web` with WebServers as its reader. Then C adds HelpDesk to the readers and D lets HelpDesk write `msDS-GroupMSAMembership`. Last, it adds an audit entry to the gMSA's SACL: Everyone, ReadProperty on `msDS-ManagedPassword`, on success. With the domain controller's Directory Service Access auditing on success, every read of the password then writes event 4662.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c14"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# gMSA passwords are derived from a KDS root key; the lab domain has none yet
"KDS root keys before: $(@(Get-KdsRootKey | Where-Object KeyId).Count)"
# Make one dated 10 hours back so it is usable at once (Microsoft's step for a test domain with one domain controller only)
Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
# Show when it became usable
Get-KdsRootKey | ForEach-Object { "KDS root key usable from $($_.EffectiveTime)" }
# A group for the web servers that run the intranet service, holding the member server's computer account
New-ADGroup -Name 'WebServers' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$dom"
# Add the member server's computer account to it
Add-ADGroupMember -Identity 'WebServers' -Members (Get-ADComputer 'NSLAB-SRV01')
# The service's gMSA: only WebServers may retrieve its password
New-ADServiceAccount -Name 'gmsa-web' -DNSHostName 'gmsa-web.ad.lab.test' -PrincipalsAllowedToRetrieveManagedPassword 'WebServers'
# Misconfiguration C: HelpDesk added to the readers ("so the help desk can test the service")
Set-ADServiceAccount -Identity 'gmsa-web' -PrincipalsAllowedToRetrieveManagedPassword 'WebServers', 'HelpDesk'
# The gMSA's distinguished name
$g = (Get-ADServiceAccount 'gmsa-web').DistinguishedName
# Misconfiguration D: HelpDesk may write msDS-GroupMSAMembership, the attribute that holds the reader list (WP = write property)
dsacls $g /G 'NSLAB\HelpDesk:WP;msDS-GroupMSAMembership' | Select-Object -Last 1
# Audit every read of the password attribute: a SACL entry for Everyone (S-1-1-0), ReadProperty on msDS-ManagedPassword, success
$mp = (Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=msDS-ManagedPassword)' -Properties schemaIDGUID).schemaIDGUID
# Read the gMSA's security descriptor with its SACL
$acl = Get-Acl -Audit "AD:$g"
# Add the audit entry
$acl.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule([Security.Principal.SecurityIdentifier]'S-1-1-0', 'ReadProperty', 'Success', [guid]$mp)))
# Write the security descriptor back
Set-Acl "AD:$g" $acl
# Show the reader list, the password interval in days, and the audit entry
$s = Get-ADServiceAccount 'gmsa-web' -Properties PrincipalsAllowedToRetrieveManagedPassword, msDS-ManagedPasswordInterval, PasswordLastSet
# The reader list, by name
"readers: $(($s.PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { ($_ -split ',')[0] }) -join ', ')"
# The rollover interval and when the password was set
"interval: $($s.'msDS-ManagedPasswordInterval') days; password set $($s.PasswordLastSet)"
# The audit entry on the password attribute (the inherited default entries left out)
(Get-Acl -Audit "AD:$g").Audit | Where-Object ObjectType -eq ([guid]$mp) | ForEach-Object { "audit: $($_.IdentityReference) $($_.ActiveDirectoryRights) $($_.AuditFlags) on $($_.ObjectType)" }
# The domain controller's audit policy for directory reads (4662 needs Directory Service Access on Success)
auditpol /get /subcategory:"Directory Service Access" | Select-String 'Directory Service Access'
```

```text
KDS root keys before: 0
KDS root key usable from 12/10/2026 03:41:04
The command completed successfully
readers: CN=HelpDesk, CN=WebServers
interval: 30 days; password set 12/10/2026 13:41:04
audit: Everyone ReadProperty Success on e362ed86-b728-0842-b27d-2dea7a9df218

  Directory Service Access                Success
```

No key before, one after, usable from 10 hours before it was made. The reader list now names HelpDesk and WebServers, the password was set when the account was made, and the one audit entry the block added is on `e362ed86-...`, the schema GUID of `msDS-ManagedPassword`. Directory Service Access auditing was already on for success in this lab.

### Worked example: the sweep

`msasweep.ps1` reports two kinds of row for every gMSA. `reader`: a reader that is a user, or a group that holds users (nested groups included); computer accounts are the design and aren't reported. `can-grant`: an entry outside Tier 0 that can change the reader list, by writing `msDS-GroupMSAMembership` or all properties, or by controlling the whole object (GenericAll, WriteDacl, WriteOwner).

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c14"
# Write msasweep.ps1: for every gMSA, which users can read its password, and who outside Tier 0 can change the reader list
Set-Content -Encoding ASCII msasweep.ps1 @'
$nb = (Get-ADDomain).NetBIOSName
$tier0 = 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS', 'BUILTIN\Administrators', "$nb\Domain Admins", "$nb\Enterprise Admins", "$nb\Key Admins", "$nb\Enterprise Key Admins"
$gm = (Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=msDS-GroupMSAMembership)' -Properties schemaIDGUID).schemaIDGUID
foreach ($s in Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword) {
  # 1. Readers: a computer account is the design; a user, or a group that holds users, is a person who can take the password
  foreach ($r in $s.PrincipalsAllowedToRetrieveManagedPassword) {
    $o = Get-ADObject $r -Properties objectClass
    $people = if ($o.ObjectClass -eq 'group') { @(Get-ADGroupMember $r -Recursive | Where-Object objectClass -eq 'user').SamAccountName } elseif ($o.ObjectClass -eq 'user') { @($o.Name) } else { @() }
    if ($people.Count) { [pscustomobject]@{ Account = $s.SamAccountName; Kind = 'reader'; Trustee = ($r -split ',')[0]; Detail = "users: $($people -join ', ')" } }
  }
  # 2. Who may change the reader list: write rights that cover msDS-GroupMSAMembership, or control of the whole object
  foreach ($a in (Get-Acl "AD:$($s.DistinguishedName)").Access) {
    if ($a.AccessControlType -ne 'Allow' -or $tier0 -contains "$($a.IdentityReference)") { continue }
    if ("$($a.ActiveDirectoryRights)" -notmatch 'GenericAll|GenericWrite|WriteProperty|WriteDacl|WriteOwner') { continue }
    if ($a.ObjectType -ne [guid]::Empty -and $a.ObjectType -ne [guid]$gm -and "$($a.ActiveDirectoryRights)" -notmatch 'GenericAll|WriteDacl|WriteOwner') { continue }
    [pscustomobject]@{ Account = $s.SamAccountName; Kind = 'can-grant'; Trustee = "$($a.IdentityReference)"; Detail = "$($a.ActiveDirectoryRights) inherited=$($a.IsInherited)" }
  }
}
'@
# Run the sweep
.\msasweep.ps1 | Format-Table -AutoSize | Out-String -Width 220
```

```text
Account   Kind      Trustee                   Detail
-------   ----      -------                   ------
gmsa-web$ reader    CN=HelpDesk               users: hd-ana
gmsa-web$ can-grant BUILTIN\Account Operators GenericAll inherited=False
gmsa-web$ can-grant NSLAB\HelpDesk            WriteProperty inherited=False
```

C shows as a reader row that names the person behind the group, and D as a can-grant row. Account Operators' GenericAll is the same schema default [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) found on users, groups and computers, given to every new gMSA as well; as there, the control is keeping Account Operators empty.

### Worked example: from her seat

The block asks which of the gMSA's password attributes `hd-ana` may write, then reads `msDS-ManagedPassword` once over an LDAP connection with sealing (encryption) turned on, the way a host that runs the service does. It prints the length and three header fields of the blob, then drops it.

**Windows PowerShell**

```powershell
# On the workstation as hd-ana: can this user read gmsa-web's password, and change who may?
whoami
# The domain's distinguished name and the gMSA's (gMSAs live in the Managed Service Accounts container)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext; $dn = "CN=gmsa-web,CN=Managed Service Accounts,$dom"
# Which of the reader-list and password attributes the domain controller says this caller may write
$b = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
# Keep only the gMSA attributes
"may write: $((@($b.FindOne().Properties['allowedattributeseffective']) | Where-Object { $_ -like 'msDS-*Managed*' -or $_ -like 'msDS-GroupMSA*' }) -join ' ')"
# Ask the domain controller for the password attribute over an encrypted LDAP connection (Sealing), the way a gMSA host does
Add-Type -AssemblyName System.DirectoryServices.Protocols
# Connect to the domain with Kerberos or NTLM and turn sealing on
$c = New-Object DirectoryServices.Protocols.LdapConnection('ad.lab.test'); $c.AuthType = 'Negotiate'; $c.SessionOptions.Sealing = $true
# One base search on the gMSA for msDS-ManagedPassword
try { $c.Bind(); $a = $c.SendRequest((New-Object DirectoryServices.Protocols.SearchRequest($dn, '(objectClass=*)', 'Base', [string[]]@('msDS-ManagedPassword')))).Entries[0].Attributes['msDS-ManagedPassword']
  # Count the bytes and read only the blob's header fields (MS-ADTS 2.2.19); the password itself is never printed or kept
  if ($a) { $x = [byte[]]$a[0]; "msDS-ManagedPassword: {0} bytes returned, version {1}, previous password included: {2}, unchanged for {3:N1} more days (value not shown)" -f $x.Length, [BitConverter]::ToUInt16($x, 0), ([BitConverter]::ToUInt16($x, 10) -ne 0), ([BitConverter]::ToUInt64($x, [BitConverter]::ToUInt16($x, 14)) / 864e9); $x = $null } else { 'msDS-ManagedPassword: not returned to this caller' }
# On an error print its message; close the connection either way
} catch { "msDS-ManagedPassword: $($_.Exception.Message)" } finally { $c.Dispose() }
```

```text
nslab\hd-ana
may write: msDS-GroupMSAMembership
msDS-ManagedPassword: 290 bytes returned, version 1, previous password included: False, unchanged for 29.8 more days (value not shown)
```

She may write the reader list (D), and the domain controller handed her the 290-byte blob (C). The header says there is no previous password yet, because the account is new, and that this password stays unchanged for 29.8 more days. (The field counts how long a domain controller will keep giving out this same password, not the time since it was set, so it needn't be a full 30 days even seconds after the account is made.) That number is the problem the fix has to solve.

### What a defender watches for

The audit entry that the gMSA block added left a record of her read. The block reads it, removes C and D, sweeps again, and then deals with the password she already has.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c14"
# What the read left behind: event 4662 (an operation on a directory object) for gmsa-web, read by hd-ana
$g = (Get-ADServiceAccount 'gmsa-web').DistinguishedName; $gid = (Get-ADServiceAccount 'gmsa-web').ObjectGUID
# The newest 4662 events whose subject is hd-ana and whose object is gmsa-web, with access and properties
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4662 } -MaxEvents 500 | Where-Object { $_.Properties[1].Value -eq 'hd-ana' -and "$($_.Properties[6].Value)" -match "$gid" } | Select-Object -First 3 | ForEach-Object { "{0:HH:mm:ss} 4662 {1}\{2} access {3} properties {4}" -f $_.TimeCreated, $_.Properties[2].Value, $_.Properties[1].Value, $_.Properties[9].Value.Trim(), (($_.Properties[11].Value -replace '\s+', ' ').Trim()) }
# The schemaIDGUID of msDS-ManagedPassword, to match the property GUID in those events
"msDS-ManagedPassword is {$((Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=msDS-ManagedPassword)' -Properties schemaIDGUID).schemaIDGUID -as [guid])}"
# Fix C: the reader list back to WebServers alone
Set-ADServiceAccount -Identity 'gmsa-web' -PrincipalsAllowedToRetrieveManagedPassword 'WebServers'
# Fix D: remove every entry for HelpDesk from the gMSA object
dsacls $g /R 'NSLAB\HelpDesk' | Select-Object -Last 1
# Run the sweep again
.\msasweep.ps1 | Format-Table -AutoSize | Out-String -Width 220
# A gMSA password can't be reset by hand (Reset-ADServiceAccountPassword is for standalone MSAs only), so the one hd-ana read
# stays valid until the next rollover: replace the account. A new gMSA with the clean reader list for the service to move to
New-ADServiceAccount -Name 'gmsa-web2' -DNSHostName 'gmsa-web2.ad.lab.test' -PrincipalsAllowedToRetrieveManagedPassword 'WebServers'
# Then disable the old one so its password no longer signs anything in (delete it once nothing uses it)
Disable-ADAccount -Identity 'gmsa-web$'
# Show both accounts
Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { "{0} enabled={1} readers={2}" -f $_.SamAccountName, $_.Enabled, (($_.PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { ($_ -split ',')[0] }) -join ', ') }
```

```text
13:41:13 4662 NSLAB\hd-ana access %%7684 properties %%7684 {771727b1-31b8-4cdf-ae62-4fe39fadf89e} {e362ed86-b728-0842-b27d-2dea7a9df218} {7b8b558a-93a5-4af7-adca-c017e67f1057}
msDS-ManagedPassword is {e362ed86-b728-0842-b27d-2dea7a9df218}
The command completed successfully

Account   Kind      Trustee                   Detail
-------   ----      -------                   ------
gmsa-web$ can-grant BUILTIN\Account Operators GenericAll inherited=False



gmsa-web$ enabled=False readers=CN=WebServers
gmsa-web2$ enabled=True readers=CN=WebServers
```

One 4662 at the time of her read: subject `NSLAB\hd-ana`, access code `%%7684`, and in its properties the schema GUID of `msDS-ManagedPassword`. Because the SACL entry audits only ReadProperty on that one attribute, a 4662 that names its GUID is a password read. A real host in WebServers would write the same event every time it fetches the password, so the alert is a 4662 for this GUID from any account that isn't one of the account's hosts. After the fixes the sweep shows only the Account Operators default. The password she read is still good until its rollover, and it can't be reset, so the block made `gmsa-web2` with the clean reader list for the service to move to and disabled `gmsa-web`, whose password then signs nothing in. Delete the old account once nothing uses it.

From her seat once more:

**Windows PowerShell**

```powershell
# On the workstation as hd-ana, after fixes C and D: the same checks
whoami
# The domain's distinguished name and the gMSA's (gMSAs live in the Managed Service Accounts container)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext; $dn = "CN=gmsa-web,CN=Managed Service Accounts,$dom"
# Which of the reader-list and password attributes the domain controller says this caller may write
$b = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
# Keep only the gMSA attributes
"may write: $((@($b.FindOne().Properties['allowedattributeseffective']) | Where-Object { $_ -like 'msDS-*Managed*' -or $_ -like 'msDS-GroupMSA*' }) -join ' ')"
# Ask the domain controller for the password attribute over an encrypted LDAP connection (Sealing), the way a gMSA host does
Add-Type -AssemblyName System.DirectoryServices.Protocols
# Connect to the domain with Kerberos or NTLM and turn sealing on
$c = New-Object DirectoryServices.Protocols.LdapConnection('ad.lab.test'); $c.AuthType = 'Negotiate'; $c.SessionOptions.Sealing = $true
# One base search on the gMSA for msDS-ManagedPassword
try { $c.Bind(); $a = $c.SendRequest((New-Object DirectoryServices.Protocols.SearchRequest($dn, '(objectClass=*)', 'Base', [string[]]@('msDS-ManagedPassword')))).Entries[0].Attributes['msDS-ManagedPassword']
  # Count the bytes and read only the blob's header fields (MS-ADTS 2.2.19); the password itself is never printed or kept
  if ($a) { $x = [byte[]]$a[0]; "msDS-ManagedPassword: {0} bytes returned, version {1}, previous password included: {2}, unchanged for {3:N1} more days (value not shown)" -f $x.Length, [BitConverter]::ToUInt16($x, 0), ([BitConverter]::ToUInt16($x, 10) -ne 0), ([BitConverter]::ToUInt64($x, [BitConverter]::ToUInt16($x, 14)) / 864e9); $x = $null } else { 'msDS-ManagedPassword: not returned to this caller' }
# On an error print its message; close the connection either way
} catch { "msDS-ManagedPassword: $($_.Exception.Message)" } finally { $c.Dispose() }
```

```text
nslab\hd-ana
may write:
msDS-ManagedPassword: not returned to this caller
```

Nothing writable, and the domain controller returned no password to this caller.

LAPS passwords have the same shape: an attribute the domain controller hands only to the principals its access list names. [LAPS and administrative tiers](C-10_laps-and-administrative-tiers.md) (Lesson C.10) read who can read them; add that check to the same scheduled sweep.

### Check your understanding

4. What two things does the domain controller check before it returns `msDS-ManagedPassword`?
5. Why wasn't removing HelpDesk from the reader list enough on its own, and what did the block do instead?
6. A host in WebServers fetches the password every day. How would you tell its 4662 events from a person's?

## Common mistakes

**Checking only GPOs that are linked to Tier 0 today.** A group that can link GPOs where Tier 0 lives turns every GPO it can edit into a Tier 0 GPO. Sweep the link right on the containers as well as the edit right on the GPOs.

**Fixing the GPO's directory entry and not its files.** GPMC and `Set-GPPermission` keep the two in step; a change made by hand in SYSVOL doesn't. Read both.

**Using a group of people as a gMSA's reader.** The design is computer accounts of the hosts that run the service. Any user in the reader list, or in a group on it, can take the password.

**Stopping at the reader list.** Anyone who can write `msDS-GroupMSAMembership`, or controls the whole gMSA object, can add a reader. Check who can change the list.

**Treating a removed reader as the end of it.** A password already read stays good until the next rollover, up to 30 days by default, and a gMSA can't be reset by hand. Replace the account.

## Try it

This exercise takes about 30 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/gpomsa`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: What does each row let its holder do?**

Purpose: turn the two sweeps' rows into findings with one fix each.

Do: write the rows and the script below, then run it. The `run` rows are what this run's sweeps reported before the fixes; four made-up rows follow. The script says what each row hands over and how to fix it.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/gpomsa && cd ~/mClab/gpomsa
# Write rows.csv: the rows this run's two sweeps reported (rows labeled run), plus made-up rows labeled sample
cat > rows.csv <<'CSV'
source,kind,target,trustee,right
run,link,OU=Domain Controllers,NSLAB\HelpDesk,"ReadProperty, WriteProperty"
run,edit,Default Domain Controllers Policy,NSLAB\HelpDesk,GpoEdit
run,files,Default Domain Controllers Policy,NSLAB\HelpDesk,"DeleteSubdirectoriesAndFiles, Write, ReadAndExecute, Synchronize"
run,reader,gmsa-web$,CN=HelpDesk,users: hd-ana
run,can-grant,gmsa-web$,BUILTIN\Account Operators,GenericAll
run,can-grant,gmsa-web$,NSLAB\HelpDesk,WriteProperty
sample,edit,Default Domain Policy,NSLAB\Desktop-Team,GpoEditDeleteModifySecurity
sample,link,DC=ad,NSLAB\Server-Builders,WriteProperty
sample,reader,gmsa-sql$,CN=SQL-Hosts,users: svc-test
sample,files,Default Domain Policy,NSLAB\Desktop-Team,ReadAndExecute
CSV
# Write rowcheck.py: what each row lets its trustee do to Tier 0, and the one fix for it
cat > rowcheck.py <<'PY'
#!/usr/bin/env python3
"""Read rows.csv (rows gposweep.ps1 and msasweep.ps1 report); say what each lets its trustee do and how to fix it."""
import csv
WRITE = ("Write", "Modify", "FullControl", "GpoEdit", "WriteProperty", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner")
for r in csv.DictReader(open("rows.csv")):
    who, k, t = r["trustee"], r["kind"], r["target"]
    if not any(w in r["right"] for w in WRITE) and k not in ("reader",):
        verdict = "no write right: not a path, the sweep should not have listed it"
    elif who == "BUILTIN\\Account Operators":
        verdict = "schema default on %s: keep Account Operators empty" % t
    elif k == "link":
        verdict = "PATH: can link any GPO it edits to %s; remove its gPLink write there" % t
    elif k in ("edit", "files"):
        verdict = "PATH: can change what Tier 0 runs through %s; Set-GPPermission None (fixes the GPO and its files)" % t
    elif k == "reader":
        verdict = "PATH: %s can take %s's password; take it off the reader list, then replace the account" % (r["right"][7:], t)
    else:
        verdict = "PATH: can add itself to %s's readers; remove the entry on the gMSA" % t
    print("%-7s %-9s %-26s %s" % (r["source"], k, who, verdict))
PY
# Run it
python3 rowcheck.py
```

Expected result:

```text
run     link      NSLAB\HelpDesk             PATH: can link any GPO it edits to OU=Domain Controllers; remove its gPLink write there
run     edit      NSLAB\HelpDesk             PATH: can change what Tier 0 runs through Default Domain Controllers Policy; Set-GPPermission None (fixes the GPO and its files)
run     files     NSLAB\HelpDesk             PATH: can change what Tier 0 runs through Default Domain Controllers Policy; Set-GPPermission None (fixes the GPO and its files)
run     reader    CN=HelpDesk                PATH: hd-ana can take gmsa-web$'s password; take it off the reader list, then replace the account
run     can-grant BUILTIN\Account Operators  schema default on gmsa-web$: keep Account Operators empty
run     can-grant NSLAB\HelpDesk             PATH: can add itself to gmsa-web$'s readers; remove the entry on the gMSA
sample  edit      NSLAB\Desktop-Team         PATH: can change what Tier 0 runs through Default Domain Policy; Set-GPPermission None (fixes the GPO and its files)
sample  link      NSLAB\Server-Builders      PATH: can link any GPO it edits to DC=ad; remove its gPLink write there
sample  reader    CN=SQL-Hosts               PATH: svc-test can take gmsa-sql$'s password; take it off the reader list, then replace the account
sample  files     NSLAB\Desktop-Team         no write right: not a path, the sweep should not have listed it
```

Success check: the six run rows match the lesson (three paths through Group Policy, two through the gMSA, and the Account Operators default), and the sample row with only read rights is called out as not a path.

What to try next: the script's fix for the `SQL-Hosts` row is too blunt. Decide what the right fix is when a host group's reader list holds one user by mistake.

**Part 2: Paths before and after each fix**

Purpose: see the run's four fixes as edges removed from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)'s graph.

Do: write and run the script below. Its graph holds the membership, the intended `Workstation Baseline` right, where the domain controllers' GPO applies, and the four planted rights. Breadth-first search runs from `hd-ana` to `DC01` and to `gmsa-web$` as found, after A and B, and after C and D.

**Linux**

```bash
# Work in the exercise folder
cd ~/mClab/gpomsa
# Write paths.py: the run's accounts, rights and GPO links as an attack graph (Lesson 11.7's model), searched before and after each fix
cat > paths.py <<'PY'
#!/usr/bin/env python3
"""Edges A -[type]-> B from the run. Breadth-first search from hd-ana to DC01 and to gmsa-web's password, as found,
after fixes A and B (the GPO and the link), and after fixes C and D (the reader list and the entry on the gMSA)."""
from collections import deque
A = ("HelpDesk", "EditGPO", "Default Domain Controllers Policy")
B = ("HelpDesk", "LinkGPO", "OU=Domain Controllers")
C = ("HelpDesk", "ReadPassword", "gmsa-web$")
D = ("HelpDesk", "WriteReaders", "gmsa-web$")
EDGES = [("hd-ana", "MemberOf", "HelpDesk"), ("HelpDesk", "EditGPO", "Workstation Baseline"),
         ("Default Domain Controllers Policy", "AppliesTo", "DC01"), ("OU=Domain Controllers", "Contains", "DC01"), A, B, C, D]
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
    for target in ("DC01", "gmsa-web$"):
        p = shortest("hd-ana", target, edges)
        print("  to %-10s %s" % (target + ":", " ".join(p) if p else "no path"))
show("as found", EDGES)
after_ab = [e for e in EDGES if e not in (A, B)]
show("after fixes A and B (GPO edit and link)", after_ab)
show("after fixes C and D (readers and the entry)", [e for e in after_ab if e not in (C, D)])
PY
# Run it
python3 paths.py
```

Expected result:

```text
as found
  to DC01:      hd-ana -MemberOf-> HelpDesk -EditGPO-> Default Domain Controllers Policy -AppliesTo-> DC01
  to gmsa-web$: hd-ana -MemberOf-> HelpDesk -ReadPassword-> gmsa-web$
after fixes A and B (GPO edit and link)
  to DC01:      no path
  to gmsa-web$: hd-ana -MemberOf-> HelpDesk -ReadPassword-> gmsa-web$
after fixes C and D (readers and the entry)
  to DC01:      no path
  to gmsa-web$: no path
```

Success check: the three steps match the lab. After A and B the domain controller has no path but the gMSA still does, which is what her view showed before fixes C and D.

What to try next: put B back without A (add the edge `("HelpDesk", "LinkGPO", "OU=Domain Controllers")` again) and add `("Workstation Baseline", "LinkedTo", "OU=Domain Controllers")`. The path to `DC01` comes back through the GPO the help desk was meant to edit.

**Part 3: Run it on your domain**

Purpose: see the same results on your own lab (optional).

Do: from powered-off snapshots of the domain controller and the workstation, run the worked examples in order, the workstation blocks signed in as `hd-ana`. Restore both snapshots when you finish.

Success check: the shape matches the run: A as an `edit` and a `files` row and B as a `link` row, her writable attributes going to 0, C and D in the gMSA sweep, a 290-byte blob read once with one 4662 for it, and nothing returned after the fixes. Times and GUIDs will differ.

## Summary

- Two planted Group Policy rights gave a help desk group a path to the domain controllers: GpoEdit on Default Domain Controllers Policy and the link right on the Domain Controllers OU.
- `gposweep.ps1` found the edit right twice, on the GPO's directory object and its SYSVOL folder, and the link right on the OU. The help desk's intended right on its own GPO wasn't a finding until the link right made it one.
- From an ordinary user's seat the domain controller reported the same rights: 64 writable attributes on each GPO and `gPLink` and `gPOptions` on the OU, 0 after the fixes.
- Two planted gMSA rights let the help desk take `gmsa-web`'s password: a place on its reader list and the right to write that list. `msasweep.ps1` found both, plus Account Operators' schema default.
- Her one read returned a 290-byte blob whose password stayed good for 29.8 more days and left one 4662 naming `msDS-ManagedPassword`. Because a gMSA can't be reset by hand, the fix replaced the account.

### Key terms

- **Edit settings:** GPMC's permission level (GpoEdit in PowerShell) that lets its holder change a GPO's settings, granted on the GPO's directory object and its SYSVOL folder.
- **Link right:** Read and write on a site's, domain's or OU's `gPLink` and `gPOptions` attributes, which decides which GPOs apply there.
- **KDS root key:** The secret in the configuration partition from which domain controllers compute gMSA passwords.
- **Password readers:** The principals named in a gMSA's `msDS-GroupMSAMembership` attribute, to whom domain controllers return its password.
- **Password rollover:** A gMSA's scheduled password change, every `msDS-ManagedPasswordInterval` days (30 by default).

## Check your answers

1. **Because the GPO applied only to the Lab OU.** Editing it changed workstations, which is the delegation. Before fix B, the help desk could link it to the Domain Controllers OU, and then the same edit right would change what the domain controllers run.
2. **Because the settings live in the folder.** The directory object holds the GPO's name and version; the policy itself is in SYSVOL. GPMC sets both, but a change made by hand in either leaves them different.
3. **`gPLink` and `gPOptions` on the container**, the site, domain or OU, which decide which GPOs apply there and how. The right sits on the container, so a GPO's own permissions don't show it.
4. **That the connection is encrypted, and that the caller is granted read by the security descriptor in `msDS-GroupMSAMembership`** (the account's password readers).
5. **Because the password she had already read stayed good for 29.8 more days and a gMSA can't be reset by hand.** The block made a new gMSA with the clean reader list for the service to move to and disabled the old one.
6. **By who made the read.** The host's 4662 names its own computer account, which is in WebServers; a person's names a user. Alert on any 4662 for the password attribute whose subject isn't one of the account's hosts.

**Try it answers.**

1. Part 1: the run rows are the three Group Policy paths (A as `edit` and `files`, B as `link`), the two gMSA paths (C, the reader row naming `hd-ana`, and D, the can-grant row) and the Account Operators default. In the samples, `Desktop-Team` editing Default Domain Policy is a path, because that GPO applies to the domain controllers too; `Server-Builders` linking at the domain root is a path; the `SQL-Hosts` row is a path through one user in a host group, and the right fix is to take `svc-test` out of `SQL-Hosts` (then replace the account), not to remove the host group; and the read-only `files` row isn't a path.
2. Part 2: as found, the help desk reaches `DC01` in three hops through the domain controllers' GPO and `gmsa-web$` in two through the reader list. After A and B, only `gmsa-web$`; after C and D, nothing.
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 10, 2026. The lab run was on December 10, 2026 on the course's lab domain: DC01 (Windows Server 2025 Standard Evaluation) and the Windows 11 VM (Windows 11 Pro, no RSAT), on the host-only network with no route out. Every block above ran from powered-off snapshots in one fresh run and every output is copied from that run. The attributes' schema GUIDs were read from DC01's own schema partition.

- Microsoft Learn, [Delegation and policy-related permissions](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc776858(v=ws.10)): GPMC's permission levels and the NT permissions behind each; the link right as read and write on `gPLink` and `gPOptions`, held by default only by Domain Admins and Enterprise Admins.
- Microsoft Learn, [Set-GPPermission](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/set-gppermission): the permission levels GpoRead to GpoEditDeleteModifySecurity and None, and `-Replace`.
- MITRE ATT&CK, [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/): GPOs as objects with access controls, files under SYSVOL, and delegated write access as the opening.
- Microsoft Learn, [Manage group Managed Service Accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts): the KDS root key requirement, `-PrincipalsAllowedToRetrieveManagedPassword`, a security group of host computer accounts, the interval fixed at creation.
- Microsoft Learn, [Create a Key Distribution Service (KDS) root key](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/create-the-key-distribution-services-kds-root-key): the wait of up to 10 hours, and the test-domain step that dates the key 10 hours back.
- Microsoft, [MS-ADTS 3.1.1.4.5.39 msDS-ManagedPassword](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9cd2fc5e-7305-4fb8-b233-2a60bc3eec68): the encrypted connection and the read check against `msDS-GroupMSAMembership`; [MS-ADTS 2.2.19 MSDS-MANAGEDPASSWORD_BLOB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a9019740-3d73-46ef-a9ae-3ea8eb86ac2e): the blob's header fields, the previous password's offset and the unchanged interval.
- Microsoft Learn, [Reset-ADServiceAccountPassword](https://learn.microsoft.com/en-us/powershell/module/activedirectory/reset-adserviceaccountpassword): reset is for standalone managed service accounts and not supported for gMSAs.
- Microsoft Learn, [4662(S, F): An operation was performed on an object](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662): Audit Directory Service Access, written only when the object's SACL matches the operation, properties as schema GUIDs.
- TrustedSec, [Splunk SPL Queries for Detecting gMSA Attacks](https://trustedsec.com/blog/splunk-spl-queries-for-detecting-gmsa-attacks): reading a gMSA's password as an attack, detected with SACLs and event 4662 on domain controllers.

---

Previous: [Certificate templates and ESC1](C-13_certificate-templates-and-esc1.md) (Lesson C.13)

[Elective C overview](00_Module_overview.md)

Next: [Delegation settings and the tickets they leave](C-15_delegation-settings-and-the-tickets-they-leave.md) (Lesson C.15)
