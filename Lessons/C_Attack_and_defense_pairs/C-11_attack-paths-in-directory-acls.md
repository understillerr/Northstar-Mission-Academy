# Lesson C.11: Attack paths in directory ACLs

Elective C: Attack and defense pairs · about 80 minutes · status: reviewed · facts checked 2026-12-07

## Why this matters

[Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) drew attack paths as a graph: accounts and groups as nodes, and an edge wherever one of them can control another. Its `attackpath.py` was a model with made-up edges. In a real domain most of those edges are entries in access lists on directory objects, the same kind of list [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3) read on files. A help desk group that may reset one domain admin's password is a two-hop path to the whole domain, and nothing in a group membership report shows it.

BloodHound collects those entries for the whole domain and draws the paths. This lesson doesn't run it or any other attack tool. It reads the same entries with tools a domain controller already has (`Get-Acl` on the `AD:` drive, `dsacls`, `Get-ADObject`), plants three misconfigurations inside a snapshot, finds them, removes them and proves each path is gone. Then it looks for what that first look missed.

## Before you start

This lesson builds on these:

- Security descriptors, DACLs, access control entries and inheritance on files, from [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3).
- OUs, groups, distinguished names and the privileged groups at the top of a domain, from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).
- The tier model and what counts as Tier 0, from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4).
- Attack graphs, attack paths, choke points and breadth-first search, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab you need the lab domain from Mission 11 Part 2: the domain controller and the Windows 11 VM joined to it. Take powered-off snapshots of both before you start; restoring them is the undo for everything here. Blocks marked for the domain controller run in a PowerShell window opened as Administrator, signed in as a domain administrator. Blocks marked for the workstation run in an ordinary PowerShell window, signed in as `hd-ana`, the help desk user the first block makes: no admin rights and no extra tools installed. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read the access list of a directory object with `Get-Acl` and `dsacls`, and name the rights that hand over control of it: GenericAll, GenericWrite, WriteDacl, WriteOwner, a write to `member`, and Reset Password.
- Sweep every Tier 0 object for entries held by anyone outside Tier 0, and see the same entries from an ordinary user's seat.
- Remove a bad entry where it lives, including on the container it's inherited from, and prove the path is gone.
- Explain AdminSDHolder and SDProp, run SDProp on demand, and say why AdminSDHolder's own list matters more than any one admin account's.
- Find where a default entry comes from in the schema, and decide whether to remove it or control who can use it.

## Reading who controls Tier 0 objects, and removing what doesn't belong

### The problem

Northstar's help desk was set up years ago by someone who granted rights by hand whenever a ticket asked for them. The security lead wants to know whether the help desk, or anyone else outside Tier 0, can change a Tier 0 object: a domain admin, a group that grants domain admin, or a domain controller. Group membership reports say no. The access lists haven't been read.

### Access lists on directory objects

Every object in Active Directory has a security descriptor, like a file: an owner and a DACL of access control entries. The difference is in what an entry can name. A file's entry grants read, write or full control on the file. A directory object's entry can grant a right on the whole object, on one attribute (write `member`), or a named operation called an **extended right**, which the schema lists in `CN=Extended-Rights` under the configuration partition. Reset Password is one: it lets the holder set a new password without knowing the old one. Its neighbor Change Password needs the old password, which is why the sweep below sets it aside.

`Get-Acl` on the `AD:` drive returns each entry's rights as names from .NET's `ActiveDirectoryRights`. Six of them hand over control of the object they sit on:

- **GenericAll**: every right, including the four below.
- **WriteDacl**: rewrite the access list, so grant yourself anything.
- **WriteOwner**: make yourself the owner, and by default an owner may rewrite the access list.
- **GenericWrite**: write every attribute (on a group that includes `member`).
- **WriteProperty** on `member`: add any account to the group, yourself included.
- **ExtendedRight** Reset Password: set a user's password and then sign in as that user.

An entry can also be inherited. An **inheritable entry** on a container (an OU, or the domain itself) is copied to the objects below it, and those copies show `IsInherited` True. Where it lives and where it takes effect are two different objects, which matters for the fix.

![Six rights that hand over a directory object: GenericAll, WriteDacl, WriteOwner, GenericWrite, WriteProperty on member and the Reset Password extended right. An inheritable entry lives on the OU but takes effect on the copies below it, so the fix goes where it lives.](assets/c-11-six-rights.svg)

### Worked example: three entries a help desk should never hold

The first block builds the scene: a Tier 0 account `t0-admin` in Domain Admins, a `HelpDesk` group with one ordinary user, `hd-ana`, and three misconfigurations granted with `dsacls`. A is Reset Password on `t0-admin`. B is a write to `member` on Domain Admins. C sits on the Domain Controllers OU, inherited by every computer object below it, and gives HelpDesk GenericWrite. `dsacls` takes a principal, a permission code and optionally a property or extended right by its display name: `CA` is control access (an extended right), `WP` write property, `GW` generic write, and `/I:S` makes the entry inheritable by child objects only.

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force "$HOME\c11" | Out-Null; Set-Location "$HOME\c11"
# The domain's distinguished name, used below
$dom = (Get-ADDomain).DistinguishedName
# A Tier 0 admin account for the lesson (you type its password; it is never shown)
New-ADUser -Name 't0-admin' -SamAccountName 't0-admin' -UserPrincipalName 't0-admin@ad.lab.test' -AccountPassword (Read-Host -AsSecureString 'Password for t0-admin') -Enabled $true -Path "CN=Users,$dom"
# Make it a domain admin
Add-ADGroupMember -Identity 'Domain Admins' -Members 't0-admin'
# The help desk group, in the Lab OU
New-ADGroup -Name 'HelpDesk' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$dom"
# One help desk user (an ordinary domain user; you type its password)
New-ADUser -Name 'hd-ana' -SamAccountName 'hd-ana' -UserPrincipalName 'hd-ana@ad.lab.test' -AccountPassword (Read-Host -AsSecureString 'Password for hd-ana') -Enabled $true -Path "OU=Lab,$dom"
# Put hd-ana in HelpDesk
Add-ADGroupMember -Identity 'HelpDesk' -Members 'hd-ana'
# Misconfiguration A: HelpDesk may reset t0-admin's password (the Reset Password extended right, CA = control access)
dsacls "CN=t0-admin,CN=Users,$dom" /G 'NSLAB\HelpDesk:CA;Reset Password' | Select-Object -Last 1
# Misconfiguration B: HelpDesk may write the member attribute of Domain Admins (WP = write property)
dsacls "CN=Domain Admins,CN=Users,$dom" /G 'NSLAB\HelpDesk:WP;member' | Select-Object -Last 1
# Misconfiguration C: on the Domain Controllers OU, an entry inherited by every computer object below it (/I:S) giving HelpDesk GenericWrite (GW)
dsacls "OU=Domain Controllers,$dom" /I:S /G 'NSLAB\HelpDesk:GW;;computer' | Select-Object -Last 1
# Show the two new accounts and the group's members
Get-ADUser -Filter "SamAccountName -like 't0-admin' -or SamAccountName -like 'hd-ana'" | Format-Table SamAccountName, DistinguishedName -AutoSize
# Show who is in HelpDesk and in Domain Admins
foreach ($g in 'HelpDesk', 'Domain Admins') { "$($g): $((Get-ADGroupMember $g).SamAccountName -join ', ')" }
```

```text
The command completed successfully
The command completed successfully
The command completed successfully

SamAccountName DistinguishedName
-------------- -----------------
hd-ana         CN=hd-ana,OU=Lab,DC=ad,DC=lab,DC=test
t0-admin       CN=t0-admin,CN=Users,DC=ad,DC=lab,DC=test

HelpDesk: hd-ana
Domain Admins: Administrator, t0-admin
```

Three "completed successfully" lines, one per grant. The membership report at the end is what most audits stop at: HelpDesk holds one user, Domain Admins holds two, and nothing says the help desk is one step from the second list.

### Worked example: the first sweep

`aclsweep.ps1` reads the access list of every Tier 0 object: Domain Admins, Enterprise Admins, Schema Admins, Administrators, every account in Domain Admins (nested groups included), every domain controller's computer object, and AdminSDHolder (the section "Inheritance, AdminSDHolder and defaults the first sweep missed" explains that one). It keeps Allow entries with any of the takeover rights, drops entries held by Tier 0 principals themselves (SYSTEM, SELF, the admin groups, the domain controllers, Key Admins), and names each GUID from the schema and the extended rights, so `bf9679c0-...` prints as `member`. By default it skips inherited entries, which is how many audits start: inherited entries are numerous and look like background.

The block shows AdminSDHolder first with nothing set aside, then the sweep.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c11"
# Write aclsweep.ps1: list every Allow entry that gives a non-Tier 0 principal control over a Tier 0 object
Set-Content -Encoding ASCII aclsweep.ps1 @'
param([switch]$Inherited, [switch]$All)
$dom = (Get-ADDomain).DistinguishedName
$t0 = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators' | ForEach-Object { (Get-ADGroup $_).DistinguishedName })
$t0 += Get-ADGroupMember 'Domain Admins' -Recursive | ForEach-Object { $_.distinguishedName }
$t0 += Get-ADDomainController -Filter * | ForEach-Object { $_.ComputerObjectDN }
$t0 += "CN=AdminSDHolder,CN=System,$dom"
$t0 = $t0 | Sort-Object -Unique
$root = Get-ADRootDSE; $names = @{}
Get-ADObject -SearchBase "CN=Extended-Rights,$($root.configurationNamingContext)" -LDAPFilter '(rightsGuid=*)' -Properties rightsGuid, displayName | ForEach-Object { $names[[guid]$_.rightsGuid] = $_.displayName }
Get-ADObject -SearchBase $root.schemaNamingContext -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName, schemaIDGUID | ForEach-Object { $names[[guid]$_.schemaIDGUID] = $_.lDAPDisplayName }
$tier0 = 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\SELF', 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS', 'BUILTIN\Administrators', 'NSLAB\Domain Admins', 'NSLAB\Enterprise Admins', 'NSLAB\Schema Admins', 'NSLAB\Key Admins', 'NSLAB\Enterprise Key Admins'
$reviewed = 'BUILTIN\Terminal Server License Servers|terminalServer', 'BUILTIN\Terminal Server License Servers|Terminal Server License Server', 'NSLAB\Cert Publishers|userCertificate'
$risky = 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty|ExtendedRight|Self'
foreach ($dn in $t0) {
  foreach ($a in (Get-Acl "AD:$dn").Access) {
    if ($a.AccessControlType -ne 'Allow' -or "$($a.PropagationFlags)" -match 'InheritOnly') { continue }
    if ($a.IsInherited -and -not $Inherited) { continue }
    if ("$($a.ActiveDirectoryRights)" -notmatch $risky -or $tier0 -contains "$($a.IdentityReference)") { continue }
    $on = if ($a.ObjectType -eq [guid]::Empty) { '(all)' } else { $names[$a.ObjectType] }
    if ($on -eq 'Change Password' -or (-not $All -and $reviewed -contains "$($a.IdentityReference)|$on")) { continue }
    $from = ''
    if ($a.IsInherited) { $p = $dn; while ($p -ne $dom -and $p -match '^.+?(?<!\\),(.+)$') { $p = $Matches[1]; if ((Get-Acl "AD:$p").Access | Where-Object { -not $_.IsInherited -and "$($_.IdentityReference)" -eq "$($a.IdentityReference)" -and $_.ActiveDirectoryRights -eq $a.ActiveDirectoryRights -and "$($_.InheritanceType)" -ne 'None' }) { $from = ($p -split ',')[0]; break } } }
    [pscustomobject]@{ Object = ($dn -split ',')[0]; Trustee = "$($a.IdentityReference)"; Rights = "$($a.ActiveDirectoryRights)"; On = $on; Inherited = $a.IsInherited; From = $from }
  }
}
'@
# First, everything the sweep's test flags on AdminSDHolder, the template for protected objects (-All: nothing set aside)
.\aclsweep.ps1 -All | Where-Object Object -eq 'CN=AdminSDHolder' | Format-Table -AutoSize | Out-String -Width 220
# Run the first sweep: explicit entries only (the way many audits start, to cut out the inherited noise), the three template entries above set aside
.\aclsweep.ps1 | Format-Table -AutoSize | Out-String -Width 220
```

```text
Object           Trustee                                 Rights                      On                             Inherited From
------           -------                                 ------                      --                             --------- ----
CN=AdminSDHolder BUILTIN\Terminal Server License Servers ReadProperty, WriteProperty terminalServer                     False
CN=AdminSDHolder BUILTIN\Terminal Server License Servers ReadProperty, WriteProperty Terminal Server License Server     False
CN=AdminSDHolder NSLAB\Cert Publishers                   ReadProperty, WriteProperty userCertificate                    False

Object           Trustee                   Rights        On             Inherited From
------           -------                   ------        --             --------- ----
CN=Domain Admins NSLAB\HelpDesk            WriteProperty member             False
CN=t0-admin      BUILTIN\Account Operators GenericAll    (all)              False
CN=t0-admin      NSLAB\HelpDesk            ExtendedRight Reset Password     False
```

Read the first table before the second. AdminSDHolder carries three write entries that no one in this lab made: Terminal Server License Servers on two Remote Desktop licensing properties, and Cert Publishers on `userCertificate`. They come with Windows, and the section on AdminSDHolder shows they're copied to every protected object, so the sweep sets exactly these three aside as reviewed. A reviewed list is only as good as the review behind it; this one says "known and accepted", not "proven harmless".

The sweep then found 3 entries. Two are the planted A and B. The third wasn't planted: **Account Operators** holds GenericAll on `t0-admin`. The second sweep finds where it comes from. Plant C isn't in the list at all.

### Worked example: the help desk's own view

An attacker who has `hd-ana`'s password needs no admin rights and no tools to see this. The next block runs on the workstation as `hd-ana`. It uses ADSI, which is built into Windows, and asks the domain controller for `allowedAttributesEffective` on three Tier 0 objects. That's a constructed attribute: the domain controller computes it for whoever asks, listing the attributes that caller's write-property rights cover. Then it reads each object's access list, which ordinary users can read.

**Windows PowerShell**

```powershell
# On the workstation, signed in as hd-ana (an ordinary domain user, no admin rights, no RSAT): who am I and which groups
whoami; (whoami /groups /fo csv | ConvertFrom-Csv | Where-Object 'Group Name' -like 'NSLAB\*').'Group Name' -join ', '
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# Three Tier 0 objects: a domain admin, the Domain Admins group, the domain controller's computer object
$t0 = "CN=t0-admin,CN=Users,$dom", "CN=Domain Admins,CN=Users,$dom", "CN=DC01,OU=Domain Controllers,$dom"
# For each, ask the domain controller which attributes this user may write (allowedAttributesEffective, computed per caller)
foreach ($dn in $t0) {
  # A base search on the object that asks for the constructed attribute
  $s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # The attributes the domain controller says this caller may write
  $w = @($s.FindOne().Properties['allowedattributeseffective'])
  # Object, how many, and the first five alphabetically
  '{0}: {1} writable attributes {2}' -f ($dn -split ',')[0], $w.Count, (($w | Sort-Object | Select-Object -First 5) -join ' ')
}
# Read each object's access list the same way and keep the entries naming the help desk
foreach ($dn in $t0) { ([adsi]"LDAP://$dn").ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.NTAccount]) | Where-Object IdentityReference -eq 'NSLAB\HelpDesk' | ForEach-Object { '{0}: {1} {2} inherited={3}' -f ($dn -split ',')[0], $_.ActiveDirectoryRights, $_.ObjectType, $_.IsInherited } }
```

```text
nslab\hd-ana
NSLAB\HelpDesk
CN=t0-admin: 0 writable attributes
CN=Domain Admins: 1 writable attributes member
CN=DC01: 363 writable attributes accountExpires accountNameHistory aCSPolicyName adminCount adminDescription
CN=t0-admin: ExtendedRight 00299570-246d-11d0-a768-00aa006e0529 inherited=False
CN=Domain Admins: WriteProperty bf9679c0-0de6-11d0-a285-00aa003049e2 inherited=False
CN=DC01: GenericWrite 00000000-0000-0000-0000-000000000000 inherited=True
```

Three findings. Domain Admins: one writable attribute, `member`, which is B. `DC01`: 363 writable attributes, which is C, inherited (the last line says so). `t0-admin`: none, although A is there. Reset Password is an extended right, not a property write, so `allowedAttributesEffective` can't show it; the access list does. Both views are needed, and an ordinary user can run both.

### Worked example: removing A and B

`dsacls /R` removes every entry a principal holds on one object. The block removes HelpDesk from `t0-admin` and from Domain Admins, then runs the first sweep again.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c11"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# Fix A: remove every entry for HelpDesk from t0-admin (/R removes all of a principal's entries on that object)
dsacls "CN=t0-admin,CN=Users,$dom" /R 'NSLAB\HelpDesk' | Select-Object -Last 1
# Fix B: the same on Domain Admins
dsacls "CN=Domain Admins,CN=Users,$dom" /R 'NSLAB\HelpDesk' | Select-Object -Last 1
# Run the first sweep again: explicit entries only
.\aclsweep.ps1 | Format-Table -AutoSize | Out-String -Width 220
```

```text
The command completed successfully
The command completed successfully

Object      Trustee                   Rights     On    Inherited From
------      -------                   ------     --    --------- ----
CN=t0-admin BUILTIN\Account Operators GenericAll (all)     False
```

By the first sweep's measure the job is done: no HelpDesk entries, and only the Account Operators entry left for the second sweep. Now ask the help desk.

**Windows PowerShell**

```powershell
# On the workstation as hd-ana again, after fixes A and B: the same two checks
whoami; (whoami /groups /fo csv | ConvertFrom-Csv | Where-Object 'Group Name' -like 'NSLAB\*').'Group Name' -join ', '
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# Three Tier 0 objects: a domain admin, the Domain Admins group, the domain controller's computer object
$t0 = "CN=t0-admin,CN=Users,$dom", "CN=Domain Admins,CN=Users,$dom", "CN=DC01,OU=Domain Controllers,$dom"
# For each, ask the domain controller which attributes this user may write (allowedAttributesEffective, computed per caller)
foreach ($dn in $t0) {
  # A base search on the object that asks for the constructed attribute
  $s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # The attributes the domain controller says this caller may write
  $w = @($s.FindOne().Properties['allowedattributeseffective'])
  # Object, how many, and the first five alphabetically
  '{0}: {1} writable attributes {2}' -f ($dn -split ',')[0], $w.Count, (($w | Sort-Object | Select-Object -First 5) -join ' ')
}
# Read each object's access list the same way and keep the entries naming the help desk
foreach ($dn in $t0) { ([adsi]"LDAP://$dn").ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.NTAccount]) | Where-Object IdentityReference -eq 'NSLAB\HelpDesk' | ForEach-Object { '{0}: {1} {2} inherited={3}' -f ($dn -split ',')[0], $_.ActiveDirectoryRights, $_.ObjectType, $_.IsInherited } }
```

```text
nslab\hd-ana
NSLAB\HelpDesk
CN=t0-admin: 0 writable attributes
CN=Domain Admins: 0 writable attributes
CN=DC01: 363 writable attributes accountExpires accountNameHistory aCSPolicyName adminCount adminDescription
CN=DC01: GenericWrite 00000000-0000-0000-0000-000000000000 inherited=True
```

Domain Admins is closed. `DC01` still offers 363 writable attributes to the help desk, through an entry the first sweep never looked at.

### Check your understanding

1. A colleague is puzzled that `allowedAttributesEffective` showed no writable attribute on `t0-admin` while plant A was in place. Explain why.
2. The first sweep reported everything clean after fixes A and B. What setting in `aclsweep.ps1` made it miss plant C?
3. Why does a write to `member` on Domain Admins count as a path to Tier 0, when HelpDesk isn't in Domain Admins?

## Inheritance, AdminSDHolder and defaults the first sweep missed

### The problem

The first sweep's report and the help desk's own view disagree, and the help desk is right. A sweep that skips inherited entries, trusts whatever an admin account's list says today, and treats every entry Windows wrote as background will miss things. This part looks in three places the first sweep didn't: entries inherited from a container, the template Windows copies onto protected objects, and entries a new object gets from the schema.

### Inheritance, AdminSDHolder and SDProp

An inherited entry has to be fixed where it lives. Removing the copy on `DC01` would do nothing lasting, because the copy comes back from the Domain Controllers OU. The sweep's `From` column walks up the object's distinguished name to the first container holding a matching inheritable entry.

The privileged accounts and groups work differently. Microsoft's Appendix C lists them as **protected accounts and groups**: Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, krbtgt and others. Each domain has an object `CN=AdminSDHolder,CN=System`, whose access list is the template for all of them. A process called **SDProp** runs on the domain controller holding the PDC emulator role, every 60 minutes by default. It compares each protected object, and each account in a protected group, with **AdminSDHolder**, and puts back the template's permissions where they differ. Inheritance is turned off on protected objects, so entries on their containers don't reach them. Microsoft's page gives a way to run SDProp at once: write `RunProtectAdminGroupsTask` with the value 1 to the rootDSE of the PDC emulator.

Two consequences for a defender. A bad entry planted directly on a domain admin is temporary; it lasts until SDProp's next run. A bad entry on AdminSDHolder is the opposite: SDProp copies it onto every protected object on every run. That's why AdminSDHolder is in the sweep's list, and why its own access list matters more than any one admin account's.

### Worked example: the second sweep

The same script with `-Inherited` keeps inherited entries and says where each comes from. The block also counts Account Operators' members and reads where its entry on `t0-admin` came from: `defaultSecurityDescriptor`, the SDDL string the schema holds for each class. Microsoft's page on default security descriptors says entries from it are treated as if they were given when the object was created, which is why the sweep saw this one as explicit, not inherited.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c11"
# The second sweep: the same objects, now with inherited entries, each traced to the container it comes from (From)
.\aclsweep.ps1 -Inherited | Format-Table -AutoSize | Out-String -Width 220
# Account Operators showed up on Tier 0 objects: who is in it?
"Account Operators members: $(@(Get-ADGroupMember 'Account Operators').Count)"
# Where its entry comes from: the default security descriptor the schema gives every new computer and user object (SDDL)
$sch = (Get-ADRootDSE).schemaNamingContext
# Keep the parts naming Account Operators (SID S-1-5-32-548, AO in SDDL)
foreach ($c in 'computer', 'user', 'group') { $d = (Get-ADObject -SearchBase $sch -LDAPFilter "(lDAPDisplayName=$c)" -Properties defaultSecurityDescriptor).defaultSecurityDescriptor; "$($c): " + (([regex]::Matches($d, '\([^)]*;AO\)')).Value -join ' ') }
```

```text
Object      Trustee                   Rights       On    Inherited From
------      -------                   ------       --    --------- ----
CN=DC01     NSLAB\HelpDesk            GenericWrite (all)      True OU=Domain Controllers
CN=t0-admin BUILTIN\Account Operators GenericAll   (all)     False

Account Operators members: 0
computer: (A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)
user: (A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)
group: (A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)
```

Plant C is found, and the `From` column names its home: `OU=Domain Controllers`. The Account Operators entry is explained too. All three classes (computer, user, group) give Account Operators `RPWPCRCCDCLCLORCWOWDSDDTSW`. [MS-ADTS] section 5.1.3.2 defines GenericAll as exactly those thirteen rights, including `WD` (rewrite the access list) and `WO` (take ownership). So every new user, group and computer starts with Account Operators in full control. [LAPS and administrative tiers](C-10_laps-and-administrative-tiers.md) (Lesson C.10) found the same entry on a computer object; this is where it comes from.

That entry isn't removed here. Changing a schema default changes every object created afterward, and Account Operators is itself a protected group. The control is its membership: 0 in this lab. Keep it empty, treat any member as Tier 0, and check it in every sweep.

### Worked example: fixing C where it lives

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c11"
# The domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# Fix C where it lives: remove HelpDesk's entries from the Domain Controllers OU (the computer objects lose the inherited copy)
dsacls "OU=Domain Controllers,$dom" /R 'NSLAB\HelpDesk' | Select-Object -Last 1
# Run the second sweep again
.\aclsweep.ps1 -Inherited | Format-Table -AutoSize | Out-String -Width 220
```

```text
The command completed successfully

Object      Trustee                   Rights     On    Inherited From
------      -------                   ------     --    --------- ----
CN=t0-admin BUILTIN\Account Operators GenericAll (all)     False
```

The inherited copy on `DC01` is gone with the entry on the OU. Then the help desk's view, which is the proof that counts:

**Windows PowerShell**

```powershell
# On the workstation as hd-ana, after fix C: the same two checks
whoami; (whoami /groups /fo csv | ConvertFrom-Csv | Where-Object 'Group Name' -like 'NSLAB\*').'Group Name' -join ', '
# The domain's distinguished name, read from the directory through ADSI (built into Windows)
$dom = ([adsi]'LDAP://RootDSE').defaultNamingContext
# Three Tier 0 objects: a domain admin, the Domain Admins group, the domain controller's computer object
$t0 = "CN=t0-admin,CN=Users,$dom", "CN=Domain Admins,CN=Users,$dom", "CN=DC01,OU=Domain Controllers,$dom"
# For each, ask the domain controller which attributes this user may write (allowedAttributesEffective, computed per caller)
foreach ($dn in $t0) {
  # A base search on the object that asks for the constructed attribute
  $s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn", '(objectClass=*)', @('allowedAttributesEffective'), 'Base')
  # The attributes the domain controller says this caller may write
  $w = @($s.FindOne().Properties['allowedattributeseffective'])
  # Object, how many, and the first five alphabetically
  '{0}: {1} writable attributes {2}' -f ($dn -split ',')[0], $w.Count, (($w | Sort-Object | Select-Object -First 5) -join ' ')
}
# Read each object's access list the same way and keep the entries naming the help desk
foreach ($dn in $t0) { ([adsi]"LDAP://$dn").ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.NTAccount]) | Where-Object IdentityReference -eq 'NSLAB\HelpDesk' | ForEach-Object { '{0}: {1} {2} inherited={3}' -f ($dn -split ',')[0], $_.ActiveDirectoryRights, $_.ObjectType, $_.IsInherited } }
```

```text
nslab\hd-ana
NSLAB\HelpDesk
CN=t0-admin: 0 writable attributes
CN=Domain Admins: 0 writable attributes
CN=DC01: 0 writable attributes
```

Zero writable attributes on all three objects, and no entry naming HelpDesk. The paths from the help desk to Tier 0 through these objects are gone.

### Worked example: SDProp and the template

The last block puts plant A back on `t0-admin` and watches what SDProp does with it. It prints `t0-admin`'s `adminCount` (an attribute SDProp sets, as the run shows), whether its access list still inherits, how many entries it has, and how many name HelpDesk or Account Operators. Then it asks for an SDProp run, waits 30 seconds, and prints the same line. After that it reads AdminSDHolder with nothing set aside, and lists every object marked `adminCount` 1.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c11"
# The domain's distinguished name and t0-admin's
$dom = (Get-ADDomain).DistinguishedName; $u = "CN=t0-admin,CN=Users,$dom"
# Put misconfiguration A back, the way a careless delegation would
dsacls $u /G 'NSLAB\HelpDesk:CA;Reset Password' | Select-Object -Last 1
# Show t0-admin's adminCount, whether its access list still inherits, and how many entries name HelpDesk or Account Operators
function state { $o = Get-ADUser t0-admin -Properties adminCount, nTSecurityDescriptor; $acc = (Get-Acl "AD:$u").Access; "adminCount=$($o.adminCount) inheritance-off=$($o.nTSecurityDescriptor.AreAccessRulesProtected) entries=$($acc.Count) HelpDesk=$(@($acc | Where-Object IdentityReference -eq 'NSLAB\HelpDesk').Count) AccountOperators=$(@($acc | Where-Object IdentityReference -eq 'BUILTIN\Account Operators').Count)" }
# Before SDProp
state
# Ask this domain controller (the PDC emulator) to run SDProp now instead of within the hour: the rootDSE attribute RunProtectAdminGroupsTask
$r = [adsi]'LDAP://localhost/RootDSE'; $r.Put('RunProtectAdminGroupsTask', 1); $r.SetInfo()
# Give it time to finish
Start-Sleep 30
# After SDProp
state
# The template SDProp copied: the sweep's test on AdminSDHolder alone, nothing set aside (no plant was made there; this is the place to watch)
.\aclsweep.ps1 -All | Where-Object Object -eq 'CN=AdminSDHolder' | Format-Table -AutoSize | Out-String -Width 220
# Every object in the domain marked adminCount 1, users and groups
Get-ADObject -LDAPFilter '(adminCount=1)' | Sort-Object ObjectClass, Name | ForEach-Object { "$($_.ObjectClass) $($_.Name)" }
# The users among them, with the groups each is in now
Get-ADUser -LDAPFilter '(adminCount=1)' -Properties memberOf | ForEach-Object { "$($_.SamAccountName): $(($_.memberOf | ForEach-Object { ($_ -split ',')[0] }) -join ', ')" }
```

```text
The command completed successfully
adminCount= inheritance-off=False entries=51 HelpDesk=1 AccountOperators=1
adminCount=1 inheritance-off=True entries=23 HelpDesk=0 AccountOperators=0

Object           Trustee                                 Rights                      On                             Inherited From
------           -------                                 ------                      --                             --------- ----
CN=AdminSDHolder BUILTIN\Terminal Server License Servers ReadProperty, WriteProperty terminalServer                     False
CN=AdminSDHolder BUILTIN\Terminal Server License Servers ReadProperty, WriteProperty Terminal Server License Server     False
CN=AdminSDHolder NSLAB\Cert Publishers                   ReadProperty, WriteProperty userCertificate                    False

group Account Operators
group Administrators
group Backup Operators
group Domain Admins
group Domain Controllers
group Enterprise Admins
group Enterprise Key Admins
group Key Admins
group Print Operators
group Read-only Domain Controllers
group Replicator
group Schema Admins
group Server Operators
user Administrator
user krbtgt
user labadmin
user t0-admin
Administrator: CN=Group Policy Creator Owners, CN=Domain Admins, CN=Enterprise Admins, CN=Schema Admins, CN=Administrators
labadmin: CN=Users, CN=Administrators
krbtgt: CN=Denied RODC Password Replication Group
t0-admin: CN=Domain Admins
```

Before SDProp, `t0-admin` had been a domain admin since the first block, but nothing had protected it yet: no `adminCount`, inheritance on, 51 entries, HelpDesk's Reset Password back, and Account Operators' GenericAll from the schema default. After SDProp: `adminCount` 1, inheritance off, 23 entries, both gone. SDProp replaced the whole list with AdminSDHolder's.

That tells you two things. A new domain admin keeps the schema's default list, Account Operators included, until SDProp first runs, up to an hour by default. And SDProp removed plant A, but only because AdminSDHolder doesn't hold it. AdminSDHolder still has only the three reviewed entries, so the template is clean.

The `adminCount` list holds the protected groups and four users. `labadmin` isn't in Domain Admins, but it is in Administrators, which is protected, so its mark is current. Any user in that list that's no longer in a protected group is worth a look: SDProp turned its inheritance off, and nothing in this run turned it back on.

### What a defender watches for

Two things, and both need setup. First, run the sweep on a schedule and compare it with the last reviewed result: a new entry on a Tier 0 object or on AdminSDHolder, a new member of Account Operators, or a new `adminCount` 1 object is a finding until someone explains it. Second, record changes as they happen. Event 5136 ("A directory service object was modified") is written on domain controllers under Audit Directory Service Changes, which is not configured by default, and only for objects whose SACL audits writes to the changed attribute. With both in place, a change to the `nTSecurityDescriptor` of AdminSDHolder, a Tier 0 group or the Domain Controllers OU becomes an event a person can be alerted on.

### Check your understanding

4. Why did removing HelpDesk's entry from the Domain Controllers OU also remove it from `DC01`, and why wouldn't removing it from `DC01` have been enough?
5. Plant A disappeared when SDProp ran. Why is that no reason to stop checking protected accounts?
6. Where does Account Operators' full control over new users, groups and computers come from, and why did this lesson leave it in place?

## Common mistakes

**Reading the container's list and not the objects'.** Plant C lived on an OU and acted on a computer object. Plant A and the Account Operators entry lived on an account. Read every Tier 0 object's own list, and follow inherited entries up to their source.

**Skipping inherited entries to cut the noise.** That's exactly how the first sweep missed C. Filter by trustee and right instead, and keep any set-aside list short and written down.

**Fixing a copy instead of the source.** An inherited entry removed from one object comes back from its container. Remove it where `From` points.

**Trusting SDProp to clean up.** It removed plant A, but a new domain admin keeps the schema default list until the first run, and SDProp copies whatever AdminSDHolder holds, good or bad. Sweep AdminSDHolder itself.

**Checking only what an account can write.** `allowedAttributesEffective` showed nothing on `t0-admin` while the help desk could reset its password. Extended rights only show in the access list.

## Try it

This exercise takes about 35 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/aclpaths`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: What does each entry let its holder do?**

Purpose: turn a sweep's raw entries into findings a person can act on.

Do: write the rows and the script below, then run it. The `run` rows are the entries this run's two sweeps reported; four made-up rows follow. The script says what each entry hands over and where the fix belongs.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/aclpaths && cd ~/mClab/aclpaths
# Write aces.csv: the entries the run's two sweeps reported (rows labeled run), plus made-up rows labeled sample
cat > aces.csv <<'CSV'
source,object,trustee,rights,on,inherited,from
run,CN=Domain Admins,NSLAB\HelpDesk,WriteProperty,member,False,
run,CN=t0-admin,BUILTIN\Account Operators,GenericAll,(all),False,
run,CN=t0-admin,NSLAB\HelpDesk,ExtendedRight,Reset Password,False,
run,CN=DC01,NSLAB\HelpDesk,GenericWrite,(all),True,OU=Domain Controllers
sample,CN=Enterprise Admins,NSLAB\GG-Analysts,WriteOwner,(all),False,
sample,CN=Domain Admins,NSLAB\Domain Users,Self,member,False,
sample,CN=DC02,NSLAB\Server-Builders,GenericAll,(all),True,OU=Domain Controllers
sample,CN=DC01,NSLAB\Web-Admins,WriteProperty,description,False,
CSV
# Write acecheck.py: for each entry, what it lets the trustee do to the Tier 0 object, and where the fix belongs
cat > acecheck.py <<'PY'
#!/usr/bin/env python3
"""Read aces.csv (entries a sweep found on Tier 0 objects); say what each lets its trustee do and where to fix it."""
import csv
WHAT = {"GenericAll": "has full control of", "WriteDacl": "can rewrite the access list of",
        "WriteOwner": "can take ownership of", "GenericWrite": "can write any attribute of",
        "WriteProperty member": "can add any account to", "Self member": "can add itself to",
        "ExtendedRight Reset Password": "can reset the password of"}
for r in csv.DictReader(open("aces.csv")):
    key = r["rights"] if r["on"] == "(all)" else r["rights"] + " " + r["on"]
    what = WHAT.get(key)
    if what is None:
        verdict = "not in this script's list (" + key + "): read it by hand"
    elif r["trustee"] == "BUILTIN\\Account Operators":
        verdict = "%s %s: schema default, keep Account Operators empty" % (what, r["object"])
    else:
        fix = r["from"] if r["inherited"] == "True" else r["object"]
        verdict = "PATH: %s %s; fix on %s" % (what, r["object"], fix)
    print("%-7s %-26s %s" % (r["source"], r["trustee"], verdict))
PY
# Run it
python3 acecheck.py
```

Expected result:

```text
run     NSLAB\HelpDesk             PATH: can add any account to CN=Domain Admins; fix on CN=Domain Admins
run     BUILTIN\Account Operators  has full control of CN=t0-admin: schema default, keep Account Operators empty
run     NSLAB\HelpDesk             PATH: can reset the password of CN=t0-admin; fix on CN=t0-admin
run     NSLAB\HelpDesk             PATH: can write any attribute of CN=DC01; fix on OU=Domain Controllers
sample  NSLAB\GG-Analysts          PATH: can take ownership of CN=Enterprise Admins; fix on CN=Enterprise Admins
sample  NSLAB\Domain Users         PATH: can add itself to CN=Domain Admins; fix on CN=Domain Admins
sample  NSLAB\Server-Builders      PATH: has full control of CN=DC02; fix on OU=Domain Controllers
sample  NSLAB\Web-Admins           not in this script's list (WriteProperty description): read it by hand
```

Success check: every run row matches what the lesson found, and the inherited one points to the OU, not the computer.

What to try next: add a row for an entry you'd expect on a delegated OU, for example `NSLAB\HelpDesk,ExtendedRight,Reset Password` on a staff user, and decide whether it belongs in a Tier 0 sweep at all.

**Part 2: Paths before and after each fix**

Purpose: see the run's three fixes as edges removed from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)'s graph.

Do: write and run the script below. Its graph holds the two memberships and the three planted entries. Breadth-first search runs from `hd-ana` to each Tier 0 target as found, after A and B, and after C.

**Linux**

```bash
# Work in the exercise folder
cd ~/mClab/aclpaths
# Write paths.py: the run's accounts and entries as an attack graph (Lesson 11.7's model), searched before and after each fix
cat > paths.py <<'PY'
#!/usr/bin/env python3
"""Edges A -[type]-> B from the run: group memberships and the three planted entries. Breadth-first search from
hd-ana to each Tier 0 target, as found, after fixes A and B, and after fix C."""
from collections import deque
A = ("HelpDesk", "ForceChangePassword", "t0-admin")
B = ("HelpDesk", "AddMember", "Domain Admins")
C = ("HelpDesk", "GenericWrite", "DC01")
EDGES = [("hd-ana", "MemberOf", "HelpDesk"), ("t0-admin", "MemberOf", "Domain Admins"), A, B, C]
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
    for target in ("Domain Admins", "DC01"):
        p = shortest("hd-ana", target, edges)
        print("  to %-13s %s" % (target + ":", " ".join(p) if p else "no path"))
show("as found", EDGES)
after_ab = [e for e in EDGES if e not in (A, B)]
show("after fixes A and B (the explicit entries)", after_ab)
show("after fix C (at the OU)", [e for e in after_ab if e != C])
PY
# Run it
python3 paths.py
```

Expected result:

```text
as found
  to Domain Admins: hd-ana -MemberOf-> HelpDesk -AddMember-> Domain Admins
  to DC01:         hd-ana -MemberOf-> HelpDesk -GenericWrite-> DC01
after fixes A and B (the explicit entries)
  to Domain Admins: no path
  to DC01:         hd-ana -MemberOf-> HelpDesk -GenericWrite-> DC01
after fix C (at the OU)
  to Domain Admins: no path
  to DC01:         no path
```

Success check: the three steps match the lab. After A and B, Domain Admins has no path but `DC01` still has one, which is what the help desk's view showed before fix C.

What to try next: add the Account Operators edge (`("Account Operators", "GenericAll", "t0-admin")`) and a member for it, and see the path appear. That's why its membership is the control.

**Part 3: Run it on your domain**

Purpose: see the same results on your own lab (optional).

Do: from powered-off snapshots of the domain controller and the workstation, run the worked examples in order, the workstation blocks signed in as `hd-ana`. Restore both snapshots when you finish.

Success check: the shape matches the run: A and B in the first sweep, C only in the second with `From` the Domain Controllers OU, the help desk's writable attributes going to 0, and SDProp setting `adminCount` and removing A. Counts will differ.

## Summary

- Three planted entries gave a help desk group a path to Tier 0: Reset Password on a domain admin, a write to Domain Admins' `member`, and GenericWrite inherited by the domain controller's computer object from its OU.
- The first sweep, explicit entries only, found A and B and also Account Operators in full control of the new domain admin. It missed C.
- An ordinary user could read the same access lists, and the domain controller told it which attributes it could write: 363 on `DC01` until C was fixed. Extended rights don't show in that list.
- The second sweep found C and traced it to the Domain Controllers OU, where it was fixed. Account Operators' entry comes from the schema's default security descriptor for users, groups and computers; its membership (0) is the control.
- SDProp, run on demand, replaced the new domain admin's list with AdminSDHolder's (51 entries to 23), removing a re-planted A. AdminSDHolder held only the three reviewed entries.

### Key terms

- **Extended right:** A named operation, such as Reset Password, that an access control entry can grant on a directory object; listed in `CN=Extended-Rights` in the configuration partition.
- **Inheritable entry:** An access control entry on a container that is copied to the objects below it, where it shows as inherited.
- **Protected accounts and groups:** The privileged accounts and groups whose permissions SDProp keeps equal to AdminSDHolder's, with inheritance turned off.
- **AdminSDHolder:** The object `CN=AdminSDHolder,CN=System` in each domain whose access list is the template for the protected accounts and groups.
- **SDProp:** The process on the PDC emulator that, every 60 minutes by default, sets each protected object's permissions back to AdminSDHolder's.

## Check your answers

1. **Because it only lists attributes the caller may write, and Reset Password isn't an attribute write.** It's an extended right, checked when the password is set. The access list showed it.
2. **Its default of skipping inherited entries.** Plant C reached `DC01` as an inherited copy from the Domain Controllers OU, so only the `-Inherited` run reported it.
3. **Because writing `member` lets HelpDesk add its own members, or itself, to Domain Admins.** Membership is decided by that attribute, so the right to write it is as good as membership.
4. **Because the entry on `DC01` was a copy of the OU's inheritable entry.** Removing the source removes the copies. Removing the copy alone leaves the source, which applies it again and also reaches any domain controller added to the OU later.
5. **Because SDProp only runs every 60 minutes by default and only restores what AdminSDHolder holds.** A new domain admin kept the schema default, Account Operators included, until the first run; and an entry on AdminSDHolder itself would be copied, not removed.
6. **From the schema's `defaultSecurityDescriptor` for the user, group and computer classes**, which gives Account Operators every right on each new object. Changing it affects every object created afterward and the group is itself protected, so the lesson controls who can use it instead: Account Operators stays empty and any member is treated as Tier 0.

**Try it answers.**

1. Part 1: the run rows are three paths (A, B and C, with C's fix on `OU=Domain Controllers`) and the Account Operators default. In the samples, `GG-Analysts` taking ownership of Enterprise Admins is a path; `Domain Users` adding itself to Domain Admins is the worst kind, a path from every account in the domain; `Server-Builders` on a second domain controller is fixed on the OU; and a write to `description` isn't in the script's list, so a person reads it.
2. Part 2: as found, the help desk reaches Domain Admins in two hops through B and `DC01` in two through C (A is a three-hop path through `t0-admin`, so the shortest path doesn't show it). After A and B, only `DC01`; after C, nothing.
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 7, 2026. The lab run was on December 7, 2026 on the course's lab domain: DC01 (Windows Server 2025 Standard Evaluation, forest functional level 2025) and the Windows 11 VM (Windows 11 Pro, no RSAT), on the host-only network with no route out. Every block above ran from powered-off snapshots and every output is copied from that run. The extended rights' and attributes' GUIDs and the default security descriptors were read from DC01's own configuration and schema partitions.

- Microsoft Learn, [Appendix C: Protected Accounts and Groups in Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory) (read December 21, 2026): the protected accounts and groups, AdminSDHolder as their template, SDProp every 60 minutes on the PDC emulator, `RunProtectAdminGroupsTask`, inheritance turned off on protected objects.
- Microsoft Learn, [dsacls (Windows Server 2012 R2 and 2012)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/cc771151(v=ws.11)) (read December 21, 2026): `/G`, `/R`, `/I:S`, the permission codes and the permission statement syntax.
- Microsoft Learn, [ActiveDirectoryRights Enum](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights): the rights `Get-Acl` reports, among them GenericWrite, WriteDacl and WriteOwner.
- Microsoft, [MS-ADTS 5.1.3.2 Access Rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584): the generic rights GA and GW as sets of specific rights.
- Microsoft, [MS-ADTS: implicit owner rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/fb7c101d-ec8b-4fbf-bca8-7d7c2d747d0c): an owner is granted READ_CONTROL and WRITE_DAC by default.
- Microsoft Learn, [User-Force-Change-Password extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password) and [User-Change-Password extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-change-password): Reset Password and Change Password and their GUIDs; [KB 320325](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/user-must-change-password-at-next-logon-setting): a password change asks for the old password.
- Microsoft, [MS-ADTS 3.1.1.4.5.7 allowedAttributesEffective](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c16a23d1-6847-4b25-9f6b-f09fc29e8627): the attributes whose write-property right the requester holds.
- Microsoft Learn, [Default Security Descriptor](https://learn.microsoft.com/en-us/windows/win32/ad/default-security-descriptor): `defaultSecurityDescriptor` in SDDL, and its entries treated as if given at creation.
- Microsoft Learn, [Audit Directory Service Changes](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-directory-service-changes) and [5136(S): A directory service object was modified](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136): not configured by default, domain controllers only, and the SACL the object needs.

---

Previous: [LAPS and administrative tiers](C-10_laps-and-administrative-tiers.md) (Lesson C.10)

[Elective C overview](00_Module_overview.md)

Next: [Replication rights and the krbtgt key](C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12)
