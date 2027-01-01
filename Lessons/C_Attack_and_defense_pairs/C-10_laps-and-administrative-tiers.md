# Lesson C.10: LAPS and administrative tiers

Elective C: Attack and defense pairs · about 90 minutes · status: reviewed · facts checked 2026-12-07

## Why this matters

Pass-the-hash, which you met in [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7), needs two things. The attacker needs an NT hash, and the hash has to open something. [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) said where the hash usually comes from: the memory of a machine where the account had signed in, which is what [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) dumped. This lesson takes away the two conditions that make a stolen hash worth having. First, if every workstation's local administrator has the same password, one hash taken from one machine opens all of them. **Windows LAPS** (the Local Administrator Password Solution) gives every machine its own random local administrator password, stores it in Active Directory where only chosen accounts can read it, and changes it on a schedule. Second, if a domain admin ever signs in to a workstation, that workstation holds a credential that opens the whole domain. The administrative tier model from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4) says that must never happen, and Windows has user rights that enforce it.

Like [Closing name fallback and NTLM relay](C-09_closing-name-fallback-and-ntlm-relay.md) (Lesson C.9), this pair runs no attack tool. Pass-the-hash itself stays in words, as in [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3), [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) and [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7). Everything below is a measurement a defender can make: which local passwords are shared, who can read the LAPS passwords, and which logon types still let a Tier 0 account land on a workstation.

## Before you start

This lesson builds on these:

- Logon events 4624 and 4625 and their logon types, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- GPOs, OUs, links and `gpupdate`, from [Group Policy](../11_Enterprise_directories/11-02_group-policy.md) (Lesson 11.2).
- The NT hash and why NTLM accepts it in place of the password, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- The tier model, reusable credentials and the Protected Users group, from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4).
- Pass-the-hash described as an attack, and LAPS and tiering named as its controls, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab yourself you need the lab domain from Mission 11 Part 2 (the domain controller and the Windows 11 VM joined to it) and the member server from [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (`NSLAB-SRV01`, Windows Server 2025, joined to the domain). Take powered-off snapshots of all three VMs before you start; restoring them is the undo for everything here, including the schema change, which can't be undone any other way. Every command runs in a PowerShell window opened as Administrator on the machine its block names. On the domain controller and the member server, sign in as a domain administrator. On the workstation, sign in as a domain administrator for the LAPS half. The section "Keeping Tier 0 credentials off workstations" tells you when to switch to the workstation's own administrator, because the policy you build there stops domain admins from signing in to it. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies. The whole run below took about 3 minutes once the three VMs were up.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read which local administrator accounts a machine has, when their passwords were last set, and whether any Windows LAPS policy reaches it.
- Extend the schema for Windows LAPS, let computers in chosen OUs write their own passwords, and back the passwords up to Active Directory encrypted, with one GPO.
- Prove the passwords differ between machines without printing them, read who can reach the LAPS attributes, and rotate a password on demand.
- Test, logon type by logon type, whether a Tier 0 account can sign in to a workstation, and read the answer in events 4624 and 4625.
- Build the deny-logon GPO, add Protected Users, and find which logon types the first version of the policy left open.

## Unique local administrator passwords with Windows LAPS

### The problem

Northstar's workstations were built from one image. The image's local administrator password was set once, by hand, years ago. An incident responder's question after [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)'s credential dump was blunt: if that dump had been the local administrator's hash, how many other machines would it have opened? With one shared password, the answer is every machine built from the image. The security lead wants each machine's local administrator password to be different, unknown to anyone who doesn't need it, and changed regularly, without a help desk spreadsheet.

### What Windows LAPS does

Windows LAPS is built into Windows (it ships with the Windows 11 and Windows Server 2025 builds used here, as the `LAPS` PowerShell module and the `Microsoft-Windows-LAPS/Operational` event log). On each managed machine it picks a random password for one local administrator account, by default the built-in one whose security identifier (SID) ends in `-500`, sets it, and saves it on the machine's own computer object in Active Directory. When the password reaches its age limit it does it again. Microsoft's setup guide gives the steps in order, and the worked examples follow them:

1. **Extend the schema** once per forest with `Update-LapsADSchema`, which adds the LAPS attributes to computer objects.
2. **Let each computer write its own password** with `Set-LapsADComputerSelfPermission` on the OUs that hold them.
3. **Decide who may read the passwords.** Microsoft's guide says to check with `Find-LapsADExtendedRights` who already holds the LAPS rights on the OU: only SYSTEM and Domain Admins should appear, and anyone else needs a reason. `Set-LapsADReadPasswordPermission` adds a reader when one is really needed.
4. **Set the policy** with Group Policy. At least `BackupDirectory` must be set: 0 is disabled, 1 is Microsoft Entra ID, 2 is Active Directory.

The password is stored in one of two ways. With `ADPasswordEncryptionEnabled` set to 1 it goes into `msLAPS-EncryptedPassword`, encrypted so that only the account or group in `ADPasswordEncryptionPrincipal` can decrypt it, the **LAPS encryption principal**. That setting defaults to the Domain Admins group, and Microsoft notes that the permission to read the attribute does not by itself let anyone decrypt it. Encryption needs a domain functional level of 2016 or later; this lab's is 2025. Without encryption the password goes into `msLAPS-Password` in clear text, readable by anyone who can read that attribute.

Windows LAPS reads its settings from four registry roots, in a fixed order, and uses the first one that holds any setting: the policy written by Intune (the LAPS configuration service provider), then Windows LAPS Group Policy, then a local configuration key meant for testing, then the policy of the older Microsoft LAPS. Settings are never mixed between roots.

![Windows LAPS sets a random password for one local administrator account on each machine, stores it on the machine's own computer object, encrypted so only the encryption principal can decrypt it or in clear text otherwise. Setup: extend the schema, let computers write their own, check who can read, set the policy. Any other local administrator keeps its old password.](assets/c-10-laps.svg)

### Worked example: the two machines before LAPS

The run was on December 7, 2026 on the lab domain: the domain controller `DC01`, the member server `NSLAB-SRV01` and the Windows 11 VM, whose computer name is `STUDENT`, on the host-only network with no route out. All three were restored from snapshots first.

On the workstation, signed in as a domain administrator, the first block makes the lesson's folder and reads the local administrators, the policy roots and one LAPS cycle's events.

**Windows PowerShell**

```powershell
# Make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force -Path ~\c10lab | Out-Null; Set-Location ~\c10lab
# Show who is in this machine's local Administrators group
Get-LocalGroupMember Administrators | Format-Table Name, ObjectClass, PrincipalSource -AutoSize
# Show the built-in administrator (its SID ends in -500) and every enabled local account, with when each password was last set
Get-LocalUser | Where-Object { $_.SID -like '*-500' -or $_.Enabled } | Format-Table Name, Enabled, PasswordLastSet -AutoSize
# Show how many settings each Windows LAPS policy root holds, in the order Windows LAPS reads them (no key or 0 everywhere means no policy)
foreach ($k in 'HKLM:\Software\Microsoft\Policies\LAPS', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config', 'HKLM:\Software\Policies\Microsoft Services\AdmPwd') { '{0,-62} {1}' -f $k, $(if (Test-Path $k) { @((Get-Item $k).Property).Count } else { 'no key' }) }
# Run one Windows LAPS policy cycle now and show the events it wrote
$t = Get-Date; Invoke-LapsPolicyProcessing; Start-Sleep 5
# Read them oldest first: the event ID and the first line of each message
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; StartTime = $t } | Sort-Object RecordId | ForEach-Object { '{0}  {1}' -f $_.Id, ($_.Message -split "`r?`n")[0] }
```

Output:

```text
Name                  ObjectClass PrincipalSource
----                  ----------- ---------------
NSLAB\Domain Admins   Group       ActiveDirectory
Student\Administrator User                  Local
Student\analyst       User                  Local

Name          Enabled PasswordLastSet
----          ------- ---------------
Administrator   False
analyst          True 12/4/2026 4:52:01 PM

HKLM:\Software\Microsoft\Policies\LAPS                         no key
HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS  no key
HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config    0
HKLM:\Software\Policies\Microsoft Services\AdmPwd              no key
10000  The Local Administrator Password feature was successfully loaded and initialized.
10003  LAPS policy processing is now starting.
10024  LAPS policy is configured as disabled.
10004  LAPS policy processing succeeded.
```

The workstation's built-in `Administrator` is disabled and shows no password-set date; the account in use is `analyst`, made when Windows was installed. It is enabled and it is a local administrator, so the account the image shares is `analyst`, not `Administrator`. Remember that: by default, LAPS manages the other one. No LAPS policy root has a key except the empty local one, and the LAPS cycle says so in plain words: event 10024, "LAPS policy is configured as disabled".

On the member server, signed in as a domain administrator:

**Windows PowerShell**

```powershell
# On the member server: show who is in its local Administrators group
Get-LocalGroupMember Administrators | Format-Table Name, ObjectClass, PrincipalSource -AutoSize
# Show the built-in administrator (its SID ends in -500) and every enabled local account, with when each password was last set
Get-LocalUser | Where-Object { $_.SID -like '*-500' -or $_.Enabled } | Format-Table Name, Enabled, PasswordLastSet -AutoSize
# Show how many settings each Windows LAPS policy root holds, in the order Windows LAPS reads them (no key or 0 everywhere means no policy)
foreach ($k in 'HKLM:\Software\Microsoft\Policies\LAPS', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config', 'HKLM:\Software\Policies\Microsoft Services\AdmPwd') { '{0,-62} {1}' -f $k, $(if (Test-Path $k) { @((Get-Item $k).Property).Count } else { 'no key' }) }
# Run one Windows LAPS policy cycle now and show the events it wrote
$t = Get-Date; Invoke-LapsPolicyProcessing; Start-Sleep 5
# Read them oldest first: the event ID and the first line of each message
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; StartTime = $t } | Sort-Object RecordId | ForEach-Object { '{0}  {1}' -f $_.Id, ($_.Message -split "`r?`n")[0] }
```

Output:

```text
Name                      ObjectClass PrincipalSource
----                      ----------- ---------------
NSLAB\Domain Admins       Group       ActiveDirectory
NSLAB\srvadmin            User        ActiveDirectory
NSLAB-SRV01\Administrator User                  Local

Name          Enabled PasswordLastSet
----          ------- ---------------
Administrator    True 11/26/2026 10:25:03 PM

HKLM:\Software\Microsoft\Policies\LAPS                         no key
HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS  no key
HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config    0
HKLM:\Software\Policies\Microsoft Services\AdmPwd              no key
10000  The Local Administrator Password feature was successfully loaded and initialized.
10003  LAPS policy processing is now starting.
10024  LAPS policy is configured as disabled.
10004  LAPS policy processing succeeded.
```

The server's built-in `Administrator` is enabled and its password was last set on November 26, 2026, when the server was built, and never since. Every server built from the same image, by the same person on the same day, is likely to share it. Nothing on the machine says otherwise, and nothing will change it.

### Worked example: schema, OUs and permissions

Both computers sat in the default `Computers` container, which can't have a GPO linked to it ([Closing name fallback and NTLM relay](C-09_closing-name-fallback-and-ntlm-relay.md) (Lesson C.9) met the same limit). This block gives each tier below Tier 0 its own OU first, which the tier model needs anyway, then extends the schema and sets the self-write permission on both OUs.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force -Path ~\c10lab | Out-Null; Set-Location ~\c10lab
# The domain's distinguished name, used below
$dom = (Get-ADDomain).DistinguishedName
# One OU for each tier below Tier 0 (the domain controllers already have their own OU)
New-ADOrganizationalUnit -Name 'Tier 1 Servers' -Path $dom
# The workstations' OU
New-ADOrganizationalUnit -Name 'Tier 2 Workstations' -Path $dom
# Move the member server out of the default Computers container into the Tier 1 OU
Get-ADComputer NSLAB-SRV01 | Move-ADObject -TargetPath "OU=Tier 1 Servers,$dom"
# Move the workstation into the Tier 2 OU
Get-ADComputer STUDENT | Move-ADObject -TargetPath "OU=Tier 2 Workstations,$dom"
# Show where every computer now sits
Get-ADComputer -Filter * | Format-Table Name, DistinguishedName -AutoSize
# Count the Windows LAPS attributes in the forest's schema before the update
$sc = (Get-ADRootDSE).schemaNamingContext
# Count them
"LAPS attributes in the schema before: $(@(Get-ADObject -SearchBase $sc -Filter "lDAPDisplayName -like 'msLAPS*'").Count)"
# Add the Windows LAPS attributes and extended right to the schema (once per forest; needs Schema Admins)
Update-LapsADSchema -Confirm:$false
# List the LAPS attributes the schema holds now
Get-ADObject -SearchBase $sc -Filter "lDAPDisplayName -like 'msLAPS*'" -Properties lDAPDisplayName | Sort-Object lDAPDisplayName | ForEach-Object { $_.lDAPDisplayName }
# Let each computer in the two OUs write its own LAPS password to its own computer object
Set-LapsADComputerSelfPermission -Identity "OU=Tier 1 Servers,$dom", "OU=Tier 2 Workstations,$dom" | Format-Table Name, DistinguishedName -AutoSize
# Show who holds the LAPS extended rights on each OU: the accounts that could read the passwords stored there
Find-LapsADExtendedRights -Identity "OU=Tier 1 Servers,$dom", "OU=Tier 2 Workstations,$dom" | Format-List
```

Output:

```text
Name        DistinguishedName
----        -----------------
DC01        CN=DC01,OU=Domain Controllers,DC=ad,DC=lab,DC=test
STUDENT     CN=STUDENT,OU=Tier 2 Workstations,DC=ad,DC=lab,DC=test
NSLAB-SRV01 CN=NSLAB-SRV01,OU=Tier 1 Servers,DC=ad,DC=lab,DC=test

LAPS attributes in the schema before: 0
msLAPS-CurrentPasswordVersion
msLAPS-EncryptedDSRMPassword
msLAPS-EncryptedDSRMPasswordHistory
msLAPS-EncryptedPassword
msLAPS-EncryptedPasswordHistory
msLAPS-Password
msLAPS-PasswordExpirationTime

Name                DistinguishedName
----                -----------------
Tier 1 Servers      OU=Tier 1 Servers,DC=ad,DC=lab,DC=test
Tier 2 Workstations OU=Tier 2 Workstations,DC=ad,DC=lab,DC=test

ObjectDN             : OU=Tier 1 Servers,DC=ad,DC=lab,DC=test
ExtendedRightHolders : {NT AUTHORITY\SYSTEM, NSLAB\Domain Admins, NSLAB\Enterprise Admins, BUILTIN\Administrators}

ObjectDN             : OU=Tier 2 Workstations,DC=ad,DC=lab,DC=test
ExtendedRightHolders : {NT AUTHORITY\SYSTEM, NSLAB\Domain Admins, NSLAB\Enterprise Admins, BUILTIN\Administrators}
```

The schema held no LAPS attributes before the update and 7 after it. One detail differs from Microsoft's reference, which says `msLAPS-CurrentPasswordVersion` is added automatically when the forest's first Windows Server 2025 domain controller is promoted: this lab's domain controller runs Windows Server 2025, and the count before the update was still 0. Trust the count, not the expectation. The extended rights on both OUs are held by SYSTEM, Domain Admins, Enterprise Admins and the domain's built-in Administrators group. That is two more than Microsoft's guide names, but both are Tier 0 groups that already control the domain, so nothing outside Tier 0 can read the passwords through the OU.

### Worked example: the policy and the first passwords

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: load the Group Policy cmdlets
Import-Module GroupPolicy
# The domain's distinguished name and the new GPO's name
$dom = (Get-ADDomain).DistinguishedName; $gpo = 'NSLAB Windows LAPS'
# Make an empty GPO
New-GPO -Name $gpo -Comment 'Windows LAPS: back up the built-in administrator password to AD, encrypted, rotated every 30 days' | Select-Object DisplayName, Id
# The registry key the Windows LAPS Group Policy settings live under
$k = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
# BackupDirectory 2: back the password up to Active Directory (0 is disabled, 1 is Microsoft Entra ID)
Set-GPRegistryValue -Name $gpo -Key $k -ValueName BackupDirectory -Type DWord -Value 2 | Out-Null
# ADPasswordEncryptionEnabled 1: store it encrypted, so only the decryptors (Domain Admins by default) can read it
Set-GPRegistryValue -Name $gpo -Key $k -ValueName ADPasswordEncryptionEnabled -Type DWord -Value 1 | Out-Null
# PasswordAgeDays 30: a new password at least every 30 days
Set-GPRegistryValue -Name $gpo -Key $k -ValueName PasswordAgeDays -Type DWord -Value 30 | Out-Null
# Link the GPO to the Tier 1 OU
New-GPLink -Name $gpo -Target "OU=Tier 1 Servers,$dom" | Out-Null
# Link it to the Tier 2 OU
New-GPLink -Name $gpo -Target "OU=Tier 2 Workstations,$dom" | Out-Null
# Show the three settings the GPO holds
Get-GPRegistryValue -Name $gpo -Key $k | Format-Table ValueName, Value -AutoSize
# Show the GPOs linked to each OU
foreach ($ou in 'Tier 1 Servers', 'Tier 2 Workstations') { "$($ou): $((Get-GPInheritance -Target "OU=$ou,$dom").GpoLinks.DisplayName -join ', ')" }
```

Output:

```text
DisplayName        Id
-----------        --
NSLAB Windows LAPS de66cab4-c4b5-45df-bacf-4e871396d552

ValueName                   Value
---------                   -----
BackupDirectory                 2
ADPasswordEncryptionEnabled     1
PasswordAgeDays                30

Tier 1 Servers: NSLAB Windows LAPS
Tier 2 Workstations: NSLAB Windows LAPS
```

On the workstation:

**Windows PowerShell**

```powershell
# On the workstation: apply computer policy now
gpupdate /target:computer /force | Out-Null
# Show the policy root Windows LAPS now reads
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS' | Format-List BackupDirectory, ADPasswordEncryptionEnabled, PasswordAgeDays
# Run one Windows LAPS cycle now instead of waiting for the hourly one
$t = Get-Date; Invoke-LapsPolicyProcessing; Start-Sleep 5
# Read the events it wrote, oldest first (10018 means the new password was saved in Active Directory)
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; StartTime = $t } | Sort-Object RecordId | ForEach-Object { '{0}  {1}' -f $_.Id, ($_.Message -split "`r?`n")[0] }
# The built-in administrator's password was set just now
Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Format-Table Name, Enabled, PasswordLastSet -AutoSize
```

Output:

```text
BackupDirectory             : 2
ADPasswordEncryptionEnabled : 1
PasswordAgeDays             : 30

10000  The Local Administrator Password feature was successfully loaded and initialized.
10003  LAPS policy processing is now starting.
10021  The current LAPS policy is configured as follows:
10009  LAPS is configured to backup passwords to Active Directory.
10053  LAPS is processing the current policy in response to an Administrator request.
10055  LAPS is using the following domain controller:
10067  The configured local account is currently disabled. The account must be enabled before it can be used.
10015  The managed account password needs to be updated due to one or more reasons (0x7A06):
10018  LAPS successfully updated Active Directory with the new password.
10020  LAPS successfully updated the local admin account with the new password.
10004  LAPS policy processing succeeded.
10003  LAPS policy processing is now starting.
10021  The current LAPS policy is configured as follows:
10009  LAPS is configured to backup passwords to Active Directory.
10054  LAPS is processing the current policy in response to a Group Policy change notification.
10055  LAPS is using the following domain controller:
10067  The configured local account is currently disabled. The account must be enabled before it can be used.
10016  The managed account password does not need to be updated at this time.
10004  LAPS policy processing succeeded.

Name          Enabled PasswordLastSet
----          ------- ---------------
Administrator   False 12/7/2026 2:20:56 PM
```

On the member server:

**Windows PowerShell**

```powershell
# On the member server: apply computer policy now
gpupdate /target:computer /force | Out-Null
# Show the policy root Windows LAPS now reads
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS' | Format-List BackupDirectory, ADPasswordEncryptionEnabled, PasswordAgeDays
# Run one Windows LAPS cycle now instead of waiting for the hourly one
$t = Get-Date; Invoke-LapsPolicyProcessing; Start-Sleep 5
# Read the events it wrote, oldest first (10018 means the new password was saved in Active Directory)
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; StartTime = $t } | Sort-Object RecordId | ForEach-Object { '{0}  {1}' -f $_.Id, ($_.Message -split "`r?`n")[0] }
# The built-in administrator's password was set just now
Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Format-Table Name, Enabled, PasswordLastSet -AutoSize
```

Output:

```text
BackupDirectory             : 2
ADPasswordEncryptionEnabled : 1
PasswordAgeDays             : 30

10000  The Local Administrator Password feature was successfully loaded and initialized.
10003  LAPS policy processing is now starting.
10021  The current LAPS policy is configured as follows:
10009  LAPS is configured to backup passwords to Active Directory.
10053  LAPS is processing the current policy in response to an Administrator request.
10055  LAPS is using the following domain controller:
10016  The managed account password does not need to be updated at this time.
10004  LAPS policy processing succeeded.

Name          Enabled PasswordLastSet
----          ------- ---------------
Administrator    True 12/7/2026 2:21:09 PM
```

The workstation's events tell the story in order. The policy now says back up to Active Directory (10009), LAPS found the account disabled (10067) and changed its password anyway, saved the new password in Active Directory (10018), and only then set it on the local account (10020). A second cycle, started by the Group Policy change itself, found nothing to do (10016). On the server the order was the other way round: `gpupdate`'s change notification had already started a cycle that changed the password, so the cycle the block asked for found nothing to do. Microsoft's guide says LAPS processes its policy every hour and also responds to Group Policy change notifications; the two machines showed both. The times look an hour apart between machines because the VMs' clocks are set to different time zones: the workstation's `PasswordLastSet` above and the domain controller's `PasswordUpdateTime` below are the same moment.

### Worked example: different, encrypted, and who can read it

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: read both machines' LAPS records (without -AsPlainText the password itself stays hidden)
Get-LapsADPassword -Identity STUDENT, NSLAB-SRV01 | Format-List ComputerName, Account, PasswordUpdateTime, ExpirationTimestamp, Source, DecryptionStatus, AuthorizedDecryptor
# Compare the two passwords in memory without printing either: are they different, and how long is each?
$p = @(Get-LapsADPassword -Identity STUDENT, NSLAB-SRV01 -AsPlainText)
# Print the comparison only
"passwords differ: $($p[0].Password -ne $p[1].Password); lengths: $($p[0].Password.Length) and $($p[1].Password.Length)"
# What the workstation's computer object itself holds: encrypted bytes and an expiry time (a file time, UTC)
Get-ADComputer STUDENT -Properties msLAPS-EncryptedPassword, msLAPS-PasswordExpirationTime, msLAPS-Password | Format-List @{ n = 'EncryptedPasswordBytes'; e = { $_.'msLAPS-EncryptedPassword'.Length } }, @{ n = 'ExpiresUtc'; e = { [DateTime]::FromFileTimeUtc($_.'msLAPS-PasswordExpirationTime') } }, @{ n = 'ClearTextAttributeSet'; e = { [bool]$_.'msLAPS-Password' } }
# The schema GUIDs of the LAPS attributes and of the LAPS extended right, so the access list below can be read by name
$sc = (Get-ADRootDSE).schemaNamingContext; $names = @{}
# Map each attribute's GUID to its name
Get-ADObject -SearchBase $sc -Filter "lDAPDisplayName -like 'msLAPS*'" -Properties lDAPDisplayName, schemaIDGUID | ForEach-Object { $names[[guid]$_.schemaIDGUID] = $_.lDAPDisplayName }
# Map the extended right's GUID too (it guards the encrypted attributes)
Get-ADObject -SearchBase ('CN=Extended-Rights,' + (Get-ADRootDSE).configurationNamingContext) -Filter "name -like 'ms-LAPS*'" -Properties rightsGuid | ForEach-Object { $names[[guid]$_.rightsGuid] = "$($_.Name) (extended right)" }
# The access entries on the workstation object that can reach a LAPS attribute: named ones, and those covering every property or right
(Get-Acl "AD:$((Get-ADComputer STUDENT).DistinguishedName)").Access | Where-Object { $names.ContainsKey($_.ObjectType) -or ($_.ObjectType -eq [guid]::Empty -and "$($_.ActiveDirectoryRights)" -match 'GenericAll|ExtendedRight') } | ForEach-Object { '{0,-30} {1,-48} {2}' -f $_.IdentityReference, $(if ($names.ContainsKey($_.ObjectType)) { $names[$_.ObjectType] } else { '(every property and right)' }), $_.ActiveDirectoryRights } | Sort-Object -Unique
# Ask for a new workstation password now: set its expiry time in AD to now (the workstation acts on it at its next cycle)
Set-LapsADPasswordExpirationTime -Identity STUDENT | Format-Table -AutoSize
# Show the expiry AD holds now
Get-LapsADPassword -Identity STUDENT | Format-List PasswordUpdateTime, ExpirationTimestamp
```

Output:

```text
ComputerName        : STUDENT
Account             : Administrator
PasswordUpdateTime  : 12/7/2026 3:20:56 PM
ExpirationTimestamp : 1/6/2027 3:20:56 PM
Source              : EncryptedPassword
DecryptionStatus    : Success
AuthorizedDecryptor : NSLAB\Domain Admins

ComputerName        : NSLAB-SRV01
Account             : Administrator
PasswordUpdateTime  : 12/7/2026 3:21:08 PM
ExpirationTimestamp : 1/6/2027 3:21:08 PM
Source              : EncryptedPassword
DecryptionStatus    : Success
AuthorizedDecryptor : NSLAB\Domain Admins

passwords differ: True; lengths: 14 and 14

EncryptedPasswordBytes : 1267
ExpiresUtc             : 1/6/2027 10:20:56 PM
ClearTextAttributeSet  : False

BUILTIN\Account Operators      (every property and right)                       GenericAll
BUILTIN\Administrators         (every property and right)                       CreateChild, Self, WriteProperty, ExtendedRight, Delete, GenericRead, WriteDacl, WriteOwner
NSLAB\Domain Admins            (every property and right)                       GenericAll
NSLAB\Enterprise Admins        (every property and right)                       GenericAll
NT AUTHORITY\SELF              ms-LAPS-Encrypted-Password-Attributes (extended right) ReadProperty, WriteProperty, ExtendedRight
NT AUTHORITY\SELF              msLAPS-Password                                  WriteProperty
NT AUTHORITY\SELF              msLAPS-PasswordExpirationTime                    ReadProperty, WriteProperty
NT AUTHORITY\SYSTEM            (every property and right)                       GenericAll

DistinguishedName                                             Status
-----------------                                             ------
CN=STUDENT,OU=Tier 2 Workstations,DC=ad,DC=lab,DC=test PasswordReset

PasswordUpdateTime  : 12/7/2026 3:20:56 PM
ExpirationTimestamp : 12/7/2026 3:21:22 PM
```

The two passwords are different, each 14 characters long, and neither was printed. Both are stored as `EncryptedPassword`, decryptable by Domain Admins only. The computer object holds 1267 bytes of ciphertext and no clear-text password at all.

The access list is the more useful part. `SELF` (the computer itself) may write its own password and read and write the encrypted attributes through the LAPS extended right, exactly what `Set-LapsADComputerSelfPermission` granted. The rest are entries that cover every property and right on the object: SYSTEM, Domain Admins, Enterprise Admins and the built-in Administrators, which `Find-LapsADExtendedRights` listed, and also **Account Operators**, which it didn't. The entry is on the computer object, and `Find-LapsADExtendedRights` as the block ran it reads the OU (its `-IncludeComputers` switch, listed by `Get-Command -Syntax` on the domain controller, adds the computer objects). Encryption is what keeps that gap closed: the group can read the ciphertext, but it isn't in `ADPasswordEncryptionPrincipal`, so it can't decrypt it. Without encryption, the same entry would read `msLAPS-Password` in clear text. That is the strongest reason to turn encryption on, and a reason to treat membership of Account Operators as Tier 0.

The last two commands set the workstation's expiry time to now. The record still shows the old update time; the workstation acts on its next cycle.

On the workstation:

**Windows PowerShell**

```powershell
# On the workstation: run one Windows LAPS cycle now (it sees the expiry time the domain controller just set)
$t = Get-Date; Invoke-LapsPolicyProcessing; Start-Sleep 5
# Read the events it wrote, oldest first
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; StartTime = $t } | Sort-Object RecordId | ForEach-Object { '{0}  {1}' -f $_.Id, ($_.Message -split "`r?`n")[0] }
# Turn on the built-in Administrator: with a LAPS password it becomes this workstation's own admin account, the way in once the deny policy keeps domain admins out
Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Enable-LocalUser
# The built-in administrator's password was set again, and the account is on
Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Format-Table Name, Enabled, PasswordLastSet -AutoSize
```

Output:

```text
10000  The Local Administrator Password feature was successfully loaded and initialized.
10003  LAPS policy processing is now starting.
10021  The current LAPS policy is configured as follows:
10009  LAPS is configured to backup passwords to Active Directory.
10053  LAPS is processing the current policy in response to an Administrator request.
10055  LAPS is using the following domain controller:
10067  The configured local account is currently disabled. The account must be enabled before it can be used.
10015  The managed account password needs to be updated due to one or more reasons (0x1):
10018  LAPS successfully updated Active Directory with the new password.
10020  LAPS successfully updated the local admin account with the new password.
10004  LAPS policy processing succeeded.

Name          Enabled PasswordLastSet
----          ------- ---------------
Administrator    True 12/7/2026 2:21:22 PM
```

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: the workstation's record now, with the encrypted history of earlier passwords
Get-LapsADPassword -Identity STUDENT -IncludeHistory | Format-Table PasswordUpdateTime, ExpirationTimestamp, Source, DecryptionStatus -AutoSize
```

Output:

```text
PasswordUpdateTime   ExpirationTimestamp            Source DecryptionStatus
------------------   -------------------            ------ ----------------
12/7/2026 3:21:22 PM 1/6/2027 3:21:22 PM EncryptedPassword          Success
```

The workstation saw the expiry (10015, a password that needs updating), wrote a new password to Active Directory and then to the account, and the record now shows the new update time and a new expiry 30 days out. `-IncludeHistory` showed one row: with the history-size setting (`ADEncryptedPasswordHistorySize` in the ADMX) left unset, no earlier password was kept here. The block also turned the built-in Administrator on. With LAPS managing its password it becomes the workstation's own admin account, unique to this machine, and the second half of the lesson needs exactly that.

### Is the shared password gone?

**On the server, yes for this account.** The built-in Administrator was its only enabled local account, and LAPS has just changed that password.

**On the workstation, no. The shared password is not gone.** Look at the first output again. `analyst` was enabled, was a local administrator, and had a password set when Windows was installed. Nothing in the run touched it. LAPS managed the built-in Administrator, because the policy names no account. So the workstation now has one administrator with a unique password and one with the old password. Whoever knows `analyst`'s password can sign in to every machine built from that image, at the keyboard or over Remote Desktop where it is on, and act as an administrator. Over the network Windows limits such an account: Microsoft says it gets no administrator rights there, unless someone has turned that limit off (`LocalAccountTokenFilterPolicy` = 1).

There are two ways to finish the job. Pick one:

- **Let LAPS manage `analyst`.** Microsoft's setting for this is `AdministratorAccountName`: the name of the local account LAPS should manage. Put it in a policy of its own, linked to the workstations only. The policy above is linked to the servers too, and there the built-in account is the right one. Leave the built-in Administrator on the workstations disabled. This way was not run in the lab.
- **Take `analyst` out of the local Administrators group.** First sign in with the LAPS-managed account and check that it works. Then look for tasks and services that run as `analyst`, and remove it. Disable it if nobody needs it.

Fix the image as well, or the next machine built from it brings the old password back. And prove the result: run the first block of this lesson again. The job is done when every enabled local administrator it lists is the account LAPS manages. The run of December 7 didn't do that step, so its workstation still had the hole at the end. The blocks under "Finish the workstation" below do it the second way, in a second run. The second half was not run again after that, so its outputs are from December 7, when `analyst` was still an administrator.

Before the second half, read the workstation's current password on the domain controller. Its output is the password, so it isn't shown here:

**Windows PowerShell**

```powershell
# Read the workstation's current local Administrator password: from the second half on you sign in to the workstation with it (its output is the password, not shown in this lesson)
Get-LapsADPassword -Identity STUDENT -AsPlainText | Format-List Account, Password
```

### Finish the workstation: who reads the password, and the shared account

These blocks come from a second lab run, on December 31, 2026. It started from the same snapshots and ran every block above first.

On the domain controller, make the readers' group and a policy for the workstations only. Domain Admins is in the group so that the rest of the lab keeps working; in a company, leave it out.

**Windows PowerShell**

```powershell
# On the domain controller: the domain's distinguished name, the workstation OU and the new policy's name
$dom = (Get-ADDomain).DistinguishedName; $ou = "OU=Tier 2 Workstations,$dom"; $gpo = 'NSLAB Windows LAPS workstations'
# The group that may read and decrypt the workstations' passwords
New-ADGroup -Name 'LAPS Tier 2 Readers' -GroupScope Global -Path "CN=Users,$dom"
# A help desk admin account with no other rights; type a long password at the prompt
New-ADUser -Name 'helpdesk-t2' -SamAccountName 'helpdesk-t2' -AccountPassword (Read-Host -AsSecureString 'Password for helpdesk-t2') -Enabled $true -Path "CN=Users,$dom"
# Put the help desk account and, for this lab, Domain Admins in the group
Add-ADGroupMember -Identity 'LAPS Tier 2 Readers' -Members 'helpdesk-t2', 'Domain Admins'
# Make the workstations' own LAPS policy with the same three values
New-GPO -Name $gpo | Out-Null; $k = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
# Set the three numbers
foreach ($v in @{ BackupDirectory = 2; ADPasswordEncryptionEnabled = 1; PasswordAgeDays = 30 }.GetEnumerator()) { Set-GPRegistryValue -Name $gpo -Key $k -ValueName $v.Key -Type DWord -Value $v.Value | Out-Null }
# Name the group that can decrypt
Set-GPRegistryValue -Name $gpo -Key $k -ValueName ADPasswordEncryptionPrincipal -Type String -Value 'NSLAB\LAPS Tier 2 Readers' | Out-Null
# Take the old policy off the workstation OU and link the new one; the servers keep the old one
Remove-GPLink -Name 'NSLAB Windows LAPS' -Target $ou | Out-Null; New-GPLink -Name $gpo -Target $ou | Out-Null
# Let the group read the LAPS attributes in this OU
Set-LapsADReadPasswordPermission -Identity $ou -AllowedPrincipals 'NSLAB\LAPS Tier 2 Readers' | Out-Null
# Record every successful read of them, and show that the audit policy for it is on
Set-LapsADAuditing -Identity $ou -AuditedPrincipals 'Everyone' -AuditType Success | Out-Null; auditpol /get /subcategory:"Directory Service Access"
# Account Operators could change the new group: this should list nobody
Get-ADGroupMember 'Account Operators'
# Ask for a new workstation password, so it is encrypted for the new group
Set-LapsADPasswordExpirationTime -Identity STUDENT | Out-Null
```

Output, the line that matters:

```text
  Directory Service Access                Success
```

`Account Operators` is empty, so its line prints nothing. Now sign out of the domain controller and sign in again, so your own session picks up the new group. On the workstation, run `gpupdate /target:computer /force`. Windows LAPS acts on the policy change by itself, so the password changes then. If you then run `Invoke-LapsPolicyProcessing`, it says 10016, no update needed. That is fine: `PasswordLastSet` shows the change, and 10018 stands a few seconds earlier in the log. Back on the domain controller, read both machines as the help desk:

**Windows PowerShell**

```powershell
# Ask for the help desk account's password
$h = Get-Credential NSLAB\helpdesk-t2
# Read both records as the help desk; without -AsPlainText no password is printed
Get-LapsADPassword -Identity STUDENT, NSLAB-SRV01 -Credential $h -DecryptionCredential $h | Format-List ComputerName, Account, DecryptionStatus, AuthorizedDecryptor
# Give the log five seconds, then show the directory reads recorded for that account in the last 10 minutes
Start-Sleep 5; Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4662; StartTime = (Get-Date).AddMinutes(-10) } | ForEach-Object { $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; [pscustomobject]@{ Time = $_.TimeCreated; User = $d.SubjectUserName; Object = $d.ObjectName } } | Where-Object User -eq 'helpdesk-t2' | Format-Table -AutoSize
```

Output:

```text
ComputerName        : STUDENT
Account             : Administrator
DecryptionStatus    : Success
AuthorizedDecryptor : NSLAB\LAPS Tier 2 Readers




Time                  User        Object                                 
----                  ----        ------                                 
12/31/2026 6:56:30 PM helpdesk-t2 %{c9e55c94-e84c-45df-a9dd-770161da7269}
12/31/2026 6:53:25 PM helpdesk-t2 %{c9e55c94-e84c-45df-a9dd-770161da7269}
```

The help desk reads the workstation's password, and the new group is the `AuthorizedDecryptor`. `NSLAB-SRV01` is missing: the help desk may not read its record, and the command returned nothing for it, not even an error. Each read left a 4662. There are two rows because the block ran twice. The first time it had no five-second wait, and its event reached the log after the search. `Object` is the computer object's GUID, not its name.

Last, the shared account. Read the workstation's new password as you did above, and sign in to the workstation as its built-in Administrator. That sign-in is the test: don't remove the old account until it works.

**Windows PowerShell**

```powershell
# On the workstation, as its LAPS-managed local Administrator: list the tasks that run as analyst, so you know what may stop
Get-ScheduledTask | Where-Object { $_.Principal.UserId -like '*analyst' } | Format-Table TaskName, State -AutoSize
# List the services that sign in as analyst
Get-CimInstance Win32_Service | Where-Object { $_.StartName -like '*analyst' } | Format-Table Name, StartName -AutoSize
# Take analyst out of the local Administrators group
Remove-LocalGroupMember -Group Administrators -Member analyst
# Show again who is in this machine's local Administrators group
Get-LocalGroupMember Administrators | Format-Table Name, ObjectClass, PrincipalSource -AutoSize
# Show again the built-in administrator and every enabled local account
Get-LocalUser | Where-Object { $_.SID -like '*-500' -or $_.Enabled } | Format-Table Name, Enabled, PasswordLastSet -AutoSize
```

Output:

```text
TaskName                                                                                   State
--------                                                                                   -----
OneDrive Reporting Task-S-1-5-21-4012045805-1024319806-1320424364-1001                     Ready
OneDrive Standalone Update Task-S-1-5-21-4012045805-1024319806-1320424364-1001             Ready
OneDrive Startup Task-S-1-5-21-4012045805-1024319806-1320424364-1001                       Ready
SoftLandingCreativeManagementTask                                                          Ready
SoftLandingDeferralTask-{d8a9cc1e-667c-4d33-92d7-cd2ce61dfd4c}                             Ready
SoftLandingRefreshForExpirationTask-{34b2f2cb-a6f3-463a-8781-09ac07432d1e}                 Ready
SoftLandingTriggerTask-128000000001615609-render-{988804b4-707e-43bc-b10e-555c4faf6bc7} Disabled



Name                  ObjectClass PrincipalSource
----                  ----------- ---------------
NSLAB\Domain Admins   Group       ActiveDirectory
STUDENT\Administrator User                  Local



Name          Enabled PasswordLastSet      
----          ------- ---------------      
Administrator    True 12/31/2026 5:53:13 PM
analyst          True 12/4/2026 4:52:01 PM
```

Seven tasks run as `analyst`: three from OneDrive and four named SoftLanding. The lab made none of them. No service signs in as `analyst`. The account is still on and keeps its old password, but it is no longer an administrator. `PasswordLastSet` is the workstation's clock, which ran one hour behind the domain controller's in this lab. So the password changed seconds before the first read above, not an hour. The list of members now holds the built-in Administrator and Domain Admins. The built-in Administrator is the account LAPS manages, so no enabled local administrator is left with the image's password.

### Check your understanding

1. The workstation's built-in Administrator was disabled, yet LAPS changed its password and saved it. Why is that still worth doing?
2. `Find-LapsADExtendedRights` didn't list Account Operators, but the object's access list did. What did encryption change about that finding?
3. The server's own requested cycle said "does not need to be updated", yet its password had just changed. What had changed it?

## Keeping Tier 0 credentials off workstations, tested logon type by logon type

### The problem

LAPS gives the account it manages its own password on every machine. Once no other local administrator shares one, a stolen local hash opens one machine only. The bigger prize on a workstation is a domain admin's credential, and [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4)'s rule is that a higher-tier account must never sign in to a lower-tier machine in a way that leaves reusable credentials. Northstar's tier model is written down. Nobody has checked whether Windows enforces it, and "our admins know not to" is not a control.

### Logon types and the deny rights

Every sign-in has a logon type, recorded in events 4624 (success) and 4625 (failure). [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4) listed the types that leave reusable credentials on the target: 2 (Interactive), 4 (Batch, a scheduled task), 5 (Service), 8 (NetworkCleartext), 9 (NewCredentials) and 10 (RemoteInteractive), but not 3 (Network).

Windows decides each logon type separately, with a pair of user rights. "Allow log on locally" grants type 2; "Deny log on locally" refuses it, and Microsoft's documentation says a deny right supersedes the allow right when an account is subject to both. There are five of these **deny logon rights**, each a constant in a GPO's security template:

| Deny right | Constant | Logon type it refuses |
|---|---|---|
| Deny log on locally | `SeDenyInteractiveLogonRight` | 2 Interactive |
| Deny log on through Remote Desktop Services | `SeDenyRemoteInteractiveLogonRight` | 10 RemoteInteractive |
| Deny log on as a batch job | `SeDenyBatchLogonRight` | 4 Batch |
| Deny log on as a service | `SeDenyServiceLogonRight` | 5 Service |
| Deny access to this computer from the network | `SeDenyNetworkLogonRight` | 3 Network |

Microsoft's guide to securing the Domain Admins group (Appendix F) and CISA's countermeasure CM0094 both put the Domain Admins group in all five on workstations and member servers. The worked example starts with only the two that people remember, the console and Remote Desktop, because that is the policy most organizations write first, and then looks for what it misses.

**Protected Users** is a different kind of control. [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4) listed what membership does: no NTLM, no delegation, no DES or RC4 in Kerberos pre-authentication, a 4-hour ticket-granting ticket, and no cached credentials on the machines its members use. It does not refuse a logon. It changes what the logon can use and what it leaves behind.

### Worked example: a Tier 0 account and a logon tester

The test needs a Tier 0 account that isn't the domain's built-in Administrator, and a way to ask Windows for a logon of a chosen type without opening a session as that account.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: the domain's distinguished name
$dom = (Get-ADDomain).DistinguishedName
# A Tier 0 admin account for this test; type a long password at the prompt and keep it for the workstation blocks
$pw = Read-Host -AsSecureString 'Password for t0-admin'
# Make the account, enabled, in the default Users container
New-ADUser -Name 't0-admin' -SamAccountName 't0-admin' -UserPrincipalName 't0-admin@ad.lab.test' -AccountPassword $pw -Enabled $true -Path "CN=Users,$dom"
# Make it a domain admin
Add-ADGroupMember -Identity 'Domain Admins' -Members 't0-admin'
# Show who is in Domain Admins now
Get-ADGroupMember 'Domain Admins' | Select-Object -ExpandProperty SamAccountName
```

Output:

```text
Administrator
t0-admin
```

From here on, sign in to the workstation as its built-in Administrator (the account name `.\Administrator` at the Windows sign-in screen) with the password the domain controller just gave you: the policy below refuses domain admins there, and this is the account LAPS gave the workstation for exactly that reason. The run did the same.

`logontest.ps1` calls `LogonUser`, the Windows function that logs an account on to the machine it runs on. Microsoft's documentation of the function gives its logon types (2, 3, 4, 5 and others) and its logon providers: Negotiate, which tries Kerberos first, and the NTLM provider, which uses NTLM only. The script asks for one logon, closes the token it gets back at once, so nothing ever runs as the account, and then prints the Security log's record of the attempt.

On the workstation, as its built-in Administrator:

**Windows PowerShell**

```powershell
# On the workstation, signed in as its LAPS-managed local Administrator: work in this lesson's folder
New-Item -ItemType Directory -Force -Path ~\c10lab | Out-Null; Set-Location ~\c10lab
# Write logontest.ps1: it asks Windows to log one account on here with one logon type, then shows the Security log's record of it
@'
# logontest.ps1: run as Administrator. -Type: 2 Interactive, 3 Network, 4 Batch, 5 Service. -Package: Negotiate (Kerberos first) or NTLM
param([Parameter(Mandatory)][pscredential]$Credential, [ValidateSet(2, 3, 4, 5)][int]$Type = 2, [ValidateSet('Negotiate', 'NTLM')][string]$Package = 'Negotiate')
# LogonUser from advapi32 is the call Windows uses to log an account on; CloseHandle frees the token it hands back
$sig = '[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token); [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);'
# Compile those two declarations once per PowerShell window
if (-not ('C10.Logon' -as [type])) { Add-Type -Namespace C10 -Name Logon -MemberDefinition $sig }
# The logon provider: 3 is Negotiate, 2 is NTLM only
$prov = @{ Negotiate = 3; NTLM = 2 }[$Package]; $name = @{ 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service' }[$Type]
# Note the time, then make the one logon attempt; the token is closed at once, so nothing runs as the account
$t = Get-Date; $n = $Credential.GetNetworkCredential(); $h = [IntPtr]::Zero
# The attempt itself, and the error code if Windows refused it
$ok = [C10.Logon]::LogonUser($n.UserName, $n.Domain, $n.Password, $Type, $prov, [ref]$h); $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
# Free the token if there is one
if ($ok) { [void][C10.Logon]::CloseHandle($h) }
# Print Windows' answer
if ($ok) { "type $Type ($name, $Package) for $($n.Domain)\$($n.UserName): allowed" } else { "type $Type ($name, $Package) for $($n.Domain)\$($n.UserName): refused, error $err ($((New-Object ComponentModel.Win32Exception $err).Message))" }
# Give the log two seconds, then print this account's 4624 (logged on) or 4625 (failed) events since the attempt
Start-Sleep 2
# Read each event's fields by name from its XML and keep the ones about this account
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = $t } -ErrorAction SilentlyContinue | Sort-Object RecordId | ForEach-Object {
  $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  $el = if ($_.Message -match 'Elevated Token:\s+(\w+)') { ", elevated token $($Matches[1])" } else { '' }
  if ($d.TargetUserName -eq $n.UserName) { '  event {0}: logon type {1}, package {2}{3}{4}' -f $_.Id, $d.LogonType, $d.AuthenticationPackageName, $el, $(if ($_.Id -eq 4625) { ", status $($d.Status)" } else { '' }) } }
'@ | Set-Content -Encoding ASCII logontest.ps1
# Show that this workstation audits logon successes and failures (4624 and 4625 depend on it)
auditpol /get /subcategory:Logon
# Ask for t0-admin's password (Windows' own credential prompt)
$c = Get-Credential -UserName 'NSLAB\t0-admin' -Message 'Password for t0-admin'
# Log t0-admin on here the way a console sign-in does: type 2, Interactive
.\logontest.ps1 -Credential $c -Type 2
# And with NTLM only, the way a network logon by IP address would authenticate: type 3, Network, NTLM
.\logontest.ps1 -Credential $c -Type 3 -Package NTLM
```

Output:

```text
System audit policy

Category/Subcategory                      Setting
Logon/Logoff
  Logon                                   Success and Failure

type 2 (Interactive, Negotiate) for NSLAB\t0-admin: allowed
  event 4624: logon type 2, package Negotiate, elevated token Yes
  event 4624: logon type 2, package Negotiate, elevated token No
type 3 (Network, NTLM) for NSLAB\t0-admin: allowed
  event 4624: logon type 3, package MICROSOFT_AUTHENTICATION_PACKAGE_V1_0, elevated token Yes
```

The workstation audits logon successes and failures, so the record is there. The interactive logon was allowed and logged as type 2, twice: one 4624 with an elevated token and one without. Microsoft's description of event 4624 says an `Elevated Token` of Yes means the session has administrator privileges; an administrator's interactive sign-in produced both kinds here. That pair of events, on a Tier 2 machine, for a Tier 0 account, is the finding: the logon type that leaves the account's credentials in the workstation's memory, where [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)'s dump would find them. The NTLM network logon was allowed too, logged with the NTLM package (`MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`).

### Worked example: the deny rights, tested before they are trusted

The GroupPolicy module has cmdlets for registry settings but none for user rights. They live in the GPO's **security template**, a file named `GptTmpl.inf` in the GPO's folder in SYSVOL. Each computer applies a GPO's settings through a **client-side extension** (CSE), one per kind of setting, and a GPO only carries security settings if Active Directory lists the security extension on it. The block doesn't type either from memory. It reads the Default Domain Controllers Policy, which Windows wrote, takes its template header from there, and finds the security extension's GUID pair by looking each GUID up in the domain controller's registered extensions.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: load the Group Policy cmdlets; the domain's names; the SYSVOL folder that holds every GPO's files
Import-Module GroupPolicy; $d = Get-ADDomain; $dom = $d.DistinguishedName; $sys = "\\$($d.DNSRoot)\SYSVOL\$($d.DNSRoot)\Policies"
# The GroupPolicy module has no cmdlet for user rights; they live in a GPO's security template. Look at one Windows wrote first
$ddcp = Get-GPO -Name 'Default Domain Controllers Policy'
# Read its security template
$tpl = Get-Content "$sys\{$($ddcp.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
# Keep its header: the [Unicode] section's two lines and the [Version] section's three
$head = @($tpl[0..1]) + @($tpl | Select-String '^\[Version\]' -Context 0, 2 | ForEach-Object { $_.Line; $_.Context.PostContext })
# Show the header and the template's interactive logon right
$head; $tpl | Select-String '^SeInteractiveLogonRight' | ForEach-Object { $_.Line }
# Its extension list: GUID pairs telling computers which client-side extensions must read this GPO
$cse = (Get-ADObject "CN={$($ddcp.Id)},CN=Policies,CN=System,$dom" -Properties gPCMachineExtensionNames).gPCMachineExtensionNames; $cse
# Name each pair's first GUID from this machine's registered extensions, and keep the pair named Security
$pair = [regex]::Matches($cse, '\[(\{[^}]+\})(\{[^}]+\})\]') | Where-Object { (Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\$($_.Groups[1].Value)" -ErrorAction SilentlyContinue).'(default)' -eq 'Security' } | ForEach-Object { $_.Value }
# Show it
"security extension pair: $pair"
# Make the new GPO
$gpo = 'NSLAB Tier 0 logon restrictions on workstations'; $g = New-GPO -Name $gpo -Comment 'Domain Admins may not log on to Tier 2 workstations'
# Its security template folder
$sec = "$sys\{$($g.Id)}\Machine\Microsoft\Windows NT\SecEdit"; New-Item -ItemType Directory -Force -Path $sec | Out-Null
# The Domain Admins SID; a user right names a SID with a * in front
$da = (Get-ADGroup 'Domain Admins').SID.Value
# Write the template: the same header, then two rights: Deny log on locally and Deny log on through Remote Desktop Services
$head + '[Privilege Rights]' + "SeDenyInteractiveLogonRight = *$da" + "SeDenyRemoteInteractiveLogonRight = *$da" | Set-Content -Encoding Unicode "$sec\GptTmpl.inf"
# Tell AD the GPO now has computer security settings (the extension pair) and is at version 1
Set-ADObject "CN={$($g.Id)},CN=Policies,CN=System,$dom" -Replace @{ gPCMachineExtensionNames = $pair; versionNumber = 1 }
# Write the same version into the GPO's GPT.INI in SYSVOL, which computers compare with AD
(Get-Content "$sys\{$($g.Id)}\GPT.INI") -replace '^Version=\d+', 'Version=1' | Set-Content "$sys\{$($g.Id)}\GPT.INI"
# Link it to the workstations' OU only
New-GPLink -Name $gpo -Target "OU=Tier 2 Workstations,$dom" | Out-Null
# Read the rights back from Group Policy's own report of the GPO
([xml](Get-GPOReport -Name $gpo -ReportType Xml)).GPO.Computer.ExtensionData.Extension.UserRightsAssignment | ForEach-Object { '{0}: {1}' -f $_.Name, ($_.Member.Name.'#text' -join ', ') }
```

Output:

```text
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
SeInteractiveLogonRight = *S-1-5-9,*S-1-5-32-550,*S-1-5-32-549,*S-1-5-32-548,*S-1-5-32-551,*S-1-5-32-544
[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]
security extension pair: [{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]
SeDenyInteractiveLogonRight: NSLAB\Domain Admins
SeDenyRemoteInteractiveLogonRight: NSLAB\Domain Admins
```

The report Group Policy generated from the new GPO names both rights and Domain Admins. Then the workstation:

On the workstation, as its built-in Administrator:

**Windows PowerShell**

```powershell
# On the workstation, as its LAPS-managed local Administrator: apply computer policy now
Set-Location ~\c10lab; gpupdate /target:computer /force | Out-Null
# The security extension's newest event: 1704 means the GPOs' security settings were applied, 1001 that a template could not be read
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SceCli' } -MaxEvents 1 | ForEach-Object { '{0}  {1}' -f $_.Id, ($_.Message -split "`r?`n")[0] }
# Show the deny rights this workstation now holds (as SIDs)
secedit /export /cfg "$PWD\rights.inf" /areas USER_RIGHTS | Out-Null; Select-String -Path .\rights.inf -Pattern '^SeDeny' | ForEach-Object { $_.Line }
# Ask for t0-admin's password again
$c = Get-Credential -UserName 'NSLAB\t0-admin' -Message 'Password for t0-admin'
# Try the console-style logon again
.\logontest.ps1 -Credential $c -Type 2
```

Output:

```text
1704  Security policy in the Group policy objects has been applied successfully.
SeDenyNetworkLogonRight = Guest
SeDenyInteractiveLogonRight = *S-1-5-21-3727506159-2982025340-189311357-512
SeDenyRemoteInteractiveLogonRight = *S-1-5-21-3727506159-2982025340-189311357-512
type 2 (Interactive, Negotiate) for NSLAB\t0-admin: refused, error 1385 (Logon failure: the user has not been granted the requested logon type at this computer)
  event 4625: logon type 2, package Negotiate, status 0xc000015b
```

Event 1704 from the security extension says the template was applied, and the workstation's own rights now carry the Domain Admins SID in both deny rights. The same interactive logon was refused with error 1385, and event 4625 recorded status `0xc000015b`, which Microsoft's event description gives as "the user has not been granted the requested logon type at this machine".

An earlier run wrote the template's header from a guess, and the workstation's security extension logged event 1001, "Cannot access the template", while `gpupdate` reported nothing wrong and the logon was still allowed. That is why the block copies the header from a template Windows wrote and why this one checks event 1704 before testing.

### Worked example: Protected Users

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: turn on the log where domain controllers record refused Protected Users sign-ins (off by default)
wevtutil sl 'Microsoft-Windows-Authentication/ProtectedUserFailures-DomainController' /e:true
# Show that it is on
wevtutil gl 'Microsoft-Windows-Authentication/ProtectedUserFailures-DomainController' | Select-String 'enabled'
# Put t0-admin in Protected Users
Add-ADGroupMember -Identity 'Protected Users' -Members 't0-admin'
# Show the members
Get-ADGroupMember 'Protected Users' | Select-Object -ExpandProperty SamAccountName
```

Output:

```text
enabled: true
t0-admin
```

On the workstation, as its built-in Administrator:

**Windows PowerShell**

```powershell
# On the workstation, as its LAPS-managed local Administrator: ask for t0-admin's password
Set-Location ~\c10lab; $c = Get-Credential -UserName 'NSLAB\t0-admin' -Message 'Password for t0-admin'
# The NTLM-only network logon that worked before Protected Users
.\logontest.ps1 -Credential $c -Type 3 -Package NTLM
# The same network logon with Negotiate, which uses Kerberos
.\logontest.ps1 -Credential $c -Type 3
```

Output:

```text
type 3 (Network, NTLM) for NSLAB\t0-admin: refused, error 1327 (Account restrictions are preventing this user from signing in. For example: blank passwords aren't allowed, sign-in times are limited, or a policy restriction has been enforced)
  event 4625: logon type 3, package MICROSOFT_AUTHENTICATION_PACKAGE_V1_0, status 0xc000006e
type 3 (Network, Negotiate) for NSLAB\t0-admin: allowed
  event 4624: logon type 3, package Negotiate, elevated token Yes
```

The NTLM-only logon that worked before Protected Users was refused with status `0xc000006e`, an account restriction, and the domain controller's log recorded why (it shows up in the last block below). The same network logon with Negotiate still worked, over Kerberos. Membership didn't stop the account from authenticating; it stopped the account from authenticating with NTLM, which is the protocol an NT hash works with.

### Worked example: looking for what the policy missed

The first policy covered two logon types out of five. This check asks the question the first policy didn't: which other ways could a Tier 0 credential still land on this workstation?

On the workstation, as its built-in Administrator:

**Windows PowerShell**

```powershell
# On the workstation, as its LAPS-managed local Administrator: what else could leave a Tier 0 credential here? Ask for t0-admin's password
Set-Location ~\c10lab; $c = Get-Credential -UserName 'NSLAB\t0-admin' -Message 'Password for t0-admin'
# A scheduled task's logon: type 4, Batch
.\logontest.ps1 -Credential $c -Type 4
# A service's logon: type 5, Service
.\logontest.ps1 -Credential $c -Type 5
# Which local groups hold the batch and service logon rights here (as SIDs)
secedit /export /cfg "$PWD\rights2.inf" /areas USER_RIGHTS | Out-Null; Select-String -Path .\rights2.inf -Pattern '^Se(Batch|Service)LogonRight' | ForEach-Object { $_.Line }
# Services on this workstation that log on as a domain or local user account (not a built-in service account)
Get-CimInstance Win32_Service | Where-Object { $_.StartName -and $_.StartName -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)' } | Format-Table Name, StartName -AutoSize
# Scheduled tasks that run as a named user account, counted per account
Get-ScheduledTask | Where-Object { $_.Principal.UserId -and $_.Principal.UserId -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|S-1-5-(18|19|20))$' -and $_.Principal.LogonType -ne 'Group' } | Group-Object { $_.Principal.UserId } | ForEach-Object { '{0} tasks run as {1}' -f $_.Count, $_.Name }
```

Output:

```text
type 4 (Batch, Negotiate) for NSLAB\t0-admin: allowed
  event 4624: logon type 4, package Negotiate, elevated token Yes
type 5 (Service, Negotiate) for NSLAB\t0-admin: refused, error 1385 (Logon failure: the user has not been granted the requested logon type at this computer)
  event 4625: logon type 5, package Negotiate, status 0xc000015b
SeBatchLogonRight = *S-1-5-32-544,*S-1-5-32-551,*S-1-5-32-559
SeServiceLogonRight = *S-1-5-80-0,*S-1-5-99-0
5 tasks run as jlee
7 tasks run as analyst
```

The batch logon, type 4, was **allowed**. That is the gap: a scheduled task set to run as `t0-admin` on this workstation would sign the account in with a type that leaves reusable credentials, and the deny rights for the console and Remote Desktop do nothing about it. The batch right is held by the local Administrators group (`S-1-5-32-544`) and two other built-in groups, and Domain Admins is in the workstation's Administrators, as the first block showed. The service logon, type 5, was refused, but only because the service logon right is held by the two SIDs shown and neither is a domain group; that refusal rests on nobody granting the right, not on a deny, so it lasts only until someone sets a service to run as the account. The sweep found no service and no scheduled task running as a Tier 0 account: the tasks belong to `jlee`, an ordinary domain user who had signed in before, and to `analyst`.

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: the GPO's names and its security template
Import-Module GroupPolicy; $d = Get-ADDomain; $dom = $d.DistinguishedName; $gpo = 'NSLAB Tier 0 logon restrictions on workstations'
# Find the template file and the GPT.INI through the GPO's ID
$g = Get-GPO -Name $gpo; $sys = "\\$($d.DNSRoot)\SYSVOL\$($d.DNSRoot)\Policies\{$($g.Id)}"; $da = (Get-ADGroup 'Domain Admins').SID.Value
# Add the other three deny rights: as a batch job, as a service, and access this computer from the network
(Get-Content "$sys\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf") + "SeDenyBatchLogonRight = *$da" + "SeDenyServiceLogonRight = *$da" + "SeDenyNetworkLogonRight = *$da" | Set-Content -Encoding Unicode "$sys\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
# Raise the version to 2 in AD and in GPT.INI, so computers see a change
Set-ADObject "CN={$($g.Id)},CN=Policies,CN=System,$dom" -Replace @{ versionNumber = 2 }
# The same number in SYSVOL
(Get-Content "$sys\GPT.INI") -replace '^Version=\d+', 'Version=2' | Set-Content "$sys\GPT.INI"
# Read the rights back from Group Policy's own report
([xml](Get-GPOReport -Name $gpo -ReportType Xml)).GPO.Computer.ExtensionData.Extension.UserRightsAssignment | ForEach-Object { '{0}: {1}' -f $_.Name, ($_.Member.Name.'#text' -join ', ') }
# The domain controller's record of the refused NTLM sign-in (event 100)
Get-WinEvent -LogName 'Microsoft-Windows-Authentication/ProtectedUserFailures-DomainController' -ErrorAction SilentlyContinue | ForEach-Object { 'event {0}: {1}' -f $_.Id, (($_.Message -split "`r?`n" | Where-Object { $_.Trim() }) -join ' | ') }
```

Output:

```text
SeDenyBatchLogonRight: NSLAB\Domain Admins
SeDenyInteractiveLogonRight: NSLAB\Domain Admins
SeDenyNetworkLogonRight: NSLAB\Domain Admins
SeDenyRemoteInteractiveLogonRight: NSLAB\Domain Admins
SeDenyServiceLogonRight: NSLAB\Domain Admins
event 100: NTLM authentication failed because the account was a member of the Protected User group. | Account Name: t0-admin | Device Name: STUDENT | Error Code: 0xC000006E
```

On the workstation, as its built-in Administrator:

**Windows PowerShell**

```powershell
# On the workstation, as its LAPS-managed local Administrator: apply computer policy now
Set-Location ~\c10lab; gpupdate /target:computer /force | Out-Null
# Ask for t0-admin's password
$c = Get-Credential -UserName 'NSLAB\t0-admin' -Message 'Password for t0-admin'
# Try each logon type again: 2, 3, 4 and 5
foreach ($ty in 2, 3, 4, 5) { .\logontest.ps1 -Credential $c -Type $ty }
```

Output:

```text
type 2 (Interactive, Negotiate) for NSLAB\t0-admin: refused, error 1385 (Logon failure: the user has not been granted the requested logon type at this computer)
  event 4625: logon type 2, package Negotiate, status 0xc000015b
type 3 (Network, Negotiate) for NSLAB\t0-admin: refused, error 1385 (Logon failure: the user has not been granted the requested logon type at this computer)
  event 4625: logon type 3, package Negotiate, status 0xc000015b
type 4 (Batch, Negotiate) for NSLAB\t0-admin: refused, error 1385 (Logon failure: the user has not been granted the requested logon type at this computer)
  event 4625: logon type 4, package Negotiate, status 0xc000015b
type 5 (Service, Negotiate) for NSLAB\t0-admin: refused, error 1385 (Logon failure: the user has not been granted the requested logon type at this computer)
  event 4625: logon type 5, package Negotiate, status 0xc000015b
```

With all five rights, every logon type was refused with `0xc000015b`, the network logon included. The domain controller's event 100 in the ProtectedUserFailures log names the account, the workstation and the error code `0xC000006E`, the record of the refused NTLM attempt from the Protected Users test. Restoring the three snapshots undid everything in the run, including the schema change.

Denying the network logon has a cost worth knowing before you copy it: Domain Admins can no longer manage the workstation remotely either. That is the tier model working as intended. Tier 2 machines are managed by Tier 2 admins, and with LAPS, by the workstation's own administrator account.

But who reads that account's password? In this run, only Domain Admins could decrypt it, so a Domain Admin would have to read every password out to the help desk. Give the job to a group of its own, for the workstations only:

- Make a group, for example `LAPS Tier 2 Readers`, and put the help desk's admin accounts in it.
- In a LAPS policy linked to the workstation OU only, set `ADPasswordEncryptionPrincipal` to that group. This decides who can decrypt. The servers keep the default, Domain Admins.
- Give the group read permission on the workstation OU with `Set-LapsADReadPasswordPermission`. Microsoft notes that reading and decrypting are separate, so the group needs both.
- Record each read. `Set-LapsADAuditing` turns on auditing of the LAPS attributes for an OU, and a read then shows as event 4662 on the domain controller.
- Account Operators can change ordinary groups by default, and this is one. So keep Account Operators empty, or its members can add themselves to the readers.

The run of December 7 didn't have these settings. The run of December 31 did: "Finish the workstation" above has the commands and their output.

### What a defender watches for

Two events carry most of this. A 4624 on a workstation for a member of a Tier 0 group, with logon type 2, 4, 5, 8, 9 or 10, is a tier violation whatever the reason; a 4625 with status `0xc000015b` for the same accounts is the policy working, and repeated ones show someone or something still trying. On domain controllers, the ProtectedUserFailures log (off by default) records Protected Users members refused NTLM or weak Kerberos. For LAPS, event 10018 on each machine is the backup succeeding, and a machine with no recent 10018 and an expired `msLAPS-PasswordExpirationTime` is one that has stopped rotating; Try it Part 2 checks for exactly that.

### Check your understanding

4. Why did the run test logons with `LogonUser` instead of signing in at the workstation's console as `t0-admin`?
5. After the first deny GPO, which logon type still let `t0-admin` land on the workstation in a way that leaves reusable credentials, and why did the rights for the console and Remote Desktop not cover it?
6. Protected Users refused the NTLM logon but allowed the Negotiate one. Why is that still a useful control against pass-the-hash?

## Common mistakes

**Turning on LAPS without encryption, and reading only the OU.** The clear-text attribute is readable by every entry with full control on the computer object, and in this run that included Account Operators, which `Find-LapsADExtendedRights` on the OU didn't show. Turn encryption on, and read the computer object's own access list too.

**Checking that LAPS ran, and not which account it manages.** Event 10018 says a password was saved. It doesn't say the shared account is covered. In the run of December 7 `analyst` kept its old password and its administrator rights. List the enabled local administrators again after LAPS, and manage or remove every one.

**Writing two deny rights and trusting `gpupdate`.** The batch logon stayed open: Microsoft's Appendix F and CISA CM0094 list all five rights. And a bad template fails quietly: `gpupdate` finished, the security extension logged event 1001, and the logon was still allowed. Check event 1704 and the machine's own rights.

**Putting the built-in Administrator or service accounts in Protected Users.** Microsoft warns against adding service and computer accounts, and its restrictions can't be bypassed; test with a dedicated account first, as the run did.

**Leaving yourself no way in.** Once Domain Admins are denied on workstations, the LAPS-managed local administrator is the way in. Turn it on and know how to read its password before you apply the deny rights.

## Try it

This exercise takes about 40 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/tiers`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: Which logons broke the tier rule?**

Purpose: turn logon events into tier verdicts, the way a weekly review would.

Do: write this run's events for `t0-admin` on the workstation, plus four made-up ones, and run a short script that applies the rule from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4) to each. Which rows are violations, and which control closed each one in the run?

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/tiers && cd ~/mClab/tiers
# Write logons.csv: the run's logon events for t0-admin on the workstation, plus made-up rows labeled sample
cat > logons.csv <<'CSV'
source,host,host_tier,account,account_tier,event,type,status
run,STUDENT,2,t0-admin,0,4624,2,
run,STUDENT,2,t0-admin,0,4624,2,
run,STUDENT,2,t0-admin,0,4624,3,
run,STUDENT,2,t0-admin,0,4625,2,0xc000015b
run,STUDENT,2,t0-admin,0,4625,3,0xc000006e
run,STUDENT,2,t0-admin,0,4624,3,
run,STUDENT,2,t0-admin,0,4624,4,
run,STUDENT,2,t0-admin,0,4625,5,0xc000015b
run,STUDENT,2,t0-admin,0,4625,2,0xc000015b
run,STUDENT,2,t0-admin,0,4625,3,0xc000015b
run,STUDENT,2,t0-admin,0,4625,4,0xc000015b
run,STUDENT,2,t0-admin,0,4625,5,0xc000015b
sample,ws-0177,2,jdoe-t1,1,4624,10,
sample,ws-0142,2,helpdesk-t2,2,4624,2,
sample,srv-app01,1,jdoe-t0,0,4624,3,
sample,dc01,0,jdoe,2,4624,3,
CSV
# Write tiercheck.py: one verdict per row, using Lesson 11.4's rule (types 2, 4, 5, 8, 9 and 10 leave reusable credentials)
cat > tiercheck.py <<'PY'
import csv
REUSABLE = {'2': 'Interactive', '4': 'Batch', '5': 'Service', '8': 'NetworkCleartext', '9': 'NewCredentials', '10': 'RemoteInteractive'}
REFUSED = {'0xc000015b': 'logon type not granted (a deny right or no allow right)', '0xc000006e': 'account restriction (Protected Users refuses NTLM)'}
for r in csv.DictReader(open('logons.csv')):
    a, h = int(r['account_tier']), int(r['host_tier'])
    if r['event'] == '4625':
        verdict = 'refused: ' + REFUSED.get(r['status'], r['status'])
    elif a < h and r['type'] in REUSABLE:
        verdict = 'VIOLATION: Tier %d credential left on a Tier %d machine (%s)' % (a, h, REUSABLE[r['type']])
    elif a < h:
        verdict = 'ok: type %s leaves no reusable credential' % r['type']
    else:
        verdict = 'ok: not a higher-tier account on a lower-tier machine'
    print('%-8s %-10s %-12s %s type %-2s %s' % (r['source'], r['host'], r['account'], r['event'], r['type'], verdict))
PY
# Run it
python3 tiercheck.py
```

Expected:

```text
run      STUDENT    t0-admin     4624 type 2  VIOLATION: Tier 0 credential left on a Tier 2 machine (Interactive)
run      STUDENT    t0-admin     4624 type 2  VIOLATION: Tier 0 credential left on a Tier 2 machine (Interactive)
run      STUDENT    t0-admin     4624 type 3  ok: type 3 leaves no reusable credential
run      STUDENT    t0-admin     4625 type 2  refused: logon type not granted (a deny right or no allow right)
run      STUDENT    t0-admin     4625 type 3  refused: account restriction (Protected Users refuses NTLM)
run      STUDENT    t0-admin     4624 type 3  ok: type 3 leaves no reusable credential
run      STUDENT    t0-admin     4624 type 4  VIOLATION: Tier 0 credential left on a Tier 2 machine (Batch)
run      STUDENT    t0-admin     4625 type 5  refused: logon type not granted (a deny right or no allow right)
run      STUDENT    t0-admin     4625 type 2  refused: logon type not granted (a deny right or no allow right)
run      STUDENT    t0-admin     4625 type 3  refused: logon type not granted (a deny right or no allow right)
run      STUDENT    t0-admin     4625 type 4  refused: logon type not granted (a deny right or no allow right)
run      STUDENT    t0-admin     4625 type 5  refused: logon type not granted (a deny right or no allow right)
sample   ws-0177    jdoe-t1      4624 type 10 VIOLATION: Tier 1 credential left on a Tier 2 machine (RemoteInteractive)
sample   ws-0142    helpdesk-t2  4624 type 2  ok: not a higher-tier account on a lower-tier machine
sample   srv-app01  jdoe-t0      4624 type 3  ok: type 3 leaves no reusable credential
sample   dc01       jdoe         4624 type 3  ok: not a higher-tier account on a lower-tier machine
```

If it differs: rerun the whole block, which writes the data file and the script again.

**Part 2: Is every machine's LAPS password fresh?**

Purpose: find the machines LAPS isn't protecting.

Do: write this run's two LAPS records plus four made-up machines, then run the script. Which machines would you chase, and what would you check first? The script flags a missing password, an expired one and one stored in clear text.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/tiers && cd ~/mClab/tiers
# Write laps.csv: the run's two LAPS records (as Get-LapsADPassword showed them) plus made-up rows labeled sample
cat > laps.csv <<'CSV'
source,computer,ou,updated,expires,stored_as
run,STUDENT,Tier 2 Workstations,2026-12-07 15:21,2027-01-06 15:21,EncryptedPassword
run,NSLAB-SRV01,Tier 1 Servers,2026-12-07 15:21,2027-01-06 15:21,EncryptedPassword
sample,ws-0177,Tier 2 Workstations,,,
sample,ws-0201,Tier 2 Workstations,2026-10-21 09:02,2026-11-20 09:02,EncryptedPassword
sample,ws-0230,Tier 2 Workstations,2026-12-01 13:40,2026-12-31 13:40,Password
sample,srv-app01,Tier 1 Servers,2026-11-30 22:15,2026-12-30 22:15,EncryptedPassword
CSV
# Write lapscheck.py: for each computer, is there a LAPS password, is it past its expiry, and is it stored encrypted?
cat > lapscheck.py <<'PY'
import csv
from datetime import datetime
NOW = datetime(2026, 12, 7, 16, 0)
for r in csv.DictReader(open('laps.csv')):
    if not r['updated']:
        status = 'NO LAPS PASSWORD in AD'
    else:
        exp = datetime.strptime(r['expires'], '%Y-%m-%d %H:%M')
        if exp < NOW:
            status = 'EXPIRED %d days ago: the machine has not rotated it' % (NOW - exp).days
        elif r['stored_as'] != 'EncryptedPassword':
            status = 'CLEAR TEXT: anyone who can read the attribute can read the password'
        else:
            status = 'ok, expires in %d days' % (exp - NOW).days
    print('%-7s %-12s %-20s %s' % (r['source'], r['computer'], r['ou'], status))
PY
# Run it
python3 lapscheck.py
```

Expected:

```text
run     STUDENT      Tier 2 Workstations  ok, expires in 29 days
run     NSLAB-SRV01  Tier 1 Servers       ok, expires in 29 days
sample  ws-0177      Tier 2 Workstations  NO LAPS PASSWORD in AD
sample  ws-0201      Tier 2 Workstations  EXPIRED 17 days ago: the machine has not rotated it
sample  ws-0230      Tier 2 Workstations  CLEAR TEXT: anyone who can read the attribute can read the password
sample  srv-app01    Tier 1 Servers       ok, expires in 23 days
```

If it differs: rerun the whole block, which writes `laps.csv` and `lapscheck.py` again.

**Part 3: Run the pair yourself (optional, lab domain)**

Purpose: reproduce LAPS, the deny rights, Protected Users and the gap on your own domain.

Do: take powered-off snapshots of the domain controller, the member server and the Windows 11 VM, start them, and run the lesson's blocks in order on the machine each names, switching to the workstation's built-in Administrator where the second half says. Then restore all three snapshots.

Expected: the same shape: no LAPS policy before and event 10018 after on both machines; two different passwords, stored encrypted; Account Operators with full control on the computer object; type 2 allowed and then refused with `0xc000015b`; NTLM refused with `0xc000006e` after Protected Users; batch still allowed until the last three rights; every type refused at the end. Your times, SIDs and computer names will differ.

If it differs: if `Update-LapsADSchema` fails, your account isn't in Schema Admins. If the workstation's events show no 10018, check that `gpupdate` reached it and that the GPO is linked to the workstation's OU. If the logon is still allowed after the deny GPO, read the newest SceCli event: 1001 means the template is wrong.

## Summary

- The workstation had no LAPS policy and a disabled built-in administrator with no password date; the server's built-in administrator password dated from its build. LAPS event 10024 said the policy was disabled on both.
- One schema update added 7 LAPS attributes; self-write on two new tier OUs and one GPO (back up to AD, encrypted, 30 days) gave both machines' built-in administrators different passwords, saved in AD before the local account (10018, then 10020).
- After the first run the workstation's `analyst` account kept its old password and its administrator rights, because LAPS manages one account. The second run took it out of Administrators, after a sign-in with the LAPS password had worked. The shared password is gone only when every enabled local administrator is managed by LAPS or removed.
- The computer object's access list showed Account Operators with full control, which the OU-level tool missed; encryption kept that from becoming a readable password.
- A Tier 0 account's interactive logon on the workstation was allowed, then refused by the deny rights (`0xc000015b`); Protected Users refused its NTLM logon (`0xc000006e`, event 100 on the domain controller).
- A sweep of the other logon types found the batch logon still allowed after the first policy. All five deny rights closed every logon type.

### Key terms

- **Windows LAPS:** The Local Administrator Password Solution built into Windows, which sets a random password on one local administrator account per machine, backs it up to Active Directory or Microsoft Entra ID, and rotates it.
- **LAPS encryption principal:** The group named in `ADPasswordEncryptionPrincipal` (Domain Admins by default), the only accounts that can decrypt a LAPS password stored encrypted in Active Directory.
- **Deny logon rights:** The five user rights (locally, through Remote Desktop Services, as a batch job, as a service, from the network) that refuse one logon type each and override the matching allow right.
- **Security template:** The `GptTmpl.inf` file in a GPO's SYSVOL folder that holds its security settings, user rights among them.
- **Client-side extension:** The component on each computer that applies one kind of GPO setting; a GPO lists the extensions it needs by GUID in Active Directory.

## Check your answers

1. **Because enabling the account later gives it a unique password at once, instead of a blank or shared one.** LAPS manages the password whether or not the account is enabled, so the account is safe to turn on when it's needed, as this run did in the second half of the lesson.
2. **It made the finding harmless for now.** Account Operators can read the encrypted attribute, but only the encryption principal (Domain Admins) can decrypt it. Without encryption the password would be in `msLAPS-Password` in clear text, and that same full-control entry would read it.
3. **The cycle started by `gpupdate`.** Windows LAPS responds to Group Policy change notifications, so applying the new GPO started a cycle that changed the password before the block's own `Invoke-LapsPolicyProcessing` ran.
4. **Because a console sign-in as a Tier 0 account on a workstation is the very thing being prevented, and a real one would leave the credential there.** `LogonUser` asks for exactly one logon of one type, gets Windows' answer and the matching 4624 or 4625, and closes the token at once, so nothing runs as the account. It also tests types a console can't, such as batch and service.
5. **Type 4, Batch.** The console and Remote Desktop rights refuse types 2 and 10 only; each logon type has its own right. Batch logons were allowed through the workstation's Administrators group, which contains Domain Admins, until `SeDenyBatchLogonRight` was added.
6. **Because pass-the-hash works with NTLM.** [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) showed that an NTLM response can be made from the NT hash alone. Kerberos still needs a ticket, and Protected Users also stops the machine from caching the account's NT hash, so a member's hash is neither left behind nor accepted by NTLM.

**Try it answers.**

1. Part 1: the run's rows show three verdicts: the two type 2 events and the type 4 event before the full policy are violations (a Tier 0 credential left on a Tier 2 machine), the network logons are not (type 3 leaves nothing reusable), and every 4625 is the control working. In the samples, `jdoe-t1`'s Remote Desktop session on `ws-0177` is a violation; `jdoe` on `dc01` is "ok" for credentials, but a real review would still ask why a Tier 2 account can sign in to a domain controller at all.
2. Part 2: both run machines are fine. `ws-0177` has no LAPS password (check the GPO reaches its OU and its self-write permission), `ws-0201` expired weeks ago (the machine is off or can't reach a domain controller; find its last event 10018), and `ws-0230` stores its password in clear text (its policy has encryption off).
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 7, 2026, and January 1, 2027 where a source says so. The lab run was on December 7, 2026 on the course's lab domain: DC01 (Windows Server 2025 Standard Evaluation, build 26100, domain and forest functional level 2025), NSLAB-SRV01 (Windows Server 2025 Standard Evaluation, build 26100) and the Windows 11 VM (Windows 11 Pro, build 26300), on the host-only network with no route out. Every block above ran from powered-off snapshots and every output is copied from that run, with one exception: the block that prints the workstation's LAPS password ran as the same cmdlet into a file, never shown. The blocks under "Finish the workstation" ran on December 31, 2026, on the same three VMs, after the blocks before them; a script gave the help desk account's password at the prompts. Letting LAPS manage `analyst` was not run, and the second half was not repeated after `analyst` was removed. The LAPS policy value names were read from `LAPS.admx` on DC01; the cmdlets' parameters from `Get-Command -Syntax` there.

- Microsoft Learn, [Get started with Windows LAPS and Windows Server Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-scenarios-windows-server-active-directory) (read December 21, 2026): the setup steps and cmdlets, `BackupDirectory` 2, domain functional level 2016 or later for encryption, Domain Admins as the default `ADPasswordEncryptionPrincipal`, read permission alone not enough to decrypt, hourly processing and Group Policy change notifications, event 10018.
- Microsoft Learn, [Windows LAPS schema extensions reference](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference) (read December 21, 2026): the seven `msLAPS-*` attributes, the `ms-LAPS-Encrypted-Password-Attributes` extended right, and `msLAPS-CurrentPasswordVersion` described as added with the first Windows Server 2025 domain controller.
- Microsoft Learn, [Configure policy settings for Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings): the four policy roots and their order, no mixing between roots, `PasswordAgeDays` from 1 to 365 days; `AdministratorAccountName` and `ADPasswordEncryptionPrincipal` and their defaults (checked January 1, 2027).
- Microsoft Learn, [Use Windows LAPS PowerShell cmdlets](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-powershell): what each LAPS cmdlet does, `Set-LapsADAuditing` among them (checked January 1, 2027).
- Microsoft Learn, [Get-LapsADPassword](https://learn.microsoft.com/en-us/powershell/module/laps/get-lapsadpassword) and [Set-LapsADAuditing](https://learn.microsoft.com/en-us/powershell/module/laps/set-lapsadauditing) (checked January 1, 2027): reading and decrypting as another account, `DecryptionStatus`, and auditing an OU.
- Microsoft Learn, [Local accounts](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts) (checked January 1, 2027): a local account that signs in over the network gets a standard user token.
- Microsoft Learn, [Active Directory security groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups) (checked January 1, 2027): what Account Operators can change.
- Microsoft Learn, [Deny log on locally](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/deny-log-on-locally): `SeDenyInteractiveLogonRight`, and the deny right superseding Allow log on locally.
- Microsoft Learn, [Account Rights Constants](https://learn.microsoft.com/en-us/windows/win32/secauthz/account-rights-constants): the five deny-logon constants and the logon type each refuses.
- Microsoft Learn, [Appendix F: Securing Domain Admins Groups in Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory), and CISA, [Restrict Domain Admin User Rights and Monitor Protected Users on Workstations, CM0094](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0094): Domain Admins in all five deny rights on workstations and member servers.
- Microsoft Learn, [Protected Users security group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group): no cached verifier, no NTLM, the ProtectedUserFailures-DomainController log and its event 100.
- Microsoft Learn, [LogonUserExExW function](https://learn.microsoft.com/en-us/windows/win32/secauthn/logonuserexexw) and [LogonUserW function](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonuserw): the logon types and providers (WINNT50 Negotiate, WINNT40 NTLM).
- Microsoft, [Event 529 (older Windows): Logon Failure, the user has not been granted the requested logon type at this machine](https://technet.microsoft.com/en-us/library/cc957134.aspx): the failure reason that event 4625 reports with status `0xC000015B` (the run's error 1385 carries the same text).
- Microsoft Learn, [4624(S): An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624): the logon types and the `Elevated Token` field.

---

---

Previous: [Closing name fallback and NTLM relay](C-09_closing-name-fallback-and-ntlm-relay.md) (Lesson C.9)

[Elective C overview](00_Module_overview.md)

Next: [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11)
