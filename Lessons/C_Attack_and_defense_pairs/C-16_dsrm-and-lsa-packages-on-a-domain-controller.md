# Lesson C.16: DSRM and LSA packages on a domain controller

Elective C: Attack and defense pairs · about 80 minutes · status: reviewed · facts checked 2026-12-10

## Why this matters

The lessons from [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) to [Delegation settings and the tickets they leave](C-15_delegation-settings-and-the-tickets-they-leave.md) (Lesson C.15) read settings that live in the directory: access lists, replication rights, templates, Group Policy rights and delegation. This lesson reads two settings that live on the domain controller itself, in one registry key, `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`. Neither shows up in a review of the directory, and both are on attackers' lists of ways to keep a hold on a domain after they've had administrator rights once.

The first decides when the domain controller's **DSRM administrator**, a local account with a password set when the server was promoted, may log on. By default it can't, unless the server is started in a special repair mode. One registry value lets it log on at any time. The second is the list of packages the Local Security Authority (LSA) loads at boot, each **security support provider (SSP)** among them. A DLL on that list runs inside LSASS, where ATT&CK says it can see the passwords of users who sign in. A third technique, **Skeleton Key**, patches LSASS's memory on a domain controller so that one extra password works for every account.

This lesson installs none of them. It plants two inert settings inside a snapshot of the lab's domain controller: the DSRM logon value set to "any time", and a package entry that names a DLL that doesn't exist. It finds them with a short sweep, restarts the server to see what the LSA did with the entry, removes both, turns on the control that keeps unsigned code out of LSASS, and proves it is on. Skeleton Key is covered from the logs a defender would read; nothing in the lab touches LSASS's memory.

## Before you start

This lesson builds on these:

- The Security log, audit subcategories and reading events with `Get-WinEvent`, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5), and Sysmon's process access and image load events.
- LSA protection and the `RunAsPPL` value, which you read in [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7), and [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3), which tested what it refuses on the Windows 11 VM.
- Domain controllers, and why owning one means owning the domain, from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).
- Negotiate, Kerberos and NTLM as the packages Windows signs users in with, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- Tier 0 and the attacks that end a domain, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab you need the lab domain controller from Mission 11 Part 2. Take a powered-off snapshot of it before you start; restoring it is the undo for everything here. Every block runs on the domain controller in a PowerShell window opened as Administrator, signed in as a domain administrator. The lesson restarts the domain controller twice. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

The domain controller's one-hour limit from [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) applies.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Say what the DSRM administrator is, what each value of `DsrmAdminLogonBehavior` allows, and which events record a change to it or to the DSRM password.
- Read the LSA's package lists and check every entry against an allow list and its file's signature, with a sweep that needs no extra tools.
- Use events 4657 and 4622 to see who changed the LSA key and what the LSA actually loaded at boot, and say what each of them can't show.
- Turn on LSA protection on a domain controller, prove it with WinInit event 12, and name the signals that would point to a Skeleton Key.

## Who can log on to a domain controller as its DSRM administrator

### The problem

Northstar's domain controllers were built by a contractor who "made sure the restore account always works, in case the domain breaks". Nobody knows what that meant in practice. The security lead wants to know whether any domain controller lets its restore account sign in while the domain is running, and whether anyone would notice if that changed.

### The DSRM administrator and DsrmAdminLogonBehavior

**Directory Services Restore Mode (DSRM)** is a way of starting a domain controller with its directory database offline, so it can be repaired or restored from a backup. Microsoft's page on it says that in this mode the server works as a member server, not a domain controller, and that you log on with the local Administrator account and the DSRM password set when AD DS was installed. That account is the DSRM administrator. Its password isn't a domain password: Microsoft's restartable AD DS guide says it isn't checked against any password policy.

The same guide documents one registry value that decides when that account may log on while the server is started normally, `DsrmAdminLogonBehavior` in the `Lsa` key. The DSRM administrator can always log on in DSRM; the value only changes the normal case:

- **0**, the default: the DSRM administrator can't log on. Only domain accounts can.
- **1**: it can log on only while the AD DS service is stopped, for example during maintenance on a domain controller with no other domain controller to reach.
- **2**: it can log on at any time. Microsoft says this isn't recommended, because the password isn't checked against any password policy.

So value 2 turns a repair account, with a password that may be old and simple, into a local administrator that works whenever the server is up. That is why it is on attackers' lists: someone who has once run as an administrator on a domain controller can set the value, and the DSRM password with it, and keep a way back in that no domain password change removes. Two events matter. 4794 on a domain controller records an attempt to set the DSRM administrator's password, and Microsoft's page for it says to always monitor it and alert when it occurs. A change to the registry value itself is event 4657, but only if the key has an audit entry for it, which the lab adds first.

![DsrmAdminLogonBehavior's three values: 0, the default, the DSRM administrator can't log on normally; 1, only while AD DS is stopped; 2, at any time, a back door no domain password change removes. Event 4794 records an attempt to set the DSRM password and event 4657 a change to the value, if audited.](assets/c-16-dsrm-values.svg)

### Worked example: the starting state

This block reads the `Lsa` key: the three package lists the second half of the lesson uses, LSA protection and the DSRM value, then the second package list under `OSConfig` and the two audit subcategories this lesson needs.

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force "$HOME\c16" | Out-Null; Set-Location "$HOME\c16"
# The registry key that tells the LSA what to load and how the DSRM administrator may log on
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
# The package lists, LSA protection and the DSRM logon setting, as this domain controller holds them now
Get-ItemProperty $k | Select-Object 'Security Packages', 'Authentication Packages', 'Notification Packages', RunAsPPL, DsrmAdminLogonBehavior | Format-List
# The second security package list, under OSConfig (it may be missing)
"OSConfig Security Packages: $((Get-ItemProperty "$k\OSConfig" -Name 'Security Packages' -ErrorAction SilentlyContinue).'Security Packages')"
# The audit subcategories that would record a package load or a registry change
auditpol /get /subcategory:"Security System Extension","Registry" | Select-String 'Extension|Registry'
```

```text
Security Packages       : {""}
Authentication Packages : {msv1_0}
Notification Packages   : {scecli}
RunAsPPL                : 0
DsrmAdminLogonBehavior  :



OSConfig Security Packages:

  Security System Extension               No Auditing
  Registry                                No Auditing
```

`DsrmAdminLogonBehavior` isn't set, which means the default, 0. `RunAsPPL` is 0: LSA protection is off on this domain controller, unlike the Windows 11 VM in [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3). The `Security Packages` list holds one entry made of two double-quote characters, which names no DLL. Neither audit subcategory is on, so a change to these values right now would leave no event at all.

### Worked example: auditing on, then two plants

First the auditing. Audit Security System Extension records each package the LSA loads (4622). Audit Registry records value changes (4657), but Microsoft's page for 4657 says it is written only if "Set Value" auditing is in the key's own audit list (SACL), so the block adds that entry for Everyone on the `Lsa` key. Then the two plants: **D**, the DSRM value set to 2, and **P**, a package named `nslabpkg` added to the security package list. No file by that name exists on the server; the LSA has nothing to load.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c16"
# The LSA registry key
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
# First the auditing: record each package the LSA loads (4622) and registry changes on audited keys (4657)
auditpol /set /subcategory:"Security System Extension","Registry" /success:enable | Out-Null
# An audit entry on the LSA key: any account that sets a value there, on this key only
$acl = Get-Acl $k -Audit
# Everyone, the SetValue right, this key only, on success
$acl.AddAuditRule((New-Object Security.AccessControl.RegistryAuditRule('Everyone', 'SetValue', 'None', 'None', 'Success')))
# Write the audit entry back
Set-Acl $k $acl
# Plant D: the DSRM administrator may log on at any time, not only in Directory Services Restore Mode
New-ItemProperty $k -Name DsrmAdminLogonBehavior -PropertyType DWord -Value 2 -Force | Out-Null
# Plant P: a security package named nslabpkg added to the list the LSA loads at startup (no nslabpkg.dll exists anywhere)
Set-ItemProperty $k -Name 'Security Packages' -Type MultiString -Value (@((Get-ItemProperty $k).'Security Packages') + 'nslabpkg' | Where-Object { $_ })
# Show both values as the registry now holds them
Get-ItemProperty $k | Select-Object 'Security Packages', DsrmAdminLogonBehavior | Format-List
```

```text
Security Packages      : {"", nslabpkg}
DsrmAdminLogonBehavior : 2
```

### Worked example: the sweep

`lsasweep.ps1` is the check to keep. For every name in the three package lists and the `OSConfig` list, it looks for `NAME.dll` in System32 and asks Windows for its Authenticode signature; a missing file, or one not validly signed by Microsoft, is a finding. Then it checks `RunAsPPL` and `DsrmAdminLogonBehavior`, and lists the last day's 4657 and 4794 events. It skips the two-quote placeholder.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c16"
# Write lsasweep.ps1: what the LSA loads, whether LSASS runs protected, the DSRM logon setting, and the events that record changes to them
@'
# lsasweep.ps1: the LSA's package lists, LSA protection, the DSRM administrator's logon setting, and recent changes
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
# Read the key's values once
$p = Get-ItemProperty $k
# The report rows start empty
$rows = @()
# Every package name in the three lists here and the OSConfig list
$lists = [ordered]@{ 'Security Packages' = $p.'Security Packages'; 'Authentication Packages' = $p.'Authentication Packages'; 'Notification Packages' = $p.'Notification Packages'; 'OSConfig Security Packages' = (Get-ItemProperty "$k\OSConfig" -ErrorAction SilentlyContinue).'Security Packages' }
# Go through each list by name
foreach ($l in $lists.Keys) {
  # Each name in that list, skipping empty entries and the placeholder "" that means an empty list
  foreach ($n in @($lists[$l]) | Where-Object { $_ -and $_ -ne '""' }) {
    # The LSA loads NAME.dll from System32
    $f = "$env:windir\System32\$($n -replace '\.dll$', '').dll"
    # Missing file, or a file not signed by Microsoft, is a finding
    $sig = if (Test-Path $f) { Get-AuthenticodeSignature $f } else { $null }
    # The verdict for this name
    $v = if (-not $sig) { 'FINDING: no such DLL in System32' } elseif ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { "FINDING: $($sig.Status), $($sig.SignerCertificate.Subject)" } else { 'ok: signed by Microsoft' }
    # One row per package
    $rows += [pscustomobject]@{ Check = $l; Value = $n; Verdict = $v }
  }
}
# LSA protection: 1 or 2 means LSASS starts as a protected process
$rows += [pscustomobject]@{ Check = 'RunAsPPL'; Value = "$($p.RunAsPPL)"; Verdict = $(if ($p.RunAsPPL -in 1, 2) { 'ok: LSA protection on' } else { 'FINDING: LSA protection off' }) }
# The DSRM administrator's logon: missing or 0 means only in Directory Services Restore Mode
$rows += [pscustomobject]@{ Check = 'DsrmAdminLogonBehavior'; Value = "$($p.DsrmAdminLogonBehavior)"; Verdict = $(switch ("$($p.DsrmAdminLogonBehavior)") { '' { 'ok: not set (0)' } '0' { 'ok: 0' } '1' { 'note: 1, only while AD DS is stopped' } default { 'FINDING: the DSRM administrator may log on at any time' } }) }
# Recent changes: 4657 on the LSA key (needs the audit entry) and 4794 (DSRM password set) in the last day
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4657, 4794; StartTime = (Get-Date).AddDays(-1) } -ErrorAction SilentlyContinue | Sort-Object TimeCreated) {
  # The event's named fields
  $h = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = "$($_.'#text')".Trim() }
  # One row per event
  $rows += [pscustomobject]@{ Check = "event $($e.Id)"; Value = $(if ($e.Id -eq 4657) { "$($h.ObjectValueName) = $($h.NewValue -replace '\s+', ' ')" } else { 'DSRM password set' }); Verdict = "$($e.TimeCreated.ToString('HH:mm:ss')) by $($h.SubjectUserName)" }
}
# Print the rows
$rows | Format-Table -AutoSize | Out-String -Width 200
'@ | Set-Content -Encoding UTF8 .\lsasweep.ps1
# Run the sweep
.\lsasweep.ps1
```

```text
Check                   Value                           Verdict
-----                   -----                           -------
Security Packages       nslabpkg                        FINDING: no such DLL in System32
Authentication Packages msv1_0                          ok: signed by Microsoft
Notification Packages   scecli                          ok: signed by Microsoft
RunAsPPL                0                               FINDING: LSA protection off
DsrmAdminLogonBehavior  2                               FINDING: the DSRM administrator may log on at any time
event 4657              DsrmAdminLogonBehavior = 2      16:22:07 by Administrator
event 4657              Security Packages = ""*nslabpkg 16:22:07 by Administrator
```

Both plants are findings, and so is LSA protection being off. The two 4657 rows show each change, the account and the second it happened. The value for `Security Packages` reads `""*nslabpkg` because 4657 writes a multi-string value with a `*` between its entries; the event's own text says so.

### Check your understanding

1. On a domain controller started normally, which accounts can log on when `DsrmAdminLogonBehavior` is 0, and what does 2 add?
2. Why is the DSRM administrator's password a weaker credential than a domain administrator's, according to Microsoft?
3. The lab turned on Audit Registry before planting anything. Why wasn't that enough on its own to record the change?

## What the LSA loads on a domain controller, and keeping it signed

### The problem

The same contractor installed "a password sync agent" on two domain controllers years ago and later removed it. The security lead wants to know what LSASS loads on each domain controller today, whether any of it isn't Microsoft's, and whether a new entry would be noticed.

### Packages in LSASS, and Skeleton Key

The LSA loads its packages into LSASS at boot. The `Lsa` key holds the lists: `Security Packages` (the SSPs), `Authentication Packages` (here `msv1_0`, NTLM) and `Notification Packages` (here `scecli`). ATT&CK's T1547.005, Security Support Provider, says SSP DLLs loaded into the LSA have access to the encrypted and plaintext passwords stored in Windows, such as a signed-in user's domain password, and that an attacker can add one to `Security Packages` or `OSConfig\Security Packages` to have it load at the next boot or when a program calls `AddSecurityPackage`. On a domain controller, the users who sign in are domain administrators.

Microsoft's page for event 4622 says it is logged each time the LSA loads a security package, and recommends checking the names it reports against an allow list. That is the record of what actually loaded, as opposed to what the registry lists.

**Skeleton Key** is the in-memory version. ATT&CK's T1556.001 describes it as a patch to LSASS on a domain controller that lets an injected password authenticate as any domain user, until a reboot clears it from memory. It changes no registry value and survives no restart, so the sweep won't find it. ATT&CK's detection for it looks for unusual access to LSASS on domain controllers, unusual authentication DLLs loaded into it, and registry or file changes, correlated with odd logons afterward. Its mitigations include multi-factor authentication, privileged account management and privileged process integrity, which T1547.005 describes as running the LSA as a protected process with `RunAsPPL`.

### Worked example: the restart with the plant in place

Restart the domain controller, so the LSA reads the planted list at boot:

**Windows PowerShell**

```powershell
# On the domain controller: restart it now
Restart-Computer
```

Sign in again when it is back. This block lists every 4622 since the restart, any event in the System or Security log that names `nslabpkg`, and whether WinInit logged event 12, the event Microsoft's LSA protection page names as the proof that LSASS started protected.

**Windows PowerShell**

```powershell
# On the domain controller after a restart: when this boot started
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
# Print it, so the output shows the restart happened
"booted at $($boot.ToString('HH:mm:ss'))"
# What the LSA loaded at this boot (4622, one event per package)
# Each 4622 since the restart, oldest first
foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4622; StartTime = $boot } | Sort-Object RecordId) {
  # The package's DLL and name, as the event records them
  ([xml]$e.ToXml()).Event.EventData.Data | Where-Object Name -eq 'SecurityPackageName' | ForEach-Object { $_.'#text' }
}
# Did anything at this boot mention the planted name, in the System or Security log
Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Security'; StartTime = $boot } | Where-Object { $_.Message -match 'nslabpkg' } | ForEach-Object { "$($_.LogName) $($_.ProviderName) $($_.Id): $(($_.Message -split "`n")[0].Trim())" }
# LSASS's own protection state at this boot (Wininit event 12 is written only when it starts protected)
"Wininit event 12 since the restart: $(@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 12; ProviderName = 'Microsoft-Windows-Wininit'; StartTime = $boot } -ErrorAction SilentlyContinue).Count)"
```

```text
booted at 16:22:29
C:\WINDOWS\system32\lsasrv.dll : Negotiate
C:\WINDOWS\system32\negoexts.DLL : NegoExtender
C:\WINDOWS\system32\kerberos.DLL : Kerberos
C:\WINDOWS\system32\msv1_0.DLL : NTLM
C:\WINDOWS\system32\tspkg.DLL : TSSSP
C:\WINDOWS\system32\pku2u.DLL : pku2u
C:\WINDOWS\system32\cloudAP.DLL : CloudAP
C:\WINDOWS\system32\wdigest.DLL : WDigest
C:\WINDOWS\system32\schannel.DLL : Schannel
C:\WINDOWS\system32\schannel.DLL : Microsoft Unified Security Protocol Provider
Wininit event 12 since the restart: 0
```

Ten package loads, all from System32. `nslabpkg` isn't among them, and no event in either log names it: the LSA skipped an entry with no file behind it, and neither log said anything. Two things follow. A 4622 list tells you what loaded, not what was listed, so a planted entry waiting for its DLL is visible only to a sweep of the registry. And with LSA protection off, nothing at boot checked who signed what did load; there was no WinInit event 12.

### Worked example: the fixes and LSA protection

The fixes remove D, put the security package list back to its single placeholder entry, and set `RunAsPPL` to 2. Microsoft's LSA protection page says a plug-in loaded into a protected LSA must be signed by Microsoft or it fails to load, that 2 turns protection on without a UEFI variable (so a registry change and a restart can turn it off again), and that the setting takes effect at the next restart.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location "$HOME\c16"
# The LSA registry key
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
# Fix D: remove the DSRM logon setting, so the default (0) applies again
Remove-ItemProperty $k -Name DsrmAdminLogonBehavior
# Fix P: put the security package list back as it was before the plant (on this server, one entry of two double quotes)
Set-ItemProperty $k -Name 'Security Packages' -Type MultiString -Value '""'
# The control: LSA protection, so LSASS starts as a protected process that loads only signed code (2 = on, no UEFI lock)
New-ItemProperty $k -Name RunAsPPL -PropertyType DWord -Value 2 -Force | Out-Null
# Give the Security log two seconds to record the changes, then sweep again (LSA protection takes effect at the next restart)
Start-Sleep 2; .\lsasweep.ps1
```

```text
Check                   Value                           Verdict
-----                   -----                           -------
Authentication Packages msv1_0                          ok: signed by Microsoft
Notification Packages   scecli                          ok: signed by Microsoft
RunAsPPL                2                               ok: LSA protection on
DsrmAdminLogonBehavior                                  ok: not set (0)
event 4657              DsrmAdminLogonBehavior = 2      16:22:07 by Administrator
event 4657              Security Packages = ""*nslabpkg 16:22:07 by Administrator
event 4657              DsrmAdminLogonBehavior = -      16:24:59 by Administrator
event 4657              Security Packages = ""          16:24:59 by Administrator
event 4657              RunAsPPL = 2                    16:24:59 by Administrator
```

The sweep's rows are clean, and three new 4657 rows record the fixes: the DSRM value deleted (`-`), the package list put back, and `RunAsPPL` set. Every change in this lesson, bad or good, left its event with the account that made it.

### Worked example: after the second restart

Restart the domain controller once more, so `RunAsPPL` takes effect:

**Windows PowerShell**

```powershell
# On the domain controller: restart it now
Restart-Computer
```

Sign in again and run the sweep:

**Windows PowerShell**

```powershell
# On the domain controller after the second restart, in the lesson folder
Set-Location "$HOME\c16"
# When this boot started
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
# Print it, so the output shows the second restart happened
"booted at $($boot.ToString('HH:mm:ss'))"
# LSASS's protection state at this boot: Wininit event 12 says it started as a protected process
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 12; ProviderName = 'Microsoft-Windows-Wininit'; StartTime = $boot } | ForEach-Object { $_.Message }
# The sweep, after the fixes and the restart
.\lsasweep.ps1
```

```text
booted at 16:25:35
LSASS.exe was started as a protected process with level: 4.

Check                   Value                           Verdict
-----                   -----                           -------
Authentication Packages msv1_0                          ok: signed by Microsoft
Notification Packages   scecli                          ok: signed by Microsoft
RunAsPPL                2                               ok: LSA protection on
DsrmAdminLogonBehavior                                  ok: not set (0)
event 4657              DsrmAdminLogonBehavior = 2      16:22:07 by Administrator
event 4657              Security Packages = ""*nslabpkg 16:22:07 by Administrator
event 4657              DsrmAdminLogonBehavior = -      16:24:59 by Administrator
event 4657              Security Packages = ""          16:24:59 by Administrator
event 4657              RunAsPPL = 2                    16:24:59 by Administrator
```

WinInit event 12 says LSASS started as a protected process. Microsoft's page says the value 2 is enforced on Windows 11 22H2 and later; this run shows it enforced on Windows Server 2025 (build 26100) too. Read the event on each domain controller rather than assume. Protection doesn't remove a bad entry: it stops an unsigned DLL from loading, so the sweep stays the check for what is listed.

### What a defender watches for

Three kinds of signal.

- **Changes to the `Lsa` key.** With Audit Registry on and a "Set Value" audit entry on the key, 4657 names the value, old and new contents, the account and the process. The values that matter here are the three package lists, `DsrmAdminLogonBehavior` and `RunAsPPL`. Each change should match a change ticket. Add 4794 for the DSRM password.
- **What LSASS actually loads.** 4622 at each boot, compared with the allow list. With Sysmon's image load events (Event ID 7, off by default) on domain controllers, a DLL loaded into `lsass.exe` that isn't signed by Microsoft is worth an alert; Microsoft's Sysmon page says the event includes the signature information.
- **Handles that can change LSASS.** A Skeleton Key needs to write LSASS's memory. Sysmon's process access event (Event ID 10) records who opened LSASS and with which rights. [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) filtered on `PROCESS_VM_READ` (0x10) for dumps; a patch needs `PROCESS_VM_OPERATION` (0x8) and `PROCESS_VM_WRITE` (0x20), which Microsoft's access rights page says are what an operation on, or a write to, another process's memory requires. With LSA protection on, such a handle is refused, as [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) showed for reads. It is refused to ordinary processes, an administrator's included. It does not stop code in the kernel, such as a signed driver with a hole that an administrator loads. Microsoft doesn't treat the step from administrator to kernel as a security boundary. So watch for new drivers on domain controllers too.

### Check your understanding

4. After the first restart, `nslabpkg` was still listed but appeared in no event. Which check found it, and why couldn't 4622 have?
5. Why does a Skeleton Key leave nothing for `lsasweep.ps1` to find, and what would you look for instead?
6. What did `RunAsPPL` set to 2 change at the next boot, and how did the run prove it?

## Common mistakes

**Reviewing only the directory.** `DsrmAdminLogonBehavior` and the package lists are local registry values on each domain controller. Access list sweeps, group reports and Group Policy reports never show them.

**Trusting the 4622 list alone.** It shows what loaded at boot. An entry whose DLL isn't there yet loads nothing and logs nothing, as this run showed; only reading the registry lists finds it.

**Turning on Audit Registry and expecting 4657.** The subcategory is only half of it. The key needs its own "Set Value" audit entry, or changes to it are never logged.

**Setting LSA protection and not restarting or checking.** `RunAsPPL` takes effect at the next boot. WinInit event 12 is the proof; without it, protection isn't on, whatever the registry says.

**Leaving the DSRM password alone because the account "can't log on".** It can always log on in DSRM, and a single registry value lets it log on at any time. Know who holds the password, change it when that changes, and alert on 4794.

## Try it

This exercise takes about 25 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/lsa`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain controller.

**Part 1: Check every domain controller against an allow list**

Purpose: turn the sweep's rows from several domain controllers into findings.

Do: write the rows and the script below, then run it. The `run` rows are what this run's sweep reported on DC01 before the fixes; the `sample` rows are a made-up second domain controller. The allow list is the nine DLLs behind the ten packages DC01 loaded at boot in this run (4622), plus `scecli`.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/lsa && cd ~/mClab/lsa
# Write sweep.csv: the rows this run's lsasweep.ps1 reported on DC01 before the fixes (rows labeled run), plus made-up rows labeled sample
cat > sweep.csv <<'CSV'
source,host,check,value,file
run,DC01,Security Packages,nslabpkg,missing
run,DC01,Authentication Packages,msv1_0,Microsoft
run,DC01,Notification Packages,scecli,Microsoft
run,DC01,RunAsPPL,0,
run,DC01,DsrmAdminLogonBehavior,2,
sample,DC02,Security Packages,kerberos,Microsoft
sample,DC02,Security Packages,wdigest,Microsoft
sample,DC02,Security Packages,oldssp,Microsoft
sample,DC02,Notification Packages,acmepwfilt,Acme Ltd
sample,DC02,Authentication Packages,msv1_0,missing
sample,DC02,RunAsPPL,1,
sample,DC02,DsrmAdminLogonBehavior,1,
CSV
# Write allowcheck.py: each package against an allow list and its signer, then the two settings
cat > allowcheck.py <<'PY'
#!/usr/bin/env python3
"""Read sweep.csv (lsasweep.ps1's rows from several domain controllers) and give each row one verdict."""
import csv
# The package DLLs DC01 logged in event 4622 at boot in this run, plus scecli, signed by Microsoft there
ALLOW = {"schannel", "cloudap", "wdigest", "pku2u", "tspkg", "msv1_0", "kerberos", "negoexts", "lsasrv", "scecli"}
for r in csv.DictReader(open("sweep.csv")):
    c, v, f = r["check"], r["value"], r["file"]
    if c == "RunAsPPL":
        verdict = "ok: LSA protection on" if v in ("1", "2") else "FINDING: LSA protection off; set RunAsPPL and restart"
    elif c == "DsrmAdminLogonBehavior":
        verdict = {"": "ok: default", "0": "ok: default", "1": "note: only while AD DS is stopped"}.get(
            v, "FINDING: the DSRM administrator can log on at any time; remove the value")
    elif f == "missing":
        verdict = "FINDING: listed but no DLL; who added it, and what was meant to be there?"
    elif f != "Microsoft":
        verdict = "FINDING: signed by %s; would not load under LSA protection; confirm or remove" % f
    elif v.lower() not in ALLOW:
        verdict = "FINDING: Microsoft-signed but not on the allow list; find out why it is there"
    else:
        verdict = "ok: on the allow list, signed by Microsoft"
    print("%-7s %-5s %-24s %-11s %s" % (r["source"], r["host"], c, v, verdict))
PY
# Run it
python3 allowcheck.py
```

Expected result:

```text
run     DC01  Security Packages        nslabpkg    FINDING: listed but no DLL; who added it, and what was meant to be there?
run     DC01  Authentication Packages  msv1_0      ok: on the allow list, signed by Microsoft
run     DC01  Notification Packages    scecli      ok: on the allow list, signed by Microsoft
run     DC01  RunAsPPL                 0           FINDING: LSA protection off; set RunAsPPL and restart
run     DC01  DsrmAdminLogonBehavior   2           FINDING: the DSRM administrator can log on at any time; remove the value
sample  DC02  Security Packages        kerberos    ok: on the allow list, signed by Microsoft
sample  DC02  Security Packages        wdigest     ok: on the allow list, signed by Microsoft
sample  DC02  Security Packages        oldssp      FINDING: Microsoft-signed but not on the allow list; find out why it is there
sample  DC02  Notification Packages    acmepwfilt  FINDING: signed by Acme Ltd; would not load under LSA protection; confirm or remove
sample  DC02  Authentication Packages  msv1_0      FINDING: listed but no DLL; who added it, and what was meant to be there?
sample  DC02  RunAsPPL                 1           ok: LSA protection on
sample  DC02  DsrmAdminLogonBehavior   1           note: only while AD DS is stopped
```

Success check: the three run findings match the lesson (the planted package, LSA protection off and DSRM value 2), and each sample finding has a different reason: not on the list, not signed by Microsoft, or listed with no file.

What to try next: `acmepwfilt` is signed by a vendor, so a protected LSA would refuse it. Decide what you would do before turning protection on for DC02, and where Microsoft's page says to look for the plug-ins that would fail.

**Part 2: Alerts for the LSA key and for LSASS**

Purpose: write the three signals from "What a defender watches for" as one filter.

Do: the `run` rows are this run's 4657 events, the plants and then the fixes. The `sample` rows are made-up Sysmon events on a domain controller: three handles opened to LSASS and two DLLs loaded into it.

**Linux**

```bash
# Move into the exercise folder
mkdir -p ~/mClab/lsa && cd ~/mClab/lsa
# Write dcevents.txt, one event per line, fields split by |: this run's 4657 events on the LSA key (rows labeled run), plus made-up
# Sysmon events on a domain controller labeled sample
cat > dcevents.txt <<'TXT'
source|time|event|who|target|detail
run|16:22:07|4657|Administrator|DsrmAdminLogonBehavior|2
run|16:22:07|4657|Administrator|Security Packages|""*nslabpkg
run|16:24:59|4657|Administrator|DsrmAdminLogonBehavior|-
run|16:24:59|4657|Administrator|Security Packages|""
run|16:24:59|4657|Administrator|RunAsPPL|2
sample|09:14:02|10|C:\Windows\System32\svchost.exe|lsass.exe|0x1000
sample|09:14:05|10|C:\Program Files\VBox\VBoxService.exe|lsass.exe|0x1410
sample|09:20:11|10|C:\Users\Public\upd.exe|lsass.exe|0x1438
sample|09:20:12|7|lsass.exe|C:\Windows\System32\msv1_0.dll|signed Microsoft
sample|09:21:40|7|lsass.exe|C:\Users\Public\x64\auth.dll|unsigned
TXT
# Write dcwatch.py: changes to the LSA key, handles that can write LSASS memory, and unsigned DLLs loaded into LSASS
cat > dcwatch.py <<'PY'
#!/usr/bin/env python3
"""Read dcevents.txt and raise the alerts a domain controller's LSA needs."""
import csv
WATCH = {"Security Packages", "Authentication Packages", "Notification Packages", "DsrmAdminLogonBehavior", "RunAsPPL"}
VM_OPERATION, VM_WRITE = 0x8, 0x20  # process access rights that let a handle change another process's memory
for r in csv.DictReader(open("dcevents.txt"), delimiter="|", quoting=csv.QUOTE_NONE):
    e, t, d = r["event"], r["target"], r["detail"]
    if e == "4657" and t in WATCH:
        change = "deleted %s" % t if d == "-" else "set %s to %s" % (t, d)
        alert = "ALERT: %s %s; match it to a change ticket" % (r["who"], change)
    elif e == "10" and t == "lsass.exe" and int(d, 16) & (VM_OPERATION | VM_WRITE):
        alert = "ALERT: %s opened LSASS with %s, which can change its memory" % (r["who"], d)
    elif e == "7" and r["who"] == "lsass.exe" and not d.startswith("signed Microsoft"):
        alert = "ALERT: LSASS loaded %s (%s)" % (t, d)
    else:
        alert = "quiet"
    print("%-7s %s %-4s %s" % (r["source"], r["time"], e, alert))
PY
# Run it
python3 dcwatch.py
```

Expected result:

```text
run     16:22:07 4657 ALERT: Administrator set DsrmAdminLogonBehavior to 2; match it to a change ticket
run     16:22:07 4657 ALERT: Administrator set Security Packages to ""*nslabpkg; match it to a change ticket
run     16:24:59 4657 ALERT: Administrator deleted DsrmAdminLogonBehavior; match it to a change ticket
run     16:24:59 4657 ALERT: Administrator set Security Packages to ""; match it to a change ticket
run     16:24:59 4657 ALERT: Administrator set RunAsPPL to 2; match it to a change ticket
sample  09:14:02 10   quiet
sample  09:14:05 10   quiet
sample  09:20:11 10   ALERT: C:\Users\Public\upd.exe opened LSASS with 0x1438, which can change its memory
sample  09:20:12 7    quiet
sample  09:21:40 7    ALERT: LSASS loaded C:\Users\Public\x64\auth.dll (unsigned)
```

Success check: every run row raises an alert, the fixes included, and of the samples only the handle with write rights (0x1438) and the unsigned DLL do. The `VBoxService.exe` handle (0x1410) reads memory, which is [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)'s filter, not this one.

What to try next: an alert on the fixes is correct, not noise: each must still match a change ticket. Add a column for the ticket and make the filter quiet only for changes that have one.

**Part 3: Run it on your domain controller**

Purpose: see the same results on your own lab (optional).

Do: from a powered-off snapshot of the domain controller, run the worked examples in order, with the two restarts. Restore the snapshot when you finish.

Success check: the shape matches the run: both plants and LSA protection off in the sweep, 4657 for every change, ten 4622 loads with nothing naming the planted package, and after the fixes and the second restart a clean sweep and WinInit event 12. Times will differ.

## Summary

- Two inert settings were planted on the lab domain controller inside a snapshot: `DsrmAdminLogonBehavior` set to 2, which lets the DSRM administrator log on at any time (D), and a security package `nslabpkg` with no DLL behind it (P).
- Before the plants, LSA protection was off and neither the package loads nor changes to the `Lsa` key were audited. The lab turned on Audit Security System Extension and Audit Registry and added a "Set Value" audit entry on the key.
- `lsasweep.ps1` found both plants and LSA protection off, and 4657 recorded each change with the account and the second.
- After a restart, 4622 showed ten Microsoft packages loaded. The planted entry loaded nothing and appeared in no event; only the registry sweep showed it.
- The fixes removed D, restored the package list and set `RunAsPPL` to 2; 4657 recorded each fix. After the second restart, WinInit event 12 confirmed LSASS started as a protected process, and the sweep was clean.
- Skeleton Key was covered from the logs only: a memory patch that leaves no registry trace, found through handles to LSASS with write rights and unsigned DLLs loaded into it, and refused those rights by LSA protection.

### Key terms

- **Directory Services Restore Mode (DSRM):** A way of starting a domain controller with its directory database offline, for repair or restore, signed in with the DSRM administrator.
- **DSRM administrator:** A domain controller's local Administrator account, with a password set when AD DS was installed and not checked against any password policy; `DsrmAdminLogonBehavior` decides when it may log on outside DSRM.
- **Security support provider (SSP):** A package DLL the LSA loads into LSASS from the `Security Packages` lists, where it can see the credentials of users who sign in.
- **Skeleton Key:** A patch to LSASS's memory on a domain controller that makes one injected password work for every domain account until the server restarts.

## Check your answers

1. **Only domain accounts.** With 0, the DSRM administrator can't log on while the domain controller is started normally (it can in DSRM). With 2 it can log on at any time.
2. **Because it isn't checked against any password policy.** Microsoft's guide gives that as the reason value 2 isn't recommended. It is also a local account, so a domain password change doesn't touch it.
3. **Because 4657 is written only when the key's own audit list has a "Set Value" entry.** The subcategory turns the auditing on; the SACL entry says which keys and operations to record.
4. **`lsasweep.ps1`, reading the registry list.** 4622 records packages the LSA loaded. `nslabpkg` had no DLL, so nothing loaded and nothing was logged.
5. **Because a Skeleton Key changes LSASS's memory, not the registry, and a restart erases it.** Look for handles to LSASS with write rights (`PROCESS_VM_OPERATION`, `PROCESS_VM_WRITE`) from unexpected programs, unsigned DLLs loaded into LSASS, and odd logons after them; and keep LSA protection on so those handles are refused to every ordinary process. A vulnerable driver in the kernel gets past it.
6. **LSASS started as a protected process, which loads only Microsoft-signed plug-ins and refuses ordinary processes access to its memory.** WinInit event 12, "started as a protected process with level: 4", appeared after the second restart and not after the first.

**Try it answers.**

1. Part 1: the run findings are `nslabpkg` (listed with no DLL), `RunAsPPL` 0 and `DsrmAdminLogonBehavior` 2. In the samples, `oldssp` is signed by Microsoft but not on the list, `acmepwfilt` is signed by a vendor and would fail to load under LSA protection, and the `msv1_0` row has no file. For `acmepwfilt`, confirm with its owner whether it is still needed, and audit LSASS with the `AuditLevel` value before enforcing (events 3065 and 3066 in the CodeIntegrity log).
2. Part 2: all five run rows alert, the fixes included; of the samples, the `upd.exe` handle (0x1438 includes 0x8 and 0x20) and the unsigned `auth.dll` alert. Adding a ticket column turns the fixes quiet and leaves the plants loud.
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 10, 2026. The lab run was on December 10, 2026 on the course's lab domain controller, DC01 (Windows Server 2025 Standard Evaluation, build 26100), on the host-only network with no route out. Every block above ran from a powered-off snapshot in one fresh run with two real restarts, and every output is copied from that run. An earlier trial restart did not take, so this run used `Restart-Computer` and printed each boot time.

- Microsoft Learn, [Restart the Domain Controller in Directory Services Restore Mode Locally](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc816897(v=ws.10)): DSRM takes the directory offline, the server works as a member server, and you log on with the local Administrator account and the DSRM password set at installation.
- Microsoft Learn, [Restartable Active Directory Domain Services (AD DS) Step-by-Step Guide](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc732714(v=ws.10)): `DSRMAdminLogonBehavior` values 0, 1 and 2, and why 2 isn't recommended.
- Microsoft Learn, [4794(S, F): An attempt was made to set the Directory Services Restore Mode administrator password](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4794): domain controllers only, and the advice to always monitor it.
- Microsoft Learn, [4657(S): A registry value was modified](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657): Audit Registry, and written only if "Set Value" auditing is in the key's SACL.
- Microsoft Learn, [4622(S): A security package has been loaded by the Local Security Authority](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4622): logged for each package the LSA loads, and the advice to check names against an allow list.
- Microsoft Learn, [Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection): plug-ins must be Microsoft-signed, audit mode and events 3065 and 3066, `RunAsPPL` 1 and 2, and WinInit event 12 as the check.
- Microsoft Security Response Center, [Microsoft Security Servicing Criteria for Windows](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria) (read January 2, 2027): administrator to kernel is not a security boundary, and bypasses of it and of protected processes (PPL) aren't serviced by default.
- Microsoft Learn, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): Event ID 7 (image loaded, with signature information, off by default) and Event ID 10 (process access).
- Microsoft Learn, [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights): `PROCESS_VM_OPERATION` (0x8), `PROCESS_VM_READ` (0x10) and `PROCESS_VM_WRITE` (0x20).
- MITRE ATT&CK, [T1547.005 Security Support Provider](https://attack.mitre.org/techniques/T1547/005/): SSPs loaded into the LSA at boot, the two registry lists, and Privileged Process Integrity as the mitigation.
- MITRE ATT&CK, [T1556.001 Domain Controller Authentication](https://attack.mitre.org/techniques/T1556/001/): Skeleton Key, its detection strategy and mitigations.

---

Previous: [Delegation settings and the tickets they leave](C-15_delegation-settings-and-the-tickets-they-leave.md) (Lesson C.15)

[Elective C overview](00_Module_overview.md)

Next: [Microsoft 365 mailbox takeover from the logs](C-17_microsoft-365-mailbox-takeover-from-the-logs.md) (Lesson C.17)
