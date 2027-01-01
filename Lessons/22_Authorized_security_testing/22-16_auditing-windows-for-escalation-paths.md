# Lesson 22.16: Auditing Windows for escalation paths

Module 22: Authorized security testing · about 100 minutes · status: reviewed · facts checked 2026-12-07

## Why this matters

On Windows, most of what runs as SYSTEM is a service, and most ways an ordinary account gets SYSTEM's power go through one: a service program someone else can overwrite, a service whose own permissions let another account change what it starts, a program path with a space and no quotes. Two more live in policy: an installer setting that runs every package with full rights, and a privilege handed to an account that should never hold it. [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) reviewed the service rights and the split token from Microsoft's documentation only, and said the course runs no Windows privilege review. This lesson runs one.

You write an audit script in PowerShell and run it in your Windows 11 lab VM to record what the system looks like now. Then you plant five weak settings by hand for a lab account that is disabled, find all five with the same script, fix them, and prove each fix by running the script again. The first fix leaves one finding, the second fix leaves a different one, and you find out where each comes from. Nothing in this lesson starts the planted service, runs the planted program or signs in as the lab account: the risk of each setting is explained in words. At the end everything is removed, and the last audit matches the first byte for byte.

## Before you start

- Recall cmdlets, the pipeline, `Where-Object` and execution policy, from [PowerShell fundamentals](../07_Windows/07-01_powershell.md) (Lesson 7.1).
- Recall SIDs, the RID 500 built-in Administrator, tokens and privileges in `whoami /priv`, from [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2).
- Recall DACLs, `icacls`, its letters and the `(I)`, `(OI)`, `(CI)` and `(IO)` flags, and what breaking inheritance copies, from [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3).
- Recall services, `sc.exe qc`, the accounts services run as, virtual accounts such as `NT SERVICE\McmSvc`, and the unquoted path check, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Recall misconfiguration-based escalation and its links (a lower identity, a writable dependency, a higher-privilege consumer), and Microsoft's warning about SERVICE_CHANGE_CONFIG, from [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4).
- Recall the audit, the planted settings for an account nobody can use, the write chain and the same-finder proof from [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14), and why every test needs written permission, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).

You need a Windows 11 VM you administer, such as the one the PC & lab setup page "Windows 11 lab VM" builds from Microsoft's free evaluation, and a **PowerShell window opened as Administrator** in it: the audit reads every service's permissions and the local rights policy, and the plant and the fixes change system settings. Nothing is downloaded or installed. Take a snapshot of the VM, powered off, before you start; it is your undo if anything goes wrong.

**Work only on a VM you administer, and in one sitting.** The blocks add a local account, a service, a folder under `C:\`, a machine policy value and a privilege grant. Never run them on a work or school PC. The weak settings exist from the third block until the cleanup block, the last one in the third section; if you have to stop in between, run the cleanup block, or restore your snapshot.

The course ran every block on December 7, 2026, on a Windows 11 Pro VM (version 10.0.26300) in Windows PowerShell 5.1.26100.9711, in an elevated window, with the VM's network cables disconnected. That VM's computer name is `Student`, so the lab account appears as `Student\m22win`; yours shows your VM's name. It is also joined to the course's lab domain, whose controller was off during the run; yours doesn't need to be. Your baseline will differ from the course's: it lists what your system has. The lines this lesson plants, finds and fixes should match exactly.

## What you'll be able to do

- Name six kinds of setting that let another account decide what SYSTEM runs, and say what each one hands over.
- Write and run an audit that marks each setting FINDING or OK, against a baseline of your own system, and review the baseline's own findings.
- Fix a service program's permissions, a service's own permissions, an unquoted service path, AlwaysInstallElevated and a privilege grant, including what a folder inherits.
- Prove each fix with the same finder, and prove the cleanup by comparing with the baseline.

## Where Windows escalation paths come from

### The problem

SYSTEM's power reaches other accounts only through what SYSTEM runs or what Windows grants. Most of it is meant to be there: hundreds of services run as LocalSystem, and several Windows accounts hold strong privileges by design. A list of them tells you nothing. The audit has to say which ones an account outside the administrators can change, or already holds.

### Six kinds, two questions

The audit in this lesson prints one line per setting, in six kinds:

1. **SVC: the program a service starts.** [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4) read `PathName` from `Win32_Service`. Whoever can overwrite that file, or a folder above it, decides what runs as the service's account.
2. **SVCSD: the service's own permissions.** A service is a securable object with a DACL of its own, its **service security descriptor**, which `sc.exe sdshow` prints in SDDL. Microsoft's page on service access rights says SERVICE_CHANGE_CONFIG (`0x0002`) is required to change a service's configuration, and warns that because it lets the caller change the executable file the system runs, it should be granted only to administrators.
3. **SVCKEY: the service's registry key.** Windows keeps each service's settings, its program path (`ImagePath`) among them, under `HKLM:\SYSTEM\CurrentControlSet\Services`. Microsoft's registry rights page says KEY_SET_VALUE (`0x0002`) is required to create, delete or set a value.
4. **UNQUOTED: a program path with a space and no quotes.** [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4) found these. Microsoft's CreateProcess page explains the risk: given `c:\program files\sub dir\program name`, the system tries `c:\program.exe`, then `c:\program files\sub.exe`, then `c:\program files\sub dir\program.exe`, and only then the whole name. An unquoted service path, [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4)'s term, is one that contains a space and isn't in quotes; each earlier guess is a file someone might be able to create.
5. **AIE: AlwaysInstallElevated.** **AlwaysInstallElevated** is a Windows Installer policy value. Microsoft's page says that when it is 1 under both `HKEY_LOCAL_MACHINE` and `HKEY_CURRENT_USER` `\Software\Policies\Microsoft\Windows\Installer`, packages install with elevated (system) privileges; it calls the option equivalent to granting full administrative rights, and adds that once the machine half is on, any user can set their own half.
6. **PRIV: privileges that act around permissions or as another account.** A **user right** is a privilege or logon right that the local policy grants to accounts and groups; a token gets its privileges from these grants ([Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2)). Microsoft's policy pages say, for example, that SeBackupPrivilege lets its holders bypass file, directory and registry permissions to back up the system, by default for Administrators and Backup Operators, and that SeImpersonatePrivilege lets programs act on behalf of other accounts, by default for Administrators, Local Service, Network Service and Service.

For the first four kinds the question is the same as on Linux: can an account outside SYSTEM, Administrators and TrustedInstaller change the program, the service or its settings? The audit answers it with the write chain from [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14), using Windows rights instead of mode bits. On the file it counts the rights to write or append data, delete, change permissions (WRITE_DAC) and take ownership (WRITE_OWNER), plus generic all and generic write ([Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3)'s `GA` and `GW`). On each folder above it, it counts delete child (FILE_DELETE_CHILD, `0x40`, the right to delete the files in it), deleting or renaming the folder itself, permissions, owner and the generic rights. It doesn't count FILE_ADD_FILE (`0x2`, create a file) on folders above the program: a new file beside a program doesn't replace it. For the UNQUOTED kind, creating a file is exactly the risk, so there it counts FILE_ADD_FILE. An owner outside the trusted accounts is a finding on its own, since an owner can change the DACL ([Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3)).

For the last two the question is different: is the setting on, and who holds it? AlwaysInstallElevated on the machine is a finding by itself, since any user can then set their own half. A privilege held by any account that Microsoft's default list doesn't name is a finding until someone can say why.

![The Windows audit's six kinds: SVC, SVCSD, SVCKEY and UNQUOTED ask whether someone outside SYSTEM, Administrators and TrustedInstaller can change the service or its program through the write chain; AIE and PRIV ask whether the setting is on and who holds it.](assets/22-16-six-kinds.svg)

### Worked example: a baseline of your own system

The first block writes `audit.ps1` and runs it once, before you change anything. Read the script before you run it: it only reads. `writer` asks `Get-Acl` for an object's owner and allow entries, by SID, skipping entries that only pass to children (inherit-only); `chain` walks a program path up to the drive; `RawSecurityDescriptor`, a .NET class, turns `sc.exe sdshow`'s SDDL into entries with a number for their rights; `secedit /export` writes the local rights policy to a file. The output is sorted, so two runs can be compared line by line. Each audit takes a minute or two on a VM with one processor.

**Windows PowerShell**

```powershell
# Make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force -Path ~\m22lab\winaudit | Out-Null; Set-Location ~\m22lab\winaudit
# Write audit.ps1: it lists six kinds of setting that can let another account decide what SYSTEM runs, each marked FINDING or OK
@'
# audit.ps1: run it in a PowerShell window opened as Administrator; a normal token can't read the rights policy or every service's security
$ErrorActionPreference = 'Stop'
# Accounts allowed to change what SYSTEM runs: SYSTEM, Administrators, TrustedInstaller, and CREATOR OWNER (a placeholder for whoever makes a new file)
$admins = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0'
# Accounts Microsoft gives the privileges in part 6 by default: SYSTEM, Local Service, Network Service, Service, Administrators, Backup Operators
$defaults = 'S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-6', 'S-1-5-32-544', 'S-1-5-32-551'
# name SID: the account's name, or the SID itself if Windows can't name it
function name([string]$s) {
  try { (New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]).Value } catch { $s }
}
# writer PATH MASK: the first account outside $admins that owns PATH, or that an allow entry gives any right in MASK; else nothing
function writer([string]$p, [int]$mask) {
  # Windows PowerShell 5.1's Get-Acl finds no registry key by -LiteralPath, so keys go by -Path
  $a = if ($p -like 'HKLM:*') { Get-Acl -Path $p } else { Get-Acl -LiteralPath $p }
  $o = $a.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($admins -notcontains $o) { return "$p (owner $(name $o))" }
  foreach ($r in $a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    $m = if ($r -is [Security.AccessControl.FileSystemAccessRule]) { [int]$r.FileSystemRights } else { [int]$r.RegistryRights }
    if ($r.AccessControlType -eq 'Allow' -and -not ([int]$r.PropagationFlags -band 2) -and ($m -band $mask) -and $admins -notcontains $r.IdentityReference.Value) {
      return "$p ($(name $r.IdentityReference.Value) 0x$('{0:x}' -f $m))"
    }
  }
}
# chain PATH: the first part of PATH that an account outside $admins could change: the file (write, append, delete, permissions,
# owner, generic all or write: 0x500D0006), or a folder above it up to the drive (delete what it holds, delete or rename itself,
# permissions, owner, generic all or write: 0x500D0040); adding a new file to a folder doesn't replace the program, so it isn't counted here
function chain([string]$p) {
  $mask = 0x500D0006
  while ($p) {
    if (Test-Path -LiteralPath $p) { $w = writer $p $mask; if ($w) { return $w } }
    $p = [IO.Path]::GetDirectoryName($p); $mask = 0x500D0040
  }
}
$lines = foreach ($s in Get-CimInstance Win32_Service) {
  # The program: the quoted part of the path, else everything up to the first .exe, else the first word
  $c = [Environment]::ExpandEnvironmentVariables("$($s.PathName)".Trim())
  if ($c -match '^"([^"]+)"') { $p = $Matches[1] } elseif ($c -match '^(.+?\.exe)(\s|$)') { $p = $Matches[1] } else { $p = ($c -split ' ')[0] }
  # 1. SVC: the write chain of the program the service starts
  $w = chain $p
  "SVC $(if ($w) { "FINDING writable: $w" } else { 'OK' }) | $($s.Name) account=$($s.StartName) program=$p"
  # 2. SVCSD: the service's own permissions; change config (0x2), permissions (0x40000), owner (0x80000), generic all or write
  $d = (sc.exe sdshow $s.Name | Where-Object { $_ -match '^[DO]:' }) -join ''
  if (-not $d) { "SVCSD UNREADABLE | $($s.Name)"; continue }
  $bad = foreach ($e in (New-Object Security.AccessControl.RawSecurityDescriptor $d).DiscretionaryAcl) {
    if ("$($e.AceType)" -eq 'AccessAllowed' -and ($e.AccessMask -band 0x500C0002) -and $admins -notcontains $e.SecurityIdentifier.Value) { "$(name $e.SecurityIdentifier.Value) 0x$('{0:x}' -f $e.AccessMask)" }
  }
  "SVCSD $(if ($bad) { "FINDING can change: $($bad -join ', ')" } else { 'OK' }) | $($s.Name)"
  # 3. SVCKEY: the service's registry key, where Windows keeps its program path (ImagePath)
  $w = try { writer "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)" 0x500D0006 } catch { 'UNREADABLE' }
  "SVCKEY $(if ($w -eq 'UNREADABLE') { 'UNREADABLE' } elseif ($w) { "FINDING writable: $w" } else { 'OK' }) | $($s.Name)"
  # 4. UNQUOTED: for a program path with a space and no quotes, each file Windows tries first, and who could create it (add a file: 0x2)
  if ($c -notmatch '^"' -and $p -match ' ') {
    $parts = $p -split ' '
    for ($i = 1; $i -lt $parts.Count; $i++) {
      $try = ($parts[0..($i - 1)] -join ' ') + '.exe'
      $dir = [IO.Path]::GetDirectoryName($try)
      $w = if (Test-Path -LiteralPath $dir) { writer $dir 0x500C0002 }
      "UNQUOTED $(if ($w) { "FINDING writable: $w" } else { 'OK' }) | $($s.Name) tries=$try"
    }
  }
}
$lines = @($lines)
# 5. AIE: AlwaysInstallElevated in the machine's Installer policy key, and in any loaded user's key that sets it
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
$v = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).AlwaysInstallElevated
$lines += "AIE $(if ($v -eq 1) { 'FINDING' } else { 'OK' }) | HKLM AlwaysInstallElevated=$(if ($null -eq $v) { 'unset' } else { $v })"
foreach ($u in Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' }) {
  $v = (Get-ItemProperty -Path "Registry::$($u.Name)\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue).AlwaysInstallElevated
  if ($null -ne $v) { $lines += "AIE INFO | $(name $u.PSChildName) AlwaysInstallElevated=$v" }
}
# 6. PRIV: who holds each privilege that acts around permissions or as another account, from the local rights policy
$f = Join-Path $env:TEMP 'm22-rights.inf'
secedit /export /cfg $f /areas USER_RIGHTS /quiet | Out-Null
$priv = 'SeAssignPrimaryTokenPrivilege', 'SeBackupPrivilege', 'SeCreateTokenPrivilege', 'SeDebugPrivilege', 'SeImpersonatePrivilege', 'SeLoadDriverPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeTcbPrivilege'
foreach ($l in Get-Content $f) {
  if ($l -match '^(Se\w+) = (.*)$' -and $priv -contains $Matches[1]) {
    $n = $Matches[1]; $who = $Matches[2] -split ',' | ForEach-Object { $_.TrimStart('*') }
    $odd = @($who | Where-Object { $defaults -notcontains $_ })
    $lines += "PRIV $(if ($odd) { "FINDING held by: $(($odd | ForEach-Object { name $_ }) -join ', ')" } else { 'OK' }) | $n = $(($who | ForEach-Object { name $_ }) -join ', ')"
  }
}
Remove-Item $f
# Sort byte by byte, so two runs can be compared line by line
[string[]]$a = $lines; [Array]::Sort($a, [StringComparer]::Ordinal); $a
'@ | Set-Content -Path audit.ps1 -Encoding ASCII
# Run it and keep what it prints as the baseline: this system before you change anything
powershell -NoProfile -ExecutionPolicy Bypass -File .\audit.ps1 | Set-Content -Path baseline.txt -Encoding ASCII
# Count the lines by kind and verdict
Get-Content baseline.txt | ForEach-Object { ($_ -split ' ')[0..1] -join ' ' } | Group-Object | ForEach-Object { '{0,5} {1}' -f $_.Count, $_.Name }
# Show every line that is not OK, then the AIE and PRIV lines
Get-Content baseline.txt | Where-Object { $_ -notmatch '^\S+ OK ' -or $_ -match '^(AIE|PRIV) ' }
```

```text
    1 AIE OK
    1 PRIV FINDING
    6 PRIV OK
  272 SVC OK
    7 SVCKEY FINDING
  265 SVCKEY OK
   10 SVCSD FINDING
  262 SVCSD OK
AIE OK | HKLM AlwaysInstallElevated=unset
PRIV FINDING held by: RESTRICTED SERVICES\PrintSpoolerService | SeImpersonatePrivilege = NT AUTHORITY\LOCAL SERVICE, NT AUTHORITY\NETWORK SERVICE, BUILTIN\Administrators, NT AUTHORITY\SERVICE, RESTRICTED SERVICES\PrintSpoolerService
PRIV OK | SeAssignPrimaryTokenPrivilege = NT AUTHORITY\LOCAL SERVICE, NT AUTHORITY\NETWORK SERVICE
PRIV OK | SeBackupPrivilege = BUILTIN\Administrators, BUILTIN\Backup Operators
PRIV OK | SeDebugPrivilege = BUILTIN\Administrators
PRIV OK | SeLoadDriverPrivilege = BUILTIN\Administrators
PRIV OK | SeRestorePrivilege = BUILTIN\Administrators, BUILTIN\Backup Operators
PRIV OK | SeTakeOwnershipPrivilege = BUILTIN\Administrators
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\Dhcp (NT SERVICE\Dhcp 0x2001d) | Dhcp
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache (BUILTIN\Network Configuration Operators 0x2001d) | Dnscache
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\EapHost (S-1-5-21-4024195226-107334468-2656468696-500 0x2001f) | EapHost
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\IpxlatCfgSvc (BUILTIN\Network Configuration Operators 0xf003f) | IpxlatCfgSvc
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\SecurityHealthService (NT SERVICE\SecurityHealthService 0xf003f) | SecurityHealthService
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\W32Time (NT SERVICE\autotimesvc 0x3001f) | W32Time
SVCKEY FINDING writable: HKLM:\SYSTEM\CurrentControlSet\Services\wscsvc (NT SERVICE\SecurityHealthService 0xf003f) | wscsvc
SVCSD FINDING can change: NT AUTHORITY\LOCAL SERVICE 0x2f | NgcCtnrSvc
SVCSD FINDING can change: NT SERVICE\Dnscache 0xf01ff | ZTHELPER
SVCSD FINDING can change: NT SERVICE\DoSvc 0x20022 | DoSvc
SVCSD FINDING can change: NT SERVICE\SecurityHealthService 0xf01ff | SecurityHealthService
SVCSD FINDING can change: NT SERVICE\SecurityHealthService 0xf01ff | wscsvc
SVCSD FINDING can change: NT SERVICE\WinDefend 0xf01ff, NT SERVICE\MDCoreSvc 0xf01ff | MDCoreSvc
SVCSD FINDING can change: NT SERVICE\WinDefend 0xf01ff, NT SERVICE\MDCoreSvc 0xf01ff | WdNisSvc
SVCSD FINDING can change: NT SERVICE\WinDefend 0xf01ff, NT SERVICE\MDCoreSvc 0xf01ff | WinDefend
SVCSD FINDING can change: NT SERVICE\autotimesvc 0xf01ff | W32Time
SVCSD FINDING can change: NT SERVICE\wlpasvc 0x2 | wlpasvc
```

On the course's VM the audit read 272 services. Every service program and every unquoted path came out OK: no program path had a space without quotes. The machine's AlwaysInstallElevated was unset, and six of the seven privileges held by anyone were held only by Microsoft's default accounts. That still left 18 FINDING lines, and no part of this lesson put them there. That's the next example.

### Worked example: a listing is not a finding

A FINDING line is a question, not an answer. The next block takes one service apart by hand, the Print Spooler, whose four lines in the baseline are OK, and then asks who the baseline's own findings name.

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Show the four baseline lines for the Print Spooler service (its name is Spooler)
Get-Content baseline.txt | Where-Object { $_ -match '\| Spooler( |$)' }
# Show Spooler's own permissions in SDDL: D: starts the allow and deny list, one ACE in brackets per entry
sc.exe sdshow Spooler
# Decode each ACE the way audit.ps1 does: type, rights as a number, account
(New-Object Security.AccessControl.RawSecurityDescriptor ((sc.exe sdshow Spooler) -match '^D:' -join '')).DiscretionaryAcl | ForEach-Object { '{0} 0x{1:x5} {2}' -f $_.AceType, $_.AccessMask, $_.SecurityIdentifier.Translate([Security.Principal.NTAccount]).Value }
# What number does the letter pair DC stand for? Decode a one-ACE descriptor that grants only DC to Everyone (WD)
(New-Object Security.AccessControl.RawSecurityDescriptor 'D:(A;;DC;;;WD)').DiscretionaryAcl[0].AccessMask
# Show the permissions on the program Spooler starts
icacls C:\Windows\System32\spoolsv.exe
# Count the baseline's FINDING lines by the first account each one names (the text in brackets, after can change:, or after held by:)
Get-Content baseline.txt | Where-Object { $_ -match '^\S+ FINDING' } | ForEach-Object { if ($_ -match '\(([^()]+) 0x[0-9a-f]+\)') { $Matches[1] } elseif ($_ -match '(change|by): ([^|]+?)( 0x[0-9a-f]+)?( \||,)') { $Matches[2] } } | Group-Object | ForEach-Object { '{0,3} {1}' -f $_.Count, $_.Name }
# Name the local account whose SID ends in -500, if there is one on this machine
Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | ForEach-Object { "$($_.Name) $($_.SID.Value) enabled=$($_.Enabled)" }
# Count the members of Network Configuration Operators
@(Get-LocalGroupMember -Group 'Network Configuration Operators').Count
# Is the machine's Installer policy key there at all?
Test-Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer
```

```text
SVC OK | Spooler account=LocalSystem program=C:\Windows\System32\spoolsv.exe
SVCKEY OK | Spooler
SVCSD OK | Spooler

D:(A;;CCLCSWLOCRRC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)
AccessAllowed 0x2018d NT AUTHORITY\Authenticated Users
AccessAllowed 0xf01ff BUILTIN\Administrators
AccessAllowed 0x201fd NT AUTHORITY\SYSTEM
2
C:\Windows\System32\spoolsv.exe NT SERVICE\TrustedInstaller:(F)
                                BUILTIN\Administrators:(RX)
                                NT AUTHORITY\SYSTEM:(RX)
                                BUILTIN\Users:(RX)
                                APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(RX)
                                APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES:(RX)

Successfully processed 1 files; Failed processing 0 files
  1 RESTRICTED SERVICES\PrintSpoolerService
  1 NT SERVICE\Dhcp
  2 BUILTIN\Network Configuration Operators
  1 S-1-5-21-4024195226-107334468-2656468696-500
  4 NT SERVICE\SecurityHealthService
  2 NT SERVICE\autotimesvc
  1 NT AUTHORITY\LOCAL SERVICE
  1 NT SERVICE\Dnscache
  1 NT SERVICE\DoSvc
  3 NT SERVICE\WinDefend
  1 NT SERVICE\wlpasvc
Administrator S-1-5-21-4012045805-1024319806-1320424364-500 enabled=False
0
False
```

Spooler's SDDL holds three allow entries, for Authenticated Users (`AU`), Administrators (`BA`) and SYSTEM (`SY`). Decoded, Authenticated Users get `0x2018d`, which has no `0x2` in it: they may read the service's settings and status but not change them, as Microsoft's page lists for local authenticated users. Administrators get `0xf01ff`, SERVICE_ALL_ACCESS. The one-entry descriptor shows what the letters `DC` mean for a service: the number `2`, SERVICE_CHANGE_CONFIG. SDDL borrowed its letter pairs from directory objects, so on a service they don't read as their names suggest; trust the number. The program, `spoolsv.exe`, belongs to TrustedInstaller, and everyone else may only read and run it.

Then the findings. On the course's VM every name in the list is Windows' own:

- `NT SERVICE\...` names are the virtual accounts from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4), one per service. Defender's services, Security Health and the time services grant rights over themselves, or over a sibling service, to each other's identities. That's how Windows ships; an account outside these services can't use it.
- `LOCAL SERVICE` is one of Windows' service accounts; one service lets it change its configuration.
- `BUILTIN\Network Configuration Operators` may write two network services' registry keys. The block counted its members: 0.
- The `-500` SID on EapHost's key is a built-in Administrator by its RID, but not this computer's own: the computer's Administrator has another SID and is disabled. The course's VM is joined to a lab domain whose controller was off, so the audit couldn't turn names that only the domain knows into text.
- `RESTRICTED SERVICES\PrintSpoolerService` is the spooler's own restricted identity, holding SeImpersonatePrivilege. Microsoft's default list for that right doesn't name it, so the audit marks it.

None of them is a person's account, and none of them came from you. That is what makes a **reviewed baseline**: each line is checked once and recorded as known, and from then on the work is the difference. A group with members, or a SID you can't place, would be the first thing to chase on a real system.

### Check your understanding

1. Why does `audit.ps1` walk the folders above a service program, and why doesn't it count "create a file" on them?
2. The baseline marks Spooler's SVCSD line OK, yet Authenticated Users have an entry in its DACL. Why is that entry OK?
3. In a service's SDDL, what does `DC` stand for, and how did the block find out?

## Five weak settings, planted and found

### The problem

To know the audit finds what it claims to find, give it something to find. A real weak setting is a real hole for as long as it exists, so each one is made for an account nobody can use, and removed in the same sitting.

### A lab account that can't sign in

The lab account, `m22win`, is made with no password and disabled straight away. A disabled account can't sign in at all, so every setting granted to it exists only for the finder. The five settings below are the mistakes this lesson's kinds describe: write access to a service program's folder, an unquoted service path, a service DACL entry, AlwaysInstallElevated and a privilege grant. The service is made with a manual start and is never started; `job.exe` is a copy of `whoami.exe` that nothing runs.

### Worked example: plant five weak settings

Read the block before you run it. `New-Service` stores the path exactly as given, so a path with spaces and no quotes is stored that way. The new service's DACL is saved to a file before the lab account's entry is added, so the fix can put it back. `secedit /configure` applies a template to a database file in this folder; with `/areas USER_RIGHTS` it changes only user rights, and the template names only SeBackupPrivilege, with its holders from the export plus the lab account. The rights export written before the plant is kept for the cleanup's comparison.

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Make the lab account: no password, and disabled at once, so nobody can sign in with it
New-LocalUser -Name m22win -NoPassword -Description 'Lesson 22.16 lab account' | Out-Null; Disable-LocalUser -Name m22win
# Show the account's name and whether it is enabled
Get-LocalUser -Name m22win | ForEach-Object { "$($_.Name) enabled=$($_.Enabled) password required=$($_.PasswordRequired)" }
# Keep its SID for the next steps, in a file in this folder
$sid = (Get-LocalUser -Name m22win).SID.Value; $sid | Set-Content -Path m22win-sid.txt -Encoding ASCII
# Make the lab's folders and put a copy of whoami.exe in the inner one as job.exe, a stand-in program nobody will run
New-Item -ItemType Directory -Force -Path 'C:\M22 Lab\Job Runner' | Out-Null; Copy-Item C:\Windows\System32\whoami.exe 'C:\M22 Lab\Job Runner\job.exe'
# Weak setting 1: let the lab account modify the outer folder and everything below it (OI and CI: files and folders inherit it)
icacls 'C:\M22 Lab' /grant 'm22win:(OI)(CI)M' | Out-Null
# Weak setting 2: a service that runs job.exe as LocalSystem from a path with spaces and no quotes; manual start, and this lesson never starts it
New-Service -Name m22job -BinaryPathName 'C:\M22 Lab\Job Runner\job.exe' -StartupType Manual -DisplayName 'M22 lab job' | Out-Null
# Keep the new service's own permissions as Windows made them
((sc.exe sdshow m22job) -match '^D:' -join '') | Set-Content -Path m22job-sd.txt -Encoding ASCII
# Weak setting 3: add an ACE that lets the lab account query (LC), start (RP), stop (WP) and change the configuration (DC) of the service
sc.exe sdset m22job ((Get-Content m22job-sd.txt) -replace '^D:', "D:(A;;DCLCRPWP;;;$sid)")
# Weak setting 4, part 1: note whether the machine's Installer policy key exists, so the cleanup knows whether to remove it
(Test-Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer) | Set-Content -Path installer-key-existed.txt -Encoding ASCII
# Weak setting 4, part 2: turn on AlwaysInstallElevated in the machine half of the policy
New-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer -Force | Out-Null; New-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer -Name AlwaysInstallElevated -PropertyType DWord -Value 1 -Force | Out-Null
# Weak setting 5, part 1: export the rights policy as it is now, and keep it
secedit /export /cfg rights-before.inf /areas USER_RIGHTS /quiet
# Weak setting 5, part 2: read the line that names who holds Back up files and directories now
$old = (Select-String -Path rights-before.inf -Pattern '^SeBackupPrivilege = ').Line
# Weak setting 5, part 3: write a template whose one right gives that privilege to those holders plus the lab account
"[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`n$old,*$sid" | Set-Content -Path plant.inf -Encoding Unicode
# Weak setting 5, part 4: apply only the user rights area of that template, through a database file in this folder
secedit /configure /db m22.sdb /cfg plant.inf /areas USER_RIGHTS /quiet
# Show what was made: the folder's entry for the lab account, the service's path and account, the policy value and the privilege's holders
icacls 'C:\M22 Lab' | Select-String m22win; Get-CimInstance Win32_Service -Filter "Name='m22job'" | ForEach-Object { "$($_.Name) $($_.StartMode) $($_.StartName) $($_.PathName)" }
# The policy value, and the privilege line as Windows now exports it
Get-ItemPropertyValue HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer -Name AlwaysInstallElevated; secedit /export /cfg rights-planted.inf /areas USER_RIGHTS /quiet; (Select-String -Path rights-planted.inf -Pattern '^SeBackupPrivilege = ').Line
```

```text
m22win enabled=False password required=False
[SC] SetServiceObjectSecurity SUCCESS

C:\M22 Lab Student\m22win:(OI)(CI)(M)
m22job Manual LocalSystem C:\M22 Lab\Job Runner\job.exe
1
SeBackupPrivilege = m22win,*S-1-5-32-544,*S-1-5-32-551
```

The account exists and is disabled. The folder carries the lab account's Modify entry for itself and, through `(OI)(CI)`, everything below it. The service runs as LocalSystem from a path with spaces and no quotes. The policy value is 1, and the privilege's holders now start with `m22win`: secedit writes a local account by its name and the built-in groups by SID.

### Worked example: find them

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Run the same audit again
powershell -NoProfile -ExecutionPolicy Bypass -File .\audit.ps1 | Set-Content -Path planted.txt -Encoding ASCII
# Show the lines that are in planted.txt and not in the baseline
Compare-Object (Get-Content baseline.txt) (Get-Content planted.txt) | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject
# Count the baseline lines that are missing now: none should be
@(Compare-Object (Get-Content baseline.txt) (Get-Content planted.txt) | Where-Object SideIndicator -eq '<=').Count
```

```text
AIE FINDING | HKLM AlwaysInstallElevated=1
PRIV FINDING held by: m22win | SeBackupPrivilege = m22win, BUILTIN\Administrators, BUILTIN\Backup Operators
SVC FINDING writable: C:\M22 Lab\Job Runner\job.exe (Student\m22win 0x1301bf) | m22job account=LocalSystem program=C:\M22 Lab\Job Runner\job.exe
SVCKEY OK | m22job
SVCSD FINDING can change: Student\m22win 0x36 | m22job
UNQUOTED FINDING writable: C:\M22 Lab (Student\m22win 0x1301bf) | m22job tries=C:\M22 Lab\Job.exe
UNQUOTED OK | m22job tries=C:\M22.exe
2
```

Five FINDING lines, one for each kind the plant touched, and two OK lines for the new service:

- **AIE**: the machine half of AlwaysInstallElevated is on. Any user could now set their own half, and every package they install would run as SYSTEM.
- **PRIV**: `m22win` holds Back up files and directories. Through the backup API, its holder reads past file and registry permissions.
- **SVC**: `job.exe` gives the lab account `0x1301bf`, the number behind `icacls`'s `M`. Whoever can modify the program SYSTEM starts decides what SYSTEM does.
- **SVCSD**: the lab account's entry is `0x36`, the `0x2`, `0x4`, `0x10` and `0x20` the plant asked for: change the configuration, read the status, start and stop. With the first one, it could point the service at any program and start it.
- **UNQUOTED**: Windows would try `C:\M22 Lab\Job.exe` before the real program, and the lab account can create files in `C:\M22 Lab`. The first guess, `C:\M22.exe`, is OK: no account outside the administrators can create a file directly in `C:\`.

The SVCKEY line is OK because the plant didn't touch the registry key. The last number is 2: two baseline lines are missing because their kinds changed from OK to FINDING (the AIE line and SeBackupPrivilege's PRIV line). Nothing else in the baseline moved.

### Check your understanding

4. Why is the lab account disabled, and why does the lesson never start `m22job`?
5. The PRIV finding doesn't make the lab account an administrator. Why is it still a finding?
6. Why is the AIE line a finding even though only the machine half of AlwaysInstallElevated is set?

## The fix and the proof

### The problem

A fix is proved when the finder that found the problem runs again and the line is gone. On Windows, permissions also come from the folders above an object, so the obvious fix can miss where an entry really lives.

### Worked example: the obvious fix

The block takes each finding at its face. It removes the lab account from `job.exe`, quotes the path through the service's own `Change` method (the CIM version of `sc.exe config`), puts back the saved DACL, removes the policy value, and applies a second template that gives SeBackupPrivilege back to exactly its old holders.

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Fix 1: take the lab account's entry off job.exe
icacls 'C:\M22 Lab\Job Runner\job.exe' /remove m22win
# Fix 2: quote the service's program path, through the service's own Change method
Invoke-CimMethod -Query "SELECT * FROM Win32_Service WHERE Name='m22job'" -MethodName Change -Arguments @{ PathName = '"C:\M22 Lab\Job Runner\job.exe"' } | ForEach-Object { "Change returned $($_.ReturnValue)" }
# Fix 3: put back the service permissions Windows gave it
sc.exe sdset m22job (Get-Content m22job-sd.txt)
# Fix 4: remove the AlwaysInstallElevated value
Remove-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer -Name AlwaysInstallElevated
# Fix 5: read the line from the export made before the plant
$old = (Select-String -Path rights-before.inf -Pattern '^SeBackupPrivilege = ').Line
# Write a template whose one right gives the privilege back to exactly those holders
"[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`n$old" | Set-Content -Path fix.inf -Encoding Unicode
# Apply only the user rights area of the fix template
secedit /configure /db m22.sdb /cfg fix.inf /areas USER_RIGHTS /quiet
# Prove it with the same finder: run the audit again
powershell -NoProfile -ExecutionPolicy Bypass -File .\audit.ps1 | Set-Content -Path fixed1.txt -Encoding ASCII
# Show what is still new since the baseline
Compare-Object (Get-Content baseline.txt) (Get-Content fixed1.txt) | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject
```

```text
processed file: C:\M22 Lab\Job Runner\job.exe
Successfully processed 1 files; Failed processing 0 files
Change returned 0
[SC] SetServiceObjectSecurity SUCCESS
SVC FINDING writable: C:\M22 Lab\Job Runner\job.exe (Student\m22win 0x1301bf) | m22job account=LocalSystem program=C:\M22 Lab\Job Runner\job.exe
SVCKEY OK | m22job
SVCSD OK | m22job
```

Four of the five are gone, but the SVC line hasn't changed, and `icacls` said it processed the file. `/remove` removes the entries an object holds itself. The lab account's entry on `job.exe` was never the file's own.

### Worked example: the folder

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Show the lab account's entries on job.exe; (I) marks an entry inherited from a folder above
icacls 'C:\M22 Lab\Job Runner\job.exe' | Select-String m22win
# Fix the folder the entry comes from: remove the lab account's entry there
icacls 'C:\M22 Lab' /remove m22win
# Run the audit again
powershell -NoProfile -ExecutionPolicy Bypass -File .\audit.ps1 | Set-Content -Path fixed2.txt -Encoding ASCII
# Show what is still new since the baseline
Compare-Object (Get-Content baseline.txt) (Get-Content fixed2.txt) | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject
# Count the FINDING lines in this audit and in the baseline
"$(@(Select-String -Path fixed2.txt -Pattern '^\S+ FINDING').Count) now, $(@(Select-String -Path baseline.txt -Pattern '^\S+ FINDING').Count) in the baseline"
```

```text
C:\M22 Lab\Job Runner\job.exe Student\m22win:(I)(M)
processed file: C:\M22 Lab
Successfully processed 1 files; Failed processing 0 files
SVC FINDING writable: C:\M22 Lab\Job Runner\job.exe (NT AUTHORITY\Authenticated Users 0x1301bf) | m22job account=LocalSystem program=C:\M22 Lab\Job Runner\job.exe
SVCKEY OK | m22job
SVCSD OK | m22job
19 now, 18 in the baseline
```

`(I)` marks an **inherited entry**, one the file gets from a folder above it, as [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3) taught. Removing it at `C:\M22 Lab` removed it from everything below. Yet the SVC line is still a FINDING, now for `NT AUTHORITY\Authenticated Users` with the same `0x1301bf`. There are 19 FINDING lines against the baseline's 18, so this is the one left. The lab account was never the only one who could change `job.exe`.

### Worked example: what the folder inherits

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Show the folder's entries; (I) marks the ones it inherits from C:\
icacls 'C:\M22 Lab'
# Stop inheriting from C:\, keeping copies of the inherited entries as the folder's own (d)
icacls 'C:\M22 Lab' /inheritance:d
# Remove every grant to Authenticated Users (SID S-1-5-11) from the folder; what it holds inherits the change
icacls 'C:\M22 Lab' /remove:g '*S-1-5-11'
# Show job.exe's entries now
icacls 'C:\M22 Lab\Job Runner\job.exe'
# Run the audit again
powershell -NoProfile -ExecutionPolicy Bypass -File .\audit.ps1 | Set-Content -Path fixed3.txt -Encoding ASCII
# Show what is still new since the baseline
Compare-Object (Get-Content baseline.txt) (Get-Content fixed3.txt) | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject
# Count the FINDING lines in this audit and in the baseline
"$(@(Select-String -Path fixed3.txt -Pattern '^\S+ FINDING').Count) now, $(@(Select-String -Path baseline.txt -Pattern '^\S+ FINDING').Count) in the baseline"
```

```text
C:\M22 Lab BUILTIN\Administrators:(I)(OI)(CI)(F)
           NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
           BUILTIN\Users:(I)(OI)(CI)(RX)
           NT AUTHORITY\Authenticated Users:(I)(M)
           NT AUTHORITY\Authenticated Users:(I)(OI)(CI)(IO)(M)

Successfully processed 1 files; Failed processing 0 files
processed file: C:\M22 Lab
Successfully processed 1 files; Failed processing 0 files
processed file: C:\M22 Lab
Successfully processed 1 files; Failed processing 0 files
C:\M22 Lab\Job Runner\job.exe BUILTIN\Administrators:(I)(F)
                              NT AUTHORITY\SYSTEM:(I)(F)
                              BUILTIN\Users:(I)(RX)

Successfully processed 1 files; Failed processing 0 files
SVC OK | m22job account=LocalSystem program=C:\M22 Lab\Job Runner\job.exe
SVCKEY OK | m22job
SVCSD OK | m22job
18 now, 18 in the baseline
```

The first listing answers it. `C:\M22 Lab` inherits two Authenticated Users entries from `C:\`: Modify on the folder itself, and Modify, inherit-only, for everything created inside it. [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3) met the same pair on its own folder under `C:\`. A folder made under `C:\` lets every signed-in user change what goes in it, so any service program placed there is writable by every account that can sign in. That's why installers use `C:\Program Files`, where ordinary users get read and run only.

`/inheritance:d` stops the folder inheriting and copies the inherited entries onto it as its own. `/remove:g` with `*S-1-5-11` removes every grant to that SID, Authenticated Users (`icacls /?` says a SID given as a number needs a `*` in front). `job.exe` keeps Administrators and SYSTEM in full and Users read and run, all inherited from the folder. The audit's SVC line is OK, and the FINDING count is back to the baseline's 18.

The three new OK lines, for `m22job`'s program, key and DACL, belong to a service that is now quoted, inside a folder only administrators can change, with Windows' own default DACL. On a real system that's an acceptable service.

### Worked example: remove it all and compare

**Windows PowerShell**

```powershell
# Work in this lesson's folder
Set-Location ~\m22lab\winaudit
# Remove the lab service
sc.exe delete m22job
# Remove the lab folders and job.exe
Remove-Item -LiteralPath 'C:\M22 Lab' -Recurse -Force
# Remove the Installer policy key only if the plant made it (the plant wrote False if it was not there before)
if ((Get-Content installer-key-existed.txt) -eq 'False') { Remove-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer }
# Remove the lab account
Remove-LocalUser -Name m22win
# Export the rights policy again and compare it with the copy made before the plant: no output means no difference
secedit /export /cfg rights-after.inf /areas USER_RIGHTS /quiet; Compare-Object (Get-Content rights-before.inf) (Get-Content rights-after.inf)
# Run the audit one last time
powershell -NoProfile -ExecutionPolicy Bypass -File .\audit.ps1 | Set-Content -Path after.txt -Encoding ASCII
# Compare with the baseline byte for byte: True means this audit sees the system as it was
(Get-FileHash baseline.txt).Hash -eq (Get-FileHash after.txt).Hash
# Check that the account, the service, the folder and the policy key are gone (each False)
[bool](Get-LocalUser -Name m22win -ErrorAction SilentlyContinue); [bool](Get-Service -Name m22job -ErrorAction SilentlyContinue); Test-Path -LiteralPath 'C:\M22 Lab'; Test-Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer
```

```text
[SC] DeleteService SUCCESS
True
False
False
False
False
```

`sc.exe delete` removed the service, and the folder, the policy key the plant made and the account followed. The rights policy exported now has no line that differs from the copy made before the plant: `Compare-Object` printed nothing. The last audit's hash equals the baseline's, so the two files are identical byte for byte, and the four checks after it say the account, the service, the folder and the policy key are gone.

### What this audit doesn't see

A same-finder proof covers what the finder looks at, so say what that is. `audit.ps1` reads services, not scheduled tasks, Run keys or WMI subscriptions ([Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4)'s other persistence points). It checks a service's program, not the DLLs that program loads, and for a service hosted in `svchost.exe` the code that runs is the DLL named in its `ServiceDll` value ([Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4)), which the audit doesn't read. It doesn't count adding a file next to a program, which is how a planted DLL gets loaded. It reads allow entries only, so a deny entry that blocks a grant still shows as a finding. An unquoted guess in a folder that doesn't exist yet comes out OK, even if someone could create the folder. It checks who holds a privilege, not who belongs to the groups that hold it, so a member added to Backup Operators would pass. And it can't tell whether a program SYSTEM runs has a bug, which is patching's job. Each is a line you could add, and Try it starts on one.

### Check your understanding

7. After the first fix, why was the SVC line still a FINDING for the lab account?
8. After the folder fix, why was it still a FINDING, now for Authenticated Users?
9. A colleague says the matching hashes of the last audit and the baseline prove the machine is clean. Explain what they prove and what they don't.

## Common mistakes

**Planting test settings on a system you don't administer.** AlwaysInstallElevated or a writable service program is a real hole for as long as it exists. Plant only in your own VM, for a disabled account, take a snapshot first, and remove everything in the same sitting. In a real test, the rules of engagement decide whether you may change the target at all.

**Fixing the file and forgetting where its entries come from.** In this lesson the obvious fix removed nothing, and the folder fix uncovered a second writer. Read `icacls` for `(I)`, find the folder that grants it, and run the finder again after every change.

**Putting a service program in a folder under `C:\`.** Every signed-in user may modify what such a folder holds, through the entries it inherits from `C:\`. Keep service programs under `C:\Program Files`, or set the folder's permissions on purpose.

**Treating every baseline FINDING as an attack.** A clean Windows install already has entries for its own service identities that a strict audit flags. Review each once, write down why it's acceptable, and work on the difference from then on.

**Reading OK as safe.** OK means no account outside the administrators can change the setting. A service that is OK can still run a program with a bug, or load a DLL from a folder where anyone can add files.

## Try it

**Part 1: What a folder under C:\ inherits**

Purpose: see, before anything is planted, where the second writer in this lesson came from.

Do: before you run the block, write down which entries you expect a new, empty folder under `C:\` to get, and which of them would let every signed-in user change a program placed in it. Then run it in your Administrator window. It makes one empty folder and removes it.

**Windows PowerShell**

```powershell
# Show C:\'s entries for Authenticated Users and Users
icacls C:\ | Select-String 'Authenticated Users|BUILTIN\\Users'
# Make an empty practice folder under C:\ and show the entries it inherits
New-Item -ItemType Directory -Path C:\M22Try | Out-Null; icacls C:\M22Try
# Remove the practice folder
Remove-Item -Path C:\M22Try
```

```text
The trust relationship between this workstation and the primary domain failed.

    BUILTIN\Users:(OI)(CI)(RX)
    NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)
    NT AUTHORITY\Authenticated Users:(AD)
C:\M22Try BUILTIN\Administrators:(I)(OI)(CI)(F)
          NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
          BUILTIN\Users:(I)(OI)(CI)(RX)
          NT AUTHORITY\Authenticated Users:(I)(M)
          NT AUTHORITY\Authenticated Users:(I)(OI)(CI)(IO)(M)

Successfully processed 1 files; Failed processing 0 files
```

Expected: `C:\` gives Users read and run for everything below it, Authenticated Users the right to add folders (`AD`) on `C:\` itself, and Authenticated Users Modify, inherit-only, for what is created below. The new folder carries both Authenticated Users lines, `(I)(M)` for itself and `(I)(OI)(CI)(IO)(M)` for its contents. The course's VM printed one more line first, about the trust relationship with the primary domain: `icacls` couldn't look up a name on `C:\` that only the lab domain knows, because its controller was off. Yours won't print it unless your VM is joined to a domain it can't reach. Which entry would you remove, and from where, before installing a service program in such a folder?

**Part 2: Close one gap**

Purpose: extend the finder to one place it doesn't read.

Do: without a block, write the lines you'd add to `audit.ps1` so it also checks the programs that scheduled tasks running as SYSTEM start. [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4) read a task's account from `(Get-ScheduledTask).Principal.UserId` and its program from its actions.

Expected: a loop over `Get-ScheduledTask` that keeps tasks whose `Principal.UserId` is `SYSTEM`, takes each action's `Execute`, expands environment variables, and prints a TASK line with the same `chain` verdict as the SVC lines. Compare with the course's answer under Check your answers.

**Part 3: Write the finding**

Purpose: turn the lesson into what a test report says.

Do: write the SVC finding in the fields of [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s report: a title, the evidence, the impact, and the fix with how you proved it.

Expected: one finding whose evidence is the FINDING line and the `icacls` listing with `(I)`, whose impact says what another account could make SYSTEM do, and whose proof is the same finder after each fix, including the second writer the first fix uncovered.

## Summary

- Six kinds of setting decide what SYSTEM runs or what Windows grants: service programs, service permissions, service registry keys, unquoted service paths, AlwaysInstallElevated and privileges that act around permissions or as another account.
- For the first four, ask who outside SYSTEM, Administrators and TrustedInstaller can change the object, through the whole write chain up to the drive; for the last two, ask whether it is on and who holds it.
- A clean Windows install has findings of its own; review the baseline once, then work on the difference.
- Plant test mistakes only for a disabled account in your own VM, find each with the finder, and explain the risk in words; nothing needs to run.
- Prove each fix with the same finder: here the first fix removed nothing, because the entry was inherited, and the second uncovered what every folder under `C:\` inherits.
- Prove the cleanup by comparing the last audit with the baseline, and say what the finder doesn't look at.

### Key terms

- **Service security descriptor:** A service's own owner and DACL, which decide who may query, start, stop or reconfigure it; `sc.exe sdshow` prints it in SDDL.
- **AlwaysInstallElevated:** A Windows Installer policy value that, set to 1 in both the machine and user policy keys, installs every package with system privileges.
- **User right:** A privilege or logon right that local policy grants to accounts and groups, and that ends up in their tokens.
- **Reviewed baseline:** A baseline whose own findings have each been checked once and recorded as acceptable, so later audits are read for the difference.
- **Inherited entry:** An access control entry an object gets from a folder above it, marked `(I)` by `icacls`; it can only be removed where it's defined, or by stopping inheritance.

## Check your answers

1. **Whoever can delete or rename what a folder holds can replace the program in it.** Creating a new file doesn't replace the program, so on folders above it the audit counts delete child, delete, permissions, owner and the generic rights, not FILE_ADD_FILE.
2. **The entry gives `0x2018d`, which has no `0x2`, SERVICE_CHANGE_CONFIG.** Authenticated Users may read the service's settings and status, as Microsoft's page lists by default, but not change them.
3. **SERVICE_CHANGE_CONFIG, the number 2.** The block decoded a one-entry descriptor that grants only `DC` and printed its rights as `2`.
4. **So that each planted setting is real but nobody can use it.** A disabled account can't sign in, and a service that is never started runs nothing; the settings exist only for the finder.
5. **SeBackupPrivilege lets its holder read past file, directory and registry permissions through the backup API.** Password stores and other accounts' data are exposed without anyone becoming an administrator.
6. **Microsoft's page says that once the machine half is on, any user can set their own half.** The machine setting alone is enough for any account to install packages with system privileges.
7. **The entry was inherited from `C:\M22 Lab`.** `icacls /remove` on the file removed nothing, because the file held no entry of its own for the lab account.
8. **`C:\M22 Lab` inherited Authenticated Users Modify from `C:\`.** Every folder made under `C:\` passes it on to its contents, so every signed-in user could change `job.exe`.
9. **That every line this finder prints is the same as before the lesson.** It doesn't prove anything about what the finder doesn't read, such as scheduled tasks, Run keys, service DLLs or group memberships.

**Try it answers.**

1. The course's run printed `BUILTIN\Users:(OI)(CI)(RX)`, `NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)` and `NT AUTHORITY\Authenticated Users:(AD)` for `C:\`, and both Authenticated Users entries as inherited on the new folder. **Remove Authenticated Users from the service program's folder after stopping inheritance there, as the lesson did, or install the program under `C:\Program Files` instead.**
2. **For example: `foreach ($t in Get-ScheduledTask | Where-Object { $_.Principal.UserId -eq 'SYSTEM' }) { foreach ($x in $t.Actions | Where-Object Execute) { $p = [Environment]::ExpandEnvironmentVariables($x.Execute.Trim('"')); $w = chain $p; $lines += "TASK $(if ($w) { "FINDING writable: $w" } else { 'OK' }) | $($t.TaskPath)$($t.TaskName) program=$p" } }`, placed before the sort. A task's program SYSTEM starts on a schedule is the same risk as a service program, so it gets the same write chain.**
3. **For example: title "LocalSystem service runs a program every signed-in user can change"; evidence: `SVC FINDING writable: C:\M22 Lab\Job Runner\job.exe (Student\m22win 0x1301bf)`, then, after the folder fix, the same line naming `NT AUTHORITY\Authenticated Users`, with `icacls` showing both entries as `(I)`; impact: any account that can sign in decides what runs as SYSTEM when the service starts; fix: inheritance stopped on `C:\M22 Lab` and Authenticated Users removed, proved by the same audit printing the line as OK.**

## Sources and further reading

Sources and facts checked as of December 7, 2026.

- Microsoft Learn, [Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights): SERVICE_CHANGE_CONFIG (`0x0002`) and its warning, the other service rights, and the default rights of local authenticated users, LocalSystem and Administrators (read December 21, 2026).
- Microsoft Learn, [CreateProcessA](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessa): the order in which an unquoted path with spaces is tried, and the advice to quote it (read December 21, 2026).
- Microsoft Learn, [AlwaysInstallElevated](https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated): both keys, the value 1, the warning, and that any user can set the per-user half once the machine half is on (read December 21, 2026).
- Microsoft Learn, [Back up files and directories](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/back-up-files-and-directories) and [Impersonate a client after authentication](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/impersonate-a-client-after-authentication): what each right allows and its default holders (read December 21, 2026).
- Microsoft Learn, [ACE strings](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings), [File access rights constants](https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants), [Registry key security and access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) and [Standard access rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights): the letters and numbers the audit tests (read December 21, 2026).
- Microsoft Learn, [secedit /export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export), [secedit /configure](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-configure) and [icacls](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls) (read December 21, 2026), with `icacls /?`, `sc.exe sdshow` and `sc.exe sdset` usage read on the course's VM.
- The course's own runs, December 7, 2026, on a Windows 11 Pro VM (10.0.26300, Windows PowerShell 5.1.26100.9711): which settings a clean install already flags, that `icacls /remove` left an inherited entry in place, and that a folder under `C:\` gives Authenticated Users Modify on its contents, are what this lesson's blocks showed.
- [PowerShell fundamentals](../07_Windows/07-01_powershell.md) (Lesson 7.1), [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2), [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3), [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4), [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) and [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14) of this course.

---

Previous: [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15)

[Module 22 overview](00_Module_overview.md)

Next: [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17)
