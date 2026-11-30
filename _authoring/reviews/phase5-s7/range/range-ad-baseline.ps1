# Northstar range, optional AD part (S5 only): the documented audit baseline. LEARNER SIDE: knows no fault.
# Built November 29 and 30, 2026 by chat S7-6 (RANGE-DESIGN.txt section 2 and S5). Run once by the facilitator on DC01,
# restored to its clean snapshot, as the built-in Administrator (a High token), before handing the range over:
#   gc.ps1 -Script range-ad-baseline.ps1 -User Administrator -TimeoutMs 400000
# What it sets up, all of it Northstar's documented baseline the learner may read:
#  1. A help desk: user jdoe, group GG-Helpdesk, and its reset-password right on Lab users (the record is in each
#     object's description and info). Two team groups, GG-Analysts and GG-WebOps, empty.
#  2. Fresh random passwords for jlee, kpatel and jdoe, made and kept inside DC01 only (never printed), so the range
#     can make their normal ticket traffic. Kept machine-encrypted in C:\ProgramData\Northstar\range (Administrators only).
#  3. Auditing: SACL entries on OU Lab (writes to msDS-SupportedEncryptionTypes on users, permission changes on
#     anything, membership changes on groups), then Directory Service Changes Success (auditpol, backed up first).
#  4. A few minutes of normal ticket traffic: jlee and kpatel signing in and using HTTP/web01, the file share, LDAP.
# It prints what it did and exits 0; it refuses (exit 3) if the baseline is already there and (exit 2) on a filtered token.
$ErrorActionPreference = 'Stop'
if (-not (whoami /groups | Select-String 'Mandatory Label\\High Mandatory Level')) { 'BASELINE REFUSED: not a High token (whoami /groups)'; exit 2 }
Import-Module ActiveDirectory
$d = Get-ADDomain; $dns = $d.DNSRoot; $lab = 'OU=Lab,' + $d.DistinguishedName
if (Get-ADGroup -Filter "Name -eq 'GG-Helpdesk'") { 'BASELINE REFUSED: GG-Helpdesk already exists (baseline already applied)'; exit 3 }
$root = Get-ADRootDSE; $sch = $root.schemaNamingContext
function SG($n) { [guid](Get-ADObject -SearchBase $sch -LDAPFilter "(lDAPDisplayName=$n)" -Properties schemaIDGUID).schemaIDGUID }
$ext = 'CN=Extended-Rights,' + $root.configurationNamingContext
$gReset = [guid](Get-ADObject -SearchBase $ext -LDAPFilter '(name=User-Force-Change-Password)' -Properties rightsGuid).rightsGuid
$gEnc = SG 'msDS-SupportedEncryptionTypes'; $gUser = SG 'user'; $gGroup = SG 'group'; $gMember = SG 'member'
"BASELINE START " + (Get-Date).ToUniversalTime().ToString('o') + " on " + $env:COMPUTERNAME

# 2 first: passwords (jdoe is created with one)
Add-Type -AssemblyName System.Security
$dir = 'C:\ProgramData\Northstar\range'
New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
function NewPw { $b = New-Object byte[] 18; $rng.GetBytes($b); 'Ns!' + [Convert]::ToBase64String($b) + 'q7' }
$pw = @{}
foreach ($u in 'jlee', 'kpatel', 'jdoe') { $pw[$u] = NewPw }

# 1 help desk and teams
New-ADUser -Name 'jdoe' -SamAccountName 'jdoe' -UserPrincipalName "jdoe@$dns" -Path $lab -Enabled $true `
  -AccountPassword (ConvertTo-SecureString $pw['jdoe'] -AsPlainText -Force) `
  -Description 'Help desk technician (Northstar IT). Member of GG-Helpdesk.'
New-ADGroup -Name 'GG-Helpdesk' -GroupScope Global -GroupCategory Security -Path $lab `
  -Description 'Help desk: may reset passwords of users in OU Lab (delegated on the OU). Approved change CHG-2026-0318.' `
  -OtherAttributes @{ info = 'Delegation: Reset Password on descendant user objects of OU=Lab. Owner: IT manager. Change CHG-2026-0318, reviewed quarterly.' }
New-ADGroup -Name 'GG-Analysts' -GroupScope Global -GroupCategory Security -Path $lab -Description 'Research analysts (no delegated rights).'
New-ADGroup -Name 'GG-WebOps' -GroupScope Global -GroupCategory Security -Path $lab -Description 'Web operations: content on web01 (no delegated rights in AD).'
Add-ADGroupMember 'GG-Helpdesk' -Members 'jdoe'
foreach ($u in 'jlee', 'kpatel') {
  Set-ADAccountPassword $u -Reset -NewPassword (ConvertTo-SecureString $pw[$u] -AsPlainText -Force)
  Set-ADUser $u -ChangePasswordAtLogon $false
}
$blob = [Text.Encoding]::UTF8.GetBytes(($pw | ConvertTo-Json -Compress))
[IO.File]::WriteAllBytes("$dir\lab-users.bin", [Security.Cryptography.ProtectedData]::Protect($blob, $null, 'LocalMachine'))
'BASELINE help desk: jdoe in GG-Helpdesk; GG-Analysts and GG-WebOps empty; passwords for jlee, kpatel, jdoe set and kept in ' + $dir
$hd = Get-ADGroup 'GG-Helpdesk'
$acl = Get-Acl "AD:$lab"
$acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($hd.SID, 'ExtendedRight', 'Allow', $gReset, 'Descendents', $gUser)))
Set-Acl -AclObject $acl -Path "AD:$lab"
'BASELINE help desk right: GG-Helpdesk ExtendedRight Reset Password on descendant users of OU Lab'

# 3 auditing
$every = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$wp = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty; $ok = [System.Security.AccessControl.AuditFlags]::Success
$desc = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents; $all = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
$acl = Get-Acl -Audit "AD:$lab"
$acl.AddAuditRule([System.DirectoryServices.ActiveDirectoryAuditRule]::new($every, $wp, $ok, $gEnc, $desc, $gUser))
$acl.AddAuditRule([System.DirectoryServices.ActiveDirectoryAuditRule]::new($every, [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl, $ok, $all))
$acl.AddAuditRule([System.DirectoryServices.ActiveDirectoryAuditRule]::new($every, $wp, $ok, $gMember, $desc, $gGroup))
Set-Acl -AclObject $acl -Path "AD:$lab"
'BASELINE SACL on OU Lab: Everyone Success WriteProperty msDS-SupportedEncryptionTypes (users), WriteDacl (all), WriteProperty member (groups)'
auditpol /backup /file:"$dir\auditpol-before.csv" | Out-Null
auditpol /set /subcategory:"Directory Service Changes" /success:enable | Out-Null
$sv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters').SysVol
$gpo = @(Get-ChildItem (Join-Path $sv "$dns\Policies") -Recurse -Filter audit.csv -ErrorAction SilentlyContinue)
'BASELINE GPO audit.csv files in SYSVOL: ' + $gpo.Count + $(if ($gpo.Count) { ' (' + (($gpo | ForEach-Object { $_.FullName.Substring($sv.Length) }) -join '; ') + ')' })
foreach ($f in $gpo) { if (Select-String -Path $f.FullName -Pattern 'Directory Service Changes' -Quiet) { 'BASELINE WARNING: a GPO sets Directory Service Changes: ' + $f.FullName } }
gpupdate /target:computer /force | Out-Null
$dsc = (auditpol /get /subcategory:"Directory Service Changes" /r | ConvertFrom-Csv).'Inclusion Setting'
'BASELINE auditpol Directory Service Changes after gpupdate /force: ' + $dsc
if ($dsc -notmatch 'Success') { 'BASELINE FAILED: Directory Service Changes not Success'; exit 1 }

# 4 normal ticket traffic
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class NsLogon {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool LogonUser(string u, string d, string p, int t, int prov, out IntPtr h);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
}
'@
Add-Type -AssemblyName System.IdentityModel
function Tickets($u, [string[]]$spns) {
  $h = [IntPtr]::Zero
  if (-not [NsLogon]::LogonUser($u, $d.NetBIOSName, $pw[$u], 9, 3, [ref]$h)) { throw "LogonUser $u failed" }
  $id = New-Object System.Security.Principal.WindowsIdentity($h); $ctx = $id.Impersonate()
  try { foreach ($s in $spns) { $null = New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList $s } }
  finally { $ctx.Undo(); $id.Dispose(); [void][NsLogon]::CloseHandle($h) }
}
$dc = "$($env:COMPUTERNAME).$dns"
$n = 0
foreach ($round in 1..4) {
  foreach ($u in 'jlee', 'kpatel') { Tickets $u @("HTTP/web01.$dns", "cifs/$dc", "ldap/$dc"); $n += 3 }
  if ($round -eq 2) { Tickets 'jdoe' @("cifs/$dc"); $n += 1 }
  Start-Sleep -Seconds (12 + 7 * $round)
}
"BASELINE normal traffic: $n service ticket requests by jlee, kpatel and jdoe over four rounds"
"BASELINE DONE " + (Get-Date).ToUniversalTime().ToString('o')
exit 0
