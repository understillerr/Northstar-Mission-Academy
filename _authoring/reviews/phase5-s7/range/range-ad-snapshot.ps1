# Northstar range, optional AD part (S5 only): range-snapshot's AD half. LEARNER SIDE: knows no fault, judges nothing.
# Built November 29 and 30, 2026 by chat S7-6 (RANGE-DESIGN.txt R5 and R8). Run on DC01 as the built-in Administrator:
#   gc.ps1 -Script range-ad-snapshot.ps1 -User Administrator -Out ad-snapshot.txt
# Prints one JSON line between NSJSON-BEGIN and NSJSON-END: the audit policy for Kerberos, account management and
# directory changes, and every object in OU Lab (the OU too) with its listed attributes, owner, DACL and SACL.
# Save the before (handed over) and after (handed in) copies; the hand-in names both and their SHA-256.
$ErrorActionPreference = 'Stop'
if (-not (whoami /groups | Select-String 'Mandatory Label\\High Mandatory Level')) { 'SNAPSHOT REFUSED: not a High token (whoami /groups); an empty SACL would look like no auditing'; exit 2 }
Import-Module ActiveDirectory
$d = Get-ADDomain; $lab = 'OU=Lab,' + $d.DistinguishedName
$root = Get-ADRootDSE; $map = @{}
Get-ADObject -SearchBase $root.schemaNamingContext -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName, schemaIDGUID |
  ForEach-Object { $map[[guid]$_.schemaIDGUID] = $_.lDAPDisplayName }
Get-ADObject -SearchBase ('CN=Extended-Rights,' + $root.configurationNamingContext) -LDAPFilter '(rightsGuid=*)' -Properties name, rightsGuid |
  ForEach-Object { $map[[guid]$_.rightsGuid] = $_.name }
function GN($g) { if ($g -eq [guid]::Empty) { 'any' } elseif ($map.ContainsKey($g)) { $map[$g] } else { "$g" } }
function Acl1($dn) {
  $a = Get-Acl -Audit "AD:$dn"
  [ordered]@{
    owner = "$($a.Owner)"
    protected = $a.AreAccessRulesProtected
    dacl = @($a.Access | ForEach-Object { '{0}|{1}|{2}|{3}|{4}|{5}|inherited={6}' -f $_.IdentityReference, $_.AccessControlType, $_.ActiveDirectoryRights, (GN $_.ObjectType), $_.InheritanceType, (GN $_.InheritedObjectType), $_.IsInherited })
    sacl = @($a.Audit | ForEach-Object { '{0}|{1}|{2}|{3}|{4}|{5}|inherited={6}' -f $_.IdentityReference, $_.AuditFlags, $_.ActiveDirectoryRights, (GN $_.ObjectType), $_.InheritanceType, (GN $_.InheritedObjectType), $_.IsInherited })
  }
}
$props = 'objectClass', 'objectGUID', 'objectSid', 'sAMAccountName', 'msDS-SupportedEncryptionTypes', 'member', 'memberOf',
  'servicePrincipalName', 'userAccountControl', 'pwdLastSet', 'description', 'info', 'whenCreated'
$objs = foreach ($o in (Get-ADObject -SearchBase $lab -Filter * -Properties $props | Sort-Object DistinguishedName)) {
  $r = [ordered]@{ dn = $o.DistinguishedName; class = $o.objectClass; guid = "$($o.objectGUID)" }
  foreach ($p in $props[2..11]) {
    $v = @($o.$p | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
    if ($v.Count -eq 0) { continue }
    if ($p -in 'member', 'memberOf', 'servicePrincipalName') { $r[$p] = @($v | Sort-Object) } else { $r[$p] = $v[0] }
  }
  if ($o.whenCreated) { $r['whenCreated'] = $o.whenCreated.ToUniversalTime().ToString('o') }
  $r['acl'] = Acl1 $o.DistinguishedName
  $r
}
$ap = @(auditpol /get /category:"DS Access","Account Logon","Account Management" /r | ConvertFrom-Csv |
  ForEach-Object { '{0}={1}' -f $_.Subcategory, $_.'Inclusion Setting' })
$out = [ordered]@{
  tool = 'range-ad-snapshot'; taken_utc = (Get-Date).ToUniversalTime().ToString('o'); host = $env:COMPUTERNAME
  domain = $d.DNSRoot; auditpol = $ap; objects = @($objs)
}
'NSJSON-BEGIN'
$out | ConvertTo-Json -Depth 6 -Compress
'NSJSON-END'
exit 0
