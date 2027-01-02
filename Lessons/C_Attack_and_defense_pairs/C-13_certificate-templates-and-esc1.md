# Lesson C.13: Certificate templates and ESC1

Elective C: Attack and defense pairs · about 90 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

[Trusts and certificate services](../11_Enterprise_directories/11-05_ad-trusts-and-adcs.md) (Lesson 11.5) showed ESC1 with OpenSSL: a CA that copies the name from the request will sign a certificate in anyone's name, and nothing in the certificate shows it. In a real domain that CA is an enterprise CA in Active Directory Certificate Services, and the setting lives in a **certificate template**. Microsoft Defender for Identity reports ESC1 as one of the most common AD CS misconfigurations, and MITRE ATT&CK lists the abuse of misconfigured templates under T1649, Steal or Forge Authentication Certificates.

This lesson works from the defender's side only. It runs no attack tool and requests no certificate in anyone else's name. It adds an enterprise CA to the lab inside a snapshot, plants one bad template, finds it with the same kind of sweep [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) and [Replication rights and the krbtgt key](C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12) used (`Get-Acl` on the `AD:` drive, `dsacls`, `Get-ADObject`), sees it from an ordinary user's seat, and reads what the CA's own log records when that user enrolls in her own name. Then it fixes the template and proves it closed, and looks for what the fix left behind: certificates the template had already issued.

## Before you start

This lesson builds on these:

- Security descriptors, DACLs and SACLs, from [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3), and [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11)'s sweep of access lists.
- The Security log, audit subcategories and reading events with `Get-WinEvent`, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Certificates, chains, CRLs and revocation, from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4).
- The configuration partition and the forest it is shared by, from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).
- Signing in with a certificate through Kerberos, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- Enterprise CAs, templates, enrollment, EKUs, the enrollee-supplied subject and strong certificate mapping, from [Trusts and certificate services](../11_Enterprise_directories/11-05_ad-trusts-and-adcs.md) (Lesson 11.5).
- Attack paths and how a defender breaks them, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).

To run the lab you need the lab domain from Mission 11 Part 2: the domain controller, the member server and the Windows 11 VM joined to it. Take powered-off snapshots of all three before you start; restoring them is the undo for everything here, the CA role included. Blocks marked for the domain controller or the member server run in a PowerShell window opened as Administrator, signed in as a domain administrator (a member of Enterprise Admins). Blocks marked for the workstation run in an ordinary PowerShell window, signed in as `hd-ana`, the help desk user the first block makes: no admin rights and no extra tools installed. If you can't run the domain, Try it Parts 1 and 2 use this run's results as supplied data in WSL.

### Lab setup: an enterprise CA on the member server

The lab has no CA yet, so the setup adds one. These three blocks are setup, not the lesson: they install a Windows Server role, which this course does only inside a snapshot you will restore. A CA belongs on a member server, not on a domain controller; Microsoft's guidance treats AD CS servers as Tier 0 all the same, like domain controllers.

The first block, on the domain controller, makes `hd-ana` and turns on Directory Service Changes auditing (event 5136), which this domain controller doesn't record by default.

**Windows PowerShell**

```powershell
# SETUP, on the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force $HOME\c13 | Out-Null; Set-Location $HOME\c13
# One help desk user, an ordinary domain user (you type its password)
New-ADUser -Name hd-ana -SamAccountName hd-ana -UserPrincipalName hd-ana@ad.lab.test -AccountPassword (Read-Host 'Password for hd-ana' -AsSecureString) -Enabled $true
# Record changes to directory objects (event 5136), which is not configured on this DC
auditpol /set /subcategory:"Directory Service Changes" /success:enable
# Show hd-ana's groups: Domain Users only
Get-ADPrincipalGroupMembership hd-ana | ForEach-Object { 'hd-ana member of ' + $_.Name }
```

```text
The command was successfully executed.

hd-ana member of Domain Users
```

The second, on the member server, adds the role, makes it an enterprise root CA called `NSLAB-Lab-CA`, and turns on its auditing. A CA records requests and issued certificates only when two things are on: the Certification Services audit subcategory, and the CA's own **CA audit filter**, which Microsoft's *Securing PKI* sets with `certutil -setreg CA\AuditFilter`. Both were off.

**Windows PowerShell**

```powershell
# SETUP, on the member server NSLAB-SRV01, signed in as a domain administrator (a member of Enterprise Admins): add the CA role
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools | Format-Table Success, RestartNeeded, ExitCode -AutoSize
# Make it an enterprise root CA with Microsoft's defaults (an enterprise CA publishes itself in the directory and issues from templates)
Install-AdcsCertificationAuthority -CAType EnterpriseRootCa -CACommonName 'NSLAB-Lab-CA' -Force | Format-List ErrorId, ErrorString
# Record certificate requests and issued certificates: the Certification Services audit subcategory, success and failure
auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable
# The CA's own audit filter: 127 turns on all seven of its event groups (Microsoft's Securing PKI, Appendix B)
certutil -setreg CA\AuditFilter 127
# The filter takes effect when the CA service restarts
Restart-Service certsvc
# Wait until the CA answers again (up to a minute)
for ($i = 0; $i -lt 12; $i++) { Start-Sleep 5; certutil -ping | Out-Null; if ($LASTEXITCODE -eq 0) { break } }
# The CA answers, and these are the templates it publishes out of the box
certutil -ping
# The templates this CA publishes now (name: display name), one per line
certutil -CATemplates
```

```text
Success RestartNeeded ExitCode
------- ------------- --------
   True            No  Success

ErrorId     : 0
ErrorString :

The command was successfully executed.

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\NSLAB-Lab-CA\AuditFilter:

New Value:
  AuditFilter REG_DWORD = 7f (127)
CertUtil: -setreg command completed successfully.
The CertSvc service may need to be restarted for changes to take effect.
Connecting to NSLAB-SRV01.ad.lab.test\NSLAB-Lab-CA ...
Server "NSLAB-Lab-CA" ICertRequest2 interface is alive (0ms)
CertUtil: -ping command completed successfully.
DirectoryEmailReplication: Directory Email Replication -- Auto-Enroll: Access is denied.
DomainControllerAuthentication: Domain Controller Authentication -- Auto-Enroll: Access is denied.
KerberosAuthentication: Kerberos Authentication -- Auto-Enroll: Access is denied.
EFSRecovery: EFS Recovery Agent -- Auto-Enroll: Access is denied.
EFS: Basic EFS -- Auto-Enroll: Access is denied.
DomainController: Domain Controller -- Auto-Enroll: Access is denied.
WebServer: Web Server -- Auto-Enroll: Access is denied.
Machine: Computer -- Auto-Enroll: Access is denied.
User: User -- Auto-Enroll: Access is denied.
SubCA: Subordinate Certification Authority -- Auto-Enroll: Access is denied.
Administrator: Administrator -- Auto-Enroll: Access is denied.
CertUtil: -CATemplates command completed successfully.
```

The last lines are the templates the CA publishes out of the box. "Auto-Enroll: Access is denied" is the CA's answer for the administrator running the block: it may enroll in those templates by hand, not automatically.

The third, on the workstation as an administrator, makes the workstation trust the new CA now instead of at its next policy refresh.

**Windows PowerShell**

```powershell
# SETUP, on the workstation as an administrator: apply computer policy now; a domain member then trusts the new enterprise CA (otherwise this happens at the next refresh)
gpupdate /target:computer /force | Select-Object -Last 2
# Start the autoenrollment task, which also downloads the enterprise CAs' certificates from the directory
certutil -pulse | Select-Object -Last 1
# The new CA's certificate in the machine's trusted roots, and in the enterprise store used for logon (NTAuth)
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -match 'NSLAB-Lab-CA' | ForEach-Object { 'trusted root ' + $_.Subject }
# The NTAuth store lists the CAs allowed to issue certificates that sign users in
certutil -enterprise -store NTAuth | Select-String 'NSLAB-Lab-CA' | Select-Object -First 1
```

```text
CertUtil: -pulse command completed successfully.
trusted root CN=NSLAB-Lab-CA, DC=ad, DC=lab, DC=test

Issuer: CN=NSLAB-Lab-CA, DC=ad, DC=lab, DC=test
```

The CA's certificate is now a trusted root on the workstation and in the enterprise NTAuth store, the list of CAs whose certificates may sign users in. Without that step the run's first request failed with `CERT_E_UNTRUSTEDROOT`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the four parts of ESC1 in a template's attributes: the name flag, the uses (EKUs), the Enroll right for a broad group, and no approval step, on a template a CA publishes.
- Sweep every template in the forest for all four, see the same template from an ordinary user's seat, and read the requests and issued certificates in the CA's own log.
- Fix a template three ways, prove it closed, and find and revoke what it had already issued.

## Templates that let the requester name the account, read from both seats

### The problem

Northstar's new CA has been running for a week. A project team asked for "a user certificate we can fill in ourselves for the VPN appliance", and someone duplicated the User template and checked the box. The security lead wants to know which templates in the forest would issue a sign-in certificate in any name to any user, what an ordinary user can see of that, and what the CA would record if one were used.

### The four parts of ESC1, in a template's attributes

A template is an object of class `pKICertificateTemplate` in `CN=Certificate Templates,CN=Public Key Services,CN=Services` in the configuration partition, so one template serves every domain in the forest. Microsoft Defender for Identity's ESC1 assessment names the parts, and each maps to something a sweep can read:

- **The requester supplies the subject.** The template's **name flag**, `msPKI-Certificate-Name-Flag`, has bit `0x1`, `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` in Microsoft's [MS-CRTD]. The console calls it "Supply in the request". Without it the CA builds the subject from the requester's own directory entry.
- **A use that signs a user in.** The extended key usage list (`pKIExtendedKeyUsage`, and `msPKI-Certificate-Application-Policy` on version 2 templates) holds Client Authentication (`1.3.6.1.5.5.7.3.2`), Smart Card Logon, PKINIT client authentication or Any Purpose. Microsoft's ESC2 assessment adds a template with no EKU at all, which is good for any purpose.
- **A broad group may enroll.** The template's access list grants the **Enroll right** (the extended right `Certificate-Enrollment`, GUID `0e10c968-78fb-11d2-90d4-00c04f79dc55`, display name Enroll) to a group like Domain Users, Authenticated Users or Everyone. AutoEnroll, all extended rights and GenericAll count too.
- **Nothing stops issue.** No CA certificate manager approval (enrollment flag `0x2`) and no required authorized signatures (`msPKI-RA-Signature` above 0).

And one condition outside the template: a CA must publish it. A **published template** is one named in a CA's `certificateTemplates` attribute under `CN=Enrollment Services`; a template only stored in the directory can't be requested. Microsoft's remediation list breaks the chain at any of these points: turn off "Supply in the request", remove the authentication EKUs, remove the broad enrollment, turn on manager approval, or stop publishing the template.

![ESC1's parts: the requester supplies the subject, an extended key usage signs a user in, a broad group may enroll and nothing stops issue, plus a CA that publishes the template. Breaking any one part closes it.](assets/c-13-esc1-parts.svg)

### Worked example: one template nobody should have made

The block below plants the template. It first adds an audit entry on the templates container so every later write to a template is recorded (event 5136). Then it copies the built-in User template's settings into a new version 2 template, `NSLabUser`, gives it its own OID, sets the name flag to `1`, grants Enroll to Domain Users and asks the CA to publish it.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location $HOME\c13
# Where certificate templates live: the configuration partition, shared by every domain in the forest
$cfg = (Get-ADRootDSE).configurationNamingContext; $pks = "CN=Public Key Services,CN=Services,$cfg"; $tc = "CN=Certificate Templates,$pks"
# Audit every write to a template (event 5136): one inherited audit entry on the templates container, for Everyone
$a = Get-Acl "AD:$tc" -Audit; $a.AddAuditRule((New-Object System.DirectoryServices.ActiveDirectoryAuditRule([Security.Principal.SecurityIdentifier]'S-1-1-0', [DirectoryServices.ActiveDirectoryRights]'WriteProperty', [Security.AccessControl.AuditFlags]'Success', [DirectoryServices.ActiveDirectorySecurityInheritance]'All'))); Set-Acl "AD:$tc" $a
# Read the built-in User template: the copy starts from its settings
$u = Get-ADObject "CN=User,$tc" -Properties *
# Every template needs its own OID under the forest's base OID, registered in the OID container
$base = (Get-ADObject "CN=OID,$pks" -Properties msPKI-Cert-Template-OID).'msPKI-Cert-Template-OID'
# The new template's OID: the base plus two random numbers
$oid = '{0}.{1}.{2}' -f $base, (Get-Random -Minimum 1000000 -Maximum 16777215), (Get-Random -Minimum 1000000 -Maximum 16777215)
# Register the OID with the template's display name
New-ADObject -Name ('{0}.{1}' -f (Get-Random -Minimum 1000000 -Maximum 16777215), ([guid]::NewGuid().ToString('N').ToUpper())) -Type msPKI-Enterprise-Oid -Path "CN=OID,$pks" -OtherAttributes @{ flags = 1; 'msPKI-Cert-Template-OID' = $oid; displayName = 'NS Lab User' }
# The bad template: the User template's key and lifetime settings, its three uses (Client Authentication among them), and name flag 1 = the requester supplies the subject
New-ADObject -Name NSLabUser -Type pKICertificateTemplate -Path $tc -DisplayName 'NS Lab User' -OtherAttributes @{
  # General flags, key spec, issuing depth, critical extensions and key usage copied from User
  flags = $u.flags; revision = 100; pKIDefaultKeySpec = $u.pKIDefaultKeySpec; pKIMaxIssuingDepth = $u.pKIMaxIssuingDepth; pKICriticalExtensions = [string[]]$u.pKICriticalExtensions; pKIKeyUsage = $u.pKIKeyUsage
  # Lifetimes and providers copied from User
  pKIExpirationPeriod = $u.pKIExpirationPeriod; pKIOverlapPeriod = $u.pKIOverlapPeriod; pKIDefaultCSPs = [string[]]$u.pKIDefaultCSPs
  # The uses, copied from User: encrypting file system, secure email, client authentication
  pKIExtendedKeyUsage = [string[]]$u.pKIExtendedKeyUsage; 'msPKI-Certificate-Application-Policy' = [string[]]$u.pKIExtendedKeyUsage
  # Version 2 template settings: no approval, no signatures, exportable key, 2048-bit minimum, the new OID
  'msPKI-Template-Schema-Version' = 2; 'msPKI-Template-Minor-Revision' = 1; 'msPKI-RA-Signature' = 0; 'msPKI-Enrollment-Flag' = 0; 'msPKI-Private-Key-Flag' = 16; 'msPKI-Minimal-Key-Size' = 2048; 'msPKI-Cert-Template-OID' = $oid
  # The mistake: CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1), "Supply in the request"
  'msPKI-Certificate-Name-Flag' = 1 }
# Open enrollment to every domain user (CA = control access, Enroll is the right's display name)
dsacls "CN=NSLabUser,$tc" /G "NSLAB\Domain Users:CA;Enroll" | Select-Object -Last 1
# Publish it on the CA, so the CA will issue from it; a CA sees a new template only after it next reads the directory, so try every 10 seconds
$t0 = Get-Date; for ($i = 0; $i -lt 60; $i++) { $r = certutil -config 'NSLAB-SRV01.ad.lab.test\NSLAB-Lab-CA' -SetCAtemplates +NSLabUser; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 10 }
# The last answer, and how long the CA took to see the template
'{0} (after {1:N0} s)' -f ($r | Select-Object -Last 1), ((Get-Date) - $t0).TotalSeconds
# The template as the directory holds it now
Get-ADObject "CN=NSLabUser,$tc" -Properties msPKI-Certificate-Name-Flag, pKIExtendedKeyUsage, msPKI-Template-Schema-Version | Format-List Name, msPKI-Certificate-Name-Flag, pKIExtendedKeyUsage, msPKI-Template-Schema-Version
```

```text
The command completed successfully
CertUtil: -SetCATemplates command completed successfully. (after 403 s)

Name                          : NSLabUser
msPKI-Certificate-Name-Flag   : 1
pKIExtendedKeyUsage           : {1.3.6.1.5.5.7.3.2, 1.3.6.1.5.5.7.3.4, 1.3.6.1.4.1.311.10.3.4}
msPKI-Template-Schema-Version : 2
```

Name flag `1`, and three uses copied from User: Client Authentication, Secure Email and Encrypting File System. Nothing about this object looks unusual in a list of templates; its display name is ordinary and its uses are User's. The CA took 403 seconds to accept it: a CA learns about a new template when it next reads the directory, which is why the block retries.

### Worked example: the first sweep

`escsweep.ps1` reads every template in the forest and checks the four parts plus publication. It reads the template's own attributes and its access list; it marks a template `FINDING` only when all five hold.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location $HOME\c13
# Write escsweep.ps1: every certificate template, and whether it has all four parts of ESC1
@'
# The templates container and the CAs' enrollment objects (which templates each CA publishes)
$cfg = (Get-ADRootDSE).configurationNamingContext; $pks = "CN=Public Key Services,CN=Services,$cfg"
$published = @(Get-ADObject -SearchBase "CN=Enrollment Services,$pks" -Filter * -Properties certificateTemplates | ForEach-Object { $_.certificateTemplates })
# Uses that let a certificate sign a user in: Client Authentication, Smart Card Logon, PKINIT client, Any Purpose
$authEku = '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.4', '2.5.29.37.0'
# The Enroll and AutoEnroll rights' GUIDs, and the broad groups: Everyone, Authenticated Users, Domain Users, Domain Computers
$enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
$dom = (Get-ADDomain).DomainSID.Value; $broad = @('S-1-1-0', 'S-1-5-11', "$dom-513", "$dom-515")
# One line per template
Get-ADObject -SearchBase "CN=Certificate Templates,$pks" -SearchScope OneLevel -Filter * -Properties * | Sort-Object Name | ForEach-Object {
  # 1: the requester supplies the subject (name flag bit 0x1)
  $supply = [bool]($_.'msPKI-Certificate-Name-Flag' -band 1)
  # 2: a use that signs a user in; no use at all also counts (any purpose)
  $ekus = @($_.pKIExtendedKeyUsage) + @($_.'msPKI-Certificate-Application-Policy') | Where-Object { $_ }
  $auth = ($ekus.Count -eq 0) -or [bool]($ekus | Where-Object { $authEku -contains $_ })
  # 3: a broad group may enroll (Enroll, AutoEnroll, all extended rights, or full control)
  $acl = Get-Acl "AD:$($_.DistinguishedName)"
  $who = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and (($_.ActiveDirectoryRights -match 'ExtendedRight' -and ($enroll -contains $_.ObjectType.ToString() -or $_.ObjectType -eq [guid]::Empty)) -or $_.ActiveDirectoryRights -match 'GenericAll') } | ForEach-Object { try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' } } | Where-Object { $broad -contains $_ })
  # 4: nothing stops issue: no CA manager approval (enrollment flag 0x2) and no authorized signatures
  $gate = [bool]($_.'msPKI-Enrollment-Flag' -band 2) -or ([int]$_.'msPKI-RA-Signature' -gt 0)
  # Published on a CA, or only stored in the directory
  $pub = $published -contains $_.Name
  # All four, on a published template: FINDING
  $f = if ($supply -and $auth -and $who.Count -and -not $gate -and $pub) { 'FINDING' } else { '' }
  '{0,-34} supply={1,-5} auth={2,-5} broad-enroll={3,-5} gate={4,-5} published={5,-5} {6}' -f $_.Name, $supply, $auth, [bool]$who.Count, $gate, $pub, $f
}
'@ | Set-Content escsweep.ps1
# The first sweep: every template in the forest
.\escsweep.ps1
```

```text
Administrator                      supply=False auth=True  broad-enroll=False gate=False published=True
CA                                 supply=True  auth=True  broad-enroll=False gate=False published=False
CAExchange                         supply=True  auth=False broad-enroll=False gate=False published=False
CEPEncryption                      supply=True  auth=False broad-enroll=False gate=False published=False
ClientAuth                         supply=False auth=True  broad-enroll=True  gate=False published=False
CodeSigning                        supply=False auth=False broad-enroll=False gate=False published=False
CrossCA                            supply=True  auth=True  broad-enroll=False gate=True  published=False
CTLSigning                         supply=False auth=False broad-enroll=False gate=False published=False
DirectoryEmailReplication          supply=False auth=False broad-enroll=False gate=False published=True
DomainController                   supply=False auth=True  broad-enroll=False gate=False published=True
DomainControllerAuthentication     supply=False auth=True  broad-enroll=False gate=False published=True
EFS                                supply=False auth=False broad-enroll=True  gate=False published=True
EFSRecovery                        supply=False auth=False broad-enroll=False gate=False published=True
EnrollmentAgent                    supply=False auth=False broad-enroll=False gate=False published=False
EnrollmentAgentOffline             supply=True  auth=False broad-enroll=False gate=False published=False
ExchangeUser                       supply=True  auth=False broad-enroll=False gate=False published=False
ExchangeUserSignature              supply=True  auth=False broad-enroll=False gate=False published=False
IPSECIntermediateOffline           supply=True  auth=False broad-enroll=False gate=False published=False
IPSECIntermediateOnline            supply=False auth=False broad-enroll=True  gate=False published=False
KerberosAuthentication             supply=False auth=True  broad-enroll=False gate=False published=True
KeyRecoveryAgent                   supply=False auth=False broad-enroll=False gate=True  published=False
Machine                            supply=False auth=True  broad-enroll=True  gate=False published=True
MachineEnrollmentAgent             supply=False auth=False broad-enroll=False gate=False published=False
NSLabUser                          supply=True  auth=True  broad-enroll=True  gate=False published=True  FINDING
OCSPResponseSigning                supply=False auth=False broad-enroll=False gate=False published=False
OfflineRouter                      supply=True  auth=True  broad-enroll=False gate=False published=False
RASAndIASServer                    supply=False auth=True  broad-enroll=False gate=False published=False
SmartcardLogon                     supply=False auth=True  broad-enroll=False gate=False published=False
SmartcardUser                      supply=False auth=True  broad-enroll=False gate=False published=False
SubCA                              supply=True  auth=True  broad-enroll=False gate=False published=True
User                               supply=False auth=True  broad-enroll=True  gate=False published=True
UserSignature                      supply=False auth=True  broad-enroll=True  gate=False published=False
WebServer                          supply=True  auth=False broad-enroll=False gate=False published=True
Workstation                        supply=False auth=True  broad-enroll=True  gate=False published=False
```

34 templates, one `FINDING`: `NSLabUser`. The built-in templates show why each part matters. `SubCA` and `WebServer` let the requester supply the subject, but only administrators may enroll in them; `User` and `Machine` are open to broad groups, but the CA builds their names from the directory. ESC1 needs all of them at once, so a sweep that checks one part reports noise.

### Worked example: the help desk's view

Now `hd-ana`, signed in on the workstation with no admin rights and no RSAT. Any domain user may read templates in the configuration partition, so she can see the same four parts the sweep saw, and ask the CA which templates it would let her use.

**Windows PowerShell** (on the workstation, as `hd-ana`)

```powershell
# On the workstation, signed in as hd-ana (an ordinary domain user, no admin rights, no RSAT): who am I
whoami
# The configuration partition's name, read from the directory through ADSI (built into Windows)
$cfg = ([adsi]'LDAP://RootDSE').configurationNamingContext
# The template, as any domain user may read it
$t = [adsi]"LDAP://CN=NSLabUser,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
# Its name flag and its uses
'name flag {0}; uses {1}' -f $t.Properties['msPKI-Certificate-Name-Flag'].Value, (@($t.Properties['pKIExtendedKeyUsage']) -join ', ')
# This user's own SIDs: the account and every group it is in
$mine = @([Security.Principal.WindowsIdentity]::GetCurrent().User) + [Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value }
# Entries on the template that give one of those SIDs the Enroll right
$t.ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $mine -contains $_.IdentityReference.Value -and $_.ObjectType -eq [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55' } | ForEach-Object { 'enroll granted to {0} ({1})' -f $_.IdentityReference.Translate([Security.Principal.NTAccount]), $_.AccessControlType }
# The CA's own answer for the two user templates it publishes ("Auto-Enroll: Access is denied" means enroll by hand only)
certutil -config 'NSLAB-SRV01.ad.lab.test\NSLAB-Lab-CA' -CATemplates | Where-Object { $_ -match '^(NSLabUser|User):' }
```

```text
nslab\hd-ana
name flag 1; uses 1.3.6.1.5.5.7.3.2, 1.3.6.1.5.5.7.3.4, 1.3.6.1.4.1.311.10.3.4
enroll granted to NSLAB\Domain Users (Allow)
NSLabUser: NS Lab User -- Auto-Enroll: Access is denied.
User: User -- Auto-Enroll: Access is denied.
```

She sees name flag `1`, Client Authentication, and Enroll granted to her through Domain Users, and the CA lists `NSLabUser` among the templates it publishes. That is everything ESC1 needs, read without any special tool. An attacker on any domain account reads the same.

### Worked example: a request in her own name

This lesson makes one request from `hd-ana`, in her own name, so the CA's log has something real to show. She makes a key in her own store and supplies the subject `CN=hd-ana`.

**Windows PowerShell** (on the workstation, as `hd-ana`)

```powershell
# On the workstation as hd-ana: a certificate in hd-ana's OWN name from the bad template: a new key in her store, and the subject she supplies
$r = Get-Certificate -Template NSLabUser -SubjectName 'CN=hd-ana' -CertStoreLocation Cert:\CurrentUser\My
# The result, and what the CA put in the certificate
'status {0}; subject {1}; serial {2}' -f $r.Status, $r.Certificate.Subject, $r.Certificate.SerialNumber
# Each extension by OID, with its text; 1.3.6.1.4.1.311.25.2 would carry the account's SID
$r.Certificate.Extensions | ForEach-Object { '{0} {1}' -f $_.Oid.Value, ($_.Format($false)) }
```

```text
status Issued; subject CN=hd-ana; serial 39000000033DB1EB6C5FD395C0000000000003
1.3.6.1.4.1.311.21.7 Template=1.3.6.1.4.1.311.21.8.13917462.4217035.6112145.13935921.5619727.121.15697211.6635788, Major Version Number=100, Minor Version Number=1
2.5.29.37 Client Authentication (1.3.6.1.5.5.7.3.2), Secure Email (1.3.6.1.5.5.7.3.4), Encrypting File System (1.3.6.1.4.1.311.10.3.4)
2.5.29.15 Digital Signature, Key Encipherment (a0)
1.3.6.1.4.1.311.21.10 [1]Application Certificate Policy:Policy Identifier=Client Authentication, [2]Application Certificate Policy:Policy Identifier=Secure Email, [3]Application Certificate Policy:Policy Identifier=Encrypting File System
2.5.29.14 58a2cdbad2cc310ed430f8b41b239d277437dc2b
2.5.29.35 KeyID=f01a646b2b00c86406c125cf6d5f063f57f605d7
2.5.29.31 [1]CRL Distribution Point: Distribution Point Name:Full Name:URL=ldap:///CN=NSLAB-Lab-CA,CN=NSLAB-SRV01,CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=ad,DC=lab,DC=test?certificateRevocationList?base?objectClass=cRLDistributionPoint (ldap:///CN=NSLAB-Lab-CA,CN=NSLAB-SRV01,CN=CDP,CN=Public%20Key%20Services,CN=Services,CN=Configuration,DC=ad,DC=lab,DC=test?certificateRevocationList?base?objectClass=cRLDistributionPoint)
1.3.6.1.5.5.7.1.1 [1]Authority Info Access: Access Method=Certification Authority Issuer (1.3.6.1.5.5.7.48.2), Alternative Name=URL=ldap:///CN=NSLAB-Lab-CA,CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=ad,DC=lab,DC=test?cACertificate?base?objectClass=certificationAuthority (ldap:///CN=NSLAB-Lab-CA,CN=AIA,CN=Public%20Key%20Services,CN=Services,CN=Configuration,DC=ad,DC=lab,DC=test?cACertificate?base?objectClass=certificationAuthority)
```

`Issued`, with the subject she typed. The certificate carries Client Authentication, one of the uses a sign-in accepts. Look at what is missing: there is no subject alternative name the CA took from the directory, and no extension `1.3.6.1.4.1.311.25.2`, the SID extension that KB5014754 added for strong certificate mapping ([Trusts and certificate services](../11_Enterprise_directories/11-05_ad-trusts-and-adcs.md) (Lesson 11.5)). Microsoft's KB5014754 page says enterprise CAs add it to certificates issued against online templates, the ones that build the name from the directory. `NSLabUser` isn't one, and the run's certificate has none. [MS-WCCE] says that for a template with the supply flag set the CA takes that extension from the request, so strong mapping alone doesn't make ESC1 safe: the fix is the template. This certificate, with a common name only, has nothing that maps it strongly to an account, so an updated domain controller should refuse it (not tried here). The danger is a request that also fills in the alternative name and that extension.

### Worked example: what the CA recorded

On the member server, the CA's events and its database.

**Windows PowerShell** (on the member server)

```powershell
# On the member server NSLAB-SRV01 (the CA), as a domain administrator: the CA's audit events, oldest first
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4886, 4887, 4888, 4898 } -ErrorAction SilentlyContinue | Sort-Object RecordId | ForEach-Object {
  # The event's fields by name, from its XML
  $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = "$($n.'#text')" }
  # Time in UTC, event ID, request ID, who asked, the subject and alternative name in the request, and the template (4898: the template the CA loaded)
  '{0:u} {1} req={2} requester={3} subject={4} san={5} template={6}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, $d['RequestId'], $d['Requester'], $d['Subject'], $d['SubjectAlternativeName'], ($d['CertificateTemplate'] + $d['TemplateInternalName'])
}
# The CA's database: every request, who made it, the name in the certificate, the template and the outcome
certutil -view -out 'RequestID,RequesterName,CommonName,UPN,CertificateTemplate,Disposition' csv
```

```text
2026-12-08 18:11:55Z 4886 req=3 requester=NSLAB\hd-ana subject=CN=hd-ana san= template=NSLabUser
2026-12-08 18:11:55Z 4898 req= requester= subject= san= template=NSLabUser
2026-12-08 18:11:55Z 4887 req=3 requester=NSLAB\hd-ana subject=CN=hd-ana san= template=NSLabUser
"Issued Request ID","Requester Name","Issued Common Name","User Principal Name","Certificate Template","Request Disposition"
"1","NSLAB\NSLAB-SRV01$","NSLAB-Lab-CA","EMPTY","EMPTY","15 -- CA Cert"
"3","NSLAB\hd-ana","hd-ana","EMPTY","1.3.6.1.4.1.311.21.8.13917462.4217035.6112145.13935921.5619727.121.15697211.6635788","20 -- Issued"
```

Three events, in order: 4886 (a request received), 4898 (the CA loaded the `NSLabUser` template to process it) and 4887 (the request approved and a certificate issued). Both request events carry the requester (`NSLAB\hd-ana`), the subject and alternative name from the request, and the template. That pairing is the defender's ESC1 check: on a template that lets the requester supply the subject, compare the requester with the name in the certificate. Which name? The **alternative name (SAN) when there is one**, because that's the one Windows uses to find the account ([Trusts and certificate services](../11_Enterprise_directories/11-05_ad-trusts-and-adcs.md) (Lesson 11.5)), and the subject only when there isn't. Here the SAN is empty and the subject matches. In an abuse the name that counts doesn't match: a 4887 whose requester is an ordinary user and whose SAN or subject names an administrator. In the usual ESC1 form the subject still says `CN=jlee` and only the SAN says `administrator@ad.lab.test`, so a check of the subject alone calls it fine. This lesson made no request in another person's name. A test request on December 31, with the made-up name `probe@ad.lab.test`, shows how this CA writes a filled one. In the 4887 the field takes more than one line: `Other Name:`, then `Principal Name=probe@ad.lab.test` on the next. So the block above would print that event across three lines. A computer's name appears as `DNS Name=`. The database row says the same as the events, with disposition `20 -- Issued`; it stores the template as its OID, since `NSLabUser` is a version 2 template. Don't read the `User Principal Name` column as the alternative name: it can say `EMPTY` when there is one, as the second procedure below shows.

### Check your understanding

1. The first sweep marked `SubCA` with `supply=True auth=True`, and a colleague wants to report it. Explain why it isn't a finding.
2. Which four lines of `hd-ana`'s output told her the template was open to ESC1?
3. Why did the run's certificate have no SID extension, and why does that matter for KB5014754?

## Fixing the template, and the certificates it already issued

### The problem

The template is found. The easy ending is to fix it, run the sweep, see no `FINDING` and close the ticket. But a template is only the rule for future requests. Anything it issued before the fix is a separate object, held by whoever requested it and valid until it expires or is revoked.

### Worked example: three fixes and the sweep again

Microsoft's remediation list asks for at least one fix; this block applies three, since nobody needs the template: the name now comes from the directory (the block copies the built-in User template's name flag), the Domain Users entry goes, and the CA stops publishing it.

**Windows PowerShell**

```powershell
# On the domain controller, in the lesson folder
Set-Location $HOME\c13
# The templates container
$cfg = (Get-ADRootDSE).configurationNamingContext; $tc = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"
# Fix 1: build the subject from the directory, as the built-in User template does (copy User's name flag), so the requester supplies nothing
$flag = (Get-ADObject "CN=User,$tc" -Properties msPKI-Certificate-Name-Flag).'msPKI-Certificate-Name-Flag'
# Write it, and raise the template's minor revision so clients and the CA see a new version
Set-ADObject "CN=NSLabUser,$tc" -Replace @{ 'msPKI-Certificate-Name-Flag' = $flag; 'msPKI-Template-Minor-Revision' = 2 }
# Fix 2: remove every entry Domain Users holds on the template (/R = revoke)
dsacls "CN=NSLabUser,$tc" /R "NSLAB\Domain Users" | Select-Object -Last 1
# Fix 3: nobody needs this template, so the CA stops publishing it
certutil -config 'NSLAB-SRV01.ad.lab.test\NSLAB-Lab-CA' -SetCAtemplates -NSLabUser | Select-Object -Last 1
# The new name flag, in hex
'NSLabUser name flag now 0x{0:X8}' -f [int]$flag
# The sweep again
.\escsweep.ps1 | Where-Object { $_ -match '^(NSLabUser|User) ' -or $_ -match 'FINDING' }
```

```text
The command completed successfully
CertUtil: -SetCATemplates command completed successfully.
NSLabUser name flag now 0xA6000000
NSLabUser                          supply=False auth=True  broad-enroll=False gate=False published=False
User                               supply=False auth=True  broad-enroll=True  gate=False published=True
```

The new name flag is `0xA6000000`, User's own. `NSLabUser` now fails three of the checks, and the sweep's only `FINDING` is gone. The `User` line is there for comparison: open to Domain Users and published, but its name comes from the directory.

### Worked example: from her seat again

**Windows PowerShell** (on the workstation, as `hd-ana`)

```powershell
# On the workstation as hd-ana: ask for the same certificate again
try { Get-Certificate -Template NSLabUser -SubjectName 'CN=hd-ana' -CertStoreLocation Cert:\CurrentUser\My -ErrorAction Stop | Out-Null; 'issued again' } catch { 'refused: ' + ($_.Exception.Message -split ':')[-1].Trim() }
# The certificate from before is still in her store, and it has not expired
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Issuer -match 'NSLAB-Lab-CA' } | ForEach-Object { 'still held: {0}, serial {1}, valid until {2:yyyy-MM-dd}' -f $_.Subject, $_.SerialNumber, $_.NotAfter }
```

```text
refused: The permissions on the certificate template do not allow the current user to enroll for this type of certificate. 0x80094012 (-2146877422 CERTSRV_E_TEMPLATE_DENIED)
still held: CN=hd-ana, serial 39000000033DB1EB6C5FD395C0000000000003, valid until 2027-12-08
```

The request is refused (`CERTSRV_E_TEMPLATE_DENIED`): she may no longer enroll. And the certificate from the earlier request is still in her store, valid until 2027-12-08, a year after it was issued. Had the name in it been an administrator's, the fix above would have changed nothing about it. That is what the first procedure, fixing the template, missed.

### Worked example: the second procedure, the CA's database

The second procedure starts from the CA, not the template. The **CA database** keeps every certificate it issued, with the requester, the names in it and the template. This block, on the member server, lists every certificate issued from `NSLabUser`, revokes them all and publishes a new certificate revocation list. All of them, not only the ones whose name differs from the requester's: the CA never checked any of those names, so none of them can be trusted to name the right account.

**Windows PowerShell** (on the member server)

```powershell
# On the member server NSLAB-SRV01 (the CA), as a domain administrator: the configuration partition, read through ADSI
$cfg = ([adsi]'LDAP://RootDSE').configurationNamingContext
# The NSLabUser template's OID: the CA's database stores version 2 templates by OID
$oid = ([adsi]"LDAP://CN=NSLabUser,CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg").Properties['msPKI-Cert-Template-OID'].Value
# Every certificate the CA issued from that template (disposition 20 = issued): who asked, the subject, its serial number
$rows = certutil -view -restrict "CertificateTemplate==$oid,Disposition==20" -out 'RequestID,RequesterName,CommonName,SerialNumber' csv | ConvertFrom-Csv
# The alternative names stand in the certificate's extension 2.5.29.17; read it for each request (the database's own UPN column can say EMPTY when there is one)
function San ($id) { $t = certutil -view -restrict "RequestID==$id" -out 'ext:2.5.29.17'; $n = $t | Where-Object { $_ -match '^\s+[\w. ]+=' } | ForEach-Object { $_.Trim() }; if ($n) { $n -join ', ' } elseif ($t -match '2\.5\.29\.17') { 'not readable here, open the certificate' } else { 'none' } }
# One line each: both names were the requester's to choose, so the CA never checked them
$rows | ForEach-Object { 'issued req {0}: requester {1}, name in certificate {2}, serial {3}, alternative name {4}' -f $_.'Issued Request ID', $_.'Requester Name', $_.'Issued Common Name', $_.'Serial Number', (San $_.'Issued Request ID') }
# Revoke each one (reason 0 = unspecified): no certificate from this template can be trusted to name the right account
$rows | ForEach-Object { certutil -revoke $_.'Serial Number' 0 | Select-Object -Last 1 }
# Publish a new certificate revocation list now, so clients can see the revocations
certutil -crl | Select-Object -Last 1
# The template's certificates again: disposition 21 = revoked
certutil -view -restrict "CertificateTemplate==$oid" -out 'RequestID,RequesterName,Disposition' csv
```

```text
issued req 5: requester NSLAB\c13-admin, name in certificate probe2, serial 290000000539d87eea8bf9d067000000000005, alternative name Principal Name=probe@ad.lab.test
issued req 7: requester NSLAB\hd-ana, name in certificate hd-ana, serial 2900000007c089083af922724a000000000007, alternative name none
CertUtil: -revoke command completed successfully.
CertUtil: -revoke command completed successfully.
CertUtil: -CRL command completed successfully.
"Issued Request ID","Requester Name","Request Disposition"
"3","NSLAB\hd-ana","21 -- Revoked"
"5","NSLAB\c13-admin","21 -- Revoked"
"7","NSLAB\hd-ana","21 -- Revoked"
```

This output is from a second lab run, on December 31, 2026, with a new CA. In your lab you should see one row, `hd-ana`'s request 3, as in the run of December 8. The second run had two more requests, made to test this block. For them the template was opened again: one more by `hd-ana` (7), and one by a lab administrator, `c13-admin` (5). Number 5 asked for the subject `CN=probe2` and the alternative name `probe@ad.lab.test`, an account that doesn't exist. Request 3 had been revoked a few minutes earlier, so it stands only in the last list. All three now have disposition `21 -- Revoked`.

Look at row 5. Its alternative name isn't its requester. That is what an abuse looks like. And it shows a trap: the database has a column called `User Principal Name`, and for request 5 that column said `EMPTY`, although the certificate carries the name. So don't judge by that column. The block reads the certificate's own extension `2.5.29.17`, the Subject Alternative Name, instead.

A name can also stand there as a URL. Microsoft describes `URL=tag:microsoft.com,2022-09-14:sid:` followed by an account's SID, a form that newer domain controllers use to find the account. So read every name in the row, and look up whose SID it is. In the run, the function `San` kept only lines with `Name=` and would have missed a URL. It was changed afterward to keep every kind of name. The new version was checked against the saved text of the lab's requests 3, 4 and 5, with the same result, and against a made-up line with a URL. It hasn't run on the lab's CA, and no certificate with a URL was made there.

On a real CA, run the same list with a time limit back to the day the template was created (event 5136 on the template gives that date) and read each row before revoking: a row whose requester isn't the alternative name (or the subject, when the alternative name is `none`) is an incident, not only a cleanup. Then the order is:

1. **Save the evidence:** the row in the CA database, the CA's events and the domain controllers' Security logs.
2. **Disable two accounts:** the requester's, and the one the certificate names. Before you disable an administrator, make sure another one can sign in. Unpublish the template, so nobody can ask again.
3. **Revoke the certificate and publish the list.** Then follow the next part, because revoking isn't the end either.
4. **Give both accounts a new password and end their sessions.** A Kerberos ticket that was already issued outlives the revocation.
5. **Close the other ways in.** Look for other certificates these two accounts asked for, from any template, and for accounts or rights they added.
6. **Search for past use.** On every domain controller, look for event 4768 (a TGT was issued) with the certificate's serial number in `CertSerialNumber`. Then follow the logons of both accounts from that time on.

Finding no 4768 doesn't prove the certificate was never used. The auditing may have been off, or the log may be too short. And a VPN that checks certificates itself keeps its own log. Try it Part 2 practices the search on made-up rows.

### Worked example: is it really dead?

Who has to refuse a stolen certificate? Not its owner's computer. At a sign-in it's the **domain controller**, and for a VPN it's the **VPN appliance**. Each of them decides with the revocation list it holds at that moment. This lab has no certificate sign-in, so it can't show those two. It shows, on the workstation, how a Windows machine holds on to an old list. Back on the workstation, `hd-ana`'s certificate is checked online against the CA's revocation list in her PowerShell window. Then her cached lists are deleted from disk and the check runs twice more: in the same window, and in a new PowerShell process.

**Windows PowerShell** (on the workstation, as `hd-ana`)

```powershell
# On the workstation as hd-ana: a check that finds her certificate from the lab CA, builds its chain with an online revocation check and prints the result
$chk = { $c = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Issuer -match 'NSLAB-Lab-CA' } | Select-Object -First 1; $ch = New-Object Security.Cryptography.X509Certificates.X509Chain; $ch.ChainPolicy.RevocationMode = 'Online'; $ch.ChainPolicy.RevocationFlag = 'EndCertificateOnly'; 'chain valid {0} {1}' -f $ch.Build($c), (($ch.ChainStatus | ForEach-Object { $_.Status }) -join ' ') }
# Run the check in this PowerShell window, minutes after the revocation
'this window: ' + (& $chk)
# The revocation lists her account has cached on disk from the lab CA (downloaded when her certificate was issued)
certutil -urlcache crl | Where-Object { $_ -match 'NSLAB-Lab-CA' } | ForEach-Object { 'cached: ' + ($_ -split '\?')[1] }
# Delete her cached lists from disk
certutil -urlcache crl delete | Out-Null
# Run the check again in this window, which still holds the lists it read in memory
'this window, disk cache deleted: ' + (& $chk)
# Run the same check in a new PowerShell process, which starts with nothing in memory
'new process, disk cache deleted: ' + (powershell -NoProfile -Command $chk)
```

```text
this window: chain valid True
cached: deltaRevocationList
cached: certificateRevocationList
this window, disk cache deleted: chain valid True
new process, disk cache deleted: chain valid False Revoked
```

Minutes after the revocation, the certificate still passed. Windows had downloaded the CA's revocation lists when the certificate was issued and kept them on disk; a CRL stays valid until its next update time ([Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4)), and this CA's 4872 events below show the next base list due in a week and the next delta list in a day. Deleting the disk cache was not enough for the window that had already checked: it still passed. Windows' certificate engine also keeps the lists a program has read in that program's own memory, and `certutil -urlcache crl delete` clears only the disk copy (Microsoft's page How Certificate Revocation Works lists the memory cache, the disk cache, then the network, in that order). The new process had nothing in memory and nothing on disk, so it fetched the CA's current list and said `Revoked`. So this check says something about the workstation only. It isn't proof that the certificate is dead.

On a real network, plan for that window:

- Find out when each domain controller and the VPN appliance fetches a new list. The list's own next update time is the latest point; here it was a week for the base list and a day for the delta list.
- Until all of them have it, keep the account named in the certificate disabled, and watch for its sign-ins.
- Ask the owner of the VPN to load the new list now. For domain controllers, the answer to Try it Part 2 names Microsoft's command.


### Worked example: the record

The CA's log first, then the domain controller's.

**Windows PowerShell** (on the member server)

```powershell
# On the member server NSLAB-SRV01 (the CA): every Certification Services event since the CA was installed, oldest first
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4870, 4872, 4885, 4886, 4887, 4888, 4898 } -ErrorAction SilentlyContinue | Sort-Object RecordId | ForEach-Object {
  # The event's fields by name, from its XML
  $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = "$($n.'#text')" }
  # Time in UTC and event ID, then the fields that event carries: request, requester, subject, serial, template; who revoked and why; which CRL and its next publication
  '{0:u} {1} {2}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, (($d.GetEnumerator() | Where-Object { $_.Key -in 'RequestId', 'Requester', 'Subject', 'SerialNumber', 'CertificateTemplate', 'TemplateInternalName', 'CertificateSerialNumber', 'RevocationReason', 'SubjectUserName', 'IsBaseCRL', 'NextPublish' -and $_.Value } | Sort-Object Key | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value }) -join ' ')
  # For 4898 (the CA loaded a template): the name flag the CA read, from the template content it logged
  if ($_.Id -eq 4898) { ($d['TemplateContent'] -split "`r?`n" | Where-Object { $_ -match 'Name-Flag|SUPPLIES_SUBJECT' }) | ForEach-Object { '    ' + $_.Trim() } }
}
```

```text
2026-12-08 18:11:55Z 4886 CertificateTemplate=NSLabUser Requester=NSLAB\hd-ana RequestId=3 Subject=CN=hd-ana
2026-12-08 18:11:55Z 4898 TemplateInternalName=NSLabUser
    msPKI-Certificate-Name-Flag = 0x1 (1)
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT -- 0x1
2026-12-08 18:11:55Z 4887 CertificateTemplate=NSLabUser Requester=NSLAB\hd-ana RequestId=3 SerialNumber=39000000033db1eb6c5fd395c0000000000003 Subject=CN=hd-ana
2026-12-08 18:12:43Z 4870 CertificateSerialNumber=39000000033db1eb6c5fd395c0000000000003 RevocationReason=0 SubjectUserName=Administrator
2026-12-08 18:12:44Z 4872 IsBaseCRL=Yes NextPublish=12/15/2026 6:12 PM 43.988s
2026-12-08 18:12:44Z 4872 IsBaseCRL=No NextPublish=12/9/2026 6:12 PM 43.988s
```

**Windows PowerShell**

```powershell
# On the domain controller: every change to a certificate template (event 5136), oldest first: which attribute, what value, by whom
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5136 } -ErrorAction SilentlyContinue | Sort-Object RecordId | ForEach-Object {
  # The event's fields by name, from its XML
  $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = "$($n.'#text')" }
  # Only objects under the templates container
  if ($d['ObjectDN'] -match 'CN=Certificate Templates') {
    # Time in UTC, who, added or deleted (%%14674 = value added, %%14675 = value deleted), the object and attribute, the value (cut to 60 characters)
    '{0:u} {1} {2} {3} {4} {5}' -f $_.TimeCreated.ToUniversalTime(), $d['SubjectUserName'], $(if ($d['OperationType'] -eq '%%14674') { 'added' } else { 'deleted' }), ($d['ObjectDN'] -split ',')[0], $d['AttributeLDAPDisplayName'], ($d['AttributeValue'] -replace '\s+', ' ').Substring(0, [Math]::Min(60, $d['AttributeValue'].Length))
  }
}
```

```text
2026-12-08 18:04:41Z Administrator added cn=NSLabUser objectClass 1.2.840.113556.1.5.177
2026-12-08 18:04:41Z Administrator added cn=NSLabUser displayName NS Lab User
2026-12-08 18:04:41Z Administrator added cn=NSLabUser flags 66106
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Cert-Template-OID 1.3.6.1.4.1.311.21.8.13917462.4217035.6112145.13935921.56197
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Certificate-Application-Policy 1.3.6.1.4.1.311.10.3.4
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Certificate-Application-Policy 1.3.6.1.5.5.7.3.4
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Certificate-Application-Policy 1.3.6.1.5.5.7.3.2
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Certificate-Name-Flag 1
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Enrollment-Flag 0
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Minimal-Key-Size 2048
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Private-Key-Flag 16
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-RA-Signature 0
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Template-Minor-Revision 1
2026-12-08 18:04:41Z Administrator added cn=NSLabUser msPKI-Template-Schema-Version 2
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKICriticalExtensions 2.5.29.15
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIDefaultCSPs 2,Microsoft Base Cryptographic Provider v1.0
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIDefaultCSPs 1,Microsoft Enhanced Cryptographic Provider v1.0
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIDefaultKeySpec 1
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIExpirationPeriod %%14672
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIExtendedKeyUsage 1.3.6.1.4.1.311.10.3.4
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIExtendedKeyUsage 1.3.6.1.5.5.7.3.4
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIExtendedKeyUsage 1.3.6.1.5.5.7.3.2
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIKeyUsage %%14672
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIMaxIssuingDepth 0
2026-12-08 18:04:41Z Administrator added cn=NSLabUser pKIOverlapPeriod %%14672
2026-12-08 18:04:41Z Administrator added cn=NSLabUser revision 100
2026-12-08 18:12:11Z Administrator deleted CN=NSLabUser msPKI-Certificate-Name-Flag 1
2026-12-08 18:12:11Z Administrator added CN=NSLabUser msPKI-Certificate-Name-Flag -1509949440
2026-12-08 18:12:11Z Administrator deleted CN=NSLabUser msPKI-Template-Minor-Revision 1
2026-12-08 18:12:11Z Administrator added CN=NSLabUser msPKI-Template-Minor-Revision 2
```

Together they tell the story with times. The domain controller's lines show the template created by `Administrator`, every attribute it was given, name flag `1` among them, and then the fix: name flag `1` deleted and `-1509949440` added (`0xA6000000` read as a signed number), and the minor revision going from 1 to 2. Two things are missing there. The Enroll grant and its removal aren't recorded, because the audit entry added when the template was made covers property writes, not writes to the access list; add `WriteDacl` to it to record those. And publishing a template changes the CA's object under `CN=Enrollment Services`, outside the container the entry covers. The CA's lines show the request, the template loaded with its name flag as the CA read it (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), the certificate issued, the revocation (4870, by `Administrator`, reason 0) and two new CRLs (4872), a delta list and a base list.

### What a defender watches for

- **Templates.** A scheduled sweep of every template in the forest for all four parts on a published template, like `escsweep.ps1`. Microsoft Defender for Identity runs the same check as its ESC1 assessment, with a sensor on the AD CS server.
- **Template changes.** Event 5136 on objects under `CN=Certificate Templates`, from an audit entry like the one the template block added: a name flag gaining `0x1`, a new EKU, a new Enroll entry, or a template being published.
- **Requests.** Events 4886 and 4887 on the CA, with both the subcategory and the CA audit filter on: a requester who isn't the one the SAN names, or the subject when there's no SAN; above all an ordinary user and an administrator's name. And 4885, a change to the CA audit filter itself, which Microsoft's *Securing PKI* rates high: turning it off hides everything above.
- **After a fix.** The CA's database for every certificate the template issued, and the revocation list published.

### Check your understanding

4. Why did the sweep come back clean while `hd-ana` still held a certificate from `NSLabUser`?
5. A colleague wants to spare the one certificate whose name matched its requester. Explain why every certificate from the template should be revoked.
6. Why did `hd-ana`'s certificate still pass the first check after it was revoked?

## Common mistakes

**Sweeping for one part.** `SubCA` and `WebServer` let the requester supply the subject; `User` and `Machine` are open to Domain Users. A sweep that reports either part alone flags half the built-in templates. ESC1 needs all four on a published template.

**Expecting a revocation to work at once.** Minutes after the revocation, `hd-ana`'s certificate still passed on the workstation, which held the CA's earlier revocation lists on disk and in the memory of the program that had checked it. Revoke, publish, and treat the certificate as live until every domain controller and the VPN appliance has the new list. A check on the owner's computer says nothing about them.

**Leaving the CA's auditing at the default.** The Certification Services subcategory and the CA audit filter were both off on the new CA: no 4886 or 4887 until both were set. A CA that issued certificates for months with auditing off has only its database to show for it.

**Closing the ticket at the clean sweep.** The fix changed the rule for new requests. `hd-ana`'s certificate stayed valid until the CA database search found it and it was revoked.

**Trusting strong mapping to cover it.** KB5014754's SID extension comes from the directory for online templates. On a template where the requester supplies the subject, the run's certificate had none, and the CA takes the extension from the request. Fix the template.

## Try it

This exercise takes about 30 minutes. Parts 1 and 2 run as your ordinary user in WSL in `~/mClab/esc1`, on this run's results plus a few made-up rows labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: Which templates have all four parts?**

Purpose: turn sweep rows into a decision about each template, and the smallest fix.

Do: write the rows and the script below, then run it. The `run` rows are templates from this run's first sweep; made-up rows follow. The script says which parts each template has, marks ESC1 when all four hold on a published template, and names a fix.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/esc1 && cd ~/mClab/esc1
# Write templates.csv: templates from the run's first sweep (rows labeled run), plus made-up rows labeled sample
cat > templates.csv <<'CSV'
source,template,supply,auth,broad_enroll,gate,published
run,NSLabUser,True,True,True,False,True
run,SubCA,True,True,False,False,True
run,WebServer,True,False,False,False,True
run,User,False,True,True,False,True
run,Machine,False,True,True,False,True
run,Administrator,False,True,False,False,True
sample,VPNUserCustom,True,True,True,False,True
sample,LegacyWebCert,True,False,True,False,True
sample,ProjectSmartcard,True,True,True,True,True
sample,OldUserSAN,True,True,True,False,False
CSV
# Write esc1check.py: which of ESC1's four parts each template has, and the verdict
cat > esc1check.py <<'PY'
#!/usr/bin/env python3
"""Read templates.csv (one row per template from a sweep); say whether each has all four parts of ESC1 and is published."""
import csv
BREAKS = [("supply", "the subject comes from the directory"), ("auth", "no use that signs a user in"),
          ("broad_enroll", "no broad group may enroll")]
found = 0
for r in csv.DictReader(open("templates.csv")):
    has = {k: r[k] == "True" for k in ("supply", "auth", "broad_enroll", "gate", "published")}
    missing = [text for key, text in BREAKS if not has[key]]
    if has["gate"]:
        missing.append("approval or signatures are required")
    if not missing and has["published"]:
        found += 1
        print(f"{r['source']:8} {r['template']:18} ESC1: fix by turning off supply in the request (or remove the EKU, the broad Enroll, add approval, unpublish)")
    elif not missing:
        print(f"{r['source']:8} {r['template']:18} all four parts but not published: no CA issues from it; fix it before anyone publishes it")
    else:
        print(f"{r['source']:8} {r['template']:18} not ESC1: {'; '.join(missing)}")
print(f"{found} template(s) with ESC1 on a CA")
PY
# Run it
python3 esc1check.py
```

Expected result:

```text
run      NSLabUser          ESC1: fix by turning off supply in the request (or remove the EKU, the broad Enroll, add approval, unpublish)
run      SubCA              not ESC1: no broad group may enroll
run      WebServer          not ESC1: no use that signs a user in; no broad group may enroll
run      User               not ESC1: the subject comes from the directory
run      Machine            not ESC1: the subject comes from the directory
run      Administrator      not ESC1: the subject comes from the directory; no broad group may enroll
sample   VPNUserCustom      ESC1: fix by turning off supply in the request (or remove the EKU, the broad Enroll, add approval, unpublish)
sample   LegacyWebCert      not ESC1: no use that signs a user in
sample   ProjectSmartcard   not ESC1: approval or signatures are required
sample   OldUserSAN         all four parts but not published: no CA issues from it; fix it before anyone publishes it
2 template(s) with ESC1 on a CA
```

Success check: one run row, `NSLabUser`, is ESC1, and so is one sample. The other run rows each miss at least one part.

What to try next: add a sample row for a template with no EKU at all, open to Domain Users and published. What does the script say, and which Microsoft assessment covers it?

**Part 2: Whose name did each request carry?**

Purpose: apply the CA log check a defender has for ESC1, and see where it needs a person.

Do: write the two files below, then run the script. `ca-events.csv` holds the run's 4886 and 4887 events from the CA's log, plus made-up rows labeled `sample`. The `san` column is the alternative name, empty in the run's rows. In the sample rows it's written in this exercise's own short form, `upn=` or `dns=`; a real CA writes `Principal Name=` and `DNS Name=` instead, on lines of their own, so the script would need a change there. The script compares each requester with the SAN when there is one and with the subject when there isn't, and flags a change to the CA audit filter.

**Linux**

```bash
# Make the exercise folder and move into it
mkdir -p ~/mClab/esc1 && cd ~/mClab/esc1
# Write ca-events.csv: the run's 4886 and 4887 events (rows labeled run), plus made-up rows labeled sample
cat > ca-events.csv <<'CSV'
source,time,event,requester,subject,san,template
run,2026-12-08 18:11:55Z,4886,NSLAB\hd-ana,CN=hd-ana,,NSLabUser
run,2026-12-08 18:11:55Z,4887,NSLAB\hd-ana,CN=hd-ana,,NSLabUser
sample,2026-11-30 22:14:05Z,4887,NSLAB\jlee,CN=Administrator,,VPNUserCustom
sample,2026-11-30 22:17:32Z,4887,NSLAB\jlee,CN=jlee,upn=administrator@ad.lab.test,VPNUserCustom
sample,2026-11-30 22:20:41Z,4887,NSLAB\mtorres,CN=Maria Torres,upn=mtorres@ad.lab.test,User
sample,2026-12-01 08:40:02Z,4887,NSLAB\srv01$,CN=srv01.ad.lab.test,dns=srv01.ad.lab.test,Machine
sample,2026-12-01 09:02:13Z,4887,NSLAB\svc-enroll,CN=mtorres,upn=mtorres@ad.lab.test,SmartcardOnBehalf
sample,2026-12-01 23:58:30Z,4885,NSLAB\jlee,,,
CSV
# Write namecheck.py: is the name that counts in each request the requester's own; and any change to the CA audit filter
cat > namecheck.py <<'PY'
#!/usr/bin/env python3
"""Read ca-events.csv (CA events 4886, 4887 and 4885); compare each requester with the name Windows would use:
the alternative name (san) when there is one, the subject only when there is none."""
import csv
DOMAIN, SHORT = "ad.lab.test", "nslab"

def own_names(who):
    """Every way the requester's own name may be written: as a user, or as a computer (account name ends in $)."""
    names = {f"cn={who}", f"upn={who}@{DOMAIN}"}
    if who.endswith("$"):
        names |= {f"cn={who[:-1]}", f"cn={who[:-1]}.{DOMAIN}", f"dns={who[:-1]}.{DOMAIN}"}
    return names

for r in csv.DictReader(open("ca-events.csv")):
    # The requester is DOMAIN\account: the same account name in another domain is another account
    home, _, who = r["requester"].lower().partition("\\")
    if r["event"] == "4885":
        print(f"LOOK CLOSER {r['source']:7} {r['time']} 4885 audit filter changed by {r['requester']}: is auditing still on?")
        continue
    # Several names are split at ; (san) or , (subject), and every one must be the requester's own
    counts, field = ("SAN", r["san"].split(";")) if r["san"].strip() else ("subject", r["subject"].split(","))
    names = [n.strip().lower() for n in field]
    line = f"{r['source']:7} {r['time']} {r['event']} {r['requester']} asked for {r['subject']}, {'SAN ' + r['san'] if r['san'].strip() else 'no SAN'} ({r['template']})"
    if home == SHORT and all(n in own_names(who) for n in names):
        print(f"ok          {line}")
    elif home != SHORT:
        print(f"LOOK CLOSER {line}: the requester is from another domain")
    elif not any(names):
        print(f"LOOK CLOSER {line}: no name in the request; read the certificate itself")
    else:
        print(f"LOOK CLOSER {line}: the {counts} isn't the requester; may the template issue for others?")
PY
# Run it
python3 namecheck.py
```

Expected result:

```text
ok          run     2026-12-08 18:11:55Z 4886 NSLAB\hd-ana asked for CN=hd-ana, no SAN (NSLabUser)
ok          run     2026-12-08 18:11:55Z 4887 NSLAB\hd-ana asked for CN=hd-ana, no SAN (NSLabUser)
LOOK CLOSER sample  2026-11-30 22:14:05Z 4887 NSLAB\jlee asked for CN=Administrator, no SAN (VPNUserCustom): the subject isn't the requester; may the template issue for others?
LOOK CLOSER sample  2026-11-30 22:17:32Z 4887 NSLAB\jlee asked for CN=jlee, SAN upn=administrator@ad.lab.test (VPNUserCustom): the SAN isn't the requester; may the template issue for others?
ok          sample  2026-11-30 22:20:41Z 4887 NSLAB\mtorres asked for CN=Maria Torres, SAN upn=mtorres@ad.lab.test (User)
ok          sample  2026-12-01 08:40:02Z 4887 NSLAB\srv01$ asked for CN=srv01.ad.lab.test, SAN dns=srv01.ad.lab.test (Machine)
LOOK CLOSER sample  2026-12-01 09:02:13Z 4887 NSLAB\svc-enroll asked for CN=mtorres, SAN upn=mtorres@ad.lab.test (SmartcardOnBehalf): the SAN isn't the requester; may the template issue for others?
LOOK CLOSER sample  2026-12-01 23:58:30Z 4885 audit filter changed by NSLAB\jlee: is auditing still on?
```

Success check: the run rows are `ok` (no SAN, and requester and subject are both `hd-ana`), and the four `LOOK CLOSER` lines are all samples.

Read the two rows that a check of the subject alone gets wrong. The 22:17:32 row has `jlee` as requester and `CN=jlee` as subject, and only the SAN names the administrator: that's the usual ESC1 certificate. The 22:20:41 row has a display name as subject and the requester's own SAN: that's honest. Anything the script can't match, such as a requester or a name from another domain, comes out as `LOOK CLOSER` for a person to read. Expect honest rows there too: an empty subject, a full directory path as subject, an email address beside the UPN, or the longer forms `Principal Name=` and `DNS Name=` that a CA writes. And `ok` is about Windows sign-in only. A program that reads the subject, such as a VPN gateway, needs its own check.

These are sample rows. The rule has not been tried on a real abuse, because this lesson makes none.

Then ask the next question for the two certificates that name the administrator: **was one of them used?** A domain controller writes event 4768 when it issues a TGT. When the sign-in used a certificate, that event carries the certificate's issuer, serial number and thumbprint. So the serial number in the CA database leads you to the sign-in.

Every row below is made up. `issued.csv` holds the two certificates with a serial number, written in small letters as this lab's CA wrote it. `signins.csv` holds 4768 events from two domain controllers. Their serial numbers are in capitals, as in Microsoft's sample of the event, so the script ignores the difference.

**Linux**

```bash
# Move into the exercise folder
cd ~/mClab/esc1
# Write issued.csv: the two certificates to follow, from the CA database (made-up rows)
cat > issued.csv <<'CSV'
issued,requester,names,serial
2026-11-30 22:14:05Z,NSLAB\jlee,administrator,2900000011a4c07be19f35d286000000000011
2026-11-30 22:17:32Z,NSLAB\jlee,administrator,29000000125e8d3390b7fa6c41000000000012
CSV
# Write signins.csv: event 4768 from every domain controller (made-up rows); cert_serial is empty when a password was used
cat > signins.csv <<'CSV'
time,dc,account,status,cert_serial,address
2026-11-30 21:58:10Z,DC01,administrator,0x0,,10.20.30.10
2026-11-30 22:19:03Z,DC02,administrator,0x0,29000000125E8D3390B7FA6C41000000000012,10.20.30.42
2026-12-01 08:02:44Z,DC01,mtorres,0x0,29000000090C4417D2AB6E5F38000000000009,10.20.30.57
CSV
# Write certuse.py: for each certificate, every TGT a domain controller issued for its serial number
cat > certuse.py <<'PY'
#!/usr/bin/env python3
"""Read issued.csv (CA database) and signins.csv (event 4768); match them by certificate serial number."""
import csv
signins = list(csv.DictReader(open("signins.csv")))
for c in csv.DictReader(open("issued.csv")):
    hits = [s for s in signins if s["cert_serial"].lower() == c["serial"].lower()]
    print(f"{c['serial']} issued {c['issued']} to {c['requester']}")
    for s in hits:
        print(f"    USED {s['time']} on {s['dc']}: TGT for {s['account']}, status {s['status']}, from {s['address']}")
    if not hits:
        print("    no 4768 in these logs")
PY
# Run it
python3 certuse.py
```

Expected result:

```text
2900000011a4c07be19f35d286000000000011 issued 2026-11-30 22:14:05Z to NSLAB\jlee
    no 4768 in these logs
29000000125e8d3390b7fa6c41000000000012 issued 2026-11-30 22:17:32Z to NSLAB\jlee
    USED 2026-11-30 22:19:03Z on DC02: TGT for administrator, status 0x0, from 10.20.30.42
```

One certificate was used, 91 seconds after it was issued, on `DC02` and from `10.20.30.42`. Next you'd follow every logon of `administrator` from that address and time. The other one has no row, and that proves little: Kerberos auditing may have been off, the log may not go back that far, or a domain controller is missing from the file. And a VPN that accepts certificates doesn't ask for a TGT in this way, so look in its own log too.

What to try next: one sample's requester is a service account asking for another name. Write down what you'd check before calling it abuse: is it an enrollment agent, and does the template require one?

**Part 3: Run it on your domain**

Purpose: see the same results on your own lab (optional).

Do: from powered-off snapshots of the domain controller, the member server and the workstation, run the setup blocks and the worked examples in order, the workstation blocks signed in as `hd-ana`. Restore all three snapshots when you finish: the CA role, the template and the revoked certificate all go with them.

Success check: the shape matches the run. Serials, OIDs and times will differ.

- `NSLabUser` is the only `FINDING`, and `hd-ana` sees all four parts.
- Her request shows as 4886, 4898 and 4887.
- The fix closes the template, but her certificate is still held until the CA database search revokes it.
- The first check still passes; a new process after the cached lists are deleted says `Revoked`.
- 5136 records each change to the template's attributes.

## Summary

- ESC1 is four parts on a template a CA publishes: the requester supplies the subject (name flag `0x1`), a use that signs a user in, Enroll for a broad group, and no approval or signature step.
- The sweep read every template in the forest; one of 34 had all four: the planted `NSLabUser`. `hd-ana`, with no admin rights or tools, read the same four parts and the CA's own list.
- Her request in her own name produced 4886, 4898 and 4887 on the CA, with requester, subject and template; an abuse shows as a requester that isn't the alternative name in the certificate, or the subject when there's no alternative name. Event 4768 with the certificate's serial number shows whether it was used to sign in. Her certificate had no SID extension.
- Three fixes closed the template, and the sweep came back clean. Her certificate was still valid until the second procedure, a search of the CA database by template, found it, revoked it and published a new CRL. Even then it passed on the workstation until her cached lists were deleted and a new process checked it. What counts is the list each domain controller and the VPN appliance holds; until they have the new one, keep the account named in the certificate disabled.
- The CA's events (4886, 4887, 4898, 4870, 4872) and the domain controller's 5136 lines on the templates container recorded the whole story, but only after auditing was turned on in both places.

### Key terms

- **Name flag:** A template's `msPKI-Certificate-Name-Flag`; bit `0x1` lets the requester supply the subject instead of the CA building it from the directory.
- **Enroll right:** The extended right `Certificate-Enrollment` on a template, which lets its holder request certificates from it.
- **Published template:** A template named in a CA's `certificateTemplates` attribute, so that CA will issue from it.
- **CA audit filter:** The CA's own `AuditFilter` setting, which chooses which of its event groups it writes to the Security log.
- **CA database:** The CA's record of every request and certificate, with requester, name, template, serial number and disposition.

## Check your answers

1. **Because only administrators may enroll in it.** The sweep showed `broad-enroll=False`; ESC1 needs all four parts.
2. **Name flag `1`, the Client Authentication use, Enroll granted to Domain Users, and the CA listing `NSLabUser`.**
3. **Because the requester supplied the name.** Microsoft's KB5014754 page says the CA adds the SID extension to certificates from online templates, which build the name from the directory; strong mapping can't fix a template that lets the requester choose.
4. **Because the sweep reads templates, not certificates.** The fix changed the rule for new requests; certificates already issued stayed valid.
5. **Because the CA never checked any of the names.** With the supply flag on, it issued whatever name it was given.
6. **Because the workstation still held the CA's earlier revocation lists**, downloaded when the certificate was issued and valid until their next update, on disk and in the memory of the program that checked. After the disk copies were deleted, a new process fetched the new lists and said `Revoked`. That's proof for the workstation only: the machines that must refuse a stolen certificate are the domain controllers and the VPN appliance, each with its own copy of the list.

**Try it answers.**

1. Part 1: `NSLabUser` is the only run row with all four parts on a published template. Only administrators may enroll in `SubCA`; `WebServer` also has no use that signs a user in; `User` and `Machine` build the subject from the directory; `Administrator` does both. In the samples, `VPNUserCustom` is ESC1, `LegacyWebCert` has no authentication use, `ProjectSmartcard` needs approval, and `OldUserSAN` has all four parts but no CA publishes it, so fix it before anyone does.
2. Part 2: both run rows are `ok`: `hd-ana` asked for `CN=hd-ana` with no SAN. So are `mtorres`, whose subject is a display name but whose SAN is the account's own, and the server `srv01$` with its own DNS name. The samples give four `LOOK CLOSER` lines: `jlee` asking for `CN=Administrator`; `jlee` with `CN=jlee` and `administrator@ad.lab.test` in the SAN, which is what an ESC1 abuse usually looks like; `svc-enroll` asking for `mtorres` on `SmartcardOnBehalf`, which may be an enrollment agent doing its job; and a 4885 by `jlee`, a change to the CA audit filter a day later by the same account. The two certificates that name the administrator are an incident:
    - Save the events and the CA's database rows. Disable `jlee`, and `administrator` too, once another administrator can sign in. Unpublish `VPNUserCustom` so nobody can ask again.
    - **Revoke both certificates and publish the CRL. This is the step that ends them,** because the domain controller checks for revocation at a certificate sign-in. Disabling `jlee` alone doesn't: the certificates sign in as `administrator`. A disabled `administrator` is refused too, but only until somebody enables it again. A new password changes nothing for a certificate.
    - It works once the domain controllers read the new list. Run `certutil -setreg chain\ChainCacheResyncFiletime @now` on each, which makes Windows drop the lists it holds (Microsoft's command; this lab didn't run it, and it didn't try a sign-in with a revoked certificate).
    - Then give `administrator` a new password and end its sessions. A certificate sign-in can hand its holder the account's password hash, and that hash works until the password changes. A Kerberos ticket it already got keeps working until it expires, 10 hours by default, so watch for `administrator` until then.
    - Turn the CA's audit filter back on and ask how `jlee` could change it. List everything the template issued from the CA database, because the log may have gaps. Search for sign-ins as `administrator` since November 30, 22:14. The second script finds the first one: the 22:17:32 certificate got a TGT on `DC02` at 22:19:03 from `10.20.30.42`. The 22:14:05 certificate has no row in these logs, which doesn't prove it was never used.
    - **One certificate was used, so this is a case about the whole domain.** Isolate the machine at `10.20.30.42` and leave it on. A domain administrator can copy every password hash, the krbtgt key too. Look for that in event 4662, and plan the double krbtgt reset and the search for new accounts, rights and certificates: [Replication rights and the krbtgt key](C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12) and [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5).
3. Part 3: the shape should match the run.

## Sources and further reading

Sources and facts checked as of December 7, 2026. The lab run was on December 8, 2026 on the course's lab domain: DC01 (Windows Server 2025 Standard Evaluation), NSLAB-SRV01 (Windows Server 2025 Standard Evaluation, the member server, which became the CA) and the Windows 11 VM (no RSAT), on the host-only network with no route out. Every PowerShell block above ran from powered-off snapshots in the order shown, and its output is that run's; one block is different, the one that lists and revokes the certificates. It was changed and run on December 31, 2026, on the same three VMs from the same snapshots, after the blocks before it, except the second try from her seat. Its function `San` was changed again on January 1, 2027, and checked on saved text only, as the page says there. That run made the CA and ran the revocation block in scheduled tasks as a lab administrator, because both need a full sign-in on the server. For the two test requests the template was opened again inside the run. Part 2 of Try it was changed and run again on January 1, 2027, and its search for a certificate's use was added that day, on made-up rows only. The order after a mismatch and the part on which machines must refuse a certificate were added that day too; the lab has no certificate sign-in to test them on.

- Microsoft Learn, [4768(S, F): A Kerberos authentication ticket (TGT) was requested](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) (read January 1, 2027): written on domain controllers only, the fields `CertIssuerName`, `CertSerialNumber` and `CertThumbprint`, and a sample with the serial number in capitals.
- Microsoft Learn, [Install-AdcsCertificationAuthority](https://learn.microsoft.com/en-us/powershell/module/adcsdeployment/install-adcscertificationauthority) and [Install the Certification Authority](https://learn.microsoft.com/en-us/windows-server/networking/core-network-guide/cncg/server-certs/install-the-certification-authority) (read December 21, 2026): `Install-WindowsFeature ADCS-Cert-Authority`, `-CAType EnterpriseRootCa`, and Enterprise Admins membership for an enterprise CA.
- Microsoft, [MS-CRTD 2.28 msPKI-Certificate-Name-Flag](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1) (read December 21, 2026): `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` is `0x1`; and [MS-WCCE 2.2.2.7.7.4 szOID_NTDS_CA_SECURITY_EXT](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/e563cff8-1af6-4e6f-a655-7571ca482e71) (read December 21, 2026): the CA considers the extension from the request when that flag is set.
- Microsoft Learn, [Security assessment: Prevent users to request a certificate valid for arbitrary users (ESC1)](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates) (read December 21, 2026): the conditions, the authentication EKUs, the five remediations, and the ESC2 case of no EKU.
- Microsoft Learn, [Securing PKI: Appendix A, Events to Monitor](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)) and [Appendix B, Certification Authority Audit Filter](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786422(v=ws.11)) (read December 21, 2026): `certutil -setreg CA\AuditFilter`, the filter's groups, and 4885 rated high; [Audit Certification Services](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services) (read December 21, 2026): events 4886, 4887 and 4898.
- Microsoft Support, [KB5014754 Certificate-based authentication changes on Windows domain controllers](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) (read December 21, 2026): the SID extension added to certificates issued against online templates.
- Microsoft Tech Community, [Preview of SAN URI for certificate strong mapping](https://techcommunity.microsoft.com/blog/askds/preview-of-san-uri-for-certificate-strong-mapping-for-kb5014754/3789785) (read January 1, 2027): the URL form with a SID, accepted by domain controllers from Windows Server Preview build 25246.
- Microsoft Tech Community, [Microsoft Defender for Identity expands its coverage with a new AD CS sensor](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/microsoft-defender-for-identity-expands-its-coverage-with-new-ad-cs-sensor/3894215) (read December 21, 2026): the ESC1 assessment from the AD CS sensor.
- Microsoft Learn, [certutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil) (read December 21, 2026): `-view -restrict`, `-revoke`, `-crl`, `-SetCAtemplates`.
- Microsoft, [How Certificate Revocation Works](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/ee619754(v=ws.10)) (read December 21, 2026, and January 1, 2027): a CryptoAPI client looks for revocation data in each process's memory cache, then the disk cache, then the network; `ChainCacheResyncFiletime` drops the cached lists for every process on the computer. Microsoft Learn archive, [CRL gets cached after we do an Online verification with X509Chain](https://learn.microsoft.com/en-us/archive/blogs/alejacma/crl-gets-cached-after-we-do-an-online-verification-with-x509chain) (read December 21, 2026): `certutil -urlcache crl delete` clears only the disk cache.
- Microsoft Learn archive, [Requiring Smart Cards for logon](https://learn.microsoft.com/it-it/archive/blogs/instan/requiring-smart-cards-for-logon-what-happens-when-crl-publication-fails) (read January 1, 2027): the domain controller checks the sign-in certificate for revocation.
- Microsoft, MS-PAC [2.6.1 PAC_CREDENTIAL_INFO](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/cc919d0c-f2eb-4f21-b487-080c486d85fe) and [2.6.4 NTLM_SUPPLEMENTAL_CREDENTIAL](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/39f588d6-21e3-4e09-a9f2-d8f7b9b998bf) (read January 1, 2027): a certificate sign-in returns the user's encrypted credentials, the NT hash among them.
- Elastic, [detection rule for certificate requests that name another machine](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/credential_access_adcs_certificate_identity_transposition) (read January 1, 2027): the `DNS Name =` form in event 4887.
- MITRE ATT&CK, [T1649 Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649) (read December 21, 2026): misconfigured templates abused to impersonate administrators.
- On DC01 in the run: the Certificate-Enrollment and Certificate-AutoEnrollment rights' names and GUIDs, the templates container's contents, the built-in templates' settings and access lists; on NSLAB-SRV01 the CA's events and database.

---

Previous: [Replication rights and the krbtgt key](C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12)

[Elective C overview](00_Module_overview.md)

Next: [Group Policy rights and managed passwords](C-14_group-policy-rights-and-managed-passwords.md) (Lesson C.14)
