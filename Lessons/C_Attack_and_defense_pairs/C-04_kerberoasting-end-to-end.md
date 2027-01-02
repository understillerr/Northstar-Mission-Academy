# Lesson C.4: Kerberoasting end to end

Elective C: Attack and defense pairs · about 85 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

[Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) explained Kerberoasting on made-up events: any domain user may ask the domain controller for a service ticket for any account that has a service principal name (SPN), the ticket is sealed with a key derived from that account's password, and the attacker guesses the password offline where no lockout can stop them. MITRE ATT&CK lists it as technique T1558.003. Microsoft's own guidance on it, from October 2024, says that any Active Directory account with a registered SPN can be targeted and that the most vulnerable accounts are those with weak passwords or weaker encryption, especially RC4.

This lesson runs it for real on the course's lab domain, as a pair. An ordinary domain user requests the tickets with an Atomic Red Team test; you read what the domain controller recorded in event 4769; you write a detection; you apply the control Microsoft recommends and show the request failing; and then you look for what the detection misses. The domain controller is Windows Server 2025 with the 2026 RC4 changes from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3), which turned out to matter more than anything else in the run.

The same scope rule as [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) applies. Module 11's Mission keeps credential attacks off the lab domain; this elective runs one public emulation test against your own snapshotted lab, and stops at the ticket. Nothing in this lesson cracks a ticket or guesses a password, and nothing here would help you do that.

## Before you start

This lesson builds on these:

- Tickets, the KDC, SPNs, the NT hash and the 2026 move away from RC4, from [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3).
- Service accounts, gMSAs and why a user account with an SPN is a risk, from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4).
- Kerberoasting, event 4769 and the burst-and-RC4 detection on sample data, from [Active Directory attacks and attack paths](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).
- Atomic Red Team and the rules for running tests safely, from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5).

To run the lab yourself you need the lab domain from Mission 11 Part 2 (the domain controller and the Windows 11 VM joined to it, with an ordinary user such as `jlee`), Invoke-AtomicRedTeam installed in the Windows 11 VM as [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) shows, and a snapshot of both VMs taken while they are powered off. If you can't run the domain, Try it Parts 1 and 2 use the run's events as supplied data in WSL.

One warning from this run. Microsoft's download page says a Windows Server evaluation must be activated over the internet within its first 10 days to avoid automatic shutdown, and the course's domain controller sits on a host-only network with no internet. Eleven days after it was built, it shut itself down after exactly one hour of running. Plan each session on it to fit inside an hour.

If you switched the Windows hypervisor off to speed up VirtualBox, switch it back on and restart before Try it Parts 1 and 2, which run in WSL. The note in [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (Before you start) has the command and what it costs.

## What you'll be able to do

- List the domain's SPNs and request a service ticket for each as an ordinary user, and read each ticket's encryption type with `klist`.
- Read event 4769 on the domain controller and name the fields that matter: requester, service account, ticket encryption type and client address.
- Write a detection on 4769 that flags one requester asking for tickets for several user service accounts, or any RC4 ticket, and run it on the attack and on quiet time.
- Make the tickets already taken worthless, remove an unneeded SPN and an RC4 exception, show the request failing, and explain why the detection goes quiet against a careful attacker afterward.

## Requesting service tickets as an attacker and the trail on the domain controller

### The problem

Northstar's directory has an old SQL service account that a vendor once said "needs RC4". It was kept as a recorded exception when the 2026 updates made domain controllers AES-only by default. The security lead wants to know two things before the next audit: can an ordinary employee's account get a ticket for it that can be attacked offline, and would the SOC see that happen?

### What a Kerberoaster asks for

A Kerberoaster doesn't attack the domain controller; they use it exactly as designed. With the user's own ticket-granting ticket, they ask for a service ticket for an SPN. The domain controller finds the account that owns the SPN, encrypts part of the ticket with a key derived from that account's password, and hands it over. [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) showed which key: the one for the **Kerberos encryption type** that the client, the KDC and the account all support. For RC4-HMAC that key is simply the account's NT hash, which [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) called fast to compute. AES keys are derived from the password too, so either kind of ticket can be guessed offline, but Microsoft's guidance singles out RC4 as the weaker encryption.

[Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) also described what changed in 2026: domain controllers with July 2026 or later updates assume AES only for accounts with no explicit setting, and an account that still needs RC4 can be given a **per-account RC4 exception** in its `msDS-SupportedEncryptionTypes` attribute, for which Microsoft recommends `0x24` (RC4 tickets with AES session keys). That exception is what the security lead is asking about.

![Kerberoasting uses the domain controller as designed: an ordinary user with a TGT asks for a service ticket for an SPN, and part of the ticket is encrypted with a key from the owning account's password. With RC4 that key is the NT hash, fast to compute; AES keys can still be guessed offline.](assets/c-04-kerberoast-ask.svg)

### Worked example: the attack as an ordinary user

The run was on November 26, 2026, on the course's lab domain `ad.lab.test` (NetBIOS name `NSLAB`): the domain controller `DC01`, Windows Server 2025 Standard Evaluation build 26100.32230, and the Windows 11 VM joined to it (shown as `NSLAB-WIN11`, as in Mission 11, because the course replaces Windows machine names). On DC01, `auditpol` showed **Kerberos Service Ticket Operations: Success**, and two user accounts held SPNs: `krbtgt` with `kadmin/changepw` (every domain has it) and `svc-web` with `HTTP/web01.ad.lab.test` and `msDS-SupportedEncryptionTypes` 24, the AES-only setting Mission 11 gave it.

To stand in for the legacy SQL account, an administrator on DC01 created `svc-legacy` with an SPN and the RC4 exception. The password was typed at a prompt and never appears on screen:

**Windows PowerShell**

```powershell
# Ask for the new account's password without echoing it
$pw = Read-Host 'Password for svc-legacy' -AsSecureString
# Create svc-legacy in the Lab OU with that password and the SPN of an old SQL instance
New-ADUser -Name svc-legacy -SamAccountName svc-legacy -Path 'OU=Lab,DC=ad,DC=lab,DC=test' -AccountPassword $pw -Enabled $true -ServicePrincipalNames 'MSSQLSvc/sql01.ad.lab.test:1433'
# Give it the per-account RC4 exception Microsoft recommends (0x24: RC4 tickets, AES session keys)
Set-ADUser svc-legacy -Replace @{'msDS-SupportedEncryptionTypes'=0x24}
# Show the result
Get-ADUser svc-legacy -Properties ServicePrincipalName,'msDS-SupportedEncryptionTypes',KerberosEncryptionType | Format-List SamAccountName,ServicePrincipalName,msDS-SupportedEncryptionTypes,KerberosEncryptionType
```

```text
SamAccountName                : svc-legacy
ServicePrincipalName          : {MSSQLSvc/sql01.ad.lab.test:1433}
msDS-SupportedEncryptionTypes : 36
KerberosEncryptionType        : {RC4}
```

`36` is `0x24` in decimal. Now the attacker. In the Windows 11 VM, signed in as `NSLAB\jlee` (medium integrity, no administrator groups, `klist` showing no cached tickets), the attacker runs two Atomic Red Team tests for T1558.003. Test 3, "Extract all accounts in use as SPN using setspn", does **SPN enumeration**: it lists every SPN in the domain; test 5, "Request All Tickets via PowerShell", runs the same list and requests a ticket for the first SPN under each account, using a .NET class that ships with Windows. Neither test needs administrator rights, and neither downloads anything:

**Windows PowerShell**

```powershell
# Run test 3: list every SPN in the domain with setspn
Invoke-AtomicTest T1558.003 -TestNumbers 3
# Clear this logon's cached tickets so klist shows only what test 5 gets
klist purge | Out-Null
# Run test 5: request a service ticket for one SPN of every account that has one
Invoke-AtomicTest T1558.003 -TestNumbers 5 | Out-Null
# Show each cached ticket's service and encryption type
klist | Select-String 'Server:|KerbTicket Encryption Type'
```

Test 3 printed the domain's SPNs account by account (the workstation's `HOST/...` and `RestrictedKrbHost/...`, DC01's `ldap/...`, `DNS/...`, `GC/...` and others), ending in `Existing SPN found!` and `Exit code: 0`. Test 5 also printed `Ldap Error(0x51 -- Server Down)`, `Failed to retrieve DN for domain "%USERDNSDOMAIN%"` and `Warning: No valid targets specified, reverting to current domain.`: the test's default domain is the text `%USERDNSDOMAIN%`, which `cmd.exe` expands but PowerShell doesn't, so `setspn` fell back to the current domain and the test still worked. Then `klist`:

```text
        Server: krbtgt/AD.LAB.TEST @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04/dc01.ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: RestrictedKrbHost/NSLAB-WIN11 @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: kadmin/changepw @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: MSSQLSvc/sql01.ad.lab.test:1433 @ AD.LAB.TEST
        KerbTicket Encryption Type: RSADSI RC4-HMAC(NT)
        Server: HTTP/web01.ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: ldap/dc01.ad.lab.test/ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
```

Every ticket came back, with no prompt and no error, to an ordinary user. Every one is AES-256 except one: the legacy SQL account's, which is RC4-HMAC, the key [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3) called simply the NT hash. The answer to the security lead's first question is yes, and the RC4 exception is the reason that ticket is the one worth taking away. The tickets now sit in Jordan Lee's (`jlee`) ticket cache, which is where a real tool would export them from; the lab went no further.

### Worked example: the trail on the domain controller

Microsoft's page for **event 4769**, "A Kerberos service ticket was requested", says it is generated only on domain controllers, by the Audit Kerberos Service Ticket Operations subcategory, and that a failed request produces a failure event with a failure code other than `0x0`. Its fields include the account that asked, the service's account name, the client address and the ticket encryption type, for which it lists `0x11` and `0x12` (AES128 and AES256, both supported since Windows Server 2008 and Windows Vista) and `0x17` (RC4-HMAC). On DC01, as an administrator, this function turns each 4769 into a row:

**Windows PowerShell**

```powershell
# Define Get-TicketRequests: 4769 events from the last N minutes, one object per ticket
function Get-TicketRequests ($Minutes = 15) { Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddMinutes(-$Minutes)} -ErrorAction SilentlyContinue | ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{Time=$_.TimeCreated.ToString('HH:mm:ss'); Requester=$d.TargetUserName; Service=$d.ServiceName; Enc=$d.TicketEncryptionType; From=$d.IpAddress -replace '^::ffff:',''; Status=$d.Status; SessionEnc=$d.SessionKeyEncryptionType} } }
# Show jlee's ticket requests
Get-TicketRequests | Where-Object Requester -match '^jlee' | Format-Table -AutoSize
```

```text
Time     Requester        Service      Enc  From           Status SessionEnc
----     ---------        -------      ---  ----           ------ ----------
14:25:02 jlee@AD.LAB.TEST DC01$        0x12 192.168.56.109 0x0    0x12
14:25:02 jlee@AD.LAB.TEST NSLAB-WIN11$ 0x12 192.168.56.109 0x0    0x12
14:25:02 jlee@AD.LAB.TEST krbtgt       0x12 192.168.56.109 0x0    0x12
14:25:02 jlee@AD.LAB.TEST svc-legacy   0x17 192.168.56.109 0x0    0x12
14:25:02 jlee@AD.LAB.TEST svc-web      0x12 192.168.56.109 0x0    0x12
14:25:02 jlee@AD.LAB.TEST DC01$        0x12 192.168.56.109 0x0    0x12
14:23:32 jlee@AD.LAB.TEST DC01$        0x12 192.168.56.109 0x0    0x12
14:23:32 jlee@AD.LAB.TEST DC01$        0x12 192.168.56.109 0x0    0x12
```

(DC01's clock is the real time; the workstation's ran an hour behind.) In the event, the requester is `TargetUserName` and the service is `ServiceName`, which holds the service's account, not the SPN: `svc-legacy`, not `MSSQLSvc/...`, exactly as [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) warned. `-replace '^::ffff:',''` strips the IPv6 prefix Windows puts in front of an IPv4 address. The two rows at 14:23:32 are Jordan's ordinary sign-in traffic to the domain controller. At 14:25:02 comes a **service ticket burst**: six tickets in one second, from one user and one address: the computers, `krbtgt`, and the two user service accounts. One is `0x17`, and its session key (`SessionEnc`, a field added to event 4769 by the January 2025 update, according to Microsoft's page) is still `0x12`, which is exactly what the `0x24` exception promises: RC4 for the ticket, AES for the session.

That is the trail, and it answers the security lead's second question: the domain controller recorded everything, if someone reads it.

### Check your understanding

1. Jordan is an ordinary user. Why did the domain controller issue a ticket for `svc-legacy` at all?
2. Six tickets were requested; only one was RC4. What made that one different?
3. 4769's `ServiceName` for the SQL ticket says `svc-legacy`, not `MSSQLSvc/sql01.ad.lab.test:1433`. Why does that matter when you count "different services" in a detection?

## Detecting Kerberoasting and removing what it targets

### The problem

The SOC needs a rule on 4769 that fires on a Kerberoast and stays quiet on a normal workday, and the directory team needs a change that makes the SQL account useless to the attacker without breaking anything that still uses it. That covers two things: the tickets Jordan's session already holds, and the next request. Microsoft's guidance gives both halves: look for unusual encryption types, especially RC4, and for a single user requesting several service tickets for vulnerable accounts in a short period; and audit user accounts with SPNs, removing the SPNs that aren't needed, with AES and then a new password for the rest.

### A detection on 4769

[Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)'s rule counted RC4 tickets per account and address. With AES as the default, an RC4-only rule would see nothing on most of the directory, so this one fires on either signal: a requester whose successful tickets name at least `Threshold` different user service accounts in the window, or any RC4 ticket at all. It drops `krbtgt` and computer accounts (names ending in `$`), whose tickets every sign-in produces and whose passwords are long and random:

**Windows PowerShell**

```powershell
# Define Find-Kerberoast: per requester and address, user service accounts ticketed in the window and RC4 tickets
function Find-Kerberoast { param([int]$Minutes = 60, [int]$Threshold = 2) Get-TicketRequests $Minutes | Where-Object { $_.Status -eq '0x0' -and $_.Service -ne 'krbtgt' -and $_.Service -notmatch '\$$' } | Group-Object Requester,From | ForEach-Object { $svc = @($_.Group.Service | Sort-Object -Unique); $rc4 = @($_.Group | Where-Object Enc -eq '0x17').Count; if ($svc.Count -ge $Threshold -or $rc4 -gt 0) { [pscustomobject]@{Requester=$_.Group[0].Requester; From=$_.Group[0].From; Accounts=$svc -join ', '; RC4=$rc4; First=$_.Group[-1].Time; Last=$_.Group[0].Time} } } }
# Run it over the last hour
Find-Kerberoast | Format-List
```

```text
Requester : jlee@AD.LAB.TEST
From      : 192.168.56.109
Accounts  : svc-legacy, svc-web
RC4       : 1
First     : 14:25:02
Last      : 14:25:02
```

One alert, with what an analyst needs: who, from where, which accounts, and that one ticket was RC4. `Group-Object Requester,From` makes one group per user and address; `Sort-Object -Unique` counts each service account once however many tickets it got; `@( ... )` makes sure a single result is still counted as one. `Get-WinEvent` returns the newest event first, which is why `First` is the group's last item. A threshold of 2 suits a lab with two user service accounts; on a real directory you would set it from how many service accounts your busiest legitimate users touch in the window, which you'd measure first.

### First: the tickets already taken

The alert says that Jordan's session holds tickets for `svc-legacy` and `svc-web`. Nothing you change in the directory calls them back. Each can be guessed offline, on the attacker's own hardware, **until that account's password changes**, and a right guess writes no event 4769. So decide about every account in the alert today, before you touch SPNs or encryption types:

- **`svc-legacy`: disable it.** Its SQL instance was retired last year, so nobody needs it. A guessed password for a disabled account signs in nowhere. If its owner objects, you can switch it back on with a new password. If the old one is used anywhere else, change it there too.
- **`svc-web`: new password, at a time agreed with the site's owner this week.** The intranet site uses this account, so the site needs the new password at the same moment. It can wait days and not weeks, because its ticket is AES and its password is long and random. If you can't be sure of that, do it today.

**Windows PowerShell**

```powershell
# On DC01: save the whole Security log first, under a new name each time; the live log overwrites its oldest events
wevtutil epl Security "$HOME\c04-security-$(Get-Date -Format yyyyMMdd-HHmmss).evtx"
# Disable svc-legacy: a password guessed from the stolen ticket can't sign in any more
Disable-ADAccount svc-legacy
# Show the result
Get-ADUser svc-legacy | Format-List SamAccountName,Enabled
```

Output, from a third lab run on December 31, 2026, with the blank lines removed:

```text
SamAccountName : svc-legacy
Enabled        : False
```

The run tried the password of `svc-legacy` against the domain before and after this block. Before, the domain accepted it. After, it refused it. The saved log held both ticket requests by `jlee`, one for each account.

Now ask how the requests came about, the same day. If Jordan didn't make them, someone else is using Jordan's session and can ask for more tickets. Take the workstation off the network, end the session and give Jordan a new password.

`svc-web` stays in use, so it gets a new password instead. The prompt keeps it out of every log:

**Windows PowerShell**

```powershell
# On DC01, at the agreed time: a new long random password for svc-web, typed into a prompt
Set-ADAccountPassword svc-web -Reset -NewPassword (Read-Host -AsSecureString 'New password for svc-web')
```

The command prints nothing when it works. In the run, the domain accepted the new password right after it.

Then look for use of both accounts since the tickets were taken: 4768 and 4776 on the domain controllers, 4624 on the servers, from any machine that isn't the service's own. One such sign-in means that the password was guessed: reset it now, not this week.

### The control, tested before it is applied

Now the next request. The change comes from Microsoft's guidance: audit the user accounts that have SPNs and remove the SPNs that aren't needed, and make the rest AES-only with long, random passwords (Microsoft says at least 14 characters for passwords set by hand, longer being better, and gMSAs, with 120-character random passwords, wherever possible). The order matters: set AES first, **then change the password**. Microsoft warns that "if the password is not changed after updating the encryption type, the account may still be vulnerable to Kerberoasting". So an account that was reset because its ticket was taken, and still allowed RC4, gets a second new password once AES is set. The test before changing anything is the inventory, because removing an SPN that something still uses breaks that service's Kerberos sign-ins:

**Windows PowerShell**

```powershell
# List user accounts (other than krbtgt) that hold SPNs, with encryption settings and password age
Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName,'msDS-SupportedEncryptionTypes',PasswordLastSet | Where-Object SamAccountName -ne 'krbtgt' | Format-Table SamAccountName,@{n='SPNs';e={$_.ServicePrincipalName -join ', '}},@{n='EncTypes';e={$_.'msDS-SupportedEncryptionTypes'}},PasswordLastSet -AutoSize
```

```text
SamAccountName SPNs                            EncTypes PasswordLastSet
-------------- ----                            -------- ---------------
svc-web        HTTP/web01.ad.lab.test                24 11/15/2026 12:17:44 PM
svc-legacy     MSSQLSvc/sql01.ad.lab.test:1433       36 11/26/2026 2:24:15 PM
```

Two accounts. `svc-web` runs the intranet site, already AES-only with a long random password from Mission 11; its SPN stays. Its password still needs changing, for two reasons: its ticket was taken, and Mission 11 set AES after the password. `svc-legacy`'s SQL instance, in this scenario, was retired last year, so its SPN serves nothing. On a real directory you would confirm that from the service owner and from 4769 itself (no legitimate requester for that service in weeks) before acting. Then the change:

**Windows PowerShell**

```powershell
# Remove the unused SPN from svc-legacy (setspn -D deletes one SPN from one account)
setspn -D MSSQLSvc/sql01.ad.lab.test:1433 svc-legacy
# Take away its RC4 exception: AES128 and AES256 only
Set-ADUser svc-legacy -KerberosEncryptionType AES128,AES256
# Show the result
Get-ADUser svc-legacy -Properties ServicePrincipalName,'msDS-SupportedEncryptionTypes' | Format-List SamAccountName,ServicePrincipalName,msDS-SupportedEncryptionTypes
```

```text
Unregistering ServicePrincipalNames for CN=svc-legacy,OU=Lab,DC=ad,DC=lab,DC=test
        MSSQLSvc/sql01.ad.lab.test:1433
Updated object

SamAccountName                : svc-legacy
ServicePrincipalName          : {}
msDS-SupportedEncryptionTypes : 56
```

The SPN is gone. The encryption value reads 56 rather than the 24 that the same cmdlet gave `svc-web` in Mission 11. 56 is `0x38`, which is exactly 36 minus the RC4 bit (`0x04`) plus the two AES bits (`0x18`): the cmdlet changed only the bits it manages and kept the `0x20` bit that the `0x24` exception had added. A second run on November 27, 2026 checked that reading on four fresh accounts: the same cmdlet turned 36 into 56 and 32 into 56, and turned 4 and an unset attribute into 24. The point to take away is still to read the attribute back after every change rather than assume its value.

### Worked example: the attack again, and the gap

Jordan runs test 5 again, and then asks directly for the SPN that used to exist:

**Windows PowerShell**

```powershell
# Clear cached tickets, then rerun test 5 and show the tickets it got
klist purge | Out-Null; Invoke-AtomicTest T1558.003 -TestNumbers 5 | Out-Null; klist | Select-String 'Server:|KerbTicket Encryption Type'
# Load the .NET class test 5 uses and ask for a ticket for the removed SPN by name
Add-Type -AssemblyName System.IdentityModel; New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'MSSQLSvc/sql01.ad.lab.test:1433'
```

```text
        Server: krbtgt/AD.LAB.TEST @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: RestrictedKrbHost/NSLAB-WIN11 @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: HTTP/web01.ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: kadmin/changepw @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04/dc01.ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: ldap/dc01.ad.lab.test/ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
New-Object : Exception calling ".ctor" with "1" argument(s): "The NetworkCredentials provided were unable to create a
Kerberos credential, see inner exception for details."
```

No SQL ticket in the list, and the direct request fails: the domain controller has no account for that SPN any more. Microsoft's 4769 page lists failure code `0x7`, `KDC_ERR_S_PRINCIPAL_UNKNOWN`, "Server not found in Kerberos database", for this case, but DC01's audit policy records successes only, so the refused request left no 4769 at all.

Turning on failure auditing looked like the fix, so a second run on November 27, 2026 tried it: `auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable` (read back as Success and Failure), then the same request twice, the second time with a packet capture on DC01's network card. The capture showed the domain controller's answer: a Kerberos error with code 7 for `MSSQLSvc/sql01.ad.lab.test:1433`.

The Security log still held no 4769 for either request, and no failure event of any ID in the twenty minutes up to each read (the reads came 29 seconds to two minutes after the request). So on this domain controller the refusal was silent in the Security log with failure auditing on as well, and visible only on the wire.

One limit of this page: the outputs after the disable step come from the first run, when `svc-legacy` was still enabled. That is why the failure here shows what removing the SPN does. In your own lab, switch the account on again before you test this, or a disabled account could be the reason.

The control works for the next request, and it's silent. It does nothing about the ticket already taken: that one is worthless only because `svc-legacy` is disabled, and `svc-web`'s only once its password has changed. Don't promise anyone an alert on requests for removed SPNs until you have seen that event on your own domain controller.

Now the careful attacker. They don't run a test that sweeps the whole directory; they ask for one ticket, for the one user service account that is left:

**Windows PowerShell**

```powershell
# Clear cached tickets, then request one ticket for svc-web's SPN and show it
klist purge | Out-Null; Add-Type -AssemblyName System.IdentityModel; New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'HTTP/web01.ad.lab.test' | Format-List Id; klist | Select-String 'Server:|KerbTicket Encryption Type'
```

```text
        Server: krbtgt/AD.LAB.TEST @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
        Server: HTTP/web01.ad.lab.test @ AD.LAB.TEST
        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96
```

On DC01, run the detection over the two minutes since the control (both the rerun of test 5 and this single request), first as written and then with the threshold dropped to 1:

**Windows PowerShell**

```powershell
# Count alerts in the last 2 minutes with the rule as written, then with a threshold of 1 account
'detections, last 2 min: ' + @(Find-Kerberoast -Minutes 2).Count; 'detections, last 2 min, threshold 1: ' + @(Find-Kerberoast -Minutes 2 -Threshold 1).Count
# Show what threshold 1 flags
Find-Kerberoast -Minutes 2 -Threshold 1 | Format-List
```

```text
detections, last 2 min: 0
detections, last 2 min, threshold 1: 1

Requester : jlee@AD.LAB.TEST
From      : 192.168.56.109
Accounts  : svc-web
RC4       : 0
First     : 14:27:52
Last      : 14:28:21
```

Nothing, as written. With RC4 gone and only one user service account left, an attacker who takes one AES ticket for `svc-web` looks exactly like an employee opening the intranet site, and a threshold of 1 would alert on every employee who does. That is the gap, and no rule on 4769 alone closes it. What protects `svc-web` now is its password: the ticket can still be taken offline and guessed. Microsoft's guidance names weak passwords alongside RC4 as what makes an account vulnerable, which is why it puts gMSAs first and long random passwords second, and why the 2026 move to AES is a help, not a fix.

The cleanup deleted `svc-legacy` (`Remove-ADUser svc-legacy`), DC01 was shut down from its own console, and both VMs were restored to their powered-off snapshots.

### Check your understanding

4. Why does the detection count user service accounts per requester rather than counting tickets?
5. After the control, Jordan's direct request for the removed SPN failed. What did DC01's Security log hold for it, before and after failure auditing was turned on?
6. Why did the rule as written stay quiet for the single `svc-web` request, and what actually protects `svc-web` from that attacker?

## Common mistakes

**Hunting only for RC4, or counting SPNs.** After the 2026 updates most tickets are AES, and Kerberoasting still works on AES tickets with weak passwords. An RC4-only rule from older guidance goes silent on exactly the attacks that remain. And 4769's `ServiceName` is the service's account. One account can hold many SPNs; count distinct accounts.

**Closing the case when the SPN is gone.** That stops the next request. The ticket already taken can be guessed until the password changes or the account is disabled. Disable or reset every account in the alert, the riskiest first, and look for sign-ins with them before you close the case.

**Removing an SPN without checking who uses it.** The inventory and the 4769 history come first. An SPN that a live service needs breaks that service's Kerberos sign-ins when it disappears.

**Assuming `msDS-SupportedEncryptionTypes` after a change.** The same cmdlet gave 24 on one account and 56 on another. Read it back.

**Leaving the test account behind.** A user account with an SPN and an RC4 exception is the exact thing this lesson attacks. Delete it, or revert the snapshot.

## Try it

This exercise takes about 45 minutes. Parts 1 and 2 run as your ordinary user in WSL with `jq` (from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5)) in `~/mClab/roast`, on events and account records copied from this lesson's run plus a few made-up ones labeled `sample`. Part 3 is optional and needs the lab domain.

**Part 1: Count accounts, not tickets**

Purpose: rebuild the 4769 detection on supplied data and see where it stops.

Do: write the run's 4769 rows for Jordan, plus a made-up day of ordinary use, to a file as JSON lines, then run the filter:

**Linux**

```bash
# Make the folder and move into it
mkdir -p ~/mClab/roast && cd ~/mClab/roast
# Write ten ticket requests: seven from the lab run, three made-up samples
cat > t4769.jsonl <<'EOF2'
{"src":"run","time":"14:25:02","requester":"jlee","service":"DC01$","enc":"0x12","from":"192.168.56.109"}
{"src":"run","time":"14:25:02","requester":"jlee","service":"krbtgt","enc":"0x12","from":"192.168.56.109"}
{"src":"run","time":"14:25:02","requester":"jlee","service":"svc-legacy","enc":"0x17","from":"192.168.56.109"}
{"src":"run","time":"14:25:02","requester":"jlee","service":"svc-web","enc":"0x12","from":"192.168.56.109"}
{"src":"run","time":"14:27:52","requester":"jlee","service":"svc-web","enc":"0x12","from":"192.168.56.109"}
{"src":"run","time":"14:28:21","requester":"jlee","service":"svc-web","enc":"0x12","from":"192.168.56.109"}
{"src":"run","time":"14:23:32","requester":"jlee","service":"DC01$","enc":"0x12","from":"192.168.56.109"}
{"src":"sample","time":"09:01:10","requester":"kpatel","service":"svc-web","enc":"0x12","from":"192.168.56.120"}
{"src":"sample","time":"09:02:44","requester":"kpatel","service":"FS01$","enc":"0x12","from":"192.168.56.120"}
{"src":"sample","time":"09:05:00","requester":"tnguyen","service":"svc-web","enc":"0x12","from":"192.168.56.131"}
EOF2
# Per requester and address: distinct user service accounts (not krbtgt, not ending in $) and RC4 tickets
jq -s -r 'map(select(.service != "krbtgt" and (.service | endswith("$") | not))) | group_by([.requester, .from]) | .[] | {who: .[0].requester, from: .[0].from, accounts: (map(.service) | unique), rc4: (map(select(.enc == "0x17")) | length)} | select((.accounts | length) >= 2 or .rc4 > 0) | "\(.who) \(.from) accounts=\(.accounts | join(",")) rc4=\(.rc4)"' t4769.jsonl
```

```text
jlee 192.168.56.109 accounts=svc-legacy,svc-web rc4=1
```

`-s` reads every line into one array so the rows can be grouped; `group_by([.requester, .from])` makes one group per user and address; `unique` keeps each account once; `"\( ... )"` builds the output line from the fields. This version has no time window: it looks at the whole file, so Jordan's three runs are one group here. Expected: one line, `jlee`, as in the lesson. Now remove the four `jlee` rows from 14:25:02 (the sweep) and run it again. What does it print, and what does that tell you about the careful attacker in the lesson?

If it differs: no output usually means a quote changed while pasting; `jq . t4769.jsonl` shows whether each line parses.

**Part 2: Inventory before you change anything**

Purpose: decide, from account records, which SPNs to remove and which accounts to fix.

Do: write down the two user accounts with SPNs from the run, plus three made-up ones, and sort them by what each needs:

**Linux**

```bash
# Move into the lab folder
cd ~/mClab/roast
# Write five user accounts with SPNs: two from the lab run, three made-up samples
cat > spnusers.jsonl <<'EOF2'
{"src":"run","account":"svc-web","spns":["HTTP/web01.ad.lab.test"],"enc":24,"pwd_set":"2026-11-15","last_ticket":"2026-11-26"}
{"src":"run","account":"svc-legacy","spns":["MSSQLSvc/sql01.ad.lab.test:1433"],"enc":36,"pwd_set":"2026-11-26","last_ticket":"none in 90 days"}
{"src":"sample","account":"svc-backup","spns":["backup/fs01.ad.lab.test"],"enc":0,"pwd_set":"2019-06-03","last_ticket":"2026-11-25"}
{"src":"sample","account":"svc-report","spns":["HTTP/reports.ad.lab.test"],"enc":28,"pwd_set":"2024-02-11","last_ticket":"2026-11-26"}
{"src":"sample","account":"jdoe","spns":["HTTP/jdoe-test.ad.lab.test"],"enc":0,"pwd_set":"2025-08-19","last_ticket":"none in 90 days"}
EOF2
# For each account: does its setting allow RC4 (the bit with value 4)? Show it with the password date and last ticket
jq -r '[.account, (if ((.enc / 4 | floor) % 2) == 1 then "RC4-allowed" elif .enc == 0 then "default" else "AES-only" end), .pwd_set, .last_ticket, (.spns | join(","))] | join("  ")' spnusers.jsonl
```

```text
svc-web  AES-only  2026-11-15  2026-11-26  HTTP/web01.ad.lab.test
svc-legacy  RC4-allowed  2026-11-26  none in 90 days  MSSQLSvc/sql01.ad.lab.test:1433
svc-backup  default  2019-06-03  2026-11-25  backup/fs01.ad.lab.test
svc-report  RC4-allowed  2024-02-11  2026-11-26  HTTP/reports.ad.lab.test
jdoe  default  2025-08-19  none in 90 days  HTTP/jdoe-test.ad.lab.test
```

`jq` has no bit operators, so `(.enc / 4 | floor) % 2` reads the RC4 bit (value 4) by dividing and taking the remainder: 36 gives 9, odd, so RC4 is allowed; 24 gives 6, even. `default` means the attribute is unset, which on a domain controller with the 2026 updates means AES only ([Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3)). Expected: the five lines above. Then decide what each account needs, in order: disable it, reset the password, remove RC4, remove the SPN, convert to a gMSA, or leave it, and say what you'd check first. Two of the accounts, `svc-web` and `svc-legacy`, are in Part 1's alert: their tickets are already taken.

If it differs: if `svc-report` shows `AES-only`, check the number: 28 is `0x1C`, AES plus RC4.

**Part 3: Run the pair yourself (optional, lab domain)**

Purpose: reproduce the trail, the alert, the control and the gap on your own domain.

Do: take powered-off snapshots of both VMs. Start the domain controller (it may shut itself down after an hour; see the warning in Before you start). As a domain administrator, create a test account with an SPN and the `0x24` exception; as an ordinary user on the workstation, run tests 3 and 5 and `klist`; on the domain controller, run `Get-TicketRequests` and `Find-Kerberoast`; disable the test account and check that its password no longer works; switch it on again, so that the next test shows what the SPN removal does; remove the SPN and RC4, rerun test 5, request the removed SPN and one remaining SPN directly, and run the detection again. Delete the test account and restore both snapshots.

Expected: the same shape: one RC4 ticket among AES ones, one alert, a failed request after the control with no 4769 for it, and silence for the single AES request. Your times, addresses and the workstation's name will differ.

If it differs: if every ticket is RC4, your domain controller may be missing the 2026 updates ([Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3)). If `Get-TicketRequests` returns nothing, check `auditpol /get /subcategory:"Kerberos Service Ticket Operations"` on the domain controller.

## Summary

- Any domain user can request a service ticket for any account with an SPN: Jordan's ticket cache held seven tickets after two Atomic Red Team tests, with no administrator rights.
- On a 2026 domain controller every ticket was AES-256 except the one for the account with a per-account RC4 exception (`0x24`), which came back RC4-HMAC.
- Event 4769 on the domain controller recorded each request: requester, service account (not SPN), encryption type, client address, and since 2025 the session key type.
- A detection that counts distinct user service accounts per requester, or any RC4 ticket, raised one alert for the sweep.
- The tickets already taken come first: each can be guessed offline until its account's password changes or the account is disabled. `svc-legacy` is disabled; `svc-web` gets a new password at a time agreed with its owner.
- Removing the unused SPN made the request fail, with no Security log event even with failure auditing on; only a packet capture showed the refusal; removing RC4 left the account AES-only. Both protect the next request only. Microsoft says to change the password after the move to AES.
- A single AES request for the remaining service account looks like normal use and raised no alert. Only that account's long random password, or a gMSA, protects it.

### Key terms

- **Event 4769:** The Windows Security event "A Kerberos service ticket was requested", written on domain controllers by the Audit Kerberos Service Ticket Operations subcategory.
- **Per-account RC4 exception:** An `msDS-SupportedEncryptionTypes` setting that lets one account keep RC4 tickets after the domain moved to AES only; Microsoft recommends `0x24`.
- **SPN enumeration:** Listing every service principal name in a domain, for example with `setspn -Q */*`, to find accounts whose tickets can be requested.
- **Service ticket burst:** Many service tickets for different accounts requested by one user from one address within seconds, the shape a Kerberoasting sweep leaves in 4769.

## Check your answers

1. **Because Kerberos lets any user with a TGT request a service ticket for any registered SPN;** that is how users reach services. The domain controller doesn't check whether Jordan will actually use SQL Server.
2. **`svc-legacy`'s `msDS-SupportedEncryptionTypes` was `0x24`, the per-account RC4 exception.** Accounts with AES settings, or with no setting on a 2026 domain controller, got AES-256.
3. **Because one service account can hold several SPNs.** Counting `ServiceName` values counts accounts, which is what an attacker is collecting; counting SPNs would overcount, and the event doesn't carry the SPN anyway.
4. **A Kerberoast wants one ticket per account, and normal users touch few service accounts.** Counting tickets would also count repeats of the same service and the computer-account tickets every sign-in produces.
5. **Nothing, both times.** With success-only auditing there was no 4769. With failure auditing on there was still no 4769 and no failure event, although a packet capture showed the domain controller answering with error code 7, the code Microsoft's page calls `KDC_ERR_S_PRINCIPAL_UNKNOWN`. Microsoft's page describes a failure 4769 for this case; this lab didn't get one, so test it on your own domain controller before you build a detection on it.
6. **One user service account, one AES ticket: neither the account count (1 is below the threshold of 2) nor the RC4 count (0) fires.** That request looks like an employee using the intranet. The ticket can still be guessed offline; `svc-web`'s long random password is what makes that impractical, and a gMSA would be better. A ticket taken earlier stays open to guessing until that password changes.

**Try it answers.**

1. Part 1: one line for Jordan (`svc-legacy,svc-web`, `rc4=1`); kpatel and tnguyen touch only `svc-web` and a computer account. With the 14:25:02 rows removed, nothing prints: Jordan's remaining requests name only `svc-web`, with no RC4, which is exactly the careful attacker the lesson's last run showed.
2. Part 2: five lines. A sensible plan: `svc-legacy` first: disable it today, because its ticket is taken and nobody has used it in 90 days; then confirm with its owner and remove the SPN, or the account. If the owner still needs it, it gets a new long random password instead, and another one after RC4 is removed. `svc-report`, in use and RC4 allowed (28): remove RC4, then reset the password to a long random one, in that order, then move it to a gMSA. `svc-backup`, in use, AES by default but a seven-year-old password: reset it to a long random one or convert to a gMSA, and check its rights. `jdoe`, a person's account with a test SPN and no recent tickets: remove the SPN, because a person's password is the easiest kind to guess. `svc-web`: keep the SPN and the AES setting, but its ticket is taken too, so give it a new long random password at a time agreed with the site's owner, and keep it on the list for a gMSA.
3. Part 3: the shape should match: RC4 only for the account with the exception, one alert for the sweep, a silent failure after the control, and no alert for the single AES request.

## Sources and further reading

Sources and facts checked as of November 27, 2026. The step "First: the tickets already taken" ran on December 31, 2026, on the same two VMs, after `svc-legacy` was made as above. There, `klist get` asked for the two tickets in place of the Atomic tests, and a script gave the passwords at the prompts. The run saved the log under a fixed file name; the date in the name was added afterward and hasn't run on Windows. The lab run was on November 26, 2026 on the course's lab domain (DC01: Windows Server 2025 Standard Evaluation, build 26100.32230; the workstation: the course's Win11-Eval VM joined to the domain); every output above is copied from its screenshots. A second run on November 27, 2026 on the same two VMs repeated the removed-SPN request with failure auditing on, with a packet capture of DC01's network card, and tried the encryption-type cmdlet on four more accounts.

- MITRE ATT&CK, [Steal or Forge Kerberos Tickets: Kerberoasting, T1558.003](https://attack.mitre.org/techniques/T1558/003/) (Enterprise ATT&CK v20.1 data, version 1.3 of the technique): requesting TGS tickets for any SPN with a valid TGT, RC4 tickets and offline brute force, and the mitigations (Password Policies, Encrypt Sensitive Information, Privileged Account Management).
- Red Canary, [Atomic Red Team T1558.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1558.003/T1558.003.yaml) (checked November 26, 2026): test 3 "Extract all accounts in use as SPN using setspn" and test 5 "Request All Tickets via PowerShell", their commands and the default domain `%USERDNSDOMAIN%`.
- Microsoft Security, [Microsoft's guidance to help mitigate Kerberoasting](https://www.microsoft.com/security/blog/2024/10/11/microsofts-guidance-to-help-mitigate-kerberoasting) (October 11, 2024): targetable accounts, gMSA passwords of 120 characters, at least 14 characters for manually set passwords, AES and RC4, removing unneeded SPNs, changing the password after the move to AES (read again January 1, 2027), and the detection advice.
- Microsoft Learn, [4769(S, F): A Kerberos service ticket was requested](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769): domain controllers only, the subcategory, the fields, encryption types `0x11`, `0x12` and `0x17`, failure code `0x7`, and the updated event format after the January 2025 update.
- Microsoft Support, KB5073381, as read for [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3): the 2026 phases and the per-account `0x24` exception.
- Microsoft, [Windows Server 2025 evaluation download](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025): evaluation versions must be activated over the internet in the first 10 days to avoid automatic shutdown.

---

Previous: [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)

[Elective C overview](00_Module_overview.md)

Next: [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5)
