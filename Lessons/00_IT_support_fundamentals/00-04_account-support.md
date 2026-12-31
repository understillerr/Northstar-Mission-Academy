# Lesson 0.4: Accounts, passwords and access requests

Module 0: IT support fundamentals · about 75 minutes · status: reviewed · facts checked 2026-11-28

## Why this matters

"I can't sign in" is one of the most common calls a help desk takes, and "I need access to the Finance folder" is close behind. Both look like five-minute jobs: unlock the account, reset the password, add the person to a group. Done carelessly, each one is also an easy way into an organization. An attacker who phones the help desk pretending to be a manager, and gets a password reset read out over the phone, never has to break anything. An access request granted without asking who approved it gives a stranger, or a colleague who shouldn't have it, the same data the owner meant to protect.

CompTIA's A+ Core 2 exam (220-1202) puts this work in its Security domain, which is 28 percent of the exam. Objective 2.7 lists password considerations (length, character types, uniqueness, complexity, expiration) and account management tasks: restrict user permissions, restrict log-in times, disable the guest account, use failed attempts lockout, use timeout and screen lock, and apply account expiration dates. Objective 2.2 lists users and groups and, for Active Directory, selecting security groups. Objective 2.5 lists impersonation and vishing (phishing by voice call) among social engineering attacks.

This lesson teaches the help desk side of that work: what to check before you touch an account, what an unlock and a reset really do, how to find why an account keeps locking, and how to handle an access request so that the right person approves it and the access ends when it should.

## Before you start

You need [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1): this lesson uses its severity table, the Security category and Northstar's password reset rule (call back on the number in the staff directory).

The worked examples were captured on the course's lab network on November 28, 2026: a Windows Server 2025 domain controller named dc01 for the training domain NSLAB (ad.lab.test), and a Windows 11 Pro PC named STUDENT. You won't build that lab until later modules, so in this lesson you read its output rather than run it. The Try it runs a few safe, read-only commands on your own Windows PC, or uses the lesson's outputs if you don't have Windows.

Northstar's rules in this lesson (who may approve access, how temporary passwords are handed over, its lockout numbers) are made up for teaching. Real organizations write their own.

## What you'll be able to do

- Check who is asking before you unlock or reset anything, and know which requests go to the security team.
- Tell a locked account from a disabled, expired or must-change one, and pick the right fix.
- Find which computer keeps locking an account, from the domain controller's 4740 event.
- Handle an access request with an approver, least privilege and an end date, and explain why the user must sign in again before it works.

## Lockouts and password resets: check the person, then the account

### The problem

Monday, 08:10. A caller says she is Sam Ortiz from Finance, she is locked out, the month-end report is due at 09:00, and could you please just reset the password and tell her the new one. She sounds stressed and genuine. She may be Sam. She may also be someone who found Sam's name on the company website and knows that help desks like to be helpful. And even if she is Sam, "locked out" might not be what is wrong: the account could be disabled, expired, or waiting for a password change, and each of those has a different fix.

### Check the person first

The first rule of account work is that you act on the person, not the voice. [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) gave Northstar's rule: a password reset requested by phone is confirmed by calling back the number in the staff directory, never the number the caller gives. Northstar adds two more (made up for this course):

- Never read a new password to someone you haven't verified, and never send it to an address or number the caller supplies.
- Never ask a user for their own password, for any reason. You don't need it to fix their account, and asking teaches them that giving it out is normal.

A request that tries to get around these rules (urgency, a senior name, "my phone is dead, use this number") is itself a sign of trouble. Record it, don't do it, and hand the ticket to the security team as Security, S1, as [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) showed. The same goes for a request to remove or reset someone's multifactor authentication (MFA). MFA asks for a second proof besides the password, such as an authenticator app code or a hardware token (A+ objective 2.1 lists these). Removing it is exactly what an attacker who already has the password needs, so Northstar treats it like a reset and verifies the person the same way. Module 10 explains why account recovery is often the weakest point of a sign-in system.

### Then read the account

Once you know who you are talking to, look at the account before you change it. "Can't sign in" has several causes, and the account itself tells you which one:

| What you see | What it means | The usual fix |
|---|---|---|
| LockedOut True | Too many wrong passwords in a short time | Find where the wrong passwords came from first (event 4740, below). The user's own device and a known cause: unlock. A device nobody knows: don't unlock, hand it to the security team as Security, S1 |
| Enabled False | Someone turned the account off | Find out who and why before turning it on |
| PasswordExpired True | The password reached its age limit, or must be changed at next sign-in | The user sets a new password at sign-in |
| AccountExpirationDate in the past | The account was given an end date | Only the approver can extend it |
| None of these | The password is simply wrong, or the problem is elsewhere | Check caps lock and keyboard layout, then the device and network |

An account goes into lockout because of a **lockout threshold**: the number of failed sign-in attempts after which the account is locked. Microsoft's documentation for the Account lockout threshold setting says a locked account can't be used until an administrator resets it or until the Account lockout duration runs out, and that the setting can be 0 to 999, where 0 means accounts are never locked. The default domain policy's value is 0, so a domain where accounts lock out is one where someone chose a number. Microsoft's page notes that Windows security baselines suggest 10 as a starting point, and that any threshold lets an attacker lock users out on purpose. [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2) covers that trade-off and the password-spraying attacks that stay under the threshold.

On a domain, the account lives on the domain controller, and the help desk reads it there (or through a tool that does). Before the lab run, the domain's policy read like this:

On the domain controller, in an Administrator window:

**Windows PowerShell**

```powershell
# Show the domain's default password and lockout policy
Get-ADDefaultDomainPasswordPolicy | Format-List ComplexityEnabled, LockoutDuration, LockoutObservationWindow, LockoutThreshold, MaxPasswordAge, MinPasswordLength
```

```text
ComplexityEnabled        : True
LockoutDuration          : 00:10:00
LockoutObservationWindow : 00:10:00
LockoutThreshold         : 0
MaxPasswordAge           : 42.00:00:00
MinPasswordLength        : 0
```

LockoutThreshold 0 means nothing locks. For the lab run the threshold was set to 5 (and the duration to 30 minutes), only so that a lockout could be shown; the change was undone afterward. The minimum length of 0 is this lab's own setting, not a recommendation.

ComplexityEnabled True matters to the help desk too. When the lab's administrator created a new account with a password that was too simple, the domain controller refused it with "The password does not meet the length, complexity, or history requirement of the domain", but the account was still created, in a disabled state. A half-finished account like that is easy to miss: check that a new account is enabled and has a password before you tell anyone it is ready.

### Unlock or reset?

An **unlock** clears the lockout and leaves the password unchanged. It is right when the person knows their password and you know why the account locked: they mistyped it several times, or an old password was saved somewhere. Unlocking without finding the cause just means another call in ten minutes.

A **password reset** replaces the password without needing the old one. It is right when the person has forgotten the password, or when the password may have been seen by someone else. A reset at the help desk sets a **temporary password**: a one-time password that the user must replace the first time they sign in, so the help desk never knows the password the user goes on to use. On a domain, that "must change" flag is what Microsoft's Set-ADUser documentation calls ChangePasswordAtLogon, which "indicates whether a password must be changed during the next logon attempt".

Northstar's rule (made up): a temporary password is given only to the verified person, by calling them back on the directory number or handing it over in person, and it is always set to change at next sign-in.

### Where do the wrong passwords come from?

A lockout that keeps coming back usually has a machine behind it, not a person: a phone with the old password saved in its mail app (Mission 0's ticket 1), a mapped drive or a scheduled task that signs in with stale credentials, or someone guessing. On a domain controller, Windows can record event 4740, "A user account was locked out". Microsoft's page for 4740 says it is generated every time a user account is locked out, and that its Caller Computer Name field is the name of the computer from which the logon attempt was received and after which the account was locked out. That field turns "it keeps happening" into "it's coming from this device", so read it before you unlock. If your account can't read the server's log, ask someone who can: unlocking first would give someone who is guessing more tries.

![A sign-in call at the help desk: first verify the person by calling back the directory number (a request that dodges the rules goes to Security as S1), then read the account. For LockedOut, find the source before you unlock: the user's own device means unlock, an unknown device means don't unlock and hand it to Security. Enabled False, PasswordExpired, a past expiration date or none of these each has its own fix. A forgotten or exposed password gets a temporary password set to change at next sign-in.](assets/00-04-cant-sign-in.svg)

### Worked example: Sam Ortiz is locked out

In the lab, someone entered six wrong passwords for the test account `sortiz` (display name Sam Ortiz) from the PC named STUDENT, with a command that tries to connect to the domain controller's IPC$ share as `sortiz`. The first five attempts failed with System error 1326 and the sixth with System error 1909. Windows' `net helpmsg` command prints the text for an error number:

**Windows PowerShell**

```powershell
# Print the message text for each error number net reported
net helpmsg 1326; net helpmsg 1909
```

```text
The user name or password is incorrect.

The referenced account is currently locked out and may not be logged on to.
```

The help desk technician then checks the account on the domain controller:

On the domain controller, in an Administrator window:

**Windows PowerShell**

```powershell
# List every user account that is locked out right now
Search-ADAccount -LockedOut -UsersOnly | Format-Table Name, SamAccountName, LockedOut -AutoSize
```

```text
Name      SamAccountName LockedOut
----      -------------- ---------
Sam Ortiz sortiz              True
```

**Windows PowerShell**

```powershell
# Show the fields that explain why sortiz can't sign in
Get-ADUser sortiz -Properties Enabled, LockedOut, BadLogonCount, LastBadPasswordAttempt, PasswordLastSet, PasswordExpired | Format-List Name, Enabled, LockedOut, BadLogonCount, LastBadPasswordAttempt, PasswordLastSet, PasswordExpired
```

```text
Name                   : Sam Ortiz
Enabled                : True
LockedOut              : True
BadLogonCount          : 5
LastBadPasswordAttempt : 11/28/2026 12:54:42 PM
PasswordLastSet        : 11/28/2026 12:50:42 PM
PasswordExpired        : False
```

The account is enabled and not expired, and it locked after five bad passwords, the last at 12:54:42. That is a lockout and nothing else. The next question is where the bad passwords came from:

**Windows PowerShell**

```powershell
# Show the newest "account locked out" event (4740) from the Security log
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4740} -MaxEvents 1 | Format-List TimeCreated, Id, Message
```

```text
TimeCreated : 11/28/2026 12:54:42 PM
Id          : 4740
Message     : A user account was locked out.

              Subject:
                Security ID:            S-1-5-18
                Account Name:           DC01$
                Account Domain:         NSLAB
                Logon ID:               0x3E7

              Account That Was Locked Out:
                Security ID:            S-1-5-21-3727506159-2982025340-189311357-1110
                Account Name:           sortiz

              Additional Information:
                Caller Computer Name:   STUDENT
```

The lockout came from STUDENT. If STUDENT is Sam's own PC and Sam says they mistyped, unlock. If STUDENT is a machine Sam has never used, or the name is one nobody recognizes, stop: that is a possible attack, and it goes to the security team as Security, S1, before anything is unlocked. Here it was Sam's own PC, so the technician unlocked the account:

**Windows PowerShell**

```powershell
# Clear the lockout on sortiz, then confirm it is cleared
Unlock-ADAccount -Identity sortiz; Get-ADUser sortiz -Properties LockedOut, BadLogonCount | Format-List Name, LockedOut, BadLogonCount
```

```text
Name          : Sam Ortiz
LockedOut     : False
BadLogonCount : 0
```

Suppose instead Sam had forgotten the password. After the callback, the technician sets a temporary password and the must-change flag. `Read-Host -AsSecureString` asks for the new password without showing it on screen, and keeps it out of the command line:

**Windows PowerShell**

```powershell
# Ask for the temporary password without showing it on screen
$t = Read-Host "Temporary password" -AsSecureString
```

**Windows PowerShell**

```powershell
# Reset sortiz's password to it, require a change at next sign-in, and show the result
Set-ADAccountPassword -Identity sortiz -Reset -NewPassword $t; Set-ADUser -Identity sortiz -ChangePasswordAtLogon $true; Get-ADUser sortiz -Properties PasswordExpired, PasswordLastSet | Format-List Name, PasswordExpired, PasswordLastSet
```

```text
Name            : Sam Ortiz
PasswordExpired : True
PasswordLastSet :
```

PasswordExpired True with an empty PasswordLastSet is how the must-change flag shows up. When Sam signed in at STUDENT with the temporary password, Windows said "The user's password must be changed before signing in." and made Sam choose a new one. Afterward the account showed PasswordExpired False, a new PasswordLastSet time, and LockedOut False. The ticket's resolution names the cause, the fix and how the person was verified, so nobody has to repeat the callback.

### Local accounts on one PC

Not every account is on a domain. A home PC or a small office PC keeps its own accounts and its own policy. `net accounts` shows that policy and works in a normal window. On the lab PC it read (the first line is left out):

**Windows PowerShell**

```powershell
# Show this PC's password and lockout policy
net accounts
```

```text
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              0
Length of password history maintained:                None
Lockout threshold:                                    Never
Lockout duration (minutes):                           10
Lockout observation window (minutes):                 10
Computer role:                                        WORKSTATION
The command completed successfully.
```

`net user` with a name shows one local account. On the lab PC, Jordan Lee was signed in with the domain account `jlee`. There, `net user $env:USERNAME` failed with "The user name could not be found.", because `jlee` is a domain account, not a local one. `net user jlee /domain` asked the domain controller instead and showed the account's details: whether it is active, when it expires, when the password was last set and expires, and its groups.

### Check your understanding

1. A caller asks for a reset and gives a mobile number to text the new password to. What do you do?
2. An account shows Enabled False and LockedOut False. Is unlocking it the fix?
3. Which field of event 4740 tells you where the bad passwords came from?

## Access requests: approval, least privilege and end dates

### The problem

11:20. A message arrives: "Please give Sam Ortiz access to the Finance reports folder, thanks." It comes from Sam. Sam is in Finance, so it sounds reasonable. But the help desk doesn't own the Finance folder and doesn't know whether Sam should see it. If the technician adds Sam to whatever group opens the folder, the help desk has just made a security decision it had no right to make.

### Who decides

An **access request** is a ticket asking for a permission someone doesn't have yet: a folder, an application, a shared mailbox, a system. The help desk carries it out; it doesn't decide it. Someone accountable for the data decides: Northstar's rule (made up) is that the person's manager and the owner of the resource both approve, in the ticket, before anything changes. [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1) calls the owner of the resource the data owner.

A request missing an approval isn't refused, it's paused: the technician asks for the approval in the ticket and waits. A request where the approver is the requester ("I approve my own access") goes back for a real approval.

### Grant the least, through a group

A+ objective 2.7 lists "restrict user permissions", and objective 2.1 lists the principle of least privilege: give the access the work needs and no more. Two habits put that into practice at the help desk:

- **Grant through groups, not to the person.** A+ objective 2.2 lists selecting security groups in Active Directory. If the Finance folder allows a group named NS-Finance-Read to read it, adding Sam to that group grants exactly that access, and removing Sam later removes it. Granting Sam directly on the folder works too, but nobody will remember to take it away.
- **Grant read access, not change access, unless the approval says change.** A request for "access" doesn't say which kind. The approval should. If it doesn't, ask.

*Authorization models* teaches access models and least privilege in depth, and *Windows permissions* shows how folder permissions work.

### End dates

Some access should end on a date: a contractor's account, a temporary project, someone covering for a colleague. A+ objective 2.7 lists applying account expiration dates. An **account expiration date** is the moment after which an account can no longer be used, whatever its password. Microsoft's Set-ADAccountExpiration documentation says the cmdlet sets the expiration time for a user, computer or service account, with -DateTime for an exact time.

The lab run showed a trap. Setting an end date of "2027-03-31" produced AccountExpirationDate 3/31/2027 12:00:00 AM: the account stops working at the start of March 31, not at the end of it. If the contract's last working day is March 31, the date to set is April 1. On the lab PC, which was set to a time zone an hour behind the domain controller's, `net user sortiz /domain` showed the same moment as 3/30/2027 11:00:00 PM, so read end dates on the domain controller.

For group access with an end date, the ticket records the date and a follow-up removes the membership. *Identity lifecycle and workload identities* covers the joiner, mover and leaver process that cleans up access when people change roles or leave.

### Why it doesn't work yet

After the technician adds Sam to the group, Sam often calls back: "still can't open it". When a person signs in, Windows builds their access token: the list of groups Windows checks. *Windows identity: users, SIDs and tokens* explains tokens. A group added after sign-in isn't in the token until the next sign-in. The first fix to try is signing out and back in, not adding more access.

### Worked example: Sam's Finance access, with an end date

The ticket had both approvals: Sam's manager and the Finance reports owner, read-only, until the end of the audit on March 30, 2027. The technician added Sam to the group, set the end date and checked both:

On the domain controller, in an Administrator window:

**Windows PowerShell**

```powershell
# Add sortiz to the read-only Finance group, set the account to end at the start of 2027-03-31, then show groups and end date
Add-ADGroupMember -Identity NS-Finance-Read -Members sortiz; Set-ADAccountExpiration -Identity sortiz -DateTime "2027-03-31"; Get-ADPrincipalGroupMembership sortiz | Format-Table Name -AutoSize; Get-ADUser sortiz -Properties AccountExpirationDate | Format-List Name, AccountExpirationDate
```

```text
Name
----
Domain Users
NS-Finance-Read

Name                  : Sam Ortiz
AccountExpirationDate : 3/31/2027 12:00:00 AM
```

In the lab this example sets an end date on the whole account to show the field. At Northstar, an end date on the account fits a contractor; for a permanent employee with temporary access, the end date goes in the ticket and the group membership is removed on that date.

After Sam signed in again on STUDENT, the new group was in the token:

As Sam, in a normal window:

**Windows PowerShell**

```powershell
# Show who is signed in, and the Finance group line from this sign-in's groups
whoami; whoami /groups | Select-String "NS-Finance"
```

```text
nslab\sortiz

NSLAB\NS-Finance-Read                     Group            S-1-5-21-3727506159-2982025340-189311357-1111 Mandatory group, Enabled by default, Enabled group
```

The resolution line: "Added to NS-Finance-Read (read) on approval of manager and Finance reports owner; access ends 2027-03-31 per approval, follow-up set to remove NS-Finance-Read on that date; user signed out and in; access confirmed."

### Check your understanding

4. Sam asks for Finance folder access and says "my manager is fine with it". What does the help desk need before acting?
5. Why grant access through a group instead of to the person directly?
6. A contractor's last day is June 30. In the lab's behavior, what date do you give Set-ADAccountExpiration, and why?

## Common mistakes

**Resetting first and verifying later.** Once a password is read out to the wrong person, the account is theirs. Verify by calling back on the directory number before any reset or MFA change.

**Unlocking without finding the cause.** A phone or a mapped drive with an old password will lock the account again within minutes. Find the source in the 4740 event's Caller Computer Name or by asking what changed.

**Asking the user for their password.** You never need it, and asking teaches people to give it out.

**Granting access the help desk wasn't asked to approve.** No approver in the ticket means no change yet; ask for the approval.

**Setting the end date to the last working day.** In the lab, an end date of March 31 stopped the account at the start of March 31. Set the day after.

## Try it

This takes about 40 minutes. Parts 1 and 2 run read-only commands in a normal (not Administrator) Windows PowerShell window on your own Windows PC; nothing is changed. If you don't have Windows, or you're on a work PC you aren't allowed to experiment on, answer Parts 1 and 2 from the lab outputs in this lesson. Part 3 is written work.

**Part 1: Read your PC's lockout policy**

Purpose: read a lockout policy and say what it means for a user who mistypes.

Do: open Windows PowerShell normally: open the Start menu, type Windows PowerShell, select Windows PowerShell, then select Open (not Run as administrator). Then run:

**Windows PowerShell**

```powershell
# Show this PC's password and lockout policy
net accounts
```

Write down the Lockout threshold, Lockout duration and Maximum password age.

Expected: lines like the lesson's output, ending with "The command completed successfully." The lab PC showed Lockout threshold Never; your PC may show a number instead.

If it differs: "Never" means local accounts on this PC don't lock out. A work PC joined to a domain shows the PC's local policy here; the domain's policy for your domain account is on the domain controller.

**Part 2: Turn error numbers into words**

Purpose: read the error numbers a help desk sees in tickets and screenshots.

Do: run this, which prints the message for four error numbers:

**Windows PowerShell**

```powershell
# Print the message text for four common error numbers
net helpmsg 1326; net helpmsg 1909; net helpmsg 67; net helpmsg 2221
```

Then write which of the four you would expect in each case: (a) a locked account, (b) a mistyped password, (c) a share name that doesn't exist, (d) `net user` for an account that isn't on this PC.

Expected: four messages: "The user name or password is incorrect.", "The referenced account is currently locked out and may not be logged on to.", "The network name cannot be found." and "The user name could not be found."; and (a) 1909, (b) 1326, (c) 67, (d) 2221.

If it differs: on a PC set to a language other than English, the messages are in that language; the numbers are the same.

**Part 3: Work three account tickets**

Purpose: apply the verify-then-read order and the access rules.

Do: for each ticket, write the first thing you do, the fix if any, and the category and severity from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1).

1. 08:30, phone: "This is Dan from Sales, I'm locked out again, third time this week." The directory lists Dan's desk number. The domain controller's 4740 events for Dan all show Caller Computer Name NS-PH-0221, which is Dan's company phone.
2. 09:10, email from Tam Nguyen (`tnguyen`): "Please add me to the HR-Payroll group, I'm helping with year end." No approval is attached.
3. 09:40, phone: a caller says he is the IT director, his MFA phone was stolen, and he needs his MFA removed now so he can sign in from his laptop.

Expected: three short entries, each starting with what you check before changing anything.

If it differs: compare with the Try it answers at the end of the lesson.

## Summary

- Verify the person before any unlock, reset or MFA change: call back on the directory number, never read a password to an unverified caller, never ask for a user's password.
- Read the account before changing it: locked, disabled, password expired or account expired each have a different fix.
- A lockout threshold of 0 means accounts never lock; Microsoft's default domain policy is 0, and its baseline suggests 10.
- An unlock keeps the password; a reset replaces it with a temporary password that must be changed at next sign-in.
- Event 4740 on the domain controller names the Caller Computer Name, which shows where repeated lockouts come from.
- Access requests need an approver who owns the resource; grant the least access through a group, and record an end date when there is one.
- In the lab, an account end date of March 31 stopped the account at the start of March 31.
- New group access appears after the user signs out and back in.

### Key terms

- **Lockout threshold:** The number of failed sign-in attempts after which an account is locked; 0 means never.
- **Unlock:** Clearing an account's lockout without changing its password.
- **Password reset:** Replacing a user's password without needing the old one, usually with a temporary password.
- **Temporary password:** A one-time password the user must replace at their first sign-in.
- **Access request:** A ticket asking for a permission someone doesn't have yet, carried out only after the owner approves.
- **Account expiration date:** The moment after which an account can no longer be used, whatever its password.

## Check your answers

1. **Don't send anything to that number.** Call back on the number in the staff directory to verify the person. A caller steering you to their own number is trying to get around the rule; if they push, record it and hand the ticket to the security team (Security, S1).
2. **No.** The account isn't locked; it is disabled, which someone did on purpose. Find out who disabled it and why (a leaver, a security action) before anyone turns it back on.
3. **Caller Computer Name**, under Additional Information: the computer from which the logon attempt was received.
4. **An approval in the ticket from the people who decide**: at Northstar, Sam's manager and the owner of the Finance folder. "My manager is fine with it" isn't an approval; ask the manager to approve in the ticket.
5. **Because the group grants exactly the approved access and is easy to remove later.** Direct grants on a folder are hard to find and usually never taken away.
6. **July 1.** In the lab, the end date took effect at the start of the given day (March 31 became 3/31/2027 12:00:00 AM), so the day after the last working day keeps the contractor working through June 30.

**Try it answers.**

1. Part 1: your three values. On the lab PC: threshold Never, duration 10 minutes, maximum password age 42 days. With "Never", a user who mistypes is never locked out of a local account; with 10, the tenth bad password in the observation window locks it for the duration.
2. Part 2: (a) 1909 "The referenced account is currently locked out and may not be logged on to.", (b) 1326 "The user name or password is incorrect.", (c) 67 "The network name cannot be found.", (d) 2221 "The user name could not be found."
3. Part 3. Ticket 1: call Dan back on the directory number to verify him; the 4740 events point at his own phone, which almost certainly has an old password saved. Unlock after verifying, and walk Dan through updating the password on the phone. Account and access, S2 if he can't work, Level 1. Ticket 2: no change yet. Ask Tam's manager and the owner of HR-Payroll to approve in the ticket, and ask for an end date (year end is temporary). Request, S4, Level 1. Ticket 3: don't remove MFA on this call. Removing MFA is a reset-level change: verify by calling the director back on the directory number, and because a stolen phone and urgency are both present, hand the ticket to the security team as Security, S1. The security team decides how the director signs in.

## Sources and further reading

Sources and facts checked as of November 28, 2026. The lab outputs come from the course's lab run on November 28, 2026 (a Windows Server 2025 domain controller and a Windows 11 Pro PC). Northstar's rules on verification, temporary passwords and approvals, and every ticket in this lesson, are made up for this course.

- CompTIA, [A+ Core 2 (220-1202) V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/cefedfb2b8a511ef809306d06d323538) (Exam Objectives Document Version 4.0): the Security domain is 28 percent; objective 2.1 (principle of least privilege; MFA types), 2.2 (users and groups; Active Directory: selecting security groups), 2.5 (impersonation, vishing), 2.7 (password considerations; account management: restrict user permissions, restrict log-in times, disable guest account, use failed attempts lockout, use timeout/screen lock, apply account expiration dates).
- Microsoft Learn, [Account lockout threshold](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold): values 0 through 999, a locked account can't be used until reset or until the lockout duration expires, the default domain policy value 0, baselines suggest 10, the denial-of-service risk.
- Microsoft Learn, [4740(S): A user account was locked out](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740): generated every time a user account is locked out; the Caller Computer Name field.
- Microsoft Learn, ActiveDirectory module: [Unlock-ADAccount](https://learn.microsoft.com/en-us/powershell/module/activedirectory/unlock-adaccount), [Search-ADAccount](https://learn.microsoft.com/en-us/powershell/module/activedirectory/search-adaccount) (-LockedOut), [Set-ADAccountPassword](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adaccountpassword) (-Reset needs -NewPassword, not -OldPassword), [Set-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-aduser) (ChangePasswordAtLogon), [Get-ADDefaultDomainPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addefaultdomainpasswordpolicy), [Add-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/add-adgroupmember), [Get-ADPrincipalGroupMembership](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adprincipalgroupmembership), [Set-ADAccountExpiration](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adaccountexpiration).
- Microsoft Learn, [net user](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc771865(v=ws.11)) (/domain performs the operation on the domain controller) and [whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami) (/groups).
- Microsoft Learn, [Starting Windows PowerShell](https://learn.microsoft.com/en-us/powershell/scripting/getting-started/starting-windows-powershell): open the Start menu, type Windows PowerShell, select Windows PowerShell, then Open; Run as administrator is the elevated choice (page dated March 27, 2025).

---

Previous: [Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3)

[Module 0 overview](00_Module_overview.md)

Next: [Windows support tools](00-05_windows-support-tools.md) (Lesson 0.5)
