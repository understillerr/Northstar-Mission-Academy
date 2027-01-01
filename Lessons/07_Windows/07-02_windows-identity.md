# Lesson 7.2: Windows identity: users, SIDs and tokens

Module 7: Windows · about 120 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

A Northstar researcher, Dana, leaves the lab in the spring. IT deletes her Windows account. In the autumn she's rehired, and IT creates a new account with exactly the same name, `dana`. On her first morning back she can't open any of her old project folders, even though the folder permissions still list "`dana`."

Nothing is broken. Windows never really tracked "`dana`" at all. Behind every name is a **security identifier**, a number Windows issues once and never reuses. Microsoft's documentation uses this exact case: a rehired user gets a new identifier, so none of the old account's access carries over to the new one.

That number is what matters for security. Every permission check Windows makes and every security event it logs is recorded against it, not against the name, which anyone with the right access can change. And when you sign in, Windows hands every program you start a bundle called an **access token**: your identifier, your groups and your special powers. Attackers who get onto a machine want a token with more groups and more powers than the one they started with. Defenders who can read identifiers and tokens can tell who really did something, and whether they should have been able to.

## Before you start

The only earlier Windows lesson this one uses is PowerShell fundamentals. It helps to remember three things:

- On Linux, the kernel identifies accounts by number (the UID), not by name, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2). Windows does the same with a longer number.
- Every program runs as a process, and every process runs as some account, from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3).
- You'll type commands into PowerShell, from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1). The commands here are simple enough to follow even if you haven't finished that lesson.

All Windows output in this lesson was captured on a Windows 11 Pro test machine in October 2026. The computer's name is replaced with `NSLAB-PC`, the user name with `learner`, and the part of every identifier that's unique to that machine with `1000000001-2000000002-3000000003`. A few outputs, marked as such, come from a clean Windows 11 Pro test VM on November 9, 2026. Where lines are left out, a note after the block starts with "Trimmed" and says what was left out.

**You already manage Windows accounts and groups at work?** Answer the Check your understanding questions in "Users, groups and SIDs" first. If they're easy, start at "Access tokens". Try it Part 6 uses a command from the first part.

## What you'll be able to do

- Break a security identifier into its parts and say whether it belongs to one machine or is the same on every Windows computer.
- Identify the built-in Windows accounts and groups by their identifiers.
- Explain why Windows tracks accounts by identifier rather than by name, and what that means when an account is deleted or renamed.
- List what an access token contains, and read one with `whoami /groups` and `whoami /priv`.
- Explain the difference between a privilege being present and being enabled, and why attackers look for powerful tokens.

## Users, groups and SIDs

### The problem

Names are a poor way to identify accounts. Two computers can each have an account called `dana` that belong to different people. An administrator can rename an account. A deleted account's name can be reused for someone new. If Windows decided access by name, any of these would hand one person's files to another. Windows needs an identifier that is unique and permanent.

### Accounts and groups

A **local account** is an account defined on one computer, which acts as its own security authority; Microsoft's documentation says such accounts have rights and permissions only on that device. A **Microsoft account** is an online account (an email address) that you can sign in to Windows with. On the test machine, the main account is a Microsoft account: it shows up below with `PrincipalSource` `MicrosoftAccount`, yet it still has a local SID on that computer. Accounts managed centrally by an organization's domain are taught in Module 11.

A **local group** is a named set of accounts on one computer. Windows grants access to groups so that changing what someone can do means changing their membership, not editing every file. Windows ships with **built-in groups** such as Administrators, Users and Remote Desktop Users, which exist on every Windows computer.

### Security identifiers

A **security identifier (SID)** is the unique, permanent value Windows uses to identify an account, group or computer. Microsoft's documentation is blunt about permanence: security authorities never issue the same SID twice, and never reuse the SID of a deleted account.

Ask Windows for your own:

**Windows PowerShell**

```powershell
# Show your account name and its SID (/user)
whoami /user
```

```text
USER INFORMATION
----------------

User Name      SID
============== ==========================================
NSLAB-PC\learner S-1-5-21-1000000001-2000000002-3000000003-1001
```

Read the SID from left to right:

- `S` says this is a SID.
- `1` is the revision of the SID format.
- `5` is the identifier authority, the highest authority that can issue it. 5 is NT Authority, Windows itself.
- `21-1000000001-2000000002-3000000003` identifies the computer that issued the account. Microsoft calls everything up to the last value the domain identifier. For a local account, it's the computer's own identifier, often called the **machine SID**: every local account on one computer shares it, and every computer has a different one. (On the test machine, those three numbers were random and are replaced here.)
- `1001` is the **relative identifier (RID)**, the last number, which distinguishes this account from every other account issued by the same authority.

Now list every local account with its SID:

**Windows PowerShell**

```powershell
# List the local accounts with enabled state, SID and last logon time
Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon
```

```text
Name                 Enabled SID                                        LastLogon
----                 ------- ---                                        ---------
Administrator          False S-1-5-21-1000000001-2000000002-3000000003-500
DefaultAccount         False S-1-5-21-1000000001-2000000002-3000000003-503
Guest                  False S-1-5-21-1000000001-2000000002-3000000003-501
learner                   True S-1-5-21-1000000001-2000000002-3000000003-1001
WDAGUtilityAccount     False S-1-5-21-1000000001-2000000002-3000000003-504
```

(Trimmed: the test machine also had accounts created by installed software, with RIDs 1002 to 1005.)

The low RIDs are reserved for accounts Windows creates itself, and Microsoft documents each one:

- **500, Administrator.** The built-in administrator. Windows setup disables it and creates a separate account in the Administrators group instead. It can't be deleted. Older Windows never locked it out, but since the October 2022 updates (KB5020282) an "Allow Administrator account lockout" policy can. Microsoft's KB article says it's on by default on new PCs set up with Windows 11 version 22H2, or with the October 2022 updates installed before first setup; a PC that was set up first and updated later doesn't get it unless an administrator turns it on. It can be renamed, so its RID, not its name, is how you recognize it.
- **501, Guest.** Disabled by default. Microsoft recommends leaving it disabled.
- **503, DefaultAccount.** The Default System Managed Account, used by certain apps that run outside any user's context. It's a standard user account and is disabled by default on desktop editions.
- **504, WDAGUtilityAccount.** Created for Microsoft Defender Application Guard, which is no longer available starting with Windows 11 version 24H2. The account can still be present, disabled and in no groups, as on the test machine. Microsoft's pages don't say whether a clean install of version 24H2 or later still creates it, so your own list may or may not include it.

Accounts that people create get higher numbers. On the test machine, the first human account got 1001. Microsoft's pages don't say which number the first account gets, so yours may be 1000, 1001 or higher.

### Well-known SIDs

Some SIDs are the same on every Windows computer in the world. These **well-known SIDs** identify built-in groups and special identities, so a rule that mentions one means the same thing everywhere. Windows can translate them to names.

The command below is the longest so far, so here it is in plain words. `foreach ($s in 'S-1-1-0', ...) { ... }` is a loop: it puts each SID in the list into the variable `$s` in turn (a variable is a named box that holds a value; its name starts with `$`) and runs the code between the braces once for each. `New-Object System.Security.Principal.SecurityIdentifier($s)` turns the text into a SID object, its `.Translate([System.Security.Principal.NTAccount])` method asks Windows for the matching name, and `.Value` takes that name as text. `'{0,-14} {1}' -f $s, ...` is the format operator: it puts the SID where `{0}` is, padded to 14 characters so the names line up, and the name where `{1}` is. `try { } catch { }` handles failure: if the translation fails with an error, the code after `catch` runs instead and prints (no name). Copy the block rather than typing it from memory:

**Windows PowerShell**

```powershell
# For each well-known SID in the list, run the body once with $s set to it
foreach ($s in 'S-1-1-0','S-1-5-18','S-1-5-19','S-1-5-20','S-1-5-32-544','S-1-5-32-545','S-1-5-32-555','S-1-5-11','S-1-16-12288','S-1-16-8192') {
    # Turn the SID text into a SID object and translate it to an account name; print SID and name in two columns, or "(no name)" if the lookup fails (catch)
    try { '{0,-14} {1}' -f $s, ((New-Object System.Security.Principal.SecurityIdentifier($s)).Translate([System.Security.Principal.NTAccount]).Value) } catch { '{0,-14} (no name)' -f $s }
}
```

```text
S-1-1-0        Everyone
S-1-5-18       NT AUTHORITY\SYSTEM
S-1-5-19       NT AUTHORITY\LOCAL SERVICE
S-1-5-20       NT AUTHORITY\NETWORK SERVICE
S-1-5-32-544   BUILTIN\Administrators
S-1-5-32-545   BUILTIN\Users
S-1-5-32-555   BUILTIN\Remote Desktop Users
S-1-5-11       NT AUTHORITY\Authenticated Users
S-1-16-12288   (no name)
S-1-16-8192    (no name)
```

The built-in groups all start `S-1-5-32`: Microsoft's documentation explains that 32 stands for "Builtin" in place of a machine identifier. SYSTEM is `S-1-5-18`, the identity the operating system and many services run as. Everyone (`S-1-1-0`) includes all users, and Authenticated Users (`S-1-5-11`) includes everyone who has signed in, which leaves out Guest. The last two printed (no name) because they aren't accounts or groups at all but integrity labels. `whoami` still shows them with label names, such as Mandatory Label\High Mandatory Level, as you'll see in the next section.

List the local groups and you'll see the same pattern:

**Windows PowerShell**

```powershell
# List the local groups with their SIDs
Get-LocalGroup | Select-Object Name, SID
```

```text
Name                                SID
----                                ---
Administrators                      S-1-5-32-544
Backup Operators                    S-1-5-32-551
Event Log Readers                   S-1-5-32-573
Guests                              S-1-5-32-546
Remote Desktop Users                S-1-5-32-555
Remote Management Users             S-1-5-32-580
Users                               S-1-5-32-545
```

(Trimmed: the full list on the test machine had 22 groups.)

The group that matters most is Administrators. See who's in it:

**Windows PowerShell**

```powershell
# Show who is in the local Administrators group: name, kind of account, where it comes from (PrincipalSource) and SID
Get-LocalGroupMember -Group Administrators | Select-Object Name, ObjectClass, PrincipalSource, SID
```

```text
Name                   ObjectClass  PrincipalSource SID
----                   -----------  --------------- ---
NSLAB-PC\Administrator User                   Local S-1-5-21-1000000001-2000000002-3000000003-500
NSLAB-PC\learner         User        MicrosoftAccount S-1-5-21-1000000001-2000000002-3000000003-1001
```

It lists the disabled built-in Administrator and the everyday account. That second line is typical of a home PC: the person who set it up is an administrator. It's convenient and it's risky, because anything that runs as that account can, with one approval, run with full control. [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3) explained least privilege; for an IT worker, it means a separate administrator account used only for administration.

### Worked example: creating an account and following its SID

Northstar's IT lead wants to see what happens when a contractor account is created and given remote sign-in rights. You'll do it with a throwaway test account, `nslab-user`.

**This step changes your computer.** It needs PowerShell opened as Administrator. Do it on your own PC or a Windows VM (Microsoft's free 90-day Windows 11 Enterprise evaluation is the safer choice; the PC & lab setup page "Windows 11 lab VM" builds it), never on a work or school computer without permission. Create a restore point first, and remove the account when you're done (cleanup is below).

**Windows PowerShell**

```powershell
# Create a restore point (needs an Administrator window)
Checkpoint-Computer -Description "Before Lesson 7.2"
# Show the newest restore point; its date should be today's
Get-ComputerRestorePoint | Select-Object -Last 1
```

Windows makes at most one restore point per 24 hours. A second `Checkpoint-Computer` call in that time creates none and only prints a message saying so, which is why you check the date. If it fails with "the service cannot be started because it is disabled", System Protection is off on that drive. In a VM, take a snapshot with the VM powered off instead.

**Step 1: create the account.** The first line uses `Read-Host`, which waits for you to type something. `-AsSecureString` shows asterisks while you type and keeps the result as a SecureString, a protected string PowerShell doesn't store as plain text, in the variable `$secure`. The second line hands that variable to `New-LocalUser` through `-Password`; `-AccountNeverExpires` means the account has no expiry date. Type a password when asked:

**Windows PowerShell**

```powershell
# Ask for the password without echoing it (-AsSecureString) and keep it in $secure
$secure = Read-Host -AsSecureString "Password for nslab-user"
# Create the local account nslab-user with that password, a description, and no expiry date
New-LocalUser -Name nslab-user -Password $secure -Description "Northstar lab test account" -AccountNeverExpires
```

```text
Name       Enabled Description
----       ------- -----------
nslab-user True    Northstar lab test account
```

(On the test machine, the password was generated randomly by a script rather than typed, and never stored.)

**Step 2: give it remote sign-in.** Membership in Remote Desktop Users grants the right to sign in remotely, according to Microsoft's description of the group. The command prints nothing when it succeeds:

**Windows PowerShell**

```powershell
# Add nslab-user to the Remote Desktop Users group
Add-LocalGroupMember -Group "Remote Desktop Users" -Member nslab-user
```

**Step 3: read its SID.** The first command picks five properties. When an object has five or more properties to show, PowerShell prints it as a list of `Name : value` lines instead of a table, which is why the first output looks different from the second.

**Windows PowerShell**

```powershell
# Show five properties of the new account, including its SID
Get-LocalUser -Name nslab-user | Select-Object Name, Enabled, SID, PasswordLastSet, Description
# Show the Remote Desktop Users group's members with their SIDs (nslab-user should be listed)
Get-LocalGroupMember -Group "Remote Desktop Users" | Select-Object Name, ObjectClass, SID
```

```text
Name            : nslab-user
Enabled         : True
SID             : S-1-5-21-1000000001-2000000002-3000000003-1006
PasswordLastSet : 10/30/2026 11:31:14 AM
Description     : Northstar lab test account

Name                ObjectClass SID
----                ----------- ---
NSLAB-PC\nslab-user User        S-1-5-21-1000000001-2000000002-3000000003-1006
```

**Step 4: reason about it.** The machine identifier matches `learner`'s, so this is a local account on the same computer. Its RID is 1006, the next number after the accounts created earlier on this machine (1001 to 1005). The group lists the member by SID, not just by name.

**Step 5: the rehire question.** If you deleted `nslab-user` and created it again, the new account would get a new RID, and nothing granted to SID 1006 would apply to it. That's Dana's story from the start of the lesson, and it's also a safety feature: a recreated name can never inherit someone else's access by accident.

**Cleanup.** Remove the test account:

**Windows PowerShell**

```powershell
# Delete the test account
Remove-LocalUser -Name nslab-user
```

Then run `Get-LocalUser` again and confirm `nslab-user` is gone. Creating, adding and deleting accounts all leave security events behind, and reading them is how investigators reconstruct who changed what. You'll read those exact events in [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5).

### Check your understanding

1. A colleague assumes two laptops' local `dana` accounts are the same account because the names match. Explain what their SIDs show.
2. An account called `itadmin` has the SID `S-1-5-21-1000000001-2000000002-3000000003-500`. What account is it really, and what does that tell you?
3. Why couldn't Dana open her old folders after she was rehired, even though the new account had the same name?

## Access tokens

### The problem

Windows checks permissions constantly: every file opened, every registry key read, every attempt to change a setting. Looking up an account's groups from scratch each time would be slow, so Windows does it once. When you sign in, it builds a record of who you are and what you're allowed, and attaches it to every program you start.

### What a token holds

An **access token** is the record Windows creates at sign-in that describes the account's security context. Microsoft's documentation lists what it contains: the user's SID, the SIDs of every group the user belongs to, and the user's rights. When a program tries to open something, Windows compares the SIDs in its token with the object's permissions, and any one of those SIDs can allow or deny access. Each process you start carries a copy of your token, which is why a program you run can do exactly what you can do, and nothing more.

The picture follows one sign-in: lsass.exe checks the password and builds the token, and the desktop and every program started from it carry a copy.

![A user signs in and the Local Security Authority, lsass.exe, checks the password and builds an access token. The token holds the user's SID, the SIDs of the user's groups such as Everyone, Users and INTERACTIVE, the user's privileges, each marked enabled or disabled, and an integrity label such as Medium. Windows starts the desktop, explorer.exe, with the token, and every program started from it, such as powershell.exe, gets a copy. When a program opens a file, Windows compares the SIDs in its token with the file's permission list. An administrator also gets a second, full token that is used only after an elevation is approved.](assets/07-02-logon-token.svg)

`whoami /groups` shows the groups in your current token. This was run in a PowerShell window opened as Administrator:

**Windows PowerShell**

```powershell
# List every group SID in your current access token, with its attributes
whoami /groups
```

```text
GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                          Attributes
============================================================= ================ ============================================================================================================ ===============================================================
Mandatory Label\High Mandatory Level                          Label            S-1-16-12288
Everyone                                                      Well-known group S-1-1-0                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                    Mandatory group, Enabled by default, Enabled group
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                 Mandatory group, Enabled by default, Enabled group, Group owner
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                      Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                     Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                     Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                    Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                  Mandatory group, Enabled by default, Enabled group
```

(Trimmed: one line, a group named after the Microsoft account with an `S-1-11-96-...` SID unique to that account, is left out.)

Some of these are ordinary memberships, like Administrators and Users. Others describe *how* you signed in. INTERACTIVE means an interactive sign-in, the kind that gives you a desktop, and CONSOLE LOGON means it happened at the physical console, so together they say the person was at the keyboard. Microsoft notes that a Remote Desktop session also gets INTERACTIVE, plus a REMOTE INTERACTIVE LOGON group, while someone reaching the machine over the network, for example opening a shared folder, gets NETWORK (`S-1-5-2`), which interactive tokens never contain. `S-1-5-113` (Local account) and `S-1-5-114` (Local account and member of Administrators group) exist, Microsoft explains, so that policy can block local accounts, or local administrators, from signing in over the network, whatever their names are. The "Type" column says Alias for the built-in local groups and Well-known group for the identities Windows adds itself. In all, this token held 12 groups plus one label.

The Attributes column says how Windows uses each SID when it checks access. Mandatory group means a program can't switch the group off. Enabled by default and Enabled group mean the SID is switched on, so it counts both for rules that allow access and for rules that deny it. Group owner, on Administrators, means this group can be set as the owner of things the process creates. The attribute to watch for is Group used for deny only. Microsoft's documentation says Windows then checks the SID only against rules that deny access, ignores rules that allow it, and never lets it be switched back on. In a normal (not elevated) window, an administrator's token carries BUILTIN\Administrators and `S-1-5-114` marked this way. That's how the same person can be in Administrators and still be refused administrator access until they approve elevation; the next lesson explains how Windows builds that filtered token. You'll check it on your own PC in Try it.

A few lines describe the sign-in itself. NT AUTHORITY\Cloud Account Authentication (`S-1-5-64-36`) is in this token, whose account signs in with a Microsoft account. Microsoft's Security identifiers page doesn't list this SID, so treat that link as something observed on the test machine, not a documented rule. On the clean Windows 11 Pro test VM (November 9, 2026), which used a local account, that place held NT AUTHORITY\NTLM Authentication (`S-1-5-64-10`), which Microsoft's documentation says is added when the NTLM sign-in package authenticated the account (Module 10 covers NTLM). LOCAL and This Organization are two more groups Windows adds itself; you don't need them for this lesson.

### Integrity levels

The first line isn't a group. It's an **integrity level** label: a rating, stored in the token, of how much Windows trusts the process. Microsoft defines four main levels, each with a well-known SID made from the numbers in Microsoft's Well-known SIDs table:

| Level | SID | Typically given to |
| --- | --- | --- |
| Low | S-1-16-4096 | Sandboxed programs |
| Medium | S-1-16-8192 | Standard users |
| High | S-1-16-12288 | Elevated (approved administrator) programs |
| System | S-1-16-16384 | System services |

Microsoft's Well-known SIDs table also lists rarer levels, such as Untrusted (`S-1-16-0`), Medium Plus (`S-1-16-8448`) and Protected process (`S-1-16-20480`), so don't be surprised if you meet one.

A process at a lower level can't modify objects at a higher level. Microsoft's example: if an administrator runs a low-integrity program, that program's token works at the low level, which protects the user from untrustworthy code.

The test window ran as Administrator, so its token is High. A normal PowerShell window for the same account shows Medium, because Windows treats administrators as standard users until they approve elevation; how that approval works is part of User Account Control in the next lesson.

One newer exception: if Administrator protection is turned on, the elevated token doesn't belong to your account at all but to a hidden, system-generated account that Windows uses only for elevation, so `whoami /user` in the Administrator window shows a different name and SID from your normal window. Microsoft says the feature is off by default, but Windows security baselines turn it on from the October 2026 security update, so you may meet it on managed PCs. The next lesson covers it.

### Privileges

A **privilege** is a right to perform a system-wide operation, such as changing the clock, loading a driver or reading any process's memory. Permissions control access to one object; privileges control what you can do to the system as a whole. Microsoft's documentation says the token lists the user's privileges, and that before a privileged operation Windows checks two things: that the token holds the privilege, and that it's an **enabled privilege**, one that's switched on. Most privileges are disabled by default, and a program has to switch one on before using it. "Disabled" in `whoami /priv` doesn't mean "missing"; it means "held but not switched on."

**Windows PowerShell**

```powershell
# List the privileges in your current token and whether each is Enabled or Disabled
whoami /priv
```

```text
PRIVILEGES INFORMATION
----------------------

Privilege Name                            Description                                                        State
========================================= ================================================================== ========
SeSecurityPrivilege                       Manage auditing and security log                                   Disabled
SeTakeOwnershipPrivilege                  Take ownership of files or other objects                           Disabled
SeLoadDriverPrivilege                     Load and unload device drivers                                     Disabled
SeBackupPrivilege                         Back up files and directories                                      Disabled
SeRestorePrivilege                        Restore files and directories                                      Disabled
SeShutdownPrivilege                       Shut down the system                                               Disabled
SeDebugPrivilege                          Debug programs                                                     Enabled
SeChangeNotifyPrivilege                   Bypass traverse checking                                           Enabled
SeImpersonatePrivilege                    Impersonate a client after authentication                          Enabled
SeCreateGlobalPrivilege                   Create global objects                                              Enabled
```

(Trimmed: the elevated token held 25 privileges; 10 are shown.) Debug programs shows `Enabled` because this was an elevated Windows PowerShell window: PowerShell switches that privilege on for itself, and `whoami` runs as a child of PowerShell with a copy of its token, so it reports the privilege as PowerShell left it.

Two checks on a clean Windows 11 Pro test VM (November 9, 2026) show the difference. In a normal window, `whoami /priv` didn't list SeDebugPrivilege at all, because the normal window's token doesn't hold it. In elevated windows, it showed `SeDebugPrivilege` as `Disabled` in an Administrator Command Prompt and as `Enabled` in an Administrator PowerShell window: the same kind of token, with the privilege held in both and switched on in one.

A few of these are prizes for an attacker. Back up files and directories lets its holder bypass file, registry and other permissions for the purpose of backing up, and Microsoft warns that someone with it could copy data away and read it elsewhere. Take ownership lets an account make itself the owner of any file. Debug programs lets a program open and manipulate other processes. Impersonate a client after authentication lets a service act as a user who connects to it, and Microsoft warns that an attacker holding it could trick a client into connecting and so raise their own access. MITRE ATT&CK's entry on Access Token Manipulation (T1134) lists malware that enables SeDebugPrivilege to gain system-level rights, and describes attackers copying tokens from other processes to run as another user, often moving from administrator to SYSTEM. It suggests detecting this by watching for processes that suddenly run under a different security context, or whose parent process doesn't fit.

### Worked example: reading a token like an investigator

A Northstar analyst is handed the two outputs above, pasted from a PowerShell window on a staff laptop, and asked: "Whose session was this, and how much could it do?"

**Step 1: who.** The `whoami /user` output from the first section gives `S-1-5-21-...-1001`: a local account record on this machine, probably the first account a person created on it (a RID alone can't prove that), signed in with a Microsoft account.

**Step 2: how they signed in.** INTERACTIVE and CONSOLE LOGON are in the token, so the person was at the machine, not connected remotely.

**Step 3: are they an administrator?** BUILTIN\Administrators (`S-1-5-32-544`) is in the token and marked Enabled group, so yes, and so is `S-1-5-114`, the local-administrator marker.

**Step 4: was the window elevated?** The label is High Mandatory Level (`S-1-16-12288`). This window had been approved to use full administrator rights. A Medium label would have meant the same account in a normal window.

**Step 5: what could it do?** Its privileges include Debug programs, enabled, and Back up, Restore, Take ownership and Load drivers, present and ready to be switched on. A program running in this window could read nearly anything on the machine and change nearly anything. The analyst's answer: "An administrator, at the keyboard, in an elevated window, with the power to take over the machine. Anything this window ran needs explaining."

How Windows turns a token into a yes or no for a particular file, and how the elevation prompt works, are the subject of [Windows permissions](07-03_windows-permissions.md) (Lesson 7.3).

### Check your understanding

4. A program runs with a token containing `S-1-5-32-544` and the label `S-1-16-12288`. What do those two SIDs tell you?
5. A colleague sees SeBackupPrivilege marked Disabled in `whoami /priv` and calls it harmless. Explain why a program with that token can still use it.
6. Why does the token in this lesson contain INTERACTIVE, and what would you expect to see instead for someone connecting over the network?

## Common mistakes

**Trusting the account name.** Names can be changed and reused; SIDs can't. The built-in Administrator can be renamed to something harmless-looking, but its RID is still 500. When you investigate, record the SID, and check the RID before believing the name.

**Reading "Disabled" as "doesn't have it."** In `whoami /priv`, Disabled means the token holds the privilege and any program running with it can switch it on. A token's power is everything it lists, not just what's enabled right now.

**Assuming a SID means the same thing on every machine.** `S-1-5-21-...-1001` is one account on one computer; the same RID on another computer is a different account, because the machine identifier differs. Only well-known SIDs, like `S-1-5-32-544`, mean the same everywhere.

**Using an administrator account for everything.** The everyday account on many home PCs is in Administrators, so one approved prompt gives a program everything in the elevated token. Use a standard account day to day and a separate administrator account for administration, as least privilege recommends.

## Try it

This takes about 70 minutes. Parts 1 to 4, 6 and 7 only read information in a normal PowerShell window, so they're safe on your own Windows 11 PC, Home or Pro. Part 5 needs a window opened as Administrator: do it only on your own PC or a Windows VM. Have your notebook ready. If you don't have Windows, or you're on a work or school PC you aren't allowed to experiment on, use the outputs in this lesson as your data and answer each part from them. Your own outputs show your real user name, computer name and SIDs: keep them in your notebook and don't paste them anywhere public.

**Part 1: Take your own SID apart.**

Purpose: practice breaking a SID into its parts.

Do: open Windows PowerShell normally (not as Administrator) and run:

**Windows PowerShell**

```powershell
# Show your account name and SID
whoami /user
```

Write your SID down and label its parts: revision, identifier authority, machine identifier and RID.

Expected: one line with your computer and user name and a SID laid out like the lesson's first output: `S-1-5-21-`, three long numbers, then your RID.

If it differs: on a work PC signed in to an organization's domain, the name starts with the domain's name and the three numbers identify the domain, not the PC; Module 11 covers domains. If you sign in with a work or school account managed in the cloud, your SID may start with something other than `S-1-5-21-`. Label the revision and authority the same way and note that your PC didn't issue that SID.

**Part 2: Find the built-in accounts by RID.**

Purpose: recognize built-in accounts by RID, not by name.

Do: run the lesson's command first, and find your own RID in it:

**Windows PowerShell**

```powershell
# List local accounts with enabled state and SID
Get-LocalUser | Select-Object Name, Enabled, SID
```

Then run this one, which keeps only accounts with a RID below 1000 and shows the RID in its own column:

**Windows PowerShell**

```powershell
# Keep accounts whose RID (last dash-separated part of the SID, as a number) is below 1000, and show the RID as its own column
Get-LocalUser | Where-Object { [int]$_.SID.Value.Split('-')[-1] -lt 1000 } | Select-Object Name, Enabled, @{Name='RID'; Expression={ $_.SID.Value.Split('-')[-1] }}
```

```text
Name               Enabled RID
----               ------- ---
Administrator        False 500
DefaultAccount       False 503
Guest                False 501
WDAGUtilityAccount   False 504
```

Here's what each piece does. `Where-Object { }` keeps only the objects for which the code in the braces is true. `$_` is the account currently being checked. `.SID.Value` is its SID as text, `.Split('-')` cuts that text at every hyphen, and `[-1]` takes the last piece, the RID. PowerShell does the `.` and `[ ]` steps first, and `[int]` then turns the result into a number so that `-lt 1000` ("less than 1000") compares numbers, not text. The `@{Name=...; Expression={...}}` part is a calculated property, from [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1), that adds the RID column.

Expected: Administrator (500), Guest (501) and DefaultAccount (503), each `False` under Enabled. WDAGUtilityAccount (504) may also appear, disabled. Your own account isn't in this list, because its RID is 1000 or more.

If it differs: an account with RID 500 or 501 but a different name has been renamed; the RID tells you what it really is. If any of these accounts shows `True`, write it down: on a home PC that's worth asking about, and on a managed PC the IT team may have a reason. Accounts in the first output with RIDs above 1000 that you don't recognize are often created by installed software, as on the test machine. On a managed work PC, `Get-LocalUser` lists only accounts on that PC, not your domain account.

**Part 3: Read your token's groups in a normal window.**

Purpose: read a token and tell whether you're an administrator and whether the window is elevated.

Do: in the same normal window, run `whoami /groups` and look over the whole list. Then run this, which keeps only the lines you need; `Select-String` passes on only the lines that contain one of the patterns after it:

**Windows PowerShell**

```powershell
# From your token's groups, show only the lines with the integrity label, Administrators (S-1-5-32-544) or Local account and member of Administrators (S-1-5-114)
whoami /groups | Select-String 'Mandatory Label', 'S-1-5-32-544', 'S-1-5-114'
```

```text
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114    Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544 Group used for deny only
```

(Spacing shortened; captured in a normal window on the course's test machine, November 12, 2026.)

Write down the Mandatory Label line and, if they appear, the Attributes of BUILTIN\Administrators and `S-1-5-114`.

Expected: the label is Medium Mandatory Level (`S-1-16-8192`), as on the clean test VM in a normal window. If your account is an administrator (the person who set the PC up usually is), BUILTIN\Administrators and `S-1-5-114` appear with the attribute Group used for deny only, as on the course's test machine (November 12, 2026). If your account is a standard user, neither line appears, only the label.

If it differs: on a managed work PC, the full list is much longer, with your organization's groups in it; that's normal. If you sign in with a Microsoft account, the full list has a group named after your account with an `S-1-11-96-` SID; that's normal too. If the label says High, you opened the window as Administrator by mistake: close it and open a normal one.

**Part 4: Read your privileges in a normal window.**

Purpose: tell a held privilege from an enabled one.

Do: run `whoami /priv`, count the privileges listed and write down one marked Disabled. Then check for Debug programs. `findstr` is a Windows program that prints only lines containing some text, and `/i` makes it ignore upper and lower case:

**Windows PowerShell**

```powershell
# List your privileges and keep lines containing "Debug" (/i: ignore case)
whoami /priv | findstr /i Debug
```

Expected: a short list, most of it Disabled. The `findstr` command prints nothing, as it did in a normal window on the clean test VM: a normal window's token doesn't hold SeDebugPrivilege.

If it differs: if SeDebugPrivilege appears, check the label from Part 3; you're probably in an elevated window. A managed PC may grant extra privileges by policy, so your list can be longer.

**Part 5: Compare an elevated window (own PC or Windows VM only).**

Purpose: see what elevation changes in the token.

This part needs Windows PowerShell opened as Administrator. Do it only on your own PC or a Windows VM, never on a work or school PC without permission. If your account isn't an administrator, Windows asks for an administrator's password; if you don't have one, skip this part and use the elevated outputs in this lesson instead.

Do: in the Administrator window, run these and compare each with Parts 1, 3 and 4:

**Windows PowerShell**

```powershell
# Show your SID (same as in the normal window)
whoami /user
# Show the integrity label and the two administrator group lines from this token
whoami /groups | Select-String 'Mandatory Label', 'S-1-5-32-544', 'S-1-5-114'
# Check whether this token holds SeDebugPrivilege
whoami /priv | findstr /i Debug
```

On a clean Windows 11 Pro 26H2 test VM (November 12, 2026), in an Administrator window, the last two commands printed this; `whoami /user` showed the same SID as the normal window, because Administrator protection was off, so it's left out:

```text
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114    Mandatory group, Enabled by default, Enabled group
BUILTIN\Administrators                                        Alias            S-1-5-32-544 Mandatory group, Enabled by default, Enabled group, Group owner
Mandatory Label\High Mandatory Level                          Label            S-1-16-12288
SeDebugPrivilege                          Debug programs                                                     Enabled
```

Then run `whoami /priv` and count the privileges again.

Expected: `whoami /user` shows the same SID as in Part 1. The label is High Mandatory Level (`S-1-16-12288`). BUILTIN\Administrators now reads Mandatory group, Enabled by default, Enabled group, Group owner, as on the clean test VM. SeDebugPrivilege shows Enabled, and the full privilege list is much longer (the test machine's elevated window listed 25, the clean VM's 24).

If it differs: if `whoami /user` shows a different name and SID, Administrator protection is turned on and the elevated token belongs to a hidden system-managed account; that's expected, and the next lesson covers it. If you used Command Prompt instead of PowerShell, SeDebugPrivilege shows Disabled, as it did on the clean test VM (see Privileges). On a managed PC, you may not be allowed to elevate at all; stop and use the lesson's outputs.

**Part 6: Translate well-known SIDs.**

Purpose: identify built-in groups and special identities by SID.

Do: copy the `foreach` block from the Well-known SIDs section into your normal window and run it.

Expected: the same names as the lesson's output, with (no name) for the two `S-1-16-` labels.

If it differs: if Windows is set to another display language, the names may appear in that language; the SIDs stay the same. That's exactly why investigators record SIDs.

**Part 7: Explain it in your own words.**

Purpose: practice the reasoning behind the commands.

Do: write three sentences in your notebook. (a) Why wouldn't deleting and recreating a friend's account give them back access to their old files? (b) An account called `support` has RID 500. What is it? (c) What does Disabled mean in `whoami /priv`, and why would an attacker who reached your elevated window care?

Expected: compare with the Try it answers.

If it differs: if you can't answer one, reread the section it comes from: (a) and (b) Users, groups and SIDs; (c) Privileges.

## Summary

- Windows identifies every account and group by a security identifier (SID), not by its name. SIDs are never reused.
- A local account's SID is the machine SID plus a relative identifier (RID). RIDs 500, 501, 503 and 504 are the built-in Administrator, Guest, DefaultAccount and WDAGUtilityAccount; created accounts get higher numbers.
- Well-known SIDs, such as `S-1-5-32-544` for Administrators and `S-1-5-18` for SYSTEM, mean the same on every Windows computer.
- At sign-in, Windows builds an access token holding the user's SID, group SIDs, privileges and integrity level, and every process carries a copy.
- Integrity levels (Low, Medium, High, System) rate how much a process is trusted; an approved administrator window runs at High.
- Privileges are system-wide rights. A privilege marked Disabled is still held and can be switched on.
- Attackers want tokens with more groups and privileges, so defenders record SIDs, read tokens and watch for processes changing security context.

### Key terms

- **Security identifier (SID):** The unique, permanent value Windows uses to identify an account, group or computer.
- **Local account:** An account defined on one computer, which acts as its own security authority; it has rights only on that device.
- **Microsoft account:** An online account, identified by an email address, that a person can use to sign in to Windows.
- **Local group:** A named set of accounts on one computer, used to grant access to many accounts at once.
- **Built-in groups:** Groups Windows creates on every computer, such as Administrators, Users and Remote Desktop Users.
- **Machine SID:** The part of a local account's SID that identifies the computer, shared by every local account on it.
- **Relative identifier (RID):** The last number in a SID, which distinguishes one account or group from the others issued by the same authority.
- **Well-known SIDs:** SIDs that are the same on every Windows computer and identify built-in groups and special identities.
- **Access token:** The record Windows creates at sign-in holding the user's SID, group SIDs, privileges and integrity level, carried by every process the user starts.
- **Integrity level:** A rating in the token of how much Windows trusts a process: Low, Medium, High or System.
- **Privilege:** A right to perform a system-wide operation, such as loading a driver or debugging other processes.
- **Enabled privilege:** A privilege that's switched on and ready to use; a held privilege must be enabled before Windows allows the operation.

## Check your answers

1. **No.** Each laptop has its own machine identifier, so the `21-...-...-...` part differs, even if the RIDs happen to match. They're two unrelated accounts.
2. **The built-in Administrator, renamed.** RID 500 is always the built-in Administrator, whatever it's called. A renamed Administrator is worth noting, and it's a reason to check RIDs instead of trusting names.
3. **The new account got a new SID.** The folder permissions grant access to the old SID, which Windows never reuses, so the new `dana` doesn't match them. The name in the permission list is only a label for the old SID.
4. **The program runs as an administrator, elevated.** `S-1-5-32-544` is BUILTIN\Administrators, so the account is an administrator, and `S-1-16-12288` is the High integrity level, so this process was approved to use those rights.
5. **Yes, once it enables it.** Disabled means the token holds the privilege but hasn't switched it on. Windows checks that the privilege is both present and enabled, and a program running with the token can enable a privilege it holds.
6. **Because the person signed in at the keyboard.** Windows adds groups describing the sign-in type. Someone reaching this computer over the network, for example opening a shared folder, wouldn't have INTERACTIVE or CONSOLE LOGON in their token; it would carry NETWORK (`S-1-5-2`) instead. (A Remote Desktop user is the exception: their token still has INTERACTIVE, plus REMOTE INTERACTIVE LOGON.) For the network sign-in, the logon event would show logon type 3, and *Windows logging and Sysmon* shows how sign-in types appear in the logs.

**Try it answers.**

1. **Four labeled parts.** `S` marks a SID, `1` is the revision, `5` is the identifier authority (NT Authority), the three long numbers after `21` are the machine identifier, and the last number is your RID, 1000 or more for an account a person created (1001 on the test machine).
2. **The built-in accounts, all disabled.** Administrator (500), Guest (501) and DefaultAccount (503), each `False`, plus WDAGUtilityAccount (504) on PCs that still have it. Your own RID is 1000 or more, so it isn't in the filtered list. An enabled low-RID account is worth asking about.
3. **Medium, and deny only.** In a normal window the label is Medium Mandatory Level (`S-1-16-8192`), so the window isn't elevated. For an administrator account, BUILTIN\Administrators and `S-1-5-114` are in the token but marked Group used for deny only, so Windows uses them only to refuse access, never to grant it. You're a member of Administrators, but this window can't use it.
4. **A short list, mostly Disabled.** Counts vary by machine. Disabled means the token holds the privilege but hasn't switched it on; a program running with the token could switch it on. SeDebugPrivilege isn't held at all in a normal window, which is why `findstr` printed nothing.
5. **High label, more privileges, Administrators switched on.** The label changes to High Mandatory Level, BUILTIN\Administrators becomes an Enabled group, and the privilege list grows to include powerful ones like SeDebugPrivilege (Enabled in PowerShell), SeBackupPrivilege and SeTakeOwnershipPrivilege; the test machine's elevated window listed 25. The SID stays the same unless Administrator protection is on. The next lesson explains how Windows switches between the two tokens.
6. **Same SIDs, same names.** You should match the lesson's output line for line, because these SIDs are the same on every Windows computer. That's what makes a well-known SID useful in a rule or an investigation.
7. **(a)** "Windows grants access to the account's SID, not its name, and a recreated account always gets a new SID, so the old permissions don't match it." **(b)** The built-in Administrator, renamed: RID 500 always means that account. **(c)** Disabled means held but not switched on; any program running with the token can switch it on, so an attacker gets every privilege the token lists, including Debug programs and Back up files and directories, which let them read other processes and copy any file.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Microsoft Learn, [Security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers): SID structure, RIDs 500 and 501, well-known SIDs including S-1-5-32, S-1-5-11, S-1-5-113, S-1-5-114, S-1-5-4 (Interactive), S-1-5-2 (Network) and S-1-5-64-10 (NTLM Authentication), non-reuse of SIDs, and access tokens, accessed October 30, 2026.
- Microsoft Support, [KB5020282: Account lockout available for local administrators](https://support.microsoft.com/en-us/topic/kb5020282-account-lockout-available-for-local-administrators-bce45c4d-f28d-43ad-b6fe-70156cb2dc00): the "Allow Administrator account lockout" policy since the October 11, 2022 updates and its default on new PCs set up with Windows 11 version 22H2 or with the October 2022 updates before first setup, accessed November 12, 2026.
- Microsoft Learn, [Features and functionality removed in Windows client](https://learn.microsoft.com/en-us/windows/whats-new/removed-features): Microsoft Defender Application Guard for Edge is no longer available starting with Windows 11 version 24H2, accessed November 8, 2026.
- Microsoft Learn, [Local accounts](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts): the built-in Administrator, Guest, DefaultAccount (RID 503) and WDAGUtilityAccount (RID 504), and administrators treated as standard users until elevation, accessed October 30, 2026.
- Microsoft Learn, [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids): mandatory integrity level RIDs, including Untrusted, Medium Plus and Protected process, accessed November 12, 2026.
- Microsoft Learn, [Mandatory Integrity Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control): the four integrity levels, accessed October 30, 2026.
- Microsoft Learn, [Privileges](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges): privileges in the access token, enabled versus disabled, accessed October 30, 2026.
- Microsoft Learn, [Back up files and directories](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/back-up-files-and-directories): what the right allows and its risk, accessed October 30, 2026.
- Microsoft Learn, [New-LocalUser](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/new-localuser?view=powershell-5.1): creating a local account with a secure-string password, accessed October 30, 2026.
- MITRE ATT&CK, [Access Token Manipulation (T1134)](https://attack.mitre.org/techniques/T1134/): token theft, SeDebugPrivilege and detection, accessed October 30, 2026.
- Microsoft Learn, [Administrator protection](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/): the hidden, system-generated account behind the isolated admin token, off by default, and enabled by the Windows security baselines from the October 2026 security update, accessed November 12, 2026.
- Microsoft Learn, [SID Attributes in an Access Token](https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-attributes-in-an-access-token): enabled SIDs and deny-only SIDs in an access check, accessed November 12, 2026.
- Microsoft Learn, [Impersonate a client after authentication](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/impersonate-a-client-after-authentication): what the right allows, its default holders and its elevation risk, accessed November 12, 2026.

---

Previous: [PowerShell fundamentals](07-01_powershell.md) (Lesson 7.1)

[Module 7 overview](00_Module_overview.md)

Next: [Windows permissions](07-03_windows-permissions.md) (Lesson 7.3)
