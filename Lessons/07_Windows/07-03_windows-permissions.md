# Lesson 7.3: Windows permissions

Module 7: Windows · about 135 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Northstar keeps its quarterly study results in a folder on a Windows machine. The folder was created months ago by someone who has since moved teams. Nobody remembers setting any permissions on it, and that's the problem: on Windows, a folder you never touched still has permissions. They came from the folder above it, and from the one above that.

When you check that folder on Northstar's test machine later in this lesson, you'll find that every signed-in user can change the results. Nobody chose that. Windows handed it down from the top of the C: drive. An attacker who gets any ordinary account on the machine, or a careless colleague, could quietly alter a figure. That's an integrity failure of exactly the kind [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1) warned about.

Windows permissions are where least privilege actually happens on a Windows machine. Defenders read them to find files that the wrong people can change. Attackers read them for the same reason. And when a file is reached over the network, a second set of rules applies on top. This lesson teaches you to read both, change them safely, and understand the prompt that's supposed to stop programs from quietly using administrator rights: User Account Control.

## Before you start

This lesson builds on these earlier ideas:

- Every user and group on Windows has a security identifier (SID), and when you sign in, Windows builds an access token listing your SID, your groups' SIDs, your privileges and your integrity level. Windows checks that token against a file's permissions on every access. From [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2).
- Linux decides access with owner, group and other permission bits, and least privilege means giving each account only the access its job needs. From [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- A share is a folder a server offers over the network, and access over a share is checked twice: once by the share permissions and once by the file-system permissions. From [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5).

You'll need a Windows 11 PC or a Windows 11 evaluation VM to follow along. The output in this lesson comes from a Windows 11 Pro test machine named `NSLAB-PC`, as of October 2026.

**You already manage NTFS permissions at work?** Answer the Check your understanding questions in "NTFS and inheritance" first. If they're easy, start at "Share permissions and UAC". The share example and Try it Part 9 need the folder from the first part. Part 9 needs its Steps 1 to 5 too.

## What you'll be able to do

- Read a Windows access control list with `icacls` and `Get-Acl`, and explain each permission letter and inheritance flag.
- Explain how inheritance gives a folder permissions nobody set, and how to break it safely.
- Predict the result when allow and deny entries conflict, using the order Windows evaluates them in.
- Work out a user's effective access to a file reached through a share.
- Explain how User Account Control splits an administrator's token, read its settings from the registry, and say why it isn't a security boundary.

## NTFS and inheritance

### The problem

Linux gives every file one owner, one group and three sets of bits. That's simple, but it can't say "Dana can read this, Sam can change it, and the backup account can do both." Windows can say that, because each file carries a list of rules, one per user or group. The price is complexity: a list can be long, entries can come from different places, and some entries say no. To audit a Windows machine, you have to read the list correctly.

### Security descriptors, DACLs and ACEs

Every file and folder on an NTFS volume (the standard Windows file system) has a **security descriptor**: a small record of who owns the object and who may do what to it. Two parts matter here:

- The owner, a SID. The owner can always read and change the object's permissions, even if the permissions currently deny them everything else. (One exception: an ACE for the special OWNER RIGHTS SID, S-1-3-4, switches that automatic right off, so the ACE decides what the owner may do.)
- The **discretionary access control list (DACL)**, the list of rules that decides access. "Discretionary" means the owner decides what goes in it.

Each rule in a DACL is an **access control entry (ACE)**. An ACE names a SID (a user or group), says allow or deny, and says which rights: read, write, delete, change permissions and so on. When a program opens a file, Windows compares the access token with the DACL, entry by entry, and grants or refuses the access it asked for.

The ACE stores the SID, not the name. Tools look the name up when they display the list, so you see `BUILTIN\Users` instead of `S-1-5-32-545`. If the account has been deleted, there's no name left to find, and the tool shows the bare SID instead. A bare SID in a DACL is usually a stale entry worth cleaning up.

The security descriptor can also hold a second list that controls auditing, which decides what gets written to the security log. You'll use that in [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5).

### Reading icacls

The built-in `icacls` command shows a DACL in a compact form: one line per ACE, written as `who:(flags)(rights)`. Microsoft's `icacls` documentation lists the codes.

The basic rights:

| Code | Meaning |
| --- | --- |
| `F` | Full access, including changing permissions and taking ownership |
| `M` | Modify: read, write, run and delete |
| `RX` | Read and execute |
| `R` | Read only |
| `W` | Write only |
| `D` | Delete |
| `N` | No access |

And the inheritance flags, which mostly apply to folders:

| Flag | Meaning |
| --- | --- |
| `(I)` | Inherited: this ACE came from a parent folder |
| `(OI)` | Object inherit: files inside this folder get this ACE |
| `(CI)` | Container inherit: subfolders get this ACE |
| `(IO)` | Inherit only: the ACE applies to the children, not to this folder itself |
| `(NP)` | Don't propagate: children get the ACE, but their children don't |

`(DENY)` in front of the rights marks a deny ACE.

Those seven codes are common bundles of rights. When an ACE doesn't match a bundle, `icacls` lists finer-grained rights in brackets instead, such as `AD` (append data/add subdirectory), `WDAC` (change the DACL) or `GA` (generic all). Microsoft's `icacls` page lists every code.

### Inheritance

**ACL inheritance** is how a folder passes ACEs down to everything created inside it. When you create a file, Windows doesn't start it with an empty DACL. It copies every inheritable ACE from the parent folder, marks the copies `(I)`, and keeps them in step: change the parent and the children change too.

That's convenient. It's also how nobody-chose-this permissions appear. An ACE you write directly on an object is an **explicit ACE**; one copied down from a parent is an **inherited ACE**. When you audit a folder, the inherited ones are the ones nobody looked at when the folder was made.

### How Windows decides

A DACL can hold both allow and deny entries for the same person. Windows settles conflicts by order. Microsoft's guidance on the preferred order of ACEs is:

1. Explicit ACEs before inherited ACEs.
2. Within the explicit ACEs, deny before allow.
3. Inherited ACEs in order: those from the parent first, then the grandparent, and so on.
4. Within each level of inherited ACEs, deny before allow.

This order is a convention that tools follow, not something Windows checks when it decides access: it reads the entries in whatever order they're stored. `icacls` writes them in the preferred order for you. A program that writes ACEs out of order can leave a deny below an allow that has already granted the access.

Windows walks the list from the top, skipping entries whose SID isn't in your token. It stops at the first of two things: a deny entry that refuses any one of the rights requested (access denied), or allow entries that have together granted every right requested (access granted). If it reaches the end with a requested right still not granted, access is denied. So a right nobody granted is refused, even with no deny entry at all. Two practical rules follow:

- An explicit deny beats an explicit allow on the same object.
- An explicit allow on an object beats an inherited deny from above it, because explicit entries come first.

The picture walks the same check one decision at a time, with Sam from Try it Part 4 as the person asking to write.

![How Windows checks a request against a permission list. It reads the access control entries from the top. An entry whose SID isn't in the requester's token is skipped. A deny entry that denies any one of the requested rights ends the check: access denied. An allow entry adds its rights; when the allow entries read so far cover every requested right, the check ends: access granted. If the end of the list is reached with a requested right still not granted, access is denied. Tools store explicit entries before inherited ones and deny before allow at each level, so the order decides the result.](assets/07-03-ace-evaluation.svg)

Compare this with Linux. Linux picks exactly one of three permission sets (owner, group or other) and uses only that one. Windows looks at every entry that matches any SID in your token, including every group you're in, so access can come from a group you forgot you belonged to.

### Worked example: auditing and locking down the results folder

Northstar's test machine has a folder, `C:\NorthstarLab\Reports`, with a `Q3` subfolder holding `results.txt`. The goal: only the account `nslab-user` (plus administrators and the system) should be able to read Q3's results, and nobody but administrators should change them.

To follow along on your own PC or VM, make the folder and the test file first, in an Administrator PowerShell window. Both commands print nothing. They create `C:\NorthstarLab`, which the cleanup at the end of this lesson's second section removes.

**Windows PowerShell**

```powershell
# Create C:\NorthstarLab\Reports\Q3 and any missing parents (-Force); Out-Null hides the output
New-Item -ItemType Directory -Force -Path C:\NorthstarLab\Reports\Q3 | Out-Null
# Write a one-line test file, results.txt, inside Q3
Set-Content -Path C:\NorthstarLab\Reports\Q3\results.txt -Value 'Q3 test figures'
```

**Step 1: read the folder's DACL.** This step only reads, so it's safe anywhere.

**Windows PowerShell**

```powershell
# Show the Reports folder's DACL: one line per ACE (who, inheritance flags, rights)
icacls C:\NorthstarLab\Reports
```

```text
C:\NorthstarLab\Reports BUILTIN\Administrators:(I)(OI)(CI)(F)
                        NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
                        BUILTIN\Users:(I)(OI)(CI)(RX)
                        NT AUTHORITY\Authenticated Users:(I)(M)
                        NT AUTHORITY\Authenticated Users:(I)(OI)(CI)(IO)(M)
Successfully processed 1 files; Failed processing 0 files
```

Line by line:

- Every entry is `(I)`: all five were inherited. Nobody set any of them on this folder.
- Administrators and SYSTEM have full access, passed on to files `(OI)` and subfolders `(CI)`.
- `BUILTIN\Users`, every local user account, can read and run everything.
- Authenticated Users (anyone who has signed in) has Modify on this folder, and a second, inherit-only `(IO)` ACE gives them Modify on everything created inside it.

Those last two lines are the finding. `C:\NorthstarLab` was created directly under `C:\` with no permissions of its own, so these entries were inherited from the C: drive's own DACL. On this machine, any folder created directly under `C:\` would start the same way.

You can see where they come from by reading the DACL of the drive's root. This only reads:

**Windows PowerShell**

```powershell
# Show the DACL on the root of drive C:
icacls C:\
```

```text
C:\ S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176:(S,RD,X,RA)
    BUILTIN\Administrators:(OI)(CI)(F)
    NT AUTHORITY\SYSTEM:(OI)(CI)(F)
    BUILTIN\Users:(OI)(CI)(RX)
    NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)
    NT AUTHORITY\Authenticated Users:(AD)
    Mandatory Label\High Mandatory Level:(OI)(NP)(IO)(NW)

Successfully processed 1 files; Failed processing 0 files
```

Find the Authenticated Users lines. One carries `(OI)(CI)(IO)(M)`. Because of `(IO)`, it does nothing to `C:\` itself. But a new folder directly under `C:\` gets it twice: once as `(I)(M)`, which applies to the folder, and once as `(I)(OI)(CI)(IO)(M)`, which passes it on to whatever is created inside. That's how one ACE on the root became the two Authenticated Users lines on Reports. The other line shows `(AD)`. On the root itself, that right lets signed-in users create new folders, but not change the files already there. The long `S-1-15-3-...` SID is a capability SID, which Windows uses for sandboxed apps, and the `Mandatory Label` line is an integrity label; you can leave both aside here.

**Step 2: see the same list as PowerShell objects.**

**Windows PowerShell**

```powershell
# Read the folder's ACL with Get-Acl and show each ACE's identity, rights, allow or deny, and inheritance details
(Get-Acl C:\NorthstarLab\Reports).Access | Select-Object IdentityReference, FileSystemRights, AccessControlType, IsInherited, InheritanceFlags, PropagationFlags
```

```text
IdentityReference                           FileSystemRights AccessControlType IsInherited                InheritanceFlags PropagationFlags
-----------------                           ---------------- ----------------- -----------                ---------------- ----------------
BUILTIN\Administrators                           FullControl             Allow        True ContainerInherit, ObjectInherit             None
NT AUTHORITY\SYSTEM                              FullControl             Allow        True ContainerInherit, ObjectInherit             None
BUILTIN\Users                    ReadAndExecute, Synchronize             Allow        True ContainerInherit, ObjectInherit             None
NT AUTHORITY\Authenticated Users         Modify, Synchronize             Allow        True                            None             None
NT AUTHORITY\Authenticated Users                  -536805376             Allow        True ContainerInherit, ObjectInherit      InheritOnly
```

The brackets make `Get-Acl` run first; `.Access` then takes the list of ACEs from the object it returns, one object per ACE, and `Select-Object` keeps the six properties named. It's the same five ACEs, spelled out. `IsInherited: True` is the `(I)` flag; `ContainerInherit, ObjectInherit` is `(CI)(OI)`; `InheritOnly` is `(IO)`. The odd number `-536805376` is the raw rights value, printed as a signed number: the top bit is treated as a minus sign, so any value that includes generic read, the top bit, prints as negative. As an unsigned 32-bit value it's `0xE0010000`. Microsoft's access mask documentation defines those bits as generic read (`0x80000000`), generic write (`0x40000000`), generic execute (`0x20000000`) and delete (`0x00010000`). Together they add up to what `icacls` summarized as `M`.

Why a number here and names everywhere else? The top four bits are generic rights: placeholders that mean read, write, execute or all, without listing the exact rights. Each kind of object maps them to its own specific rights. Microsoft's example is a file, where generic read becomes read the data, read the attributes and extended attributes, read the permissions, and `Synchronize`. That's also where `Synchronize` on the Users and Authenticated Users lines comes from; `icacls` doesn't show it. This inherit-only ACE is a template for children, so it keeps the generic form, and .NET has no name for that combination. The copy a child gets carries the mapped file rights, which is why the line above it reads `Modify, Synchronize`. You'll meet other numbers too, such as `268435456`, which is `0x10000000`, generic all (`GA` in `icacls`). When a tool shows you a number instead of a name, decode it rather than skipping the line.

**Step 3: change the Q3 folder.** The next commands change permissions on your machine.

> **Before you run commands that change your machine:** open PowerShell as an administrator and use your own PC or a Windows VM, never a work or school machine without permission. Microsoft's free 90-day Windows 11 Enterprise evaluation in a VM is the safer choice. Create a restore point first.

**Windows PowerShell**

```powershell
# Create a restore point (needs an Administrator window)
Checkpoint-Computer -Description "Before Northstar lab" -RestorePointType MODIFY_SETTINGS
# Show the newest restore point; its date should be today's
Get-ComputerRestorePoint | Select-Object -Last 1
```

Windows makes at most one restore point per 24 hours. A second `Checkpoint-Computer` call in that time creates none and only prints a message saying so, which is why you check the date. If it fails with "the service cannot be started because it is disabled", System Protection is off on that drive. In a VM, take a snapshot with the VM powered off instead.

This step uses the `C:\NorthstarLab\Reports\Q3` folder and test file from the setup above and the test account `nslab-user` from [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2). If you removed `nslab-user` at the end of that lesson, create it again with that lesson's `Read-Host` and `New-LocalUser` commands first. The cleanup commands are at the end of this lesson's second section.

First, break inheritance. `/inheritance:d` stops the folder from inheriting from its parent and turns the inherited ACEs into explicit copies, so you can edit them. (Microsoft's `icacls` page spells this switch `/inheritancelevel`; the command accepts `/inheritance`, as the runs in this lesson show.) Then remove the Users group and grant `nslab-user` read access that flows down to files and subfolders. Each `icacls` change names the folder, then a switch. `/remove:g` deletes every allow ("granted") entry for the account you name; `/remove:d` would delete its deny entries. `/grant "account:rights"` adds an allow entry, with any inheritance flags written before the rights code. Two related switches do more than they look: `/inheritance:r` turns inheritance off and throws the inherited entries away instead of copying them, which can leave a folder with no entries at all, so nobody gets access until the owner adds some. `/grant:r` replaces the account's existing explicit allow entries instead of adding to them. Use `/inheritance:d` while you're learning, so nothing disappears before you've read it:

**Windows PowerShell**

```powershell
# Turn off inheritance on Q3 (:d keeps copies of the inherited ACEs as explicit ones)
icacls C:\NorthstarLab\Reports\Q3 /inheritance:d
# Remove the allow (:g = granted) ACEs for BUILTIN\Users
icacls C:\NorthstarLab\Reports\Q3 /remove:g "BUILTIN\Users"
# Allow nslab-user Read (R), inherited by files (OI) and subfolders (CI)
icacls C:\NorthstarLab\Reports\Q3 /grant "nslab-user:(OI)(CI)R"
# Show Q3's DACL after the three changes
icacls C:\NorthstarLab\Reports\Q3
```

Each change prints two lines: `processed file:` followed by the folder's path, then `Successfully processed 1 files; Failed processing 0 files`. The last line is a count: `icacls` handled one object (it calls folders files too) and none failed. A nonzero failed count means a change didn't happen, so read the error above it. The final listing:

```text
C:\NorthstarLab\Reports\Q3 NSLAB-PC\nslab-user:(OI)(CI)(R)
                           BUILTIN\Administrators:(OI)(CI)(F)
                           NT AUTHORITY\SYSTEM:(OI)(CI)(F)
                           NT AUTHORITY\Authenticated Users:(M)
                           NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)
Successfully processed 1 files; Failed processing 0 files
```

The `(I)` flags are gone: every entry is now explicit. Users is gone, and `nslab-user` has read access. But look at the last two lines. Breaking inheritance *copied* the Authenticated Users entries; it didn't remove them. Every signed-in user can still modify Q3. A lockdown that stops here would fail its own goal. The fix is one more command, `icacls C:\NorthstarLab\Reports\Q3 /remove:g "NT AUTHORITY\Authenticated Users"`. You run it later, in Try it Part 9, and check the result there.

**Step 4: check the file inside.**

**Windows PowerShell**

```powershell
# Show the file's DACL (entries marked (I) were inherited from Q3)
icacls C:\NorthstarLab\Reports\Q3\results.txt
```

```text
C:\NorthstarLab\Reports\Q3\results.txt NSLAB-PC\nslab-user:(I)(R)
                                       BUILTIN\Administrators:(I)(F)
                                       NT AUTHORITY\SYSTEM:(I)(F)
                                       NT AUTHORITY\Authenticated Users:(I)(M)
Successfully processed 1 files; Failed processing 0 files
```

The file updated automatically: it now inherits from Q3, so it gained `nslab-user:(I)(R)` and lost Users. Inheritance worked as designed. But read the last line: the file still inherits Authenticated Users Modify from Q3, so every signed-in user, `nslab-user` included, can still change `results.txt`. Step 5's deny won't change that, because it covers only the folder. Only removing the Authenticated Users entries from Q3, the extra command after Step 3, closes the gap.

**Step 5: add an explicit deny.** Suppose `nslab-user` must never write here, whatever group memberships it gains later:

**Windows PowerShell**

```powershell
# Add a deny ACE: nslab-user may not write (W)
icacls C:\NorthstarLab\Reports\Q3 /deny "nslab-user:(W)"
# Show the DACL with the deny entry
icacls C:\NorthstarLab\Reports\Q3
```

```text
C:\NorthstarLab\Reports\Q3 NSLAB-PC\nslab-user:(DENY)(W)
                           NSLAB-PC\nslab-user:(OI)(CI)(R)
                           BUILTIN\Administrators:(OI)(CI)(F)
                           NT AUTHORITY\SYSTEM:(OI)(CI)(F)
                           NT AUTHORITY\Authenticated Users:(M)
                           NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)
Successfully processed 1 files; Failed processing 0 files
```

`icacls` put the deny first, in the preferred order, even though you added it last. Notice what this deny covers: it has no `(OI)(CI)` flags, so it applies to the Q3 folder itself (creating files in it), not to `results.txt`. And because `nslab-user` is an authenticated user, the Authenticated Users Modify entry would otherwise let it write. The deny wins for the folder because it comes first. That's why explicit denies are sometimes used: they hold even when a broad group grant says yes. They're also why permissions get confusing, so use them rarely and write down why.

### Check your understanding

1. A file's `icacls` line reads `BUILTIN\Users:(I)(RX)`. Where did this entry come from, and what can members of Users do to the file?
2. A colleague is afraid `/inheritance:d` will lock users out of the folder. Explain, using the Q3 output, whether it removes any access.
3. A folder has an inherited deny and an explicit allow for Contractors, both for Modify. Explain to a colleague which one wins and why.

## Share permissions and UAC

### The problem

NTFS permissions aren't the only gate. When someone opens Q3 over the network, the share has its own rules, and the person's effective access is a combination of both. And on the machine itself, an administrator's account is so powerful that Windows deliberately runs most of its programs *without* administrator rights. Both mechanisms trip up beginners in the same way: the permission you're looking at isn't the only one that applies.

### Share permissions on Windows

You met shares and share permissions in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5). On Windows, `New-SmbShare` creates a share and `Get-SmbShareAccess` lists its permissions. Share permissions are coarse: Full, Change or Read, granted to users and groups.

When a file is reached through a share, both sets of rules apply. Microsoft's file-server documentation and Dell's guide to Windows file and folder permissions both state the rule plainly: the more restrictive permission applies. The result is the user's **effective access**: what they can actually do, after every layer has had its say. If the share grants Read and NTFS grants Modify, a remote user gets Read. If the share grants Full and NTFS grants Read, they still get only Read. Sitting at the machine itself, only NTFS applies.

A common pattern follows from this. Administrators often set a share to "Everyone: Read" or even "Everyone: Full" and rely on NTFS for the real restrictions. That works only if the NTFS permissions underneath are right. On the Q3 folder above, before the lockdown, "Everyone: Read" on the share plus "Authenticated Users: Modify" in NTFS would have given every signed-in network user read access to the results. Nothing on the share would have looked wrong.

Windows also creates hidden **administrative shares** by default. Microsoft describes them as special shares that administrators, programs and services use to manage the computer: `C$` (and one per drive, such as `D$`) for the root of each drive, `ADMIN$` for remote administration, and `IPC$` for the named pipes programs use to talk to each other. The `$` hides them from casual browsing, not from anyone who knows to ask. Attackers who steal an administrator's password use exactly these shares to copy files to other machines, which is why administrator passwords must never be shared between machines. One default helps. When a local administrator account (one that exists only on that machine) connects over the network, UAC gives it a filtered, standard token, so it can't administer the machine remotely, through `C$` or otherwise. Domain administrator accounts aren't filtered. A registry value, `LocalAccountTokenFilterPolicy`, set to 1 turns the filtering off, so defenders treat finding it set as worth a question.

### User Account Control

Being an administrator on Windows doesn't mean every program you run gets administrator rights. **User Account Control (UAC)** keeps them apart. Microsoft's description of how UAC works: when an administrator signs in, Windows creates two access tokens. One is a standard user token, the same as the administrator token but with the administrative privileges and SIDs removed. The other is the full administrator token. Windows starts the desktop with the standard token, and every program inherits it. This is the **split token**.

The full token is used only after approval. When a program needs administrator rights, Windows shows an **elevation prompt**: a consent prompt (Yes or No) for an administrator, or a request for an administrator's password for a standard user. Microsoft calls running administrators this way **Admin Approval Mode**. The approved program then runs at a High integrity level, while ordinary programs run lower, and lower-integrity processes can't modify higher-integrity ones. (Integrity levels as part of the token were covered in [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2).)

UAC's behavior is controlled by policy settings. Windows keeps them in the registry, its central database of settings, which [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4) covers. They sit under the key (a folder-like container) `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, where `HKLM` stands for HKEY_LOCAL_MACHINE, the settings that apply to the whole machine:

| Value | What it controls | Default |
| --- | --- | --- |
| `EnableLUA` | Whether UAC and Admin Approval Mode are on at all (1 on, 0 off) | 1 |
| `ConsentPromptBehaviorAdmin` | How administrators are prompted: 0 elevate without prompting, 1 credentials on the secure desktop, 2 consent on the secure desktop, 3 credentials, 4 consent, 5 consent for non-Windows programs | 5 |
| `ConsentPromptBehaviorUser` | How standard users are prompted (3 means ask for an administrator's credentials) | 3 |
| `PromptOnSecureDesktop` | Whether the prompt appears on the secure desktop, which other programs can't draw on or click (1 yes, 0 no) | 1 |

Microsoft's UAC settings page gives the defaults by their Group Policy names (Group Policy is how organizations push settings to many PCs at once; Module 11 covers it) and warns that "elevate without prompting" should be used "only in the most constrained environments."

One more fact sets expectations. Microsoft's security servicing criteria list UAC under *defense-in-depth features*, not as a security boundary. Microsoft doesn't promise to fix ways around it as security bugs. UAC is there to stop unwanted system-wide changes from happening without consent. It isn't a wall that malware already running as an administrator can't get past. Treat an administrator account as fully trusted, and give people standard accounts for daily work.

Newer Windows 11 versions also offer **Administrator protection**. Instead of keeping a full administrator token ready in every session, Windows creates an isolated admin token, from a hidden system-generated account, only when you approve an elevation. Microsoft documents it as off by default, but its Windows 11 security baselines turn it on from the October 2026 security update. On a machine with it on, the elevation prompt and the tokens look different from the split-token model above.

### Worked example: a share and the test machine's UAC settings

**Step 1: create a share and read its permissions.** This changes the machine; the same warning as before applies.

**Windows PowerShell**

```powershell
# Share the Reports folder on the network as NSLabReports, with read access for Everyone
New-SmbShare -Name NSLabReports -Path C:\NorthstarLab\Reports -ReadAccess Everyone
# Show the share's own permission list (separate from the NTFS DACL)
Get-SmbShareAccess -Name NSLabReports
```

```text
Name        : NSLabReports
Path        : C:\NorthstarLab\Reports
Description :

Name         AccountName AccessControlType AccessRight
----         ----------- ----------------- -----------
NSLabReports Everyone                Allow        Read
```

`-Name` sets the share's name, `-Path` the folder it offers, and `-ReadAccess Everyone` grants the Everyone group Read at the share level; `-ChangeAccess` and `-FullAccess` grant the other two levels. `Get-SmbShareAccess` lists one line per share permission: who it's for (`AccountName`), allow or deny, and the level. Everyone may read through the share. Combined with NTFS, a remote `nslab-user` can read Q3 (share Read, NTFS Read), and a remote member of Authenticated Users who isn't `nslab-user` gets Read on the Reports folder (share Read, NTFS Modify, most restrictive wins). Nobody can write through this share, whatever NTFS says.

**Step 2: list every share on the machine.** This only reads.

**Windows PowerShell**

```powershell
# List every share on this PC with its path and description
Get-SmbShare | Select-Object Name, Path, Description
```

```text
Name         Path                    Description
----         ----                    -----------
ADMIN$       C:\WINDOWS              Remote Admin
C$           C:\                     Default share
D$           D:\                     Default share
IPC$                                 Remote IPC
NSLabReports C:\NorthstarLab\Reports
```

Four administrative shares plus the new one. On a real audit, any share that isn't administrative and isn't documented is a finding.

**Step 3: read the UAC settings.** This only reads.

**Windows PowerShell**

```powershell
# Read the four UAC settings from the Policies\System registry key
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System | Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop
```

```text
EnableLUA                  : 1
ConsentPromptBehaviorAdmin : 0
ConsentPromptBehaviorUser  : 3
PromptOnSecureDesktop      : 0
```

PowerShell shows the registry as drives, so `HKLM:` works like `C:`, and `Get-ItemProperty` reads the values stored in one key. `Select-Object` keeps the four you named. Reading works in a normal window.

UAC is on (`EnableLUA` 1), and standard users are asked for credentials (3, the default). But `ConsentPromptBehaviorAdmin` is 0: on this machine, administrators are elevated *without any prompt*. And `PromptOnSecureDesktop` is 0, so prompts, when there are any, appear on the normal desktop. Both are weaker than the defaults (5 and 1). Any program the administrator runs can raise itself to full administrator rights silently. That's a real finding on a real machine. Someone changed these settings, possibly years ago, probably to avoid annoying prompts.

**Step 4: confirm the integrity level of this session.**

**Windows PowerShell**

```powershell
# Show only your token's integrity label line (/c: matches the whole phrase, /i ignores case)
whoami /groups | findstr /i /c:"Mandatory Label"
```

```text
Mandatory Label\High Mandatory Level                          Label            S-1-16-12288
```

`/c:` makes `findstr` search for the whole phrase. Without it, a space separates two search words, and every group line that contains "Mandatory group" matches too. This PowerShell window was started with Run as administrator, so it holds the full token at High integrity. A window started normally should show a lower level, Medium Mandatory Level; you'll check that yourself in Try it.

**Cleanup.** Remove everything this lesson created:

**Windows PowerShell**

```powershell
# Remove the lab share without asking (-Force)
Remove-SmbShare -Name NSLabReports -Force
# Delete the lab folder and all its contents without asking
Remove-Item C:\NorthstarLab -Recurse -Force
```

Then check with `Get-SmbShare` and `Test-Path C:\NorthstarLab` (it should print `False`). If you created `nslab-user`, remove it as shown in [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2). Change UAC settings only if you mean to: setting `ConsentPromptBehaviorAdmin` back to 5 and `PromptOnSecureDesktop` to 1 restores the defaults.

### Check your understanding

4. A share grants Everyone: Full and the folder's NTFS DACL grants Researchers: Read. Explain to a colleague what a researcher can do over the network and at the server itself.
5. A colleague set `ConsentPromptBehaviorAdmin` to 0 to stop the prompts. Explain what administrators now see when a program asks for admin rights, and the risk.
6. A colleague treats UAC as a wall that keeps malware away from admin rights. Explain how Microsoft sees UAC and what that means for daily accounts.

## Common mistakes

**Assuming a new folder starts empty.** It doesn't. It inherits everything from its parent, as the `C:\NorthstarLab` folder showed with Authenticated Users: Modify. Always read the DACL of a sensitive folder, and look at the `(I)` entries first.

**Thinking `/inheritance:d` removes access.** It copies the inherited entries as explicit ones. Access is unchanged until you remove the entries you don't want. Always re-run `icacls` after a change and read the result.

**Reading only one layer.** Locking down a share while NTFS says Authenticated Users: Modify, or the reverse, leaves a gap. Effective access over the network is the most restrictive of the two, so check both.

**Using deny entries to fix everything.** Denies work, but they make a DACL hard to reason about, and a deny on a broad group can lock out administrators and services. Prefer removing the allow. Use a deny only when a broad grant must have an exception, and document it.

**Treating UAC as protection against malware running as an administrator.** Microsoft doesn't consider UAC a security boundary. Daily work belongs in a standard account; the administrator account is for administration.

## Try it

This exercise takes about 80 minutes. Parts 1 to 8 only read, so run them in a normal PowerShell window on your own Windows 11 PC or VM, or answer them on paper. Part 9 is optional and needs an Administrator window on your own PC or a Windows VM. If you don't have Windows at all, use this lesson's captured output as your data and answer from that. Write your answers down; they're under Check your answers.

**Part 1: Read a folder you own**

Purpose: practice reading `icacls` lines and sorting inherited entries from explicit ones.

Do: run the command below. `$env:USERPROFILE` is PowerShell's way to read the USERPROFILE environment variable, which holds the path to your profile folder, such as `C:\Users\yourname`.

**Windows PowerShell**

```powershell
# Show the DACL on your own Documents folder
icacls $env:USERPROFILE\Documents
```

Expected: one line per ACE, then `Successfully processed 1 files; Failed processing 0 files`. Most or all entries should carry `(I)`. Write down each entry, whether it's inherited or explicit, and its rights code. The output shows your own user and computer name, so don't paste it anywhere public.

If it differs: if `icacls` says it can't find the file, your Documents folder has probably been moved, for example into OneDrive. Run `icacls ([Environment]::GetFolderPath('MyDocuments'))` instead; the part in brackets asks Windows where Documents really is. On a work PC you may see extra groups from your organization; sort them the same way.

**Part 2: Trace inheritance to the root**

Purpose: see where a new folder's permissions come from, and explain why it starts with entries nobody chose.

Do: run `icacls C:\` in a normal window and find every Authenticated Users entry.

Expected: compare your lines with the `icacls C:\` listing in the first worked example. Say which entry passes Modify down to new folders, and which two lines a new folder directly under `C:\` would get from it.

If it differs: a work PC may have a root DACL its organization changed. Write down what you see instead, and work out what a new folder under `C:\` would inherit from it.

**Part 3: Decode a rights number**

Purpose: practice turning a raw rights value from `Get-Acl` into names.

Do: read the root's DACL as objects. This prints only built-in group names.

**Windows PowerShell**

```powershell
# Show each ACE on C:\ with identity, rights, inherited or not, and propagation flags
(Get-Acl C:\).Access | Select-Object IdentityReference, FileSystemRights, IsInherited, PropagationFlags
```

```text
IdentityReference                                                                                   FileSystemRights                                   IsInherited PropagationFlags
-----------------                                                                                   ----------------                                   ----------- ----------------
NT AUTHORITY\Authenticated Users                                                                    AppendData                                               False             None
NT AUTHORITY\Authenticated Users                                                                    -536805376                                               False      InheritOnly
NT AUTHORITY\SYSTEM                                                                                 FullControl                                              False             None
BUILTIN\Administrators                                                                              FullControl                                              False             None
BUILTIN\Users                                                                                       ReadAndExecute, Synchronize                              False             None
S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176 ReadData, ExecuteFile, ReadAttributes, Synchronize       False             None
```

(Captured in a normal window on the course's test machine, November 12, 2026; your column widths may differ.)

Then turn numbers into hexadecimal. The `-f` operator puts the number on its right into the `{0}` slot on its left, and `X8` means "as 8 hexadecimal digits".

**Windows PowerShell**

```powershell
# Format the number 268435456 as 8 hex digits
'{0:X8}' -f 268435456
# Format -536805376 as 8 hex digits
'{0:X8}' -f -536805376
```

```text
10000000
E0010000
```

Expected: two 8-digit hexadecimal values. Decode each with the bits from the worked example: generic read `0x80000000`, generic write `0x40000000`, generic execute `0x20000000`, generic all `0x10000000` and delete `0x00010000`. If your `Get-Acl` output shows any other number, convert it the same way.

If it differs: if your root shows no numbers at all, decode the two values above and stop there.

**Part 4: Predict allow versus deny**

Purpose: practice the evaluation rules on paper.

Do: a file `Plan.txt` has these three ACEs, top to bottom. Sam is a member of Contractors and of Users.

1. Explicit deny, Contractors: Write.
2. Explicit allow, Sam: Modify.
3. Inherited allow, Users: Read and execute.

Answer: (a) Sam opens the file to read it. Granted or refused, and which entry decides? (b) Sam opens it to write. (c) Sam leaves Contractors and tries to write again. (d) A badly written program stores the same entries in the order 2, 1, 3. Does the answer to (b) change?

Expected: for each case, the entry where Windows stops and the result.

If it differs: re-read How Windows decides and walk the list one entry at a time, asking at each entry "does this SID match, and does it deny any right asked for or complete the rights asked for?"

**Part 5: Work out effective access through a share**

Purpose: practice combining share and NTFS permissions.

Do: a share named Projects grants Everyone: Change. The folder's NTFS DACL grants Researchers: Read and Editors: Modify. Ali is only in Researchers; Bea is only in Editors. What can (a) Ali do over the network, (b) Bea do over the network, (c) Bea do sitting at the server? (d) The share is changed to Everyone: Read. What can Bea do over the network now?

Expected: one effective access for each case, with the layer that limited it.

If it differs: apply the rule from the lesson: over the network, the more restrictive of the two layers; at the machine, NTFS only.

**Part 6: List the shares**

Purpose: find the administrative shares on a real machine.

Do:

**Windows PowerShell**

```powershell
# List the shares on this PC with path and description
Get-SmbShare | Select-Object Name, Path, Description
```

Expected: `ADMIN$`, `C$` and `IPC$` with the descriptions Remote Admin, Default share and Remote IPC, as in Step 2 of the second worked example. You get one drive share per fixed drive, so `D$` appears only if you have a D: drive. `NSLabReports` appears only if you haven't run the cleanup yet.

If it differs: if you get an access-denied error, run the same command in an Administrator window, or answer from the captured output in the lesson. If `C$` or `ADMIN$` is missing on a work PC, your organization may have turned the automatic administrative shares off; write that down.

**Part 7: Read your UAC settings**

Purpose: compare your machine's UAC policy with the defaults.

Do: run the `Get-ItemProperty` command from Step 3 of the second worked example in a normal window.

Expected: four values. A clean Windows 11 Pro test VM (November 9, 2026) showed `EnableLUA` 1, `ConsentPromptBehaviorAdmin` 5, `ConsentPromptBehaviorUser` 3 and `PromptOnSecureDesktop` 1, all four defaults. For each of your values, say whether it matches the default and what it means, using the table in the lesson.

If it differs: a blank value means that value isn't set in that key. On a work PC, your organization's policy may set different values; write down which ones differ and whether each is weaker or stronger than the default.

**Part 8: Compare integrity levels**

Purpose: see the split token with your own eyes.

Do: open one normal PowerShell window and one with Run as administrator, and run `whoami /groups | findstr /i /c:"Mandatory Label"` in each.

Expected: on the clean Windows 11 Pro test VM (November 9, 2026), the normal window showed `Medium Mandatory Level` (S-1-16-8192) and the administrator window showed `High Mandatory Level` (S-1-16-12288).

If it differs: if you sign in with a standard account, Run as administrator asks for an administrator's password; if you don't have one, use the lesson's output. If both windows show High, check your Part 7 values and whether you're signed in with the built-in Administrator account.

**Part 9: Finish the lockdown (optional)**

Purpose: practice removing an inherited grant after breaking inheritance, and confirm that the file inside follows the folder.

Do: this part changes your machine and needs an Administrator window on your own PC or a Windows VM. Without one, answer from the output below. Run the setup and Steps 1 to 5 of that worked example first, but not the cleanup, then run:

For an Administrator window on your own PC or a Windows VM only:

**Windows PowerShell**
```
# Remove the entries that grant access to Authenticated Users from Q3
icacls C:\NorthstarLab\Reports\Q3 /remove:g "NT AUTHORITY\Authenticated Users"
# Show Q3's list
icacls C:\NorthstarLab\Reports\Q3
# Show the file's list
icacls C:\NorthstarLab\Reports\Q3\results.txt
```

On a clean Windows 11 Pro 26H2 test VM (November 12, 2026), in an Administrator window, the last two commands printed this (the first command's two lines are left out):

```text keep-open
C:\NorthstarLab\Reports\Q3 NSLAB-PC\nslab-user:(DENY)(W)
                           NSLAB-PC\nslab-user:(OI)(CI)(R)
                           BUILTIN\Administrators:(OI)(CI)(F)
                           NT AUTHORITY\SYSTEM:(OI)(CI)(F)

Successfully processed 1 files; Failed processing 0 files
C:\NorthstarLab\Reports\Q3\results.txt NSLAB-PC\nslab-user:(I)(R)
                                       BUILTIN\Administrators:(I)(F)
                                       NT AUTHORITY\SYSTEM:(I)(F)

Successfully processed 1 files; Failed processing 0 files
```

Expected: each command ends with `Successfully processed 1 files; Failed processing 0 files`. On the clean test VM, Q3 was left with four entries: the deny and the read entry for `nslab-user`, Administrators and SYSTEM. Say which entries `results.txt` now has and why. Then run the cleanup from the end of the second section.

If it differs: "Access is denied" means the window isn't running as administrator. If Authenticated Users is still listed on Q3, check that you typed the name exactly as `icacls` prints it, inside quotes.

## Summary

- Every NTFS object has a security descriptor with an owner and a DACL, a list of allow and deny ACEs, one per user or group.
- `icacls` shows each ACE as `who:(flags)(rights)`; `(I)` marks inherited entries and `(OI)(CI)(IO)(NP)` control how entries flow to children.
- Inheritance gives new files and folders their parent's entries, which is how folders end up with permissions nobody chose.
- Windows reads ACEs in list order, and tools store explicit entries before inherited ones and deny before allow at each level, so an explicit deny beats an explicit allow, and an explicit allow beats an inherited deny.
- Over a share, effective access is the most restrictive of the share permissions and the NTFS permissions.
- Windows creates hidden administrative shares (`C$`, `ADMIN$`, `IPC$`) by default; hidden doesn't mean protected.
- UAC gives administrators a split token and asks before using the full one; its settings live in the registry, and Microsoft treats it as defense in depth, not a security boundary.

### Key terms

- **Security descriptor:** The record attached to a Windows object that holds its owner and its access control lists.
- **Discretionary access control list (DACL):** The list of access control entries that decides who may do what to an object.
- **Access control entry (ACE):** One rule in an access control list: a SID, allow or deny, and a set of rights.
- **ACL inheritance:** The process by which a folder passes its inheritable entries down to the files and subfolders created inside it.
- **Explicit ACE:** An entry written directly on an object.
- **Inherited ACE:** An entry copied down from a parent folder, shown by `icacls` with `(I)`.
- **Effective access:** What a user can actually do to an object after every layer of permissions has been applied.
- **Administrative shares:** Hidden shares Windows creates by default for management, such as `C$`, `ADMIN$` and `IPC$`.
- **User Account Control (UAC):** The Windows feature that runs administrators' programs with standard rights until an elevation is approved.
- **Split token:** The pair of access tokens UAC creates for an administrator: a standard token for normal use and a full token used only after approval.
- **Elevation prompt:** The UAC dialog that asks for consent or an administrator's credentials before a program gets full administrator rights.
- **Admin Approval Mode:** Microsoft's name for running administrators with a split token and an elevation prompt.

## Check your answers

1. **It was inherited from the parent folder**, shown by `(I)`. Members of Users can read the file and run it if it's a program (`RX`), but not change or delete it.
2. **No.** `/inheritance:d` copies the inherited entries onto the folder as explicit ones. In the Q3 output, every entry from before was still there without `(I)`, including Authenticated Users: Modify. Users was gone only because the next command removed it. Access changes only when you remove entries afterward.
3. **The explicit allow wins.** Explicit entries are evaluated before inherited ones, so the explicit allow for Modify is reached first and grants the access before the inherited deny is considered.
4. **Over the network, read only**, because effective access is the most restrictive of share (Full) and NTFS (Read). **At the server, also read only**, because only NTFS applies there and it grants Read.
5. **Nothing.** With value 0, Windows elevates administrators without prompting. Any program an administrator runs, including malware, can take full administrator rights silently, so the last chance for a human to notice and say no is gone.
6. **Microsoft treats UAC as defense in depth, not as a security boundary.** It is designed to prevent unwanted changes without consent, not to stop determined code already running as an administrator, and Microsoft makes no commitment to fix bypasses as security bugs. So people should do daily work in standard accounts and use administrator accounts only for administration.

**Try it answers.**

1. Entries on Documents are usually all inherited `(I)` from your user profile folder. Typically SYSTEM, Administrators and your own account have full access `(F)`. Your exact list may differ; the answer is right if you correctly sorted inherited from explicit entries.
2. The entry to look for is Authenticated Users with `(OI)(CI)(IO)(M)`. It doesn't apply to `C:\` itself, but a new folder directly under `C:\` gets it twice, as `Authenticated Users:(I)(M)` for the folder and `Authenticated Users:(I)(OI)(CI)(IO)(M)` to pass down, which is exactly what `C:\NorthstarLab` got. So every signed-in user can modify the new folder and everything created inside it. If your root lacks that entry, a new folder won't get it.
3. `268435456` is `10000000`: generic all, the generic form of Full control (`GA` in `icacls`). `-536805376` is `E0010000`: generic read, write and execute plus delete, the generic form of Modify. To decode any other value, split the first hexadecimal digit into 8 (read), 4 (write), 2 (execute) and 1 (all): `A0000000`, for example, is read plus execute.
4. (a) **Granted by entry 2.** Entry 1 matches Sam through Contractors but denies only Write, which Sam didn't ask for, so Windows moves on, and entry 2's Modify covers reading. (b) **Refused at entry 1**, which denies a right Sam asked for. (c) **Granted by entry 2**, because entry 1 no longer matches. (d) **Yes.** Entry 2 now comes first and grants every right Sam asked for, so Windows stops before it reaches the deny. That's why tools keep denies above allows.
5. (a) **Read**: the share allows Change, but NTFS allows only Read. (b) **Read, write and delete**: Change and Modify both allow those, and neither lets her change permissions. (c) **Modify**: only NTFS applies at the server. (d) **Read**: now the share is the more restrictive layer.
6. The ones ending in `$` with descriptions like Remote Admin, Default share and Remote IPC: `ADMIN$`, `C$` (and one per extra drive) and `IPC$`. `NSLabReports`, if it's still there, is not administrative.
7. Defaults are `EnableLUA` 1, `ConsentPromptBehaviorAdmin` 5, `ConsentPromptBehaviorUser` 3 and `PromptOnSecureDesktop` 1. Any differences on your machine are worth writing down, as the test machine's 0 and 0 were. A clean Windows 11 Pro test VM showed all four defaults.
8. The administrator window shows `High Mandatory Level` (S-1-16-12288), as on the test machine. The normal window should show `Medium Mandatory Level` (S-1-16-8192), as a clean Windows 11 test VM did; if it shows High too, your account is elevating without a split token, which is worth investigating. If you're signed in as a standard user, running as administrator asks for an administrator's credentials instead.
9. Q3 keeps four explicit entries: `nslab-user` deny Write, `nslab-user` Read with `(OI)(CI)`, Administrators Full and SYSTEM Full. `results.txt` loses its inherited Authenticated Users Modify entry, because the file follows Q3, and keeps the inherited Read for `nslab-user` and Full for Administrators and SYSTEM. The deny doesn't appear on the file, because it has no `(OI)` flag. Now only administrators and SYSTEM can change the results, which was the goal.

## Sources and further reading

Sources and facts checked as of October 30, 2026, except where a line gives a later date. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.

- Microsoft Learn, [icacls](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls): rights codes, inheritance flags, `/inheritance`, `/grant`, `/deny` and `/remove`, accessed October 30, 2026.
- Microsoft Learn, [Order of ACEs in a DACL](https://learn.microsoft.com/en-us/windows/win32/secauthz/order-of-aces-in-a-dacl): explicit before inherited, deny before allow, accessed October 30, 2026.
- Microsoft Learn, [How DACLs Control Access to an Object](https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object): the three conditions that end the access check, accessed November 12, 2026.
- Microsoft Learn, [ACCESS_MASK](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-mask): generic and standard rights bits, accessed October 30, 2026.
- Microsoft Learn, [Generic Access Rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/generic-access-rights): how each object type maps generic rights to its own rights, with the file example, accessed November 12, 2026.
- Microsoft Learn, [Security Identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers): OWNER RIGHTS (S-1-3-4) removes the owner's implicit right to read and change the DACL, accessed November 12, 2026.
- Microsoft Learn (previous versions, Windows Server 2008 R2), [Share and NTFS Permissions on a File Server](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc754178%28v=ws.10%29): both share and NTFS permissions are considered and the more restrictive ones apply, accessed November 9, 2026.
- Microsoft Learn, [Configure directory-level and file-level permissions for Azure file shares](https://learn.microsoft.com/en-us/azure/storage/files/storage-files-identity-configure-file-level-permissions): a current Microsoft page stating that share-level and file-level permissions are both enforced and the most restrictive applies, accessed November 12, 2026.
- Dell Support, [Understanding file and folder permissions in Windows](https://www.dell.com/support/kbdoc/en-uk/000137238/understanding-file-and-folder-permissions-in-windows): share and NTFS permissions combine and the most restrictive applies, accessed October 30, 2026.
- Microsoft Learn, [Overview of administrative shares (remove administrative shares)](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/remove-administrative-shares): `C$`, `ADMIN$` and `IPC$`, accessed October 30, 2026.
- Microsoft Learn, [User Account Control and remote restrictions](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction): local administrator accounts get a filtered token over the network, domain accounts don't, and `LocalAccountTokenFilterPolicy`, accessed November 12, 2026.
- Microsoft Learn, [How User Account Control works](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works): split token, elevation prompts and integrity levels, accessed October 30, 2026.
- Microsoft Learn, [Administrator protection](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/): the isolated admin token from a hidden, system-generated account, off by default, enabled by the Windows security baselines from the October 2026 update (page updated October 13, 2026), accessed November 9, 2026.
- Microsoft Learn, [UAC settings and configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration): policy names, defaults and the warning about elevating without prompting, accessed October 30, 2026.
- Microsoft Security Response Center, [Microsoft Security Servicing Criteria for Windows](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria): UAC listed as a defense-in-depth feature, not a security boundary, accessed October 30, 2026.
- Further reading: Microsoft Learn, [Access control lists](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control-lists).

---

Previous: [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2)

[Module 7 overview](00_Module_overview.md)

Next: [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4)
