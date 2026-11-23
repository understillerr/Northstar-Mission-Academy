# Lesson 11.4: Service accounts and administrative tiers

Module 11: Enterprise directories · about 110 minutes · status: published · facts checked 2026-10-30

## Why this matters

Look at the table of contents of the 2024 joint guide *Detecting and mitigating Active Directory compromises* and two of the first five techniques are about accounts nobody logs on as: Kerberoasting, which goes after service accounts, and unconstrained delegation, which turns a server into a place where other people's credentials pile up. The guide's central advice is that securing privileged access should be the top priority for every organization, because almost every technique in it ends with an attacker reaching an account or machine that controls the domain.

Two habits create most of those openings. The first is service accounts set up once, years ago, as ordinary user accounts with a password that never changes and more rights than the service needs. The second is administrators signing in to ordinary machines with their most powerful accounts, leaving credentials behind wherever they go. This lesson fixes both: how to run services under accounts that manage their own passwords, what Kerberos delegation does and why one kind is dangerous, and how the administrative tier model keeps the keys to the domain off the machines most likely to be compromised.

## Before you start

This lesson builds on these:

- Service accounts and least privilege, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Domain Admins, groups and nested membership, from [Active Directory structure](11-01_active-directory.md) (Lesson 11.1).
- SPNs, TGTs, service tickets and the NT hash, from [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3). Delegation is a Kerberos feature, and service accounts are the holders of SPNs.
- Logon types from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5), which decide whether a logon leaves a reusable credential behind.
- Administrative separation and standing privilege, from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7). This lesson applies administrative separation to Active Directory; it doesn't redefine it.
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). You need only `python3`; nothing here needs root or an install. Run the blocks in order in the same terminal: the first one creates the lesson folder, `~/m11lab/service-accounts`, and later blocks work in it. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

## What you'll be able to do

- Explain why a service account running as an ordinary user is risky, and what a gMSA changes.
- Describe unconstrained, constrained and resource-based constrained delegation, and rank their risk.
- Protect privileged accounts from delegation with Protected Users or the sensitive flag.
- Assign accounts and machines to tiers and identify logons that break the tier model.
- Explain why privileged access workstations exist.

## Service accounts and delegation

### The problem

A SQL Server, a backup agent or an intranet site has to run as *someone*, so it can authenticate to the network and hold an SPN. The easy path is to create a user account, give it a password, tick "password never expires" so the service never breaks, and grant whatever rights stop the error messages. Years later the password is still the same, several people know it, and the account can reach far more than its service needs. Worse, some services need to reach other services *as the user* who called them, and the oldest way of allowing that hands the server far more power than anyone intended.

### Service accounts that manage their own passwords

You met the **service account** in [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3): an account used by a program rather than a person. In Active Directory, the safest kind is a **group managed service account (gMSA)**: an account whose password the domain generates and rotates automatically and which only approved servers can retrieve. Microsoft's documentation describes a gMSA password as randomly generated, 240 bytes long, and changed every 30 days by default, with no administrator ever needing to know it. gMSAs arrived with Windows Server 2012 and work across several servers (a farm or cluster); the older standalone managed service account works on one server only.

That design answers the problems above directly. A 240-byte random password can't be guessed or cracked. Nobody knows it, so it can't leak from a spreadsheet or a former employee. It changes on its own, so an old copy expires. What a gMSA doesn't fix is privilege: you still grant it only the rights its service needs. It also moves the risk to whoever may fetch the password. Every account or group named in the gMSA's PrincipalsAllowedToRetrieveManagedPassword setting can read the current password and sign in as the gMSA, and Microsoft notes that gMSA passwords aren't bound to one machine and can be stolen. So treat that list as carefully as membership of the gMSA's own groups. The domain controllers derive every gMSA password from a Key Distribution Services (KDS) root key, which must exist before the first gMSA is created; that key is as sensitive as the domain itself. Microsoft's guidance against Kerberoasting (October 2024) puts gMSAs, and the newer delegated managed service accounts in Windows Server 2025, first on its list of recommendations. A delegated managed service account (dMSA) is a Windows Server 2025 account type built to take over from an existing service account: a migration moves the old account's SPNs to the dMSA and then disables the old account. A dMSA's keys are derived from the machine account of the servers allowed to use it and are held by the domain controllers, so, unlike a gMSA password, they can't be read out and copied to another machine. Credential Guard, a Windows feature that uses the virtualization-based security you met in Module 7 to wall off secrets, can protect them further.

dMSAs need the same care as anything in Tier 0, the accounts and machines that control the whole domain (the second half of this lesson explains tiers). In May 2025 Akamai's "BadSuccessor" research showed that the right to create objects in any organizational unit (OU) was enough to create a dMSA there, mark it as the successor of a privileged account such as a Domain Admin, and act as that account. It worked in the default configuration: one Windows Server 2025 domain controller was enough, even in a domain that had never used a dMSA. Microsoft closed that direct path in August 2025 (CVE-2025-53779): domain controllers now honor the link only when it looks like a real migration, which also needs control of the target account. Akamai's follow-up points out that an attacker who can write to both the dMSA and the target can still take over the target this way, so write access to a privileged account stays dangerous. Akamai's advice still stands: only Tier 0 admins should be able to create dMSAs or change their migration links.

### Kerberos delegation

Some services sit in the middle. Northstar's intranet site reads data from SQL Server, and the database should only return rows jlee is allowed to see, so the intranet needs to reach SQL *as jlee*, not as itself. **Kerberos delegation** is the feature that lets a service obtain tickets on a user's behalf to reach another service. There are three kinds:

- **Unconstrained delegation** lets a server act as the user to *any* service. It works by the client sending the server a copy of the user's TGT along with the service ticket. The server stores that TGT and can use it for anything, until it expires.
- **Constrained delegation** lets a server act as the user only to a listed set of SPNs. The list is set on the front-end server's account by a domain administrator. The server never receives the user's TGT. If the account is also allowed to "use any authentication protocol" (called protocol transition), the server can get a ticket for a user who never connected to it at all, so whoever controls that front end can act as any delegable user, though only to the listed SPNs.
- **Resource-based constrained delegation (RBCD)** flips the setting around: the back-end resource's account lists which front-end accounts may delegate to it, and the resource's owner can set it without being a domain administrator. The KDC always allows protocol transition for RBCD, so anyone who can change that setting on a server's account can let an account they control act as any delegable user, administrators included, to that server.

The danger in unconstrained delegation is plain once you see it: every user who connects leaves a usable TGT on that server. If a Domain Admin ever connects to it, and an attacker controls the server, the attacker has a Domain Admin TGT. Attackers don't even have to wait for an admin: there are well-known ways to make a domain controller authenticate to a server of the attacker's choosing, and a domain controller's TGT is enough to copy every password hash in the domain (Lesson 11.7 covers this, as DCSync). Domain controllers are configured for unconstrained delegation by design; on any other machine, it's a finding.

Defenders protect privileged accounts from all delegation in two ways. The account option *"Account is sensitive and cannot be delegated"* stops any server from receiving or using that account's delegated identity. The **Protected Users group** goes further: Microsoft's documentation says its members can't use unconstrained or constrained delegation, can't authenticate with NTLM, can't use DES or RC4 in Kerberos pre-authentication, and get a non-renewable TGT lifetime of 4 hours. Microsoft also warns never to put service or computer accounts in it, and to add existing administrators carefully, because its restrictions can't be bypassed.

### Worked example: auditing Northstar's service accounts

The course lab has no domain, so `svcaudit.py` is a **teaching model**: a list of Northstar's service and admin accounts with the properties an audit looks at, plus a function that says what a server can do with a visiting user's identity under each kind of delegation. This first block makes the lesson folder, moves into it and creates the script:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/service-accounts && cd ~/m11lab/service-accounts
# Write svcaudit.py: audits lab service accounts (SPNs, password age, gMSA, delegation, sensitive flag) and prints findings
cat > svcaudit.py <<'PY'
#!/usr/bin/env python3
"""A teaching model: audit Northstar's service accounts and show what each
kind of Kerberos delegation lets a server do with a visiting user's identity."""
ACCOUNTS = [
 # name,        kind,   spn,                                 pw_age_days, delegation,                    privileged
 ("svc-sql",    "user", "MSSQLSvc/sql01.ad.lab.test:1433",   2410, None,                                 False),
 ("svc-backup", "user", None,                                400,  None,                                 True),
 ("gmsa-web$",  "gmsa", "HTTP/intranet.ad.lab.test",         12,   ("constrained", ["MSSQLSvc/sql01.ad.lab.test:1433"]), False),
 ("app01$",     "computer", "HOST/app01.ad.lab.test",        20,   ("unconstrained", None),              False),
 ("jdoe-t0",    "user", None,                                60,   None,                                 True),
]
SENSITIVE = {"svc-backup"}            # "Account is sensitive and cannot be delegated" or in Protected Users

print("== audit ==")
for name, kind, spn, age, deleg, priv in ACCOUNTS:
    issues = []
    if kind == "user" and spn: issues.append("user account with an SPN: any user can request a ticket sealed with its password key")
    if kind == "user" and age > 365: issues.append(f"password {age} days old")
    if deleg and deleg[0] == "unconstrained": issues.append("unconstrained delegation: stores the TGT of every user who connects")
    if priv and name not in SENSITIVE: issues.append("privileged but delegable: mark sensitive or add to Protected Users")
    print(f"{name:11} {kind:9} " + ("; ".join(issues) if issues else "ok"))

def visit(server, user):
    """User authenticates to `server`. What can the server do afterwards as that user?"""
    d = next(a[4] for a in ACCOUNTS if a[0] == server)
    if user in SENSITIVE or user in PROTECTED:
        return f"{user} -> {server}: user is not delegable; server can act only as itself"
    if d is None: return f"{user} -> {server}: no delegation; server can act only as itself"
    if d[0] == "unconstrained": return f"{user} -> {server}: server now holds {user}'s TGT and can reach ANY service as {user}"
    return f"{user} -> {server}: server may act as {user} only to {', '.join(d[1])}"

PROTECTED = set()
print("\n== delegation ==")
for srv in ("gmsa-web$", "app01$"): print(visit(srv, "jlee"))
print(visit("app01$", "jdoe-t0"))
PROTECTED.add("jdoe-t0")
print("after adding jdoe-t0 to Protected Users:")
print(visit("app01$", "jdoe-t0"))
PY
```

How the script works, piece by piece. `ACCOUNTS` is a list of tuples, one per account, each holding six values in a fixed order (the comment line names them). `for name, kind, spn, age, deleg, priv in ACCOUNTS:` unpacks each tuple into six variables in that order. The delegation value is either `None` or a two-item tuple: the kind of delegation and, for constrained delegation, a list of allowed SPNs; `deleg[0]` is its first item. A test such as `kind == "user" and spn` is true only when both parts are true, and an empty value such as `None` counts as false, so `spn` on its own means "has an SPN". `name not in SENSITIVE` checks whether a name is missing from a set; a set suits this because order doesn't matter. In `f"{name:11} {kind:9} "`, the number after the colon pads the value with spaces to that width, which lines the columns up. `"; ".join(issues) if issues else "ok"` joins the findings with semicolons, or gives `ok` when the list is empty. In `visit()`, `next(a[4] for a in ACCOUNTS if a[0] == server)` walks the list and returns item 4 (the delegation value, counting from 0) of the first account whose item 0 (the name) equals `server`. `PROTECTED` is created after the function but before it's called, which works because Python looks the name up only when the function runs; `PROTECTED.add("jdoe-t0")` puts one name in that set.

The script prints two sections, an audit and a delegation check. Start with the audit, its first six lines:

**Linux**

```bash
# Run the audit and keep the first six lines
python3 svcaudit.py | head -6
```

```text
== audit ==
svc-sql     user      user account with an SPN: any user can request a ticket sealed with its password key; password 2410 days old
svc-backup  user      password 400 days old
gmsa-web$   gmsa      ok
app01$      computer  unconstrained delegation: stores the TGT of every user who connects
jdoe-t0     user      privileged but delegable: mark sensitive or add to Protected Users
```

Read each finding:

- **svc-sql** is an ordinary user account that holds an SPN, with a password set about six and a half years ago. From [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3) you know any user with a TGT can request a service ticket for any SPN, and that ticket is sealed with a key derived from svc-sql's password. Lesson 11.7 shows why that matters. Converting it to a gMSA fixes both problems at once.
- **svc-backup** has an old password and is privileged. It's already marked sensitive (the model's `SENSITIVE` set), so it isn't flagged as delegable, but its password still needs rotating, or better, a gMSA.
- **gmsa-web$** is the intranet site's gMSA with constrained delegation to one SPN. Nothing to flag.
- **app01$** is a computer with unconstrained delegation. That's the finding the joint guidance lists by name.
- **jdoe-t0** is a Tier 0 administrator that any delegating server could impersonate.

The second section, from line 8 on, shows the delegation risk directly:

**Linux**

```bash
# Run it and print from line 8 to the end
python3 svcaudit.py | tail -n +8
```

```text
== delegation ==
jlee -> gmsa-web$: server may act as jlee only to MSSQLSvc/sql01.ad.lab.test:1433
jlee -> app01$: server now holds jlee's TGT and can reach ANY service as jlee
jdoe-t0 -> app01$: server now holds jdoe-t0's TGT and can reach ANY service as jdoe-t0
after adding jdoe-t0 to Protected Users:
jdoe-t0 -> app01$: user is not delegable; server can act only as itself
```

When jlee uses the intranet, its constrained delegation lets it reach the one SQL SPN as jlee, nothing else. When jlee or jdoe-t0 touches `app01`, the server is left holding their TGT. Whoever controls `app01` at that moment can act as a Domain Admin anywhere. After jdoe-t0 joins Protected Users, the same connection leaves nothing behind. The fixes, in order: remove unconstrained delegation from `app01` (move it to constrained or RBCD), and protect every privileged account from delegation.

Where the model is simpler than real Active Directory: `visit()` only asks what happens when a user connects. On a real domain, a server allowed protocol transition, and every front end listed for RBCD, can get tickets for users who never connected, so the risk of constrained delegation and RBCD is "any delegable user, to these targets", not "only the users who visit". And the sensitive flag and Protected Users stop delegation only: if jdoe-t0 signed in interactively to `app01`, reusable credentials would still be left there, which is the subject of the second half of this lesson.

On a real domain the equivalent audit queries are:

**Windows PowerShell**

```powershell
# On a domain: user accounts that have an SPN (kerberoastable), with their SPNs and password-set date
Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName, PasswordLastSet
# Computers trusted for unconstrained delegation
Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation
# List every managed service account (gMSA)
Get-ADServiceAccount -Filter *
```

The first lists user accounts holding SPNs and when their passwords were set; the second lists computers trusted for unconstrained delegation (domain controllers will appear and are expected); the third lists managed service accounts. They need a domain-joined Windows machine with the ActiveDirectory PowerShell module, which comes with the Remote Server Administration Tools (RSAT), so no output is shown here.

### Check your understanding

1. Name two problems with running `svc-sql` as an ordinary user account, and say how a gMSA solves each.
2. Why is unconstrained delegation on `app01` dangerous even though no attacker has touched `app01` yet?
3. What's the difference between constrained delegation and RBCD in terms of who sets it and where?

## Administrative separation

### The problem

An administrator has one powerful account and uses it for everything: fixing a user's laptop, patching a file server, managing domain controllers. Each time they sign in interactively to a machine, Windows keeps material in memory that can be reused to authenticate as them. So a Domain Admin who fixes one infected laptop has just placed domain-level credentials on the least trustworthy machine in the building. One compromised workstation becomes a compromised domain, without any vulnerability in the domain controllers at all.

### The tier model

[Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7) introduced administrative separation: keeping privileged work apart from everyday work, with separate accounts. Active Directory's long-standing way to apply it is the **administrative tier model**, which sorts every account and machine by how much of the environment it controls and forbids credentials from flowing downward. Microsoft's documentation of the model uses three tiers:

- **Tier 0** is the identity control plane: domain controllers; identity services such as AD FS (Microsoft's federation server for single sign-on), AD CS certificate authorities and the Microsoft Entra Connect sync server (Lessons 11.5 and 11.6 cover those two); the admin accounts and groups that control them, including built-in groups such as Backup Operators and Server Operators; and any system that manages them, such as the backup, monitoring, patching, hypervisor or endpoint security tools with control over domain controllers. Microsoft notes that everything in Tier 0 is effectively equivalent, because each piece can take over the others.
- **Tier 1** is servers and the applications on them, administered by server admins who can't control Tier 0.
- **Tier 2** is workstations and user devices, administered by help-desk and desktop support.

Two rules follow. **Control flows down**: a Tier 0 account may manage Tier 1, but nothing in Tier 1 may hold rights over Tier 0. And **credentials don't flow down**: a higher-tier account must never sign in to a lower-tier machine in a way that leaves **reusable credentials**, meaning authentication material (a password, NT hash or TGT) that someone controlling that machine could take and use. Microsoft's table of logon types says which logons do this: interactive (type 2), remote desktop (type 10, RemoteInteractive), batch (type 4, a scheduled task) and service (type 5) logons leave reusable credentials on the target, and so do two less common types, NetworkCleartext (type 8, for example PowerShell remoting with CredSSP, which sends the password) and NewCredentials (type 9, `RUNAS /NETWORK`). A plain network logon (type 3), such as reading a file share, does not. Remote Desktop's Restricted Admin mode and Remote Credential Guard both keep credentials from being sent to the target, which lowers the risk of a type 10 logon without removing it. The one exception is a server trusted for delegation: there even a network logon leaves the user's Kerberos tickets behind, which is why unconstrained delegation outside domain controllers is such a serious finding.

Microsoft's AD DS tier model page is current (last updated in July 2026) and presents the tier model as one component of its broader Enterprise access model, which applies the same idea to cloud services, user access and application access (there Tier 0 is called the "control plane"). The rules above are unchanged. Microsoft's own list of tier-model mistakes is worth knowing: treating every server as Tier 0, doing daily work with Domain Admins accounts, running monitoring, backup or security agents with Domain Admin rights on lower-tier machines, sharing one service account across tiers, and forgetting that a jump server used to reach domain controllers is itself Tier 0.

### Privileged access workstations

If a Tier 0 admin may not sign in to an ordinary workstation, where do they work? On a **privileged access workstation (PAW)**: a dedicated, hardened machine used only for administering one tier, with no email, no web browsing and no general software. A Tier 0 PAW is itself a Tier 0 asset. Microsoft's tier model page asks for a matching PAW at every tier (a Tier 1 PAW for server work, a Tier 2 PAW for help-desk work), because "the keyboard, not the destination, sets the effective trust level of the session": a clean server reached from an infected laptop is only as safe as the laptop. jdoe at Northstar therefore has three identities in practice: `jdoe` for email on a Tier 2 workstation, `jdoe-t1` for server work, and `jdoe-t0` used only from `paw-jdoe`.

The picture shows the three tiers and the logon rule the worked example below checks against.

![The three administrative tiers: Tier 0 controls identity (domain controllers, AD CS, Entra Connect), Tier 1 the servers, Tier 2 the workstations. Admins may sign in downward only with logons that leave no reusable credentials: an interactive or Remote Desktop logon by a Tier 0 admin on a workstation leaves credentials there.](assets/11-04-tier-model.svg)

### Worked example: finding tier violations

`tiers.py` is a **teaching model** that checks a week of logon records against Northstar's tier assignments. The logon records are a made-up sample shaped like Windows logon events (event 4624, with the logon type you met in [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)); the logic is the tier rule plus Microsoft's list of logon types that leave reusable credentials, including its exception for servers trusted for delegation (`app01`, from the first worked example). This block creates it in the lesson folder:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/service-accounts
# Write tiers.py: finds logons that leave a higher-tier credential on a lower-tier machine
cat > tiers.py <<'PY'
#!/usr/bin/env python3
"""A teaching model: find logons that expose a higher-tier credential on a
lower-tier machine. Logon types that leave reusable credentials on the target
follow Microsoft's 'Administrative tools and logon types' table, including its
exception: a network logon to a server trusted for delegation leaves Kerberos tickets."""
TIER = {"jdoe-t0": 0, "svc-backup": 1, "jdoe-t1": 1, "jlee": 2, "jdoe": 2,          # accounts
        "dc01": 0, "pki01": 0, "sync01": 0, "paw-jdoe": 0, "fs01": 1, "sql01": 1,      # machines
        "app01": 1, "ws-0142": 2, "ws-0177": 2}
REUSABLE = {2: "Interactive", 4: "Batch", 5: "Service", 8: "NetworkCleartext",
            9: "NewCredentials", 10: "RemoteInteractive"}  # 3 = Network does not...
DELEGATING = {"app01"}   # ...unless the target is trusted for unconstrained delegation (see svcaudit.py)
LOGONS = [  # (account, target machine, logon type) from a week of 4624 events (made-up sample)
    ("jdoe-t0", "paw-jdoe", 2), ("jdoe-t0", "dc01", 10), ("jdoe-t0", "fs01", 3),
    ("jdoe-t0", "ws-0142", 10), ("svc-backup", "fs01", 5), ("svc-backup", "ws-0177", 5),
    ("jlee", "ws-0142", 2), ("jdoe-t1", "sql01", 10), ("jdoe", "ws-0177", 2)]

for acct, host, lt in LOGONS:
    a, h = TIER[acct], TIER[host]
    if a < h and lt in REUSABLE:
        verdict = f"VIOLATION: Tier {a} credential left on Tier {h} machine ({REUSABLE[lt]})"
    elif a < h and host in DELEGATING:
        verdict = f"VIOLATION: Tier {a} TGT left on Tier {h} machine (type {lt}, but {host} is trusted for delegation)"
    elif a < h:
        verdict = f"ok: lower-tier target, but type {lt} (Network) leaves no reusable credential ({host} isn't trusted for delegation)"
    else:
        verdict = "ok"
    print(f"{acct:10} -> {host:8} type {lt:<2} {verdict}")
PY
```

How it works: `TIER` is a dictionary from a name to its tier number, so `TIER["dc01"]` is `0`. Lower numbers mean more control, which is why the test `a < h` (the account's tier number is smaller than the machine's) means "a more powerful account on a less trusted machine", the one direction the credential rule forbids. `a, h = TIER[acct], TIER[host]` sets two variables at once. `REUSABLE` maps logon type numbers to their names, and `lt in REUSABLE` checks whether a number is one of its keys. The `if`/`elif`/`else` tests run top to bottom and the first true one wins, so the delegation exception is checked only for logon types that aren't already reusable. `{acct:10}` pads a name to 10 characters; `{lt:<2}` pads a number to 2 characters and left-aligns it (numbers are right-aligned unless you add `<`).

The model has limits worth knowing. It knows only the logon types in `REUSABLE` plus type 3, and it calls any other number "Network", so give it only types 2, 3, 4, 5, 8, 9 and 10. It checks only the credential rule: a lower-tier account signing in to a higher-tier machine (jdoe on `dc01`, say) prints `ok`, although a real review would still ask why a Tier 2 account can sign in there at all. And it applies the delegation exception to every account, while on a real domain a sensitive or Protected Users account leaves no delegated TGT; it doesn't read `SENSITIVE` from `svcaudit.py`.

Run it:

**Linux**

```bash
# Run it
python3 tiers.py
```

```text
jdoe-t0    -> paw-jdoe type 2  ok
jdoe-t0    -> dc01     type 10 ok
jdoe-t0    -> fs01     type 3  ok: lower-tier target, but type 3 (Network) leaves no reusable credential (fs01 isn't trusted for delegation)
jdoe-t0    -> ws-0142  type 10 VIOLATION: Tier 0 credential left on Tier 2 machine (RemoteInteractive)
svc-backup -> fs01     type 5  ok
svc-backup -> ws-0177  type 5  VIOLATION: Tier 1 credential left on Tier 2 machine (Service)
jlee       -> ws-0142  type 2  ok
jdoe-t1    -> sql01    type 10 ok
jdoe       -> ws-0177  type 2  ok
```

Go through the interesting lines:

- **jdoe-t0 to its PAW and to dc01** is exactly the design: Tier 0 credentials on Tier 0 machines.
- **jdoe-t0 to fs01 with type 3** reaches a Tier 1 server, but a network logon doesn't leave reusable credentials there (fs01 isn't trusted for delegation), so it doesn't expose Tier 0. (It's still worth asking why a Tier 0 account needs that share.)
- **jdoe-t0 to ws-0142 with type 10** is the classic violation: someone used Remote Desktop with the domain admin account to help a user. Until that workstation is rebuilt or the credential's material is gone, anyone who compromised `ws-0142` could act as a Domain Admin.
- **svc-backup on ws-0177 with type 5** is the agent problem Microsoft warns about: a Tier 1 backup service account running as a Windows service on a Tier 2 workstation. Every workstation it's installed on holds a Tier 1 credential. The fix is a per-tier backup account (or a gMSA restricted to Tier 1 servers).

On a real domain, these records come from the Security log (event 4624) collected centrally, and the prevention side is configured with the "Deny log on locally" and "Deny log on through Remote Desktop Services" user rights, or authentication policies and silos (Active Directory settings, available since Windows Server 2012 R2, that contain high-privilege accounts to a chosen set of computers), so a Tier 0 account simply can't sign in to Tier 2 machines.

### Check your understanding

4. jdoe-t0 opens a file share on `fs01` (type 3) and later uses Remote Desktop to `ws-0142` (type 10). Why is only the second a tier violation?
5. A security vendor's agent runs on every workstation under a service account that is a member of Domain Admins. Which tier rule does that break, and what's the risk?
6. Why is a jump server that admins use to reach the domain controllers a Tier 0 asset, even if it runs no directory software?

## Common mistakes

**Running services as ordinary user accounts with permanent passwords.** The password ends up old, shared and crackable. Use a gMSA wherever the application supports it, and grant it only the rights the service needs.

**Leaving unconstrained delegation on servers.** Every user who connects leaves their TGT behind. Remove it from everything except domain controllers and use constrained delegation or RBCD.

**Letting privileged accounts be delegated.** Mark them "sensitive and cannot be delegated" or add them to Protected Users, after testing, because Protected Users' restrictions can't be bypassed. Never add service or computer accounts to Protected Users.

**Using one admin account everywhere.** A Domain Admin who signs in to workstations leaves Tier 0 credentials on Tier 2 machines. Keep separate accounts per tier and do Tier 0 work only from a PAW.

**Giving agents domain-wide rights.** Backup, monitoring and security agents that run as Domain Admins on lower-tier machines make every one of those machines a path to Tier 0.

## Try it

This takes about 40 minutes, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu 24.04 lab guest). You need `python3` only: nothing here needs sudo, an install or python3-cryptography, and the lab guest's Python 3.12 gives the same results as WSL2. Every part runs in `~/m11lab/service-accounts`. You won't edit the worked examples' scripts by hand: each part makes a changed copy with `sed`, so the originals stay exactly as the lesson shows them and you can compare.

Two tools are new here. `sed -e 's/OLD/NEW/' in.py > out.py` reads `in.py`, replaces the first match of OLD on each line with NEW, and writes the result to `out.py`; several `-e` options run one after another, `s|OLD|NEW|` is the same command with `|` as the separator (handy when the text contains `/`), and `^` means "at the start of the line". `diff a b` prints only the lines that differ between two files: lines starting `<` come from the first file, lines starting `>` from the second.

**Part 1: Check your starting files**

Purpose: make sure you're in the lesson folder and both teaching models exist, since every later part copies them.

Do:

**Linux**

```bash
# Move into the lab folder and confirm both scripts are there
cd ~/m11lab/service-accounts && ls svcaudit.py tiers.py
```

```text
svcaudit.py
tiers.py
```

Expected: both file names print, with no error.

If it differs: if `cd` fails or `ls` says a file doesn't exist, rerun the worked example blocks in order: the `svcaudit.py` block (it also creates the folder) and then the `tiers.py` block. If you made `tiers.py` from an older copy of this lesson, rerun its block too, so that `REUSABLE` includes types 8 and 9.

**Part 2: Fix the service-account findings**

Purpose: apply the three fixes the audit asked for (svc-sql becomes a gMSA, `app01` loses unconstrained delegation, jdoe-t0 is marked sensitive) and confirm the audit agrees.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/service-accounts
# Make svcaudit_fixed.py with the three fixes (each -e is one edit): svc-sql becomes a gMSA and its 2410 becomes 5,
# app01's unconstrained delegation becomes constrained to cifs/fs01 only, jdoe-t0 joins SENSITIVE
sed -e 's/("svc-sql",    "user",/("svc-sql",    "gmsa",/' -e 's/:1433",   2410,/:1433",   5,/' -e 's|("unconstrained", None)|("constrained", ["cifs/fs01.ad.lab.test"])|' -e 's/^SENSITIVE = {"svc-backup"}/SENSITIVE = {"svc-backup", "jdoe-t0"}/' svcaudit.py > svcaudit_fixed.py
# Show the changed lines
diff svcaudit.py svcaudit_fixed.py
# Rerun the audit on the fixed copy
python3 svcaudit_fixed.py
```

```text
6c6
<  ("svc-sql",    "user", "MSSQLSvc/sql01.ad.lab.test:1433",   2410, None,                                 False),
---
>  ("svc-sql",    "gmsa", "MSSQLSvc/sql01.ad.lab.test:1433",   5, None,                                 False),
9c9
<  ("app01$",     "computer", "HOST/app01.ad.lab.test",        20,   ("unconstrained", None),              False),
---
>  ("app01$",     "computer", "HOST/app01.ad.lab.test",        20,   ("constrained", ["cifs/fs01.ad.lab.test"]),              False),
12c12
< SENSITIVE = {"svc-backup"}            # "Account is sensitive and cannot be delegated" or in Protected Users
---
> SENSITIVE = {"svc-backup", "jdoe-t0"}            # "Account is sensitive and cannot be delegated" or in Protected Users
== audit ==
svc-sql     gmsa      ok
svc-backup  user      password 400 days old
gmsa-web$   gmsa      ok
app01$      computer  ok
jdoe-t0     user      ok

== delegation ==
jlee -> gmsa-web$: server may act as jlee only to MSSQLSvc/sql01.ad.lab.test:1433
jlee -> app01$: server may act as jlee only to cifs/fs01.ad.lab.test
jdoe-t0 -> app01$: user is not delegable; server can act only as itself
after adding jdoe-t0 to Protected Users:
jdoe-t0 -> app01$: user is not delegable; server can act only as itself
```

Expected: `diff` shows three changed lines (svc-sql, app01$ and `SENSITIVE`), each as a `<` original and a `>` copy. In the audit, every account ends in `ok` except svc-backup, which still reports its old password. In the delegation section, `app01$` may now act as jlee only to `cifs/fs01.ad.lab.test`, and jdoe-t0 is not delegable even before the Protected Users step.

If it differs: if `diff` shows fewer than three changes, one `sed` pattern didn't match, usually because `svcaudit.py` was retyped with different spacing; rerun the `svcaudit.py` block to recreate it and run this part again. A `SyntaxError` from Python means the same thing.

**Part 3: Predict, then test, two more logons**

Purpose: practise the tier rule and its delegation exception on logons you haven't seen.

Do: first predict the verdict for `("jdoe-t1", "ws-0142", 10)` and `("jdoe-t0", "app01", 3)`. jdoe-t0's type 3 logon to `fs01` was fine; will the one to `app01` be? Then add both to a copy of `tiers.py` and print only the last two lines:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/service-accounts
# Make tiers_more.py with two more logons: jdoe-t1 on ws-0142 and jdoe-t0 on app01
sed 's/("jdoe", "ws-0177", 2)]/("jdoe", "ws-0177", 2), ("jdoe-t1", "ws-0142", 10), ("jdoe-t0", "app01", 3)]/' tiers.py > tiers_more.py
# Run it and keep the last two lines
python3 tiers_more.py | tail -n 2
```

```text
jdoe-t1    -> ws-0142  type 10 VIOLATION: Tier 1 credential left on Tier 2 machine (RemoteInteractive)
jdoe-t0    -> app01    type 3  VIOLATION: Tier 0 TGT left on Tier 1 machine (type 3, but app01 is trusted for delegation)
```

Expected: two lines, one for each new logon, and each verdict should match your prediction. If one doesn't, find the `if`/`elif` test in `tiers.py` that produced it.

If it differs: if you see the old last two lines (`jdoe-t1 -> sql01` and `jdoe -> ws-0177`), the `sed` pattern didn't match; rerun the `tiers.py` block and try again.

**Part 4: A network-style logon that does leave credentials**

Purpose: see why the logon type, not the tool's name, decides the risk. PowerShell remoting normally makes a type 3 network logon, but with CredSSP it sends the password and makes a type 8 NetworkCleartext logon.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/service-accounts
# Make tiers_types.py with one more logon: jdoe-t0 on fs01, type 8
sed 's/("jdoe", "ws-0177", 2)]/("jdoe", "ws-0177", 2), ("jdoe-t0", "fs01", 8)]/' tiers.py > tiers_types.py
# Run it and keep the last line
python3 tiers_types.py | tail -n 1
```

```text
jdoe-t0    -> fs01     type 8  VIOLATION: Tier 0 credential left on Tier 1 machine (NetworkCleartext)
```

Expected: one line for jdoe-t0 on `fs01` with type 8. Compare it with the type 3 line for the same account and machine in the worked example.

If it differs: if the line says `ok` and calls type 8 "Network", your `tiers.py` predates the fix that added types 8 and 9 to `REUSABLE`; rerun the `tiers.py` block and repeat this part.

**Part 5: Read the Windows side**

Purpose: connect the teaching models to what a real domain would show. There's no domain in the lab, so this part is reasoning from the lesson's text; there is nothing to run.

Do: answer in writing.

1. Before the Part 2 fixes, which of Northstar's accounts would the second PowerShell command in the first worked example (`Get-ADComputer -Filter 'TrustedForDelegation -eq $true'`) list, and what else would it list that you should expect to see?
2. For the violation jdoe-t0 on `ws-0142`, which log on which machine records the logon, with which event ID and logon type number? Which user right would have blocked it?
3. Microsoft's logon types table says that for a service logon the password "is also saved as LSA secret on disk". Why, then, is uninstalling the backup agent from `ws-0177` not enough on its own?

Expected: three short answers that name commands, event IDs, logon types and user rights from this lesson.

If it differs: compare with the answers under "Check your answers" and reread the section the answer points to.

**Part 6: Plan the real-world fixes**

Purpose: turn each finding into a change an administrator would make.

Do: run `python3 tiers_more.py` and `python3 tiers_types.py` again and, in one or two sentences each, say what real-world change would remove every VIOLATION they report.

Expected: one fix per violation (four in `tiers_more.py`, three in `tiers_types.py`, two of them the same as before), each naming a separate account, a deny-logon right, delegation settings or a PAW.

If it differs: if a fix you wrote only hides the record (for example "stop logging type 10 logons"), rethink it: the tier rule is about where credentials end up, not about what the log shows.

## Summary

- A service account running as an ordinary user tends to have an old, shared, crackable password and too many rights.
- A gMSA has a 240-byte random password the domain rotates every 30 days by default and nobody knows; it still needs least privilege.
- Kerberos delegation lets a service act as a user to another service: unconstrained (any service, via a stored TGT), constrained (listed SPNs, set on the front end) or RBCD (set on the resource).
- Unconstrained delegation outside domain controllers is a serious finding; protect privileged accounts with the sensitive flag or Protected Users.
- The tier model separates Tier 0 (identity control plane), Tier 1 (servers) and Tier 2 (workstations); control flows down, credentials don't.
- Interactive, remote desktop, batch and service logons leave reusable credentials; network logons don't, unless the target is trusted for delegation.
- Admin work happens only from a privileged access workstation for that tier, with separate accounts per tier; Tier 0 credentials never touch anything else.

### Key terms

- **Group managed service account (gMSA):** A service account whose long random password the domain generates and rotates, retrievable only by approved servers.
- **Kerberos delegation:** A Kerberos feature that lets a service obtain tickets on a user's behalf to reach another service.
- **Unconstrained delegation:** Delegation in which the server receives the user's TGT and can act as the user to any service.
- **Constrained delegation:** Delegation limited to a list of SPNs, configured on the front-end service's account.
- **Resource-based constrained delegation (RBCD):** Constrained delegation configured on the back-end resource, which lists the accounts allowed to delegate to it.
- **Protected Users group:** A domain group whose members can't be delegated, can't use NTLM, can't use DES or RC4 in Kerberos pre-authentication, and get 4-hour non-renewable TGTs.
- **Administrative tier model:** Sorting accounts and machines into tiers by how much they control, with control flowing down and credentials never exposed to lower tiers.
- **Tier 0:** The identity control plane: domain controllers, other identity infrastructure and the accounts that control them.
- **Reusable credentials:** Authentication material left on a machine by a logon that someone controlling that machine could take and reuse.
- **Privileged access workstation (PAW):** A dedicated, hardened machine used only for administering one tier, with no email or web browsing.

## Check your answers

1. **Its password is long-lived and probably known to people, and anyone can request a ticket sealed with a key derived from that password.** A gMSA's password is 240 random bytes that nobody knows and that the domain rotates every 30 days by default, so it can't leak from people and can't be cracked from a ticket.
2. **Because the danger is what `app01` collects, not what's been done to it.** Every user who connects leaves a usable TGT there. The day an attacker compromises `app01`, they inherit every TGT stored on it, including any administrator's who ever connected.
3. **Constrained delegation is set on the front-end service's account by a domain administrator, listing the SPNs it may reach. RBCD is set on the back-end resource's account, listing which front ends may delegate to it**, and the resource's owner can set it without domain admin rights.
4. **A type 3 network logon to a file share doesn't leave reusable credentials on `fs01` (fs01 isn't trusted for delegation); a type 10 Remote Desktop logon leaves them on `ws-0142`.** The tier rule is about credentials left where a lower-tier attacker could take them.
5. **It breaks "credentials don't flow down": a Tier 0 credential (Domain Admins) is left as a service logon on every Tier 2 machine.** Compromising any one workstation would give the attacker a Domain Admin credential.
6. **Because anything that handles Tier 0 credentials, or that Tier 0 admins depend on, can take over Tier 0.** Admins' credentials and sessions pass through the jump server, so whoever controls it can capture them. Microsoft's tier-model guidance says such a jump server is a Tier 0 asset.

**Try it answers.**

- Part 1: `ls` prints `svcaudit.py` and `tiers.py`. Nothing else needs checking.
- Part 2: every audit line ends in `ok` except svc-backup's, which still reports its 400-day-old password. jdoe-t0 is now in `SENSITIVE`, so the delegation section says it isn't delegable even before the Protected Users step, and `app01$` now reaches only `cifs/fs01.ad.lab.test` as jlee.
- Part 3: the jdoe-t1 logon is a VIOLATION: a Tier 1 credential left on a Tier 2 machine by a RemoteInteractive (Remote Desktop) logon. The jdoe-t0 logon to `app01` is also a VIOLATION, even though it's type 3, because `app01` is in `DELEGATING`: a network logon to a server trusted for unconstrained delegation leaves the user's TGT there. That's the exception in Microsoft's logon types table. On a real domain, the Part 2 fixes (no unconstrained delegation on `app01`, jdoe-t0 marked sensitive) would also stop it; `tiers.py` doesn't model that, so it still flags the logon.
- Part 4: the type 8 line is a VIOLATION: a Tier 0 credential left on a Tier 1 machine (NetworkCleartext). The type 3 logon to the same share left nothing, but CredSSP sends jdoe-t0's password to `fs01`, so whoever controls `fs01` could reuse it. Before types 8 and 9 were added to `REUSABLE`, the model would have called this logon `ok`.
- Part 5: (1) `app01`, the only computer trusted for unconstrained delegation in the model, plus every domain controller, such as `dc01`, which are trusted for delegation by design and are expected in that list. After the Part 2 fix, `app01` would drop out. (2) The Security log on `ws-0142`, event 4624, logon type 10; the "Deny log on through Remote Desktop Services" right for Tier 0 accounts on Tier 2 machines (or an authentication policy silo) would have blocked it. (3) Because Windows stored svc-backup's password as an LSA secret on `ws-0177`'s disk, anyone who controlled that workstation may already have it: change svc-backup's password after removing the agent, or replace the account with a gMSA.
- Part 6: for jdoe-t0 on `ws-0142`, help users with a Tier 2 help-desk account, and deny Tier 0 accounts interactive and Remote Desktop logon on Tier 2 machines (then treat `ws-0142` as possibly exposed). For svc-backup on `ws-0177`, use a separate Tier 2 backup account (or a gMSA allowed only on workstations) so the Tier 1 account never runs there. For jdoe-t1 on `ws-0142`, the same as jdoe-t0: a Tier 2 account for desktop work and a deny-logon right for Tier 1 accounts on workstations. For jdoe-t0 on `app01`, remove unconstrained delegation from `app01` and protect jdoe-t0 from delegation. For jdoe-t0's type 8 logon to `fs01`, do server work with jdoe-t1 from a Tier 1 PAW, and use plain PowerShell remoting (a type 3 network logon) instead of CredSSP.

## Sources and further reading

- Australian Signals Directorate, with CISA, NSA and partners, [Detecting and mitigating Active Directory compromises](https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF) (September 2024, NSA-hosted PDF, read November 2026; CISA's [September 15, 2026 announcement](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/42acb6e) of the update still counts 17 techniques): Kerberoasting and unconstrained delegation among the techniques, and securing privileged access as the top priority.
- Microsoft Learn, [Secure group managed service accounts](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-group-managed) and [Get started with group managed service accounts](https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/getting-started-with-group-managed-service-accounts): automatic rotation every 30 days by default, the KDS root key requirement and PrincipalsAllowedToRetrieveManagedPassword; [Secure standalone managed service accounts](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-standalone-managed): 240-byte random passwords.
- Microsoft Security Blog, [Microsoft's guidance to help mitigate Kerberoasting](https://www.microsoft.com/en-us/security/blog/2024/10/11/microsofts-guidance-to-help-mitigate-kerberoasting/) (October 11, 2024): gMSA and dMSA first among recommendations.
- Microsoft Learn, [Delegated Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview): migration from a traditional service account, keys tied to the machine identity and held by the domain controller, Credential Guard, and gMSA passwords not being machine bound.
- Yuval Gordon, Akamai, [BadSuccessor: Abusing dMSA to Escalate Privileges in Active Directory](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory) (May 21, 2025): the right to create a dMSA, or all child objects, in any OU was enough; the attack worked in the default configuration with one Windows Server 2025 domain controller.
- Yuval Gordon, Akamai, [BadSuccessor Is Dead, Long Live BadSuccessor(?)](https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch) (August 27, 2025): control of any OU was enough for the original dMSA attack; the CVE-2025-53779 fix checks the link in the KDC; only Tier 0 admins should create dMSAs or change their migration links.
- Microsoft Learn, [Kerberos constrained delegation overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview): constrained delegation, resource-based constrained delegation, and the KDC always allowing protocol transition for RBCD.
- SpecterOps, BloodHound documentation, [CoerceToTGT](https://bloodhound.specterops.io/resources/edges/coerce-to-tgt): forcing a domain controller to authenticate to a host with unconstrained delegation exposes the DC's TGT, which enables DCSync.
- Microsoft Learn, [Protected Users security group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group): no delegation, no NTLM, no DES/RC4, 4-hour TGT, and the warning about service and computer accounts.
- Microsoft Learn, [AD DS tier model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model): Tier 0 assets including the systems that manage them, common mistakes, a matching PAW for every tier, and the tier model as a component of the Enterprise access model; [Enterprise access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model): the successor framing.
- Microsoft Learn, [Administrative tools and logon types](https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/reference-tools-logon-types): which logon types leave reusable credentials on the target, and the exception that a network logon leaves Kerberos tickets when delegation is enabled.
- Microsoft Learn, [Remote Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard): Remote Credential Guard and Restricted Admin mode don't send credentials to the remote host.
- Microsoft Learn, [Authentication policies and authentication policy silos](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos): containing high-privilege credentials to selected systems, since Windows Server 2012 R2.

---

Previous: [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3)

[Module 11 overview](00_Module_overview.md)

Next: [Trusts and certificate services](11-05_ad-trusts-and-adcs.md) (Lesson 11.5)
