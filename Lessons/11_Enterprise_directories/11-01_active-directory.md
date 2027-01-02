# Lesson 11.1: Active Directory structure

Module 11: Enterprise directories · about 105 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

In September 2024 the cyber agencies of Australia, the United States, Canada, New Zealand and the United Kingdom published a joint guide, *Detecting and mitigating Active Directory compromises*. Its starting point is blunt: Active Directory is the most widely used authentication and authorization system in enterprise networks, so it is one of the first things attackers go after once they are inside. Whoever controls it controls every account, every computer that trusts it, and every file share that checks its groups. The guide lists 17 common techniques (a September 2026 update expanded its sections on detecting DCSync and on Shadow Credentials), and almost all of them aim at the same prize: the privileged groups at the top of the directory.

You can't defend that without knowing its shape. Where do accounts live? What actually makes someone an administrator? Why can a single group change grant power over hundreds of machines? This lesson gives you the structure that every other lesson in this module builds on: domains and forests, the servers that run them, and the organizational units and groups that decide who can do what. By the end you'll be able to answer the question every Active Directory review starts with: who, really, is a Domain Admin?

## Before you start

This lesson builds on these:

- Security identifiers (SIDs), the relative identifier (RID) at the end of a SID, local groups, built-in groups and well-known SIDs on a single Windows computer, from [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2). Active Directory extends exactly these ideas from one computer to a whole organization.
- LDAP, the directory information tree, organizational units and distinguished names (DNs), from [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5). Active Directory is queried over LDAP and names every object with a DN.
- Least privilege and service accounts, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). You need only `python3`; nothing here needs root or an install. Run the blocks in order in one terminal: the first one creates and enters the lesson folder, `~/m11lab/active-directory`, and later blocks use the files it makes. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what AD DS is and describe domains, domain controllers, trees and forests, including why the forest is the security boundary.
- Read an object's distinguished name and SID and say what each part means.
- Explain the difference between organizational units and groups, and between security and distribution groups.
- Choose the right group scope for a permission using the AGDLP pattern.
- Work out a user's effective group membership through nesting, and spot nesting that silently creates administrators.

## AD DS, domains and forests

### The problem

On one Windows computer, accounts and groups live in that computer's own database, as you saw in [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2). That works for a laptop. It fails for an organization of 300 people and 400 computers: every machine would need its own copy of every account, a password change would have to happen 400 times, and a leaver would have to be removed everywhere by hand. What an organization needs is one shared database of identities that every computer trusts, plus servers that answer "who is this, and what groups are they in?" for everyone.

### What AD DS is

**Active Directory Domain Services (AD DS)** is Microsoft's directory service: a database of users, computers, groups and policies, together with the servers that store it and answer authentication and lookup requests. Microsoft introduced it with Windows 2000, and it is still the identity backbone of most Windows networks. It is a directory in exactly the sense you met in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5): a tree of entries with attributes, readable and searchable over LDAP.

A **domain controller** is a Windows Server running AD DS that holds a copy of the directory database and answers requests for it: logons, LDAP searches, Kerberos tickets ([Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3)) and Group Policy ([Group Policy](11-02_group-policy.md) (Lesson 11.2)). An organization runs at least two, so one can fail without stopping every logon. A normal domain controller holds a full, writable copy, and they replicate changes to each other (*Trusts and certificate services* covers how).

The exception is a read-only domain controller (RODC), added in Windows Server 2008 for places such as branch offices that are hard to secure physically. It holds a read-only copy and, by default, stores no user or computer passwords except its own computer account and a special ticket-signing account of its own (*Kerberos and NTLM* explains that kind of account); a Password Replication Policy lists any other accounts whose passwords it may cache. A writable domain controller holds every account's password-derived secrets, so owning one means owning the domain. Owning an RODC is far more limited: the attacker gets the passwords it has cached, which is why that list should stay short.

Domain controllers aren't quite equals, either. Five jobs, called the operations master or FSMO (Flexible Single Master Operations) roles, are each handled by one domain controller at a time: two per forest (schema master and domain naming master) and three per domain (RID master, PDC emulator and infrastructure master). The one you'll meet again is the PDC emulator: password changes made on other domain controllers are replicated to it ahead of other changes, it handles account lockouts, and the PDC emulator of the forest root domain is the forest's authoritative time source.

### Domains, trees and forests

An **Active Directory domain** is a collection of users, computers and groups that share one directory database, one set of domain controllers and one set of account policies. It has a DNS-style name, such as Northstar's `ad.lab.test`, and an older short NetBIOS name, `NORTHSTAR`. Every domain also gets its own **domain SID**: the shared front part of every SID issued in that domain. A user's SID is the domain SID plus a RID, exactly the pattern of a local account's SID on one machine, except that the issuer is now the domain rather than a single computer.

Domains can be grouped. A **domain tree** is a parent domain and the child domains under it that share a contiguous DNS name, such as `ad.lab.test` with a child `eu.ad.lab.test`. A **forest** is the top-level container: one or more domain trees that share a single schema, a single configuration (the forest-wide record of its domains, sites and domain controllers) and a global catalog, with automatic two-way trust between all of their domains (each domain accepts logons that the others have checked; *Trusts and certificate services* covers trusts).

Two of those shared pieces matter for security:

- The **schema** is the forest-wide definition of every object class (user, group, computer) and every attribute an object may have. Changing it changes every domain in the forest, so the group that can modify it, Schema Admins, is extremely powerful.
- The **global catalog** is a partial, read-only copy of every object in every domain of the forest, held on chosen domain controllers so a search can find an object anywhere in the forest without asking each domain.

Microsoft's guidance is explicit that the *forest, not the domain, is the security boundary*. Its AD DS design guidance says domain owners "have authority over the entire domain as well as access to all other domains in the forest." An administrator of any domain in a forest can, with enough effort, take over the others, because they share the schema, the configuration and the trust between them. If two parts of an organization must truly be isolated from each other's administrators, they need separate forests. A separate domain inside the same forest is an administrative convenience, not a wall.

An analogy: a forest is a company, each domain is a branch office with its own staff list, and the schema is the company's official form for "what an employee record contains." Branch managers run their own lists, but anyone who can rewrite the company form, or who controls headquarters, controls every branch.

### Privileged groups at the top

Some groups exist in every domain with a fixed RID, just as built-in local groups have well-known SIDs. Two matter more than any others:

- **Domain Admins** (RID 512) is the group whose members administer one domain. By default it is placed in the Administrators group of every computer that joins the domain, so its members are local administrators everywhere.
- **Enterprise Admins** (RID 519, in the forest root domain only) has administrative rights across every domain in the forest.

Domain Users (RID 513) is the opposite end: every normal account in the domain is a member. Membership in the first two is the "prize" that the 2024 joint guidance says attackers race toward, which is why the rest of this module keeps coming back to them. Microsoft also protects these groups and their members: a background process regularly reapplies the permissions stored on a special object called AdminSDHolder to those groups and accounts, overwriting any change made directly on a group or account.

### Worked example: reading Northstar's directory

You can't run a domain controller in the course lab, so this example uses a small **teaching model** of a domain written in standard-library Python. It is not Active Directory; it models how AD names objects and issues SIDs, so you can see the structure working. The model, `addir.py`, gives each object a DN, a SID made of Northstar's lab domain SID plus a RID, and, for groups, a type and scope. Its `tokengroups()` function follows nested group membership; you'll use it in the second worked example.

This block makes and enters the lesson folder and creates `addir.py`:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/active-directory && cd ~/m11lab/active-directory
# Write addir.py: a teaching model of an AD domain (objects with DNs and SIDs, nested groups) that prints names and token groups
cat > addir.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of an Active Directory domain (not AD itself).

Objects have a DN, a SID (domain SID + RID) and, for groups, a type and scope.
tokengroups() walks nested membership the way a DC builds a logon token.
"""
DOMAIN = "DC=ad,DC=lab,DC=test"
DOMAIN_SID = "S-1-5-21-1000000001-2000000002-3000000003"   # lab value

objs = {}
def add(cn, ou, cls, rid, **kw):
    dn = f"CN={cn},{ou},{DOMAIN}" if ou else f"CN={cn},{DOMAIN}"
    objs[cn] = dict(dn=dn, cls=cls, sid=f"{DOMAIN_SID}-{rid}", member_of=[], **kw)

# well-known domain RIDs: 512 Domain Admins, 513 Domain Users, 519 Enterprise Admins
add("Domain Admins",  "CN=Users", "group", 512, type="security", scope="global")
add("Domain Users",   "CN=Users", "group", 513, type="security", scope="global")
add("Enterprise Admins", "CN=Users", "group", 519, type="security", scope="universal")
add("GG-Analysts",    "OU=Groups,OU=Northstar", "group", 1201, type="security", scope="global")
add("GG-Helpdesk",    "OU=Groups,OU=Northstar", "group", 1202, type="security", scope="global")
add("DL-FS01-Research-Read", "OU=Groups,OU=Northstar", "group", 1301, type="security", scope="domain local")
add("DL-FS01-Research-Modify", "OU=Groups,OU=Northstar", "group", 1302, type="security", scope="domain local")
add("All-Staff-Mail", "OU=Groups,OU=Northstar", "group", 1401, type="distribution", scope="universal")
add("jlee",   "OU=Staff,OU=Northstar", "user", 1105)
add("pwalsh", "OU=Staff,OU=Northstar", "user", 1106)
add("jdoe",   "OU=Staff,OU=Northstar", "user", 1107)
add("jdoe-t0","OU=Tier0,OU=Admin",     "user", 1108)

def member(child, parent): objs[child]["member_of"].append(parent)
for u in ("jlee", "pwalsh", "jdoe", "jdoe-t0"): member(u, "Domain Users")
member("jlee", "GG-Analysts"); member("pwalsh", "GG-Analysts"); member("jdoe", "GG-Helpdesk")
member("jlee", "All-Staff-Mail"); member("jdoe", "All-Staff-Mail")
member("GG-Analysts", "DL-FS01-Research-Modify")      # AGDLP: global group into domain local
member("GG-Helpdesk", "DL-FS01-Research-Read")
member("jdoe-t0", "Domain Admins")

def tokengroups(name):
    """Every security group reached through nested membership (distribution groups never count)."""
    seen, stack = [], list(objs[name]["member_of"])
    while stack:
        g = stack.pop(0)
        if g in seen: continue
        seen.append(g); stack.extend(objs[g]["member_of"])
    return [g for g in seen if objs[g]["type"] == "security"], [g for g in seen if objs[g]["type"] != "security"]

if __name__ == "__main__":
    print("dn :", objs["jlee"]["dn"]); print("sid:", objs["jlee"]["sid"]); print()
    for u in ("jlee", "jdoe", "jdoe-t0"):
        sec, other = tokengroups(u)
        print(f"{u}: token groups ->")
        for g in sec: print(f"    {objs[g]['sid']:<48} {g} ({objs[g]['scope']})")
        if other: print(f"    not in token (distribution): {', '.join(other)}")
PY
```

A few pieces of the code are new. In `add()`, `**kw` collects any extra named arguments, such as `type="security", scope="global"`, into a dictionary, and `dict(dn=dn, ..., **kw)` builds one dictionary from the named values plus those extras. `objs[cn] = dict(...)` stores that dictionary in `objs` under the object's name, so `objs["jlee"]["dn"]` reads Jordan Lee's (`jlee`) DN. `member()` appends a parent group to a child's `member_of` list. In `tokengroups()`, `stack` is a to-do list of groups to visit: `stack.pop(0)` removes and returns its first item, `stack.extend(...)` adds that group's own parent groups to the end, and the `seen` list remembers groups already visited, so a loop of groups can't run forever. The function returns two lists at once (a tuple), and `sec, other = tokengroups(u)` unpacks them into two variables. In the f-string, `:<48` pads the SID to 48 characters, left-aligned, so the group names line up in a column. Finally, `if __name__ == "__main__":` runs the block under it only when you run `addir.py` directly, not when another script imports it.

The script prints the account `jlee` first and then three users' token groups. Run it and keep only the first two lines, which describe `jlee` (`head -2` passes on only the first two lines of its input):

**Linux**

```bash
# Run it and keep the first two lines of output
python3 addir.py | head -2
```

```text
dn : CN=jlee,OU=Staff,OU=Northstar,DC=ad,DC=lab,DC=test
sid: S-1-5-21-1000000001-2000000002-3000000003-1105
```

Read the DN from left to right, most specific first, as in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5): the object `jlee` sits in the organizational unit `Staff`, inside `Northstar`, in the domain whose DNS name is `ad.lab.test` (each `DC=` is one DNS label). Now the SID: `S-1-5-21-1000000001-2000000002-3000000003` is the domain SID, shared by every account in `ad.lab.test`, and `1105` is Jordan's RID. (The domain SID is a made-up lab value, the same one Module 7 used for the machine SID.) A second domain in the forest would have a different domain SID, so a SID tells you which domain issued an account.

On a real domain-joined Windows machine you'd use the Active Directory module for Windows PowerShell. It comes with the Remote Server Administration Tools (RSAT), Microsoft's optional tools for managing server roles such as AD DS from another computer. `Get-ADUser` fetches one user object, and `-Properties` names attributes to fetch beyond its default set. The equivalent lookup is:

**Windows PowerShell**

```powershell
# On a real domain: show jlee's account with its distinguished name and SID
Get-ADUser jlee -Properties DistinguishedName, SID
```

This needs a domain and the RSAT Active Directory module, which the course lab doesn't have, so its output isn't shown. It returns the same two facts the model printed: where the object lives and which SID the domain issued it.

### Check your understanding

1. Northstar wants to give its European office its own administrators who must never be able to touch the US office's accounts. A colleague proposes a child domain, `eu.ad.lab.test`, in the same forest. Does that meet the requirement? Why or why not?
2. Two SIDs are `S-1-5-21-1000000001-2000000002-3000000003-512` and `S-1-5-21-1000000001-2000000002-3000000003-1105`. What do they have in common, and what does the last number of the first one tell you?
3. Why is a domain controller treated as more sensitive than an ordinary file server, even if both run the same version of Windows Server?

## Organizational units and groups

### The problem

A directory with 700 objects needs two different kinds of organization. Administrators need to say "these computers get this configuration" and "the help desk may reset passwords for these users." And resource owners need to say "these people may read this share." Mixing the two jobs into one structure makes both of them fail. Active Directory separates them: organizational units arrange objects for administration, and groups collect identities for access.

### Organizational units versus groups

You met **organizational units** in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5) as containers in a directory tree. In Active Directory they have two administrative jobs: you link Group Policy to them (*Group Policy*), and you delegate control over them, for example "Helpdesk may reset passwords on objects in `OU=Staff`." An object lives in exactly one container at a time, usually an OU. Some live in built-in containers that aren't OUs: default groups such as Domain Admins sit in `CN=Users`, which is why their DNs in the model read `CN=Domain Admins,CN=Users,...`.

An OU is not a security principal. It has no SID, so you can't put an OU on a file's access control list. To grant access you use a group. A group can contain users, computers and other groups from many OUs, and one user can be in many groups. OUs answer *how is this managed?* Groups answer *who may access this?*

### Group types and scopes

Active Directory has two group types:

- A **security group** has a SID and can be granted permissions. When a user logs on, the domain controller puts the SIDs of every security group the user belongs to into their token, the same access token you saw in [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2).
- A **distribution group** has no security role at all. It exists for email lists and never appears in a token, so it can't grant access to anything.

Every group also has a **group scope**, which controls what it can contain and where it can be used:

| Scope | Can contain | Can be granted permissions on |
| --- | --- | --- |
| Domain local | Accounts and global groups from any domain in the forest or a trusted domain; universal groups from the same forest; other domain local groups from its own domain only | Resources in its own domain only |
| Global | Accounts and other global groups from its own domain only | Resources in any domain in the forest, or in a domain or forest that trusts it |
| Universal | Accounts, global groups and other universal groups from any domain in the forest (never domain local groups) | Resources in any domain in the forest, or in a forest that trusts it |

Universal group membership is stored in the global catalog, so changes to it replicate forest-wide; that's one reason designs keep universal groups few and stable.

### Nesting and AGDLP

A **nested group** is a group that is a member of another group. Nesting is how Active Directory scales: instead of adding 40 analysts to 12 shares, you add them to one group and put that group where it's needed. Microsoft's long-standing pattern for this is **AGDLP**: put **A**ccounts into **G**lobal groups by role (who they are), put those global groups into **D**omain **L**ocal groups by resource (what they need), and grant **P**ermissions only to the domain local groups. Role groups change when people change jobs; resource groups change when a share changes; neither has to know about the other.

Nesting has a cost: membership becomes indirect. A user's effective rights come from every group reached by following memberships upward, and nobody sees that chain on the user's account page. That is exactly how administrators get created by accident.

The picture shows the AGDLP chain the worked example below builds, and why a distribution group can't take part in it.

![AGDLP in four steps: the account jlee goes into the global group GG-Analysts, GG-Analysts goes into the domain local group DL-FS01-Research-Modify, and only that domain local group appears in the research share's ACL with Modify. A distribution group such as All-Staff-Mail isn't security-enabled, so its SID never reaches the token and an ACL entry for it grants nothing.](assets/11-01-agdlp.svg)

### Worked example: whose token, and who is really an admin?

The teaching model resolves nested membership the same basic way a domain controller does when it builds a logon token: start from the user's direct groups, follow each group's own memberships upward, collect every security group, and ignore distribution groups. A real token holds more than the model prints: the user's own SID, well-known SIDs such as Authenticated Users (S-1-5-11), and any old SIDs kept in the account's SID history (*Trusts and certificate services* covers that). The model also takes one shortcut you shouldn't carry into real AD: it stores Domain Users as an ordinary membership. Real AD records it as the user's primary group, in the `primaryGroupID` attribute (513 for Domain Users), and leaves it out of the user's `memberOf` attribute, so a tool that reads only `memberOf` misses it, even though the logon token includes it. This block runs `addir.py` again and shows everything after the first three lines (the DN, the SID and a blank line you already saw; `tail -n +4` prints its input starting at line 4):

**Linux**

```bash
# Run it and print from line 4 to the end (tail -n +4)
python3 addir.py | tail -n +4
```

```text
jlee: token groups ->
    S-1-5-21-1000000001-2000000002-3000000003-513    Domain Users (global)
    S-1-5-21-1000000001-2000000002-3000000003-1201   GG-Analysts (global)
    S-1-5-21-1000000001-2000000002-3000000003-1302   DL-FS01-Research-Modify (domain local)
    not in token (distribution): All-Staff-Mail
jdoe: token groups ->
    S-1-5-21-1000000001-2000000002-3000000003-513    Domain Users (global)
    S-1-5-21-1000000001-2000000002-3000000003-1202   GG-Helpdesk (global)
    S-1-5-21-1000000001-2000000002-3000000003-1301   DL-FS01-Research-Read (domain local)
    not in token (distribution): All-Staff-Mail
jdoe-t0: token groups ->
    S-1-5-21-1000000001-2000000002-3000000003-513    Domain Users (global)
    S-1-5-21-1000000001-2000000002-3000000003-512    Domain Admins (global)
```

Walk through Jordan. Nobody added Jordan to `DL-FS01-Research-Modify`; Jordan is in `GG-Analysts` (the role), and that global group is a member of the domain local group that holds the share permission. That's AGDLP working: the `-1302` SID lands in `jlee`'s token through one level of nesting, so the file server's ACL grants Modify. Jordan is also on the `All-Staff-Mail` distribution list, but it carries no SID into the token, so it grants nothing. Notice too that Northstar's administrator has two accounts: `jdoe` for daily work, with ordinary groups, and `jdoe-t0` for domain administration. You'll see why in *Service accounts and administrative tiers*.

Now the dangerous side of nesting. A help-desk ticket asks for "helpdesk to manage the backup server." Someone takes a shortcut: they create `GG-Backup-Operators`, put `GG-Helpdesk` in it, and, to make a permissions error go away, put `GG-Backup-Operators` into Domain Admins. A second script, `whoisda.py`, imports the model from `addir.py` and asks the question that matters: who ends up in Domain Admins at any depth, before and after the shortcut? This block creates it in the same folder:

**Linux**

```bash
# Write whoisda.py: lists everyone who ends up in Domain Admins through nested groups, after a shortcut nests a help desk group into it
cat > whoisda.py <<'PY'
from addir import objs, add, member

def effective_members(group):
    """Everyone who ends up in `group`, however deep the nesting (like Get-ADGroupMember -Recursive)."""
    found, frontier = set(), {group}
    while frontier:
        nxt = set()
        for name, o in objs.items():
            if set(o["member_of"]) & frontier and name not in found:
                found.add(name); nxt.add(name)
        frontier = nxt
    return sorted(n for n in found if objs[n]["cls"] == "user")

print("before:", effective_members("Domain Admins"))
# a ticket asks for "helpdesk to manage the backup server"; someone takes a shortcut
add("GG-Backup-Operators", "OU=Groups,OU=Northstar", "group", 1203, type="security", scope="global")
member("GG-Helpdesk", "GG-Backup-Operators")
member("GG-Backup-Operators", "Domain Admins")
print("after :", effective_members("Domain Admins"))
PY
```

How it works: `from addir import objs, add, member` runs the top-level code of `addir.py`, which builds the directory, but not its `if __name__ == "__main__":` block, so nothing from `addir.py` prints. `effective_members()` works downward from a group, one depth at a time. `frontier` is the set of names found at the current depth, starting with the group itself. For each object, `set(o["member_of"]) & frontier` is a set intersection: the groups that are in both the object's `member_of` list and the frontier. If that isn't empty, the object is a member at this depth, so it goes into `found` and into the next frontier. The loop stops when a depth finds nobody new, and `sorted(n for n in found if ...)` returns the user names among everything found, in alphabetical order.

Run it:

**Linux**

```bash
# Run it
python3 whoisda.py
```

```text
before: ['jdoe-t0']
after : ['jdoe', 'jdoe-t0']
```

Nobody touched `jdoe`'s account, and Domain Admins' direct member list grew by one innocent-looking group. But Joe Doe's (`jdoe`) everyday account, the one that reads email and browses the web, is now a domain administrator through two levels of nesting. If that account is phished, the attacker owns the domain. This is why reviews always expand membership recursively. On a real domain the command is:

**Windows PowerShell**

```powershell
# On a real domain: list every member of Domain Admins, following nested groups (-Recursive), by account name
Get-ADGroupMember "Domain Admins" -Recursive | Select-Object SamAccountName
```

It needs a domain and the RSAT module, so no output is shown here. `-Recursive` follows every nested group and lists the accounts at the bottom, users and computers, not the groups in between; `Select-Object SamAccountName` keeps only each account's short logon name, such as `jdoe`. `whoisda.py` keeps only users because the model has no computer accounts. In a real review a computer account in Domain Admins matters just as much, so don't filter it out.

### Check your understanding

4. Northstar wants the help desk to reset passwords for staff but not for administrators. Should that be done with an OU or a group, and why?
5. A share grants Modify to the distribution group `Research-Team`, and its members get "access denied." Explain to the administrator why, and the fix.
6. Using AGDLP, where would you add a new analyst so they can modify the research share on `fs01`, and why not directly to the share's ACL?

## Common mistakes

**Treating a domain as a security boundary.** A child domain in the same forest shares the schema, configuration and trust with every other domain. Real isolation from another team's administrators needs a separate forest.

**Reading only direct group membership.** Domain Admins' own member list can look clean while nested groups put dozens of people in it. Always expand membership recursively before saying who is privileged.

**Granting permissions to users or OUs.** OUs have no SID, so they can't be on an ACL at all, and granting to individual users makes access impossible to review. Grant to domain local groups and manage membership through role groups.

**Using an admin account for daily work.** A Domain Admin who reads email with that account turns every phishing link into a domain compromise. Keep a separate, ordinary daily account.

**Forgetting distribution groups can't secure anything.** They're mailing lists. If access depends on one, the access silently fails, and someone "fixes" it by granting far more than needed.

## Try it

This takes about 40 minutes, in your WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest; both behave the same here). You need `python3` only: no root, no install, and nothing touches a network. Every part runs in `~/m11lab/active-directory`, which holds `addir.py` and `whoisda.py` from the worked examples. Parts 1 to 5 use the terminal; parts 6 and 7 are written reasoning about the real Windows side and about design. Write your answers down, then compare them with "Check your answers."

**Part 1: Check your lab folder.**

Purpose: make sure the files from the worked examples are there before you build on them.

Do: work in the lesson folder and list the two scripts.

**Linux**

```bash
# Move into the lab folder and confirm both scripts are there
cd ~/m11lab/active-directory && ls addir.py whoisda.py
```

```text
addir.py
whoisda.py
```

Expected: both file names, and no error.

If it differs: `No such file or directory` means a file is missing or the folder doesn't exist. Run the `addir.py` block from "Worked example: reading Northstar's directory" (it creates the folder and enters it) and the `whoisda.py` block from "Worked example: whose token, and who is really an admin?", then repeat this part.

**Part 2: Read a DN and a SID from the model.**

Purpose: practice reading where an object lives and which domain issued its SID.

Do: print the DN of the admin account `jdoe-t0` and the SID of the Domain Admins group. `python3 -c` runs the quoted Python code; `import addir` loads the model without running its `__main__` block.

**Linux**

```bash
# Print jdoe-t0's distinguished name and the Domain Admins SID from the model
python3 -c 'import addir; print(addir.objs["jdoe-t0"]["dn"]); print(addir.objs["Domain Admins"]["sid"])'
```

```text
CN=jdoe-t0,OU=Tier0,OU=Admin,DC=ad,DC=lab,DC=test
S-1-5-21-1000000001-2000000002-3000000003-512
```

Expected: two lines. On the first, name each OU from the most specific outward and the domain's DNS name. On the second, split the domain SID from the RID and say which group that RID always belongs to.

If it differs: `ModuleNotFoundError: No module named 'addir'` means you aren't in the lesson folder; go back to Part 1. A `KeyError` means a name was mistyped (names are case-sensitive).

**Part 3: Compare Pat's token with Jordan's.**

Purpose: see that only security groups reach a token, using a user the script never printed.

Do: ask the model for `pwalsh`'s token without editing anything. The function returns a tuple of two lists: security groups, then distribution groups.

**Linux**

```bash
# Print every security group in pwalsh's token
python3 -c 'import addir; print(addir.tokengroups("pwalsh"))'
```

```text
(['Domain Users', 'GG-Analysts', 'DL-FS01-Research-Modify'], [])
```

Expected: compare the two lists with `jlee`'s lines in the second worked example's output and explain the one difference.

If it differs: if Pat Walsh's (`pwalsh`) security groups don't match Jordan's, your `addir.py` no longer matches the lesson. Rerun its block to recreate it (this overwrites any edits you made).

**Part 4: Add a new analyst the AGDLP way.**

Purpose: show that a role group grants resource access through nesting, without touching the resource group.

Do: create `kpatel.py`, which imports the model, adds `kpatel` (RID 1109) to Domain Users and to `GG-Analysts` only, and prints kpatel's token groups. It leaves `addir.py` unchanged.

**Linux**

```bash
# Write kpatel.py: adds a new user to the model and prints the groups in that user's token
cat > kpatel.py <<'PY'
from addir import objs, add, member, tokengroups

add("kpatel", "OU=Staff,OU=Northstar", "user", 1109)
member("kpatel", "Domain Users")
member("kpatel", "GG-Analysts")      # the role group only, never the DL group
sec, other = tokengroups("kpatel")
for g in sec:
    print(objs[g]["sid"], g)
print("distribution:", other)
PY
# Run it
python3 kpatel.py
```

```text
S-1-5-21-1000000001-2000000002-3000000003-513 Domain Users
S-1-5-21-1000000001-2000000002-3000000003-1201 GG-Analysts
S-1-5-21-1000000001-2000000002-3000000003-1302 DL-FS01-Research-Modify
distribution: []
```

Expected: one line per security group, each with its SID, then the distribution list. Find `DL-FS01-Research-Modify` and say how kpatel reached it.

If it differs: if `DL-FS01-Research-Modify` is missing, check that `addir.py` still has the line `member("GG-Analysts", "DL-FS01-Research-Modify")`, or recreate it as in Part 3.

**Part 5: Remove the dangerous shortcut.**

Purpose: fix the accidental admin path without deleting the help desk's backup group.

Do: make a fixed copy of `whoisda.py`. The `sed` command copies the file but deletes every line matching the pattern between the slashes (the final `d` means delete), here the one line that nests `GG-Backup-Operators` in Domain Admins. `grep -c` then counts the lines that still mention Domain Admins, and the last command runs the copy.

**Linux**

```bash
# Make whoisda_fixed.py without the line that nested the backup group into Domain Admins (sed /pattern/d deletes it)
sed '/member("GG-Backup-Operators", "Domain Admins")/d' whoisda.py > whoisda_fixed.py
# Count the lines that still mention Domain Admins
grep -c 'Domain Admins' whoisda_fixed.py
# Run the fixed copy
python3 whoisda_fixed.py
```

```text
2
before: ['jdoe-t0']
after : ['jdoe-t0']
```

Expected: the count covers only the two `print` lines, and the `before` and `after` lines both list only `jdoe-t0`. The original `whoisda.py` is unchanged, so you can run both and compare.

If it differs: if `after` still lists `jdoe`, the pattern didn't match; compare its quotes and spaces with that line in `whoisda.py`.

**Part 6: Read the real Windows side.**

Purpose: connect the model to what a real review would show, without a domain.

Do: no command. Using this lesson's text, answer: (a) On a real domain with the shortcut in place, would `Get-ADGroupMember "Domain Admins" -Recursive | Select-Object SamAccountName` list Joe? Would it list `GG-Backup-Operators` itself? (b) If you read Joe's `memberOf` attribute in real AD, would Domain Users be in it? (c) What kind of account could a real recursive listing show that `whoisda.py` never would?

Expected: three short answers, each backed by a sentence in the lesson.

If it differs: reread the start of "Worked example: whose token, and who is really an admin?" and the paragraph after the `Get-ADGroupMember` block.

**Part 7: Pick the structure and the scope.**

Purpose: practice the design decisions: forest or domain, and which group scope.

Do: no command. Northstar builds a separate forest for a partner lab and connects it with a forest trust (*Trusts and certificate services* covers those) so the partner's analysts, collected in a global group in their own forest, can read the research share on `fs01` in `ad.lab.test`. (a) Which existing group in `ad.lab.test` should receive the partner's global group, and why that scope? (b) Could the partner's global group go into `GG-Analysts` instead? (c) Why a separate forest rather than a child domain, if the partner's administrators must never control Northstar's accounts?

Expected: answers that point to rows of the scope table and to the forest boundary.

If it differs: compare your answer row by row with the table in "Group types and scopes".

## Summary

- AD DS is a shared directory of users, computers and groups, stored and served by domain controllers; owning a writable domain controller means owning the domain.
- A domain shares one database and one domain SID; every account's SID is the domain SID plus a RID.
- A forest groups domains under one schema, configuration and global catalog, and the forest, not the domain, is the security boundary.
- Domain Admins (RID 512) and Enterprise Admins (RID 519) are the top privileged groups and the usual target of attacks.
- OUs organize objects for Group Policy and delegation; groups collect identities for access. OUs have no SID.
- Security groups carry SIDs into the logon token; distribution groups are mail lists and grant nothing.
- Group scope (domain local, global, universal) controls membership and where a group can be used; AGDLP keeps roles and resources apart.
- Nested membership is resolved recursively, so always expand it before deciding who is privileged.

### Key terms

- **Active Directory Domain Services (AD DS):** Microsoft's directory service: a database of users, computers, groups and policies, plus the servers that store it and answer requests.
- **Domain controller:** A Windows Server running AD DS that holds a copy of the directory (writable, except on a read-only domain controller) and handles logons, lookups and tickets.
- **Active Directory domain:** Users, computers and groups that share one directory database, one set of domain controllers and one account policy.
- **Domain SID:** The shared front part of every SID a domain issues; an account's SID is the domain SID plus a RID.
- **Domain tree:** A parent domain and its child domains sharing a contiguous DNS name.
- **Forest:** One or more domain trees sharing one schema, configuration and global catalog; Active Directory's security boundary.
- **Schema:** The forest-wide definition of every object class and attribute.
- **Global catalog:** A partial, read-only copy of every object in the forest, used for forest-wide searches.
- **Domain Admins:** The group (RID 512) whose members administer a domain and are local administrators on every domain-joined computer by default.
- **Enterprise Admins:** The forest root group (RID 519) with administrative rights in every domain of the forest.
- **Security group:** A group with a SID that can be granted permissions and appears in logon tokens.
- **Distribution group:** A group used only for email; it has no security role and never appears in a token.
- **Group scope:** A group's setting (domain local, global or universal) that controls what it can contain and where it can be used.
- **Nested group:** A group that is a member of another group, passing that group's rights to its members.
- **AGDLP:** The pattern Accounts into Global groups, into Domain Local groups, which receive Permissions.

## Check your answers

1. **No.** A child domain is in the same forest, and the forest is the security boundary. Its administrators share the schema, configuration and automatic trust with the US domain, so a determined administrator could reach the other domain. Real isolation needs a separate forest.
2. **They share the domain SID `S-1-5-21-1000000001-2000000002-3000000003`, so the same domain issued both.** The RID `512` is the well-known RID of Domain Admins, so the first SID is that domain's Domain Admins group.
3. **Because a writable one holds the whole directory, including every account's password-derived secrets, and answers every logon.** Whoever controls a domain controller can read or change any account, so it is as sensitive as the domain itself; a file server only holds its own data.
4. **Both, used for different jobs, but the restriction itself comes from the OU.** Put staff accounts in `OU=Staff` and admin accounts elsewhere (for example `OU=Admin`), then delegate the password-reset right on `OU=Staff` only, to the Helpdesk group. Delegation is set on OUs; the group says who receives it.
5. **A distribution group isn't security-enabled, so Windows leaves its SID out of everyone's token.** The ACL entry can never match a logged-on user. The fix is a security group (following AGDLP), not a broader grant.
6. **Add the analyst to the global role group `GG-Analysts` only.** That group is already nested in `DL-FS01-Research-Modify`, which holds the permission. Granting the user directly on the ACL bypasses the pattern, scatters access across many ACLs and makes it impossible to review or remove cleanly.

**Try it answers.**

- Part 1: both names print. If you had to rerun the worked-example blocks, you now have the same files the lesson used.
- Part 2: the DN `CN=jdoe-t0,OU=Tier0,OU=Admin,DC=ad,DC=lab,DC=test` puts `jdoe-t0` in the OU `Tier0`, inside `Admin`, in the domain `ad.lab.test`, away from the staff accounts in `OU=Staff`. The SID is the domain SID `S-1-5-21-1000000001-2000000002-3000000003` plus the RID `512`, the well-known RID of Domain Admins in every domain.
- Part 3: Pat gets the same three security groups as `jlee` (Domain Users, GG-Analysts and DL-FS01-Research-Modify, the last through nesting), and the second list is empty. The difference is the distribution list: Jordan is on `All-Staff-Mail` and Pat isn't. It wouldn't change Pat's access either way, because distribution groups never reach the token.
- Part 4: the token lists Domain Users, GG-Analysts and DL-FS01-Research-Modify, and the distribution list is empty. The user `kpatel` reached `DL-FS01-Research-Modify` through one level of nesting: `GG-Analysts` is a member of it. You never added `kpatel` to the resource group, which is AGDLP working.
- Part 5: the count is 2, and both lines list only `jdoe-t0`. In real AD, the backup permissions go to `GG-Backup-Operators` directly on the backup server instead, so the help desk keeps that access without becoming domain administrators.
- Part 6: (a) Yes, Joe appears, through `GG-Helpdesk` and `GG-Backup-Operators`; the groups themselves don't, because `-Recursive` lists only the accounts at the bottom, users and computers. A real domain would also list its built-in Administrator account, a default member of Domain Admins. (b) No: Domain Users is Joe's primary group, recorded in `primaryGroupID`, not in `memberOf`, even though it's in `jdoe`'s token. (c) A computer account: `whoisda.py` keeps only users.
- Part 7: (a) `DL-FS01-Research-Read`. A domain local group can contain global groups from a trusted domain or forest, and it grants permissions in its own domain, where the share is. (b) No: a global group can contain only accounts and global groups from its own domain. (c) The forest is the security boundary: domain owners have access to every domain in their forest, so a child domain's administrators could reach Northstar's accounts.

## Sources and further reading

- Australian Signals Directorate, with CISA, NSA, CCCS, NCSC-NZ and NCSC-UK, [Detecting and mitigating Active Directory compromises](https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF) (September 2024; NSA-hosted copy, read November 2026): AD's role, the 17 techniques, and why privileged access is the priority.
- CISA, [CISA, ASD's ACSC, and Partners Update Guidance on Detecting and Mitigating Active Directory Compromises](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/42acb6e) (September 15, 2026): the update, still 17 techniques, with expanded "Detecting DCSync" and "Shadow Credentials" sections.
- Microsoft Learn, [Appendix C: Protected accounts and groups in Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory): SDProp runs every 60 minutes by default on the PDC emulator and resets protected accounts and groups to AdminSDHolder's permissions.
- Microsoft Learn, [Active Directory Domain Services overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview): domains, forests, schema, global catalog and domain controllers.
- Microsoft Learn, [Active Directory security groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups): group types, scopes and what each scope can contain and where it can be granted permissions, the default groups including Domain Admins and Enterprise Admins, and AdminSDHolder protection of administrative groups.
- Microsoft Learn, [Security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers): domain SIDs, the well-known RIDs 512, 513 and 519, what an access token holds, Authenticated Users, and SID history in tokens.
- Microsoft Learn training, [Define AD DS forests and domains](https://learn.microsoft.com/training/modules/introduction-to-ad-ds/4-define-forests-domains) (updated January 2025; checked November 8, 2026): the forest as a security boundary, automatic trust between a forest's domains, and the domain as an administrative unit whose Domain Admins are in every member computer's local Administrators group.
- Microsoft Learn training, [Decide when to design multiple domains or forests](https://learn.microsoft.com/en-us/training/modules/design-multi-domain-forest-trust/2-decide-multi-domain-multi-forest-structure) (updated July 2026; checked November 8, 2026): a unit that must not share a schema, configuration or Enterprise Admins boundary needs a separate forest; an extra domain gives administrative autonomy, not isolation.
- Microsoft, [AD DS: Read-Only Domain Controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732801%28v=ws.10%29) (Windows Server 2008 documentation): RODCs hold read-only partitions and by default store no user or computer credentials except their own computer account and their own krbtgt account; the Password Replication Policy controls the rest.
- Microsoft Learn, [Flexible Single Master Operations roles in Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-fsmo-roles): the five FSMO roles, which are per forest and per domain, and the PDC emulator's role in password changes, lockouts and forest time.
- Microsoft Learn, [Using the Organizational Domain Forest Model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/using-the-organizational-domain-forest-model) (updated May 2025): domain owners have authority over their domain and access to all other domains in the forest.
- Microsoft Learn, [Microsoft Entra Connect excludes a user's primary group from its group membership](https://learn.microsoft.com/en-us/troubleshoot/azure/entra/entra-id/user-prov-sync/exclude-user-primary-group): a user's primary group is recorded in the PrimaryGroupID attribute instead of the group membership, so tools must query it too.
- Microsoft Learn, [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember): the `-Recursive` parameter returns the members in the hierarchy that have no child objects, that is users and computers.
- Microsoft Learn, [Compare Active Directory to Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/fundamentals/compare): AD DS introduced with Windows 2000.
- Further reading (retired Windows Server 2003 documentation): Microsoft, [Security considerations for trusts](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc755321%28v=ws.10%29): an older, more detailed account of why the forest, not the domain, is the security boundary.

---

[Module 11 overview](00_Module_overview.md)

Next: [Group Policy](11-02_group-policy.md) (Lesson 11.2)
