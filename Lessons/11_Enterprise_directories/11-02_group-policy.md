# Lesson 11.2: Group Policy

Module 11: Enterprise directories · about 95 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

For years, Windows administrators used a Group Policy feature to set the local Administrator password on every computer in a domain at once. It was convenient: one setting, hundreds of machines. The password was stored, encrypted, in an XML file in the domain controllers' shared policy folder, which every user in the domain can read. Microsoft had published the encryption key in its own protocol documentation. Anyone with a domain account could find the file, decrypt the password, and log on as administrator to every machine that policy reached. Microsoft's security bulletin MS14-025 (May 13, 2014, CVE-2014-1812) removed the ability to save new passwords that way, but deliberately left existing files in place, and CISA later listed the flaw as known to be exploited.

That story is about one feature, but its lesson is general. Group Policy is how a domain pushes configuration to every computer and user it manages: password rules, firewall settings, audit policy, scripts, software. That makes it the most powerful defensive tool in an Active Directory network and, in the wrong hands or with the wrong settings, one of the most powerful attack tools. A defender has to answer two questions about it: *which settings actually apply to this machine?* and *who can change them?* This lesson teaches you to answer both.

## Before you start

This lesson builds on these:

- Domains, organizational units (OUs), domain controllers and security groups, from [Active Directory structure](11-01_active-directory.md) (Lesson 11.1). Group Policy is linked to sites, domains and OUs, and filtered with groups.
- Audit policy and advanced audit policy, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5), and security baselines, from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7). Group Policy is the usual way a domain delivers both.
- Least privilege, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3): it applies to who may edit a policy, not just to the settings inside it.
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). You need only `python3`; nothing here needs root or an install. Run the blocks in order in one terminal: the first one creates and enters the lesson folder, `~/m11lab/group-policy`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what a GPO is, where it is stored, and how linking gives it a scope.
- Work out the effective value of a setting on a computer using LSDOU order and link order.
- Predict the effect of Enforced links, Block Inheritance and security filtering.
- Explain when policy applies and refreshes, and name the commands that show what applied.
- Identify the security risks in Group Policy itself: who can edit a GPO, and secrets left in SYSVOL.

## GPO scope and effective policy

### The problem

Northstar has 400 computers. The security team wants every one to lock the screen after a few minutes, disable SMB version 1, block USB storage and keep audit logging on. The lab team needs USB drives on its instrument PCs. Kiosks need no screen lock at all. Configuring each machine by hand is impossible, and the settings drift the moment anyone changes one. What's needed is a way to write settings once, aim them at the right machines, and have the right ones win when two settings disagree.

### Group Policy and GPOs

**Group Policy** is the Windows feature that applies configuration from Active Directory to domain-joined computers and the users who log on to them. Settings are packaged in a **Group Policy Object (GPO)**: a named collection of settings, split into a Computer Configuration half (applied to the machine at startup) and a User Configuration half (applied to the user at logon).

A GPO lives in two places. Its identity and version live in the directory. Its actual settings files live in **SYSVOL**, a shared folder that every domain controller holds and replicates, which every authenticated user in the domain can read. That second fact is the heart of the MS14-025 story: anything written into a GPO is readable by every account in the domain, so a GPO must never contain a secret.

**Group Policy Preferences** is an extension of Group Policy for things like mapped drives, scheduled tasks and local users. It was the feature that stored passwords in SYSVOL before MS14-025; existing preference files with a `cpassword` value are still worth hunting for on old domains.

### Linking gives a GPO its scope

A GPO by itself does nothing. It takes effect through a **GPO link**: an attachment of the GPO to a site, a domain or an OU. Every computer and user object inside that container (and, by inheritance, inside the OUs below it) is in the GPO's scope. One GPO can be linked in many places, and one container can have many GPOs linked.

There is also one Local GPO on every Windows machine, the policy you edit with `gpedit.msc` on a standalone computer, which applies first.

### The order: LSDOU and link order

When several GPOs set the same setting differently, Windows doesn't merge them; it applies them in a fixed order, and the last one to write a setting wins. Microsoft documents the order, usually abbreviated **LSDOU**: the Local GPO first, then GPOs linked to the Site, then the Domain, then each OU from the top of the tree down to the OU that holds the object. Because later wins, a policy linked closer to the object (a lower OU) overrides one linked higher up (the domain). One important exception: account policies, such as password and account lockout rules, take effect for domain accounts only from GPOs linked at the domain. The same settings in a GPO linked to an OU change only the local accounts on the computers in that OU.

Within a single container, several linked GPOs are applied by **link order**: the GPO with link order 1 is applied last, so it has the highest precedence in that container. Administrators move links up and down in the Group Policy Management Console to change this.

Two settings change the normal flow:

- **Block Inheritance** is a setting on a domain or OU that stops GPOs linked higher up (site, domain, parent OUs) from applying to objects inside it. The lab team might set it on `OU=Lab` to escape the company baseline.
- An **Enforced link** is a GPO link marked so that it can't be blocked and can't be overridden from below. Enforced links pass straight through Block Inheritance and are applied last; if several are enforced, the one linked highest wins. If several enforced links sit in the same container, link order still decides there, and link order 1 wins. Security teams use Enforced for settings that must hold everywhere.

Finally, **security filtering** narrows a GPO's scope to a group. By default a GPO applies to Authenticated Users: that group has both Read and Apply group policy permissions on every GPO, and every user and computer account in the domain belongs to it. If you change the filter to a group such as `Kiosk-Computers`, only objects in that group process it, even if many more objects sit in the linked OU. Don't simply delete Authenticated Users, though. Since the June 2016 security update MS16-072, a computer reads the user half of a GPO in its own security context, so a GPO that computers can't read silently stops applying user settings. Keep Read for Authenticated Users (or at least for Domain Computers) and give Apply group policy only to the target group. (WMI filters do something similar based on a machine's properties, such as its operating system version.)

An analogy: think of each GPO as a sheet of clear plastic with some boxes filled in. Lay the sheets down in processing order: the Local GPO first, then the site, the domain and each OU, so the lowest OU's sheet ends up on top of the pile. Looking down through the pile, you see the value on the topmost sheet that has that box filled in. Block Inheritance takes away the sheets for the site, the domain and the parent OUs; Enforced moves a sheet to the very top of the pile.

### When policy applies

Computer settings apply at startup and user settings at logon. After that, Windows refreshes Group Policy in the background: by Microsoft's documentation, every 90 minutes on member computers, plus a random offset of up to 30 minutes so hundreds of machines don't hit the domain controllers at once, and every 5 minutes on domain controllers. Security settings delivered by Group Policy are also reapplied every 16 hours (960 minutes) even if the GPO hasn't changed, which limits how long local tampering with them lasts. A new GPO can therefore take up to two hours to reach a running workstation; `gpupdate /force` on a machine requests a refresh now and reapplies every setting, not only the ones that changed. Some settings don't apply in a background refresh at all: software installation policy is processed only when a computer starts or a user logs on, and folder redirection only at logon. After `gpupdate /force`, those still wait for the next restart or logon.

The settings a machine actually ended up with are its **Resultant Set of Policy (RSoP)**: the effective result after order, blocking, enforcement and filtering have all been applied. The tool for reading it on a real domain member is `gpresult`.

The picture shows the processing order for ws-0142 that the worked example below models, with the two settings that change it.

![Group Policy processing order for ws-0142: Local, then Site, then Domain, then each OU from the top down to OU=Workstations. Each later GPO overwrites earlier settings, so the one closest to the computer wins, unless a link is Enforced, which makes it win over lower links and pass through Block Inheritance.](assets/11-02-lsdou.svg)

### Worked example: working out effective policy

Northstar links GPOs like this: `Default Domain Policy` (link order 2) and `Northstar Baseline` (link order 1) at the domain; `Workstations` at `OU=Workstations`; and at `OU=Lab`, below Workstations, `Lab Exceptions` and `Kiosk Only`, which is security-filtered to the computer `kiosk01`. The lab team has set Block Inheritance on `OU=Lab`.

The course lab has no domain controller, so this example uses a **teaching model** of the precedence rules in standard-library Python, `gporesolve.py`. It is not the Windows Group Policy engine, but it follows the documented rules: LSDOU, link order 1 last, Block Inheritance, Enforced, security filtering. `GPOS` holds each GPO's settings, `CHAINS` lists each computer's containers from the top down with their links, and `resolve()` prints which GPOs applied and the winning value of each setting. This block makes and enters the lesson folder and creates the script:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/group-policy && cd ~/m11lab/group-policy
# Write gporesolve.py: a teaching model that applies GPOs down a computer's OU chain (link order, Enforced, Block Inheritance) and prints the winning settings
cat > gporesolve.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of Group Policy precedence (not the Windows engine).

Order: Local, Site, Domain, then OUs from the top down (LSDOU). Within one
container, link order 1 is applied LAST, so it wins. A later GPO overwrites an
earlier one's value for the same setting. Block Inheritance on an OU drops
everything linked above it, except Enforced links. Enforced links are applied
after everything else, highest container last, so the highest one wins; inside one
container, link order 1 is still applied last. Security filtering
skips a GPO for computers not in its filter group.
"""
GPOS = {
    "Local":                {"screen_lock_minutes": 30},
    "Default Domain Policy":{"screen_lock_minutes": 15, "guest_account": "disabled"},
    "Northstar Baseline":   {"smbv1": "disabled", "screen_lock_minutes": 10, "usb_storage": "blocked"},
    "Workstations":         {"screen_lock_minutes": 5, "rdp": "disabled"},
    "Lab Exceptions":       {"usb_storage": "allowed", "rdp": "enabled"},
    "Kiosk Only":           {"screen_lock_minutes": 0},
}
# containers from top to bottom: (name, [(gpo, link_order, enforced)], block_inheritance)
CHAINS = {
  "ws-0142": [("site:Phoenix", [], False),
              ("domain:ad.lab.test", [("Default Domain Policy", 2, False), ("Northstar Baseline", 1, False)], False),
              ("OU=Northstar", [], False),
              ("OU=Workstations", [("Workstations", 1, False)], False)],
  "ws-lab07": [("site:Phoenix", [], False),
              ("domain:ad.lab.test", [("Default Domain Policy", 2, False), ("Northstar Baseline", 1, False)], False),
              ("OU=Northstar", [], False),
              ("OU=Workstations", [("Workstations", 1, False)], False),
              ("OU=Lab", [("Lab Exceptions", 1, False), ("Kiosk Only", 2, False)], True)],
}
FILTER = {"Kiosk Only": {"kiosk01"}}         # security filtering: only these computers

def resolve(computer, enforce=()):
    applied, effective, winner = [], {}, {}
    chain = CHAINS[computer]
    blocked_from = max((i for i, c in enumerate(chain) if c[2]), default=0)
    normal, forced = [("local", "Local")], []
    for i, (cname, links, _blk) in enumerate(chain):
        here = []                                   # enforced links in this container
        for gpo, order, enf in sorted(links, key=lambda l: -l[1]):    # higher link order first, 1 last
            enf = enf or gpo in enforce
            if enf: here.append((cname, gpo))
            elif i >= blocked_from: normal.append((cname, gpo))
            else: applied.append(f"  skip  {gpo:<22} ({cname}: blocked by inheritance block)")
        forced = here + forced                      # lower containers first, so the highest is applied last
    for cname, gpo in normal + forced:
        if gpo in FILTER and computer not in FILTER[gpo]:
            applied.append(f"  skip  {gpo:<22} ({cname}: security filtering)"); continue
        tag = "ENFORCED" if (cname, gpo) in forced else "apply "
        applied.append(f"  {tag} {gpo:<22} ({cname})")
        for k, v in GPOS[gpo].items(): effective[k] = v; winner[k] = gpo
    print(f"== {computer} " + (f"(enforced: {', '.join(enforce)})" if enforce else ""))
    print("\n".join(applied))
    for k in sorted(effective): print(f"  {k:<20} = {str(effective[k]):<9} from {winner[k]}")

if __name__ == "__main__":
    resolve("ws-0142"); print()
    resolve("ws-lab07"); print()
    resolve("ws-lab07", enforce=("Northstar Baseline",))
PY
```

Here's how the script works, piece by piece:

- Each entry in `CHAINS` is a list of tuples. A tuple `(name, links, block_inheritance)` describes one container, and its last field is a Boolean: `True` if Block Inheritance is set there. Each link is itself a tuple `(gpo, link_order, enforced)`, again with a Boolean last.
- `for i, (cname, links, _blk) in enumerate(chain):` walks the containers from the top down. `enumerate()` hands back a position number `i` (0 for the site) with each item, and the brackets on the left unpack the tuple's three fields into three variables in one step. The underscore at the start of `_blk` is a convention meaning the loop doesn't use that value.
- `blocked_from` is the position of the lowest container with Block Inheritance. `max(..., default=0)` returns the largest position whose third field, `c[2]`, is `True`, or 0 when no container blocks, so nothing is skipped.
- `sorted(links, key=lambda l: -l[1])` sorts one container's links. `key=` names a function that gives each item its sort value; `lambda l: -l[1]` is a one-line function that returns the link order with a minus sign, so link order 2 sorts before link order 1 and link order 1 comes last.
- `normal` collects the GPOs that apply in LSDOU order, starting with the Local GPO. `here` collects the enforced links of one container, and `forced = here + forced` puts them in front of the enforced links from containers above, so the highest container's enforced links are applied last.
- "Later overwrites earlier" is plain dictionary assignment: `effective[k] = v` replaces any value an earlier GPO wrote for the same key, and `winner[k] = gpo` records which GPO wrote it last.
- `f"{gpo:<22}"` is an f-string format spec: `<22` left-aligns the value in a 22-character column, which is why the output lines up.
- `if __name__ == "__main__":` runs the three demo cases only when you run the file directly. When another command imports the file, as `python3 -c 'from gporesolve import resolve; ...'` does below, only the definitions load, and nothing prints until you call `resolve()`. `python3 -c` runs the Python code inside the quotes; the import works because you're standing in the folder that holds `gporesolve.py`.
- `enforce=("Northstar Baseline",)` passes a tuple of GPO names to treat as enforced for that run, as if you'd ticked Enforced on those links. The trailing comma is what makes it a one-item tuple; without it you'd pass a plain string.

Where the model differs from real Group Policy, so you don't carry a wrong rule away:

- Real security filtering is a permission check: a user or computer processes a GPO only if it has both Read and Apply group policy on it. The model just looks the computer's name up in `FILTER`. WMI filters, disabled links and the User Configuration half of a GPO aren't modeled.
- Real kiosk GPOs often also turn on loopback processing, which applies the user settings of the GPOs that reach the computer to whoever logs on, in merge mode (added after the user's own GPOs, so they win) or replace mode (the user's own GPOs are ignored). The model has only computer settings.
- The model keeps the Local GPO when Block Inheritance is set. Microsoft's "Group Policy processing" page words Block Inheritance as also stopping settings from the local level, while the same page and the Group Policy Management Console describe it as blocking GPOs linked to sites, domains and parent OUs. The course lab has no domain member to test this on, so treat the 30-minute fallback you'll see below as the model's choice and check it with `gpresult` on a real domain member before relying on it.
- The model doesn't know the account-policy exception from "The order: LSDOU and link order": it would let an OU-linked GPO change a domain password rule, which real Active Directory doesn't.

Running `python3 gporesolve.py` prints three blocks, one per case. Here you'll call `resolve()` for one case at a time, so each output sits next to its explanation. The first case is an ordinary workstation, `ws-0142`, in `OU=Workstations`:

**Linux**

```bash
# Resolve the policy for workstation ws-0142
python3 -c 'from gporesolve import resolve; resolve("ws-0142")'
```

```text
== ws-0142
  apply  Local                  (local)
  apply  Default Domain Policy  (domain:ad.lab.test)
  apply  Northstar Baseline     (domain:ad.lab.test)
  apply  Workstations           (OU=Workstations)
  guest_account        = disabled  from Default Domain Policy
  rdp                  = disabled  from Workstations
  screen_lock_minutes  = 5         from Workstations
  smbv1                = disabled  from Northstar Baseline
  usb_storage          = blocked   from Northstar Baseline
```

Read it top to bottom as the order of application. The Local GPO sets a 30-minute screen lock; the Default Domain Policy overwrites it with 15; `Northstar Baseline` (link order 1, so applied after Default Domain Policy in the same container) overwrites it with 10; then `Workstations`, linked lower, overwrites it with 5. The last writer wins, so the effective screen lock is 5 minutes, "from Workstations." Settings only one GPO touches, like SMBv1, simply come from that GPO.

The second case is a lab instrument PC, `ws-lab07`, in `OU=Lab`:

**Linux**

```bash
# Resolve the policy for ws-lab07, whose OU blocks inheritance
python3 -c 'from gporesolve import resolve; resolve("ws-lab07")'
```

```text
== ws-lab07
  skip  Default Domain Policy  (domain:ad.lab.test: blocked by inheritance block)
  skip  Northstar Baseline     (domain:ad.lab.test: blocked by inheritance block)
  skip  Workstations           (OU=Workstations: blocked by inheritance block)
  apply  Local                  (local)
  skip  Kiosk Only             (OU=Lab: security filtering)
  apply  Lab Exceptions         (OU=Lab)
  rdp                  = enabled   from Lab Exceptions
  screen_lock_minutes  = 30        from Local
  usb_storage          = allowed   from Lab Exceptions
```

The `skip` lines for blocked GPOs print first because the script decides them while it gathers the links, before it applies anything; the `apply` lines after them are the real order of application. Block Inheritance on `OU=Lab` dropped every GPO linked above it, including the company baseline. `Kiosk Only` is linked in the right OU, but security filtering limits it to `kiosk01`, so `ws-lab07` skips it. Look at what the lab PC lost: SMBv1 and the guest account are no longer disabled by policy, the screen lock fell back to the Local GPO's 30 minutes, and RDP is now enabled. The lab team only wanted USB drives. This is the classic Block Inheritance accident: one exception silently removes every other control.

The security team's fix is to mark the `Northstar Baseline` link as Enforced. The third case reruns the model with that change:

**Linux**

```bash
# Resolve ws-lab07 again with Northstar Baseline set to Enforced
python3 -c 'from gporesolve import resolve; resolve("ws-lab07", enforce=("Northstar Baseline",))'
```

```text
== ws-lab07 (enforced: Northstar Baseline)
  skip  Default Domain Policy  (domain:ad.lab.test: blocked by inheritance block)
  skip  Workstations           (OU=Workstations: blocked by inheritance block)
  apply  Local                  (local)
  skip  Kiosk Only             (OU=Lab: security filtering)
  apply  Lab Exceptions         (OU=Lab)
  ENFORCED Northstar Baseline     (domain:ad.lab.test)
  rdp                  = enabled   from Lab Exceptions
  screen_lock_minutes  = 10        from Northstar Baseline
  smbv1                = disabled  from Northstar Baseline
  usb_storage          = blocked   from Northstar Baseline
```

The enforced baseline passes through the block and is applied last, so SMBv1 is disabled again and the screen lock is 10 minutes. Two details are worth noticing. First, enforcement also overrode the lab's USB exception, because the baseline sets `usb_storage` and an enforced link wins; if the lab truly needs USB, that setting has to move out of the enforced GPO into a narrower one. Second, `rdp` is still enabled: the baseline never sets RDP, and the `Workstations` GPO that does is still blocked. Enforced only wins for settings the enforced GPO actually contains. Defenders who rely on Enforced must put every must-hold setting into the enforced GPO.

On a real domain member you'd confirm the result with:

**Windows PowerShell**

```powershell
# On Windows: summary of the Group Policy applied to this computer (/r), computer part only
gpresult /r /scope computer
# Save the full Resultant Set of Policy report as HTML (/h)
gpresult /h C:\Temp\rsop.html
```

The first prints which GPOs applied and which were filtered out for the computer; the second writes a full HTML report of every effective setting and the winning GPO. Create `C:\Temp` first if it doesn't exist, and add `/f` to overwrite a report that's already there. Without `/scope`, `gpresult` reports on both the computer and the user. The course lab has no domain, but you can see what `gpresult` says on a computer that isn't in one. This is the user-scope report from a standalone Windows 11 PC (the computer scope needs an elevated prompt; names are replaced with `NSLAB-PC` and `learner`):

**Windows PowerShell**

```powershell
# Summary of the policy applied to your user account
gpresult /r /scope user
```

```
RSOP data for NSLAB-PC\learner on NSLAB-PC : Logging Mode
--------------------------------------------------------

OS Configuration:            Standalone Workstation
Site Name:                   N/A
...
USER SETTINGS
--------------
    Last time Group Policy was applied: 10/30/2026 at 8:44:16 AM
    Group Policy was applied from:      N/A
    Domain Name:                        NSLAB-PC
    Domain Type:                        <Local Computer>

    Applied Group Policy Objects
    -----------------------------
        N/A

    The following GPOs were not applied because they were filtered out
    -------------------------------------------------------------------
        Local Group Policy
            Filtering:  Not Applied (Empty)
```

(Lines are trimmed where `...` appears.) Read it against LSDOU. `Standalone Workstation` and `Domain Type: <Local Computer>` mean there's no site, domain or OU, so only the L in LSDOU exists. Even that one did nothing: the Local Group Policy was skipped because it's empty. On a domain member, the same report lists every applied GPO in order and every one that security filtering or an empty setting removed.

### Who can change policy is a security question

Because a GPO's settings run on every machine in its scope, the right to edit a GPO is the right to control those machines. A GPO linked to the Domain Controllers OU can run a script on every domain controller, so whoever can edit it is effectively a domain administrator.

When you review Group Policy, check three things alongside the settings: who has edit rights on each GPO, who can link GPOs to an OU, and whether any file in SYSVOL contains a secret.

Microsoft's security bulletin gave a script to find old `cpassword` preference files; the modern replacement for setting local administrator passwords is Windows LAPS, which gives each machine its own random password. It shipped built into supported Windows versions with the April 11, 2023 updates. It backs the password up either to Active Directory, where access control lists restrict who can read it and the password can also be encrypted, or to Microsoft's cloud directory, Microsoft Entra ID, for devices joined to it ([Entra ID and hybrid identity](11-06_entra-id.md) (Lesson 11.6) covers Entra ID). The older add-on, legacy Microsoft LAPS, is deprecated as of Windows 11 23H2, and newer Windows versions block its installer.

You'll see in *Attacking and defending Active Directory* how attack-path tools treat "can edit a GPO linked to an OU" as an edge that leads to every computer in that OU.

### Check your understanding

1. A colleague can't see why `ws-0142` locks after 5 minutes when the Default Domain Policy says 15. Explain it using LSDOU.
2. The lab team asks for Block Inheritance on `OU=Lab` "just to allow USB drives." What else did `ws-lab07` lose, and what's a better way to give them USB access?
3. A security engineer marks the baseline link Enforced but `rdp` stays enabled on `ws-lab07`. Why, and what would fix it?

## Common mistakes

**Assuming the domain-level GPO wins.** Group Policy applies Local, Site, Domain, then OUs, and the last writer wins, so a GPO linked to a lower OU overrides the domain. Read the order, or run `gpresult`, before saying what applies.

**Using Block Inheritance for a single exception.** It drops every GPO above the OU, including the security baseline. Give the exception its own narrow GPO, or filter the baseline, instead of blocking everything.

**Expecting Enforced to fix settings it doesn't contain.** Enforced only guarantees the settings inside that GPO. If a must-hold setting lives in a different, blocked GPO, it's still lost.

**Putting secrets in Group Policy.** Every authenticated user can read SYSVOL. Passwords in preferences, scripts or files there are readable by the whole domain; use Windows LAPS for local admin passwords.

**Ignoring who can edit GPOs.** Edit rights on a GPO linked to servers or domain controllers are administrative control of those machines. Review GPO permissions as carefully as group membership.

## Try it

This takes about 45 minutes, in your WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest). You need `python3` only: nothing here needs root or an install, so WSL2 and the lab guest behave the same. Every part runs in `~/m11lab/group-policy` and uses `gporesolve.py` from the worked example. Parts 2 and 3 change the script with `sed -i`, which edits a file in place by replacing one exact piece of text with another. Every part that runs the script starts by restoring the clean copy you save in Part 1, so a mistake in one part can't spoil the next. Parts 4 and 5 don't change the file at all: they pass new inputs to `resolve()`.

**Part 1: Get the folder ready.**

Purpose: work in the right folder with an unchanged script, and keep a clean copy to go back to.

Do: run this block.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/group-policy
# Keep an untouched copy to restore before each part
cp gporesolve.py gporesolve.orig.py
# List the folder
ls
```

```text
gporesolve.orig.py
gporesolve.py
```

Expected: `ls` lists `gporesolve.py` and `gporesolve.orig.py`. You may also see a `__pycache__` folder: Python saves a compiled copy of your script there when another command imports it, and it's safe to ignore.

If it differs: if `cd` says there's no such folder, or `cp` can't find `gporesolve.py`, rerun the first **Linux** block of the worked example (the one that starts with `mkdir -p`). It recreates the folder and the script. Then run this part again.

**Part 2: Swap the link order at the domain.**

Purpose: see that link order only decides precedence inside one container and can't beat a GPO linked lower down.

Do: give `Default Domain Policy` link order 1 and `Northstar Baseline` link order 2 in both chains, check the change, and resolve `ws-0142`.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/group-policy
# Start from the untouched copy
cp gporesolve.orig.py gporesolve.py
# Swap the link order of the two domain GPOs in place (-i): Default Domain Policy becomes 1, Northstar Baseline 2
sed -i 's/("Default Domain Policy", 2, False), ("Northstar Baseline", 1, False)/("Default Domain Policy", 1, False), ("Northstar Baseline", 2, False)/' gporesolve.py
# Count the matching lines to confirm the edit (2: one in each machine's chain)
grep -c '("Default Domain Policy", 1, False)' gporesolve.py
# Resolve ws-0142 with the new order
python3 -c 'from gporesolve import resolve; resolve("ws-0142")'
```

```text
2
== ws-0142
  apply  Local                  (local)
  apply  Northstar Baseline     (domain:ad.lab.test)
  apply  Default Domain Policy  (domain:ad.lab.test)
  apply  Workstations           (OU=Workstations)
  guest_account        = disabled  from Default Domain Policy
  rdp                  = disabled  from Workstations
  screen_lock_minutes  = 5         from Workstations
  smbv1                = disabled  from Northstar Baseline
  usb_storage          = blocked   from Northstar Baseline
```

Expected: `grep -c` counts the matching lines and should print `2`, one for each chain. In the `resolve()` output, `Northstar Baseline` is now applied before `Default Domain Policy`. Write down the screen-lock value and the GPO it comes from, and explain why it doesn't change.

If it differs: if `grep -c` prints `0`, the `sed` pattern didn't match, usually because of a typo; `sed` doesn't warn you. Rerun the whole block, which restores the clean copy first. `ModuleNotFoundError: No module named 'gporesolve'` means you aren't in `~/m11lab/group-policy`.

**Part 3: Remove Block Inheritance from OU=Lab.**

Purpose: see what `ws-lab07` gets when the lab OU inherits normally, and compare it with the worked example.

Do: change the last `True` on the `OU=Lab` line to `False`, check it, and resolve `ws-lab07` without enforcement.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/group-policy
# Start from the untouched copy
cp gporesolve.orig.py gporesolve.py
# Turn Block Inheritance off on the lab OU (True becomes False)
sed -i 's/("Kiosk Only", 2, False)], True)/("Kiosk Only", 2, False)], False)/' gporesolve.py
# Confirm the edit
grep -c '("Kiosk Only", 2, False)], False)' gporesolve.py
# Resolve ws-lab07 again
python3 -c 'from gporesolve import resolve; resolve("ws-lab07")'
```

```text
1
== ws-lab07
  apply  Local                  (local)
  apply  Default Domain Policy  (domain:ad.lab.test)
  apply  Northstar Baseline     (domain:ad.lab.test)
  apply  Workstations           (OU=Workstations)
  skip  Kiosk Only             (OU=Lab: security filtering)
  apply  Lab Exceptions         (OU=Lab)
  guest_account        = disabled  from Default Domain Policy
  rdp                  = enabled   from Lab Exceptions
  screen_lock_minutes  = 5         from Workstations
  smbv1                = disabled  from Northstar Baseline
  usb_storage          = allowed   from Lab Exceptions
```

Expected: `grep -c` should print `1`. No GPO is skipped for inheritance any more; `Kiosk Only` is still skipped for security filtering. Write down each effective setting and the GPO it came from.

If it differs: if `grep -c` prints `0`, rerun the block. If you still see `blocked by inheritance block` lines, the change didn't happen: `grep -n 'OU=Lab' gporesolve.py` shows that line with its line number so you can compare it with the worked example.

**Part 4: Add a kiosk without editing the file.**

Purpose: check that security filtering lets the right computer through, and see how a script you import can be given new data for one run.

Do: give `kiosk01` the same chain as `ws-lab07` and resolve it.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/group-policy
# Start from the untouched copy
cp gporesolve.orig.py gporesolve.py
# Give a new computer kiosk01 the same OU chain as ws-lab07 and resolve it
python3 -c 'import gporesolve as g; g.CHAINS["kiosk01"] = g.CHAINS["ws-lab07"]; g.resolve("kiosk01")'
```

```text
== kiosk01
  skip  Default Domain Policy  (domain:ad.lab.test: blocked by inheritance block)
  skip  Northstar Baseline     (domain:ad.lab.test: blocked by inheritance block)
  skip  Workstations           (OU=Workstations: blocked by inheritance block)
  apply  Local                  (local)
  apply  Kiosk Only             (OU=Lab)
  apply  Lab Exceptions         (OU=Lab)
  rdp                  = enabled   from Lab Exceptions
  screen_lock_minutes  = 0         from Kiosk Only
  usb_storage          = allowed   from Lab Exceptions
```

`import gporesolve as g` loads your script under the short name `g`. `g.CHAINS["kiosk01"] = g.CHAINS["ws-lab07"]` adds a new key to the `CHAINS` dictionary, but only in memory for this one run; the file on disk doesn't change.

Expected: `Kiosk Only` is applied this time and the screen lock is `0`. Work out why `Kiosk Only` writes before `Lab Exceptions`, and which settings the kiosk lost to Block Inheritance.

If it differs: `KeyError: 'kiosk01'` means the assignment didn't run before `resolve()`: check that the three statements are separated by semicolons inside one pair of single quotes. If `Kiosk Only` is still skipped, check the name is exactly `kiosk01`, as in `FILTER`.

**Part 5: Two enforced links.**

Purpose: test the two rules for several Enforced links: across containers the highest one wins, and inside one container link order 1 still wins.

Do: run two cases, each with two GPOs treated as enforced.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/group-policy
# Start from the untouched copy
cp gporesolve.orig.py gporesolve.py
# Resolve ws-lab07 with two GPOs Enforced
python3 -c 'from gporesolve import resolve; resolve("ws-lab07", enforce=("Northstar Baseline", "Lab Exceptions"))'
# Resolve ws-0142 with both domain GPOs Enforced
python3 -c 'from gporesolve import resolve; resolve("ws-0142", enforce=("Default Domain Policy", "Northstar Baseline"))'
```

```text
== ws-lab07 (enforced: Northstar Baseline, Lab Exceptions)
  skip  Default Domain Policy  (domain:ad.lab.test: blocked by inheritance block)
  skip  Workstations           (OU=Workstations: blocked by inheritance block)
  apply  Local                  (local)
  skip  Kiosk Only             (OU=Lab: security filtering)
  ENFORCED Lab Exceptions         (OU=Lab)
  ENFORCED Northstar Baseline     (domain:ad.lab.test)
  rdp                  = enabled   from Lab Exceptions
  screen_lock_minutes  = 10        from Northstar Baseline
  smbv1                = disabled  from Northstar Baseline
  usb_storage          = blocked   from Northstar Baseline
== ws-0142 (enforced: Default Domain Policy, Northstar Baseline)
  apply  Local                  (local)
  apply  Workstations           (OU=Workstations)
  ENFORCED Default Domain Policy  (domain:ad.lab.test)
  ENFORCED Northstar Baseline     (domain:ad.lab.test)
  guest_account        = disabled  from Default Domain Policy
  rdp                  = disabled  from Workstations
  screen_lock_minutes  = 10        from Northstar Baseline
  smbv1                = disabled  from Northstar Baseline
  usb_storage          = blocked   from Northstar Baseline
```

Expected: both runs print their `ENFORCED` lines last. On `ws-lab07`, `Lab Exceptions` (enforced at `OU=Lab`) is applied before `Northstar Baseline` (enforced at the domain). On `ws-0142`, both enforced links sit at the domain, and `Northstar Baseline` (link order 1) is applied after `Default Domain Policy` (link order 2). Note where `usb_storage` comes from in the first run and `screen_lock_minutes` in the second.

If it differs: if the `ws-0142` run shows `screen_lock_minutes` from `Default Domain Policy`, your `gporesolve.py` is an older copy that reversed enforced links inside a container. Rerun the first block of the worked example, then Part 1, then this part.

**Part 6: Read the Windows side.**

Purpose: practice turning what the model shows into what a real domain member would report, and reasoning about timing and control. There are no commands to run; write your answers in a notes file.

Do: use the third worked-example case (`ws-lab07` with `Northstar Baseline` enforced) and the sections above to answer these:

- (a) Which kind of prompt do you need on `ws-lab07` to run `gpresult /r /scope computer`, and which GPOs should it list as applied and which as filtered out?
- (b) At 9:00 AM the lab team changes a setting in `Lab Exceptions` and nobody runs a command. By what time at the latest does a running `ws-lab07` pick it up, and what would you run on `ws-lab07` to get it now?
- (c) If the change were a new software installation package instead, would `gpupdate /force` install it straight away?
- (d) Someone with local administrator rights on `ws-0142` switches off an audit policy setting that the baseline sets. If nobody touches the GPO, when does Group Policy put it back?
- (e) The help desk group is given edit rights on `Lab Exceptions`. Which computers can it now control, and what would change if that GPO were linked to the Domain Controllers OU instead?

Expected: five short answers you can check under Part 6 in "Check your answers".

If it differs: reread "When policy applies", the `gpresult` output after the worked example and "Who can change policy is a security question".

**Part 7: Hunt for a preference password in a sample SYSVOL.**

Purpose: practice the defender's check from MS14-025: find Group Policy Preferences files that still hold a `cpassword` value. You build a tiny fake SYSVOL-like folder inside the lab folder; nothing touches a real domain, and the value is an obvious placeholder, not a real encrypted password.

Do: create two sample preference files and search them.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/group-policy
# Make a sample SYSVOL tree with Group Policy Preferences folders for two GPOs
mkdir -p sysvol-sample/Policies/LAB-GPO-1/Machine/Preferences/Groups sysvol-sample/Policies/LAB-GPO-2/User/Preferences/Drives
# Write a sample Groups.xml preference file (lab data)
cat > sysvol-sample/Policies/LAB-GPO-1/Machine/Preferences/Groups/Groups.xml <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<Groups><User name="Administrator"><Properties action="U" userName="Administrator" cpassword="LAB-PLACEHOLDER-NOT-A-REAL-CPASSWORD"/></User></Groups>
XML
# Write a sample Drives.xml preference file (lab data)
cat > sysvol-sample/Policies/LAB-GPO-2/User/Preferences/Drives/Drives.xml <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<Drives><Drive name="S:"><Properties action="U" path="\\files.ad.lab.test\share" letter="S"/></Drive></Drives>
XML
# List every file under the tree (-r) that contains cpassword= (-l: names only), sorted
grep -rl 'cpassword=' sysvol-sample | sort
```

```text
sysvol-sample/Policies/LAB-GPO-1/Machine/Preferences/Groups/Groups.xml
```

`grep -r` searches every file under the folder, `-l` prints only the names of files that match instead of the matching lines, and `sort` puts the names in a fixed order. Real preference files carry more attributes than these two simplified samples, and real GPO folders are named with GUIDs, not `LAB-GPO-1`.

Expected: one path, the `Groups.xml` file under `LAB-GPO-1`. `Drives.xml` holds no password, so it isn't listed.

If it differs: if nothing prints, check that both files exist with `ls -R sysvol-sample`; a heredoc ends only at a line that holds just `XML`. On a real domain this search runs over the domain's SYSVOL share with the script Microsoft published in KB2962486, and only with written authorization. Finding a file is half the job: MS14-025 doesn't delete existing files, so an administrator must remove the preference item and change the exposed password.

## Summary

- Group Policy applies settings from Active Directory to domain computers and users; settings are packaged in GPOs with computer and user halves.
- A GPO's settings live in SYSVOL, which every authenticated user can read, so a GPO must never hold a secret (MS14-025).
- A GPO only applies through a link to a site, domain or OU; that link gives it its scope.
- Order is LSDOU (Local, Site, Domain, OU top-down), and within a container link order 1 applies last; the last writer wins.
- Block Inheritance drops everything linked above an OU; Enforced links pass through it and win, but only for settings they contain.
- Security filtering narrows a GPO to a group; the result on a machine is its Resultant Set of Policy, read with `gpresult`.
- Policy refreshes every 90 minutes plus up to 30 on members and every 5 minutes on domain controllers.
- Edit rights on a GPO are control over every machine in its scope.

### Key terms

- **Group Policy:** The Windows feature that applies configuration from Active Directory to domain-joined computers and their users.
- **Group Policy Object (GPO):** A named collection of computer and user settings that Group Policy applies.
- **SYSVOL:** The shared folder on every domain controller holding GPO files and scripts, readable by every authenticated user.
- **Group Policy Preferences:** A Group Policy extension for items like drives, tasks and local users that once stored passwords in SYSVOL.
- **GPO link:** The attachment of a GPO to a site, domain or OU that puts objects there in its scope.
- **LSDOU:** The processing order Local, Site, Domain, then OUs from the top down; the last setting applied wins.
- **Link order:** The order of GPOs linked to one container; link order 1 is applied last and takes precedence.
- **Block Inheritance:** A domain or OU setting that stops GPOs linked higher up from applying inside it.
- **Enforced link:** A GPO link that can't be blocked or overridden from below.
- **Security filtering:** Restricting a GPO so only members of chosen groups process it.
- **Resultant Set of Policy (RSoP):** The effective settings on a computer or user after all GPOs, order and filters are applied.

## Check your answers

1. **Because `Workstations` is linked to the OU that holds `ws-0142`, and OUs are processed after the domain.** Under LSDOU the domain's 15-minute value is written first and the OU's 5-minute value is written later, and the last writer wins.
2. **It lost every GPO linked above `OU=Lab`: the guest account disable, the SMBv1 block, the 5-minute screen lock from `Workstations` (and the baseline's 10) and the RDP disable, so the screen lock fell back to the Local GPO's 30 minutes and RDP became enabled.** A better way is to leave inheritance alone and give the lab a narrow GPO (or a security-filtered one) that only allows USB storage, linked at `OU=Lab`, while the baseline still applies.
3. **The enforced baseline never sets `rdp`; the GPO that disables RDP (`Workstations`) is still blocked.** Enforced only guarantees the settings inside the enforced GPO. Fix it by putting the RDP setting into the enforced baseline (or enforcing a GPO that contains it).

**Try it answers.**

- Part 1: `gporesolve.py` and `gporesolve.orig.py`, possibly with `__pycache__`. Parts 2 to 6 need nothing else; Part 7 creates its own files.
- Part 2: still `5` from `Workstations`. The domain link order only decides which of the two domain GPOs writes last at the domain level (now Default Domain Policy's 15 beats the baseline's 10), but the OU-linked `Workstations` GPO is applied after the whole domain level and still writes 5 last.
- Part 3: `guest_account = disabled` from Default Domain Policy, `smbv1 = disabled` from Northstar Baseline, `screen_lock_minutes = 5` from Workstations, `rdp = enabled` from Lab Exceptions and `usb_storage = allowed` from Lab Exceptions. Lab Exceptions is linked lowest, so it wins for the two settings it sets; everything else now comes through inheritance.
- Part 4: `Kiosk Only` now applies (it passes the security filter), and `screen_lock_minutes = 0` from Kiosk Only. It has link order 2 at `OU=Lab`, so it runs before Lab Exceptions (link order 1), which doesn't set a screen lock and so can't overwrite it. Like `ws-lab07`, the kiosk lost the domain and Workstations GPOs to Block Inheritance: SMBv1 and the guest account aren't disabled, and RDP is enabled by Lab Exceptions.
- Part 5: on `ws-lab07`, `usb_storage = blocked` from Northstar Baseline. Both links are enforced, and the one in the higher container (the domain) is applied last and wins; `rdp = enabled` still comes from Lab Exceptions because the baseline doesn't set it. On `ws-0142`, `screen_lock_minutes = 10` from Northstar Baseline: inside the domain, link order 1 is applied last even among enforced links, and both enforced GPOs beat the 5 from `Workstations`, which is linked lower but not enforced.
- Part 6: (a) An elevated prompt, because the computer scope needs one. Applied: `Lab Exceptions` and `Northstar Baseline`, plus the Local GPO if it holds settings, as it does in the model. Filtered out: `Kiosk Only`, by security filtering. (b) By about 11:00 AM, once the change has replicated to the domain controller `ws-lab07` uses, because members refresh every 90 minutes plus a random offset of up to 30. `gpupdate /force` on `ws-lab07` applies it now. (c) No. Software installation is processed only when the computer starts or a user logs on, so it waits for the next restart. (d) Within 16 hours: security settings are reapplied every 960 minutes even if the GPO hasn't changed, or sooner if someone runs `gpupdate /force`. (e) Every computer in the GPO's scope: those in `OU=Lab` that pass its filter, here `ws-lab07` and `kiosk01`. Linked to the Domain Controllers OU, the same right would let the help desk run code on every domain controller, which is control of the whole domain.
- Part 7: only `sysvol-sample/Policies/LAB-GPO-1/Machine/Preferences/Groups/Groups.xml`. On a real domain every authenticated user can read such a file and decrypt the value with the key Microsoft published, so it's a finding even if the password was set years ago.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Microsoft Learn, [Group Policy processing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing) (last updated June 16, 2025; checked November 8, 2026): the processing order (local, site, domain, then OUs from parent to child), link order, Enforced, Block Inheritance, security filtering, the 90-minute background refresh with up to 30 minutes' random offset, the 5-minute refresh on domain controllers, Enforced links in one container, software installation and folder redirection only at startup or logon, and loopback processing.
- Microsoft Learn, [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult) and [gpupdate](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpupdate): the `/r`, `/scope`, `/h` and `/f` options, and `/force` reapplying all policy settings.
- Microsoft, [Security Bulletin MS14-025](https://learn.microsoft.com/en-us/security-updates/SecurityBulletins/2014/ms14-025) (May 13, 2014) and [KB2962486](https://support.microsoft.com/kb/2962486): passwords in Group Policy Preferences, removal of the feature, and the need to delete existing files.
- Microsoft Security Response Center, [MS14-025: An update for Group Policy Preferences](https://www.microsoft.com/en-us/msrc/blog/2014/05/ms14-025-an-update-for-group-policy-preferences): preferences stored as XML in SYSVOL and the worst-case domain compromise.
- NIST NVD, [CVE-2014-1812](https://nvd.nist.gov/vuln/detail/CVE-2014-1812): the vulnerability record, listed in CISA's Known Exploited Vulnerabilities catalog.
- Microsoft Learn (archived Windows 10 documentation), [Security policy settings](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/security-policy-settings) (last updated April 19, 2017): security policy settings delivered by Group Policy are applied every 16 hours (960 minutes) even if a GPO hasn't changed. The current "Group Policy processing" page doesn't state the figure.
- Microsoft Learn, [Can't apply user Group Policy settings if computer objects don't have GPO Read permissions](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/cannot-apply-user-gpo-when-computer-objects-dont-have-read-permissions) (last updated February 12, 2026): Authenticated Users has Read and Apply group policy on every GPO by default; since MS16-072 computers retrieve user policy in their own context and need Read.
- Microsoft Support, [MS16-072: Security update for Group Policy: June 14, 2016](https://support.microsoft.com/en-us/kb/3163622): the change of security context and the fix of granting Read to Authenticated Users or Domain Computers.
- Microsoft Learn (archived Windows 10 documentation), [Account Policies](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-policies) (last updated April 19, 2017): account policies are applied at the domain level; set below the domain, they affect only local accounts.
- Microsoft Learn, [Windows LAPS overview](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview) (last updated September 14, 2026): the supported way to manage unique local administrator passwords; built in since the April 11, 2023 updates, backup to Active Directory (with optional encryption) or Microsoft Entra ID, and legacy Microsoft LAPS deprecated as of Windows 11 23H2, with newer versions blocking its installer.
- Further reading (retired Windows Server documentation): Microsoft, [Group Policy Processing (Windows Server technical reference)](https://technet.microsoft.com/library/cc758898.aspx): the older reference for LSDOU order and periodic refresh; and [Applying security settings](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc778512%28v=ws.10%29) (Windows Server 2003), now replaced by the archived Windows 10 "Security policy settings" page listed above for the 16-hour figure.

---

Previous: [Active Directory structure](11-01_active-directory.md) (Lesson 11.1)

[Module 11 overview](00_Module_overview.md)

Next: [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3)
