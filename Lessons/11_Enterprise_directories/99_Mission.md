# Mission 11: Build a small Active Directory lab and close its weakest attack path

Module 11: Enterprise directories

## Briefing

Northstar's security lead has a question nobody can answer: "If one of our people gets phished tomorrow, how far can the attacker get?" Not "is anything misconfigured" (everything is, a little) but "is there a chain from an ordinary account to the keys of the domain?" Your job is to find every such chain in Northstar's directory and break it, starting with the weakest, without breaking the access the business runs on.

You'll work the way defenders with BloodHound work: the directory is an attack graph of users, groups, computers and the domain, with edges like *MemberOf*, *AdminTo*, *HasSession*, *ForceChangePassword*, *GenericWrite*, *GenericAll*, *CanRDP*, *CanKerberoast*, *CanASREPRoast* and *DCSync*. Read each edge as "the left side can do this to the right side": *GenericWrite* on a group lets you change it, including adding yourself as a member; *GenericAll* is full control; *CanRDP* means you can sign in with Remote Desktop; *HasSession* points from a computer to an account whose credentials are left on it; *CanKerberoast* and *CanASREPRoast* are this model's shorthand for "any domain user can get material for this account to crack offline". You find the shortest path from each standard user to Tier 0 (Domain Admins, or DCSync rights on the domain), remove one edge to break it, search again, and repeat until no standard user has any path left.

The model simplifies two things on purpose. Stealing credentials left in a session needs local admin rights on that computer, so a path that goes *CanRDP* then *HasSession* assumes the attacker also finds a way to become admin on a shared PC that everyone can sign in to; BloodHound's own help for *CanRDP* says a privilege escalation may be needed. And in a real domain, Domain Admins is a protected group: every 60 minutes a process called SDProp resets the permissions on protected accounts to match a template object called AdminSDHolder, so a help desk reset right on a Domain Admins member usually only lasts if someone granted it on AdminSDHolder itself.

Two traps are built in. First, breaking one path reveals the next; a single fix is never the end. Second, some edges look alarming but are business-critical: staff are in Domain Users, the help desk resets staff passwords, a shared workstation must accept Remote Desktop, the sync server must replicate, domain controllers replicate with each other, the admins keep their own admin groups and the servers they run, and the service account keeps local admin rights on the server its application runs on (the application owner won't sign off removing them yet).

Those are listed as `must_keep`, and removing one fails the Mission as surely as leaving a path open. Every edge you remove must sit on a live path to Tier 0 at the moment you remove it, so removing decoys or every suspicious-looking edge doesn't pass. And every edge you remove must map to a real change you could make in Active Directory, and you'll write that change down.

The directory is generated from a seed you choose, so your graph differs from everyone else's. It's a model: nothing here touches a real directory, and nothing is downloaded.

**Part 2: a real domain, read from the defender's side.** Part 1's graph is a model. Part 2 builds a small real domain in VirtualBox from Microsoft's free Windows Server 2025 evaluation: one domain controller, the Win11-Eval VM from Module 7 joined to it, two users and a service account. Then you sign in once and find the records that one sign-in leaves: the 4768 and 4769 events on the domain controller and the 4624 events on both machines. Part 2 is detection and hardening only. Nothing in it attacks the domain, requests tickets to crack, or dumps credentials; those skills belong on deliberately vulnerable practice platforms such as Hack The Box or TryHackMe, never on a domain you don't own. Part 2 takes about three hours, most of it waiting for installs. It needs a computer with at least 16 GB of RAM; if yours has less, use the recorded outputs as described at the end.

Plan for two to three hours for Part 1, and about three more if you do Part 2.

## Before you start

This Mission uses the whole module. Reread these if anything below is unfamiliar:

- [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7): attack graphs, breadth-first search, fixing the shortest path first, choke points, and the four credential attacks.
- [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4): gMSAs, the tier model and why sessions on lower-tier machines are edges.
- [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3): why an account with an SPN or without pre-authentication can be attacked offline.
- [Active Directory structure](11-01_active-directory.md) (Lesson 11.1): nested groups and why Domain Admins is the target.
- [Group Policy](11-02_group-policy.md) (Lesson 11.2) and [Entra ID and hybrid identity](11-06_entra-id.md) (Lesson 11.6): delegation on OUs, and why the sync server is Tier 0.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `python3`; nothing here needs `sudo`.

A snapshot is optional: Mission 11 changes nothing outside `~/mission-11`, so deleting that folder resets it.

**Set up the scenario.** First make the folder and work in it. Every command in this Mission runs from `~/mission-11`, so run `cd ~/mission-11` again whenever you open a new terminal:

**Linux**

```bash
# Make the mission folder and move into it
mkdir -p ~/mission-11 && cd ~/mission-11
```

Next, save the script at the end of this section as `mission11.py` in that folder. Use a text editor such as nano (`nano mission11.py`, paste, then Ctrl+O and Enter to save and Ctrl+X to quit), or a heredoc as in the module's lessons. Read it before you run it. Then generate the directory and print the paths. A seed is any whole number you choose:

**Linux**

```bash
# Work in the mission folder
cd ~/mission-11
# Write state/ad.json for your seed: edges, standard users, Tier 0 targets (use your own number)
python3 mission11.py make --seed 7788 --out state
# Print each standard user's shortest path to Tier 0
python3 mission11.py paths state/ad.json
```

`make` writes `state/ad.json`: the edges, the standard users (`start`), the Tier 0 `targets`, the `must_keep` list and a `fix_hint` for each edge type. `paths` prints each standard user's shortest path to Tier 0. A sample run with seed 7788:

```
wrote state/ad.json | 6 standard users, 36 edges, 25 must_keep
abrown   abrown -MemberOf-> GG-Analysts -GenericWrite-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins  (4 hops)
jlee     jlee -MemberOf-> GG-Analysts -GenericWrite-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins  (4 hops)
kpatel   kpatel -MemberOf-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins  (3 hops)
mrossi   mrossi -MemberOf-> GG-Analysts -GenericWrite-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins  (4 hops)
sokafor  sokafor -MemberOf-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins  (3 hops)
tnguyen  tnguyen -MemberOf-> Domain Users -CanKerberoast-> svc-sql -AdminTo-> sql01 -HasSession-> jdoe-t0 -MemberOf-> Domain Admins  (5 hops)
-- 6 of 6 standard users can reach Tier 0
```

Use your own seed for the work you hand in; seed 7788 is only the example. `make` uses Python's `random` module, and Python only promises the same sequence for the same seed from `random()` itself; the `sample()`, `choice()` and `shuffle()` calls the generator also uses may change between Python versions. The samples in this Mission are from Python 3.12.3, as Ubuntu 24.04 ships it, so on another version seed 7788 may give a different directory. Run `python3 --version` and record the result with your seed. Running `make` again overwrites `state/ad.json`: if you do that with a different seed, your `fixes.json` no longer matches the directory.

**Linux**

```python
#!/usr/bin/env python3
"""Mission 11 generator, path finder and checker (stdlib only).

  python3 mission11.py make  --seed 7788 --out state
  python3 mission11.py paths state/ad.json [--fixes state/fixes.json]
  python3 mission11.py check state state/fixes.json

`make` writes state/ad.json: Northstar's directory as an attack graph (nodes and
edges, in the style of BloodHound), the standard users an attacker might phish
(`start`), the Tier 0 targets, and `must_keep`: edges the business needs.
`paths` prints each standard user's shortest path to Tier 0. `check` applies the
edges listed in fixes.json ({"remove": [[from, type, to], ...]}) and grades:
no standard user may reach Tier 0, no must_keep edge may be removed, and each
removed edge (replayed in file order) must have been on a path from a standard
user to Tier 0 just before it was removed, so decoys and redundant fixes fail.
Everything is a lab model; nothing touches a real directory.
"""
import argparse, json, os, random, sys
from collections import deque

FIX_HINT = {"CanKerberoast": "make the account a gMSA (or a long random password + AES only)",
            "CanASREPRoast": "require Kerberos pre-authentication",
            "HasSession": "stop that admin signing in there (tier rule); log off and reset",
            "AdminTo": "remove the local admin right / give the machine to the right tier",
            "GenericWrite": "remove the ACE", "GenericAll": "remove the ACE", "AddMember": "remove the ACE",
            "ForceChangePassword": "remove the reset delegation on that account",
            "MemberOf": "remove the group membership / nesting", "CanRDP": "remove the RDP right"}

def make(seed, out):
    r = random.Random(seed)
    staff = r.sample(["jlee", "kpatel", "pwalsh", "mrossi", "tnguyen", "abrown", "sokafor", "lchen"], 6)
    analysts, helpdesk = staff[:3], staff[3:5]
    t0, t1 = "jdoe-t0", "rsingh-t1"
    svc = r.choice(["svc-sql", "svc-report", "svc-crm"]); sqlhost = svc.replace("svc-", "") + "01"
    shared = r.choice(["ws-0177", "ws-0203", "kiosk-02"]); legacy = r.choice(["scanner-old", "svc-fax", "copier-svc"])
    E, keep = [], []
    def edge(a, t, b, must=False):
        E.append([a, t, b]); (keep.append([a, t, b]) if must else None)
    for u in staff: edge(u, "MemberOf", "Domain Users", True)
    for u in analysts: edge(u, "MemberOf", "GG-Analysts", True)
    for u in helpdesk: edge(u, "MemberOf", "GG-Helpdesk", True)
    for u in staff: edge("GG-Helpdesk", "ForceChangePassword", u, True)          # intended delegation
    edge(t0, "MemberOf", "Domain Admins", True); edge(t1, "MemberOf", "Tier1-Admins", True)
    edge("dc01", "DCSync", "ad.lab.test", True); edge("sync01", "DCSync", "ad.lab.test", True)
    edge("Domain Admins", "AdminTo", "dc01", True); edge("Tier1-Admins", "AdminTo", "fs01", True)
    edge(svc, "AdminTo", sqlhost, True); edge("Domain Users", "CanRDP", shared, True)
    # family A: Kerberoast -> admin of a server where a Tier 0 admin left a session
    edge("Domain Users", "CanKerberoast", svc); edge(sqlhost, "HasSession", t0)
    # family B: shared PC -> Tier 1 session -> Tier 1 admins run the (Tier 0) sync server
    edge(shared, "HasSession", t1); edge("Tier1-Admins", "AdminTo", "sync01")
    # family C: helpdesk reset delegation also covers a Tier 0 account; analysts can edit helpdesk
    edge("GG-Helpdesk", "ForceChangePassword", t0); edge("GG-Analysts", "GenericWrite", "GG-Helpdesk")
    # family D (some seeds): AS-REP roastable legacy account nested into a server-admin group with DC rights
    if r.random() < 0.6:
        edge("Domain Users", "CanASREPRoast", legacy); edge(legacy, "MemberOf", "GG-Server-Ops")
        edge("GG-Server-Ops", "AdminTo", "dc01")
    # extra nesting on some seeds lengthens a path
    if r.random() < 0.5:
        E.remove(["Tier1-Admins", "AdminTo", "sync01"]); edge("Tier1-Admins", "MemberOf", "GG-Infra")
        edge("GG-Infra", "AdminTo", "sync01")
    # decoys: look bad, lead nowhere near Tier 0
    edge("GG-Analysts", "GenericAll", "All-Staff-Mail"); edge("Domain Users", "AdminTo", "kiosk-lobby")
    r.shuffle(E)
    env = {"seed": seed, "start": sorted(staff), "targets": ["Domain Admins", "ad.lab.test"],
           "edges": E, "must_keep": sorted(keep), "fix_hint": FIX_HINT}
    os.makedirs(out, exist_ok=True)
    json.dump(env, open(os.path.join(out, "ad.json"), "w"), indent=1)
    print(f"wrote {out}/ad.json | {len(staff)} standard users, {len(E)} edges, {len(keep)} must_keep")

def load_env(envfile):
    try:
        with open(envfile) as f: return json.load(f)
    except (OSError, ValueError) as e:
        sys.exit(f"cannot read {envfile}: {e}\n(stand in ~/mission-11 and run make first)")

def load_fixes(fixfile):
    """Return the edges listed in fixes.json, or raise ValueError with a plain message."""
    with open(fixfile) as f: fixes = json.load(f)
    if not isinstance(fixes, dict) or not isinstance(fixes.get("remove"), list):
        raise ValueError('expected one JSON object with a "remove" list: {"remove": [["from", "Type", "to"]]}')
    for x in fixes["remove"]:
        if not (isinstance(x, list) and len(x) == 3 and all(isinstance(v, str) for v in x)):
            raise ValueError(f'each edge must be a list of three strings ["from", "Type", "to"], not {json.dumps(x)}')
    return fixes["remove"]

def apply(env, rm):
    return [e for e in env["edges"] if e not in rm]

def shortest(start, edges, targets):
    q, seen = deque([[start]]), {start}
    while q:
        p = q.popleft()
        if p[-1] in targets: return p
        for a, t, b in edges:
            if a == p[-1] and b not in seen: seen.add(b); q.append(p + [t, b])
    return None

def fmt(p): return " ".join(x if i % 2 == 0 else f"-{x}->" for i, x in enumerate(p)) + f"  ({len(p)//2} hops)"

def paths(envfile, fixfile):
    env = load_env(envfile)
    try: rm = load_fixes(fixfile) if fixfile else []
    except (OSError, ValueError) as e: sys.exit(f"cannot use {fixfile}: {e}")
    for x in rm:
        if x not in env["edges"]: print(f"WARNING no such edge (check spelling and case): {x[0]} -{x[1]}-> {x[2]}")
    edges = apply(env, rm); n = 0
    for u in env["start"]:
        p = shortest(u, edges, set(env["targets"]))
        if p: n += 1
        print(f"{u:8} " + (fmt(p) if p else "no path to Tier 0"))
    print(f"-- {n} of {len(env['start'])} standard users can reach Tier 0" + (f" ({len(rm)} edge(s) removed)" if rm else ""))

def reach(nodes, pairs):
    seen, todo = set(nodes), list(nodes)
    while todo:
        n = todo.pop()
        for x, y in pairs:
            if x == n and y not in seen: seen.add(y); todo.append(y)
    return seen

def check(statedir, fixfile):
    env = load_env(os.path.join(statedir, "ad.json"))
    try: rm = load_fixes(fixfile)
    except (OSError, ValueError) as e: print(f"FAIL cannot use {fixfile}: {e}"); return 1
    edges = apply(env, rm); ok = True
    def chk(c, m):
        nonlocal ok; ok = ok and c; print(f"{'PASS' if c else 'FAIL'} {m}")
    unknown = [x for x in rm if x not in env["edges"]]
    chk(not unknown, "every removed edge exists" + (f" (not found: {unknown})" if unknown else ""))
    broke = [x for x in rm if x in env["must_keep"]]
    chk(not broke, "no business-required (must_keep) edge removed" + (f" (removed: {broke})" if broke else ""))
    live = [list(e) for e in env["edges"]]          # replay the fixes in file order
    for x in rm:
        if x not in live: continue
        fwd = reach(env["start"], [(a, b) for a, t, b in live])
        back = reach(env["targets"], [(b, a) for a, t, b in live])
        if x[0] not in fwd or x[2] not in back:
            chk(False, f"removed {x[0]} -{x[1]}-> {x[2]}, which was on no path to Tier 0"
                       " (a decoy, or an earlier fix had already cut it off)")
        live.remove(x)
    for u in env["start"]:
        p = shortest(u, edges, set(env["targets"]))
        chk(p is None, f"{u} has no path to Tier 0" + (f"  [still: {fmt(p)}]" if p else ""))
    print(f"INFO removed {len(rm)} edge(s)")
    print("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED"); return 0 if ok else 1

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sp = ap.add_subparsers(dest="cmd", required=True)
    m = sp.add_parser("make"); m.add_argument("--seed", type=int, required=True); m.add_argument("--out", required=True)
    p = sp.add_parser("paths"); p.add_argument("env"); p.add_argument("--fixes")
    c = sp.add_parser("check"); c.add_argument("state"); c.add_argument("fixes")
    a = ap.parse_args()
    if a.cmd == "make": make(a.seed, a.out)
    elif a.cmd == "paths": paths(a.env, a.fixes)
    else: sys.exit(check(a.state, a.fixes))
```

How to read the script: `make()` calls `edge(a, t, b, must)` once per edge, and `must=True` also puts that edge on the `must_keep` list. `random.Random(seed)` is a random-number generator started from your seed: `sample()` picks six names, `choice()` picks one item from a list, `random() < 0.6` is true on about 60 percent of seeds, and `shuffle()` mixes the edge order. `shortest()` is breadth-first search: `deque` is a queue, `popleft()` takes the oldest partial path, and the `seen` set stops it from visiting a node twice, so the first path that reaches a target is a shortest one. `reach()` collects every node you can get to from a starting set; `check` runs it forward from the standard users and backward from the targets to decide whether an edge sits on a live path. `load_fixes()` refuses a `fixes.json` that isn't shaped like the example in task 3, and `argparse` turns the words after `mission11.py` into the three commands.

**For Part 2** you also need:

- VirtualBox, and about 8 GB of free memory while the server (4 GB) and Win11-Eval (4 GB) run together, plus about 25 GB of free disk space for the server. The test machine had 32 GB.
- The Windows Server 2025 evaluation ISO from Microsoft's Evaluation Center (free, 180 days, about 8 GB). The test run used `26100.32230`, downloaded November 15, 2026.
- Win11-Eval, the Windows 11 lab VM from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5), with a snapshot you can return to. If you don't have one yet, the PC & lab setup page "Windows 11 lab VM" builds it, with the second network adapter step 12 needs. Its evaluation lasts 90 days: check the end date before you start. [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over) lists what a new one needs.
- WSL2 Ubuntu 24.04 for task 14, with internet for one package install.
- [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3) (tickets, clocks and DNS), [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4), [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7) (the events) and [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5) (LDAP binds).

Use a password you have never used anywhere else, only for this lab. Never put it in a file or a script: the blocks below ask for it when they need it.

One warning before you build. A Windows Server evaluation must be activated over the internet within its first 10 days, [Microsoft's download page](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025) says, to avoid automatic shutdown, and this domain controller sits on a host-only network with no internet. In the course's lab it shut itself down after one hour of running, eleven days after it was built. Either finish the parts that need it inside your first 10 days, connect it to the internet to activate it, or plan every later session on it to fit inside an hour.

## Your tasks

Record each command and its output in your notes as you go, with the time and your time zone.

1. **Map the directory.** Open `state/ad.json`. List the Tier 0 targets, the standard users, and every `must_keep` edge, grouped by what business need it serves (for example "staff are in Domain Users", "help desk resets staff passwords"). Then list every edge that is *not* `must_keep`; these are your candidate fixes.
2. **Find the weakest path.** Run `python3 mission11.py paths state/ad.json`. Write down each user's shortest path and its hop count. The weakest path is the shortest one; if several tie, prefer the one starting from the most users (an edge from `Domain Users` reaches everyone).
3. **Break it with one real change.** Pick one edge on that path that isn't `must_keep`, add it to `state/fixes.json` as `{"remove": [["from", "Type", "to"]]}`, and write down the Active Directory change it stands for (use `fix_hint` and the module lessons: a gMSA, enabling pre-authentication, removing a delegation, enforcing a tier rule). Prefer an edge that sits on several paths.

    Create the file with a text editor (for example `nano state/fixes.json`). It's JSON, so use double quotes, and copy each name exactly as `ad.json` spells it, including capitals and hyphens. Each edge is a list of three strings in the order from, type, to. After two rounds the file looks like this, with your own edges in place of the placeholders:

    ```
    {"remove": [
      ["from-1", "Type", "to-1"],
      ["from-2", "Type", "to-2"]
    ]}
    ```

    A comma goes between edges but not after the last one. If `paths` or `check` prints `cannot use state/fixes.json:`, the rest of the line names the problem. If `paths` prints `WARNING no such edge`, fix the spelling: that edge wasn't removed.
4. **Search again, and repeat.** Run `python3 mission11.py paths state/ad.json --fixes state/fixes.json`. A new shortest path usually appears. With seed 7788, removing only the help desk's reset right on `jdoe-t0` leaves this (the other five users' lines are trimmed):

    ```
    tnguyen  tnguyen -MemberOf-> Domain Users -CanKerberoast-> svc-sql -AdminTo-> sql01 -HasSession-> jdoe-t0 -MemberOf-> Domain Admins  (5 hops)
    -- 6 of 6 standard users can reach Tier 0 (1 edge(s) removed)
    ```

    Add one edge per round to `fixes.json` and rerun until `paths` reports `0 of N standard users can reach Tier 0`. Record every round: the path you broke, the edge you removed and the real change.
5. **Grade.** Run `python3 mission11.py check state state/fixes.json` and fix your list until it prints `ALL CHECKS PASSED`. `check` replays your fixes in the order they appear in `fixes.json`, and prints a `FAIL removed ..., which was on no path to Tier 0` line for any edge that wasn't on a path from a standard user to Tier 0 just before it was removed: a decoy, or an edge an earlier fix had already cut off. Keep the edges in the order of your rounds. `check` runs four tests: every edge you list exists in `ad.json` (a `not found` failure is usually a spelling or capital-letter mistake); no `must_keep` edge is removed (take it out and break that path somewhere else); every edge was on a live path when it was removed (move it earlier, or drop it if an earlier fix already cut that path); and no standard user still has a path (the `still:` part shows the path that's left, so run another round). A passing run with seed 7788 looks like this:

    ```
    PASS every removed edge exists
    PASS no business-required (must_keep) edge removed
    PASS abrown has no path to Tier 0
    PASS jlee has no path to Tier 0
    PASS kpatel has no path to Tier 0
    PASS mrossi has no path to Tier 0
    PASS sokafor has no path to Tier 0
    PASS tnguyen has no path to Tier 0
    INFO removed 4 edge(s)
    ALL CHECKS PASSED
    ```

6. **Prove the two shortcuts fail.** Make `naive1.json` that removes only your first fix, and `naive2.json` that removes every edge touching `Domain Users` ("just lock down Domain Users"). Save both in `state/` next to `fixes.json`, then run `python3 mission11.py check state state/naive1.json` and the same command with `naive2.json`. Record which checks fail for each and explain, in two or three sentences, why each shortcut is wrong.
7. **List what's still worth fixing.** Look at the non-`must_keep` edges you did *not* remove. For each, say whether it's a tier violation or misconfiguration that should still be fixed even though no path runs through it now, or a decoy that genuinely doesn't matter, and why.

**Part 2: a real domain, read from the defender's side.**

8. **Build the server.** Create a VM with 4 GB of memory, a 60 GB dynamically allocated disk (it used about 25 GB on the test run) and **one** network adapter on VirtualBox's host-only network, so the domain can't reach your home network or the internet. Install Windows Server 2025 Standard Evaluation (Desktop Experience) from the ISO and set the local Administrator password. You can click through Setup yourself, or use VirtualBox's `VBoxManage unattended install`; the test run used the second. Three things went wrong on the test run, and each is worth knowing:

    - With 2 virtual CPUs the VM hung in its firmware before Setup started; VirtualBox's log stopped at a line ending `DXE_AP`. The same log said `HM: HMR3Init: Attempting fall back to NEM: VT-x is not available`: on that computer VirtualBox runs on top of Windows' own hypervisor (WSL2 needs it). Win11-Eval already used 1 CPU there. With 1 CPU the install ran normally.
    - An unattended install writes the password into an answer file. VirtualBox keeps its copy in the VM's folder, and Windows Setup keeps two copies under `C:\Windows\Panther`. On the test server `unattend.xml` there had the password replaced by Setup, but `unattend-original.xml` still held it in plain text. Delete VirtualBox's `Unattended-*` files from the VM folder and that `unattend-original.xml` as soon as Setup finishes. A leftover answer file is a classic place to find a password, and now you know why.
    - The server's clock fell 7 minutes behind the host within an hour (`Get-Date` printed `12:18:05` when the host read `12:25:26`). By default, Kerberos answers with an error when clocks are more than 5 minutes apart ([Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3)). Check it before task 12 and after any long pause, and set it with `Set-Date` if needed.

    **Name the server now.** If you clicked through Setup, Windows picked a name for the server. Every later step, and the optional Windows ticket of Capstone 7, expects `DC01`. Do it before task 10: a domain controller's name also stands in DNS records and service principal names, and Microsoft has a separate procedure to rename one (`netdom computername`). In an elevated PowerShell on the server:

    **Windows PowerShell**

    ```powershell
    # Give this computer the name DC01 and restart it (the new name counts only after the restart)
    Rename-Computer -NewName DC01 -Restart
    ```

    When the server is back, sign in and check:

    **Windows PowerShell**

    ```powershell
    # Print this computer's name; it must say DC01
    hostname
    ```

    If your unattended install already set the name, `hostname` says so and you can skip the rename. Don't go on until `hostname` prints `DC01`. These two commands are not from the test run, whose install set the name.

    Take a snapshot of the finished, empty server.

9. **Give it a fixed address and the directory role.** Run this in an elevated PowerShell on the server. Pick an address outside VirtualBox's DHCP range; the test network handed out `.101` to `.254`, and the Wazuh VM already had `.106`, so the server got `192.168.56.10`:

    **Windows PowerShell**

    ```powershell
    # Pick the first network adapter that is up and keep it in $nic
    $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
    # Turn DHCP off on that adapter
    Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
    # Give it the fixed address 192.168.56.10/24 (Out-Null hides the result object)
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 192.168.56.10 -PrefixLength 24 | Out-Null
    # Point its DNS at itself (127.0.0.1), the future DNS server
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
    # Show its IPv4 address, prefix length and where the address came from
    Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Format-Table IPAddress, PrefixLength, PrefixOrigin -AutoSize
    # Install the AD DS role with its management tools and show whether it succeeded and needs a restart
    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Format-Table Success, RestartNeeded, ExitCode -AutoSize
    ```

    ```text
    IPAddress     PrefixLength PrefixOrigin
    ---------     ------------ ------------
    192.168.56.10           24       Manual
    ```

    The role install's own table wasn't captured on the test run (the remote session that ran it timed out first), so check the result:

    **Windows PowerShell**

    ```powershell
    # Show the install state of the AD DS role and the AD PowerShell module
    Get-WindowsFeature AD-Domain-Services, RSAT-AD-PowerShell | Format-Table Name, InstallState -AutoSize
    ```

    ```text
    Name               InstallState
    ----               ------------
    AD-Domain-Services    Installed
    RSAT-AD-PowerShell    Installed
    ```

10. **Make it a domain controller.** This creates the forest `ad.lab.test` with the NetBIOS name `NSLAB`, installs DNS on the server, asks twice for the Directory Services Restore Mode password and restarts:

    **Windows PowerShell**

    ```powershell
    # Promote this server to the first domain controller of a new forest ad.lab.test (NetBIOS name NSLAB), install DNS with it, no confirmation prompt (-Force)
    Install-ADDSForest -DomainName ad.lab.test -DomainNetbiosName NSLAB -InstallDns -Force
    ```

    ```text
    A delegation for this DNS server cannot be created because the authoritative parent zone cannot be found or it does not run Windows DNS server. If you are integrating with an existing DNS
    infrastructure, you should manually create a delegation to this DNS server in the parent zone to ensure reliable name resolution from outside the domain "ad.lab.test". Otherwise, no action is
    required.

    Message                                                     Context           RebootRequired  Status
    -------                                                     -------           --------------  ------
    You must restart this computer to complete the operation... DCPromo.General.4           True Success
    ```

    The DNS warning is expected: `lab.test` has no parent DNS server to hold a delegation. The test run added `-NoRebootOnCompletion` and passed the restore password as a parameter, then restarted separately; that's why the last line says a restart is needed. After the restart, sign in as `NSLAB\Administrator`, which is the server's old local Administrator, now a domain account.

11. **Add people, a service account, and one hardening change.** The two users get the lab password you type. The service account gets a 32-character random password that nobody types or keeps, because nothing signs in as it in this lab:

    **Windows PowerShell**

    ```powershell
    # Ask for the lab users' password without showing it (-AsSecureString)
    $pw = Read-Host 'Lab password for jlee and kpatel' -AsSecureString
    # Keep the domain's distinguished name (DC=ad,DC=lab,DC=test)
    $base = (Get-ADDomain).DistinguishedName
    # Create the OU Lab at the top of the domain
    New-ADOrganizationalUnit -Name Lab -Path $base
    # Keep the new OU's distinguished name
    $ou = "OU=Lab,$base"
    # For each of the two lab users:
    foreach ($u in 'jlee', 'kpatel') {
      # Create the enabled account in OU Lab with the password and a UPN of name@ad.lab.test
      New-ADUser -Name $u -SamAccountName $u -UserPrincipalName "$u@ad.lab.test" -Path $ou -AccountPassword $pw -Enabled $true
    }
    # Make a 24-byte buffer for a random service password
    $b = New-Object byte[] 24
    # Fill it from the cryptographic random generator
    [Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($b)
    # Turn it into Base64 text and then a SecureString
    $svcpw = ConvertTo-SecureString ([Convert]::ToBase64String($b)) -AsPlainText -Force
    # Create the service account svc-web with that password and the SPN HTTP/web01.ad.lab.test
    New-ADUser -Name svc-web -SamAccountName svc-web -Path $ou -AccountPassword $svcpw -Enabled $true -ServicePrincipalNames 'HTTP/web01.ad.lab.test'
    # Remove the password variables from the session
    Remove-Variable b, svcpw
    # List the accounts in OU Lab
    Get-ADUser -Filter * -SearchBase $ou | Format-Table SamAccountName, Enabled, DistinguishedName -AutoSize
    ```

    ```text
    SamAccountName Enabled DistinguishedName
    -------------- ------- -----------------
    jlee              True CN=jlee,OU=Lab,DC=ad,DC=lab,DC=test
    kpatel            True CN=kpatel,OU=Lab,DC=ad,DC=lab,DC=test
    svc-web           True CN=svc-web,OU=Lab,DC=ad,DC=lab,DC=test
    ```

    Now take the inventory that defenders run first: every account with a service principal name (SPN), because those are the accounts anyone in the domain can request service tickets for ([Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7)). Then require AES for the one you own, and check that the domain controller audits the events you need:

    **Windows PowerShell**

    ```powershell
    # List accounts with an SPN, their SPNs, allowed encryption types and password-set date
    Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName, 'msDS-SupportedEncryptionTypes', PasswordLastSet |
      Format-Table SamAccountName, @{n='SPNs'; e={$_.ServicePrincipalName -join ', '}}, @{n='EncTypes'; e={$_.'msDS-SupportedEncryptionTypes'}}, PasswordLastSet -AutoSize
    # Allow only AES for svc-web's Kerberos tickets
    Set-ADUser svc-web -KerberosEncryptionType AES128, AES256
    # Confirm its encryption types
    Get-ADUser svc-web -Properties 'msDS-SupportedEncryptionTypes', KerberosEncryptionType | Format-List SamAccountName, msDS-SupportedEncryptionTypes, KerberosEncryptionType
    # Show the audit settings for logons and the two Kerberos subcategories
    auditpol /get /subcategory:"Logon","Kerberos Authentication Service","Kerberos Service Ticket Operations"
    ```

    ```text
    SamAccountName SPNs                   EncTypes PasswordLastSet
    -------------- ----                   -------- ---------------
    krbtgt         kadmin/changepw               0 11/15/2026 12:11:36 PM
    svc-web        HTTP/web01.ad.lab.test          11/15/2026 12:17:44 PM




    SamAccountName                : svc-web
    msDS-SupportedEncryptionTypes : 24
    KerberosEncryptionType        : {AES128, AES256}



    System audit policy

    Category/Subcategory                      Setting
    Logon/Logoff
      Logon                                   Success and Failure

    Account Logon
      Kerberos Service Ticket Operations      Success

      Kerberos Authentication Service         Success
    ```

    Two accounts, not one. `krbtgt` always has an SPN (`kadmin/changepw`); it's the domain's own ticket-signing account and belongs in every inventory with a note. `msDS-SupportedEncryptionTypes` was empty for `svc-web` until you set it; `24` is AES128 plus AES256. The audit policy already records successful Kerberos ticket requests and every logon on a new domain controller. Write down what the change to `svc-web` does and doesn't do: it controls which keys the domain controller uses for that account's tickets, and does nothing about a weak password, which is why the account got a long random one.

    Then shut the server down and take a second snapshot, named `domain-ready`. Run `hostname` once more before you shut down: the snapshot keeps whatever name the server has, and it must be `DC01`. It holds the finished domain before any workstation joins it, and the optional Windows ticket of Capstone 7, the Northstar range, starts from it. If you want to try that ticket one day, first install VirtualBox's Guest Additions in the server: **Devices > Insert Guest Additions CD Image**, run the installer from the CD drive and restart. Start the server again before the next step.

12. **Join Win11-Eval.** If you built Win11-Eval with the setup page, save what it holds first: a restore throws away everything since the snapshot. Copy your results out, shut it down and take a snapshot named `before-domain`. Then restore `win11-clean` (in `win11-isolated` the NAT cable is out too). Adapter 2, host-only, is already there with its cable unplugged; plug it in, in PowerShell on your PC: `& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm Win11-Eval --cableconnected2 on`. With another Win11-Eval, take a snapshot first and, while it is powered off, add a second adapter on the host-only network (keep NAT as adapter 1). Start it, and in an elevated PowerShell point the new adapter's DNS at the domain controller, check that the domain's locator record answers, and join. `Add-Computer` asks for the `NSLAB\Administrator` password:

    **Windows PowerShell**

    ```powershell
    # Find this machine's IPv4 address on the 192.168.56 host-only network
    $ho = Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '192.168.56.*'
    # Point that adapter's DNS at the domain controller
    Set-DnsClientServerAddress -InterfaceIndex $ho.InterfaceIndex -ServerAddresses 192.168.56.10
    # Ask DNS for the domain controllers' LDAP SRV record (how Windows finds a DC)
    Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.ad.lab.test | Format-Table Name, NameTarget, Port -AutoSize
    # Join this machine to the domain with the domain Administrator's credential (-PassThru shows the result)
    Add-Computer -DomainName ad.lab.test -Credential NSLAB\Administrator -PassThru
    ```

    ```text
    Name                             NameTarget       Port
    ----                             ----------       ----
    _ldap._tcp.dc._msdcs.ad.lab.test dc01.ad.lab.test  389
    dc01.ad.lab.test

    HasSucceeded ComputerName
    ------------ ------------
    True         NSLAB-WIN11
    The changes will take effect after you restart the computer NSLAB-WIN11.
    ```

    The SRV record is how a Windows client finds a domain controller ([Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3)); if that query fails, stop and fix DNS, because the join will fail too. If `NameTarget` isn't `dc01.ad.lab.test`, the server was not renamed in task 8. Don't rename it now: go back to the snapshot of task 8, rename the server there, and repeat tasks 9 to 11, the `domain-ready` snapshot included. On the test run the workstation got `192.168.56.109` from DHCP, and its NAT adapter kept its own public DNS servers. Its computer name is shown as `NSLAB-WIN11` here (the test VM's real name was replaced, as the course does for Windows names), so in the domain it is `NSLAB-WIN11$`. Restart it.

13. **Sign in once, then find what it left.** Note the time, then at Win11-Eval's sign-in screen choose **Other user** and sign in as `NSLAB\jlee`. When the desktop appears, run this on the domain controller (elevated) to list the Kerberos events for `jlee`:

    **Windows PowerShell**

    ```powershell
    # Read the last hour's TGT (4768) and service ticket (4769) events, pull each event's fields into a row,
    # keep jlee's, sort by time and show them as a table
    Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4768, 4769; StartTime = (Get-Date).AddHours(-1)} |
      ForEach-Object {
        # Collect the event's EventData fields into a hash table by name
        $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        # Build one row: time, ID, account, service, client address, encryption type, status
        [pscustomobject]@{ Time = $_.TimeCreated.ToString('HH:mm:ss'); Id = $_.Id; Account = $d.TargetUserName
          Service = $d.ServiceName; Client = $d.IpAddress -replace '^::ffff:', ''; Enc = $d.TicketEncryptionType; Status = $d.Status }
      } | Where-Object Account -like 'jlee*' | Sort-Object Time, Id | Format-Table -AutoSize
    ```

    ```text
    Time       Id Account          Service      Client         Enc  Status
    ----       -- -------          -------      ------         ---  ------
    12:34:17 4768 jlee             krbtgt       192.168.56.109 0x12 0x0
    12:34:17 4769 jlee@AD.LAB.TEST DC01$        192.168.56.109 0x12 0x0
    12:34:17 4769 jlee@AD.LAB.TEST krbtgt       192.168.56.109 0x12 0x0
    12:34:17 4769 jlee@AD.LAB.TEST NSLAB-WIN11$ 192.168.56.109 0x12 0x0
    12:34:17 4769 jlee@AD.LAB.TEST DC01$        192.168.56.109 0x12 0x0
    12:34:18 4769 jlee@AD.LAB.TEST DC01$        192.168.56.109 0x12 0x0
    12:34:18 4769 jlee@AD.LAB.TEST DC01$        192.168.56.109 0x12 0x0
    ```

    One sign-in, seven events. `4768` is the ticket-granting ticket (TGT) request, the password step. Each `4769` is a service ticket bought with that TGT: one for the workstation itself (`NSLAB-WIN11$`), several for services on the domain controller (`DC01$`; the event names the account that runs the service, not which service it was), and one `krbtgt` renewal. `Enc 0x12` is AES256 on every line; Microsoft's 4769 page lists `0x17` as RC4, which is what [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7) tells you to hunt for. Rows that share a second can appear in a different order on each run.

    Then read the logons. Run the next block elevated on Win11-Eval (the test run used `NSLAB\Administrator`, which is in the workstation's Administrators group after the join), then on the domain controller:

    **Windows PowerShell**

    ```powershell
    # Read the last hour's logon events (4624), one row each, keep jlee's, sort by time
    Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddHours(-1)} |
      ForEach-Object {
        # Collect the event's EventData fields into a hash table by name
        $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        # Build one row: time, account, logon type, package, process, source address
        [pscustomobject]@{ Time = $_.TimeCreated.ToString('HH:mm:ss'); Account = "$($d.TargetDomainName)\$($d.TargetUserName)"
          Type = $d.LogonType; Package = $d.AuthenticationPackageName; Process = $d.ProcessName -replace '^.*\\', ''; Source = $d.IpAddress }
      } | Where-Object Account -like '*\jlee' | Sort-Object Time | Format-Table -AutoSize
    ```

    On Win11-Eval:

    ```text
    Time     Account    Type Package   Process     Source
    ----     -------    ---- -------   -------     ------
    11:34:20 NSLAB\jlee 2    Negotiate svchost.exe 127.0.0.1
    ```

    On the domain controller, the first six of nineteen lines:

    ```text
    Time     Account          Type Package                               Process   Source
    ----     -------          ---- -------                               -------   ------
    12:34:17 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.109
    12:34:17 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.109
    12:34:18 AD.LAB.TEST\jlee 3    Kerberos                              -         -
    12:34:18 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.109
    12:34:19 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.109
    12:34:58 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.109
    ```

    Logon type `2` on the workstation is the interactive sign-in at its screen. Type `3` on the domain controller is a network logon: the workstation using Jordan Lee's (`jlee`) tickets to reach the domain controller's services in the minutes after sign-in. Look at the clocks: the workstation wrote `11:34:20` and the domain controller `12:34:17`. Win11-Eval was set to Pacific time and the domain controller to Arizona. Same moment, two local times; put both in UTC before you build a timeline ([DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)).

14. **Query the directory from Linux, and watch the domain controller refuse the easy way.** Shut Win11-Eval down first: this task doesn't need it, and WSL2 needs its memory. In WSL2, install the LDAP and Kerberos clients and give WSL2 a name for the domain controller (WSL2 rewrites `/etc/hosts` when it restarts, so the line may need adding again later). If installing `krb5-user` asks for a default realm, any answer will do: the next block uses its own configuration file. (The test run installed it non-interactively, so the course didn't see those questions.)

    **Linux**

    ```
    # Install the LDAP tools, the Kerberos tools and the Kerberos module for LDAP
    sudo apt install ldap-utils krb5-user libsasl2-modules-gssapi-mit
    # Add the domain controller's name and address to this machine's hosts file
    echo '192.168.56.10 dc01.ad.lab.test dc01' | sudo tee -a /etc/hosts
    ```

    First an anonymous read of the server's root entry, then a simple bind as `jlee` over plain LDAP on port 389. `-W` asks for Jordan's password:

    **Linux**

    ```bash
    # Anonymous query of the DC's root entry (-x simple, -s base -b '') for its naming context, host name and SASL mechanisms
    ldapsearch -LLL -x -H ldap://dc01.ad.lab.test -s base -b '' defaultNamingContext dnsHostName supportedSASLMechanisms
    # Simple bind as jlee (-D, -W prompts for the password, sent in plain text) and list the account names in OU Lab
    ldapsearch -LLL -x -H ldap://dc01.ad.lab.test -D jlee@ad.lab.test -W -b 'OU=Lab,DC=ad,DC=lab,DC=test' sAMAccountName
    ```

    ```text
    dn:
    supportedSASLMechanisms: GSSAPI
    supportedSASLMechanisms: GSS-SPNEGO
    supportedSASLMechanisms: EXTERNAL
    supportedSASLMechanisms: DIGEST-MD5
    dnsHostName: dc01.ad.lab.test
    defaultNamingContext: DC=ad,DC=lab,DC=test

    ldap_bind: Strong(er) authentication required (8)
    	additional info: 00002028: LdapErr: DSID-0C09035C, comment: The server requires binds to turn on integrity checking if SSL\TLS are not already active on the connection, data 0, v65f4
    ```

    The domain controller answered the anonymous question and refused the bind. Microsoft's LDAP signing page says Windows Server 2025 requires LDAP signing by default for new Active Directory deployments, and a simple bind on port 389 has no signing. But look at what the refusal cost: `jlee`'s password had already crossed the network in plain text, because that is what a simple bind sends. Now bind with Kerberos instead, which signs the connection. `kinit` asks for the password once and keeps the ticket:

    **Linux**

    ```bash
    # Make the part 2 folder and move into it
    mkdir -p ~/mission-11/part2 && cd ~/mission-11/part2
    # Write krb5.conf: tells the Kerberos tools the realm and where its KDC is
    cat > krb5.conf <<'CONF'
    [libdefaults]
        default_realm = AD.LAB.TEST
        dns_lookup_kdc = false
        rdns = false
    [realms]
        AD.LAB.TEST = {
            kdc = dc01.ad.lab.test
        }
    CONF
    # Make the Kerberos tools in this shell use that file
    export KRB5_CONFIG=~/mission-11/part2/krb5.conf
    # Get a TGT for jlee (asks for the password)
    kinit jlee
    # Show the ticket cache's principal and the krbtgt ticket
    klist | grep -E 'Default principal|krbtgt'
    ```

    ```text
    Password for jlee@AD.LAB.TEST:
    Default principal: jlee@AD.LAB.TEST
    11/15/26 12:42:04  11/15/26 22:42:04  krbtgt/AD.LAB.TEST@AD.LAB.TEST
    ```

    **Linux**

    ```bash
    # Work in the part 2 folder with the same Kerberos config
    cd ~/mission-11/part2 && export KRB5_CONFIG=~/mission-11/part2/krb5.conf
    # Query OU Lab for user accounts and their SPNs, binding with Kerberos (-Y GSSAPI, -Q quiet)
    ldapsearch -Q -LLL -Y GSSAPI -H ldap://dc01.ad.lab.test -b 'OU=Lab,DC=ad,DC=lab,DC=test' \
      '(objectClass=user)' sAMAccountName servicePrincipalName
    # Show the LDAP service ticket that the bind fetched
    klist | grep -E 'ldap/'
    ```

    ```text
    dn: CN=jlee,OU=Lab,DC=ad,DC=lab,DC=test
    sAMAccountName: jlee

    dn: CN=kpatel,OU=Lab,DC=ad,DC=lab,DC=test
    sAMAccountName: kpatel

    dn: CN=svc-web,OU=Lab,DC=ad,DC=lab,DC=test
    sAMAccountName: svc-web
    servicePrincipalName: HTTP/web01.ad.lab.test

    11/15/26 12:42:04  11/15/26 22:42:04  ldap/dc01.ad.lab.test@
    	Ticket server: ldap/dc01.ad.lab.test@AD.LAB.TEST
    ```

    Back on the domain controller, run task 13's two blocks again. These are the new lines for Jordan from WSL2. WSL2's traffic reaches the host-only network through Windows, so its address is the host's, `192.168.56.1`:

    ```text
    Time       Id Account          Service      Client         Enc  Status
    ----       -- -------          -------      ------         ---  ------
    12:40:01 4768 jlee             krbtgt       192.168.56.1   0x12 0x0
    12:40:01 4768 jlee             krbtgt       192.168.56.1   0x12 0x0
    12:40:01 4769 jlee@AD.LAB.TEST DC01$        192.168.56.1   0x12 0x0
    12:42:04 4768 jlee             krbtgt       192.168.56.1   0x12 0x0
    12:42:04 4768 jlee             krbtgt       192.168.56.1   0x12 0x0
    12:42:04 4769 jlee@AD.LAB.TEST DC01$        192.168.56.1   0x12 0x0
    ```

    ```text
    Time     Account          Type Package                               Process   Source
    ----     -------          ---- -------                               -------   ------
    12:39:37 NSLAB\jlee       3    MICROSOFT_AUTHENTICATION_PACKAGE_V1_0 lsass.exe 192.168.56.1
    12:40:01 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.1
    12:42:04 AD.LAB.TEST\jlee 3    Kerberos                              -         192.168.56.1
    ```

    The test run did the Kerberos query twice (12:40 and 12:42), and each `kinit` produced two `4768` lines; the course didn't establish why. The `12:39:37` logon is the refused simple bind: a successful type `3` logon through the NTLM package (`MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`) from the WSL2 address at that moment. The timing suggests that the domain controller checked the password and accepted it, and only then refused the unsigned bind. A detection rule that only watches for failed logons would never see that password exposure.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-11-hand-in.md`:

1. **Your seed**, the command that generates your directory, and the output of `python3 --version`.
2. **Your map** from task 1: targets, standard users, and the `must_keep` edges grouped by business need.
3. **Your rounds** from tasks 2 to 4: for each round, the shortest path, the edge removed, and the real Active Directory change it stands for.
4. **Your `fixes.json`** and the `check` output showing `ALL CHECKS PASSED`.
5. **The two shortcut results** from task 6 and your explanation.
6. **Answers**, two or three sentences each:
    1. Why does breaking the shortest path first make sense, even though you have to fix every path in the end?
    2. One of your fixes was probably a `HasSession` edge. What does that edge mean in a real domain, which lesson's rule does it break, and what else must happen after the admin stops signing in there?
    3. The sync server's `DCSync` edge is `must_keep`. Why can't you remove it, and which change protects the sync server instead? Name it even if your rounds broke that path somewhere else ([Entra ID and hybrid identity](11-06_entra-id.md) (Lesson 11.6) explains why the server is Tier 0).
    4. Pick two edges you removed. Which Windows security events would show an attacker using each one (for example the ticket requests behind Kerberoasting or AS-REP roasting, or a forced password reset), and which lesson of this module names them?
7. **Two evidence notes** in the seven-field format from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): one showing a standard user's path before your fixes, one showing that user has no path after.
8. **A three-sentence executive summary** for Northstar's security lead: how far a phished employee could get, what you changed, and how you confirmed the business still works.

- For Part 2: the server's build notes with the three traps from task 8 and what you did about each; the inventory and audit-policy output from task 11 with your sentence on what the AES change does and doesn't do; the join output from task 12; your own event tables from tasks 13 and 14; and a one-page note for Northstar's security lead that answers: which events prove `jlee` signed in at the workstation and when (in UTC), and what the refused LDAP bind exposed.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-11` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-11` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] `python3 mission11.py check state state/fixes.json` prints `ALL CHECKS PASSED` for your own seed.
- [ ] Every edge in `fixes.json` maps to a named, real Active Directory change in your notes.
- [ ] You recorded each round, and the paths got longer (or moved) before they disappeared.
- [ ] No `must_keep` edge is in `fixes.json`, and `check` prints no `which was on no path to Tier 0` line.
- [ ] You showed that a single fix and the "lock down Domain Users" shortcut both fail, and explained why.
- [ ] You listed the remaining non-`must_keep` edges and judged each one.
- [ ] Someone with your seed, `mission11.py` and the same Python version could regenerate the directory and reach the same result.

**Part 2.** These are the traps, each seen on the test run on November 15, 2026.

**Leaving the answer file behind.** `C:\Windows\Panther\unattend-original.xml` still held the password after Setup finished, even though `unattend.xml` beside it had been cleaned. Check both, and the VM folder on the host.

**Trusting the server's clock.** It fell 7 minutes behind in under an hour. Past 5 minutes the server answers Kerberos requests with a clock error. Windows clients can often correct for it and try again, but other clients can fail.

**Expecting one event per sign-in.** One console sign-in gave one 4768, six 4769 and nineteen type 3 logons on the domain controller. Count them on your run before you write a detection threshold.

**Reading `DC01$` as "the DC signed in".** In a 4769 it names the account that runs the requested service.

**Comparing local times.** The workstation and the domain controller logged the same moment an hour apart.

**Calling the refused bind harmless.** The bind failed; the password was still sent in clear text and still accepted.

## If your computer can't run a VM

Part 1 is pure Python and needs no root, no network and no special hardware. On Windows, run it in the WSL2 Ubuntu 24.04 terminal from Module 1, which needs no VM; the commands above work there exactly as written. State which terminal you used. Part 2 is the only part that needs VMs.

If you can't run code at all, do the work on paper. Read `make()` in `mission11.py` instead of running it: list the four path families it builds (A to D), the edges in each, and which are `must_keep`. For each family, choose the edge you'd remove and the real change it stands for, and explain what changes on seeds where family D is missing or family B has its extra `GG-Infra` nesting (an edge you chose may not exist there, or may no longer be the only way through). In your evidence notes, state under "What I don't know" that you reasoned from the generator rather than running it.

**Part 2 without the VMs.** Use the outputs printed in tasks 9 to 14 as your evidence. Write the note for the security lead from them, say in its first line that you analyzed the course's recorded run, not your own, and answer: which event would be missing if `jlee` had signed in with NTLM instead of Kerberos, and which column of task 13's first table would you watch for RC4?

---

[Module 11 overview](00_Module_overview.md)
