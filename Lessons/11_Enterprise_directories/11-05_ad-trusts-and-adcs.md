# Lesson 11.5: Trusts and certificate services

Module 11: Enterprise directories · about 145 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

In June 2021 two researchers at SpecterOps, Will Schroeder and Lee Christensen, published *Certified Pre-Owned*, a white paper on Active Directory Certificate Services. Its finding was uncomfortable: the certificate authority many organizations had installed years earlier, to issue Wi-Fi and smart-card certificates, often contained template settings that let any ordinary user request a certificate in an administrator's name and then log on as that administrator. The paper catalogued these as escalation paths ESC1 to ESC8, and "ESC1" has been a standard line in AD security reviews ever since. Researchers have kept adding numbered paths since then (ESC9 onward); one of them, ESC15 or "EKUwu", was fixed by Microsoft's November 2024 updates as CVE-2024-49019, so treat ESC1 to ESC8 as the original list, not the complete one. A year later Microsoft's May 2022 update KB5014754 began tightening how domain controllers map certificates to accounts, a change that reached full enforcement in 2025.

Certificate services and trusts have something in common: both extend who or what the domain believes. A trust lets accounts from another domain or forest be granted access here. A certificate authority lets a signed certificate stand in for a password. Both are powerful, both are easy to set up once and forget, and both quietly widen the circle of things that can become a Domain Admin. This lesson covers how trusts and replication work, and how AD CS issues certificates that can authenticate, including the template mistake behind ESC1.

## Before you start

This lesson builds on these:

- Certificates, certificate authorities, subject alternative names, CSRs and chains of trust, from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4). AD CS is a PKI built into Active Directory.
- Domains, forests, domain SIDs and why the forest is the security boundary, from [Active Directory structure](11-01_active-directory.md) (Lesson 11.1).
- Kerberos and the KDC, from [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3). Trusts let one domain's KDC refer users to another, and certificates can be used to get a Kerberos TGT.
- The tier model, from [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4): certificate authorities are Tier 0.
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). You need `python3` and `openssl`, both already there; nothing here needs root or an install. Run the blocks in order in the same terminal: the first one creates the lesson folder, `~/m11lab/ad-trusts-and-adcs`, and later blocks work in it. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, OpenSSL 3.0.13) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read a trust's direction and transitivity and work out which users can be granted access where.
- Explain what SID history is for, how SID filtering stops it from being abused across a trust, and why a child domain's administrators can take over the forest root.
- Explain multi-master replication, USNs and how a conflict is resolved.
- Describe how an enterprise CA, certificate templates and enrollment work, and which certificates can authenticate.
- Identify the ESC1 template condition and the fix, and explain what strong certificate mapping changed.

## Directory trusts and replication

### The problem

Northstar acquires a small partner lab, `partner.example`, that has its own forest. Partner staff need to read Northstar's research share without getting a second account. Meanwhile Northstar has two domain controllers in Phoenix and one in its European office, and a password change on any of them has to reach the others within minutes. Both needs, sharing identities across directories and keeping copies of one directory consistent, are solved by mechanisms that also carry risk if misconfigured.

### Trusts: direction and transitivity

A **domain trust** is a relationship in which one domain accepts authentication done by another, so that accounts from the other domain can be granted access to its resources. The language is easy to get backwards, so be precise. "Domain A trusts domain B" means A, which holds the resources, believes B, which holds the accounts. B's users can then be put on A's ACLs. **Trust direction** is that arrow from the trusting (resource) side to the trusted (account) side; access flows the opposite way. A two-way trust is simply two one-way trusts.

A **transitive trust** can be chained: if A trusts B and B trusts C, A also trusts C. A non-transitive trust stops at the two domains that made it. Microsoft's documentation gives the common types:

- **Parent-child and tree-root trusts** are created automatically inside a forest, two-way and transitive. That's why every domain in a forest trusts every other.
- A **forest trust** links the root domains of two forests, one-way or two-way, and is transitive across all the domains in both forests (but not onward to a third forest).
- An **external trust** links one domain to one domain in another forest, is non-transitive, and is mainly used for older or isolated domains.

Two less common types round out the list: a shortcut trust links two domains inside one forest to shorten the referral path between them, and a realm trust links a domain to a non-Windows Kerberos realm such as MIT Kerberos. A forest or external trust can also use selective authentication: users from the other side can then authenticate only to computers that grant them the Allowed-To-Authenticate right.

### SID history and SID filtering

When accounts are migrated between domains they get new SIDs, which would break their access to old resources. **SID history** is an attribute that keeps an account's former SIDs, so they're added to its token and old ACLs still match. Useful in a migration, but dangerous across a trust: if an attacker controls the other forest, they can put *any* SID in an account's SID history, including the SID of your Domain Admins group.

**SID filtering** is the defense: when a token arrives across a trust, the trusting domain drops SIDs the other side has no business presenting. Microsoft's specification of the Kerberos authorization data spells out the rules: a forest trust lets through the SIDs of the other forest's domains but drops any SID that belongs to the trusting forest itself, and an external trust drops those too. By Microsoft's guide for Windows Server 2008, a new external trust is also quarantined by default, which keeps only the SIDs of the directly trusted domain, so look twice at one where somebody turned that off. An administrator can loosen a forest trust by enabling SID history on it (the `/enablesidhistory` option of `netdom trust`), which Microsoft says to do only if you trust the other forest's administrators. Between domains of the same forest, every domain controller trusts every other, and that forest-level filtering doesn't apply, which is another way of saying the forest is the security boundary.

### Child to parent, and across forests

MS-PAC's rule table names each kind of boundary a token can cross. Inside one forest, every domain controller trusts every other, and the table lists no SID filtering at that boundary. Across a forest trust or an external trust, every **ForestSpecific SID** (MS-PAC's name for them) is dropped: the well-known domain RIDs from 500 to 999, among them 512 (Domain Admins), 518 (Schema Admins) and 519 (Enterprise Admins), which are never allowed in a token from outside the forest unless they belong to the domain it came from. So a partner forest's administrator can't hand one of their users your Enterprise Admins SID, whatever they put in SID history.

Inside the forest that protection doesn't exist, and Enterprise Admins is the group that matters. Microsoft describes it as authorized to make forest-wide changes, such as adding child domains, able to change the membership of every administrative group, and existing only in the forest root domain. Now suppose an attacker becomes Domain Admin of the child domain `eu.ad.lab.test`. They control that domain's keys, so they can forge a golden ticket ([Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7)) naming any groups they like, the root domain's Enterprise Admins SID included. MITRE ATT&CK's SID-History Injection technique (T1134.005) notes that Mimikatz uses SID-History Injection to carry golden tickets and DCSync beyond a single domain. The root's domain controllers accept the forged SID, because within the forest nothing filters it. That's the practical meaning of "the forest is the security boundary": whoever owns any domain in a forest can own the whole forest, so every domain controller in every domain of the forest is Tier 0.

There is a quarantine setting for a parent-child trust between a leaf domain and its parent (MS-PAC calls the boundary QuarantinedWithinForest: only the Enterprise Domain Controllers SID and the leaf domain's own SIDs pass), but Microsoft's own guidance says not to use SID filtering to make a "restricted-access" domain within a forest, because it disrupts the forest's normal trust and authentication behavior and causes problems that are hard to troubleshoot. If two parts of an organization need to be isolated from each other's administrators, they need two forests, joined by a trust with SID filtering left on.

Detection follows the same split. When SID history is added to an account, a domain controller writes event 4765 (and 4766 when an attempt fails); Microsoft's list of events to monitor rates both High, and outside a planned migration there should be none. Microsoft's Defender for Identity ([SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3)) alerts on *Suspected SID-History injection* and flags accounts with risky SID history. A forged ticket's extra SIDs never pass through any account's attributes, so 4765 can't catch it; catching those takes ticket and traffic analysis on the domain controllers.

### Replication

Every ordinary (writable) domain controller in a domain holds a writable copy of the directory. A read-only domain controller (RODC), meant for places such as branch offices, holds a copy it can't change and only replicates inward.

**Multi-master replication** is the model in which any domain controller can accept a change, which is then copied to the others. Each domain controller numbers every change it commits with its own increasing **update sequence number (USN)**, and remembers the highest USN it has already pulled from each partner (its high-watermark for that partner), so the next pull asks only for "everything after USN n." A change made directly on a domain controller is an originating write.

When it reaches another domain controller by replication it's a replicated write there: it gets a new local USN but keeps the stamp from where it began, which holds a version number, the originating time and the originating domain controller's ID. Each domain controller also keeps an up-to-dateness vector, the highest originating USN it has seen from every domain controller by any path, so a partner can skip changes it already received another way.

When two domain controllers change the same attribute before they replicate, Microsoft's documented rule is that the change with the higher version number wins; on a version tie, the later originating timestamp wins; and if those match too, the originating domain controller's GUID decides, so every domain controller picks the same winner.

Replication has a security edge too. The right to *request* replication, held by domain controllers and a few accounts such as the Entra Connect sync account, lets a caller pull password hashes. You'll see in *Attacking and defending Active Directory* that an attacker who obtains that right can impersonate a domain controller and ask for every hash in the domain.

The picture shows the one rule that trips most people up before the worked example below: trust and access run in opposite directions.

![Trust direction and access direction run opposite ways. When Northstar trusts partner.example, Northstar is the trusting side and partner.example the trusted side: the arrow of trust points to partner.example, and partner.example's users can be granted access to Northstar's resources.](assets/11-05-trust-direction.svg)

### Worked example: trust paths and a smuggled SID

The course lab has no domains to trust, so `trusts.py` is a **teaching model**. Northstar's forest has `ad.lab.test` and its child `eu.ad.lab.test`; `ad.lab.test` has a one-way forest trust to `partner.example` and a one-way external trust to `legacy.example`. The model searches for a chain of trusts from the resource's domain to the user's domain, honoring transitivity. This first block makes the lesson folder, moves into it and creates the script:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/ad-trusts-and-adcs && cd ~/m11lab/ad-trusts-and-adcs
# Write trusts.py: a teaching model of domain and forest trusts (direction, transitivity) and SID filtering
cat > trusts.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of AD trusts and SID filtering (not AD itself).
A trust from A to B means 'A trusts B': B's accounts may be granted access in A.
Access flows the opposite way to the trust arrow."""
FOREST = {"ad.lab.test": "ad.lab.test", "eu.ad.lab.test": "ad.lab.test",
          "partner.example": "partner.example", "legacy.example": "legacy.example"}
# (trusting, trusted, transitive)
TRUSTS = [("ad.lab.test", "eu.ad.lab.test", True), ("eu.ad.lab.test", "ad.lab.test", True),  # parent-child, automatic
          ("ad.lab.test", "partner.example", True),        # one-way forest trust: Northstar trusts partner
          ("ad.lab.test", "legacy.example", False)]        # one-way external trust, non-transitive

def can_authenticate(user_dom, resource_dom):
    """Is there a chain of trusts from resource_dom to user_dom? Non-transitive trusts can't be chained."""
    if user_dom == resource_dom: return [resource_dom]
    paths = [[resource_dom]]
    while paths:
        p = paths.pop(0)
        for a, b, trans in TRUSTS:
            if a == p[-1] and b not in p and (trans or len(p) == 1):
                if b == user_dom and (trans or len(p) == 1): return p + [b]
                if trans: paths.append(p + [b])
    return None

for user, dom, res in (("kpatel", "eu.ad.lab.test", "ad.lab.test"), ("rnovak", "partner.example", "ad.lab.test"),
                       ("rnovak", "partner.example", "eu.ad.lab.test"), ("jlee", "ad.lab.test", "partner.example"),
                       ("old-svc", "legacy.example", "eu.ad.lab.test")):
    path = can_authenticate(dom, res)
    print(f"{user + '@' + dom:24} -> resource in {res:16}: " + (" trusts ".join(path) if path else "no trust path"))

NS = "S-1-5-21-1000000001-2000000002-3000000003"
PARTNER = "S-1-5-21-4000000004-5000000005-6000000006"
def filter_sids(token, from_forest, filtering=True):
    """SID filtering: drop SIDs in a token that don't belong to the forest the user came from."""
    own = PARTNER if from_forest == "partner.example" else NS
    return [s for s in token if not filtering or s.startswith(own)]
token = [f"{PARTNER}-1120", f"{PARTNER}-513", f"{NS}-512"]   # last one smuggled in via sIDHistory
print("\nrnovak's token as presented:", [s.rsplit('-', 1)[1] for s in token])
print("SID filtering off -> kept   :", [s.rsplit('-', 1)[1] for s in filter_sids(token, "partner.example", False)], "(includes Northstar 512 = Domain Admins)")
print("SID filtering on  -> kept   :", [s.rsplit('-', 1)[1] for s in filter_sids(token, "partner.example")])
PY
```

Run it:

**Linux**

```bash
# Run it
python3 trusts.py
```

```text
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : no trust path
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
```

How the code works:

- `TRUSTS` is a list of tuples, one per one-way trust, in the order (trusting, trusted, transitive).
- `FOREST` maps each domain to its forest's root domain; the worked example doesn't use it yet (Try it part 3 does).
- `can_authenticate` does a breadth-first search.
- `paths` holds partial chains of domains, each starting at the resource's domain; `paths.pop(0)` takes the oldest chain off the front of the list, `p[-1]` is the last domain in that chain, and `for a, b, trans in TRUSTS` unpacks each tuple into three names.
- A trust is followed when it starts from that last domain, doesn't revisit a domain (`b not in p`) and is either transitive or the very first hop (`len(p) == 1`), which is how a non-transitive trust is kept from being chained. Only transitive trusts are put back on the list (`paths.append`) to be extended further.
- The print line joins the chain with the word `trusts` (`" trusts ".join(path)`), and a format spec such as `{res:16}` pads a value to 16 characters so the columns line up.
- In the SID part, `filter_sids` builds a new list with a list comprehension (keep each `s` for which the condition is true), and `s.rsplit('-', 1)[1]` splits a SID once at its last `-` and keeps the part after it, the RID.

The first five lines show direction and transitivity. The European user reaches the root domain through the automatic parent-child trust. The partner user rnovak reaches `ad.lab.test` directly, and also `eu.ad.lab.test`, because the forest trust is transitive across the trusting forest's domains. Jordan Lee (`jlee`) can't be granted access in the partner forest at all: the trust is one-way, and Northstar trusts the partner, not the reverse. And `old-svc` from the legacy domain can reach `ad.lab.test` (the domain the external trust was made with) but not the child domain, because external trusts don't chain.

The last three lines are the SID history attack. rnovak's token arrives with two partner SIDs and a third, smuggled in through SID history: Northstar's own domain SID followed by `512`, Domain Admins. Without SID filtering, Northstar would treat rnovak as a Domain Admin. With it, every SID that doesn't belong to the partner domain is dropped, and the token is just rnovak's real groups.

The model is simpler than real AD in ways that matter. A real forest trust passes SIDs from every domain in the partner forest and drops the trusting forest's own SIDs; the model knows only one partner domain SID. Real filtering also follows a longer rule table in MS-PAC, which treats well-known SIDs, reserved RIDs below 1000 and quarantined trusts specially. And the model's test `s.startswith(own)` is a text shortcut that would also accept a different domain whose SID merely begins with the same digits; Try it part 4 shows and fixes this. Finally, the path search treats the forest trust as an ordinary transitive link, so if the partner forest also trusted a third forest, the model would chain straight into it. Real AD never does: a forest trust isn't extended to a third forest. Try it part 3 shows that gap and fixes it.

Replication in miniature is `repl.py`, another teaching model: two domain controllers edit Jordan's title five seconds apart before replicating. This block creates it:

**Linux**

```bash
# Write repl.py: a teaching model of multi-master replication where two DCs edit the same attribute
cat > repl.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of multi-master replication (not the real DRS protocol).
Each DC stamps its own changes with its own update sequence number (USN) and
tracks, per partner, the highest partner USN it has already pulled. When two DCs change
the same attribute before replicating, the higher version wins; on a version tie
the later timestamp wins (Microsoft's documented conflict rule)."""
class DC:
    def __init__(self, name): self.name, self.usn, self.data, self.log, self.seen = name, 0, {}, [], {}
    def write(self, attr, value, when):
        self.usn += 1
        ver = self.data.get(attr, (None, 0, 0))[1] + 1
        self.data[attr] = (value, ver, when); self.log.append((self.usn, attr))
    def pull(self, other):
        since = self.seen.get(other.name, 0); got = []
        for usn, attr in other.log:
            if usn <= since: continue
            theirs, mine = other.data[attr], self.data.get(attr, (None, 0, 0))
            if (theirs[1], theirs[2]) > (mine[1], mine[2]):
                self.usn += 1                   # applying a replicated change uses a local USN too
                self.data[attr] = theirs; got.append(attr)   # (real AD also dampens echoes with an up-to-dateness vector)
        self.seen[other.name] = other.usn
        return got

dc01, dc02 = DC("dc01"), DC("dc02")
dc01.write("jlee.title", "Analyst", when=100); dc02.pull(dc01); dc01.pull(dc02)
print("start      dc01:", dc01.data["jlee.title"][:2], " dc02:", dc02.data["jlee.title"][:2])
dc01.write("jlee.title", "Senior Analyst", when=200)       # HR edits on dc01
dc02.write("jlee.title", "Lead Analyst", when=205)         # help desk edits on dc02, 5s later
print("conflict   dc01:", dc01.data["jlee.title"][:2], " dc02:", dc02.data["jlee.title"][:2])
dc01.pull(dc02); dc02.pull(dc01)
print("converged  dc01:", dc01.data["jlee.title"][:2], " dc02:", dc02.data["jlee.title"][:2])
print("local USNs  dc01:", dc01.usn, " dc02:", dc02.usn, "(each DC keeps its own counter; they never need to match)")
PY
```

Run it:

**Linux**

```bash
# Run it
python3 repl.py
```

```text
start      dc01: ('Analyst', 1)  dc02: ('Analyst', 1)
conflict   dc01: ('Senior Analyst', 2)  dc02: ('Lead Analyst', 2)
converged  dc01: ('Lead Analyst', 2)  dc02: ('Lead Analyst', 2)
local USNs  dc01: 3  dc02: 2 (each DC keeps its own counter; they never need to match)
```

How the code works:

- `class DC` describes one domain controller, and `DC("dc01")` makes an instance of it ([Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1) introduced classes).
- `__init__` runs when an instance is made, and `self` is that instance, so `self.usn` is this controller's own counter.
- The first line of `__init__` sets five attributes at once: the name, a USN of 0, an empty dictionary `data` (attribute name to a tuple of value, version and time), an empty list `log` (one `(usn, attr)` pair per local write) and an empty dictionary `seen` (partner name to the highest partner USN already pulled).
- `write` adds 1 to the USN, reads the current version with `self.data.get(attr, (None, 0, 0))`, which returns the stored tuple or the default `(None, 0, 0)` if there isn't one yet, and stores the new value with the version plus 1.
- `pull` walks the partner's log, skips (`continue`) entries at or below the USN it has already seen from that partner, and compares `(version, time)` tuples. Python compares tuples item by item, so the higher version wins and the time only matters when the versions are equal.
- In the printed lines, `[:2]` keeps the first two items of each tuple, the value and its version, and leaves out the time.

Each tuple is the value and its version number. Both edits produced version 2, a tie, so the later edit (dc02's, five seconds after dc01's) wins on both controllers after they pull from each other. The USN counters differ because each domain controller numbers the writes it commits, including the ones it applies from a partner. The model leaves out three things, and you shouldn't carry them over to real AD. First, it never breaks an exact tie: if both edits have the same version and the same time, `>` is false in both directions and the two controllers keep different values (Try it part 6 shows this); real AD falls back to the originating domain controller's GUID. Second, `pull` applies a partner's change but doesn't add it to its own `log`, so a third controller pulling only from dc02 would never see dc01's change; real AD passes replicated changes on and uses the up-to-dateness vector to avoid sending duplicates. Third, times are plain numbers you pass in, not clock readings.

On a real domain, `repadmin /showrepl` shows each partner and the last successful replication, and `repadmin /showobjmeta` shows an object's per-attribute version numbers; neither can run in the course lab.

The same smuggled SID behaves differently depending on which boundary it crosses. `trustsid.py` is a **teaching model** of a few rules from MS-PAC's table: a token arrives at the root domain `ad.lab.test` from the child domain, from the child domain with its trust quarantined, and from the partner forest, each time carrying a forged Enterprise Admins SID. The domain SIDs are short made-up ones so the output fits. This block creates it:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-trusts-and-adcs
# Write trustsid.py: what happens to a forged Enterprise Admins SID at each kind of trust boundary
cat > trustsid.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of SID filtering at trust boundaries, after the rule table in Microsoft's MS-PAC 4.1.2.2
(a few of its rules only: RIDs 500 to 999 are 'ForestSpecific', valid only inside their own forest)."""
ROOT, EU, PARTNER = "S-1-5-21-111-111-111", "S-1-5-21-222-222-222", "S-1-5-21-333-333-333"
FOREST = {ROOT: "ad.lab.test", EU: "ad.lab.test", PARTNER: "partner.example"}
EA = ROOT + "-519"                      # Enterprise Admins: the forest root domain's SID + 519

def passes(sid, boundary, from_dom):
    dom, rid = sid.rsplit("-", 1)
    forest_specific = int(rid) < 1000
    if boundary == "WithinForest":
        return True                                      # every DC trusts every other DC in the forest
    if boundary == "QuarantinedWithinForest":
        return dom == from_dom                           # only the leaf domain's own SIDs (simplified)
    if boundary in ("CrossForest", "External"):
        return not (forest_specific and FOREST.get(dom) == "ad.lab.test")   # our forest's privileged SIDs are dropped
    raise ValueError(boundary)

CASES = [  # (who signs in, home domain SID, boundary into ad.lab.test)
    ("kpatel@eu.ad.lab.test", EU, "WithinForest"),
    ("kpatel@eu.ad.lab.test", EU, "QuarantinedWithinForest"),
    ("rnovak@partner.example", PARTNER, "CrossForest"),
]
for who, home, boundary in CASES:
    token = [home + "-1105", home + "-513", EA]          # the last SID is forged: extra SIDs or SID history
    kept = [s for s in token if passes(s, boundary, home)]
    print(f"{who:23} {boundary:24} EA kept: {EA in kept!s:5}  kept {[s.rsplit('-', 1)[1] for s in kept]}")
PY
```

Run it:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-trusts-and-adcs
# Run it
python3 trustsid.py
```

```text
kpatel@eu.ad.lab.test   WithinForest             EA kept: True   kept ['1105', '513', '519']
kpatel@eu.ad.lab.test   QuarantinedWithinForest  EA kept: False  kept ['1105', '513']
rnovak@partner.example  CrossForest              EA kept: False  kept ['1105', '513']
```

How the code works: `sid.rsplit("-", 1)` splits a SID once at its last `-` into the domain part and the RID, and `int(rid) < 1000` is the ForestSpecific test. `passes` returns whether one SID survives one boundary: within the forest everything passes; a quarantined child may present only its own domain's SIDs; across a forest or external trust, ForestSpecific SIDs of Northstar's own forest are dropped. `{EA in kept!s:5}` turns the true-or-false answer into text (`!s`) so it can be padded to five characters.

The first line is the child-to-parent problem: kpatel's token from `eu.ad.lab.test` keeps 519, and the root treats the bearer as an Enterprise Admin. Quarantining the child drops it, at the cost Microsoft warns about. The partner forest's token loses 519 with no special setting, because a forest trust filters ForestSpecific SIDs by default. The model leaves out most of the real table: the Enterprise Domain Controllers SID, the always-filtered and never-filtered classes, SIDs of 1000 and above, and the rule that rejects a token whose logon domain claims to be inside the local forest.

On the lab domain from Mission 11 Part 2 you can read the same facts from the real directory. The lab has one domain and no trusts, so two lines print nothing interesting, which is itself the baseline. In an elevated Windows PowerShell on the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: the domains in this forest, and how many trusts it has
(Get-ADForest).Domains; "trusts: $(@(Get-ADTrust -Filter *).Count)"
# The SID of Enterprise Admins: the forest root domain's SID followed by RID 519
(Get-ADGroup 'Enterprise Admins').SID.Value
# Each trust's SID filtering settings (prints nothing where there are no trusts)
Get-ADTrust -Filter * | Select-Object Name, Direction, IntraForest, ForestTransitive, SIDFilteringForestAware, SIDFilteringQuarantined
# How many objects carry anything in sIDHistory
"objects with sIDHistory: $(@(Get-ADObject -LDAPFilter '(sIDHistory=*)').Count)"
```

The course's run, on DC01 on December 9, 2026:

```text
ad.lab.test
trusts: 0
S-1-5-21-3727506159-2982025340-189311357-519
objects with sIDHistory: 0
```

One domain, no trusts, no SID history anywhere, and an Enterprise Admins SID that is the domain's SID with 519 on the end. On a domain with trusts, the `Get-ADTrust` line prints one row per trust; a Microsoft blog on checking SID filtering (archived on Microsoft Learn, December 2015) explains how to read two columns: `SIDFilteringForestAware` true on a forest trust, or `SIDFilteringQuarantined` false on an external trust, means SID filtering is disabled on that trust. Any `objects with sIDHistory` above 0 is a migration leftover to clean up or an injection to investigate.

### Check your understanding

1. A colleague reads "Northstar trusts partner.example" as Northstar's users getting into the partner's systems. Explain which way access really flows.
2. Explain to a colleague why SID filtering matters on a trust to another forest but not between two domains in one forest.
3. Two administrators change the same user's phone number on different domain controllers at nearly the same moment, each for the first time since the account was created. Which value survives?

## AD CS and certificates

### The problem

Passwords can be phished and NT hashes can be passed, so Northstar wants smart cards and certificate-based Wi-Fi logon. That needs a certificate authority that knows who everyone is, issues each person a certificate that proves their identity, and lets domain controllers accept those certificates at logon. Building that from scratch is hard. Active Directory has one built in, and the convenience of issuing certificates to thousands of users automatically is exactly what makes a single bad setting dangerous.

### Enterprise CAs, templates and enrollment

**Active Directory Certificate Services (AD CS)** is the Windows Server role that runs a PKI integrated with Active Directory. The CA concepts are the ones you learned in [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4); what AD CS adds is automation tied to the directory.

An **enterprise CA** is an AD CS certificate authority that's registered in the directory, reads account information from it, and issues certificates according to templates. A **certificate template** is a directory object that defines what kind of certificate a CA will issue and to whom: its validity, its key usages, where the subject name comes from, whether a manager must approve it, and which groups may request it. **Certificate enrollment** is the process of requesting and receiving a certificate from a template, which domain-joined machines can do automatically (autoenrollment).

A certificate's **extended key usage (EKU)** lists what it may be used for, such as server authentication for a TLS site or Client Authentication for proving a client's identity. A certificate with an EKU that permits client authentication (Client Authentication, PKINIT Client Authentication, Smart Card Logon, Any Purpose, or no EKU at all), issued by a CA the domain trusts for logon (the NTAuth store), can be presented to the KDC to get a TGT, just like a password. Because a CA's signing key can mint logon credentials for anyone, Microsoft's tier model places AD CS certificate authorities in Tier 0.

### ESC1: when the requester picks the name

Where does the identity in a certificate come from? A template can either build the subject and SAN from the requester's directory account, or let the request supply them. The second option, which Certified Pre-Owned calls **enrollee-supplied subject**, exists for cases like web server certificates where the requester must type a host name. On an authentication template it's catastrophic: the requester decides whose name goes in the certificate.

ESC1 is the combination of five settings on one template: the enrollee supplies the subject; the EKU allows client authentication (any of the EKUs listed above); low-privileged groups such as Domain Users may enroll, both on the template and on the enterprise CA; no manager approval is required; and no authorized signatures are required (a template can demand that a request be co-signed by someone who already holds a suitable certificate). With all five, any user can request a client-authentication certificate whose SAN says `administrator@ad.lab.test`, and then use it to log on as the administrator. The fixes are on the template: build the name from the directory, remove client authentication where it isn't needed, require approval or an authorized signature, and restrict who can enroll on both the template and the CA.

Microsoft's KB5014754 (May 10, 2022) addressed a related class of spoofing flaws (including CVE-2022-26923) by making domain controllers require **strong certificate mapping**: a certificate must be tied to an account by something that can't be reused, such as the account's SID in a certificate extension the CA adds, rather than by a name or email alone. Per the KB, domain controllers moved to Full Enforcement with the February 2025 updates, and the option to fall back to compatibility mode ended on September 9, 2025. When a domain controller meets a valid certificate it can't map strongly, the KB documents events from the KDC: event 39 (no strong mapping; a warning in Compatibility mode and an error in Full Enforcement) and event 41 (the certificate carries a SID that doesn't match the account it maps to). That hardens certificate logon, but it doesn't make a template that lets requesters name anyone safe; fixing the template is still the defense.

### Worked example: two template policies, one request

You can't run AD CS in the course lab, but the critical step, what goes into the SAN, can be shown with the lab CA tools from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4). `openssl` plays the CA, and two extension files stand in for two template settings. The commands run in a `ca` folder inside the lesson folder.

First a lab issuing CA, and a certificate request from Jordan in which Jordan has put an administrator's user principal name (UPN) in the SAN. The UPN is carried in an `otherName` field with Microsoft's UPN object identifier, `1.3.6.1.4.1.311.20.2.3`. Both keys are elliptic-curve P-256 (ECDSA) keys, a key type real certificate-logon certificates use alongside RSA:

**Linux**

```bash
# Make the certificate lab folder and move into it
mkdir -p ~/m11lab/ad-trusts-and-adcs/ca && cd ~/m11lab/ad-trusts-and-adcs/ca
# Make a lab issuing CA: a new P-256 EC key (-nodes: key not encrypted) and a self-signed certificate valid 30 days
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=Northstar Lab Issuing CA"
# jlee makes a key and a certificate request that asks for administrator's UPN in the subjectAltName (otherName 1.3.6.1.4.1.311.20.2.3 is the UPN)
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout jlee.key -out jlee.csr -subj "/CN=jlee" \
  -addext "subjectAltName=otherName:1.3.6.1.4.1.311.20.2.3;UTF8:administrator@ad.lab.test"
# Show the name the request is for
openssl req -in jlee.csr -noout -subject
# Show the request as text and keep the SAN line plus the one after it (grep -A1)
openssl req -in jlee.csr -noout -text | grep -A1 "Subject Alternative Name"
```

```text
-----
-----
subject=CN = jlee
                X509v3 Subject Alternative Name: 
                    othername: UPN::administrator@ad.lab.test
```

What the options do: `req -x509` makes a self-signed certificate straight away instead of a request (this is the CA's own certificate); `-newkey ec -pkeyopt ec_paramgen_curve:P-256` makes a new P-256 elliptic-curve key; `-nodes` stores that key unencrypted (fine for a throwaway lab key, never for a real CA); `-keyout` and `-out` name the key file and the certificate or request file; `-days` sets the validity in days; `-subj` sets the subject on the command line instead of asking for it; and `-addext` adds an extension, here the SAN, to the request. `openssl req -in jlee.csr -noout -subject` reads the request back and prints only its subject (`-noout` leaves out the encoded request itself), and `grep -A1` prints each matching line plus the one after it.

The two `-----` lines are openssl's key-generation progress. The request is from `CN = jlee` but asks for the UPN `administrator@ad.lab.test`. Nothing stops a requester from asking; the question is what the CA does with it. (The keys themselves are new random keys every time you run this, which is why the commands print only names, never key material.)

`supply-in-request.ext` models an ESC1 template that copies the requested name. It writes that name in by hand, because `openssl x509 -req` ignores the extensions inside a request unless you tell it to copy them (Try it Part 8 does). `from-directory.ext` models a safe template that writes the requester's own UPN from the directory. Both add the client-authentication EKU. `printf` writes its text with each `\n` turned into a line break, and `>` saves it to the file. In `openssl x509 -req`, `-CA` and `-CAkey` give the CA certificate and key to sign with, `-CAcreateserial` creates the file `ca.srl`, which holds the next serial number, if it doesn't exist yet, and `-extfile` names the file of extensions to put in the certificate. In the check, `-ext extendedKeyUsage,subjectAltName` prints just those two extensions, and `openssl verify -CAfile ca.crt` checks each certificate's signature against the CA:

**Linux**

```bash
# Extension file that takes the name from the request (administrator): the ESC1 mistake
printf 'extendedKeyUsage = clientAuth\nsubjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:administrator@ad.lab.test\n' > supply-in-request.ext
# Extension file that takes the name from the directory (jlee)
printf 'extendedKeyUsage = clientAuth\nsubjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:jlee@ad.lab.test\n' > from-directory.ext
# CA signs the request with the requested name, valid 7 days, into bad.crt
openssl x509 -req -in jlee.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile supply-in-request.ext -out bad.crt
# CA signs the same request with the directory name into good.crt
openssl x509 -req -in jlee.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile from-directory.ext -out good.crt
# For each certificate, print its subject, issuer, EKU and SAN
for c in bad good; do echo "--- $c.crt"; openssl x509 -in $c.crt -noout -subject -issuer -ext extendedKeyUsage,subjectAltName; done
# Both chain to the lab CA: verify can't tell them apart
openssl verify -CAfile ca.crt bad.crt good.crt
```

```text
Certificate request self-signature ok
subject=CN = jlee
Certificate request self-signature ok
subject=CN = jlee
--- bad.crt
subject=CN = jlee
issuer=CN = Northstar Lab Issuing CA
X509v3 Extended Key Usage: 
    TLS Web Client Authentication
X509v3 Subject Alternative Name: 
    othername: UPN::administrator@ad.lab.test
--- good.crt
subject=CN = jlee
issuer=CN = Northstar Lab Issuing CA
X509v3 Extended Key Usage: 
    TLS Web Client Authentication
X509v3 Subject Alternative Name: 
    othername: UPN::jlee@ad.lab.test
bad.crt: OK
good.crt: OK
```

Both certificates are validly signed by the same CA (`OK`), both say `CN = jlee`, and both allow client authentication. The only difference is the UPN in the SAN, and that's the field Windows uses to find the account at certificate logon. `bad.crt`, issued under the copy-the-request template, names the administrator: Jordan now holds a credential that says they are the administrator, signed by a CA the domain trusts. `good.crt` names `jlee`, whatever they asked for. The CA's signature proves *who issued* the certificate, not that the name in it is right; that guarantee comes entirely from the template. One more gap between the model and real AD CS: since the May 2022 updates, an enterprise CA adds a SID extension (OID `1.3.6.1.4.1.311.25.2`) to certificates issued from templates that build the name from the directory, and that SID is what strong mapping checks. The lab certificates have no SID extension, so this model shows only the name, not strong mapping.

On a real enterprise CA, `certutil -v -dsTemplate` lists templates and their flags (look for `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` in the name flags), and the free tools PingCastle and Purple Knight, both mentioned in the joint guidance, report ESC1-style templates. None of them can run in the course lab.

### Check your understanding

4. A colleague trusts the UPN in `bad.crt` because its signature verifies against the CA. Explain why a valid signature isn't enough.
5. List the five template conditions that together make ESC1, and give one fix for each.
6. A manager asks why the AD CS servers get the same protection as domain controllers. Explain why Microsoft places them in Tier 0.

## Common mistakes

**Reading trust direction backwards.** "A trusts B" means B's users can be granted access to A's resources. Draw the arrow from the resource side to the account side, then read access the other way.

**Disabling SID filtering to make a migration work.** It lets the other forest present any SID, including your Domain Admins. Keep it on for trusts to other forests and finish migrations instead.

**Treating a separate domain as isolated.** Domains in one forest trust each other transitively, without the SID filtering a forest trust applies. Isolation needs a separate forest and a filtered trust.

**Letting requesters supply the subject on authentication templates.** Combined with client authentication and open enrollment, it lets any user become anyone. Build names from the directory, require approval and restrict enrollment.

**Treating the CA as an ordinary server.** Its key can mint logon credentials for every account. Protect AD CS servers as Tier 0, like domain controllers.

## Try it

This takes about 50 minutes, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest). You need only `python3` and `openssl`; nothing here needs root or an install. Parts 1 to 6 work in the lesson folder, parts 7 and 8 in its `ca` folder, part 9 is reading and reasoning only, and part 10 is back in the lesson folder. Start by standing in the lesson folder and checking the worked examples' files are there:

**Linux**

```bash
# Move into the lab folder and list it
cd ~/m11lab/ad-trusts-and-adcs && ls
```

You should see `ca`, `repl.py`, `trusts.py` and `trustsid.py`. If any is missing, or you want to start a part over from a clean copy, rerun the worked example blocks in order: they recreate the folder and overwrite the scripts with fresh copies (the CA block makes new random keys, which is fine). The parts change the scripts for you with `sed -i` (edit the file in place) and `cat >>` (add lines to the end of a file), so you never edit Python by hand. Run the parts in order, because later parts expect the earlier changes. `python3 -c '...'` runs one line of Python, and `import trusts` inside it loads your `trusts.py` as a module: that runs the whole script first, so its normal output prints before the answer you asked for, which is always the last line or lines.

**Part 1: Make the forest trust two-way.**

Purpose: see that every trust arrow grants access in the opposite direction, and that a two-way trust is just two one-way trusts.

Do: add the reverse forest trust, from `partner.example` to `ad.lab.test`, on a new line right after the `TRUSTS` list, then rerun the script. The `sed` command finds the line that ends the list and adds (`a`) the new line after it:

**Linux**

```bash
# Append (sed a) a line after the trust list: the forest trust becomes two-way
sed -i '/"legacy.example", False)]/a TRUSTS.append(("partner.example", "ad.lab.test", True))   # Try it part 1: forest trust now two-way' trusts.py
# Rerun the model
python3 trusts.py
```

```text
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
```

Expected: compare the five path lines with the worked example's output. Exactly one of them changes. Write down which, what it says now, and why only that one.

If it differs: if nothing changed, run `grep -n "part 1" trusts.py`. No match means the `sed` pattern didn't find the line, so recreate `trusts.py` from the worked example and run the `sed` again. Two matches mean you ran it twice: recreate the script and run it once.

**Part 2: Where an external trust stops.**

Purpose: check the claim from the worked example that `old-svc` can be granted access in `ad.lab.test`, the domain the external trust was made with, but not in its child domain.

Do: ask `can_authenticate` both questions directly:

**Linux**

```bash
# Can legacy.example users reach ad.lab.test, and eu.ad.lab.test?
python3 -c 'import trusts; print(trusts.can_authenticate("legacy.example", "ad.lab.test")); print(trusts.can_authenticate("legacy.example", "eu.ad.lab.test"))'
```

```text
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
['ad.lab.test', 'legacy.example']
None
```

Expected: the last two lines are the answers. A list is the chain of trusts the model found, from the resource's domain to the user's domain; `None` means there's no path. Say which question got which answer, and why.

If it differs: `ModuleNotFoundError: No module named 'trusts'` means you aren't in `~/m11lab/ad-trusts-and-adcs`; `cd` there and run it again. If both answers are `None`, check that `TRUSTS` still holds `("ad.lab.test", "legacy.example", False)` with `grep -n legacy trusts.py`.

**Part 3: A third forest.**

Purpose: test the rule that a forest trust doesn't extend to a third forest, see the model break it, and fix the model.

Do: first add a third forest that the partner forest trusts, at the end of the script, and ask whether a user from it can be granted access in `ad.lab.test`:

**Linux**

```bash
# Append a third forest that the partner forest trusts
cat >> trusts.py <<'PY'
# Try it part 3: the partner forest also trusts a third forest
FOREST["third.example"] = "third.example"
TRUSTS.append(("partner.example", "third.example", True))
PY
# Can third.example users reach ad.lab.test?
python3 -c 'import trusts; print(trusts.can_authenticate("third.example", "ad.lab.test"))'
```

```text
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
['ad.lab.test', 'partner.example', 'third.example']
```

Then add the missing rule to `can_authenticate`: a path may cross into another forest only from the resource's own forest, so it crosses a forest boundary at most once. The `sed` command adds one more condition to the `if` line that decides whether a trust is followed, `grep` shows the changed line, and the last two commands ask the same question again and rerun the whole script:

**Linux**

```bash
# Add the missing rule: a path may cross into another forest only from the resource's own forest
sed -i 's/if a == p\[-1\] and b not in p and/if a == p[-1] and b not in p and not (FOREST[b] != FOREST[a] and FOREST[a] != FOREST[p[0]]) and/' trusts.py
# Show the changed line with its number
grep -n "FOREST\[a\]" trusts.py
# Ask again
python3 -c 'import trusts; print(trusts.can_authenticate("third.example", "ad.lab.test"))'
# Rerun the whole model
python3 trusts.py
```

```text
20:            if a == p[-1] and b not in p and not (FOREST[b] != FOREST[a] and FOREST[a] != FOREST[p[0]]) and (trans or len(p) == 1):
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
None
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
```

Expected: before the fix, the last line is a path that runs through `partner.example` into `third.example`; after it, the answer is `None`, and `python3 trusts.py` prints the same five path lines as at the end of part 1. Explain why the first answer is wrong for real AD.

If it differs: `KeyError: 'third.example'` means the `FOREST` line wasn't added; check the end of the file with `tail -4 trusts.py`. If `grep` prints nothing, the `sed` didn't match (perhaps you recreated `trusts.py` after part 1): redo part 1 and this part. If `grep` shows the new condition twice on one line, you ran the `sed` twice: recreate the script and redo parts 1 and 3.

**Part 4: A SID that only looks like the partner's.**

Purpose: see why SID filtering must compare the domain part of a SID exactly, not as a text prefix.

Do: give `filter_sids` a token holding one SID from a made-up domain whose last number starts with the partner's digits (`...-60000000061` instead of `...-6000000006`), then fix the comparison and try again. `trusts.PARTNER + "1-1105"` builds that SID by gluing text onto the end of the partner domain SID:

**Linux**

```bash
# Filter a SID whose domain only starts with the partner's digits
python3 -c 'import trusts; print(trusts.filter_sids([trusts.PARTNER + "1-1105"], "partner.example"))'
# Fix the comparison: the domain part must match exactly, up to the next dash
sed -i 's/s.startswith(own)]/s.startswith(own + "-")]/' trusts.py
# Filter the same SID again
python3 -c 'import trusts; print(trusts.filter_sids([trusts.PARTNER + "1-1105"], "partner.example"))'
```

```text
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
['S-1-5-21-4000000004-5000000005-60000000061-1105']
kpatel@eu.ad.lab.test    -> resource in ad.lab.test     : ad.lab.test trusts eu.ad.lab.test
rnovak@partner.example   -> resource in ad.lab.test     : ad.lab.test trusts partner.example
rnovak@partner.example   -> resource in eu.ad.lab.test  : eu.ad.lab.test trusts ad.lab.test trusts partner.example
jlee@ad.lab.test         -> resource in partner.example : partner.example trusts ad.lab.test
old-svc@legacy.example   -> resource in eu.ad.lab.test  : no trust path

rnovak's token as presented: ['1120', '513', '512']
SID filtering off -> kept   : ['1120', '513', '512'] (includes Northstar 512 = Domain Admins)
SID filtering on  -> kept   : ['1120', '513']
[]
```

Expected: compare the last line of the first run with the last line of the second. One keeps the made-up SID and one drops it. The three token lines above them don't change, because the real partner SIDs still match.

If it differs: if both runs keep the SID, run `grep -n startswith trusts.py`; the line should now read `s.startswith(own + "-")`. If it doesn't, recreate the script and redo parts 1, 3 and 4.

**Part 5: The earlier edit.**

Purpose: confirm that a version tie is broken by the time of the edit, not by which controller pulls first.

Do: make dc02's edit happen at time 195, before dc01's edit at 200, and rerun:

**Linux**

```bash
# Make dc02's edit happen at time 195, before dc01's
sed -i 's/when=205)/when=195)/' repl.py
# Rerun the replication model
python3 repl.py
```

```text
start      dc01: ('Analyst', 1)  dc02: ('Analyst', 1)
conflict   dc01: ('Senior Analyst', 2)  dc02: ('Lead Analyst', 2)
converged  dc01: ('Senior Analyst', 2)  dc02: ('Senior Analyst', 2)
local USNs  dc01: 2  dc02: 3 (each DC keeps its own counter; they never need to match)
```

Expected: look at the `converged` line. Which value do both controllers hold now, and which controller's edit was it? Then look at the `local USNs` line and say which controller applied a partner's change this time.

If it differs: run `grep -n "when=" repl.py`; you should see 100, 200 and 195. If you still see 205, the `sed` didn't match: recreate `repl.py` from the worked example and run this part again.

**Part 6: An exact tie.**

Purpose: find the case the model can't settle, and name the rule real AD adds.

Do: give both edits the same time, 200, rerun, then put dc02's time back to 205 (the last `sed` only touches the line with `help desk` on it):

**Linux**

```bash
# Give both edits the same time, 200
sed -i 's/when=195)/when=200)/' repl.py
# Rerun it
python3 repl.py
# Put dc02's time back to 205 (only on the line containing help desk)
sed -i '/help desk/s/when=200)/when=205)/' repl.py
```

```text
start      dc01: ('Analyst', 1)  dc02: ('Analyst', 1)
conflict   dc01: ('Senior Analyst', 2)  dc02: ('Lead Analyst', 2)
converged  dc01: ('Senior Analyst', 2)  dc02: ('Lead Analyst', 2)
local USNs  dc01: 2  dc02: 2 (each DC keeps its own counter; they never need to match)
```

Expected: look at the `converged` line again. Do the two controllers agree? Find the line in `pull` that decides, and explain the result.

If it differs: `grep -n "when=" repl.py` after the first `sed` should show 100, 200 and 200. If you skipped part 5, the first `sed` finds no 195; run part 5 first. After the last `sed`, the times should read 100, 200 and 205 again.

**Part 7: A web server template.**

Purpose: see that the same request gives a far less dangerous certificate when the template's EKU is server authentication.

Do: move into the `ca` folder, write a third extension file, `web.ext`, that models a web server template, issue `web.crt` from Jordan's request and inspect it. This needs `ca.crt`, `ca.key` and `jlee.csr` from the worked example:

**Linux**

```bash
# Work in the certificate lab folder
cd ~/m11lab/ad-trusts-and-adcs/ca
# Extension file for a web server certificate
printf 'extendedKeyUsage = serverAuth\nsubjectAltName = DNS:intranet.ad.lab.test\n' > web.ext
# Sign jlee's request with the web server extensions into web.crt
openssl x509 -req -in jlee.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile web.ext -out web.crt
# Show its subject, EKU and SAN
openssl x509 -in web.crt -noout -subject -ext extendedKeyUsage,subjectAltName
```

```text
Certificate request self-signature ok
subject=CN = jlee
subject=CN = jlee
X509v3 Extended Key Usage:
    TLS Web Server Authentication
X509v3 Subject Alternative Name:
    DNS:intranet.ad.lab.test
```

Expected: read the subject, the EKU and the SAN. Compare them with `bad.crt`, and explain why letting the requester supply the name is less dangerous here.

If it differs: `Could not open file` or `No such file or directory` for `jlee.csr`, `ca.crt` or `ca.key` means the worked example's CA block hasn't run in this folder: rerun it (it makes new keys) and then this part.

**Part 8: A CA that really copies the request.**

Purpose: in the worked example, `supply-in-request.ext` wrote the administrator's name in by hand. Here the CA copies the extensions from Jordan's request (`-copy_extensions copy`), which is what an ESC1 template does with the requested name.

Do: write an extension file with only the EKU, then issue and inspect `copied.crt`:

**Linux**

```bash
# Extension file with only the EKU
printf 'extendedKeyUsage = clientAuth\n' > eku-only.ext
# Sign the request copying its extensions (-copy_extensions copy), as an ESC1 template does
openssl x509 -req -in jlee.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -copy_extensions copy -extfile eku-only.ext -out copied.crt
# Show the subject, EKU and SAN that ended up in it
openssl x509 -in copied.crt -noout -subject -ext extendedKeyUsage,subjectAltName
```

```text
Certificate request self-signature ok
subject=CN = jlee
subject=CN = jlee
X509v3 Subject Alternative Name:
    othername: UPN::administrator@ad.lab.test
X509v3 Extended Key Usage:
    TLS Web Client Authentication
```

Expected: `eku-only.ext` names no SAN, yet the certificate should show a SAN; say where it came from and what that means for a template that copies the request.

If it differs: if `openssl` rejects `-copy_extensions` as an unknown option, you aren't on the OpenSSL 3.0 series the course uses (check with `openssl version`); use the answer under Check your answers instead. If the SAN is missing, check with `openssl req -in jlee.csr -noout -text | grep -A1 "Subject Alternative Name"` that Jordan's request still asks for the administrator's UPN.

**Part 9: Read the real Windows side.**

Purpose: practice what a defender would look at on real AD and AD CS, which the course lab can't run. No commands; answer from this lesson's text and write your answers down.

Do: answer three questions.

- (a) On a real enterprise CA, `certutil -v -dsTemplate` shows a template whose name flags include `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`. What else do you check on that template, and on the CA, before you call it ESC1?
- (b) A domain controller in Full Enforcement receives a logon certificate like `bad.crt`: a valid signature from a trusted CA, a UPN in the SAN, but no SID extension and no explicit mapping on the account. What does KB5014754 say happens, and which KDC event would you look for?
- (c) After part 6, which `repadmin` command would show the version of Jordan's title on a real domain controller, and what would real AD use to settle the tie the model couldn't?

Expected: three short written answers that name specific settings, an event number and a command.

If it differs: compare with the answers under Check your answers, then reread "ESC1: when the requester picks the name" and the "Replication" section.

**Part 10: An external trust and the forged SID.**

Purpose: check that an external trust, not only a forest trust, drops the trusting forest's ForestSpecific SIDs.

Do: make a copy of `trustsid.py` with a fourth case, a user from `legacy.example` arriving over the external trust with the same forged Enterprise Admins SID, and run it. The `sed` command adds (`a\`) a line after the partner case:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-trusts-and-adcs
# Make trustsid_ext.py with a fourth case: a user from an external trust to legacy.example, the same forged SID
sed -e '/^    ("rnovak@partner.example"/a\    ("old-svc@legacy.example", "S-1-5-21-444-444-444", "External"),' trustsid.py > trustsid_ext.py
# Run it and keep the last line
python3 trustsid_ext.py | tail -n 1
```

```text
old-svc@legacy.example  External                 EA kept: False  kept ['1105', '513']
```

Expected: one line for `old-svc@legacy.example` with `External` and `EA kept: False`.

If it differs: if the last line is still rnovak's, the `sed` pattern didn't match; rerun the `trustsid.py` block from the worked example and try again.

## Summary

- A domain trust lets one domain accept another's authentication; "A trusts B" means B's users can be granted access in A.
- Parent-child trusts are automatic, two-way and transitive; forest trusts are transitive across two forests; external trusts are non-transitive.
- SID history keeps old SIDs after migration; SID filtering drops foreign SIDs at a forest trust so they can't be abused.
- Inside a forest nothing filters SIDs, so a child domain's Domain Admin can forge the root's Enterprise Admins SID; forest and external trusts drop ForestSpecific SIDs (RIDs 500 to 999), and 4765 logs SID history being added.
- Multi-master replication lets any domain controller accept changes; USNs track what's been pulled, and higher version then later time wins a conflict.
- AD CS runs an enterprise CA that issues certificates from templates; a client-authentication certificate from a trusted CA can log on like a password.
- ESC1 is enrollee-supplied subject plus an authentication EKU plus open enrollment plus no approval and no authorized signatures; fix the template.
- Strong certificate mapping (KB5014754) is enforced since 2025, but it's not a substitute for safe templates; CAs are Tier 0.

### Key terms

- **Domain trust:** A relationship in which one domain accepts another's authentication, so the other's accounts can be granted access to its resources.
- **Trust direction:** The arrow from the trusting (resource) domain to the trusted (account) domain; access flows the opposite way.
- **Transitive trust:** A trust that can be chained through other trusts; a non-transitive trust stops at its two domains.
- **Forest trust:** A transitive trust between the root domains of two forests, covering all their domains.
- **External trust:** A non-transitive trust between one domain and a domain in another forest.
- **SID history:** An account attribute holding former SIDs, added to its token so old permissions still apply.
- **SID filtering:** Dropping SIDs that don't belong to the trusted domain or forest from tokens arriving across a trust.
- **ForestSpecific SID:** In MS-PAC's filtering rules, a well-known domain SID (RID 500 to 999) that is valid only inside its own forest and is dropped from tokens arriving across a forest or external trust.
- **Multi-master replication:** A model in which any domain controller accepts changes and copies them to the others.
- **Update sequence number (USN):** A domain controller's own increasing counter for the changes it commits, used to track replication.
- **Active Directory Certificate Services (AD CS):** The Windows Server role that runs a PKI integrated with Active Directory.
- **Enterprise CA:** An AD CS certificate authority registered in the directory that issues certificates from templates.
- **Certificate template:** A directory object defining a certificate's settings, name source, approval and who may request it.
- **Certificate enrollment:** Requesting and receiving a certificate from a template, manually or automatically.
- **Extended key usage (EKU):** A certificate extension listing the purposes it may be used for, such as client authentication.
- **Enrollee-supplied subject:** A template setting that lets the requester choose the certificate's subject and SAN.
- **Strong certificate mapping:** Tying a certificate to an account by a non-reusable identifier such as its SID, enforced on domain controllers since 2025.

## Check your answers

1. **partner.example's users can be granted access to Northstar's resources.** Northstar (the resource side) trusts the partner (the account side); access flows against the arrow. Northstar's users get nothing in the partner forest unless the partner trusts Northstar too.
2. **Because the forest is the security boundary.** Inside one forest the domains already share the schema and configuration, and any domain's administrators can reach the others anyway, so there's no line to defend. Across forests, the other side's administrators could forge SID history with your privileged SIDs, and filtering stops that.
3. **The later change.** Both writes produce the same version number (each is the first change since creation), so the tie is broken by timestamp, and the change made later wins on every domain controller once they replicate.
4. **The signature proves which CA issued the certificate, not that the name in it is correct.** The CA signs whatever its template tells it to. If the template copies a requested name, the CA will validly sign a false identity, as `bad.crt` showed.
5. **Enrollee supplies the subject** (fix: build the name from the directory), **client authentication EKU** (fix: remove it where the certificate isn't for logon), **low-privileged groups may enroll** (fix: restrict enrollment to the groups that need it), **no manager approval** (fix: require approval for sensitive templates), and **no authorized signatures** (fix: require an authorized signature where approval isn't practical).
6. **Because the CA's key can issue logon-capable certificates for any account, including Domain Admins.** Controlling the CA is controlling every identity, which is exactly the definition of Tier 0.

**Try it answers.**

- Part 1: only the `jlee` line changes. The new trust makes `partner.example` the trusting side and `ad.lab.test` the trusted side, so Northstar's users can now be granted access in the partner domain: instead of `no trust path` the line shows the path `partner.example trusts ad.lab.test`. The other four lines are about other directions, so they don't change.
- Part 2: `can_authenticate("legacy.example", "ad.lab.test")` returns a two-domain path, `ad.lab.test` then `legacy.example`, because the external trust was made by `ad.lab.test` itself. The question about `eu.ad.lab.test` returns `None`: reaching it would mean chaining the external trust after the parent-child trust, and external trusts don't chain.
- Part 3: before the fix the model returns a path from `ad.lab.test` through `partner.example` to `third.example`, because it treats the forest trust as an ordinary transitive link. Real AD doesn't extend a forest trust to a third forest, so Northstar would need its own trust with `third.example`. After the fix the answer is `None`, and the five path lines match part 1, because every legitimate path in the model crosses a forest boundary at most once, from the resource's forest.
- Part 4: the first run keeps the made-up SID, because as text it starts with the partner's domain SID even though it belongs to a different domain. After the fix, the test needs a `-` straight after the domain SID, so the made-up SID is dropped and the list is empty. Real filtering compares domain SIDs part by part, never as text prefixes.
- Part 5: both controllers converge on `('Senior Analyst', 2)`, dc01's value, because it's now the later edit; the order of the pulls doesn't matter. This time dc02 applies its partner's change, so dc02's local USN ends one higher than dc01's.
- Part 6: they don't agree. In `pull`, `(theirs[1], theirs[2]) > (mine[1], mine[2])` compares (2, 200) with (2, 200), which is false in both directions, so neither controller takes the other's value and the `converged` line shows dc01 with Senior Analyst and dc02 with Lead Analyst. Real AD breaks the tie with the originating domain controller's GUID, so every domain controller picks the same winner.
- Part 7: `web.crt` still says `CN = jlee`, but its EKU is TLS web server authentication and its SAN is the DNS name `intranet.ad.lab.test`, with no UPN. Letting the requester name a web server is less dangerous because a server-authentication certificate can't be used to log on to the domain as a user; at worst it impersonates a website, which is why such templates should still restrict who may enroll.
- Part 8: the SAN shows `administrator@ad.lab.test`, copied from Jordan's request, although `eku-only.ext` named no SAN; the subject is still `CN = jlee` and the EKU is client authentication. That's ESC1 in one certificate: the CA signs whatever name the requester asked for. A safe template ignores the requested name and builds it from the directory, as `from-directory.ext` modeled.
- Part 9: (a) that the EKUs allow authentication (Client Authentication, PKINIT Client Authentication, Smart Card Logon, Any Purpose or no EKU), that low-privileged groups such as Domain Users may enroll on the template and on the CA, that manager approval is off, and that no authorized signatures are required. (b) The domain controller can't map the certificate strongly, so in Full Enforcement it refuses the logon; the KB documents KDC event 39 for a valid certificate that couldn't be mapped strongly, an error in Full Enforcement (event 41 is for a certificate whose SID doesn't match the account). (c) `repadmin /showobjmeta` shows per-attribute version numbers; real AD settles a tie of version and time with the originating domain controller's GUID.

## Sources and further reading

- Will Schroeder and Lee Christensen, SpecterOps, [Certified Pre-Owned: Abusing Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf) (June 2021): enterprise CAs, templates, and the ESC1 to ESC8 escalation classes with defensive guidance.
- SpecterOps, [ESC1 - Misconfigured Client Authentication Templates](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc1-misconfigured-client-authentication) (Certify documentation): the ESC1 conditions, including CA and template enrollment rights, manager approval, authorized signatures and the authentication EKUs.
- Justin Bollinger, TrustedSec, [EKUwu: Not just another AD CS ESC](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) (October 2024, updated November 2024): ESC15 in version 1 templates, patched as CVE-2024-49019 on November 12, 2024.
- Microsoft Support, [KB5014754: Certificate-based authentication changes on Windows domain controllers](https://support.microsoft.com/kb/5014754) (as of October 2026): strong mapping, the SID extension, Full Enforcement from February 2025, the end of compatibility mode on September 9, 2025, and KDC events 39 and 41 for certificates that can't be mapped strongly.
- Microsoft Learn, [How trust relationships work for forests in Active Directory](https://learn.microsoft.com/en-us/entra/identity/domain-services/concepts-forest-trust) (last updated 2025-06-30): one-way and two-way, transitive and non-transitive trusts, the automatic two-way transitive parent-child trust, and forest trusts that don't extend to a third forest.
- Microsoft Learn, [MS-PAC 4.1.2.2 SID Filtering and Claims Transformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/55fc19f2-55ba-4251-8a6a-103dd7c66280): which SIDs are dropped at cross-forest and external trust boundaries, and that domain controllers within a forest trust each other.
- Microsoft Learn, [Active Directory replication concepts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/replication/active-directory-replication-concepts): replication topology, sites and read-only domain controllers.
- Microsoft Learn training, [Explain USNs, replication vectors, and object metadata](https://learn.microsoft.com/en-us/training/modules/active-directory-site-replication/4-replication-metadata-vectors): originating and replicated updates, the high-watermark and up-to-dateness vectors, and conflict resolution by version, then timestamp, then originating DSA GUID.
- Microsoft Learn, [AD DS tier model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model): AD CS in Tier 0.
- Australian Signals Directorate and partners, [Detecting and mitigating Active Directory compromises](https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF) (September 2024, NSA-hosted PDF): AD CS compromises, and PingCastle and Purple Knight as assessment tools.
- Microsoft Learn, [AD DS Operations Guide: SID filter quarantining on external trusts](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc794757(v=ws.10)): on by default for external trusts created from Windows Server 2003 or later (written for Server 2008 and 2008 R2).
- Microsoft Learn, [Netdom trust](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netdom-trust) (last updated 2025-06-09): quarantine (accept only SIDs from the directly trusted domain), enabling SID history on a forest trust, selective authentication and realm trusts.
- Microsoft Learn, [Allowed-To-Authenticate extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-allowed-to-authenticate): the right that controls who can authenticate to a computer under selective authentication.
- Microsoft, [MS-PAC 4.1.2.2 SID Filtering and Claims Transformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/55fc19f2-55ba-4251-8a6a-103dd7c66280) (read December 21, 2026): the WithinForest, QuarantinedWithinForest, CrossForest and External boundaries, and the ForestSpecific class for RIDs 500 to 999.
- Microsoft Learn, [Active Directory security groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups): Enterprise Admins makes forest-wide changes, can change every administrative group and exists only in the forest root domain.
- MITRE ATT&CK, [Access Token Manipulation: SID-History Injection (T1134.005)](https://attack.mitre.org/techniques/T1134/005/) (version 2.0, modified November 4, 2026): SID-History injection carrying golden tickets and DCSync beyond a single domain; SID filtering on forest and external trusts and SID-History clean-up as mitigations.
- Microsoft Learn, [Establishing Secure Collaboration with Other Forests](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc772620(v=ws.10)) (Windows Server 2003 to 2008 R2 guidance): don't use SID filtering to make a restricted-access domain within a forest.
- Microsoft Learn, [Appendix L: Events to monitor](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor): 4765 and 4766 rated High; [Microsoft Defender for Identity classic alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic): Suspected SID-History injection (1106).
- Microsoft Learn archive, [Security Focus: sIDHistory / sID Filtering Sanity Check, Part 2](https://learn.microsoft.com/en-us/archive/blogs/poshchap/security-focus-sidhistory-sid-filtering-sanity-check-part-2) (December 2015): reading SIDFilteringForestAware and SIDFilteringQuarantined from Get-ADTrust.
- Lab run: the read-only block on the course's lab domain controller DC01, restored from a snapshot before and after, December 9, 2026; `trustsid.py` in WSL2 Ubuntu 24.04 (Python 3.12.3).

---

Previous: [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4)

[Module 11 overview](00_Module_overview.md)

Next: [Entra ID and hybrid identity](11-06_entra-id.md) (Lesson 11.6)
