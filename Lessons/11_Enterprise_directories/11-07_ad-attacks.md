# Lesson 11.7: Attacking and defending Active Directory

Module 11: Enterprise directories · about 125 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

The 2024 joint guide from Australia's ASD, CISA, the NSA and their partners, *Detecting and mitigating Active Directory compromises*, organizes 17 techniques in the order attackers usually use them: first to escalate privileges and move sideways, then to take over the domain, then to stay. Microsoft's October 2024 guidance on Kerberoasting says the technique has become easier as cracking hardware has improved. None of these techniques needs a software vulnerability. They abuse the normal behavior you learned in this module: service tickets anyone can request, hashes that work as passwords, replication that copies secrets on request, and the tangle of group memberships, sessions and permissions that grows in every directory.

That's why defending Active Directory is mostly about configuration and visibility, not patches. This lesson takes the four credential attacks defenders meet most often and, for each, shows what the attacker gets, what it leaves in the logs, and what stops it. Then it zooms out to the attacker's real map: the graph of who can control what, which free tools like BloodHound draw, and how a defender breaks every path to the top.

This lesson explains attack techniques so you can recognize and prevent them. Its hands-on parts use only supplied data and models, and you never run attack tools against anything. Whatever you practice later, use only your own lab, never a system you don't own; authorization and rules of engagement are taught in *Rules of engagement and safety*.

## Before you start

This lesson builds on these:

- Kerberos tickets, the krbtgt account, SPNs, the NT hash and NTLM, from [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3). Every attack here abuses one of them.
- Service accounts, gMSAs, delegation, Protected Users and the tier model, from [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4).
- Domain Admins and nested groups, from [Active Directory structure](11-01_active-directory.md) (Lesson 11.1), and replication rights, from [Trusts and certificate services](11-05_ad-trusts-and-adcs.md) (Lesson 11.5).
- Why fast or weak password hashes fall to offline guessing, and how to measure the cost, from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3).
- Windows event IDs and logon types, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- A terminal: your WSL2 Ubuntu 24.04 shell from Module 1, or the Ubuntu lab guest. You need `python3` only. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Active Directory structure](11-01_active-directory.md) (Lesson 11.1): An Active Directory domain is a set of users, computers and groups that share one directory. Domain controllers are servers that hold it. Members of Domain Admins administer the whole domain. A group inside another group gets its rights.
- [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4): Tier 0 is domain controllers and everything that controls them, Tier 1 is servers, and Tier 2 is workstations. A higher-tier admin must never leave a password, hash or ticket on a lower-tier machine, where it could be stolen.

## What you'll be able to do

- Explain Kerberoasting, AS-REP roasting, pass-the-hash and DCSync: what each abuses and what it gives the attacker.
- Name the Windows Security events that reveal each one and write a simple detection over them.
- Choose the configuration changes that prevent each attack.
- Read an attack path as a chain of edges and find the shortest path to Tier 0 with breadth-first search.
- Break attack paths in the right order and explain why fixing one edge isn't the end.

## Kerberoasting, AS-REP roasting, pass-the-hash and DCSync

### The problem

An attacker who phishes one ordinary employee has a domain account with no special rights. From there, every technique below turns that foothold into more: a service account's password, another user's identity, or every hash in the domain. Each one looks like normal traffic to a casual observer, which is why defenders need to know exactly which normal-looking events to watch.

### Kerberoasting

In [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3) you saw that the KDC will issue a service ticket for any registered SPN to any user with a TGT, and seal it with a key derived from the service account's password. **Kerberoasting** is requesting service tickets for accounts with SPNs and then guessing their passwords offline by testing candidate passwords against the encrypted ticket. MITRE ATT&CK, a free public catalog of attacker techniques in which each technique has an ID (Module 12 covers it), lists it as technique T1558.003.

It works because three things are often true of user-type service accounts: any user can request the ticket, the password was chosen by a person years ago, and the ticket may be encrypted with RC4, whose key is just the NT hash, which is fast to compute. Guessing happens on the attacker's own hardware, so account lockout never triggers. You measured the economics of offline guessing in [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3): a fast, unsalted hash of a human password doesn't last.

Detect: Windows event `4769` ("A Kerberos service ticket was requested") on domain controllers. Watch for one account requesting tickets for many different SPNs in a short burst, and for tickets with encryption type `0x17` (RC4-HMAC) in a domain that should be using AES (`0x11`, `0x12`). In the real event the *Service Name* field holds the service's account name (for example `svc-sql`, or `SQL01$` for a computer), not the SPN, so you count distinct service accounts. Rules usually leave out `krbtgt` and service names ending in `$`: computer account passwords are long random values set automatically, so roasting them is pointless, and they make most of the noise. After the 2026 RC4 changes (dates in [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3)), an RC4 ticket is itself unusual, and the KDCSVC audit events 201 to 209 in the System log warn about what still depends on RC4.

Prevent: run services as gMSAs (240-byte random passwords can't be guessed); give any remaining user-type service account a long random password; require AES and remove RC4; give service accounts only the rights they need. Microsoft's October 2024 guidance lists the first three steps and adds one more: remove SPNs from accounts that no longer need them, because an account without an SPN can't be Kerberoasted.

### AS-REP roasting

[Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3) showed that pre-authentication makes the client prove it knows the password before the KDC replies. An account can be set to skip it (the "Do not require Kerberos preauthentication" option, usually for old software). Then anyone can ask the KDC for that account's TGT, and part of the reply is encrypted with the account's password-derived key. **AS-REP roasting** is requesting AS replies for accounts that don't require pre-authentication and guessing their passwords offline. It's ATT&CK T1558.004.

Detect: event `4768` ("A Kerberos authentication ticket (TGT) was requested") with Pre-Authentication Type `0`.

Prevent: turn pre-authentication back on for every account. A periodic query for accounts with that flag set should return nothing. The flag is bit `0x400000` (4194304 in decimal), named DONT_REQ_PREAUTH, in the account's `userAccountControl` attribute. On a domain-joined machine with the Active Directory module (RSAT), this query lists such accounts. It needs a domain, so no output is shown:

**Windows PowerShell**

```powershell
# On a domain: find users with Kerberos pre-authentication turned off (userAccountControl bit 4194304, matched with the bitwise-AND rule 1.2.840.113556.1.4.803)
Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)'
```

`-LDAPFilter` takes an LDAP search filter, as in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5); `1.2.840.113556.1.4.803` is Active Directory's matching rule for "this bit is set".

### Pass-the-hash

You proved in [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3) that an NTLM response computed from the NT hash alone is identical to one computed from the password. **Pass-the-hash** is authenticating with a stolen NT hash instead of the password, ATT&CK T1550.002. The hash usually comes from the memory of a machine where the victim had signed in, which is why the tier model's rule about reusable credentials ([Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4)) matters: an admin's hash can only be stolen from places the admin's credentials were left.

Detect: event `4624` logons with Authentication Package `NTLM` by privileged accounts that normally use Kerberos, especially network logons (type 3) to workstations; combine with the source address to spot one machine reaching many others.

Prevent: keep high-tier credentials off lower-tier machines; put admins in Protected Users (no NTLM); use Windows LAPS (Local Administrator Password Solution, which sets and rotates a random local administrator password on each machine) so a hash stolen from one machine doesn't work on the next; restrict NTLM after auditing it.

### DCSync

Domain controllers replicate, and the replication protocol hands password hashes to whoever holds the rights *Replicating Directory Changes* and *Replicating Directory Changes All* ([Trusts and certificate services](11-05_ad-trusts-and-adcs.md) (Lesson 11.5)). **DCSync** is using those rights from a non-domain-controller account to impersonate a domain controller and request password hashes, including the krbtgt account's. It's ATT&CK T1003.006. Those rights belong by default to domain controllers and to Domain Admins, Enterprise Admins and Administrators, and are added to sync accounts such as Entra Connect's.

DCSync is usually the end of the domain, because the krbtgt hash enables a **golden ticket**: a forged TGT, sealed with the stolen krbtgt key, that the KDC accepts for any user and any groups. Recovering from that means resetting the krbtgt password twice, because the account keeps its two most recent passwords. Microsoft's forest recovery guide says to wait at least 10 hours between the two resets: that's the default maximum lifetime of a ticket, and if your policy sets a longer one, wait longer. The wait lets tickets sealed with the old key expire and the first reset reach every domain controller before the second. That wait is for a planned change. After a suspected theft the stolen key works until the second reset, so the incident lead decides how long to wait, and every domain controller must have the first reset before the second. The double reset also leaves every other stolen hash working: those accounts need new passwords too. [Replication rights and the krbtgt key](../C_Attack_and_defense_pairs/C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12) in Elective C works through both. Module 16 covers the reset as an incident step.

Detect: event `4662` ("An operation was performed on an object") on domain controllers with access mask `0x100` and the replication GUIDs `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (Get-Changes) or `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` (Get-Changes-All), where the account is not a domain controller or a known sync account. Exclude domain controllers by name, as `detect.py` below does: every computer account ends in `$`, not just a domain controller's, so a rule that skips every `$` account would miss an ordinary computer account that has been given replication rights. Real rules also match a third right, *Replicating Directory Changes In Filtered Set* (`89e95b76-444d-4c62-991a-0facbeda640c`); `detect.py` knows only the first two. The access mask is a number whose bits say what kind of access was used; `0x100` means Control Access, an operation guarded by an extended right such as the replication rights.

Two settings must both be in place, or the event never appears. One is the *Audit Directory Service Access* audit policy on the domain controllers. The other is an auditing entry on the domain object itself, in its SACL (the part of a security descriptor that lists what to audit, next to the DACL you met in [Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3)). Microsoft's 4662 reference says the event is generated only if an appropriate SACL is set on the object, so silence from a domain without that entry proves nothing.

Prevent: audit who holds replication rights and remove everyone who shouldn't; protect every account that does as Tier 0.

### Worked example: hunting the four in one morning's logs

`events.json` is a **made-up sample** of eleven Security events from Northstar's domain controllers, shaped like the real events with simplified field names (it was written for this course, not captured). `detect.py` applies the four detections above. This block makes the lesson folder and creates both files in it:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/ad-attacks && cd ~/m11lab/ad-attacks
# Write events.json: made-up Windows Security events (sample data)
cat > events.json <<'EOF'
[
 {"id": 4769, "time": "09:12:01", "account": "jlee",   "service": "cifs/fs01.ad.lab.test",            "enc": "0x12", "src": "10.20.30.42"},
 {"id": 4769, "time": "09:12:40", "account": "kpatel", "service": "MSSQLSvc/sql01.ad.lab.test:1433",  "enc": "0x17", "src": "10.20.30.77"},
 {"id": 4769, "time": "09:12:41", "account": "kpatel", "service": "HTTP/intranet.ad.lab.test",        "enc": "0x17", "src": "10.20.30.77"},
 {"id": 4769, "time": "09:12:41", "account": "kpatel", "service": "MSSQLSvc/sql02.ad.lab.test:1433",  "enc": "0x17", "src": "10.20.30.77"},
 {"id": 4769, "time": "09:12:42", "account": "kpatel", "service": "backup/fs01.ad.lab.test",          "enc": "0x17", "src": "10.20.30.77"},
 {"id": 4768, "time": "09:14:05", "account": "jlee",   "preauth": 2, "src": "10.20.30.42"},
 {"id": 4768, "time": "09:14:30", "account": "scanner-old", "preauth": 0, "src": "10.20.30.77"},
 {"id": 4624, "time": "09:20:11", "account": "jdoe-t1", "logon_type": 3, "package": "NTLM", "target": "ws-0177", "src": "10.20.30.77"},
 {"id": 4624, "time": "09:20:15", "account": "jlee",    "logon_type": 3, "package": "Kerberos", "target": "fs01", "src": "10.20.30.42"},
 {"id": 4662, "time": "09:31:02", "account": "dc02$",   "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "target": "dc01"},
 {"id": 4662, "time": "09:33:47", "account": "jdoe-t1", "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "target": "dc01"}
]
EOF
# Write detect.py: hunts four AD credential attacks in the JSON events
cat > detect.py <<'PY'
#!/usr/bin/env python3
"""Hunt four AD credential attacks in Windows Security events (JSON sample, made up
for the course). Field names are simplified from the real events."""
import json, sys
from collections import defaultdict
REPL = {"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "Get-Changes", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "Get-Changes-All"}
DCS = {"dc01$", "dc02$"}            # domain controller computer accounts
PRIV = {"jdoe-t0", "jdoe-t1"}       # admin accounts that should use Kerberos

ev = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "events.json"))
rc4 = defaultdict(set)
for e in ev:
    if e["id"] == 4769 and e["enc"] == "0x17": rc4[(e["account"], e["src"])].add(e["service"])
for (acct, src), spns in rc4.items():
    tag = "KERBEROASTING?" if len(spns) >= 3 else "rc4 ticket"
    print(f"[4769] {tag:14} {acct} from {src} asked for {len(spns)} RC4 service tickets in seconds")
for e in ev:
    if e["id"] == 4768 and e["preauth"] == 0:
        print(f"[4768] AS-REP ROAST? TGT for {e['account']} issued WITHOUT pre-authentication, requested from {e['src']}")
    if e["id"] == 4624 and e["package"] == "NTLM" and e["account"] in PRIV:
        print(f"[4624] PASS-THE-HASH? {e['account']} used NTLM (type {e['logon_type']}) to {e['target']} from {e['src']}")
    if e["id"] == 4662 and e["access_mask"] == "0x100" and e["account"] not in DCS:
        rights = [REPL[g] for g in e["properties"].split() if g in REPL]
        if rights: print(f"[4662] DCSYNC?        {e['account']} (not a DC) used replication rights {rights} on {e['target']}")
PY
```

Now run the detector over the sample:

**Linux**

```bash
# Run the hunt on events.json
python3 detect.py
```

```text
[4769] KERBEROASTING? kpatel from 10.20.30.77 asked for 4 RC4 service tickets in seconds
[4768] AS-REP ROAST? TGT for scanner-old issued WITHOUT pre-authentication, requested from 10.20.30.77
[4624] PASS-THE-HASH? jdoe-t1 used NTLM (type 3) to ws-0177 from 10.20.30.77
[4662] DCSYNC?        jdoe-t1 (not a DC) used replication rights ['Get-Changes', 'Get-Changes-All'] on dc01
```

Read it as an analyst would:

- **09:12, kpatel.** Four RC4 service tickets for four different SPNs within two seconds. Jordan Lee's (`jlee`) ticket for the file server, 39 seconds earlier, used AES (`0x12`) and wasn't flagged. A real user doesn't open four unrelated services in a second; a tool listing every SPN does.
- **09:14, scanner-old.** A TGT issued with pre-authentication type 0, requested from the same address. That account should never have had pre-authentication disabled.
- **09:20, `jdoe-t1`.** A Tier 1 admin authenticating with NTLM to a Tier 2 workstation, from that same address. `jdoe-t1` normally uses Kerberos, and [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4)'s tier check would have flagged its session on `ws-0177` anyway.
- **09:33, `jdoe-t1`.** Replication requests from an account that isn't a domain controller. The 09:31 event from `dc02$` used the same rights and wasn't flagged: that's normal replication between domain controllers.

Each line is marked with a question mark because each is a lead, not proof. Together they tell a story: everything came from `10.20.30.77`, moving from roasting to a stolen admin credential to DCSync in 21 minutes. Resetting the accounts you see in the log is not enough. A response in this order closes what the attacker holds:

1. **Save the evidence and isolate `10.20.30.77`.** Copy the Security logs of every domain controller before they overwrite themselves, and keep the machine's own evidence.
2. **Cut the access.** Disable `jdoe-t1` and `kpatel`, end their sessions, and remove the replication right from `jdoe-t1`. Otherwise it can pull every new password too. Find out who gave a Tier 1 account that right and when, and check who else holds it.
3. **Treat every password hash in the domain as taken**, not only those in the log. Reset Tier 0 first. That includes each domain controller's own computer account: twice, one controller at a time, with a replication check in between. Then reset the krbtgt account twice, as above. Then come the other accounts, starting with those you know about: `jdoe-t1`, `kpatel`, `scanner-old` and the four service accounts whose tickets `kpatel` took. Those tickets can still be cracked offline until the passwords change.
4. **Remember the tickets already issued.** Resetting a user's password doesn't cancel them. The double krbtgt reset stops old and forged TGTs, but a service ticket keeps working until it expires, by default after up to 10 hours. Restarting a machine clears the tickets in its memory, not copies the attacker took away. So watch the services those tickets open until the time is up, and isolate the most important ones.
5. **Close the other ways in.** Look for new accounts, new group members, new rights and new services or tasks since 09:12, the first event from `10.20.30.77`.
6. **Search for past use.** Where did the stolen accounts sign in, and from which machines?
7. **Find how the first account was compromised**, or it happens again.

[Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) works through such a reset, and Elective C has the full order after a theft of the krbtgt key.

### How detect.py works, and where it differs from real logs

`detect.py` is short, but it uses a few Python pieces you haven't met in this form:

- `json.load(open(...))` reads the whole file as one JSON array (from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) and gives a list of dictionaries, one per event, so `e["id"]` is an event's ID. Many log tools export JSON Lines instead, one event per line; then you read the file line by line and call `json.loads` on each line.
- `sys.argv` is the list of words on the command line, and `sys.argv[1]` is the first one after the script name. `sys.argv[1] if len(sys.argv) > 1 else "events.json"` means: use the file name you typed, or `events.json` if you typed none. Try it uses this to run the same detector over other files.
- `defaultdict(set)` is a dictionary that creates an empty set the first time you use a new key, so `rc4[key].add(...)` never fails. The key is a tuple, `(account, src)`, so the same account from two machines is counted separately. A set keeps each SPN once, so `len(spns)` counts different SPNs, not requests.
- `for (acct, src), spns in rc4.items():` unpacks each key and value: the tuple key into `acct` and `src`, the set into `spns`.
- `{tag:14}` inside an f-string pads the text to 14 characters so the columns line up.
- `[REPL[g] for g in e["properties"].split() if g in REPL]` is a list comprehension: split the text at spaces, keep each GUID that is a key of `REPL`, and collect its short name in a new list. An empty list counts as false, so `if rights:` prints only when a replication GUID was found.
- `if x: print(...)` on one line is the same as an indented `if` block with one statement.

The model is simpler than real logs in ways that matter:

- The Kerberoasting rule has no time window. It counts RC4 tickets per account and address across the whole file, and the words "in seconds" are fixed text in the `print`, not something the code checked. You read the two-second burst from the timestamps yourself. A real rule counts within a short window, such as a few minutes. Part 3 of Try it shows the difference.
- The real 4769 *Service Name* is an account name, not the SPN the sample stores in `service`.
- The real 4662 *Properties* field puts each GUID in braces, among other GUIDs, and the DCSync rule here knows only two of the three replication rights.
- `DCS` and `PRIV` are hand-written lists. In a real domain they'd come from the directory (the Domain Controllers group and your admin accounts) and would need updating as it changes.
- The field names are simplified. The real 4769 and 4768 events call them *Account Name*, *Service Name*, *Ticket Encryption Type*, *Pre-Authentication Type* and *Client Address*; 4624 has *Logon Type*, *Authentication Package* and *Source Network Address*; 4662 has *Access Mask* and *Properties*.

### Check your understanding

1. Why does Kerberoasting never trigger account lockout, and what single change makes it pointless for a given service account?
2. An auditor's query returns three accounts with "Do not require Kerberos preauthentication" set. Which attack does that enable, and which event would show it happening?
3. Explain to a new analyst why `jdoe-t1` using replication rights is suspicious when `dc02$` doing the same is normal.

## Attack paths with BloodHound and how to break them

### The problem

Defenders often list problems one at a time: this account has an SPN, that admin logged on to a server, this group has odd permissions. Attackers think in chains. An ordinary user who can reach a machine where an admin left a session, whose group administers a server that holds replication rights, is three steps from owning the domain, even though no single setting looks critical. You can't prioritize fixes without seeing the chains.

### Attack graphs and paths

An **attack graph** is a map of an environment in which every account, group, computer and domain is a node and every relationship that lets one control another is a directed edge. Typical edges: *MemberOf* (a user is in a group), *AdminTo* (a principal is a local administrator on a computer), *HasSession* (a user's credentials are on a computer), *GenericAll* or *GenericWrite* (a principal can change an object's attributes), *ForceChangePassword*, *CanRDP*, and edges for the attacks above, such as *DCSync* (a principal holds both replication rights on the domain). BloodHound's edge list has no Kerberoasting edge (its *WriteSPN* edge covers writing an SPN onto a user to make it roastable), so the model below invents a `CanKerberoast` edge to keep everything in one graph. Some edges leave a clear trace when somebody uses them: *ForceChangePassword* writes event `4724` ("An attempt was made to reset an account's password") on the domain controller. *Subject* is who did it and *Target Account* is whose password it was. A help desk resets passwords all day, so look for a reset of a Tier 0 account, or one by somebody who isn't on the help desk. An **attack path** is a chain of edges from something an attacker controls to something they want, such as Domain Admins or the domain itself.

**BloodHound** is a free, open-source tool from SpecterOps that collects these relationships from a domain (with a collector that reads AD over LDAP and asks computers about sessions) and draws the graph so you can ask "what's the shortest path from Domain Users to Domain Admins?" Attackers use it to plan; defenders use it, and the 2024 joint guidance points to it alongside PingCastle and Purple Knight, to find and remove paths first. It needs a real domain, so the course uses a small model instead.

Two ideas make the graph useful for defense:

- **Shortest paths first.** Breadth-first search finds the path with the fewest hops, which is usually the easiest one for an attacker. Fix it, then search again: the next-shortest path appears.
- **Choke points.** A **choke point** is an edge or node that many paths pass through. Removing one choke point can break dozens of paths at once, so a good fix list starts there. Typical choke points are a Tier 0 admin's sessions on lower-tier machines, a Kerberoastable account with high rights, and an over-privileged group that most users are nested into.

### Worked example: breaking Northstar's paths

`attackpath.py` is a **teaching model** in the style of BloodHound: fifteen edges describing part of Northstar's domain, and a breadth-first search from two ordinary users to Tier 0 (`Domain Admins` or DCSync on `ad.lab.test`). This block creates it in the lesson folder:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-attacks
# Write attackpath.py: a tiny BloodHound-style attack graph that prints each user's shortest path to Domain Admins, before and after fixes
cat > attackpath.py <<'PY'
#!/usr/bin/env python3
"""A tiny BloodHound-style attack graph (a teaching model, not BloodHound).
Nodes are users, groups, computers and the domain. An edge A -[type]-> B means
'whoever controls A can gain control of B'. Breadth-first search finds the
shortest chain of edges from a starting user to a Tier 0 target."""
from collections import deque
EDGES = [
 ("jlee", "MemberOf", "Domain Users"), ("kpatel", "MemberOf", "Domain Users"),
 ("jlee", "MemberOf", "GG-Analysts"), ("jdoe", "MemberOf", "GG-Helpdesk"),
 ("Domain Users", "CanRDP", "ws-0177"),                         # every user may RDP to a shared PC
 ("ws-0177", "HasSession", "jdoe-t1"),                          # a Tier 1 admin left a session there
 ("jdoe-t1", "MemberOf", "Tier1-Admins"),
 ("Tier1-Admins", "AdminTo", "sync01"),                         # Entra Connect server run by Tier 1
 ("sync01", "DCSync", "ad.lab.test"),                           # sync account holds replication rights
 ("Domain Users", "CanKerberoast", "svc-sql"),                  # user account with SPN, weak old password
 ("svc-sql", "AdminTo", "sql01"),
 ("sql01", "HasSession", "jdoe-t0"),                            # Tier 0 admin logged on to a Tier 1 server
 ("jdoe-t0", "MemberOf", "Domain Admins"),
 ("GG-Helpdesk", "ForceChangePassword", "jlee"),               # intended: helpdesk resets staff passwords
 ("GG-Analysts", "GenericWrite", "GG-Helpdesk"),               # mistake: analysts can edit helpdesk group
]
TARGETS = {"Domain Admins", "ad.lab.test"}

def shortest(start, edges):
    q, seen = deque([[start]]), {start}
    while q:
        path = q.popleft()
        if path[-1] in TARGETS: return path
        for a, t, b in edges:
            if a == path[-1] and b not in seen:
                seen.add(b); q.append(path + [f"-{t}->", b])
    return None

def show(edges, who=("jlee", "kpatel")):
    for u in who:
        p = shortest(u, edges)
        print(f"{u:7}: " + (" ".join(p) + f"   ({len(p)//2} hops)" if p else "no path to Tier 0"))

print("== before"); show(EDGES)
fix1 = [e for e in EDGES if e != ("Domain Users", "CanKerberoast", "svc-sql")]
print("\n== fix the shortest path: make svc-sql a gMSA"); show(fix1)
fix2 = [e for e in fix1 if e != ("Tier1-Admins", "AdminTo", "sync01")]
print("\n== fix the next path: only Tier 0 admins may administer sync01"); show(fix2)
PY
```

Run it:

**Linux**

```bash
# Run it
python3 attackpath.py
```

```text
== before
jlee   : jlee -MemberOf-> Domain Users -CanKerberoast-> svc-sql -AdminTo-> sql01 -HasSession-> jdoe-t0 -MemberOf-> Domain Admins   (5 hops)
kpatel : kpatel -MemberOf-> Domain Users -CanKerberoast-> svc-sql -AdminTo-> sql01 -HasSession-> jdoe-t0 -MemberOf-> Domain Admins   (5 hops)

== fix the shortest path: make svc-sql a gMSA
jlee   : jlee -MemberOf-> Domain Users -CanRDP-> ws-0177 -HasSession-> jdoe-t1 -MemberOf-> Tier1-Admins -AdminTo-> sync01 -DCSync-> ad.lab.test   (6 hops)
kpatel : kpatel -MemberOf-> Domain Users -CanRDP-> ws-0177 -HasSession-> jdoe-t1 -MemberOf-> Tier1-Admins -AdminTo-> sync01 -DCSync-> ad.lab.test   (6 hops)

== fix the next path: only Tier 0 admins may administer sync01
jlee   : no path to Tier 0
kpatel : no path to Tier 0
```

Read the first path as a story. Any user can Kerberoast `svc-sql`. `svc-sql` is an administrator on `sql01`. A Tier 0 admin, `jdoe-t0`, has a session on `sql01`, so whoever controls that server can take `jdoe-t0`'s credentials. `jdoe-t0` is a Domain Admin. Five hops, every one of them a setting from this module. Notice that both users share the same path from `Domain Users` onward: every user in the domain is one hop from it, which is why edges from `Domain Users` are the most urgent kind.

The first fix removes the Kerberoasting edge by converting `svc-sql` to a gMSA. Searching again shows the path that was hiding behind it: six hops through a shared workstation every user may RDP to, where a Tier 1 admin left a session, to the Entra Connect server that Tier 1 admins administer, which holds DCSync rights. The second fix applies the tier model from [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4): `sync01` is Tier 0, so only Tier 0 admins may administer it. Now neither user has any path.

Two lessons in this output. First, fixing only the most visible problem isn't enough; you must search again after each fix until nothing remains. Second, "no path" isn't "nothing to fix". `jdoe-t0` still has a session on a Tier 1 server and `jdoe-t1` still left credentials on a Tier 2 workstation; both are tier violations that would rebuild a path the day another edge appears. The model also contains a misconfiguration that leads nowhere near Tier 0 (`GG-Analysts` can edit `GG-Helpdesk`), which is a lower priority precisely because no path to Tier 0 runs through it. That's how a graph helps you order work.

The picture lays out the two paths `attackpath.py` just printed, and the fix that breaks each one.

![Northstar's two attack paths from the worked example. Path 1, five hops: Domain Users can Kerberoast svc-sql, svc-sql is admin on sql01, jdoe-t0 has a session there, jdoe-t0 is a Domain Admin. Path 2, six hops, appears after the gMSA fix: Domain Users can RDP to ws-0177, jdoe-t1 has a session there, Tier1-Admins administer sync01, and sync01 can DCSync the domain.](assets/11-07-attack-paths.svg)

### How attackpath.py works, and where it differs from BloodHound

Breadth-first search (BFS) explores a graph in rings: first every node one edge from the start, then every node two edges away, and so on. The first time it reaches a target, no shorter path can exist, because every shorter path was in an earlier ring. Here is how `shortest` does that:

- Each edge is a tuple `(a, t, b)`: from node `a`, of type `t`, to node `b`. `for a, t, b in edges:` unpacks each tuple into three names.
- `deque` from the `collections` module is a queue: `append` adds at the back and `popleft` takes from the front, so paths come out in the order they went in. That first-in, first-out order is what makes the search go ring by ring.
- The queue holds whole paths, not just nodes. A path is a list that alternates node names and edge labels, such as `["jlee", "-MemberOf->", "Domain Users"]`. `path[-1]` is its last node, and `path + [label, b]` makes a new list one hop longer.
- `seen` is a set of nodes already queued. `seen.add(b)` records a node so it's never queued twice, which stops the search from going around in circles (`GG-Helpdesk` can reset `jlee`, who leads back to `GG-Helpdesk`).
- `while q:` repeats as long as the queue isn't empty. If it empties without reaching a target, the function returns `None`, and `show` prints "no path to Tier 0".
- A path of n hops has n + 1 nodes and n labels, so `len(p)//2` (whole-number division) gives n.
- `[e for e in EDGES if e != (...)]` builds a new list without one edge. That's how each fix breaks an edge: the search then runs again from scratch on the shorter list. `who=("jlee", "kpatel")` in `def show` is a default argument; you can pass a different tuple of users.

BloodHound keeps the graph in a database and draws it, but the search idea is the same. The model simplifies in ways a practitioner would notice:

- *CanRDP* gives a remote desktop session, not control of the computer. BloodHound's documentation says the edge doesn't guarantee privileged execution, so the model's step from `ws-0177` to `jdoe-t1`'s credentials assumes the attacker can also become local administrator on that workstation.
- The real *DCSync* edge starts at the account that holds the replication rights, here Entra Connect's connector account, not at the server. The model shortens "administer `sync01`, take the connector account's stored credentials, use its rights" to one edge from `sync01`.
- *CanKerberoast* is the model's own edge, and it treats cracking as certain. In reality the step only works if the password is weak enough to guess.
- Every hop counts the same. Real edges differ in effort and in how much noise they make, so the shortest path isn't always the easiest.

### Check your understanding

4. Why does every path in the model pass through `Domain Users`, and why does that make edges from `Domain Users` especially urgent?
5. After the first fix, a colleague says the SQL path is closed and the work is done. Explain what the second search showed and the general lesson.
6. No user has a path after the second fix, so a colleague wants to leave `jdoe-t0`'s session on `sql01`. Explain why Northstar should still remove it.

## Common mistakes

**Treating these attacks as exploits to patch.** Kerberoasting, AS-REP roasting, pass-the-hash and DCSync abuse normal protocol behavior. They're stopped by configuration (gMSAs, AES, pre-authentication, tiering, least privilege on replication rights) and caught by logging.

**Not collecting the events that reveal them.** Detection depends on 4768, 4769, 4624 and 4662 reaching a central log, and 4662 needs both the *Audit Directory Service Access* policy and an auditing entry (SACL) on the domain object. Check both before trusting silence.

**Alerting on DCSync from domain controllers.** Domain controllers replicate all day. Exclude domain controller accounts and known sync accounts, and investigate everyone else.

**Fixing one path and stopping.** Breaking the shortest path reveals the next one. Search again after every fix, until no path from ordinary users to Tier 0 remains.

**Ignoring findings that aren't on a path today.** Tier violations and stale sessions rebuild paths when the environment changes. Fix the paths first, then the underlying hygiene.

## Try it

This takes about 50 minutes in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest, which has the same Python). You need `python3` only: nothing here needs sudo, an install or python3-cryptography. Everything is supplied data and a model; nothing touches a real directory. Work in `~/m11lab/ad-attacks`. Each part builds new files next to the worked-example files and never changes those. Answers are under "Check your answers".

**Part 1: Get the lab folder ready**

Purpose: every later part reuses the files from the worked examples, so check they're there first.

Do: work in the lesson folder and list it.

**Linux**

```bash
# Move into the lab folder and list it
cd ~/m11lab/ad-attacks && ls
```

```text
attackpath.py
detect.py
events.json
```

Expected: `attackpath.py`, `detect.py` and `events.json` (plus any files from parts you've already done).

If it differs: if `cd` says there's no such directory, or a file is missing, run the worked-example blocks again in order: the block that creates `events.json` and `detect.py` (it also makes the folder), then the block that creates `attackpath.py`. Then run `python3 detect.py` and `python3 attackpath.py` and compare with the outputs shown in the lesson.

**Part 2: Let a known sync account through, and only that one**

Purpose: tune a detection so a legitimate replicator isn't flagged while unknown accounts still are.

Do: Northstar's Entra Connect connector account, `MSOL_sync01`, replicates legitimately. Create a small file with three replication events, from a domain controller, from the sync account and from `jdoe-t1`, and run the unchanged detector over it (`detect.py` reads the file name you give it):

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-attacks
# Write events-sync.json: sample events including replication by the sync account
cat > events-sync.json <<'EOF'
[
 {"id": 4662, "time": "10:02:11", "account": "dc02$",       "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "target": "dc01"},
 {"id": 4662, "time": "10:05:40", "account": "MSOL_sync01", "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "target": "dc01"},
 {"id": 4662, "time": "10:07:03", "account": "jdoe-t1",     "access_mask": "0x100", "properties": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "target": "dc01"}
]
EOF
# Run the hunt on that file
python3 detect.py events-sync.json
```

```text
[4662] DCSYNC?        MSOL_sync01 (not a DC) used replication rights ['Get-Changes', 'Get-Changes-All'] on dc01
[4662] DCSYNC?        jdoe-t1 (not a DC) used replication rights ['Get-Changes', 'Get-Changes-All'] on dc01
```

Now make a tuned copy, `detect-sync.py`, with `sed`. The first expression adds a line `SYNC = {"MSOL_sync01"}` after the line that starts `DCS =` (`&` stands for the matched line and `\n` for a new line). The second changes the DCSync test from `not in DCS` to `not in DCS | SYNC`, where `|` joins two sets. `grep -n` shows the changed lines with their line numbers. Then run the copy on the new file and on the original sample:

**Linux**

```bash
# Make detect-sync.py: add a SYNC set of known sync accounts after the DCS line, and accept replication from DCS or SYNC
sed -e 's/^DCS = .*$/&\nSYNC = {"MSOL_sync01"}  # known sync accounts: each one is Tier 0/' -e 's/not in DCS:/not in DCS | SYNC:/' detect.py > detect-sync.py
# Show the lines that mention SYNC
grep -n 'SYNC' detect-sync.py
# Run the new hunt on the sync events
python3 detect-sync.py events-sync.json
# Run it on the original events
python3 detect-sync.py
```

```text
8:SYNC = {"MSOL_sync01"}  # known sync accounts: each one is Tier 0
23:    if e["id"] == 4662 and e["access_mask"] == "0x100" and e["account"] not in DCS | SYNC:
25:        if rights: print(f"[4662] DCSYNC?        {e['account']} (not a DC) used replication rights {rights} on {e['target']}")
[4662] DCSYNC?        jdoe-t1 (not a DC) used replication rights ['Get-Changes', 'Get-Changes-All'] on dc01
[4769] KERBEROASTING? kpatel from 10.20.30.77 asked for 4 RC4 service tickets in seconds
[4768] AS-REP ROAST? TGT for scanner-old issued WITHOUT pre-authentication, requested from 10.20.30.77
[4624] PASS-THE-HASH? jdoe-t1 used NTLM (type 3) to ws-0177 from 10.20.30.77
[4662] DCSYNC?        jdoe-t1 (not a DC) used replication rights ['Get-Changes', 'Get-Changes-All'] on dc01
```

Expected: the unchanged `detect.py` prints two `DCSYNC?` lines, for `MSOL_sync01` and `jdoe-t1`, and skips `dc02$`. `grep` shows the new `SYNC` line and the changed test. The tuned copy prints only the `jdoe-t1` line for `events-sync.json`, and the same four lines as the worked example for `events.json`.

If it differs: if `grep` prints nothing, the `sed` patterns didn't match: compare `detect.py` with the worked example and recreate it if it was edited. A `json.decoder.JSONDecodeError` means the heredoc was cut short; run the `cat` block again. `sed` writes a new file, so `detect.py` itself never changes.

**Part 3: Find the gap in the Kerberoasting rule**

Purpose: see that a detection's message can claim more than its code checks, and decide how a real rule should count.

Do: create a file in which `jlee`, on another day and from another machine, gets RC4 tickets for three different services hours apart (an old application could look like this), and run the original detector:

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-attacks
# Write events-slow.json: sample events spread out over time
cat > events-slow.json <<'EOF'
[
 {"id": 4769, "time": "08:05:12", "account": "jlee", "service": "MSSQLSvc/sql01.ad.lab.test:1433", "enc": "0x17", "src": "192.0.2.42"},
 {"id": 4769, "time": "11:40:03", "account": "jlee", "service": "HTTP/intranet.ad.lab.test",       "enc": "0x17", "src": "192.0.2.42"},
 {"id": 4769, "time": "16:20:55", "account": "jlee", "service": "backup/fs01.ad.lab.test",         "enc": "0x17", "src": "192.0.2.42"}
]
EOF
# Run the hunt on them
python3 detect.py events-slow.json
```

```text
[4769] KERBEROASTING? jlee from 192.0.2.42 asked for 3 RC4 service tickets in seconds
```

Expected: one `[4769] KERBEROASTING?` line for `jlee` from `192.0.2.42` that says three RC4 tickets "in seconds", although the timestamps are hours apart. Then answer: why did the rule fire, what would you change so it fires only on a burst, and why would a rule that needs three tickets still miss a careful attacker who requests one ticket at a time?

If it differs: if nothing prints, check that each event has `"enc": "0x17"` and `"id": 4769`. A `KeyError` means a field name was mistyped in the heredoc; run the `cat` block again.

**Part 4: Read the same story in real Windows events**

Purpose: connect the model to what you'd read on a real domain controller, and choose the configuration change that prevents each attack. The lab has no domain, so this part is reasoning from the lesson's text, with no commands.

Do: for each of the four lines `detect.py` printed in the worked example, write down (a) the event ID and the real field names you'd read (see "How detect.py works" above), (b) the value that gives the attack away, and (c) one configuration change that would have prevented it. Then answer three questions. If Northstar had turned on the *Audit Directory Service Access* policy but put no auditing entry on the domain object, which of the four lines would vanish, and what would that silence mean? And which account in the sample should the PowerShell query in "AS-REP roasting" have listed before the fix? And if the team resets krbtgt twice and does nothing else, what can the attacker still do?

Expected: four short entries (event, fields, the value that gives it away, prevention) that match the answer, and three short answers.

If it differs: compare with the answer, and look up any field you're unsure of in the Microsoft event pages under "Sources and further reading".

**Part 5: Fix the paths in the other order**

Purpose: check whether the order of fixes changes the end result, without editing Python by hand.

Do: first make `apmodel.py`, a copy of `attackpath.py` without the `print` lines at the bottom, so other scripts can import `EDGES`, `shortest` and `show` without rerunning the worked example. `sed '/^print("== before")/,$d'` deletes from the line that starts `print("== before")` to the end of the file (`$` means the last line); `tail -n 3` shows the new last three lines. Then write and run `order.py`, which removes the `sync01` edge first. `from apmodel import ...` works because Python looks for modules in the script's own folder first.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-attacks
# Make apmodel.py: attackpath.py without its demo (delete from the "== before" print to the end, $)
sed '/^print("== before")/,$d' attackpath.py > apmodel.py
# Show its last three lines
tail -n 3 apmodel.py
# Write order.py: removes the sync01 edge, then the Kerberoasting edge, and shows the paths after each
cat > order.py <<'PY'
from apmodel import EDGES, show
a = [e for e in EDGES if e != ("Tier1-Admins", "AdminTo", "sync01")]
print("== remove the sync01 edge first"); show(a)
b = [e for e in a if e != ("Domain Users", "CanKerberoast", "svc-sql")]
print("\n== then remove the Kerberoasting edge"); show(b)
PY
# Run it
python3 order.py
```

```text
        p = shortest(u, edges)
        print(f"{u:7}: " + (" ".join(p) + f"   ({len(p)//2} hops)" if p else "no path to Tier 0"))

== remove the sync01 edge first
jlee   : jlee -MemberOf-> Domain Users -CanKerberoast-> svc-sql -AdminTo-> sql01 -HasSession-> jdoe-t0 -MemberOf-> Domain Admins   (5 hops)
kpatel : kpatel -MemberOf-> Domain Users -CanKerberoast-> svc-sql -AdminTo-> sql01 -HasSession-> jdoe-t0 -MemberOf-> Domain Admins   (5 hops)

== then remove the Kerberoasting edge
jlee   : no path to Tier 0
kpatel : no path to Tier 0
```

Expected: `tail` shows the end of the `show` function and no `print("== ...")` line. `order.py` prints the same 5-hop Kerberoasting path for both users after the first fix, then "no path to Tier 0" for both. Does the end result change?

If it differs: `ModuleNotFoundError: No module named 'apmodel'` means you're not in `~/m11lab/ad-attacks` or the `sed` line didn't run. If the worked example's output appears before yours, `sed` didn't remove the `print` lines: check that line in `attackpath.py` reads exactly `print("== before"); show(EDGES)`.

**Part 6: A new edge from the help desk**

Purpose: see how one delegation mistake rebuilds a path, and tell a real fix from one that only hides the problem.

Do: start from the fully fixed edges, add `("GG-Helpdesk", "ForceChangePassword", "jdoe-t0")` as if the help desk's password-reset delegation also covered the OU holding admin accounts, and search. Then remove `("GG-Analysts", "GenericWrite", "GG-Helpdesk")` and search again for Jordan, kpatel and Joe Doe (`jdoe`). `e not in {...}` tests an edge against a set of tuples. This part needs `apmodel.py` from Part 5.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-attacks
# Write helpdesk.py: adds a help desk password-reset edge to jdoe-t0, then removes the GenericWrite edge
cat > helpdesk.py <<'PY'
from apmodel import EDGES, show
fixed = [e for e in EDGES if e not in {("Domain Users", "CanKerberoast", "svc-sql"), ("Tier1-Admins", "AdminTo", "sync01")}]
bad = fixed + [("GG-Helpdesk", "ForceChangePassword", "jdoe-t0")]
print("== the help desk can reset jdoe-t0"); show(bad)
nogw = [e for e in bad if e != ("GG-Analysts", "GenericWrite", "GG-Helpdesk")]
print("\n== GenericWrite removed"); show(nogw, who=("jlee", "kpatel", "jdoe"))
PY
# Run it
python3 helpdesk.py
```

```text
== the help desk can reset jdoe-t0
jlee   : jlee -MemberOf-> GG-Analysts -GenericWrite-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins   (4 hops)
kpatel : no path to Tier 0

== GenericWrite removed
jlee   : no path to Tier 0
kpatel : no path to Tier 0
jdoe   : jdoe -MemberOf-> GG-Helpdesk -ForceChangePassword-> jdoe-t0 -MemberOf-> Domain Admins   (3 hops)
```

Expected: in the first search Jordan has a path through `GG-Analysts` and `GG-Helpdesk` to `jdoe-t0` and `Domain Admins`, and kpatel has none. In the second, Jordan and kpatel have none, but Joe does. Which edge is the real fix?

If it differs: a `ModuleNotFoundError` means `apmodel.py` is missing: do the `sed` line from Part 5 first.

**Part 7: Look for a single choke point**

Purpose: test the choke-point idea on the original graph: is there one edge whose removal cuts every path?

Do: `choke.py` removes each of the fifteen edges in turn, searches for both users, and counts how many still have a path. `" ".join(e)` joins the three parts of an edge with spaces, and `if shortest(u, rest)` keeps a user when a path came back (a list counts as true, `None` as false). This part needs `apmodel.py` from Part 5.

**Linux**

```bash
# Work in the lab folder
cd ~/m11lab/ad-attacks
# Write choke.py: removes each edge in turn and counts how many users still have a path
cat > choke.py <<'PY'
from apmodel import EDGES, shortest
for e in EDGES:
    rest = [x for x in EDGES if x != e]
    left = [u for u in ("jlee", "kpatel") if shortest(u, rest)]
    name = " ".join(e)
    print(f"without {name:38} users with a path: {len(left)} of 2")
PY
# Run it
python3 choke.py
```

```text
without jlee MemberOf Domain Users             users with a path: 1 of 2
without kpatel MemberOf Domain Users           users with a path: 1 of 2
without jlee MemberOf GG-Analysts              users with a path: 2 of 2
without jdoe MemberOf GG-Helpdesk              users with a path: 2 of 2
without Domain Users CanRDP ws-0177            users with a path: 2 of 2
without ws-0177 HasSession jdoe-t1             users with a path: 2 of 2
without jdoe-t1 MemberOf Tier1-Admins          users with a path: 2 of 2
without Tier1-Admins AdminTo sync01            users with a path: 2 of 2
without sync01 DCSync ad.lab.test              users with a path: 2 of 2
without Domain Users CanKerberoast svc-sql     users with a path: 2 of 2
without svc-sql AdminTo sql01                  users with a path: 2 of 2
without sql01 HasSession jdoe-t0               users with a path: 2 of 2
without jdoe-t0 MemberOf Domain Admins         users with a path: 2 of 2
without GG-Helpdesk ForceChangePassword jlee   users with a path: 2 of 2
without GG-Analysts GenericWrite GG-Helpdesk   users with a path: 2 of 2
```

Expected: fifteen lines, one per edge, and no line says `0 of 2`. Why is there no single choke-point edge here, and where is the choke point?

If it differs: a different count on a line usually means `apmodel.py` came from an edited `attackpath.py`; recreate `attackpath.py` from the worked example and rerun the `sed` line from Part 5.

## Summary

- Kerberoasting requests service tickets for SPN accounts and guesses their passwords offline; gMSAs, long random passwords and AES stop it; watch 4769 bursts and RC4.
- AS-REP roasting targets accounts without pre-authentication; turn pre-authentication on; watch 4768 with pre-auth type 0.
- Pass-the-hash authenticates with a stolen NT hash; tiering, Protected Users, LAPS and restricting NTLM stop it; watch NTLM 4624 logons by admins.
- DCSync abuses replication rights to pull hashes, including krbtgt's, leading to golden tickets; restrict the rights; watch 4662 with replication GUIDs from non-DC accounts.
- An attack graph turns accounts, groups and computers into nodes and control relationships into edges; an attack path is a chain to Tier 0.
- BloodHound draws that graph for a real domain; breadth-first search finds the shortest path.
- Fix the shortest path, search again, repeat until none remain, starting with choke points and edges from Domain Users.

### Key terms

- **Kerberoasting:** Requesting service tickets for accounts with SPNs and guessing their passwords offline from the encrypted tickets.
- **AS-REP roasting:** Requesting AS replies for accounts that don't require pre-authentication and guessing their passwords offline.
- **Pass-the-hash:** Authenticating with a stolen NT hash instead of the password.
- **DCSync:** Using directory replication rights from a non-domain-controller account to request password hashes.
- **Golden ticket:** A forged TGT sealed with a stolen krbtgt key, accepted by the KDC for any user and groups.
- **Attack graph:** A map of accounts, groups, computers and domains as nodes, with directed edges for relationships that let one control another.
- **Attack path:** A chain of attack-graph edges from something an attacker controls to a valuable target such as Domain Admins.
- **BloodHound:** A free, open-source tool that collects AD relationships and finds attack paths in them.
- **Choke point:** An edge or node that many attack paths pass through, so removing it breaks many paths at once.

## Check your answers

1. **Because the guessing happens offline, against a ticket the attacker already holds; the domain controller never sees a wrong password.** Making the account a gMSA (a 240-byte random password) makes guessing pointless; a long random password and AES-only encryption also make it impractical.
2. **AS-REP roasting.** Anyone can request those accounts' AS replies and guess their passwords offline. Event 4768 with Pre-Authentication Type `0` shows it; the fix is to require pre-authentication on all three.
3. **`dc02$` is a domain controller's computer account, and domain controllers replicate with each other all day.** `jdoe-t1` is a user account with no reason to request replication, so its use of the rights matches DCSync.
4. **Every user is a member of `Domain Users`, so it's the first hop of every path from an ordinary user.** Any edge from `Domain Users` (here *CanKerberoast* and *CanRDP*) is reachable by everyone in the domain, including the first phished account, so it's the most exposed kind of edge.
5. **The second search shows a different, six-hop path through `ws-0177`, `jdoe-t1` and `sync01` to DCSync.** Breaking the shortest path doesn't remove the others; you search again after each fix until there's no path left.
6. **Because it's still a tier violation that leaves Tier 0 credentials on a Tier 1 server.** It's only off the path because another edge was removed; any new way to control `sql01` would rebuild a path straight to Domain Admins.

**Try it answers.**

- Part 1: the listing shows `attackpath.py`, `detect.py` and `events.json`. If you had to recreate them, your outputs should match the lesson's exactly, because the scripts use fixed data.
- Part 2: the unchanged detector flags `MSOL_sync01` as well as `jdoe-t1`: a false positive, because the rule knows only the domain controllers. The `SYNC` set fixes that while every account not on either list is still flagged, so `jdoe-t1` still appears and the original sample gives the same four lines. Keep the sync list short and treat every account on it as Tier 0: it can pull every hash in the domain.
- Part 3: the rule counts different SPNs per account and address across the whole file and never looks at `time`; "in seconds" is fixed text in the `print`. To fire only on a burst, keep the time of each RC4 request and flag only when three or more fall within a short window (for example five minutes), and print the real first and last times. A threshold also misses an attacker who requests one ticket at a time, so keep the per-ticket signal too: once RC4 is off, any RC4 ticket for a user-type service account is worth a look. Here the spread-out pattern looks more like an old application that still uses RC4 than like roasting, which is something to fix rather than an attack.
- Part 4: kpatel: 4769, read *Account Name*, *Service Name*, *Ticket Encryption Type* (`0x17` for four different service accounts within seconds) and *Client Address*; prevent with gMSAs or long random passwords and AES-only service accounts. scanner-old: 4768, *Pre-Authentication Type* `0`; prevent by requiring pre-authentication. `jdoe-t1` (NTLM): 4624, *Logon Type* `3`, *Authentication Package* `NTLM`, *Source Network Address*; prevent by keeping Tier 1 credentials off Tier 2 machines, Protected Users and restricting NTLM. `jdoe-t1` (DCSync): 4662, *Access Mask* `0x100` and the replication GUIDs in *Properties*; prevent by removing replication rights from every account that isn't a domain controller or a known sync account. Without the auditing entry on the domain object, the DCSync line vanishes: 4662 is generated only when the object's SACL asks for it, so the silence would mean nothing was recorded, not that nothing happened. Before the fix, the query would have listed `scanner-old`. Two krbtgt resets alone stop forged and old TGTs, nothing more: every other stolen hash still works, service tickets already issued last until they expire, and `jdoe-t1` still holds the replication right, so it can pull the new krbtgt hash the same way.
- Part 5: removing the `sync01` edge first still leaves the 5-hop Kerberoasting path for both users, because it was already the shortest; removing the Kerberoasting edge then leaves no path. The end result is the same, which shows why you fix the shortest path first: it's the one an attacker is most likely to take, and you see progress immediately.
- Part 6: the first search gives Jordan a 4-hop path: `GG-Analysts`, its GenericWrite on `GG-Helpdesk`, the help desk's ForceChangePassword on `jdoe-t0`, then `Domain Admins`. The user `kpatel`, who isn't an analyst, has no path. After removing GenericWrite, Jordan and `kpatel` have no path, but Joe has a 3-hop path through `GG-Helpdesk` and the reset right on `jdoe-t0` to `Domain Admins`. The real fix is the reset right: the help desk must never be able to reset Tier 0 accounts (keep admin accounts in an OU the help desk has no rights on). Removing GenericWrite is still right, but alone it only hid the problem from analysts.
- Part 7: thirteen edges leave `2 of 2`, and the two `MemberOf Domain Users` edges leave `1 of 2` each (and you can't take users out of `Domain Users` anyway). No single edge cuts every path because two independent paths leave `Domain Users`, one through `svc-sql` and one through `ws-0177`. The choke point is the `Domain Users` node: fixing both of its dangerous outgoing edges, *CanKerberoast* and *CanRDP*, cuts every path in the model, which is why edges from `Domain Users` come first.

## Sources and further reading

- Australian Signals Directorate, with CISA, NSA and partners, [Detecting and mitigating Active Directory compromises](https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF) (September 2024, NSA-hosted PDF, read November 2026; CISA's [September 15, 2026 announcement](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/42acb6e) of the update still counts 17 techniques): Kerberoasting, AS-REP roasting, DCSync and golden tickets with detections and mitigations; BloodHound, PingCastle and Purple Knight.
- Microsoft Security Blog, [Microsoft's guidance to help mitigate Kerberoasting](https://www.microsoft.com/en-us/security/blog/2024/10/11/microsofts-guidance-to-help-mitigate-kerberoasting/) (October 11, 2024).
- MITRE ATT&CK: [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/), [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/), [T1550.002 Pass the Hash](https://attack.mitre.org/techniques/T1550/002/), [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/).
- Microsoft Learn, security auditing events [4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768), [4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769), [4724](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4724) and [4662](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662): fields including service name (an account name), ticket encryption type, pre-authentication type and access mask, and that 4662 is generated only when the object's SACL asks for it.
- Elastic, [Potential Credential Access via DCSync](https://www.elastic.co/guide/en/security/8.19/prebuilt-rule-8-1-1-potential-credential-access-via-dcsync.html): the replication GUIDs, access mask `0x100`, exclusion of `$` accounts, and the default holders of replication rights.
- SpecterOps, [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound): the free, open-source attack-path tool.
- SpecterOps, BloodHound documentation, edges [CanRDP](https://bloodhound.specterops.io/resources/edges/can-rdp), [DCSync](https://bloodhound.specterops.io/resources/edges/dc-sync) and [WriteSPN](https://bloodhound.specterops.io/resources/edges/write-spn): what each edge means, including that CanRDP doesn't guarantee privileged execution.
- Microsoft Learn, [AD Forest Recovery - Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password): reset twice, at least 10 hours apart (the default maximum ticket lifetime).
- Microsoft Learn, [DS-Replication-Get-Changes-In-Filtered-Set extended right](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-in-filtered-set): the third replication right and its GUID.
- Microsoft Learn, [UserAccountControl property flags](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties): DONT_REQ_PREAUTH is `0x400000` (4194304).

---

Previous: [Entra ID and hybrid identity](11-06_entra-id.md) (Lesson 11.6)

[Module 11 overview](00_Module_overview.md)

Next: [Mission 11](99_Mission.md)
