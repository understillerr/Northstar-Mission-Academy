# Lesson 16.5: Eradication and recovery

Module 16: Incident response · about 155 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In October 2023, attackers who had broken into Okta's support system stole credentials belonging to Cloudflare. Cloudflare responded by rotating its credentials, thousands of them. It missed one service token and three service accounts, because it mistakenly believed they weren't being used. A month later, on November 14, an attacker began using those four credentials. Over the next ten days they read Cloudflare's internal wiki and bug tracker, created an account that looked like a normal employee's, installed a tool for persistent access, and downloaded 76 source code repositories. Cloudflare detected them on November 23, Thanksgiving Day, and cut off their access the next day.

What Cloudflare did next is a model of eradication done thoroughly. Between November 27 and January 5 it rotated more than 5,000 production credentials, examined 4,893 systems, and reimaged and rebooted every machine in its global network. Its account says that whenever it was in doubt, it assumed the worst. The first response missed four credentials out of thousands; the second didn't rely on knowing exactly what the attacker had touched.

That's the theme of this lesson. Containment ([Containment decisions](16-03_containment.md) (Lesson 16.3)) stopped the damage. Eradication and recovery are about making sure the attacker is really gone, can't come back the same way, and that what you put back into service can be trusted.

## Before you start

This lesson builds on these:

- Backups, restore tests and RPO, from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).
- Session revocation, from [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3).
- Persistence points, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- The krbtgt account and its double reset, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).
- Dwell time and confidence in the timeline, from [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2).
- Footholds and containment, from [Containment decisions](16-03_containment.md) (Lesson 16.3).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3; nothing in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2): Dwell time is how long an attacker was present before being detected. The earliest attacker activity found is 08:43 UTC on November 3. Confidence that the attack began then is low, because only some logs were searched.

## What you'll be able to do

- Find exposed credentials that are still usable, including sessions that outlived a password change.
- Find attacker persistence by comparing a system with a known-good baseline.
- Separate an incident's root cause from its contributing factors.
- Choose a restore point that predates the compromise, and know what that costs.
- Decide whether a service is ready to return to normal use, based on agreed criteria and evidence.

## Credential and session recovery

### The problem

It's the morning of November 5. Northstar believes it contained its incident at 14:00 the day before: three accounts reset and their sessions ended, Dana's account (`dana`) already disabled, ws21 and portal01 isolated. A clean server is being prepared, and nothing has been removed from the old portal01. That dealt with the footholds the team knew about. But the attacker had administrator access to portal01 for more than a day. Anything stored on that server is exposed: the database account the portal uses, its API key, and any other secret in its configuration files. Each one is a way back in.

### Rotating everything the attacker could have read

Credential recovery starts with an inventory question: what could the attacker have read or used? Not what they did use, which you usually can't prove, but what they could have. Then every credential on that list is rotated (replaced with a new one, so the old one stops working), whatever kind it is:

- **User passwords**, plus their existing sessions, which often survive a password change unless revoked ([Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3)). Some identity providers end some sessions when a password changes, but don't count on all of them ending: Microsoft Entra ID, for example, keeps some kinds of session alive even after an administrator's reset. It also leaves access tokens it has already issued valid until they expire, an hour by default, and it can't end a session that an application issued itself. Revoke sessions explicitly rather than relying on the reset.
- **Sign-in factors.** An attacker with a password often registers their own authenticator app or phone. Okta's response to its January 2022 incident began with exactly that alert: a new factor added to a support engineer's account. Check each compromised account's registered factors and remove any the user doesn't recognize.
- **Service accounts, API keys and tokens.** These are easy to forget because no person uses them, and often hard to rotate because something depends on them.
- **Domain-wide secrets.** If the attacker could act as a domain administrator, that includes the krbtgt account, reset twice as [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) explained. The same attacker could have copied every other password hash in the domain, and the double reset doesn't change those: each such account needs a new password too. Whether they could is a question to answer, not to assume either way: Try it Part 1 works through it.

Two traps catch teams here. The first is assuming a credential is unused and skipping it; Cloudflare's four missed credentials were exactly that. An unused credential is still a working one. The second is rotating a password but leaving its sessions alive, so the attacker stays signed in with the old one.

### Worked example: finding credentials that still work

Northstar's credential inventory is below, made up for this lesson. It comes from three lists: the accounts the attacker signed in to, the accounts on portal01, and the secrets stored there. Each row says whether the attacker could have read or used the credential (`exposed`), whether it's been rotated and, for people's accounts, whether existing sessions were revoked and the registered sign-in factors checked with their owner. For four rows nobody has settled `exposed` yet, so the field is empty. A teaching tool lists what's still missing:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/recovery && cd ~/m16lab/recovery
# Write credentials.csv: every credential the incident touched, whether it was exposed and rotated, its sessions revoked and its sign-in factors checked
cat > credentials.csv <<'EOF'
id,kind,owner,exposed,last_used,rotated,sessions_revoked,factors_checked
mpatel,user password,mpatel,yes,2026-11-04,yes,yes,no
tgray,user password,tgray,yes,2026-11-04,yes,no,no
bcole,user password,bcole,yes,2026-11-04,yes,yes,yes
dana,user password,dana,yes,2026-11-04,yes,yes,yes
Administrator,local admin,jdoe,,2026-11-02,yes,n/a,n/a
jdoe,user password,jdoe,,2026-11-04,yes,yes,yes
svc-portal-db,service account,jdoe,,2026-11-04,yes,n/a,n/a
portal-api-key,API key,jdoe,,2026-11-04,yes,n/a,n/a
svc-report-old,service account,jdoe,yes,2025-02-11,no,n/a,n/a
EOF
# Write credcheck.py: lists every credential with something still open: not rotated, sessions not revoked, factors not checked, or exposure not settled
cat > credcheck.py <<'EOF'
#!/usr/bin/env python3
"""List exposed credentials with something still open (teaching tool).
A credential is exposed if the attacker could have read or used it. It's recovered only when it's
rotated and, for a person's account, its sessions are revoked and its sign-in factors checked.
Anything but a plain yes counts as open, and so does an exposure nobody has settled."""
import csv, sys
gaps = 0
for c in csv.DictReader(open(sys.argv[1])):
    c = {k: (v or '').strip() for k, v in c.items()}
    exposed = c['exposed'].lower()
    if exposed == 'no':
        continue
    problems = []
    if exposed != 'yes':
        problems.append('exposure not settled')
    if c['rotated'].lower() != 'yes':
        problems.append('not rotated (last used %s)' % c['last_used'])
    if c['kind'] == 'user password':
        if c['sessions_revoked'].lower() != 'yes':
            problems.append('sessions not revoked')
        if c['factors_checked'].lower() != 'yes':
            problems.append('factors not checked')
    print('%-15s %-16s %s' % (c['id'], c['kind'], '; '.join(problems) or 'recovered'))
    gaps += bool(problems)
print('%d credential(s) still open' % gaps)
EOF
# Check every credential
python3 credcheck.py credentials.csv
```

```text
mpatel          user password    factors not checked
tgray           user password    sessions not revoked; factors not checked
bcole           user password    recovered
dana            user password    recovered
Administrator   local admin      exposure not settled
jdoe            user password    exposure not settled
svc-portal-db   service account  exposure not settled
portal-api-key  API key          exposure not settled
svc-report-old  service account  not rotated (last used 2025-02-11)
7 credential(s) still open
```

Seven rows are open, for four different reasons. Theo Gray's (`tgray`) password was changed but their sessions weren't revoked, so if the attacker still holds a Theo session, they're still signed in. Nobody has gone through the registered sign-in factors with Maya Patel (`mpatel`) or Theo, so a phone the attacker added could still be there. And `svc-report-old`, a service account last used in February 2025, was never rotated, probably on the same assumption as Cloudflare's. It was stored on portal01, so the attacker could have read it. The right fix for an account nobody uses isn't rotating it but disabling it, which also removes it from the next incident's list. The last four are open because nobody has decided whether the attacker could have read them. The tool counts that as a gap on purpose: an empty field isn't a no. And the list is only as good as its sources: it should also hold the private key of the portal's certificate, the keys the application signs its session cookies with, and the server's computer account. Those come back with a restored configuration if nobody replaces them.

**Stop at Theo's line.** It isn't a box to tick. The team declared the incident contained at 14:00, before every check was back, and one of the actions behind that statement didn't happen. The old portal01 is isolated, so a session on it is worth nothing now, but a session at the identity provider can still open mail and every other system that trusts it. So before anyone edits the file:

1. Save the records of Theo's sessions, then end them at once, at the identity provider and in every application that keeps its own.
2. Phone the incident commander: containment wasn't complete at 14:00, and whether the attacker used the gap isn't known yet.
3. Search the identity provider, mail and application logs for everything done as `tgray` since the attacker's first sign-in with that account on November 3, and for anything created since: mailbox rules, factors, tokens, new accounts.
4. Set a new containment time, once a check shows an old session is refused.

How the tool decides: `csv.DictReader` turns each row into a dictionary keyed by the header names, so `c['rotated']` is that row's rotated column. The next line strips stray spaces from every value, and `.lower()` makes `Yes` and `yes` the same. Only a row marked `no` is skipped. Each missing step goes into the `problems` list. `'; '.join(problems) or 'recovered'` prints the problems, or `recovered` when the list is empty, and `gaps += bool(problems)` adds 1 for any row with at least one problem, because Python counts True as 1. `%-15s` pads a value to 15 characters so the columns line up.

The tool is a simplification, and two gaps matter. It has no way to record a credential that was disabled rather than rotated, so `svc-report-old` would stay on its list after you disable it. And it asks about sessions only for people's accounts, although tokens already issued to a service account or with an API key can also stay valid after a rotation until they expire. In a real response you confirm each item in the identity provider and in each system, not in a spreadsheet.

### Check your understanding

1. A manager says `tgray`'s account is safe because the password was reset at 14:00. Explain how the attacker could still be signed in as `tgray` at 16:00.
2. Why should `svc-report-old` be included in the rotation even though nobody has used it since February 2025, and what's a better fix than rotating it?

## Eradication and root cause

### The problem

Isolating portal01 in [Containment decisions](16-03_containment.md) (Lesson 16.3) cut off everything on it, known or not. It removed nothing. An attacker with administrator access for more than a day rarely leaves just one way back in, and whatever isn't found now may come along to the new server. And even if every trace were removed, the attacker could simply repeat what worked: phish another password and sign in again.

### What eradication covers

**Eradication** means removing every trace of the attacker's presence, including malware, persistence and accounts they created, and closing the weakness they used to get in, so they can't return the same way. It has two halves, and both are required:

- **Removing what the attacker added.** Malware, persistence (scheduled tasks, services, autostart entries, web shells), accounts and keys they created, and configuration changes they made.
- **Closing the way in.** Fixing the weakness that let them in, which means knowing what it was. That's the **root cause**: the underlying weakness that, if it had been fixed, would have prevented this incident, or this kind of incident.

The first half has a difficult question at its center: how do you find things you didn't know to look for? Searching for known artifacts finds only what you already know. Comparing the system with a known-good baseline, a record of how it looked before the incident, finds anything that changed, including things nobody has seen before. When there's no trustworthy baseline, or the attacker had deep control, the safer answer is the one Cloudflare chose: rebuild rather than clean.

### Worked example: comparing with a baseline

Northstar keeps a record of portal01's accounts, services, scheduled tasks and web files, captured when the server was built. The current state, taken from the isolated server on November 5, is below. Comparing the two shows everything added since:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Write baseline.txt: portal01's known-good list of accounts, services, tasks and web files
cat > baseline.txt <<'EOF'
account   Administrator
account   jdoe
account   svc-portal-db
service   PortalWeb
service   PortalWorker
task      NightlyExport
webfile   /portal/index.aspx
webfile   /portal/login.aspx
EOF
# Write portal01-now.txt: the same list as the server is now
cat > portal01-now.txt <<'EOF'
account   Administrator
account   jdoe
account   svc-portal-db
account   svc-backup2
service   PortalWeb
service   PortalWorker
service   PortalUpdater
task      NightlyExport
task      PortalSync
webfile   /portal/index.aspx
webfile   /portal/login.aspx
webfile   /portal/img/thumb.aspx
EOF
# Print a heading
echo "== added since the known-good baseline"
# Compare the sorted lists (<( ) feeds a command's output as a file); grep '^>' keeps only items present now but not in the baseline
diff <(sort baseline.txt) <(sort portal01-now.txt) | grep '^>'
```

```text
== added since the known-good baseline
> account   svc-backup2
> service   PortalUpdater
> task      PortalSync
> webfile   /portal/img/thumb.aspx
```

The team knew about three of these when it isolated the server: the scheduled task `PortalSync`, the added administrator account `svc-backup2`, and `/portal/img/thumb.aspx`, a file in an image folder that runs code: a web shell, a page the attacker can visit to run commands on the server. The fourth is new. `PortalUpdater` is a service whose name blends in with the real `PortalWeb` and `PortalWorker`, and nobody had seen it. Had the team cleaned the three known items and kept the server running, that service would have carried on. It did no harm after 14:00 only because the whole server was cut off.

Finding the three known items still there is what you'd expect here, because the team copied them and left them in place. If they had been removed at 14:00 and were back now, that would be the strongest sign that containment had failed: something, or someone, put them back. Then you'd tell the incident commander, isolate the server, find what restored the items, and compare again before trusting any other result.

How the command works: `diff` compares two files line by line and prints only the differences. A line starting with `>` is only in the second file; one starting with `<` is only in the first. Each `<(sort file)` hands `diff` the sorted file as if it were a file, so the order the items were listed in doesn't matter. `grep '^>'` then keeps only the additions. That hides removals, and they matter too: an attacker might delete a logging or backup task. Leave out the `grep` to see both kinds.

A baseline comparison only covers what the baseline recorded; this one misses registry autostart entries, firmware and changes inside existing files. That's a reason to rebuild portal01 from a trusted source (later in this lesson) rather than trust it after cleaning.

### Check your understanding

3. Which item did the baseline comparison find that the team didn't know about, what would it have let the attacker do, and why did it do no harm after 14:00?
4. Why does comparing with a baseline find things that searching for known attacker artifacts would miss?

## Root cause and contributing factors

### The problem

Ask four people what caused Northstar's incident and you'll get four answers: "Maya clicked a phishing link", "the portal didn't require MFA", "nobody blocked the lookalike domain", "nobody noticed a 48,000-row export". All are true. They aren't equally useful. If the team fixes the wrong one, the same incident happens again next month.

### Root cause versus contributing factors

The root cause is the weakness that, if it had been fixed, would have stopped the incident regardless of the other conditions. A **contributing factor** is a condition that didn't cause the incident on its own but made it more likely, more damaging or slower to detect. Both deserve fixes. The distinction is about priority and about honesty: the root cause is where the fix has to happen for the incident not to repeat.

One way to find the root cause is to ask "why?" repeatedly, starting from the harm, and to stop at a cause the organization controls and can change. Another test is to imagine everything else stays the same: would fixing this one thing have prevented the incident?

Root causes are almost never a person. "Maya clicked the link" names something that will happen again, because people click links. The question is why a click was enough. [Learning from incidents](16-06_post-incident.md) (Lesson 16.6) makes this point a rule of the post-incident review.

### Worked example: finding Northstar's root cause

Start from the harm and ask why:

- Why were datasets exported? Because the attacker signed in to the portal as `mpatel` and `tgray`.
- Why could they sign in? Because they had the passwords, and **the portal accepted a password alone**.
- Why did they have the passwords? Because staff entered them on a lookalike page.

Apply the test to each candidate:

| Condition | If only this were fixed | Classification |
| --- | --- | --- |
| The portal accepted a password alone (no MFA) | A stolen password wouldn't be enough to sign in. Phishing-resistant MFA would also defeat the lookalike page | **Root cause** |
| Staff entered passwords on a lookalike page | Training reduces this, but someone will still be fooled eventually | Contributing factor |
| The lookalike domain wasn't blocked | Helps for this domain; the attacker registers another | Contributing factor |
| No alert on unusually large exports | Would have caught the incident on November 3 instead of a day later, and limited the damage | Contributing factor (detection) |
| An unused service account stored on portal01 | Made the impact worse; didn't let the attacker in | Contributing factor |
| Unknown: how the web shell got onto portal01 (for example, an upload feature that accepted `.aspx` files) | Until it's found, any valid sign-in may put code on the server the same way | Open question; part of the root cause analysis |
| Unknown: how code that ran there gained administrator rights (for example, a web service account with too many rights, or a local weakness) | Without that step, a web shell has only the rights of the account the web service runs as | Open question; part of the root cause analysis |
| Unknown: how the attacker's program got onto ws21 (for example, in a document) | MFA on the portal doesn't stop it, and whoever else received the same thing may have it too | Open question; part of the root cause analysis |

A root cause analysis isn't finished while a step in the attack is unexplained, and here three are. The attacker signed in as ordinary users, and nothing so far says how their web shell got onto portal01. Nor does anything say how they came from there to administrator rights: the events in [Containment decisions](16-03_containment.md) (Lesson 16.3) only show that they were already running as the system by 11:36:20 on November 3. To answer that, check which account `PortalWeb` runs as and which rights it has, and look for a local weakness. The third is ws21. To answer it, search the mail logs for what reached its user before the first connection to the attacker's address, read its process events in the central logs and in the copies of its memory and disk taken before it was reimaged, and look for the same files on ws09 and everywhere else. If the evidence doesn't settle a question, write "not established" and block the likely ways instead.

The root cause of the way in is a design decision, not a person's mistake: the portal relied on a password alone to protect research data. The fix is phishing-resistant MFA, such as passkeys or security keys: a lookalike page can relay a one-time code or a push approval ([Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3)), but not a passkey. It has to be in place before the portal returns to normal use. That's part of eradication, because until it's fixed the attacker can come back the way they came. The contributing factors become corrective actions too, tracked in the post-incident review ([Learning from incidents](16-06_post-incident.md) (Lesson 16.6)).

### Check your understanding

5. A manager says the root cause was "`mpatel` clicking the link." Explain why that's not a useful root cause.
6. The missing export alert is listed as a contributing factor, not the root cause. What does the "if only this were fixed" test say about it?

## Trusted restoration

### The problem

portal01 needs to come back. Cleaning it in place means trusting that the baseline comparison found everything, and it may not have. Rebuilding it means deciding what to rebuild from. A backup is the obvious answer, but a backup taken while the attacker was present contains the attacker too.

### Restoring from sources you can trust

**Trusted restoration** means returning a system to service from sources known to be free of attacker changes: a fresh build from a standard image, verified installation media, or a backup from before the compromise, checked against what's known about the attack. [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5) covered how backups are made and tested. In an incident, three extra questions apply:

- **When did the compromise start?** A backup is only clean if it predates the attacker's first change. The answer comes from the timeline in [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2), and its confidence matters, because dwell time is only as early as the earliest evidence.
- **Does the backup contain known indicators?** Check it for the attacker's files, accounts and persistence before restoring. These traces are often called indicators of compromise, or IOCs; [Indicators and OSINT](../19_Threat_intelligence_and_hunting/19-02_iocs-and-osint.md) (Lesson 19.2) covers them.
- **What's lost?** Everything written after the restore point has to be recovered another way, from other systems or by re-entering it. That's the RPO from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5), but now set by the attacker, not the backup schedule.

Restore into an isolated environment first, patch it, and apply the root cause fix before reconnecting it. And remember that a restored system brings back its old credentials: the passwords and keys stored in a backup from before the rotation are the old, exposed ones. Rotate them again after restoring.

### Worked example: picking a restore point

Northstar has three nightly backups of portal01 from before it was isolated, taken at 02:00 UTC. Each was catalogued with the same kind of list as the baseline, and each name carries the time zone (`Z` means UTC). A teaching tool checks each against the attacker's known artifacts and the start of the incident, and picks the newest one that's both clean and from before the attack:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Write ioc.txt: the attacker's known artifacts (indicators of compromise)
cat > ioc.txt <<'EOF'
account   svc-backup2
service   PortalUpdater
task      PortalSync
webfile   /portal/img/thumb.aspx
EOF
# Make one catalog file per nightly backup, backup-<time>.txt (Z = UTC)
for b in 2026-11-02T02:00Z 2026-11-03T02:00Z 2026-11-04T02:00Z; do
  # each nightly backup was catalogued as a list of persistence items, like portal01-now.txt
  case $b in
    # The two earlier backups looked like the baseline
    2026-11-02T02:00Z|2026-11-03T02:00Z) cp baseline.txt backup-$b.txt ;;
    # The newest backup looked like the server does now
    2026-11-04T02:00Z) cp portal01-now.txt backup-$b.txt ;;
  esac
done
# Write pickbackup.py: picks the newest backup from before the attack that holds no known attacker artifact, and stops if a time has no zone or the start can't be right
cat > pickbackup.py <<'EOF'
#!/usr/bin/env python3
"""Choose the newest backup that contains no known attacker artifact (teaching tool).
Usage: pickbackup.py ioc.txt INCIDENT_START backup-*.txt
Every time needs its zone: Z for UTC, or an offset such as -07:00."""
import sys
from datetime import datetime, timezone

def utc(text):
    """Read a time and turn it into UTC; stop if it doesn't say which zone it's in."""
    t = datetime.fromisoformat(text)
    if t.tzinfo is None:
        sys.exit('no time zone in "%s": add Z for UTC, or an offset such as -07:00' % text)
    return t.astimezone(timezone.utc)

def items(path):
    """The lines of a catalog as a set, with spacing evened out and empty lines dropped."""
    return {' '.join(line.split()) for line in open(path) if line.strip()}

ioc = items(sys.argv[1])
start = utc(sys.argv[2])
clean, wrong_start = None, False
for when, f in sorted((utc(f[len('backup-'):-len('.txt')]), f) for f in sys.argv[3:]):
    found = ioc & items(f)
    before = when < start
    wrong_start = wrong_start or bool(found and before)
    print(('%sZ  %-6s %-15s %s' % (when.strftime('%Y-%m-%d %H:%M'), 'before' if before else 'after',
          'CONTAINS IOCs' if found else 'no known IOCs', ', '.join(sorted(x.split()[-1] for x in found)))).rstrip())
    if not found and before:
        clean = when
if wrong_start:
    print('the start time is wrong: attacker item already present in a backup from before it')
    print('no restore point until the start is corrected')
elif clean:
    print('restore from %sZ, %s before the earliest known attacker activity;' % (clean.strftime('%Y-%m-%d %H:%M'), start - clean))
    print('anything written after it must be recovered another way')
else:
    print('no backup is both free of known IOCs and from before the incident began; rebuild from trusted sources')
EOF
# Check every backup against the IOCs, given the incident start time
python3 pickbackup.py ioc.txt 2026-11-03T08:43Z backup-*.txt
```

```text
2026-11-02 02:00Z  before no known IOCs
2026-11-03 02:00Z  before no known IOCs
2026-11-04 02:00Z  after  CONTAINS IOCs   /portal/img/thumb.aspx, PortalSync, PortalUpdater, svc-backup2
restore from 2026-11-03 02:00Z, 6:43:00 before the earliest known attacker activity;
anything written after it must be recovered another way
```

The picture puts the three backups and the earliest attacker activity found on one timeline.

![Portal01's three nightly backups on a timeline, in UTC: November 2 and 3 before the earliest known attacker activity at 08:43 on November 3, November 4 after it and holding the four attacker items, so November 3 at 02:00 is the restore point, 6 hours 43 minutes earlier](assets/16-05-restore-point.svg)

The newest backup, from 02:00 on November 4, contains all four attacker items: restoring it would restore the attacker. The November 3 backup was taken 6 hours 43 minutes before the earliest attacker activity found, and contains none of them. That's the restore point. Everything written to the portal between 02:00 on November 3 and its isolation at 14:00 on November 4, 36 hours of work, has to be recovered from somewhere else, for example by repeating the legitimate uploads from the research team's own records.

That's far more than Northstar's own limit. Requirement B4 allows at most one hour of lost uploads ([Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1)), which is why the design asks for hourly copies too. Ask about every kind of copy before you accept a loss:

| Copy | Can it be used? | Uploads lost |
| --- | --- | --- |
| Nightly, offline | Yes: out of the attacker's reach, and the November 3 copy predates the attack | 36 hours |
| Hourly, on portal01 itself | No: the attacker was administrator there and could change it | None if it could be trusted, but it can't |
| Hourly, at the second site | Only after the same check, and only if portal01's own account couldn't change copies there. The newest from before 08:43 on November 3 is 08:00 | 30 hours |

No clean copy meets one hour, because the attack itself lasted longer. The nightly copy leaves more distance from a start time nobody is sure of; the 08:00 copy saves six hours of uploads. The team proposes the first, and Dana, who owns the data, decides whether that loss is acceptable. Later uploads can come back as data files, checked one by one, never by copying a folder from the old server.

A backup also brings back whatever was wrong before the attack. If the portal's upload feature was the hole, the clean backup contains it too.

How the block works: the loop makes three made-up backup catalogs from the previous worked example's files, so `baseline.txt` and `portal01-now.txt` must exist. The two older backups are copies of the baseline and the newest is a copy of portal01's current state. `ioc.txt` holds the four items the baseline comparison found. The tool turns each file into a set of lines, and `&` keeps the lines found in both sets, so a match has to be exact apart from spacing, which `items` evens out. `datetime.fromisoformat` reads a time such as 2026-11-03T02:00Z into a value Python can compare and subtract, and `astimezone` turns it into UTC, so times are compared as times, not as text, and the difference prints as hours, minutes and seconds (`6:43:00`). A time without a zone stops the tool, because guessing would be worse: the portal's own clock shows Arizona time, seven hours behind UTC. Real backup checks go much further than a one-page catalog: they scan the files, accounts and settings inside the backup itself.

The decision depends entirely on the incident's start time. 08:43 on November 3 is the earliest activity the team found, and [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2) rated "the attack began at 08:43" as low confidence. If the attacker was on portal01 earlier, a backup with no known indicators might still contain something unknown. That's a reason to restore only data from the backup onto a freshly built server, rather than the whole system.

### Check your understanding

7. Why would restoring the November 4 backup be a mistake, even though it's the newest and loses the least data?
8. A colleague restored portal01 from the November 3 backup and considers it clean. Explain why its stored credentials still need rotating.

## Recovery acceptance

### The problem

The CEO wants the portal back today. The technical team says it's nearly ready. "Nearly ready" isn't a decision. Bringing a system back too early lets the attacker back in; leaving it out too long costs the business for no benefit. Someone needs to decide, on evidence.

### Criteria agreed in advance

**Recovery acceptance criteria** are the conditions, agreed before recovery begins, that must be met and shown with evidence before a system or service returns to normal operation. Typical criteria cover each part of this lesson:

- Every exposed credential rotated and sessions revoked.
- Attacker artifacts removed, or the system rebuilt from a trusted source, with evidence.
- The root cause fixed, and every way in either closed or, if it isn't established, its likely ways blocked.
- Monitoring in place for the incident's indicators for a defined period, because if the attacker comes back, it's usually soon and the same way.
- The system and data owners confirm the service works and the data is correct.

Agreeing the criteria before the pressure arrives matters for the same reason the authority rules in [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) do: in the moment, everyone wants to say yes. The incident commander, the system owner and the data owner sign off together.

### Worked example: is the portal ready?

Northstar's criteria, with the evidence for each:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Write criteria.json: the recovery criteria, each with its evidence and whether it is met
cat > criteria.json <<'EOF'
[
 {"criterion": "Every exposed credential rotated, sessions revoked", "evidence": "credcheck.py: 7 still open", "met": false},
 {"criterion": "portal01 matches its known-good baseline", "evidence": "rebuilt from 2026-11-03 02:00Z backup; diff empty", "met": true},
 {"criterion": "ws21 reimaged from the standard image", "evidence": "ticket 4471 closed", "met": true},
 {"criterion": "Root cause fixed: phishing-resistant MFA required for portal sign-in", "evidence": "", "met": false},
 {"criterion": "Way onto portal01 closed: uploads refused by type, stored where nothing runs", "evidence": "", "met": false},
 {"criterion": "Step from portal user to administrator explained, or its likely ways blocked", "evidence": "", "met": false},
 {"criterion": "Way onto ws21 found, or its likely ways blocked", "evidence": "", "met": false},
 {"criterion": "Monitoring for this incident's IOCs in place for 30 days", "evidence": "SIEM rule NS-014 enabled", "met": true},
 {"criterion": "Data owner confirms portal data is correct", "evidence": "", "met": false}
]
EOF
# Print each criterion as MET or OPEN with its evidence (the Python is inside the quotes)
python3 -c '
import json
c = json.load(open("criteria.json"))
for x in c:
    print("%-4s %-55s %s" % ("MET" if x["met"] else "OPEN", x["criterion"], x["evidence"] or "(no evidence)"))
print("ready to return to normal operation:", "yes" if all(x["met"] for x in c) else "no, %d open" % sum(not x["met"] for x in c))'
```

```text
OPEN Every exposed credential rotated, sessions revoked      credcheck.py: 7 still open
MET  portal01 matches its known-good baseline                rebuilt from 2026-11-03 02:00Z backup; diff empty
MET  ws21 reimaged from the standard image                   ticket 4471 closed
OPEN Root cause fixed: phishing-resistant MFA required for portal sign-in (no evidence)
OPEN Way onto portal01 closed: uploads refused by type, stored where nothing runs (no evidence)
OPEN Step from portal user to administrator explained, or its likely ways blocked (no evidence)
OPEN Way onto ws21 found, or its likely ways blocked         (no evidence)
MET  Monitoring for this incident's IOCs in place for 30 days SIEM rule NS-014 enabled
OPEN Data owner confirms portal data is correct              (no evidence)
ready to return to normal operation: no, 6 open
```

Six criteria are open. The credential criterion is open because of the seven gaps found earlier. The root cause criterion has no evidence: phishing-resistant MFA isn't enforced yet, so the attacker could phish another password and walk back in. The next three are the open questions of the root cause table, turned into conditions. They are separate on purpose: refusing uploads closes one way onto the server, and doesn't show that the web service's account has too many rights. Leaving them off the list is an easy mistake, because nobody has an answer to put next to them, and the script would then print yes with the hole still there. If an entry path can't be established, the condition becomes "unknown, so uploads stay switched off until it's settled", and somebody signs for that. And Dana, the data owner, hasn't confirmed that the restored data is correct. The answer to the CEO is "not today", with what's needed, who owns each item and an estimate, ready for the next situation report ([Incident communication](16-04_incident-communication.md) (Lesson 16.4)). The course's [incident briefing template](../../My_Work/templates/incident.md) has a line for these acceptance checks.

The met criteria rely on a ticket number, a rule name and a diff: a criterion is met when someone can show it, not when someone says so.

How the script works: `json.load` reads the whole file into a list of dictionaries. `x["evidence"] or "(no evidence)"` prints a placeholder when the evidence is empty. `all(...)` is true only if every criterion is met, and `sum(not x["met"] for x in c)` counts the open ones, because Python counts True as 1. `%-55s` pads each criterion to 55 characters, which is why the longest push their evidence out of line. Note what the script doesn't do: it believes each `met` value. Nothing stops someone writing true with no evidence, so checking the evidence is the job of the people who sign off.

Read the evidence critically, too. The second criterion says portal01 was rebuilt from the November 3 backup, but the previous section advised a fresh build with only the data restored, because the start time is low confidence. Before accepting it, ask which was done.

### Proving eradication worked

A criterion marked met is a claim. Eradication is shown by running the same checks again after the fix and getting the clean answer, and then by watching for the attacker's return. NIST SP 800-61 Rev. 3 puts this in recovery: check restored assets for indicators of compromise and "remediate the root causes of the incident before production use" (RC.RP-05), and work with system owners to confirm the return to normal operations (RC.RP-04).

For portal01 that means: the baseline comparison, run on the rebuilt server, finds nothing added; `credcheck.py` finds no exposed credential still usable; and the incident's indicators are watched for in the logs. Suppose that by the morning of November 6 all nine criteria had their evidence, and for the questions nobody could settle, the likely ways were blocked and Pat signed for that. The certificate key, the signing keys and the computer account had joined the credential list and been replaced too. The portal reopened at 07:00 UTC that day, at first only for people who had a security key. The block below does the first and the last check on made-up records, a catalog taken from the rebuilt server and a short extract of the monitoring log. It needs `baseline.txt` from the second worked example.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Write portal01-rebuilt.txt: the list from the rebuilt server
cat > portal01-rebuilt.txt <<'EOF'
account   Administrator
account   jdoe
account   svc-portal-db
service   PortalWeb
service   PortalWorker
task      NightlyExport
webfile   /portal/index.aspx
webfile   /portal/login.aspx
EOF
# Print a heading
echo "== added since the known-good baseline, on the rebuilt server"
# Compare the rebuilt server with the baseline; print "(nothing added)" when grep finds no added line
diff <(sort baseline.txt) <(sort portal01-rebuilt.txt) | grep '^>' || echo "(nothing added)"
# Write monitor.log: a few days of made-up monitoring after the rebuild
cat > monitor.log <<'EOF'
2026-11-06T09:02:11Z signin user=mpatel src=10.20.30.52 result=success
2026-11-06T13:40:27Z signin user=tgray src=203.0.113.77 result=failure
2026-11-07T08:15:03Z web GET /portal/img/thumb.aspx src=203.0.113.77 status=404
2026-11-07T10:20:45Z web GET /portal/index.aspx src=10.20.30.52 status=200
EOF
# Print a heading
echo "== this incident's indicators in the monitoring log"
# Search for any of the incident's indicators (-F: plain text, not patterns; each -e adds one)
grep -F -e 203.0.113.77 -e thumb.aspx -e svc-backup2 -e PortalUpdater -e PortalSync monitor.log
```

```text
== added since the known-good baseline, on the rebuilt server
(nothing added)
== this incident's indicators in the monitoring log
2026-11-06T13:40:27Z signin user=tgray src=203.0.113.77 result=failure
2026-11-07T08:15:03Z web GET /portal/img/thumb.aspx src=203.0.113.77 status=404
```

The rebuilt server holds nothing the baseline doesn't. The check can fail: the same command printed four added items when it ran on `portal01-now.txt` in the second worked example. It's also only as good as the catalog, which someone has to take from the rebuilt server itself, and `grep '^>'` still hides anything missing from the rebuild. Two monitoring lines match, and both are the attacker trying to come back the old way: a sign-in as `tgray` from the old address, refused, and a request for the web shell, answered 404 (not found). The attempts happen and fail, which is what working eradication looks like. But look again at the second one. The attacker's address has been on the firewall's blocklist since containment, so that request shouldn't have reached the web server at all. Either the block has lapsed or it doesn't cover the new server: that's a finding of its own, with an owner and a time. Record both in the timeline and tell the incident commander, because they show the attacker is still interested and still knows `tgray`'s account name. If phishing-resistant MFA weren't in place, a newly phished password would let them straight back in.

Read a quiet monitoring log with care. No hits means something only if the logs that would show an attempt were collected for the whole period; a gap in logging looks exactly like a clean result. So before you read "no hits" as "clean", check what the log covers. The block counts this extract's lines by day and by kind of event:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Print a heading
echo "== lines in the monitoring log, by day and kind of event"
# Print each line's date (first 10 characters) and kind, then sort and count identical pairs (uniq -c)
awk '{print substr($1, 1, 10), $2}' monitor.log | sort | uniq -c
```

```text
== lines in the monitoring log, by day and kind of event
      2 2026-11-06 signin
      2 2026-11-07 web
```

`awk` prints the first ten characters of each line's first field (the date) and its second field (the kind of event), and `sort | uniq -c` counts each combination ([The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1)). This extract holds sign-in lines for November 6 only and web lines for November 7 only. A search for the attacker's address that found no sign-in on November 7 would prove nothing here, because the file has no sign-in lines for that day at all. In a real 30-day window, run the same count over every source you rely on: a day that's missing, or far smaller than the days around it, has to be explained before a quiet result counts as evidence. The indicator search has a second limit: it finds only a return by the old way. An attacker who comes back from a new address with a newly phished account matches none of these patterns, which is why the root cause fix and the ordinary detections still matter after the search comes back clean.

How long to watch is a decision, not a standard: CISA's federal playbook gives no fixed period, asks for "adequate time" to make sure every system is clear of the attacker's persistence, and suggests considering an independent test or review of the response. Northstar wrote its choice, 30 days, into the criteria, which is where it belongs.

How the block works: `grep '^>' || echo "(nothing added)"` prints the placeholder only when `grep` finds no added line, because `||` runs the second command only when the first fails, and `grep` reports failure when nothing matches. `grep -F` treats each pattern as fixed text rather than a pattern language, so the dots in the address match only dots; each `-e` adds one pattern, and a line that matches any of them is printed.

### Check your understanding

9. The technical team proposes reopening the portal now and enabling MFA next week. Using the criteria, explain the risk.
10. Why should acceptance criteria be agreed before recovery begins, rather than when the system looks ready?

## Common mistakes

**Rotating only what the attacker used, or skipping "unused" credentials.** You rarely know what was used. Rotate everything they could have read or used, including service accounts and keys, and check sign-in factors on compromised accounts. An unused credential still works. Disable it if nobody needs it; rotate it if someone does.

**Cleaning only what you know about.** Searching for known artifacts finds only those. Compare with a known-good baseline, or rebuild from a trusted source.

**Blaming a person as the root cause.** People will always click links. Ask why a click was enough, and fix that.

**Ticking off a failed containment action.** A session that was never revoked is news for the incident commander, not a cell to change. End it, search what it did, and set a new containment time.

**Restoring the newest backup.** It may contain the attacker. Restore from before the earliest known compromise, check it for indicators, and rotate restored credentials again.

## Try it

This exercise takes about 70 minutes and has seven parts. Work in `~/m16lab/recovery`. Parts 1 and 2 reuse the worked examples' files: `credentials.csv` and `credcheck.py` from the first, `baseline.txt` and `portal01-now.txt` from the second, and `ioc.txt`, the three `backup-*.txt` files and `pickbackup.py` from the third. If any are missing, or you've changed them, rerun those worked examples' blocks in order; each recreates its files. Part 7 makes its own files.

**Part 1: Settle the open credentials, and report the open session**

Purpose: decide what was exposed yourself, report a containment action that failed, and see what the tool still lists afterward.

Do: three things in your notes first, then a command.

- **Settle four rows.** For `Administrator`, `jdoe`, `svc-portal-db` and `portal-api-key`, write yes or no and one sentence with the reason. Use `baseline.txt` and what the attacker could do on portal01.
- **Tell the commander.** Theo's sessions were open from 14:00 on November 4 until just now. Write the message to the incident commander in three sentences: what's now known, what isn't, and what you're doing.
- **Ask about the domain.** `jdoe` is an administrator who signed in to portal01. Write down what you'd check to find out whether the attacker could have reached Active Directory with that account, and what result would make a double krbtgt reset necessary.

Then record the results. Theo's sessions have been revoked, and the factors of Maya and Theo were read to them by phone and are their own. Each `sed -i 's/old/new/' file` replaces text matching `old` with `new` and writes the result back into the file (`-i` means in place); `^` and `$` match the start and the end of a line. The last `sed` puts `yes` into every empty `exposed` field: if you decided on a no, change that row by hand instead.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# On tgray's line, turn the last two fields (sessions, factors) from no to yes
sed -i '/^tgray,/s/no,no$/yes,yes/' credentials.csv
# On mpatel's line, turn the last field (factors) from no to yes
sed -i '/^mpatel,/s/no$/yes/' credentials.csv
# On the four rows with an empty exposed field, fill in yes
sed -i -E '/^(Administrator|jdoe|svc-portal-db|portal-api-key),/s/,,/,yes,/' credentials.csv
# Check again
python3 credcheck.py credentials.csv
```

```text
mpatel          user password    recovered
tgray           user password    recovered
bcole           user password    recovered
dana            user password    recovered
Administrator   local admin      recovered
jdoe            user password    recovered
svc-portal-db   service account  recovered
portal-api-key  API key          recovered
svc-report-old  service account  not rotated (last used 2025-02-11)
1 credential(s) still open
```

Expected: eight lines say `recovered`, `svc-report-old` is still listed as not rotated, and the count drops from 7 to 1. What's still usable?

If it differs: if the count is higher than 1, a pattern didn't match. Check the lines with `cat credentials.csv`, or rerun the first worked example's block to recreate the file, then try again. Running this part twice is safe, because the second time the patterns find nothing to change. To undo it, rerun the first worked example's block.

**Part 2: Move the start time, then doubt it**

Purpose: see how completely the restore decision depends on when the compromise began, and how a backup can prove a start time wrong.

Do: run the tool three times. First, suppose the mail search finds that the phishing email was opened at 20:00 UTC on November 1, earlier than the team thought. Second, back at 08:43 on November 3, suppose the scheduled task turns up in the November 3 backup. Third, leave out the time zone. The second run works on copies in a folder of its own, `wrong-start`, so your catalogs don't change.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Print a heading
echo "== 1. the attack began earlier"
# Pick a backup again, with an earlier incident start time
python3 pickbackup.py ioc.txt 2026-11-01T20:00Z backup-*.txt
# Print a heading
echo "== 2. the task is already in the November 3 backup"
# Make a folder for the changed copies and copy the catalogs into it
mkdir -p wrong-start && cp backup-*.txt wrong-start/
# Add the scheduled task to the copy of the November 3 catalog
echo 'task PortalSync' >> wrong-start/backup-2026-11-03T02:00Z.txt
# Run the tool from inside that folder, in a subshell, with the original start time
( cd wrong-start && python3 ../pickbackup.py ../ioc.txt 2026-11-03T08:43Z backup-*.txt )
# Print a heading
echo "== 3. a start time without a zone"
# The tool should refuse this one
python3 pickbackup.py ioc.txt 2026-11-03T08:43 backup-*.txt
```

```text
== 1. the attack began earlier
2026-11-02 02:00Z  after  no known IOCs
2026-11-03 02:00Z  after  no known IOCs
2026-11-04 02:00Z  after  CONTAINS IOCs   /portal/img/thumb.aspx, PortalSync, PortalUpdater, svc-backup2
no backup is both free of known IOCs and from before the incident began; rebuild from trusted sources
== 2. the task is already in the November 3 backup
2026-11-02 02:00Z  before no known IOCs
2026-11-03 02:00Z  before CONTAINS IOCs   PortalSync
2026-11-04 02:00Z  after  CONTAINS IOCs   /portal/img/thumb.aspx, PortalSync, PortalUpdater, svc-backup2
the start time is wrong: attacker item already present in a backup from before it
no restore point until the start is corrected
== 3. a start time without a zone
no time zone in "2026-11-03T08:43": add Z for UTC, or an offset such as -07:00
```

Expected: in the first run all three backups are marked `after`, and the last line says no backup qualifies. In the second, a backup marked `before` contains an attacker item, and the tool gives no restore point. In the third it stops at the missing zone. Then answer three questions. Why can't the team use the November 2 or 3 backups in the first run, even though they contain no known indicators? What does the second run tell you about the start time? And if the backup console on a server in Arizona shows "November 3, 02:00" without a zone, is that backup from before 08:43 UTC?

If it differs: if you see `No such file or directory` or fewer than three backup lines, the catalogs are missing; rerun the second and third worked examples' blocks. If Python prints a `ValueError`, check that each start time is typed exactly as shown.

**Part 3: Classify a new finding**

Purpose: practice the root cause test when new evidence arrives.

Do: the team tests the portal on the clean server and finds that its upload feature accepts `.aspx` files and saves them in a folder where the web server runs them. So any signed-in portal user could have put the web shell on portal01. The upload records for November 3 are gone, so nobody can show that this is what happened. In a notes file, write three or four sentences: apply the "if only this were fixed" test to the data export and to the takeover of portal01, say whether this belongs in the root cause analysis or is only a contributing factor, say how sure you are that the attacker used it, and say whether it must be fixed before the portal returns to normal use. No command is needed.

Expected: an answer that applies the test to both harms separately, keeps "could have" apart from "did", and names a fix with a deadline.

If it differs: if you concluded it doesn't matter because MFA will stop the attacker signing in, ask who else can sign in. Every legitimate user, and anyone who steals a session, could still upload a new web shell.

**Part 4: Write acceptance criteria for ws21**

Purpose: practice writing criteria that someone can prove.

Do: write recovery acceptance criteria for ws21, the workstation where the attacker's program ran: at least five criteria, each with the evidence that would show it's met. No command is needed.

Expected: criteria that cover the rebuild, the way the program got in, the user's credentials, monitoring and the owner's sign-off, each naming a record someone could show.

If it differs: if a criterion's evidence is "someone says so", rewrite it until it names a record: a ticket, a log entry, a console view or a signed confirmation.

**Part 5: Answer the incident commander**

Purpose: practice the decision and the writing, not just the tools.

Do: it's after Part 1. The incident commander asks, "Can the portal reopen today?" Using the acceptance checker output in the last worked example and what Part 1 changed, write the five to eight sentences you'd put in the next situation report: the decision, each open criterion, what's needed to close it and who should own it. No command is needed.

Expected: a clear no, with each open item, an owner and a next step.

If it differs: if your answer is "yes" or "nearly", go back to the criteria. Any OPEN criterion means not yet, and the decision isn't yours alone: the incident commander, system owner and data owner sign off together.

**Part 6: Baseline your own startup files**

Purpose: practice the baseline method on a real file, with a harmless change that you undo.

Do: a line added to a shell startup file such as `~/.bashrc` runs every time a new shell starts, which is why attackers use it to persist on Linux. This block changes your own `~/.bashrc` and puts it back at the end, so run the whole block at once and start from an unchanged file. Line by line:

- The two `[ -f ... ] || cp` lines copy Ubuntu's default startup files from `/etc/skel` only if you have none; they never overwrite yours. A brand-new or scratch account may have none.
- `grep -c` counts lines containing the test text. It should print 0, which shows you're starting from an unchanged file.
- `sha256sum` prints a SHA-256 hash ([Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1)) of each file. Running it inside `( cd ~ && ... )` works from your home folder in a subshell, so the saved list holds `.bashrc` rather than a full path with your user name, and your working folder doesn't change.
- `>>` appends one line to the end of the file. A single `>` would replace the whole file, so never use it on a startup file.
- `diff` prints only differences. A marker such as `1c1` means line 1 of the first file changed into line 1 of the second, followed by the old line after `<`, a `---` divider and the new line after `>`. A marker such as `117a118` means "after line 117 of the first file, add line 118 of the second". That number depends on your file's length; a fresh Ubuntu 24.04 `~/.bashrc` has 117 lines.
- `cp bashrc.saved ~/.bashrc` restores the file, and `sha256sum -c` rechecks every file in the saved list and prints `OK` or `FAILED` for each.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# If you have no ~/.bashrc, copy Ubuntu's default from /etc/skel (never overwrites yours)
[ -f ~/.bashrc ] || cp /etc/skel/.bashrc ~/
# Same for ~/.profile
[ -f ~/.profile ] || cp /etc/skel/.profile ~/
# Count lines with the test text; 0 means you start from an unchanged file
grep -c 'hello from a startup file' ~/.bashrc
# Save a copy so you can put the file back
cp ~/.bashrc bashrc.saved
# Hash both startup files from your home folder, in a subshell, and save the list (the baseline)
( cd ~ && sha256sum .bashrc .profile ) > startup-before.txt
# Append one harmless line to ~/.bashrc (>> adds; > would replace the file)
echo 'echo hello from a startup file' >> ~/.bashrc
# Hash them again after the change
( cd ~ && sha256sum .bashrc .profile ) > startup-after.txt
# Compare the two hash lists: only .bashrc should differ
diff startup-before.txt startup-after.txt
# Show the line that was added
diff bashrc.saved ~/.bashrc
# Restore the original file
cp bashrc.saved ~/.bashrc
# Recheck both files against the baseline list; OK means back to known good
( cd ~ && sha256sum -c ~/m16lab/recovery/startup-before.txt )
```

```text
0
1c1
< 342099da4dd28c394d3f8782d90d7465cb2eaa611193f8f378d6918261cb9bb8  .bashrc
---
> d5dca727b240ffa9964249942733cc72d1e8a7c3741f0f02fd16779dc6ddb6d9  .bashrc
117a118
> echo hello from a startup file
.bashrc: OK
.profile: OK
```

Expected: `0` first; then a `1c1` change showing two different hashes for `.bashrc` and nothing for `.profile`; then the added line after a marker such as `117a118`; then `OK` for both files. What did each `diff` show, and what can a baseline of hashes alone not tell you?

If it differs: if `grep -c` prints 1 or more, an earlier run left the test line in. Remove it with `sed -i '/^echo hello from a startup file$/d' ~/.bashrc` and run the block again. If `sha256sum -c` prints `FAILED` for `.bashrc`, or a new terminal prints `hello from a startup file`, the restore didn't happen: run `cp ~/m16lab/recovery/bashrc.saved ~/.bashrc` and check again. In the lab guest the result is the same, though the line numbers differ if your `~/.bashrc` has been edited.

**Part 7: Can the monitoring window be signed off?**

Purpose: practice the coverage count from "Proving eradication worked" on a whole 30-day window, and make the acceptance decision it supports.

It's December 6. Northstar's 30-day monitoring window, November 6 to December 5, has ended, and the incident commander asks whether the monitoring criterion can be signed off. The team's first answer is "no hits since November 12". Check what that answer rests on.

Do: run the block. It needs no file from the other parts. `mklog.py` writes `monitor30.log`, a made-up 30-day log of the portal's sign-in and web lines. It uses a fixed seed, a starting number for its made-up values, so your file is the same as the one in the real run. The rest of the block is the check:

- The `grep -F` line is the indicator search from the last worked example, run on the 30-day log.
- The `awk ... | sort | uniq -c` line is that worked example's count by day and kind of event, saved to `counts.txt`. A complete window has 60 rows: 30 days, two kinds. `wc -l < counts.txt` prints how many there are.
- `sort -n counts.txt | head -6` sorts the rows by their count, smallest first, and keeps six.
- `$(...)` runs the command inside it and puts its output in that place on the line. So the next `grep` prints every line of the day named in the smallest row.
- The `for` loop walks through the window's 30 days: `seq 0 29` prints the numbers 0 to 29, `date -u -d "2026-11-06 + $i days" +%F` prints the date that many days after November 6, and `grep -q` looks for that date in `counts.txt` without printing anything. `||` runs `echo` only when the date isn't found, so the loop prints the days that have no line at all.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/recovery
# Write mklog.py: makes monitor30.log, a made-up 30-day monitoring log (fixed seed, two damaged days)
cat > mklog.py <<'EOF'
#!/usr/bin/env python3
"""Write monitor30.log: a made-up 30-day monitoring log for the portal (teaching data only).
A fixed seed gives the same file on every run. Two days are damaged; which two follows from the seed."""
import datetime

x = 1650  # the seed
def rnd(n):
    """Next made-up number from 0 to n-1 (a small linear congruential generator)."""
    global x
    x = (x * 1103515245 + 12345) % 2**31
    return (x >> 8) % n

users = ['mpatel', 'tgray', 'jdoe', 'dana', 'asmith', 'lchen']
pages = ['index', 'login', 'reports', 'export']
start = datetime.datetime(2026, 11, 6)
gone, thin = 8 + rnd(6), 18 + rnd(8)
rows = []
for i in range(30):
    signins, webs, spread = 20 + rnd(12), 25 + rnd(15), 12 * 3600
    if i == gone:
        continue
    if i == thin:
        signins, webs, spread = 2, 3, 1800
    for kind, count in (('signin', signins), ('web', webs)):
        for _ in range(count):
            when = start + datetime.timedelta(days=i, seconds=7 * 3600 + rnd(spread))
            src = 'src=10.20.30.%d' % (20 + rnd(60))
            if kind == 'signin':
                rest = 'user=%s %s result=%s' % (users[rnd(6)], src, 'failure' if rnd(12) == 0 else 'success')
            else:
                rest = 'GET /portal/%s.aspx %s status=200' % (pages[rnd(4)], src)
            rows.append('%sZ %s %s' % (when.isoformat(), kind, rest))
rows += ['2026-11-06T13:40:27Z signin user=tgray src=203.0.113.77 result=failure',
         '2026-11-07T08:15:03Z web GET /portal/img/thumb.aspx src=203.0.113.77 status=404',
         '2026-11-12T16:02:39Z signin user=tgray src=203.0.113.77 result=failure']
with open('monitor30.log', 'w') as f:
    f.write('\n'.join(sorted(rows)) + '\n')
EOF
# Run it
python3 mklog.py
# Print a heading
echo "== lines in the log, then its first and last line"
# Count the lines (< feeds the file in, so only the number prints)
wc -l < monitor30.log
# Show the first line
head -1 monitor30.log
# Show the last line
tail -1 monitor30.log
# Print a heading
echo "== this incident's indicators in the 30-day log"
# Search the 30-day log for any of the incident's indicators (-F plain text, one -e each)
grep -F -e 203.0.113.77 -e thumb.aspx -e svc-backup2 -e PortalUpdater -e PortalSync monitor30.log
# Print a heading
echo "== rows in the count by day and kind (30 days x 2 kinds = 60 if complete)"
# Count lines per day and kind (date, kind, sort, uniq -c) and save the counts in counts.txt
awk '{print substr($1, 1, 10), $2}' monitor30.log | sort | uniq -c > counts.txt
# Count the rows: 60 if every day has both kinds
wc -l < counts.txt
# Print a heading
echo "== the six smallest rows"
# Sort the rows by their count, smallest first (-n: as numbers), and keep six
sort -n counts.txt | head -6
# Print a heading
echo "== every line of the day in the smallest row"
# Find the date in the smallest row and print every log line from that day
grep "^$(sort -n counts.txt | head -1 | awk '{print $2}')" monitor30.log
# Print a heading
echo "== days in the window with no line at all"
# For each of the 30 days, work out its date (date -u -d ... +%F) and print it if counts.txt has no row for it
for i in $(seq 0 29); do d=$(date -u -d "2026-11-06 + $i days" +%F); grep -q " $d " counts.txt || echo "$d"; done
```

```text
== lines in the log, then its first and last line
1661
2026-11-06T07:00:02Z web GET /portal/login.aspx src=10.20.30.49 status=200
2026-12-05T18:30:20Z web GET /portal/index.aspx src=10.20.30.54 status=200
== this incident's indicators in the 30-day log
2026-11-06T13:40:27Z signin user=tgray src=203.0.113.77 result=failure
2026-11-07T08:15:03Z web GET /portal/img/thumb.aspx src=203.0.113.77 status=404
2026-11-12T16:02:39Z signin user=tgray src=203.0.113.77 result=failure
== rows in the count by day and kind (30 days x 2 kinds = 60 if complete)
58
== the six smallest rows
      2 2026-12-01 signin
      3 2026-12-01 web
     20 2026-11-08 signin
     20 2026-12-05 signin
     21 2026-11-30 signin
     22 2026-11-20 signin
== every line of the day in the smallest row
2026-12-01T07:08:52Z web GET /portal/index.aspx src=10.20.30.38 status=200
2026-12-01T07:09:34Z signin user=dana src=10.20.30.74 result=success
2026-12-01T07:17:48Z web GET /portal/index.aspx src=10.20.30.33 status=200
2026-12-01T07:18:09Z signin user=jdoe src=10.20.30.55 result=success
2026-12-01T07:22:23Z web GET /portal/export.aspx src=10.20.30.29 status=200
== days in the window with no line at all
2026-11-18
```

Expected: 1661 lines; three indicator lines, the last on November 12; 58 rows where a complete window has 60; two rows far smaller than every other; every line of that day inside one short stretch of the morning; and one day with no line at all. Open `counts.txt` (`less counts.txt`, q to quit) and look at the rows around both days.

Then write the acceptance decision for the incident commander in four to six sentences: whether the monitoring criterion can be signed off today, which days the log doesn't cover, what has to be redone or extended and who decides that, and what a full, even log would still not prove. No command is needed.

If it differs: if any number differs, `mklog.py` wasn't copied whole or was changed; copy the block again, which overwrites the script, the log and `counts.txt`. `date: invalid date` or `illegal option` means your `date` isn't the GNU one that Ubuntu has; run the block in WSL2 or the lab guest. If your decision is "yes, nothing matched after November 12", look again at the day with no lines: nothing could have matched there.

## Summary

- Rotate every credential the attacker could have read or used, including service accounts, API keys and administrators' passwords; check sign-in factors; revoke sessions; disable credentials nobody needs. An exposure nobody has settled counts as open.
- A containment action that turns out not to have happened is news for the incident commander: fix it, search what the gap allowed, and set a new containment time.
- Eradication removes everything the attacker added and closes the way they got in.
- Comparing with a known-good baseline finds changes you didn't know to look for; when in doubt, rebuild.
- The root cause is the weakness that, if fixed, would have prevented the incident; contributing factors made it likelier, worse or slower to detect. People are rarely the root cause.
- Restore from trusted sources: a backup from before the earliest compromise, with its time zone known, checked for indicators, with credentials rotated again afterward.
- A service returns to normal only when agreed acceptance criteria are met with evidence, and its owners sign off.

### Key terms

- **Eradication:** Removing every trace of the attacker's presence, including malware, persistence and accounts they created, and closing the weakness they used to get in.
- **Root cause:** The underlying weakness that, if it had been fixed, would have prevented the incident or this kind of incident.
- **Contributing factor:** A condition that didn't cause an incident on its own but made it more likely, more damaging or slower to detect.
- **Trusted restoration:** Returning a system to service from sources known to be free of attacker changes, such as a fresh build or a backup from before the compromise.
- **Recovery acceptance criteria:** Conditions agreed before recovery begins that must be met, with evidence, before a system returns to normal operation.

## Check your answers

1. **Because in many systems a password reset doesn't end existing sessions.** If the attacker signed in as `tgray` before 14:00, the identity provider and every application that trusts it still honor that session until it expires or is revoked. Only the isolated portal01 is out of reach. Theo's sessions were never revoked.
2. **Because it was stored on portal01, so the attacker could have read it, and an unused credential still works.** Cloudflare's 2023 incident came from exactly this assumption. Better than rotating it: **disable or delete it**, since nobody needs it.
3. **`PortalUpdater`**, a new service that could run the attacker's code every time the server starts. The other three were already known: the task `PortalSync`, the account `svc-backup2` and the web shell. It did no harm after 14:00 because the whole server was isolated, not just the known items removed.
4. **Because it finds anything that changed, not just what you already know.** Searching for known artifacts can only find items someone has already identified; a baseline comparison also shows new accounts, services and files nobody has seen before.
5. **Because it names something that will keep happening and that the organization can't fix.** People will always sometimes click convincing links. The useful question is why one click was enough to export data: the portal accepted a password alone.
6. **Fixing it alone wouldn't have prevented the incident**, because the attacker would still have signed in and exported data. It would have been detected sooner and the damage limited, which makes it a detection contributing factor worth fixing.
7. **Because it was taken after the attack began and contains all four attacker items**, including the web shell and the backup account. Restoring it would restore the attacker's access.
8. **Because the backup predates the rotation**, so the passwords and keys stored in it are the old, exposed ones the attacker may have. Restoring it brings them back into use.
9. **The root cause would still be open.** Without MFA, the attacker could phish another password, or reuse one they already have, and sign in again the same way. The criterion exists so the system doesn't return to service while the original way in is still open.
10. **Because under pressure everyone wants to say yes.** Criteria agreed in advance are a commitment made with a clear head; criteria set when the system "looks ready" tend to be shaped to fit what's already been done.

**Try it answers.**

1. The real run printed eight rows as `recovered`, then `svc-report-old  service account  not rotated (last used 2025-02-11)` and `1 credential(s) still open`. **The unused service account is still usable** until it's rotated or, better, disabled.

    **All four empty rows are a yes.** `svc-portal-db` and `portal-api-key` are stored on portal01, and an administrator can read its configuration files. `Administrator` and `jdoe` are accounts on that server: an administrator can copy the stored password hash of a local account, and take the password or session of anyone who signed in out of memory. "Nobody saw it used" isn't a reason for a no.

    A message to the commander: "Containment was not complete at 14:00 yesterday: `tgray`'s password was reset, but the sessions stayed open until 09:20 UTC today. We don't yet know whether the attacker used them. The sessions are ended and an old one is now refused; we're searching sign-in, mail and application logs for everything done as `tgray` since November 3 and will report by 11:00." (The times are examples.) It takes back the earlier statement, says what isn't known, and gives a time.

    The domain question, as steps: (1) look up whether `jdoe` on portal01 is a local account or a domain account; (2) if it's a domain account, list its groups and what it may administer; (3) search the domain controllers' and other servers' sign-in events for `jdoe` since November 3, from portal01, from `203.0.113.77` and from any computer Joe doesn't use; (4) search for changes made with it: new accounts, group changes, replication requests. If the account is a domain administrator, or if anything shows the attacker acted on a domain controller, treat the krbtgt secret as stolen and reset it twice. If it's a local account with a password used nowhere else, there's no reason to. Until step 1 is answered, the question stays open in the report.
2. The first run marked all three backups `after` and printed `no backup is both free of known IOCs and from before the incident began; rebuild from trusted sources`. **"No known indicators" isn't the same as clean.** If the attacker was present from November 1, those backups could contain changes nobody has identified, so the team should rebuild portal01 from a standard image and restore only data that can be checked.

    The second run printed `the start time is wrong: attacker item already present in a backup from before it`. **The backup is evidence.** The task was there at 02:00, so the attack began before 02:00 on November 3, not at 08:43. Falling back to the November 2 backup without a new start time would be a guess: correct the timeline first.

    The third run stopped with `no time zone in "2026-11-03T08:43"`. And the Arizona console: **no, that backup is too late.** Arizona is seven hours behind UTC all year, so 02:00 there is 09:00 UTC, 17 minutes after the earliest attacker activity.
3. **It belongs in the root cause analysis, as the likely way the web shell got onto portal01, where the takeover of the server began.** Fixing it alone wouldn't have stopped the data export, because the attacker still signs in with a phished password, so it isn't the root cause of the way in. **Likely is the right word**: the feature would have allowed it, no record shows it, and it may not be the only way. It also doesn't explain the rest by itself. A web shell runs with the rights of the web service, so how the attacker became an administrator is still open: check which account `PortalWeb` runs as and which rights it has, and look for a local weakness. That step needs a repair of its own, such as a web account without administrator rights. Not being sure doesn't delay the fix. It must be fixed before the portal returns to normal use, for example by refusing `.aspx` uploads and storing uploads where the server never runs them, because MFA doesn't stop a legitimate user, or a stolen session, from uploading another web shell. An incident can have more than one weakness that needs fixing.
4. A good set: ws21 reimaged from the standard image (evidence: build record or ticket); how the program got onto it found, or its likely ways blocked, and the same files searched for on ws09 and the other computers (evidence: mail log search, process events, search result); Maya's password and sessions reset and sign-in factors reviewed (evidence: identity provider log); EDR installed and reporting on the rebuilt machine (evidence: console shows it online); no connection to the attacker's server since the rebuild (evidence: proxy or EDR search for the incident's indicators); Maya confirms she can work normally (evidence: her sign-off).
5. **Not today.** For example: "The portal stays closed today; six acceptance criteria are open. Credentials: `svc-report-old` is still usable and should be disabled today by its owner, Joe Doe (`jdoe`); the search of what was done with Theo's open sessions must also be finished. Root cause: phishing-resistant MFA isn't enforced on portal sign-in; Joe, the portal's system owner, should give a date. Uploads: the portal must refuse files that can run, or uploads stay switched off; Joe owns this too. Administrator rights: how the attacker got them isn't established; Jordan Lee (`jlee`) reports on it tomorrow. ws21: how the program got onto it is also open, same owner. Data: Dana, the data owner, hasn't confirmed the restored data or accepted the loss of 36 hours of uploads. We'll ask you to sign off with the system and data owners when all six show evidence."
6. The first `diff` shows a `1c1` change: the old hash of `.bashrc` after `<` and the new one after `>`, with no line for `.profile`, which didn't change. The second `diff` shows the new line, `> echo hello from a startup file`, after a marker that depends on your file's length (`117a118` for a fresh Ubuntu 24.04 `~/.bashrc` of 117 lines). After the restore, `sha256sum -c` prints `OK` for both files. **A hash tells you *that* a file changed, not *what* changed.** You need a saved copy, or a configuration record, to see the new line. A baseline of only these two files would also miss a crontab entry or a scheduled timer, the other usual places for Linux persistence.
7. The real run printed 1661 lines; three indicator lines, on November 6, 7 and 12, all from `203.0.113.77` (two sign-ins as `tgray`, refused, and one request for the web shell, answered 404, which the firewall should have stopped); 58 rows; `2 2026-12-01 signin` and `3 2026-12-01 web` as the smallest rows, with 20 the next smallest; five lines for December 1, all between 07:08 and 07:23; and `2026-11-18` as the one day with no line.

    **No, not yet.** The log is evidence for 28 days, not 30. November 18 has no lines and December 1 has about a quarter of an hour of them, so "no hits since November 12" says nothing about those two days.

    For example: "The monitoring criterion stays open. The log has no lines for November 18 and only five, all before 07:30, for December 1. The SOC will find out why (was the portal down, or did collection stop?), fetch both days' sign-in and web lines from the portal server's own logs if it still has them, and rerun the indicator search and the count on them. If those lines can't be recovered, the incident commander, the system owner and the data owner decide whether to extend the window, and the gap and their decision go into the record next to the criterion."

    How much to extend is their decision; no source this lesson uses sets a number. A full, even log would still not prove the attacker is gone. The search matches only a return by the old address, file and names. The count shows that lines arrived, not that every source you rely on is in the file, or that each day's lines are complete. And this made-up log has the same load every day; a real one has quiet weekends and holidays, so compare a day with the same weekday in other weeks before calling it thin.

## Sources and further reading

Sources and facts checked as of November 13, 2026; additions checked November 14, 2026. The first four worked examples and Parts 1 and 2 were run on December 31, 2026.

- Cloudflare, [Thanksgiving 2023 security incident](https://blog.cloudflare.com/thanksgiving-2023-security-incident/) (February 1, 2024): one service token and three service accounts not rotated after the October 2023 Okta compromise because "mistakenly it was believed they were unused"; attacker activity from November 14 to 24, detected November 23; more than 5,000 credentials rotated, 4,893 systems triaged, every machine in the global network reimaged and rebooted; "Whenever in doubt, we assumed the worst and made changes."
- NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): incident response recommendations within CSF 2.0, including the Respond and Recover functions; checked November 14, 2026: RC.RP-05, "Check restored assets for indicators of compromise, and remediate the root causes of the incident before production use", and RC.RP-04, "Work with system owners to confirm the successful restoration of systems and the return to normal operations."
- NIST, [The NIST Cybersecurity Framework (CSF) 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) (CSWP 29, February 2024): RS.AN-03 (the root cause of the incident is established), RS.MI-02 ("Incidents are eradicated"), RC.RP-03 (backup integrity verified before restoring), RC.RP-05 (integrity of restored assets verified) and RC.RP-06 (end of recovery declared based on criteria).
- CISA, [Cybersecurity Incident & Vulnerability Response Playbooks](https://cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) (November 2021, checked November 14, 2026): eradication checklist step 8h, "Allow adequate time to ensure all systems are clear of threat actor persistence mechanisms"; keep monitoring for signs of adversary re-entry after the eradication plan; under recovery, "consider performing an independent test or review of compromise/response-related activity"; no fixed monitoring period is given.
- Okta, [Okta's Investigation of the January 2022 Compromise](https://okta.com/blog/2022/03/oktas-investigation-of-the-january-2022-compromise) (March 2022): the security team was alerted that a new factor was added to a Sitel customer support engineer's Okta account; the attacker had access to the Sitel environment from January 16 to 21, 2022.
- Microsoft Learn, [Refresh tokens in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens) and [Revoke user access in an emergency in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access): which tokens a password change revokes and which stay alive; access tokens last an hour by default; Entra ID cannot revoke a session token an application issued itself.
- CISA, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf) (October 2022, checked November 19, 2026): "The only widely available phishing-resistant authentication is FIDO/WebAuthn authentication"; its Table 1 puts app-based one-time codes among the methods vulnerable to phishing, and push notifications without number matching among those vulnerable to push bombing.

---

Previous: [Incident communication](16-04_incident-communication.md) (Lesson 16.4)

[Module 16 overview](00_Module_overview.md)

Next: [Learning from incidents](16-06_post-incident.md) (Lesson 16.6)
