# Lesson 16.2: Scoping and building a timeline

Module 16: Incident response · about 170 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

Mandiant's M-Trends 2026 report, published in March 2026 from its 2025 incident investigations, puts the global median dwell time at 14 days, up from 11 the year before. For cyber espionage cases, and for intrusions by North Korean IT workers hired under false identities, the median was 122 days. An alert is usually not the start of an incident. It's the moment someone noticed, often days or months into it.

So the first real question in any incident isn't "what does this alert mean?" It's "how far does this go?" Which accounts, which machines, which data, since when? Contain too narrowly and the attacker keeps a foothold you didn't know about; [Containment decisions](16-03_containment.md) (Lesson 16.3) shows what that costs. Claim too broadly, or too confidently, and you shut down the wrong systems and tell leadership things the evidence doesn't support. This lesson teaches the disciplined middle: pivot from what you know to what it connects to, put everything on one clock, and say how sure you are.

## Before you start

This lesson builds on these:

- Scope, observation, inference and confidence, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- DHCP leases, and clocks as evidence, from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2).
- Event time and normalization, from [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2).
- Event correlation and correlation keys, from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1).
- Events, incidents and severity, from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3; nothing in Try it Parts 1 to 6 and 9 needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.
- For Try it Part 7 only: an internet connection once, a few hundred megabytes of free disk space, and Podman, the free container engine that [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) Part 7 installs. Velociraptor is free and open source and needs no account. Part 7's outputs were captured in December 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3 and Velociraptor 0.77.4. If you can't install software, do Part 7 from the outputs shown and in Check your answers.
- For Try it Part 8 only: the Kusto emulator and Splunk Free containers and the `kql.sh` and `spl.sh` helpers from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) Try it Part 9; the PC & lab setup pages "Kusto emulator" and "Splunk Free" give their downloads, licenses and limits. Both are free and need no account. Part 8's outputs were captured on December 18, 2026 in Ubuntu 24.04 with rootless Podman 4.9.3, the Kusto emulator image `kustainer-linux:latest` and Splunk 10.6.2.5.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5): Podman is a free container engine: it runs packaged programs, called containers, on your machine. Only Try it Part 7 and Part 8 need it. Install it once in WSL2 with `sudo apt-get update && sudo apt-get -y install podman`.

## What you'll be able to do

- Expand an incident's scope by pivoting from known indicators across log sources, and check it on the endpoints themselves with a Velociraptor hunt.
- Map an internal IP address to the right machine at the right time using DHCP leases.
- Build a single UTC timeline from sources that record time differently, by script or with KQL and SPL searches.
- Calculate dwell time, and state what the timeline does and doesn't show.

## Scope and timeline

### The problem

The alert that started Northstar's incident was a proxy log line, and it was already a day old. Once a day, Northstar checks its proxy log against a new list of lookalike domains. On November 4, 2026, at 12:10 UTC, that check matched a line from the day before: a workstation at `10.20.30.41` had posted a form to a lookalike of Northstar's portal. That's one event from one source. The attacker's activity is spread across many: the proxy, the identity provider, the portal's application log, DHCP. Each uses its own fields and its own idea of time. Scoping means joining them into one picture without either missing pieces or inventing connections.

### Pivoting and scope

[Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) defined scope as the boundary of an investigation. In an incident the scope is never known at the start; it's discovered. **Pivoting** is using a fact found in one piece of evidence, such as an IP address, user name, host name or domain, as a search term to find related evidence in other sources, repeating until no new related items appear. Each round of pivoting can add hosts, accounts and addresses to the scope:

- Start from what's confirmed: the malicious domain, the first host.
- Search every source for it; collect the new values the matching events contain.
- Search again with those, and stop when a round finds nothing new.

Scope also covers what other people already know. The sign-in to Dana's account from this same address, event E2 in [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1), belongs to this incident and is already being handled: the account is disabled. The sign-in file below covers only the portal, so Dana's account doesn't appear in it. The identity provider's own export, which you searched in [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1), shows the attacker's sign-in at 08:32:40 on November 4, so it doesn't move the start of the attack. The team handled it as a case of its own that morning; only the match at 12:10 showed that the same address was behind both, so this lesson measures dwell time to 12:10. The identity provider's data begins only that morning, though, and an earlier misuse hasn't been ruled out: ask for the days before it.

Pivoting needs judgment, because every event also contains innocent values. A user's normal sign-in from their own workstation shares the user name with the attacker's sign-in. Searching for it pulls in the user's workstation, which is fine, and also any other address that user ever used, which may not be. Scope that grows without evidence of attacker activity is scope creep, and it wastes the most limited resource in an incident: people's attention. NIST SP 800-61 Revision 3 lists this work as an outcome of incident analysis, RS.AN-08, "An incident's magnitude is estimated and validated", and warns that doing it superficially can underestimate the incident.

### One clock, the right machine

Two traps make timelines wrong in ways that look right:

- **Time.** Sources record time differently. [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2) showed clocks that drift and formats without a time zone. Normalize everything to UTC before sorting, and note any source whose clock you had to correct.
- **Addresses.** An internal IP address identifies a machine only at a moment in time. With DHCP ([DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)), an address goes back to the server's pool when its lease is released or expires, and the server can then lease it to a different machine. "10.20.30.41 did it" is not evidence about any host until you check which host held that address at that time.

The result is an **incident timeline**: a chronological record, normalized to one time zone, of the events that make up an incident, each with its source and how confident you are in it. It's the backbone of everything else: containment decisions, the communication in *Incident communication*, and the post-incident review in *Learning from incidents*.

From the timeline you can measure **dwell time**: how long an attacker was present in an environment before being detected, usually from the earliest evidence of attacker activity to the time of detection. It's what M-Trends reports, and it tells you how far back the scope has to reach.

### Worked example: pivoting from one domain

The logs below are made up for this lesson and cover November 3, the day of the matched line: four DHCP lease records, five proxy lines, four portal sign-ins, and three lines from the portal's application log. The portal's server is set to Arizona time and writes local times with a `-07:00` offset, unlike everything else. Arizona, outside the Navajo Nation, doesn't use daylight saving time, so its offset is `-07:00` all year; where daylight saving applies, the offset changes twice a year, which is why you convert with the offset written in each record, not one you assume for the source. A teaching tool joins the sources, maps internal addresses to hosts through the lease in force at each event's time, converts portal times to UTC, and pivots from the starting indicators until nothing new turns up:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/scoping && cd ~/m16lab/scoping
# Write dhcp.csv: which host (by MAC) held each internal IP address from what time (data the tool joins on)
cat > dhcp.csv <<'EOF'
time,ip,mac,host
2026-11-03T07:58:02Z,10.20.30.41,3c:52:82:1a:07:21,ws21
2026-11-03T07:59:40Z,10.20.30.43,3c:52:82:1a:07:09,ws09
2026-11-03T10:31:15Z,10.20.30.41,3c:52:82:1a:07:09,ws09
2026-11-03T10:31:20Z,10.20.30.44,3c:52:82:1a:07:21,ws21
EOF
# Write proxy.csv: web proxy records (time, internal source IP, site visited, method, bytes)
cat > proxy.csv <<'EOF'
time,src_ip,dest_host,method,bytes
2026-11-03T08:43:51Z,10.20.30.41,portal.lab.test.account-verify.example,GET,5120
2026-11-03T08:44:19Z,10.20.30.41,portal.lab.test.account-verify.example,POST,880
2026-11-03T08:47:02Z,10.20.30.43,intranet.lab.test,GET,20480
2026-11-03T11:20:33Z,10.20.30.41,portal.lab.test.account-verify.example,GET,5120
2026-11-03T11:20:58Z,10.20.30.41,portal.lab.test.account-verify.example,POST,912
EOF
# Write signins.csv: portal sign-ins (time, user, source IP, result)
cat > signins.csv <<'EOF'
time,user,src_ip,result,app
2026-11-03T08:02:10Z,mpatel,10.20.30.41,success,portal
2026-11-03T08:05:44Z,tgray,10.20.30.43,success,portal
2026-11-03T09:12:05Z,mpatel,203.0.113.77,success,portal
2026-11-03T11:41:30Z,tgray,203.0.113.77,success,portal
EOF
# Write portal.log: the portal's own activity log, in local time (-07:00)
cat > portal.log <<'EOF'
2026-11-03 02:13:40-07:00 user=mpatel ip=203.0.113.77 action=search query="sequencing 2026"
2026-11-03 02:19:02-07:00 user=mpatel ip=203.0.113.77 action=export dataset=arctic-seq rows=48211
2026-11-03 04:44:10-07:00 user=tgray ip=203.0.113.77 action=export dataset=lims-samples rows=9930
EOF
# Write scope.py: starts from the indicators you give, finds every event that mentions one, adds the new users, IPs and hosts it finds, repeats, then prints the timeline in UTC
cat > scope.py <<'EOF'
#!/usr/bin/env python3
"""Expand an incident's scope by pivoting from known indicators, then print its timeline (teaching tool).
Usage: scope.py INDICATOR [INDICATOR ...]   (domains, IP addresses, users or host names)
Joins proxy, sign-in and portal events; maps internal IPs to hosts with the DHCP lease
in force at each event's time; converts the portal's local times (-07:00) to UTC."""
import csv, re, sys
from datetime import datetime, timezone

def utc(s):
    return datetime.fromisoformat(s.replace('Z', '+00:00')).astimezone(timezone.utc)

leases = sorted((utc(r['time']), r['ip'], r['host']) for r in csv.DictReader(open('dhcp.csv')))
def host_at(ip, t):
    hosts = [h for lt, lip, h in leases if lip == ip and lt <= t]
    return hosts[-1] if hosts else None
def where(ip, t):
    return host_at(ip, t) or 'outside'

events = []
for r in csv.DictReader(open('proxy.csv')):
    t = utc(r['time'])
    events.append((t, 'proxy', {r['src_ip'], r['dest_host'], host_at(r['src_ip'], t)},
                   '%s (%s) %s %s' % (r['src_ip'], where(r['src_ip'], t), r['method'], r['dest_host'])))
for r in csv.DictReader(open('signins.csv')):
    t = utc(r['time'])
    events.append((t, 'signin', {r['user'], r['src_ip'], host_at(r['src_ip'], t)},
                   '%s signed in to %s from %s (%s)' % (r['user'], r['app'], r['src_ip'], where(r['src_ip'], t))))
for line in open('portal.log'):
    m = re.match(r'(\S+ \S+) user=(\S+) ip=(\S+) action=(\S+) (.*)', line.strip())
    t = utc(m.group(1).replace(' ', 'T'))
    events.append((t, 'portal', {m.group(2), m.group(3)},
                   '%s %s %s from %s' % (m.group(2), m.group(4), m.group(5), m.group(3))))
events.sort(key=lambda e: e[0])

scope, rounds = set(sys.argv[1:]), 0
while True:
    rounds += 1
    hits = [e for e in events if e[2] & scope]
    found = set().union(*(e[2] for e in hits)) - {None} - scope
    found = {x for x in found if not x.endswith('.lab.test')}   # our own services are not pivots
    print('round %d: %d events; new: %s' % (rounds, len(hits), ', '.join(sorted(found)) or 'none'))
    if not found:
        break
    scope |= found
print('\nTimeline (UTC):')
for t, src, keys, text in hits:
    print('%s  %-6s  %s' % (t.strftime('%m-%d %H:%M:%S'), src, text))
EOF
# Pivot outward from the phishing domain and its full host name
python3 scope.py account-verify.example portal.lab.test.account-verify.example
```

```text
round 1: 4 events; new: 10.20.30.41, ws09, ws21
round 2: 7 events; new: 10.20.30.43, mpatel, tgray
round 3: 12 events; new: 203.0.113.77
round 4: 12 events; new: none

Timeline (UTC):
11-03 08:02:10  signin  mpatel signed in to portal from 10.20.30.41 (ws21)
11-03 08:05:44  signin  tgray signed in to portal from 10.20.30.43 (ws09)
11-03 08:43:51  proxy   10.20.30.41 (ws21) GET portal.lab.test.account-verify.example
11-03 08:44:19  proxy   10.20.30.41 (ws21) POST portal.lab.test.account-verify.example
11-03 08:47:02  proxy   10.20.30.43 (ws09) GET intranet.lab.test
11-03 09:12:05  signin  mpatel signed in to portal from 203.0.113.77 (outside)
11-03 09:13:40  portal  mpatel search query="sequencing 2026" from 203.0.113.77
11-03 09:19:02  portal  mpatel export dataset=arctic-seq rows=48211 from 203.0.113.77
11-03 11:20:33  proxy   10.20.30.41 (ws09) GET portal.lab.test.account-verify.example
11-03 11:20:58  proxy   10.20.30.41 (ws09) POST portal.lab.test.account-verify.example
11-03 11:41:30  signin  tgray signed in to portal from 203.0.113.77 (outside)
11-03 11:44:10  portal  tgray export dataset=lims-samples rows=9930 from 203.0.113.77
```

The picture puts the same events on one UTC clock, one lane per machine, with bands showing which machine held which address when.

![Northstar's scoped events on one UTC clock in three lanes, ws21, ws09 and the outside address 203.0.113.77, with the address 10.20.30.41 moving from ws21 to ws09 at 10:31, so the 08:43 and 11:20 lookalike visits came from different machines](assets/16-02-one-clock.svg)

Read the rounds first. Round 1 found the lookalike domain in four proxy lines, from `10.20.30.41`, and the DHCP leases say that address belonged to **two different machines**: ws21 at 08:43 and ws09 at 11:20. The address moved at 10:31. An analyst who looked only at the IP would have scoped one machine; there are two. Round 2 brought in the users who signed in from those machines, Maya Patel (`mpatel`) (from ws21) and Theo Gray (`tgray`) (from ws09, at its morning address `10.20.30.43`, which came in too), and round 3 the outside address both accounts were later used from, `203.0.113.77`. Round 4 found nothing new: the scope is closed for these sources.

Now read the timeline:

- 08:43 to 08:44: ws21, the machine Maya signed in from at 08:02 (an inference about who was at the keyboard), opened the lookalike and posted a form. That's very likely a password submitted.
- 09:12 to 09:19: Maya's account signed in from `203.0.113.77` and exported 48,211 rows of the `arctic-seq` dataset. The portal recorded the search and the export as 02:13 and 02:19 local time (the sign-in comes from the identity provider's log, already in UTC); without the conversion they'd appear to happen before the phishing click.
- 11:20: ws09, now holding the same address, the machine Theo signed in from at 08:05, opened the same lookalike and posted a form.
- 11:41 to 11:44: Theo's account signed in from the same outside address and exported 9,930 rows of `lims-samples`.

The timeline also contains things that aren't attack activity: both users' 08:02 and 08:05 sign-ins from their own workstations and ws09's 08:47 visit to the intranet. They came in because they share a user or address. They're useful context (they show where each person normally works from), but they aren't evidence of compromise, and a report shouldn't count them as such.

### How scope.py works

You don't need to write a tool like this, but you should be able to read one, because its rules decide what its output means.

- `utc(s)` turns a time written as text into a Python `datetime` object. `datetime.fromisoformat` reads ISO 8601 text such as `2026-11-03T08:43:51+00:00`, including the offset at the end; `.replace('Z', '+00:00')` first spells a `Z` (UTC) as an offset, which Python versions before 3.11 needed. `.astimezone(timezone.utc)` then expresses the moment in UTC: `02:19:02-07:00` becomes `09:19:02+00:00`, the same instant on one clock.
- `leases` is the lease file as a list of (time, address, host) tuples, sorted oldest first. `host_at(ip, t)` keeps every lease record for that address at or before the event's time and returns the last one, the most recent assignment. `where` returns that host, or the word `outside` when there's no lease record for the address.
- Each event becomes a tuple of four things: its UTC time, its source, a set of the values you can pivot on (addresses, users, host names, domains), and a line of text to print. `events.sort(key=lambda e: e[0])` sorts the events by their first item, the time. In the text templates each `%s` is filled from the values after the `%`, and `%-6s` pads the source name to six characters so the columns line up.
- The loop is the pivoting. `scope` starts as a set of the indicators you typed; `sys.argv[1:]` is the list of command-line arguments after the script's name. `e[2] & scope` is set intersection: the values an event shares with the scope. An event is a hit if it shares at least one. `set().union(...)` gathers every value from every hit, `- {None}` drops the empty host an outside address produces, and `- scope` keeps only what's new. `scope |= found` adds the new values and the loop runs again; `break` ends it when a round finds nothing new.
- After the loop, the timeline prints the last round's hits, oldest first, in three columns: the month, day and UTC time (no year), the source, and the event in words.

Why normalize before sorting? Text sorts character by character, so `2026-11-03 02:19:02-07:00` sorts before `2026-11-03T08:02:10Z` even though it happened later. scope.py compares `datetime` objects, which compare by the real moment, and prints them all in UTC so you can check the order by eye. In a spreadsheet, or with `sort` on text, you have to convert everything to one zone first.

Where the model is simpler than real life:

- **Exact matches only.** The tool compares whole values, so a domain doesn't match its subdomains: `account-verify.example` on its own matches nothing here, and the full host name `portal.lab.test.account-verify.example` does the work. Real search tools let you match a domain and everything under it.
- **Assignments only.** The made-up `dhcp.csv` records only when an address was handed out. Real DHCP server logs also record renewals, releases and expiries, and under RFC 2131 a server doesn't reallocate an address while its lease is still in force: the address is free again only after the client releases it or the lease expires. Read 10:31 as "ws21's lease on `.41` ended and the server then gave the address to ws09", and confirm that with the full lease history.
- **`outside` means only "no lease record in this file".** An internal address seen before its first lease record would print `outside` too. Check whether an address is private ([IP addressing and subnets](../04_How_data_moves/04-02_ip-addressing.md) (Lesson 4.2)) before calling it external.
- **Our own services are skipped.** Values ending in `.lab.test` are dropped as pivots because everyone uses them. That's a shortcut: in a real incident an internal server can be part of the attack, so exclude a value only after checking it, and write down why.

### Worked example: what the timeline does and doesn't show

Northstar's alert fired at 12:10 on November 4. The earliest evidence of attacker activity is the visit to the lookalike page at 08:43:51 on November 3. That makes the **dwell time** about 1 day 3 hours 26 minutes (27 h 26 min 9 s), measured from the evidence you have. Some teams start the clock at the attacker's first sign-in, 09:12:05, which gives 1 day 2 h 57 min 55 s; either is fine if you say which start you used. Nobody noticed the two exports when they happened: no alert watched for them, and they came to light only when the alert led someone to the portal log. Write down how sure you are of each part:

| Claim | Evidence | Confidence |
| --- | --- | --- |
| ws21 and ws09 both posted to the lookalike portal | Proxy lines joined with DHCP leases | High: the proxy recorded each visit and post, and the lease records say which machine held the address each time |
| `mpatel`'s and `tgray`'s passwords were captured | A POST to the lookalike from each user's machine, then a sign-in from the attacker's address | Medium: strong inference, but the proxy log doesn't show what was posted |
| The attacker exported two datasets | Portal application log | High for what the log records; the exports' destination is unknown |
| The attack began at 08:43 on November 3 | Earliest event in these sources | Low: these are only the sources we searched. The email that delivered the link, and anything before it, isn't in this data |

The last row is the one people skip. Dwell time and the start of an incident are only as early as your earliest evidence. If the phishing email arrived days earlier, or other users received it, the real scope is larger. The honest statement is "the earliest attacker activity we have found is 08:43 UTC on November 3", plus a next step: search the mail logs for the message, as in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5).

### Preserve the logs, and write down each clock

Before you analyze collected logs, preserve them, because they're evidence. NIST SP 800-61 Rev. 3 asks that incident data be collected with "their integrity and provenance" preserved (RS.AN-07), and that the actions responders take be recorded the same way (RS.AN-06). NIST notes that formal chain-of-custody handling isn't carried out for every incident, but that collected incident data is still evidence. In practice that means three habits:

- **Work on copies.** Keep the files exactly as collected and analyze copies. Logs also rotate and expire on the systems that hold them, so collect early.
- **Hash them.** A SHA-256 hash ([Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1)) of each file, taken when it's collected, lets anyone check later that it hasn't changed since. Keep the list of hashes apart from the files, for example in the case notes: a list stored beside the files proves little if the same person could rewrite both.
- **Record where, when and by whom** each file was collected, and who has handled it since. RFC 3227, the IETF's guidelines for evidence collection, calls this record the chain of custody.

The block below hashes the four files the worked example collected into a list, then checks every file against the list:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Record a SHA-256 hash of each collected file in collected.sha256
sha256sum dhcp.csv proxy.csv signins.csv portal.log > collected.sha256
# Show the recorded hashes
cat collected.sha256
# Recompute each hash and compare (-c = check against the list); OK means unchanged
sha256sum -c collected.sha256
```

```text
459880cc1d136cab8ae2c408d4f5bbb02142287dbe2d11145ce5d8f067914b6e  dhcp.csv
129e6428ea2070f34891d48f9bf0c517dd048331ec935a922ceab5ebd5865dfc  proxy.csv
6e23dff6de5e09b72dd47d55772370009912b87a6179d7319de2451c21109cdd  signins.csv
2f1c28f91372c9dce3d18d6264e7ed3d7e3c1ecdfc87dc48c50311372d796899  portal.log
dhcp.csv: OK
proxy.csv: OK
signins.csv: OK
portal.log: OK
```

`sha256sum` prints one hash per file, and `>` saves those lines in `collected.sha256`. `sha256sum -c` reads that list, hashes each file again and prints `OK` or `FAILED`. Your hashes should match these, because the worked example writes the same bytes every time. If a later check prints `FAILED`, the file changed after you hashed it, for example a line appended by mistake. Know what `OK` doesn't prove: it says the file is the same as when you hashed it, not that the log was complete or unaltered before you collected it.

RFC 3227 also tells the collector to "note the difference between the system clock and UTC" and to say, for each timestamp, whether it's UTC or local time. That's the clock half of this lesson. For each source, write down its time zone or offset and any clock error you know of. To estimate an error, find one event that two sources both recorded, such as a sign-in seen by the identity provider and by the application. If the identity provider, kept accurate by NTP ([DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)), says 09:12:05 and the application says 09:12:47 for the same sign-in, the application's clock is probably about 42 seconds fast, and you correct its times before sorting. One shared event is thin evidence, because two systems can record slightly different moments of the same sign-in: compare several, and trust the figure only if they agree. RFC 3227 also asks the collector to record how far the system's clock drifts, so write down when you measured the difference. Over hours that hardly matters; when two events are seconds apart, it decides which came first.

### Check your understanding

1. The alert named `10.20.30.41`. Why would scoping by IP address alone have missed a second machine that visited the lookalike page, and what evidence revealed it?
2. The portal log said the first export happened at 02:19. Explain why that time is actually after the phishing click, and what would have happened to the timeline without the conversion.
3. Why is "the attack began at 08:43" only low confidence, and what would you search next to improve it?

## Common mistakes

**Treating an internal IP as a host.** Check the DHCP lease (or VPN assignment, or NAT table) in force at the event's time. Addresses move.

**Sorting before normalizing time.** Convert every source to UTC and correct known clock offsets first, or the timeline's order is fiction.

**Letting scope grow without evidence.** Pivoting pulls in everything that shares a value. Add a host or account to the incident's scope only when there's evidence of attacker activity on it, and record why.

**Stopping at the first answer.** One compromised account usually means a phishing campaign with other recipients. Pivot until a round finds nothing new, across every source you have.

**Overstating the start.** The earliest event you found is not necessarily the earliest event. Say which sources you searched, and what's missing.

## Try it

Parts 1 to 8 take about 95 minutes, and Part 9, in a folder of its own, 30 to 45 minutes more. Parts 1 to 6 work in `~/m16lab/scoping` with the files the worked example made: `dhcp.csv`, `proxy.csv`, `signins.csv`, `portal.log` and `scope.py`. If they're missing, or you changed them in an earlier attempt, rerun the worked example's block: its `cat >` lines rewrite every file from scratch. In a pipeline, `head -4` keeps only the first four lines of output. Part 7 works in its own folder, `~/vrlab`, and is the only part that needs the internet. Part 8 asks two of the same questions in KQL and SPL, in the Kusto emulator and Splunk Free containers from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4).

**Part 1: Pivot from the attacker's address.**

Purpose: see whether starting from a different confirmed indicator reaches the same scope.

Do: run scope.py with the outside address as the only indicator and keep the round lines.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Pivot from the attacker's IP address instead; head -4 keeps the first four lines (the rounds)
python3 scope.py 203.0.113.77 | head -4
```

```text
round 1: 5 events; new: mpatel, tgray
round 2: 7 events; new: 10.20.30.41, 10.20.30.43, ws09, ws21
round 3: 12 events; new: portal.lab.test.account-verify.example
round 4: 12 events; new: none
```

Expected: four `round` lines, the last ending `new: none`. Note which values each round adds and how many events the last round matched. Does pivoting reach the same final scope as the worked example? In how many rounds?

If it differs: `No such file or directory` means you're in the wrong folder or the files are missing: rerun the worked example's block. If a round adds `bcole`, an earlier attempt appended the late sign-in to the original `signins.csv`: rerun the worked example's block to rewrite it.

**Part 2: Pivot from the IP address alone.**

Purpose: see what an analyst who skipped the domain would pull in, and spot scope creep.

Do: start from the address the alert named.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Pivot from one internal IP address; head -3 keeps the first three lines
python3 scope.py 10.20.30.41 | head -3
```

```text
round 1: 5 events; new: mpatel, portal.lab.test.account-verify.example, ws09, ws21
round 2: 10 events; new: 10.20.30.43, 203.0.113.77, tgray
round 3: 12 events; new: none
```

Expected: three `round` lines. Which values do rounds 1 and 2 add, and which of them would be scope creep if you added them to the incident without checking? Look back at the worked example's timeline to see which event brought each value in.

If it differs: as in Part 1.

**Part 3: Put the address on the right machine.**

Purpose: map an internal address to a host at a given moment, by hand, the way scope.py does it.

Do: `grep` prints only the lines of a file that contain the text you give it. Show every lease record for the alert's address:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Show every DHCP lease for that IP: which host held it, and from when
grep '10.20.30.41' dhcp.csv
```

```text
2026-11-03T07:58:02Z,10.20.30.41,3c:52:82:1a:07:21,ws21
2026-11-03T10:31:15Z,10.20.30.41,3c:52:82:1a:07:09,ws09
```

Now answer: a firewall alert names `10.20.30.41` at 10:45:00 UTC, and an old help-desk ticket names it at 07:50:00 UTC. Which machine held the address at each time, and what would scope.py print in brackets for each?

Expected: two lease records for that address, one for ws21 and one for ws09.

If it differs: if you see no lines, check the address you typed. In `grep`, a `.` matches any character, so the pattern could also match an address such as `10.20.30.141`; this file has none.

**Part 4: A late batch of sign-ins.**

Purpose: rescope when new evidence arrives, without damaging the original files.

Do: at 12:40 UTC on November 4, half an hour after the alert, the identity provider delivers one more sign-in line, from that same day. Copy the files into a subfolder, append the line to the copy, and scope again. `>>` adds a line to the end of a file; a single `>` would replace the whole file.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Make a subfolder for a copy, so the original evidence stays as it is
mkdir -p late
# Copy the data and the tool into it
cp dhcp.csv proxy.csv signins.csv portal.log scope.py late/
# Work in the copy
cd late
# Append one late sign-in record (>> adds to the end of signins.csv)
echo '2026-11-04T12:31:02Z,bcole,203.0.113.77,success,portal' >> signins.csv
# Run the same pivot again on the data with the late record
python3 scope.py account-verify.example portal.lab.test.account-verify.example
```

```text
round 1: 4 events; new: 10.20.30.41, ws09, ws21
round 2: 7 events; new: 10.20.30.43, mpatel, tgray
round 3: 12 events; new: 203.0.113.77
round 4: 13 events; new: bcole
round 5: 13 events; new: none

Timeline (UTC):
11-03 08:02:10  signin  mpatel signed in to portal from 10.20.30.41 (ws21)
11-03 08:05:44  signin  tgray signed in to portal from 10.20.30.43 (ws09)
11-03 08:43:51  proxy   10.20.30.41 (ws21) GET portal.lab.test.account-verify.example
11-03 08:44:19  proxy   10.20.30.41 (ws21) POST portal.lab.test.account-verify.example
11-03 08:47:02  proxy   10.20.30.43 (ws09) GET intranet.lab.test
11-03 09:12:05  signin  mpatel signed in to portal from 203.0.113.77 (outside)
11-03 09:13:40  portal  mpatel search query="sequencing 2026" from 203.0.113.77
11-03 09:19:02  portal  mpatel export dataset=arctic-seq rows=48211 from 203.0.113.77
11-03 11:20:33  proxy   10.20.30.41 (ws09) GET portal.lab.test.account-verify.example
11-03 11:20:58  proxy   10.20.30.41 (ws09) POST portal.lab.test.account-verify.example
11-03 11:41:30  signin  tgray signed in to portal from 203.0.113.77 (outside)
11-03 11:44:10  portal  tgray export dataset=lims-samples rows=9930 from 203.0.113.77
11-04 12:31:02  signin  bcole signed in to portal from 203.0.113.77 (outside)
```

The `cp` line overwrites the copies each time, so running the whole block again starts fresh with exactly one appended line. Running only the `echo` line again would add a second copy.

Expected: five `round` lines, with round 4 adding `bcole`, and a timeline one line longer than the worked example's twelve. What does the new line add to the scope, and what doesn't it show?

If it differs: two `bcole` lines in the timeline mean the `echo` ran twice without the `cp`: rerun the whole block. If `bcole` also shows up when you run scope.py in `~/m16lab/scoping` itself, an earlier attempt appended to the original: rerun the worked example's block, or delete that line with `sed -i '/bcole/d' ~/m16lab/scoping/signins.csv` (`sed -i` edits the file in place, and `/bcole/d` deletes every line containing `bcole`).

**Part 5: Calculate dwell time.**

Purpose: measure dwell time from the timeline, and see how the choice of start changes it.

Do: `python3 -` reads a program from the heredoc instead of a file. Subtracting one `datetime` from another gives a duration, which Python prints as days, then hours:minutes:seconds.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Run the short Python program below (python3 - reads it from the here-doc): time from first visit and from first sign-in to detection
python3 - <<'EOF'
from datetime import datetime
detected = datetime.fromisoformat('2026-11-04T12:10:00+00:00')
first_visit = datetime.fromisoformat('2026-11-03T08:43:51+00:00')
first_signin = datetime.fromisoformat('2026-11-03T09:12:05+00:00')
print('from first visit:  ', detected - first_visit)
print('from first sign-in:', detected - first_signin)
EOF
```

```text
from first visit:   1 day, 3:26:09
from first sign-in: 1 day, 2:57:55
```

Expected: two durations, each with a day in front; the first should match the worked example's "about 1 day 3 hours 26 minutes". Which start would you report, and does `bcole`'s 12:31 sign-in from Part 4 change the dwell time?

If it differs: a `ValueError` about the format means a time was mistyped: copy the block exactly.

**Part 6: Write it up for the incident commander.**

Purpose: practice the responder's writing, not just running a tool.

Do: no command. Using Part 4's output, write (a) a five-line incident timeline in UTC, each line marked as an observation or an inference ([Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5)) with its source, ending with what's still unknown; (b) one or two sentences for Northstar's incident commander that open the message with the decision you need now, and what you recommend; and (c) two or three more sentences: what the scope is now, what changed since the 12:10 detection, and what you'd collect or search next. Before you write "no" about anything, look at the last line of each log file: a log can't show what happened after your copy of it ends.

Expected: every timeline line has a date, a UTC time, a source and a label, and the timeline says up to which time each log reaches. The message asks for one decision before it reports anything. It names three accounts, two workstations and one outside address, and doesn't claim to know how `bcole`'s password was taken or whether that account exported anything.

If it differs: compare yours with the answer below. If you marked "`mpatel`'s password was captured" as an observation, change it to an inference: the proxy log shows a form was posted, not what was in it. If you wrote that `bcole` made no export, change it to an unknown: your copy of the portal log ends at 11:44:10 UTC on November 3, more than a day before that sign-in.

**Part 7: Ask the endpoints themselves, with a Velociraptor hunt.**

Purpose: Parts 1 to 6 scoped the incident from logs, which record what crossed the network. They can't tell you what is sitting on a machine, and they say nothing about a machine that never showed up in them. An endpoint tool asks the machines directly. Velociraptor is a free, open-source endpoint investigation tool: a server, and the same program running as a small client on each endpoint. A hunt sends one collection to every client and gathers the results in one place. Here you hunt three lab endpoints, ws09, ws14 and ws21, for a saved copy of the lookalike page. In a real case that would check the log-based scope from the machines' side, and it would test ws14, which no log line mentioned. Here the lab places the files first, so you learn how a hunt works and how to read its answer, not whether the scope is right.

Do: this part, unlike Parts 1 to 6, needs the internet once, a few hundred megabytes of free disk space and Podman, the free container engine; [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) Part 7 installs it, and the PC & lab setup page "Podman" has the details. Everything runs as your ordinary user and listens only on `127.0.0.1`. The three endpoints are Ubuntu 24.04 containers named after the workstations, so they are Linux stand-ins for what would be Windows machines at Northstar; the hunt works the same way on both. The server runs in a fourth container, so it keeps running after you close the terminal. *Hypothesis-driven hunting* uses this lab folder again, so keep it.

The first block downloads Velociraptor 0.77.4 and checks its hash, writes the server's configuration, adds the web console's administrator, makes a separate identity for the command line, writes the client configuration the endpoints use, and writes and runs `vrlab.sh`, which starts the four containers. `config generate` makes new keys every time; `--merge` changes two settings in the generated file: the frontend that clients connect to listens on `127.0.0.1` only, and the data store lives in the lab folder. The password `Lab-vr-pass1` is a lab value for a server nobody else can reach; never reuse it. The command-line identity `labapi` gets the `investigator` and `api` roles, enough to run hunts and read results, and nothing more: in Velociraptor the `administrator` role doesn't include `api`, and an identity used by scripts shouldn't be an administrator anyway.

**Linux**

```bash
# Make the Velociraptor lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/vrlab && cd ~/vrlab
# Download Velociraptor 0.77.4, the static Linux build, from the project's GitHub releases (-f fail on HTTP error, -sS quiet but show errors, -L follow redirects)
curl -fsSL -o velociraptor.gz https://github.com/Velocidex/velociraptor/releases/download/v0.77.4/velociraptor-v0.77.4-linux-amd64-musl.gz
# Unpack it (-f replaces an earlier copy) and make it executable
gunzip -f velociraptor.gz && chmod +x velociraptor
# Hash it, to compare with the hash on Velociraptor's downloads page
sha256sum velociraptor
# Show the version (head -2 keeps the first two lines)
./velociraptor version | head -2
# Write a new server config: clients connect on 127.0.0.1 only, and the data store lives in this folder
./velociraptor config generate --merge "{\"Frontend\":{\"bind_address\":\"127.0.0.1\"},\"Datastore\":{\"location\":\"$HOME/vrlab/datastore\",\"filestore_directory\":\"$HOME/vrlab/datastore\"}}" > server.config.yaml
# The config holds the server's private keys, so only you may read it
chmod 600 server.config.yaml
# Add the web console's administrator, with the lab password
./velociraptor --config server.config.yaml user add --role administrator admin Lab-vr-pass1
# Make the command line's own identity, labapi, with the investigator and api roles only
./velociraptor --config server.config.yaml config api_client --name labapi --role investigator,api api.config.yaml
# Write the endpoints' config: the server's address and certificate, no private keys
./velociraptor --config server.config.yaml config client > client.config.yaml
# Write vrlab.sh: starts, lists and stops the server container and the three endpoint containers
cat > vrlab.sh <<'SH'
# vrlab.sh: a Velociraptor server and three Linux lab endpoints (ws09, ws14, ws21), each in a Podman container, all on 127.0.0.1
# Usage: bash vrlab.sh start | status | stop
set -eu
cd ~/vrlab
IMG=docker.io/library/ubuntu:24.04
up() {  # up NAME ARGS...: start the container if it exists, else create it from the Ubuntu image
  local name=$1; shift
  if podman container exists "$name"; then
    podman start "$name" >/dev/null
  else
    podman run -d --name "$name" --hostname "$name" --network host \
      -v "$HOME/vrlab/velociraptor:/usr/local/bin/velociraptor:ro" "$@" >/dev/null
  fi
}
case "${1:-}" in
start)
  up vr-server -v "$HOME/vrlab:$HOME/vrlab" -w "$HOME/vrlab" \
    "$IMG" velociraptor --config server.config.yaml frontend -v
  until podman logs vr-server 2>&1 | grep -q 'Frontend is ready'; do sleep 2; done
  echo "server: GUI https://127.0.0.1:8889/  clients https://127.0.0.1:8000/"
  for h in ws09 ws14 ws21; do
    up "$h" -v "$HOME/vrlab/client.config.yaml:/etc/velociraptor/client.config.yaml:ro" \
      "$IMG" velociraptor --config /etc/velociraptor/client.config.yaml client -v
    echo "endpoint $h: $(podman inspect -f '{{.State.Status}}' "$h")"
  done ;;
status)
  ./velociraptor --api_config api.config.yaml query --format csv \
    "SELECT os_info.hostname AS host, client_id, timestamp(epoch=last_seen_at) AS last_seen FROM clients() ORDER BY host" ;;
stop)
  podman stop -t 2 ws09 ws14 ws21 vr-server >/dev/null 2>&1 || true
  echo stopped ;;
*) echo "usage: bash vrlab.sh start|status|stop"; exit 2 ;;
esac
SH
# Start the server and the three endpoints (the first start downloads the Ubuntu 24.04 image)
bash vrlab.sh start
# Give the endpoints 20 seconds to enroll, then list them
sleep 20 && bash vrlab.sh status
```

```text
3d467bf0432ecee8626d50657bab0de43a057f7fe4e2e39f553e5519f12f0f9c  velociraptor
name: velociraptor
version: 0.77.4

NOTE: This command changes the underlying data in the data store.

These changes may not be immediately visible to a running server
so you should restart the server to pick up these changes.
The recommended way to make these changes is via the API.
See the following for more information

https://docs.velociraptor.app/docs/server_automation/server_api/
Creating API client file on api.config.yaml.
server: GUI https://127.0.0.1:8889/  clients https://127.0.0.1:8000/
endpoint ws09: running
endpoint ws14: running
endpoint ws21: running
host,client_id,last_seen
ws09,C.b953642a4715bf93,2026-12-13T02:02:00.909413Z
ws14,C.2b14158bf81dbab6,2026-12-13T02:02:03.139812Z
ws21,C.a79426d6cf7a6d2b,2026-12-13T02:02:05.14314Z
```

The NOTE comes from `user add`: it changed the data store directly, which is fine here because the server isn't running yet. Your client ids and times differ; every client gets its own random id when it first enrolls.

Now put staged files on the endpoints and hunt for them. The first three lines set the stage: they save the lookalike page into Maya's Downloads folder on ws21 and Theo's on ws09, dated with `touch -d` at the second each proxy line recorded the form being posted, and put an ordinary file on ws14. `hunt16.vql` is the hunt, in VQL, Velociraptor's query language. `hunt()` starts a hunt of the built-in artifact `Linux.Search.FileFinder` (an artifact is Velociraptor's name for a packaged, reusable collection) with four of its settings: which files to look at, a YARA rule (*From hunt to detection* covers YARA) that matches the lookalike domain in a file's contents, SHA-256 hashes for every match, and `LocalFilesystemOnly='N'`, because a container's files sit on a kind of file system the artifact would otherwise skip. The two queries after the pause read the hunt back: `hunt_flows()` lists what each endpoint did with it, and `hunt_results()` the rows they returned.

**Linux**

```bash
# Work in the Velociraptor lab folder
cd ~/vrlab
# Start the server and the three endpoints (safe if they're already running)
bash vrlab.sh start
# Save the lookalike page in mpatel's Downloads on ws21, dated when the proxy saw the POST
podman exec ws21 bash -c 'mkdir -p /home/mpatel/Downloads && echo "<form action=\"https://portal.lab.test.account-verify.example/login\" method=\"post\">" > /home/mpatel/Downloads/verify-account.html && touch -d 2026-11-03T08:44:19Z /home/mpatel/Downloads/verify-account.html'
# Save it in tgray's Downloads on ws09 too, dated by ws09's POST
podman exec ws09 bash -c 'mkdir -p /home/tgray/Downloads && echo "<form action=\"https://portal.lab.test.account-verify.example/login\" method=\"post\">" > "/home/tgray/Downloads/verify-account (1).html" && touch -d 2026-11-03T11:20:58Z "/home/tgray/Downloads/verify-account (1).html"'
# Give sdiaz on ws14 an ordinary file
podman exec ws14 bash -c 'mkdir -p /home/sdiaz/Downloads && echo "Quarterly figures, draft 2" > /home/sdiaz/Downloads/q3-figures.txt'
# Write hunt16.vql: hunt every endpoint for files in a Downloads folder that contain the lookalike domain
cat > hunt16.vql <<'VQL'
LET h <= hunt(description='16.2 lookalike page in Downloads',
  artifacts='Linux.Search.FileFinder',
  spec=dict(`Linux.Search.FileFinder`=dict(
    SearchFilesGlob='/home/*/Downloads/*',
    YaraRule='''rule lookalike_portal { strings: $d = "account-verify.example" nocase condition: $d }''',
    Calculate_Hash='Y', LocalFilesystemOnly='N')),
  expires=now() + 3600)
SELECT h.HuntId AS hunt, h.Request.hunt_description AS description FROM scope()
VQL
# Start the hunt as labapi
./velociraptor --api_config api.config.yaml query --format csv "$(cat hunt16.vql)"
# Give the endpoints 30 seconds to pick the hunt up and answer
sleep 30
# Show what each endpoint did with the hunt: its state and how many rows it returned
./velociraptor --api_config api.config.yaml query --format csv "LET id <= SELECT hunt_id FROM hunts() WHERE hunt_description = '16.2 lookalike page in Downloads' LIMIT 1 SELECT client_info(client_id=ClientId).os_info.hostname AS host, Flow.state AS state, Flow.total_collected_rows AS rows FROM hunt_flows(hunt_id=id[0].hunt_id) ORDER BY host"
# Show the matching files: host, path, modification time and SHA-256
./velociraptor --api_config api.config.yaml query --format csv "LET id <= SELECT hunt_id FROM hunts() WHERE hunt_description = '16.2 lookalike page in Downloads' LIMIT 1 SELECT client_info(client_id=ClientId).os_info.hostname AS host, OSPath AS path, MTime AS modified, Hash.SHA256 AS sha256 FROM hunt_results(hunt_id=id[0].hunt_id, artifact='Linux.Search.FileFinder') ORDER BY modified"
```

```text
server: GUI https://127.0.0.1:8889/  clients https://127.0.0.1:8000/
endpoint ws09: running
endpoint ws14: running
endpoint ws21: running
hunt,description
H.DCRDI73APOO96,16.2 lookalike page in Downloads
host,state,rows
ws09,FINISHED,1
ws14,FINISHED,0
ws21,FINISHED,1
host,path,modified,sha256
ws21,/home/mpatel/Downloads/verify-account.html,2026-11-03T08:44:19Z,449a091668416130e79a9a6fb32bd6a13ba3791ce88afe733a6ca7d65b6e33c7
ws09,/home/tgray/Downloads/verify-account (1).html,2026-11-03T11:20:58Z,449a091668416130e79a9a6fb32bd6a13ba3791ce88afe733a6ca7d65b6e33c7
```

Then look at the same hunt in the web console. Open `https://127.0.0.1:8889/` in your Windows browser (WSL2 passes `127.0.0.1` through to Ubuntu). The browser warns that the certificate isn't trusted, because the server made its own; that's expected for this lab, so continue to the page and sign in as `admin` with `Lab-vr-pass1`. Choose **Hunt Manager** in the menu on the left and select the hunt: its Overview shows Total scheduled 3 and Finished 3, and the Clients tab lists the three endpoints, each `Completed`, with how many rows it returned. Hunts you start in the console start paused, and Run Hunt sends them. When you're done, stop the lab with `bash ~/vrlab/vrlab.sh stop`; `bash ~/vrlab/vrlab.sh start` brings it back with its data.

Expected: the version line `0.77.4` and the hash shown, which is the one Velociraptor's downloads page lists for this build; three endpoints `running` and three clients listed; a hunt id starting `H.`; all three endpoints `FINISHED`, with one row each from ws09 and ws21 and none from ws14; and two matching files with the same SHA-256, dated 08:44:19 and 11:20:58. Your hunt id differs. Compare the two times with the timeline from the worked example, then answer: what does this hunt add to the scope, and what does ws14's `FINISHED` with 0 rows mean that "no row" alone wouldn't? Last, answer one more question in writing: which hunt would you run next on all three hosts, and for which period?

If it differs: if the hash differs, delete `velociraptor` and download it again; don't run a binary whose hash doesn't match. `podman: command not found` means Podman isn't installed: see the setup page "Podman". If `bash vrlab.sh start` never prints its `server:` line, press Ctrl+C and run `podman logs vr-server | tail`; `address already in use` means another program has port 8000 or 8889, and `ss -ltnp | grep -E ':(8000|8889) '` names it. If `status` lists fewer than three hosts, wait 30 seconds and run `bash vrlab.sh status` again. If a host shows `RUNNING`, or the results have fewer rows than shown, the endpoints haven't answered yet: wait and run only the last two commands again. If you run the whole block a second time, it starts a second hunt with the same description; the last two commands read the first one, which already holds the answer.

**Part 8: Ask the same two questions in KQL and SPL.**

Purpose: do the first two pivots of this lesson the way a SOC does them, as searches in a SIEM, in the two languages you met in [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) and [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1): Kusto Query Language (KQL) and Splunk's Search Processing Language (SPL). Question 1 pivots from the lookalike domain to the internal addresses that visited it. Question 2 pivots from the outside address to everything done from it, on one UTC clock, which means converting the portal's Arizona times as you search.

Do: this part reuses the Kusto emulator and Splunk Free containers and the `kql.sh` and `spl.sh` helpers from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4), [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4), Try it Part 9. If you haven't done that part, do its steps 1 and 2 first (the PC & lab setup pages "Kusto emulator" and "Splunk Free" give the downloads and licenses). Then:

1. Copy the logs where both engines can read them, and start the engines. `podman start` prints the name of each container it starts; one that's already running is left alone, and the command prints nothing for it.

**Linux**

```bash
# Copy the scoping logs where both engines can read them
mkdir -p ~/siemlab/data/m16 && cp ~/m16lab/scoping/proxy.csv ~/m16lab/scoping/signins.csv ~/m16lab/scoping/portal.log ~/siemlab/data/m16/
# Start both engines again (nothing changes for one that's already running)
podman start kusto splunk
```

2. Load the logs into the emulator. Each CSV file goes into a table with a type for every column; `ignoreFirstRecord=true` skips its header line. The portal log has no columns at all, so it goes into a table with one text column, `line`, and the query splits it later. `ifnotexists` and `.create-merge` mean the commands don't fail if the database or tables are already there, but run the block once: loading a file twice loads its rows twice.

**Linux**

```bash
# Wait until the emulator answers
until curl -s -o /dev/null http://127.0.0.1:8080/v1/rest/mgmt; do sleep 5; done
# Make an in-memory database for this lesson
echo '.create database M16 volatile ifnotexists' | ~/siemlab/kql.sh NetDefaultDB
# Make the three tables; time and bytes are KQL keywords, so those names go in ['...']; the portal log gets one text column per line, to be split up by the query
echo ".create-merge tables Proxy (['time']: datetime, src_ip: string, dest_host: string, method: string, ['bytes']: long), Signins (['time']: datetime, user: string, src_ip: string, result: string, app: string), PortalLog (line: string)" | ~/siemlab/kql.sh M16
# Load the two CSV files, skipping their header lines
echo '.ingest into table Proxy (@"/kustodata/lab/m16/proxy.csv") with (format="csv", ignoreFirstRecord=true)' | ~/siemlab/kql.sh M16
# Load signins.csv the same way
echo '.ingest into table Signins (@"/kustodata/lab/m16/signins.csv") with (format="csv", ignoreFirstRecord=true)' | ~/siemlab/kql.sh M16
# Load the portal log one line per row
echo '.ingest into table PortalLog (@"/kustodata/lab/m16/portal.log") with (format="txt")' | ~/siemlab/kql.sh M16
```

3. Index the same files in Splunk, once for the same reason. The `csv` source type reads each file's header line as field names. The portal log gets a source type name of your own, `portal_log`; Splunk still finds its timestamp, offset included, and splits its `key=value` pairs into fields by itself.

**Linux**

```bash
# Wait until Splunk Web answers and the image's first-start setup has finished
until curl -s -o /dev/null http://127.0.0.1:8000 && podman logs splunk 2>&1 | grep -q 'Ansible playbook complete'; do sleep 10; done
# Index the two CSV files; the csv source type reads the header line as field names
podman exec -u splunk splunk /opt/splunk/bin/splunk add oneshot /lab/m16/proxy.csv -index main -sourcetype csv
# Index signins.csv the same way
podman exec -u splunk splunk /opt/splunk/bin/splunk add oneshot /lab/m16/signins.csv -index main -sourcetype csv
# Index the portal log as plain lines
podman exec -u splunk splunk /opt/splunk/bin/splunk add oneshot /lab/m16/portal.log -index main -sourcetype portal_log
```

4. Question 1: which internal addresses visited the lookalike domain, and when? `endswith` in KQL and the wildcard `*` in SPL both match the domain and any host name under it.

**Linux**

```bash
# Question 1 in KQL: every visit to the lookalike domain, oldest first
~/siemlab/kql.sh M16 <<'EOF'
Proxy
| where dest_host endswith "account-verify.example"
| project ['time'], src_ip, method, dest_host
| sort by ['time'] asc
EOF
# Question 1 in SPL: the same visits
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/m16/proxy.csv" dest_host="*account-verify.example"
| sort _time
| table time, src_ip, method, dest_host
EOF
```

5. Question 2: what was done from the outside address 203.0.113.77, in UTC? The answer is in two sources with two time formats. In KQL, `parse` splits each portal line into named columns by the text between them, `todatetime` reads the local time with its `-07:00` offset and stores it as UTC, and `union` stacks the two results into one table. In SPL, one search can read both sources; Splunk already read each event's own timestamp, offset included, into `_time` when it indexed it, and `_time` is stored as UNIX time (seconds since 1970 in UTC), so it has no time zone to get wrong; `rex` pulls the rest of the portal line into a field called `detail`, and `strftime` turns `_time` back into text; in this container it comes out in UTC, as the course's run showed.

**Linux**

```bash
# Question 2 in KQL: sign-ins and portal actions from the outside address, on one UTC clock
~/siemlab/kql.sh M16 <<'EOF'
let outside = "203.0.113.77";
let s = Signins | where src_ip == outside | project utc = ['time'], user, what = strcat("signed in to ", app);
let p = PortalLog
  | parse line with local_time:string " user=" user:string " ip=" ip:string " action=" action:string " " detail:string
  | where ip == outside
  | project utc = todatetime(local_time), user, what = strcat(action, " ", detail);
union s, p
| sort by utc asc
EOF
# Question 2 in SPL: both sources in one search, sorted on the UTC time Splunk stored
~/siemlab/spl.sh <<'EOF'
index=main (source="/lab/m16/signins.csv" src_ip="203.0.113.77") OR (source="/lab/m16/portal.log" ip="203.0.113.77")
| rex field=_raw "action=\S+ (?<detail>.*)"
| eval what = if(source="/lab/m16/portal.log", action . " " . detail, "signed in to " . app)
| eval utc = strftime(_time, "%Y-%m-%dT%H:%M:%SZ")
| sort _time
| table utc, user, what
EOF
```

6. Compare both answers with the worked example's timeline, then answer: what can neither search tell you about Question 1's address, and which file would you add to the search to fix that? Stop both containers when you're done: `podman stop -t 30 kusto splunk`.

Expected: step 2 prints the new database, the three tables and one row for each file loaded. In step 4 both languages list the same four visits from `10.20.30.41`: a GET and a POST at 08:43 to 08:44 and again at 11:20. In step 5 both list five lines, all on November 3: Maya's sign-in, search and export from 09:12:05 to 09:19:02 and Theo's sign-in and export at 11:41:30 and 11:44:10, all in UTC and matching the worked example's timeline.

If it differs: `General_BadRequest` from the emulator means a typing error in the command or query; it doesn't say where, so compare it with the block character by character (an unquoted `time` or `bytes` is the usual one). `BadRequest_TableNotExist` means step 2's table command failed: rerun step 2. If the emulator was restarted since you loaded the data, its `volatile` database is gone: rerun step 2. If the KQL portal times are 7 hours early (02:13 instead of 09:13), the `todatetime` was left out. If every row appears twice, a load step ran twice: for the emulator, run `echo '.drop database M16' | ~/siemlab/kql.sh NetDefaultDB` and then step 2 once; for Splunk, which indexes a file again every time you add it, put `| dedup _raw` after the first line of each search. If step 3 prints `Authentication needed, run "splunk login"`, Splunk's first-start setup hadn't finished: wait a minute and run step 3 again. If `podman start` says there's no such container, you removed it: do Try it Part 9 of [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) steps 1 and 2 again.

**Part 9: Write it from blank: where an address or account was, and when.**

Purpose: write the small program an analyst needs in every scoping: one name in, one UTC timeline out, with the machine that held each address at that moment. Mission 16 asks you to do this step by hand on five logs of another day; this program is the first step to it.

Do: start from an empty file and type the code yourself. You may look at `scope.py` in this lesson and at Python's own help; don't paste from it, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Compare with "Check your answers" only when you're done. Allow 30 to 45 minutes. Python's standard library is enough.

Write `activity.py`, run as `python3 activity.py FOLDER NAME`. NAME is an address or an account. FOLDER holds four files, made up for this part:

| File | Columns | Clock |
| --- | --- | --- |
| `dhcp.csv` | `id,time,event,ip,host` | UTC |
| `proxy.csv` | `id,time,src_ip,dest` | UTC |
| `signins.csv` | `id,time,user,src_ip,result` | UTC |
| `portal.csv` | `id,time,user,src_ip,action` | local time, each record with its own offset |

What it does:

- It prints one line for each proxy, sign-in and portal record whose address or account is exactly NAME, and nothing else on standard output. The oldest comes first; two records of the same second are ordered by their ID.
- Each line has six values with one space between them: the time in UTC, the ID, the address, the host, the account, and the last column of the record. A proxy record has no account, so it gets `-`. Example: `2026-11-12T08:43:51Z X-01 10.20.30.61 ws31 - docs.example`.
- The host comes from `dhcp.csv`, where `assign` gives an address to a host and `release` takes it back. The newest record for the address at or before the event's moment decides. Write `unknown` for an address of Northstar's own network, `10.20.`, that no host held at that moment as far as the file shows. Write `outside` for every other address.
- The records of a file aren't always in time order.
- It exits with 0 if it printed at least one line and with 1 if there was none. If it didn't get exactly two arguments, or can't read one of the four files, it prints a message to standard error, prints nothing else and exits with 2.

This block writes a small day to practice on. Work out two or three lines by hand before you write code:

**Linux**

```bash
# Make a folder for this part with a folder for the day's logs, and move into it (-p: no error if it exists)
mkdir -p ~/m16own/day && cd ~/m16own
# Write dhcp.csv: who got and gave back which address (made-up records)
cat > day/dhcp.csv <<'EOF'
id,time,event,ip,host
D-01,2026-11-12T07:58:02Z,assign,10.20.30.61,ws31
D-02,2026-11-12T08:01:30Z,assign,10.20.30.6,ws30
D-04,2026-11-12T10:52:10Z,assign,10.20.30.61,ws32
D-03,2026-11-12T10:30:00Z,release,10.20.30.61,ws31
EOF
# Write proxy.csv: web visits by address
cat > day/proxy.csv <<'EOF'
id,time,src_ip,dest
X-01,2026-11-12T08:43:51Z,10.20.30.61,docs.example
X-02,2026-11-12T09:00:12Z,10.20.30.6,news.example
X-03,2026-11-12T10:41:07Z,10.20.30.61,files.example
X-04,2026-11-12T11:20:33Z,10.20.30.61,docs.example
EOF
# Write signins.csv: sign-ins at the identity provider
cat > day/signins.csv <<'EOF'
id,time,user,src_ip,result
A-01,2026-11-12T07:50:00Z,rkhan,10.20.30.61,failure
A-02,2026-11-12T08:02:10Z,rkhan,10.20.30.61,success
A-03,2026-11-12T09:12:05Z,rkhan,192.0.2.44,success
A-04,2026-11-12T11:05:00Z,tgray,10.20.30.61,success
EOF
# Write portal.csv: the portal's log, in local time with an offset
cat > day/portal.csv <<'EOF'
id,time,user,src_ip,action
P-01,2026-11-12T01:09:40-07:00,rkhan,10.20.30.61,view
P-02,2026-11-12T02:19:02-07:00,rkhan,192.0.2.44,export
P-03,2026-11-12T04:05:00-07:00,tgray,10.20.30.61,view
EOF
# Write check-activity.py: runs your program on the day above and on further days it makes itself
cat > check-activity.py <<'PY'
"""Test activity.py (Lesson 16.2, Part 9). It changes nothing outside a temporary folder."""
import csv, os, random, shutil, subprocess, sys, tempfile
from datetime import datetime, timedelta, timezone

PROGRAM = os.path.abspath('activity.py')
COLUMNS = ('time', 'ID', 'address', 'host', 'account', 'last value')
FILES = {'dhcp.csv': 'id,time,event,ip,host', 'proxy.csv': 'id,time,src_ip,dest',
         'signins.csv': 'id,time,user,src_ip,result', 'portal.csv': 'id,time,user,src_ip,action'}
# What the day on the page must give
DAY = {'rkhan': '''2026-11-12T07:50:00Z A-01 10.20.30.61 unknown rkhan failure
2026-11-12T08:02:10Z A-02 10.20.30.61 ws31 rkhan success
2026-11-12T08:09:40Z P-01 10.20.30.61 ws31 rkhan view
2026-11-12T09:12:05Z A-03 192.0.2.44 outside rkhan success
2026-11-12T09:19:02Z P-02 192.0.2.44 outside rkhan export''',
       '10.20.30.61': '''2026-11-12T07:50:00Z A-01 10.20.30.61 unknown rkhan failure
2026-11-12T08:02:10Z A-02 10.20.30.61 ws31 rkhan success
2026-11-12T08:09:40Z P-01 10.20.30.61 ws31 rkhan view
2026-11-12T08:43:51Z X-01 10.20.30.61 ws31 - docs.example
2026-11-12T10:41:07Z X-03 10.20.30.61 unknown - files.example
2026-11-12T11:05:00Z A-04 10.20.30.61 ws32 tgray success
2026-11-12T11:05:00Z P-03 10.20.30.61 ws32 tgray view
2026-11-12T11:20:33Z X-04 10.20.30.61 ws32 - docs.example'''}

def compare(got, want):
    """What kind of thing is wrong in the first wrong line, or None."""
    got, want = got.splitlines(), want.splitlines()
    for n, (g, w) in enumerate(zip(got, want), 1):
        if g != w:
            a, b = g.split(' '), w.split(' ')
            if len(a) != len(b):
                return 'line %d does not have six values with one space between them' % n
            if sorted(got) == sorted(want):
                return 'the lines are right, but their order is not (see line %d)' % n
            return 'line %d: the %s is not right' % (n, COLUMNS[[x == y for x, y in zip(a, b)].index(False)])
    if len(got) != len(want):
        return '%d lines, and there must be %d' % (len(got), len(want))

def problem(args, status, want):
    """Run the program and say what is wrong, or None."""
    try:
        r = subprocess.run([sys.executable, PROGRAM] + args, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  activity.py was still running after 5 seconds: look for a loop that never ends')
    out, err = r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')
    if 'Traceback' in err or 'SyntaxError' in err or 'IndentationError' in err:
        return 'Python stopped with: ' + err.strip().splitlines()[-1][:150]
    wrong = compare(out, want)
    if wrong:
        return wrong
    if r.returncode != status:
        return 'exit status %d, and it must be %d' % (r.returncode, status)
    if status == 2 and not err.strip():
        return 'no message on standard error'

def further_day(rnd, folder):
    """Write one more day. Returns what two names, an address and an account, must give."""
    start = datetime(2026, 11, rnd.randint(13, 28), 6, tzinfo=timezone.utc)
    z = lambda t: t.strftime('%Y-%m-%dT%H:%M:%SZ')
    rows, number, truth = {name: [] for name in FILES}, {}, []
    def new_id(letter):
        number[letter] = number.get(letter, 0) + 1
        return '%s-%02d' % (letter, number[letter])
    def event(t, ip, host):
        user, kind = rnd.choice(['rkhan', 'rkhan2', 'tgray']), rnd.choice('XAP')
        last = {'X': rnd.choice(['docs.example', 'mail.example']), 'A': rnd.choice(['success', 'failure']), 'P': rnd.choice(['view', 'export'])}[kind]
        n = new_id(kind)
        if kind == 'X':
            rows['proxy.csv'].append([n, z(t), ip, last])
            user = '-'
        elif kind == 'A':
            rows['signins.csv'].append([n, z(t), user, ip, last])
        else:
            offset = timezone(timedelta(minutes=rnd.choice([-420, -420, 120, 330])))
            rows['portal.csv'].append([n, t.astimezone(offset).isoformat(), user, ip, last])
        truth.append([z(t), n, ip, host, user, last])
    net = rnd.randint(1, 9)
    for ip in ('10.20.30.%d' % net, '10.20.30.%d1' % net):
        # The address goes from nobody to a host, sometimes back to nobody, and to the next host
        t, host = start + timedelta(seconds=rnd.randint(600, 3000)), 'unknown'
        event(t - timedelta(seconds=rnd.randint(1, 500)), ip, host)
        for _ in range(5):
            if host != 'unknown' and rnd.random() < 0.5:
                rows['dhcp.csv'].append([new_id('D'), z(t), 'release', ip, host])
                host = 'unknown'
            else:
                host = rnd.choice([h for h in ('ws11', 'ws12', 'ws13') if h != host])
                rows['dhcp.csv'].append([new_id('D'), z(t), 'assign', ip, host])
            length = rnd.randint(1200, 9000)
            for s in [0] + [rnd.randint(1, length - 1) for _ in range(3)]:
                event(t + timedelta(seconds=s), ip, host)
            t += timedelta(seconds=length)
    for ip in ('192.0.2.%d' % net, '10.200.30.%d1' % net):
        # Four records of the same second, so that the order by ID shows
        for s in (900, 900, 900, 900, rnd.randint(0, 50000)):
            event(start + timedelta(seconds=s), ip, 'outside')
    for name, head in FILES.items():
        rnd.shuffle(rows[name])
        with open(os.path.join(folder, name), 'w', newline='') as f:
            csv.writer(f).writerows([head.split(',')] + rows[name])
    truth.sort()
    return {name: '\n'.join(' '.join(x) for x in truth if name in (x[2], x[4])) for name in ('10.20.30.%d' % net, '10.20.30.%d1' % net, '192.0.2.%d' % net, '10.200.30.%d1' % net, 'rkhan')}

def main():
    if not os.path.isfile(PROGRAM):
        sys.exit('FAIL  there is no activity.py in this folder yet')
    if not os.path.getsize(PROGRAM):
        sys.exit('FAIL  activity.py is empty')
    if not all(os.path.isfile(os.path.join('day', name)) for name in FILES):
        sys.exit('FAIL  the folder day is not complete: run the block that writes it again')
    tmp = tempfile.mkdtemp()
    try:
        missing = None
        for name in FILES:
            part = os.path.join(tmp, 'without ' + name)
            shutil.copytree('day', part)
            os.remove(os.path.join(part, name))
            missing = missing or problem([part, 'rkhan'], 2, '')
        results = [('not exactly two arguments: status 2', problem([], 2, '') or problem(['day', 'rkhan', 'tgray'], 2, '')),
                   ('a folder with one file missing: status 2', missing),
                   ('an account on the day', problem(['day', 'rkhan'], 0, DAY['rkhan'])),
                   ('an address on the day', problem(['day', '10.20.30.61'], 0, DAY['10.20.30.61'])),
                   ('a name that is in no log: no line, status 1', problem(['day', '10.20.30.'], 1, ''))]
        rnd, wrong = random.Random(1602), {}
        for n in range(1, 9):
            folder = os.path.join(tmp, 'further %d' % n)
            os.mkdir(folder)
            for name, want in further_day(rnd, folder).items():
                kind = 'an account' if name == 'rkhan' else 'an address of our network' if name.startswith('10.20.') else 'an address outside it'
                wrong.setdefault(kind, None)
                wrong[kind] = wrong[kind] or problem([folder, name], 0 if want else 1, want)
        results += [('8 further days, %s' % kind, w) for kind, w in wrong.items()]
    finally:
        shutil.rmtree(tmp)
    for name, w in results:
        print('FAIL  %s: %s' % (name, w) if w else 'PASS  %s' % name)
    good = sum(not w for _, w in results)
    print('%d of %d passed' % (good, len(results)))
    sys.exit(0 if good == len(results) else 1)

main()
PY
```

Run the checker once before you have written a line, then write `activity.py` and run it until everything passes:

**Linux**

```bash
# Go to this part's folder
cd ~/m16own
# Test your program
python3 check-activity.py
```

Expected: the first run prints `FAIL  there is no activity.py in this folder yet`. When your program is right, the last line is `8 of 8 passed`. Note which line held out longest, because that is what to practice.

If it differs: each `FAIL` names the first value that's wrong, and your own run on the folder `day` shows you the line. A wrong time in a portal record means the offset in the record wasn't used, or was used the wrong way around. A wrong order although the lines are right often means that you sorted before you converted, or only within one file. A wrong host has four usual causes: the `release` records are ignored, the newest lease is taken from the order of the lines instead of from their times, a host is looked up at the wrong moment, or the network is tested without its last dot, so that an address in `10.200.` counts as one in `10.20.`. Too many lines means NAME is found inside a longer address or account. If the script stops with a traceback for a missing file, catch `OSError`.

## Summary

- An incident's scope is discovered, not known: pivot from confirmed indicators across all sources until a round finds nothing new, and check it on the endpoints, where a hunt also tests machines no log mentioned.
- Pivoting pulls in innocent context too; add hosts and accounts to scope only on evidence of attacker activity.
- An internal IP identifies a machine only at a point in time. Map it with the DHCP lease in force then.
- Normalize every source to UTC before building the incident timeline, and record any corrections.
- Dwell time runs from the earliest attacker activity you've found to detection, and is only as early as your evidence. A log says nothing about the time after your copy of it ends: write that down as unknown, and collect the log again.
- State confidence for each claim, and say which sources you haven't searched.
- The same pivots run as SIEM searches: KQL and SPL find the lookalike visits and convert the portal's local times to UTC, but neither knows which machine held an address until the DHCP leases are searched too.

### Key terms

- **Pivoting:** Using a fact found in one piece of evidence, such as an IP address, user, host or domain, as a search term to find related evidence elsewhere, repeating until nothing new appears.
- **Incident timeline:** A chronological record, normalized to one time zone, of the events that make up an incident, each with its source and confidence.
- **Dwell time:** How long an attacker was present in an environment before being detected.

## Check your answers

1. **Because the address belonged to two machines at different times.** The DHCP leases showed `10.20.30.41` assigned to ws21 until 10:31 and to ws09 afterward, so the 08:43 and 11:20 proxy lines came from different machines. Scoping "the host at 10.20.30.41" would have found only one of them.
2. **The portal writes Arizona time (`-07:00`), so 02:19 local is 09:19 UTC,** 35 minutes after the 08:44 click. Without the conversion the exports would sort seven hours earlier than they happened, apparently before the phishing, and the story would make no sense, or worse, would suggest the account was compromised before the phish.
3. **Because these are only the sources searched.** The phishing email, its delivery time and other recipients aren't in this data, and earlier activity could exist in sources not yet collected. Next, search the mail logs for the lookalike link or sender ([Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5)) and check other users' sign-ins from `203.0.113.77`.

**Try it answers.**

1. The real run printed four rounds: round 1 found Maya and Theo, round 2 the internal addresses and both workstations, round 3 the lookalike domain, and round 4 nothing new, with the same 12 events. **Pivoting from any confirmed indicator reaches the same scope here**, in a different order.
2. The real run printed round 1 adding `mpatel, portal.lab.test.account-verify.example, ws09, ws21`, then round 2 adding `10.20.30.43, 203.0.113.77, tgray`. **`10.20.30.43` is scope creep:** it came in only because ws09 was in scope and ws09 used that address earlier in the day, for Theo's 08:05 sign-in and the 08:47 intranet visit. Nothing shows attacker activity on it. It's context, not part of the incident, until evidence says otherwise.
3. **At 10:45:00 the address was ws09's:** the latest lease record at or before that time is ws09's, at 10:31:15, so scope.py would print `(ws09)`. **At 07:50:00 these records can't say:** the first lease record for the address is at 07:58:02, so scope.py would print `(outside)`, which is wrong, because `10.20.30.41` is a private address ([IP addressing and subnets](../04_How_data_moves/04-02_ip-addressing.md) (Lesson 4.2)) on Northstar's own network. No lease record means "unknown", not "outside": get the DHCP server's earlier logs.
4. The real run needed five rounds instead of four: round 4 added `bcole`, and the timeline gained a 13th line, `11-04 12:31:02  signin  bcole signed in to portal from 203.0.113.77 (outside)`. **A third account is in scope, and nothing here shows how its password was taken.** No proxy line ties `bcole` to the lookalike page, so the phishing explanation that fits Maya and Theo is unproven for this account, and the sign-in came after the 12:10 detection, so the attacker was still active.
5. **About 1 day 3 hours 26 minutes from the first visit and about 1 day 2 hours 58 minutes from the first sign-in** (the real run printed `1 day, 3:26:09` and `1 day, 2:57:55`). Either start is defensible if you say which you used: the visit is when the compromise began, the sign-in is when the attacker first used the access. The `bcole` sign-in doesn't change dwell time, which ends at detection; it shows the attacker still had access after detection, which matters for containment (*Containment decisions*).
6. A good timeline: "November 3, 08:43 to 08:44 UTC: ws21 opened a lookalike portal and posted a form (observation: proxy and DHCP); Maya was the user (inference: Maya signed in from ws21 at 08:02). 09:12 to 09:19 `mpatel`'s account signed in from 203.0.113.77 (observation: sign-in log) and exported 48,211 rows of arctic-seq (observation: portal log); the password was very likely captured by the lookalike (inference). 11:20 to 11:44 the same pattern via ws09 and Theo, exporting 9,930 rows of lims-samples (observation; Theo as the user at ws09 is inference). November 4, 12:31: the `bcole` account signed in from the same address (observation: sign-in log). Unknown: whether an export followed, because our copy of the portal log has no line after 11:44:10 UTC on November 3 and nobody recorded when it was collected; the proxy copy ends at 11:20:58 and the lease records at 10:31:20 the same day; also unknown are how the link was delivered, other recipients, how the `bcole` password was obtained, whether `dana`'s account was misused before the sign-in at 08:32:40 on November 4, and where the data went."

    A good message: "I need a decision now: suspend all portal exports at once and keep preparing one joint cut-off of everything the attacker holds, or cut off all three accounts at once (disable, then end sessions) and accept that the attacker is warned. I recommend suspending exports: the last two sign-ins from this address led to exports within 7 and 3 minutes, and cutting off `bcole` alone would leave two open accounts. Scope as of 12:31 UTC on November 4: three accounts (`mpatel`, `tgray`, `bcole`), two workstations (ws21, ws09) and one outside address, 203.0.113.77; two datasets exported on November 3. The `bcole` sign-in came after our 12:10 detection, so the attacker still has access. We don't yet know how the `bcole` password was taken or whether that account exported anything. Next: collect the portal log again, for everything after 11:44 on November 3, and search the mail logs for the lookalike link to find every recipient."

    The decision comes first because it's the only part that can't wait. *Containment decisions* takes it up, with its cost and its limit.
7. The real run printed `3d467bf0...0f9c` for the binary, the hash Velociraptor's downloads page lists for the static Linux build of 0.77.4, then all three endpoints `FINISHED`: ws09 and ws21 with 1 row, ws14 with 0.

    **The lab placed these files, so this run shows that the hunt works; it is not independent proof of the scope.** The two hosts, the times 08:44:19 and 11:20:58 and the shared SHA-256, `449a0916...33c7`, all match because the block wrote one line into both files and set their times from the proxy log. In a real case, a page that someone visits and fills in normally shows in the browser's history. A saved copy would be a lucky find, and its time would be the time of saving, which need not be the second of the POST.

    **ws14 is a tested negative, not a gap:** it received the hunt, ran it and finished with 0 rows, so no file in its users' Downloads folders contains the domain. A host missing from `hunt_flows()` would mean it never answered, which says nothing.

    Even so, the claim stays narrow: Downloads folders only, on the day you hunted; a page opened in the browser and never saved, or deleted afterward, leaves nothing here. That's the limit to write beside ws14, the way *Hypothesis-driven hunting* writes coverage beside every negative result.

    **The next hunt, on all three hosts:** the programs, network connections and startup entries present now, and the endpoint logs of program starts from the start of November 3 until now, and from earlier days if the logs reach back that far. The way in is not known yet. The lookalike page is the earliest thing these logs show, and something else may have run on a host before it, or since.
8. The real run printed the same four visits in both languages: GET at 08:43:51, POST at 08:44:19, GET at 11:20:33 and POST at 11:20:58, all from `10.20.30.41` to `portal.lab.test.account-verify.example`. For Question 2 both printed the same five lines: 09:12:05 Maya signed in to portal, 09:13:40 `search query="sequencing 2026"`, 09:19:02 `export dataset=arctic-seq rows=48211`, 11:41:30 Theo signed in to portal and 11:44:10 `export dataset=lims-samples rows=9930`, all UTC, the same times as the worked example's timeline. **Neither search can say which machine `10.20.30.41` was:** the proxy log records addresses, not hosts, and the DHCP leases show the address was ws21's until 10:31:15 and ws09's after it, so the four visits came from two machines. Add `dhcp.csv` to the search, and match each visit to the lease in force at its time, the way Part 3 did with scope.py, before you name hosts in the scope.

9. This program passes all eight lines. **Every time becomes a UTC `datetime` the moment it's read, so sorting and the lease lookup compare real moments.**

**Linux**

```python
"""activity.py FOLDER NAME: what an address or account did, in UTC, with the host that held each address."""
import csv, os, sys
from datetime import datetime, timezone

def utc(text):
    return datetime.fromisoformat(text).astimezone(timezone.utc)

def read(folder, name):
    with open(os.path.join(folder, name), newline='') as f:
        return list(csv.DictReader(f))

def host_at(leases, ip, moment):
    if not ip.startswith('10.20.'):
        return 'outside'
    before = [r for r in leases if r['ip'] == ip and utc(r['time']) <= moment]
    if not before:
        return 'unknown'
    newest = max(before, key=lambda r: utc(r['time']))
    return newest['host'] if newest['event'] == 'assign' else 'unknown'

if len(sys.argv) != 3:
    print('usage: activity.py FOLDER NAME', file=sys.stderr)
    sys.exit(2)
folder, name = sys.argv[1:]
try:
    leases = read(folder, 'dhcp.csv')
    sources = [(read(folder, 'proxy.csv'), 'dest'), (read(folder, 'signins.csv'), 'result'), (read(folder, 'portal.csv'), 'action')]
except OSError as err:
    print('cannot read %s: %s' % (err.filename, err.strerror), file=sys.stderr)
    sys.exit(2)

events = []
for rows, last in sources:
    for r in rows:
        user = r.get('user', '-')
        if name in (r['src_ip'], user):
            t = utc(r['time'])
            events.append((t, r['id'], r['src_ip'], host_at(leases, r['src_ip'], t), user, r[last]))
for t, *rest in sorted(events):
    print(t.strftime('%Y-%m-%dT%H:%M:%SZ'), *rest)
sys.exit(0 if events else 1)
```

`host_at` keeps the records for that one address up to the event's moment and takes the newest by its time, not by its place in the file. If the newest record is a `release`, nobody held the address, and `unknown` is the honest answer: between 10:30:00 and 10:52:10 the file can't name a machine for 10.20.30.61, although it names one before and one after. Another good solution sorts the leases once and walks through them together with the sorted events, which is faster on a large log. The common wrong one ignores `release`: it then blames the last holder for everything that happens until the next lease, and a report names a machine that had already left. In the lesson's `dhcp.csv`, which has no releases, that mistake wouldn't show.

## Sources and further reading

Sources and facts checked as of November 13, 2026; additions checked November 14, 2026, December 13, 2026, and December 18, 2026.

- Google Cloud (Mandiant), [M-Trends 2026: Data, insights and strategies from the frontlines](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026/) (March 23, 2026): global median dwell time "rose to 14 days from 11 days"; cyber espionage and North Korean IT worker incidents, median 122 days.
- NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): maps incident response to CSF 2.0, with Govern, Identify and Protect as preparation and Detect, Respond and Recover as the response; RS.AN-08, "An incident's magnitude is estimated and validated", and RS.AN-03, determining the sequence of events; RS.AN-06, actions recorded with "the records' integrity and provenance" preserved, and RS.AN-07, incident data and metadata collected with "their integrity and provenance" preserved, with the note that formal chain-of-custody procedures "might not be performed for every incident" although collected incident data "is still considered evidence" (checked against the PDF, November 14, 2026).
- IETF, [RFC 2131: Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131) (March 1997): clients release leases, servers mark released addresses as not allocated, and expired leases can be reused.
- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (BCP 55, February 2002, checked November 14, 2026): "Note the difference between the system clock and UTC", indicate for each timestamp "whether UTC or local time is used", keep detailed notes with dates and times, "Record the extent of the system's clock drift", consider generating checksums of collected evidence, and the chain of custody (where, when and by whom evidence was collected and handled).
- Velociraptor, [Quickstart Guide](https://docs.velociraptor.app/docs/deployment/quickstart/), [Downloads](https://docs.velociraptor.app/downloads/) and [The Velociraptor API](https://docs.velociraptor.app/docs/server_automation/server_api/) (read from the documentation's source, github.com/Velocidex/velociraptor-docs, December 13, 2026): one binary for server and client, self-signed mode for non-production use with ports 8000 for clients and 8889 for the GUI, release 0.77.4 and the hash of its static Linux build, AGPL license, and that the `api` role is needed for API queries and that `administrator` doesn't include it. The VQL `hunt()`, `hunt_flows()` and `hunt_results()` reference pages and the `Linux.Search.FileFinder` artifact (shown with `velociraptor artifacts show`) were read the same day. Part 7 was run on the course's test PC on December 13, 2026 (WSL2 Ubuntu 24.04.5, Podman 4.9.3, Velociraptor 0.77.4); the web console steps were checked with the same version in the course's test environment.
- timeanddate.com, [No DST in most of Arizona](https://www.timeanddate.com/time/us/arizona-no-dst.html): Arizona outside the Navajo Nation keeps Mountain Standard Time, UTC-7, all year.
- Microsoft Learn, [parse operator](https://learn.microsoft.com/en-us/kusto/query/parse-operator) and [Data ingestion properties](https://learn.microsoft.com/en-us/kusto/ingestion-properties) (read December 18, 2026): `parse` splits a string into calculated columns by the constant text between them, with string the default column type; `ignoreFirstRecord=true` skips the first record of every file, for CSV files whose first line holds the column names. Part 8 was run on December 18, 2026 in the course's test environment (Ubuntu 24.04, rootless Podman 4.9.3, Kusto emulator `kustainer-linux:latest`, Splunk 10.6.2.5 under the Free license); the outputs in Check your answers are from that run, including that both engines stored the portal's `-07:00` times as UTC.
- Splunk, [Date and Time functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/evaluation-functions/date-and-time-functions) (read December 18, 2026): `_time` is stored in UNIX time, and `strftime` renders a UNIX time as a string in the format given. The Kusto emulator's and Splunk Free's licenses and limits are on the PC & lab setup pages "Kusto emulator" and "Splunk Free".

---

Previous: [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1)

[Module 16 overview](00_Module_overview.md)

Next: [Containment decisions](16-03_containment.md) (Lesson 16.3)
