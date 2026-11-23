# Lesson 16.2: Scoping and building a timeline

Module 16: Incident response · about 75 minutes · status: published · facts checked 2026-11-05

## Why this matters

Mandiant's M-Trends 2026 report, published in March 2026 from its 2025 incident investigations, puts the global median dwell time at 14 days, up from 11 the year before. For cyber espionage cases, and for intrusions by North Korean IT workers hired under false identities, the median was 122 days. An alert is usually not the start of an incident. It's the moment someone noticed, often days or months into it.

So the first real question in any incident isn't "what does this alert mean?" It's "how far does this go?" Which accounts, which machines, which data, since when? Contain too narrowly and the attacker keeps a foothold you didn't know about; Lesson 16.3 shows what that costs. Claim too broadly, or too confidently, and you shut down the wrong systems and tell leadership things the evidence doesn't support. This lesson teaches the disciplined middle: pivot from what you know to what it connects to, put everything on one clock, and say how sure you are.

## Before you start

This lesson builds on these:

- Scope, observation, inference and confidence, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- DHCP leases, and clocks as evidence, from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2).
- Event time and normalization, from [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2).
- Event correlation and correlation keys, from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1).
- Events, incidents and severity, from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3; nothing in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.

## What you'll be able to do

- Expand an incident's scope by pivoting from known indicators across log sources.
- Map an internal IP address to the right machine at the right time using DHCP leases.
- Build a single UTC timeline from sources that record time differently.
- Calculate dwell time, and state what the timeline does and doesn't show.

## Scope and timeline

### The problem

The alert that started Northstar's incident was a proxy log line: a workstation at `10.20.30.41` posted a form to a lookalike of Northstar's portal. That's one event from one source. The attacker's activity is spread across many: the proxy, the identity provider, the portal's application log, DHCP. Each uses its own fields and its own idea of time. Scoping means joining them into one picture without either missing pieces or inventing connections.

### Pivoting and scope

Lesson 1.5 defined scope as the boundary of an investigation. In an incident the scope is never known at the start; it's discovered. **Pivoting** is using a fact found in one piece of evidence, such as an IP address, user name, host name or domain, as a search term to find related evidence in other sources, repeating until no new related items appear. Each round of pivoting can add hosts, accounts and addresses to the scope:

- Start from what's confirmed: the malicious domain, the first host.
- Search every source for it; collect the new values the matching events contain.
- Search again with those, and stop when a round finds nothing new.

Pivoting needs judgement, because every event also contains innocent values. A user's normal sign-in from their own workstation shares the user name with the attacker's sign-in. Searching for it pulls in the user's workstation, which is fine, and also any other address that user ever used, which may not be. Scope that grows without evidence of attacker activity is scope creep, and it wastes the most limited resource in an incident: people's attention. NIST SP 800-61 Revision 3 lists this work as an outcome of incident analysis, RS.AN-08, "An incident's magnitude is estimated and validated", and warns that doing it superficially can underestimate the incident.

### One clock, the right machine

Two traps make timelines wrong in ways that look right:

- **Time.** Sources record time differently. Lesson 14.2 showed clocks that drift and formats without a time zone. Normalize everything to UTC before sorting, and note any source whose clock you had to correct.
- **Addresses.** An internal IP address identifies a machine only at a moment in time. With DHCP (Lesson 5.2), an address goes back to the server's pool when its lease is released or expires, and the server can then lease it to a different machine. "10.20.30.41 did it" is not evidence about any host until you check which host held that address at that time.

The result is an **incident timeline**: a chronological record, normalized to one time zone, of the events that make up an incident, each with its source and how confident you are in it. It's the backbone of everything else: containment decisions, the communication in Lesson 16.4, and the post-incident review in Lesson 16.6.

From the timeline you can measure **dwell time**: how long an attacker was present in an environment before being detected, usually from the earliest evidence of attacker activity to the time of detection. It's what M-Trends reports, and it tells you how far back the scope has to reach.

### Worked example: pivoting from one domain

The logs below are made up for this lesson: four DHCP lease records, five proxy lines, four portal sign-ins, and three lines from the portal's application log. The portal's server is set to Arizona time and writes local times with a `-07:00` offset, unlike everything else. Arizona, outside the Navajo Nation, doesn't use daylight saving time, so its offset is `-07:00` all year; where daylight saving applies, the offset changes twice a year, which is why you convert with the offset written in each record, not one you assume for the source. A teaching tool joins the sources, maps internal addresses to hosts through the lease in force at each event's time, converts portal times to UTC, and pivots from the starting indicators until nothing new turns up:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/scoping && cd ~/m16lab/scoping
# Write dhcp.csv: which host (by MAC) held each internal IP address from what time (data the tool joins on)
cat > dhcp.csv <<'EOF'
time,ip,mac,host
2026-11-04T07:58:02Z,10.20.30.41,3c:52:82:1a:07:21,ws21
2026-11-04T07:59:40Z,10.20.30.43,3c:52:82:1a:07:09,ws09
2026-11-04T10:31:15Z,10.20.30.41,3c:52:82:1a:07:09,ws09
2026-11-04T10:31:20Z,10.20.30.44,3c:52:82:1a:07:21,ws21
EOF
# Write proxy.csv: web proxy records (time, internal source IP, site visited, method, bytes)
cat > proxy.csv <<'EOF'
time,src_ip,dest_host,method,bytes
2026-11-04T08:43:51Z,10.20.30.41,portal.lab.test.account-verify.example,GET,5120
2026-11-04T08:44:19Z,10.20.30.41,portal.lab.test.account-verify.example,POST,880
2026-11-04T08:47:02Z,10.20.30.43,intranet.lab.test,GET,20480
2026-11-04T11:20:33Z,10.20.30.41,portal.lab.test.account-verify.example,GET,5120
2026-11-04T11:20:58Z,10.20.30.41,portal.lab.test.account-verify.example,POST,912
EOF
# Write signins.csv: portal sign-ins (time, user, source IP, result)
cat > signins.csv <<'EOF'
time,user,src_ip,result,app
2026-11-04T08:02:10Z,mpatel,10.20.30.41,success,portal
2026-11-04T08:05:44Z,tgray,10.20.30.43,success,portal
2026-11-04T09:12:05Z,mpatel,203.0.113.77,success,portal
2026-11-04T11:41:30Z,tgray,203.0.113.77,success,portal
EOF
# Write portal.log: the portal's own activity log, in local time (-07:00)
cat > portal.log <<'EOF'
2026-11-04 02:13:40-07:00 user=mpatel ip=203.0.113.77 action=search query="sequencing 2026"
2026-11-04 02:19:02-07:00 user=mpatel ip=203.0.113.77 action=export dataset=arctic-seq rows=48211
2026-11-04 04:44:10-07:00 user=tgray ip=203.0.113.77 action=export dataset=lims-samples rows=9930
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
11-04 08:02:10  signin  mpatel signed in to portal from 10.20.30.41 (ws21)
11-04 08:05:44  signin  tgray signed in to portal from 10.20.30.43 (ws09)
11-04 08:43:51  proxy   10.20.30.41 (ws21) GET portal.lab.test.account-verify.example
11-04 08:44:19  proxy   10.20.30.41 (ws21) POST portal.lab.test.account-verify.example
11-04 08:47:02  proxy   10.20.30.43 (ws09) GET intranet.lab.test
11-04 09:12:05  signin  mpatel signed in to portal from 203.0.113.77 (outside)
11-04 09:13:40  portal  mpatel search query="sequencing 2026" from 203.0.113.77
11-04 09:19:02  portal  mpatel export dataset=arctic-seq rows=48211 from 203.0.113.77
11-04 11:20:33  proxy   10.20.30.41 (ws09) GET portal.lab.test.account-verify.example
11-04 11:20:58  proxy   10.20.30.41 (ws09) POST portal.lab.test.account-verify.example
11-04 11:41:30  signin  tgray signed in to portal from 203.0.113.77 (outside)
11-04 11:44:10  portal  tgray export dataset=lims-samples rows=9930 from 203.0.113.77
```

The picture puts the same events on one UTC clock, one lane per machine, with bands showing which machine held which address when.

![Northstar's scoped events on one UTC clock in three lanes, ws21, ws09 and the outside address 203.0.113.77, with the address 10.20.30.41 moving from ws21 to ws09 at 10:31, so the 08:43 and 11:20 lookalike visits came from different machines](assets/16-02-one-clock.svg)

Read the rounds first. Round 1 found the lookalike domain in four proxy lines, from `10.20.30.41`, and the DHCP leases say that address belonged to **two different machines**: ws21 at 08:43 and ws09 at 11:20. The address moved at 10:31. An analyst who looked only at the IP would have scoped one machine; there are two. Round 2 brought in the users who signed in from those machines, mpatel (from ws21) and tgray (from ws09, at its morning address `10.20.30.43`, which came in too), and round 3 the outside address both accounts were later used from, `203.0.113.77`. Round 4 found nothing new: the scope is closed for these sources.

Now read the timeline:

- 08:43 to 08:44: ws21, the machine mpatel signed in from at 08:02 (an inference about who was at the keyboard), opened the lookalike and posted a form. That's very likely a password submitted.
- 09:12 to 09:19: mpatel's account signed in from `203.0.113.77` and exported 48,211 rows of the `arctic-seq` dataset. The portal recorded the search and the export as 02:13 and 02:19 local time (the sign-in comes from the identity provider's log, already in UTC); without the conversion they'd appear to happen before the phishing click.
- 11:20: ws09, now holding the same address, the machine tgray signed in from at 08:05, opened the same lookalike and posted a form.
- 11:41 to 11:44: tgray's account signed in from the same outside address and exported 9,930 rows of `lims-samples`.

The timeline also contains things that aren't attack activity: both users' 08:02 and 08:05 sign-ins from their own workstations and ws09's 08:47 visit to the intranet. They came in because they share a user or address. They're useful context (they show where each person normally works from), but they aren't evidence of compromise, and a report shouldn't count them as such.

### How scope.py works

You don't need to write a tool like this, but you should be able to read one, because its rules decide what its output means.

- `utc(s)` turns a time written as text into a Python `datetime` object. `datetime.fromisoformat` reads ISO 8601 text such as `2026-11-04T08:43:51+00:00`, including the offset at the end; `.replace('Z', '+00:00')` first spells a `Z` (UTC) as an offset, which Python versions before 3.11 needed. `.astimezone(timezone.utc)` then expresses the moment in UTC: `02:19:02-07:00` becomes `09:19:02+00:00`, the same instant on one clock.
- `leases` is the lease file as a list of (time, address, host) tuples, sorted oldest first. `host_at(ip, t)` keeps every lease record for that address at or before the event's time and returns the last one, the most recent assignment. `where` returns that host, or the word `outside` when there's no lease record for the address.
- Each event becomes a tuple of four things: its UTC time, its source, a set of the values you can pivot on (addresses, users, host names, domains), and a line of text to print. `events.sort(key=lambda e: e[0])` sorts the events by their first item, the time. In the text templates each `%s` is filled from the values after the `%`, and `%-6s` pads the source name to six characters so the columns line up.
- The loop is the pivoting. `scope` starts as a set of the indicators you typed; `sys.argv[1:]` is the list of command-line arguments after the script's name. `e[2] & scope` is set intersection: the values an event shares with the scope. An event is a hit if it shares at least one. `set().union(...)` gathers every value from every hit, `- {None}` drops the empty host an outside address produces, and `- scope` keeps only what's new. `scope |= found` adds the new values and the loop runs again; `break` ends it when a round finds nothing new.
- After the loop, the timeline prints the last round's hits, oldest first, in three columns: the month, day and UTC time (no year), the source, and the event in words.

Why normalize before sorting? Text sorts character by character, so `2026-11-04 02:19:02-07:00` sorts before `2026-11-04T08:02:10Z` even though it happened later. scope.py compares `datetime` objects, which compare by the real moment, and prints them all in UTC so you can check the order by eye. In a spreadsheet, or with `sort` on text, you have to convert everything to one zone first.

Where the model is simpler than real life:

- **Exact matches only.** The tool compares whole values, so a domain doesn't match its subdomains: `account-verify.example` on its own matches nothing here, and the full host name `portal.lab.test.account-verify.example` does the work. Real search tools let you match a domain and everything under it.
- **Assignments only.** The made-up `dhcp.csv` records only when an address was handed out. Real DHCP server logs also record renewals, releases and expiries, and under RFC 2131 a server doesn't reallocate an address while its lease is still in force: the address is free again only after the client releases it or the lease expires. Read 10:31 as "ws21's lease on `.41` ended and the server then gave the address to ws09", and confirm that with the full lease history.
- **`outside` means only "no lease record in this file".** An internal address seen before its first lease record would print `outside` too. Check whether an address is private (Lesson 4.2) before calling it external.
- **Our own services are skipped.** Values ending in `.lab.test` are dropped as pivots because everyone uses them. That's a shortcut: in a real incident an internal server can be part of the attack, so exclude a value only after checking it, and write down why.

### Worked example: what the timeline does and doesn't show

Suppose Northstar's detection fired at 12:10 on the portal export. The earliest evidence of attacker activity is the visit to the lookalike page at 08:43:51. That makes the **dwell time** about 3 hours 26 minutes (3 h 26 min 9 s), measured from the evidence you have. Some teams start the clock at the attacker's first sign-in, 09:12:05, which gives 2 h 57 min 55 s; either is fine if you say which start you used. Write down how sure you are of each part:

| Claim | Evidence | Confidence |
| --- | --- | --- |
| ws21 and ws09 both posted to the lookalike portal | Proxy lines joined with DHCP leases | High: the proxy recorded each visit and post, and the lease records say which machine held the address each time |
| mpatel's and tgray's passwords were captured | A POST to the lookalike from each user's machine, then a sign-in from the attacker's address | Medium: strong inference, but the proxy log doesn't show what was posted |
| The attacker exported two datasets | Portal application log | High for what the log records; the exports' destination is unknown |
| The attack began at 08:43 | Earliest event in these sources | Low: these are only the sources we searched. The email that delivered the link, and anything before it, isn't in this data |

The last row is the one people skip. Dwell time and the start of an incident are only as early as your earliest evidence. If the phishing email arrived days earlier, or other users received it, the real scope is larger. The honest statement is "the earliest attacker activity we have found is 08:43 UTC", plus a next step: search the mail logs for the message, as in Lesson 14.5.

### Preserve the logs, and write down each clock

Before you analyze collected logs, preserve them, because they're evidence. NIST SP 800-61 Rev. 3 asks that incident data be collected with "their integrity and provenance" preserved (RS.AN-07), and that the actions responders take be recorded the same way (RS.AN-06). NIST notes that formal chain-of-custody handling isn't carried out for every incident, but that collected incident data is still evidence. In practice that means three habits:

- **Work on copies.** Keep the files exactly as collected and analyze copies. Logs also rotate and expire on the systems that hold them, so collect early.
- **Hash them.** A SHA-256 hash (Lesson 9.1) of each file, taken when it's collected, lets anyone check later that it hasn't changed since. Keep the list of hashes apart from the files, for example in the case notes: a list stored beside the files proves little if the same person could rewrite both.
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
c701a72fb48b0748014e3f769efc1c8d4cb473ab350dc9b3502200d4d0d398cf  dhcp.csv
6c5f9bdd076372dd7f8510ef17a6535b4ff361ffff9b6639e5b6a1068d0ad714  proxy.csv
d63b95d4b8d6eec19129fd70229371126ba2fb33fd59b81e60ccb61794e6ba9e  signins.csv
b526eb97e5c9a9529657e1b85be564f8647f526aac73386979067ac8269cc617  portal.log
dhcp.csv: OK
proxy.csv: OK
signins.csv: OK
portal.log: OK
```

`sha256sum` prints one hash per file, and `>` saves those lines in `collected.sha256`. `sha256sum -c` reads that list, hashes each file again and prints `OK` or `FAILED`. Your hashes should match these, because the worked example writes the same bytes every time. If a later check prints `FAILED`, the file changed after you hashed it, for example a line appended by mistake. Know what `OK` doesn't prove: it says the file is the same as when you hashed it, not that the log was complete or unaltered before you collected it.

RFC 3227 also tells the collector to "note the difference between the system clock and UTC" and to say, for each timestamp, whether it's UTC or local time. That's the clock half of this lesson. For each source, write down its time zone or offset and any clock error you know of. To estimate an error, find one event that two sources both recorded, such as a sign-in seen by the identity provider and by the application. If the identity provider, kept accurate by NTP (Lesson 5.2), says 09:12:05 and the application says 09:12:47 for the same sign-in, the application's clock is probably about 42 seconds fast, and you correct its times before sorting. One shared event is thin evidence, because two systems can record slightly different moments of the same sign-in: compare several, and trust the figure only if they agree. RFC 3227 also asks the collector to record how far the system's clock drifts, so write down when you measured the difference. Over hours that hardly matters; when two events are seconds apart, it decides which came first.

### Check your understanding

1. The alert named `10.20.30.41`. Why would scoping by IP address alone have missed a compromised machine, and what evidence revealed it?
2. The portal log said the first export happened at 02:19. Explain why that time is actually after the phishing click, and what would have happened to the timeline without the conversion.
3. Why is "the attack began at 08:43" only low confidence, and what would you search next to improve it?

## Common mistakes

**Treating an internal IP as a host.** Check the DHCP lease (or VPN assignment, or NAT table) in force at the event's time. Addresses move.

**Sorting before normalizing time.** Convert every source to UTC and correct known clock offsets first, or the timeline's order is fiction.

**Letting scope grow without evidence.** Pivoting pulls in everything that shares a value. Add a host or account to the incident's scope only when there's evidence of attacker activity on it, and record why.

**Stopping at the first answer.** One compromised account usually means a phishing campaign with other recipients. Pivot until a round finds nothing new, across every source you have.

**Overstating the start.** The earliest event you found is not necessarily the earliest event. Say which sources you searched, and what's missing.

## Try it

This exercise takes about 35 minutes. Every part works in `~/m16lab/scoping` with the files the worked example made: `dhcp.csv`, `proxy.csv`, `signins.csv`, `portal.log` and `scope.py`. If they're missing, or you changed them in an earlier attempt, rerun the worked example's block: its `cat >` lines rewrite every file from scratch. In a pipeline, `head -4` keeps only the first four lines of output.

**Part 1: Pivot from the attacker's address.**

*Purpose:* see whether starting from a different confirmed indicator reaches the same scope.

*Do:* run scope.py with the outside address as the only indicator and keep the round lines.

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

*Expected:* four `round` lines, the last ending `new: none`. Note which values each round adds and how many events the last round matched. Does pivoting reach the same final scope as the worked example? In how many rounds?

*If it differs:* `No such file or directory` means you're in the wrong folder or the files are missing: rerun the worked example's block. If a round adds `bcole`, an earlier attempt appended the late sign-in to the original `signins.csv`: rerun the worked example's block to rewrite it.

**Part 2: Pivot from the IP address alone.**

*Purpose:* see what an analyst who skipped the domain would pull in, and spot scope creep.

*Do:* start from the address the alert named.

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

*Expected:* three `round` lines. Which values do rounds 1 and 2 add, and which of them would be scope creep if you added them to the incident without checking? Look back at the worked example's timeline to see which event brought each value in.

*If it differs:* as in Part 1.

**Part 3: Put the address on the right machine.**

*Purpose:* map an internal address to a host at a given moment, by hand, the way scope.py does it.

*Do:* `grep` prints only the lines of a file that contain the text you give it. Show every lease record for the alert's address:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Show every DHCP lease for that IP: which host held it, and from when
grep '10.20.30.41' dhcp.csv
```

```text
2026-11-04T07:58:02Z,10.20.30.41,3c:52:82:1a:07:21,ws21
2026-11-04T10:31:15Z,10.20.30.41,3c:52:82:1a:07:09,ws09
```

Now answer: a firewall alert names `10.20.30.41` at 10:45:00 UTC, and an old help-desk ticket names it at 07:50:00 UTC. Which machine held the address at each time, and what would scope.py print in brackets for each?

*Expected:* two lease records for that address, one for ws21 and one for ws09.

*If it differs:* if you see no lines, check the address you typed. In `grep`, a `.` matches any character, so the pattern could also match an address such as `10.20.30.141`; this file has none.

**Part 4: A late batch of sign-ins.**

*Purpose:* rescope when new evidence arrives, without damaging the original files.

*Do:* the identity provider delivers one more sign-in line late. Copy the files into a subfolder, append the line to the copy, and scope again. `>>` adds a line to the end of a file; a single `>` would replace the whole file.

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
11-04 08:02:10  signin  mpatel signed in to portal from 10.20.30.41 (ws21)
11-04 08:05:44  signin  tgray signed in to portal from 10.20.30.43 (ws09)
11-04 08:43:51  proxy   10.20.30.41 (ws21) GET portal.lab.test.account-verify.example
11-04 08:44:19  proxy   10.20.30.41 (ws21) POST portal.lab.test.account-verify.example
11-04 08:47:02  proxy   10.20.30.43 (ws09) GET intranet.lab.test
11-04 09:12:05  signin  mpatel signed in to portal from 203.0.113.77 (outside)
11-04 09:13:40  portal  mpatel search query="sequencing 2026" from 203.0.113.77
11-04 09:19:02  portal  mpatel export dataset=arctic-seq rows=48211 from 203.0.113.77
11-04 11:20:33  proxy   10.20.30.41 (ws09) GET portal.lab.test.account-verify.example
11-04 11:20:58  proxy   10.20.30.41 (ws09) POST portal.lab.test.account-verify.example
11-04 11:41:30  signin  tgray signed in to portal from 203.0.113.77 (outside)
11-04 11:44:10  portal  tgray export dataset=lims-samples rows=9930 from 203.0.113.77
11-04 12:31:02  signin  bcole signed in to portal from 203.0.113.77 (outside)
```

The `cp` line overwrites the copies each time, so running the whole block again starts fresh with exactly one appended line. Running only the `echo` line again would add a second copy.

*Expected:* five `round` lines, with round 4 adding `bcole`, and a timeline one line longer than the worked example's twelve. What does the new line add to the scope, and what doesn't it show?

*If it differs:* two bcole lines in the timeline mean the `echo` ran twice without the `cp`: rerun the whole block. If bcole also shows up when you run scope.py in `~/m16lab/scoping` itself, an earlier attempt appended to the original: rerun the worked example's block, or delete that line with `sed -i '/bcole/d' ~/m16lab/scoping/signins.csv` (`sed -i` edits the file in place, and `/bcole/d` deletes every line containing `bcole`).

**Part 5: Calculate dwell time.**

*Purpose:* measure dwell time from the timeline, and see how the choice of start changes it.

*Do:* `python3 -` reads a program from the heredoc instead of a file. Subtracting one `datetime` from another gives a duration, which Python prints as hours:minutes:seconds.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/scoping
# Run the short Python program below (python3 - reads it from the here-doc): time from first visit and from first sign-in to detection
python3 - <<'EOF'
from datetime import datetime
detected = datetime.fromisoformat('2026-11-04T12:10:00+00:00')
first_visit = datetime.fromisoformat('2026-11-04T08:43:51+00:00')
first_signin = datetime.fromisoformat('2026-11-04T09:12:05+00:00')
print('from first visit:  ', detected - first_visit)
print('from first sign-in:', detected - first_signin)
EOF
```

```text
from first visit:   3:26:09
from first sign-in: 2:57:55
```

*Expected:* two durations; the first should match the worked example's "about 3 hours 26 minutes". Which start would you report, and does bcole's 12:31 sign-in from Part 4 change the dwell time?

*If it differs:* a `ValueError` about the format means a time was mistyped: copy the block exactly.

**Part 6: Write it up for the incident commander.**

*Purpose:* practise the responder's writing, not just running a tool.

*Do:* no command. Using Part 4's output, write (a) a five-line incident timeline in UTC, each line marked as an observation or an inference (Lesson 1.5) with its source, ending with what's still unknown; and (b) two or three sentences for Northstar's incident commander: what the scope is now, what changed since the 12:10 detection, and the one search you'd run next.

*Expected:* every timeline line has a UTC time, a source and a label. The message names three accounts, two workstations and one outside address, and doesn't claim to know how bcole's password was taken.

*If it differs:* compare yours with the answer below. If you marked "mpatel's password was captured" as an observation, change it to an inference: the proxy log shows a form was posted, not what was in it.

## Summary

- An incident's scope is discovered, not known: pivot from confirmed indicators across all sources until a round finds nothing new.
- Pivoting pulls in innocent context too; add hosts and accounts to scope only on evidence of attacker activity.
- An internal IP identifies a machine only at a point in time. Map it with the DHCP lease in force then.
- Normalize every source to UTC before building the incident timeline, and record any corrections.
- Dwell time runs from the earliest attacker activity you've found to detection, and is only as early as your evidence.
- State confidence for each claim, and say which sources you haven't searched.

### Key terms

- **Pivoting:** Using a fact found in one piece of evidence, such as an IP address, user, host or domain, as a search term to find related evidence elsewhere, repeating until nothing new appears.
- **Incident timeline:** A chronological record, normalized to one time zone, of the events that make up an incident, each with its source and confidence.
- **Dwell time:** How long an attacker was present in an environment before being detected.

## Check your answers

1. **Because the address belonged to two machines at different times.** The DHCP leases showed `10.20.30.41` assigned to ws21 until 10:31 and to ws09 afterwards, so the 08:43 and 11:20 proxy lines came from different machines. Scoping "the host at 10.20.30.41" would have found only one of them.
2. **The portal writes Arizona time (`-07:00`), so 02:19 local is 09:19 UTC,** 35 minutes after the 08:44 click. Without the conversion the exports would sort seven hours earlier than they happened, apparently before the phishing, and the story would make no sense, or worse, would suggest the account was compromised before the phish.
3. **Because these are only the sources searched.** The phishing email, its delivery time and other recipients aren't in this data, and earlier activity could exist in sources not yet collected. Next, search the mail logs for the lookalike link or sender (Lesson 14.5) and check other users' sign-ins from `203.0.113.77`.

**Try it answers.**

1. The real run printed four rounds: round 1 found mpatel and tgray, round 2 the internal addresses and both workstations, round 3 the lookalike domain, and round 4 nothing new, with the same 12 events. **Pivoting from any confirmed indicator reaches the same scope here**, in a different order.
2. The real run printed round 1 adding `mpatel, portal.lab.test.account-verify.example, ws09, ws21`, then round 2 adding `10.20.30.43, 203.0.113.77, tgray`. **`10.20.30.43` is scope creep:** it came in only because ws09 was in scope and ws09 used that address earlier in the day, for tgray's 08:05 sign-in and the 08:47 intranet visit. Nothing shows attacker activity on it. It's context, not part of the incident, until evidence says otherwise.
3. **At 10:45:00 the address was ws09's:** the latest lease record at or before that time is ws09's, at 10:31:15, so scope.py would print `(ws09)`. **At 07:50:00 these records can't say:** the first lease record for the address is at 07:58:02, so scope.py would print `(outside)`, which is wrong, because `10.20.30.41` is a private address (Lesson 4.2) on Northstar's own network. No lease record means "unknown", not "outside": get the DHCP server's earlier logs.
4. The real run needed five rounds instead of four: round 4 added `bcole`, and the timeline gained a 13th line, `11-04 12:31:02  signin  bcole signed in to portal from 203.0.113.77 (outside)`. **A third account is in scope, and nothing here shows how its password was taken.** No proxy line ties bcole to the lookalike page, so the phishing explanation that fits mpatel and tgray is unproven for this account, and the sign-in came after the 12:10 detection, so the attacker was still active.
5. **About 3 hours 26 minutes from the first visit and about 2 hours 58 minutes from the first sign-in** (the real run printed 3:26:09 and 2:57:55). Either start is defensible if you say which you used: the visit is when the compromise began, the sign-in is when the attacker first used the access. bcole's sign-in doesn't change dwell time, which ends at detection; it shows the attacker still had access after detection, which matters for containment (Lesson 16.3).
6. A good timeline: "08:43 to 08:44 UTC ws21 opened a lookalike portal and posted a form (observation: proxy and DHCP); mpatel was the user (inference: mpatel signed in from ws21 at 08:02). 09:12 to 09:19 mpatel's account signed in from 203.0.113.77 (observation: sign-in log) and exported 48,211 rows of arctic-seq (observation: portal log); the password was very likely captured by the lookalike (inference). 11:20 to 11:44 the same pattern via ws09 and tgray, exporting 9,930 rows of lims-samples (observation; tgray as the user at ws09 is inference). 12:31 bcole's account signed in from the same address, with no export in the portal log (observation: sign-in and portal logs). Unknown: how the link was delivered, other recipients, how bcole's password was obtained, and where the data went." A good message: "Scope as of 12:31 UTC: three accounts (mpatel, tgray, bcole), two workstations (ws21, ws09) and one outside address, 203.0.113.77; two datasets exported. bcole's sign-in at 12:31 came after our 12:10 detection, so the attacker still has access, and we don't yet know how bcole's password was taken. Next: search the mail logs for the lookalike link to find every recipient."

## Sources and further reading

Sources and facts checked as of November 13, 2026; additions checked November 14, 2026.

- Google Cloud (Mandiant), [M-Trends 2026: Data, insights and strategies from the frontlines](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026/) (March 23, 2026): global median dwell time "rose to 14 days from 11 days"; cyber espionage and North Korean IT worker incidents, median 122 days.
- NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): maps incident response to CSF 2.0, with Govern, Identify and Protect as preparation and Detect, Respond and Recover as the response; RS.AN-08, "An incident's magnitude is estimated and validated", and RS.AN-03, determining the sequence of events; RS.AN-06, actions recorded with "the records' integrity and provenance" preserved, and RS.AN-07, incident data and metadata collected with "their integrity and provenance" preserved, with the note that formal chain-of-custody procedures "might not be performed for every incident" although collected incident data "is still considered evidence" (checked against the PDF, November 14, 2026).
- IETF, [RFC 2131: Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131) (March 1997): clients release leases, servers mark released addresses as not allocated, and expired leases can be reused.
- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (BCP 55, February 2002, checked November 14, 2026): "Note the difference between the system clock and UTC", indicate for each timestamp "whether UTC or local time is used", keep detailed notes with dates and times, "Record the extent of the system's clock drift", consider generating checksums of collected evidence, and the chain of custody (where, when and by whom evidence was collected and handled).
- timeanddate.com, [No DST in most of Arizona](https://www.timeanddate.com/time/us/arizona-no-dst.html): Arizona outside the Navajo Nation keeps Mountain Standard Time, UTC-7, all year.

---

Previous: [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1)

[Module 16 overview](00_Module_overview.md)

Next: [Containment decisions](16-03_containment.md) (Lesson 16.3)
