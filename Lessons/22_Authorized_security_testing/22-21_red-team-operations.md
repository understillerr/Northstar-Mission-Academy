# Lesson 22.21: Red team operations

Module 22: Authorized security testing · about 100 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

A penetration test asks "what is wrong with these systems?" and hands back a list. A red team asks a harder question: "if a real attacker came for what matters most to us, would we notice, and would we stop them in time?" The answer is not a list of holes. It is a story with two sides: what the attackers did, step by step, and what the defenders saw and did about each step.

You will meet red teams from both sides. A SOC analyst may spend a week chasing activity that turns out to be an exercise only five people knew about, and the report afterward will say exactly which of her alerts mattered. A detection engineer will be handed that report and asked to close the gaps it found. This lesson teaches how a red team operation is planned, how its command and control (C2) is designed and found, and how it ends and is scored. It is design and detection only: you build nothing that attacks, and no C2 framework is installed or run. Every block reads and scores made-up text files, so you can see the defender's side of each design choice.

## Before you start

- Recall written authorization, rules of engagement and stop conditions from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- Recall a finding's fields and the report outline from [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5).
- Recall the activity log kept during the work, and the timeline in UTC, from [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11).
- Recall ATT&CK tactics, techniques and their IDs from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- Recall what command and control (C2) is from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6).
- Recall the four signs of C2 in a proxy log (regular timing, similar sizes, a rare destination, all hours) from [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2).
- Recall the ClientHello and what it offers from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5).
- Recall named pipes and how a Windows sensor sees them from [How an EDR sees Windows](../14_Logging_SIEM_and_security_operations/14-09_how-an-edr-sees-windows.md) (Lesson 14.9).
- Recall malfind and why its hits are leads, not verdicts, from [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5).
- Recall adversary emulation and purple teaming from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5).
- Recall dwell time from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2).

Everything in this lesson runs in your WSL2 Ubuntu 24.04 terminal as an ordinary user, with Python's standard library only. Nothing needs sudo, the network or the lab VMs. The course ran every block on December 8, 2026, from a fresh home folder, with Python 3.12.3. The organization, the operation, the people, the hosts and every log line are made up; the published facts each section leans on are named in Sources.

Run the blocks in order: later blocks read files the earlier ones wrote. Every block is safe to run twice.

## What you'll be able to do

- Tell a red team operation from a penetration test and from purple teaming, by what each is trying to learn.
- Name the people and papers that keep an operation safe (control cell, trusted agents, rules of engagement, threat profile, deconfliction) and use a red team log to answer "is this the exercise?".
- Explain at the design level why C2 goes through redirectors and categorized domains, and find C2 by its timing, its TLS fingerprint, its named pipes and its memory.
- Say when an operation culminates, and score it from the blue team's side: what was seen, how fast, and what was done about it.

## Planning a red team operation

### The problem

Northstar's board has asked one question: could a financially motivated criminal group reach the finance file share without the SOC stopping it? Northstar has had penetration tests every year. Each one tested a list of systems for two weeks and found holes. None of them could answer the board, because none of them was trying to stay hidden and none of them measured the SOC. What has to be decided, and written down, before anyone sends the first phishing email?

### Red team, penetration test, purple team

NIST's glossary, quoting CNSSI 4009, defines a **red team** as a group authorized and organized to emulate a potential adversary's attack or exploitation capabilities, whose goal is to improve security by showing the impact of successful attacks and what works for the defenders, the blue team. The Red Team Guide of Joe Vest and James Tubberville puts the difference in one line each: a penetration test is a method meant to get around a system's security function, while red teaming uses an attacker's tactics, techniques and procedures (TTPs) to measure how well people, processes and technology hold up against a real-world threat.

| | Penetration test | Red team operation | Purple team exercise |
| --- | --- | --- | --- |
| Question | What is wrong with these systems? | Would we notice and stop this threat? | Does each detection work, and how do we fix it? |
| Defenders | Usually told; not being measured | Not told; being measured | In the room, working with the attackers |
| Success | Many findings, each proven | Objectives reached or stopped, with both sides' timelines | Detections that fire, tuned and written down |
| Stealth | Not needed | Part of the test | Deliberately absent |

Purple teaming is the subject of [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5): attackers and defenders working on the same technique until the detection works. In a red team the defenders do not know; that is the point. The European framework for threat-intelligence-led red teaming, TIBER-EU, now makes the two work in sequence: its 2025 update made purple teaming a mandatory step after the red team test, and its framework document says the blue team must be completely excluded from preparing and running the test.

### Who knows, and who decides

Because the defenders don't know, someone else has to be able to stop the test, answer questions and tell real attacks from the exercise. The Red Team Guide calls this group the **control cell**, also known as the white cell: it referees between red team activity and defender responses. TIBER-EU calls the same group the control team (until 2025 it was the White Team) and gives it the power to order a temporary or complete halt at any time if a system may be damaged. Inside the control cell sits at least one **trusted agent**: a person in the organization with detailed knowledge of the operation who keeps it to themselves. A SOC manager is often one, because someone has to be able to answer the analyst who escalates.

Four documents usually exist before the first action:

- **Rules of engagement (ROE)**. [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s document, extended: who may be targeted (people as well as systems), which techniques are forbidden, the stop conditions, how evidence and sensitive data are handled, and how the red team reaches the control cell day and night.
- **Threat profile**. The Red Team Guide describes it as the rules for how the red team will act and operate. It answers "which adversary are we pretending to be?": the group's goals, its usual first step, its tools and tempo, the ATT&CK techniques it uses. Threat emulation is then mimicking that profile's TTPs. In TIBER-EU the profile comes from a separate threat intelligence provider, and each attack scenario must name its simulated threat actor and its ATT&CK-aligned TTPs.
- **Concept of operations (CONOPS)**. A short, plain-language overview of how the operation will meet the objectives: the objective, the threat being played, the phases, the dates and who is involved. It is written for executives; the detailed operations plan sits under it.
- **Objectives, or flags**. Concrete things to reach, such as "read this file on the finance share". TIBER-EU calls them flags. A flag turns "test our security" into something both sides can score.

The planning also decides what happens when the red team gets stuck. TIBER-EU allows a leg-up, such as granting network access, when the testers can't progress for lack of time or because the defenses held. It must be agreed by the control team and test manager, and logged, and it must never simply hand over a flag or switch off a security control. A leg-up keeps the operation going so the later stages get tested; the report says the earlier stage held.

### OPSEC and deconfliction

**OPSEC** (operations security) comes from military planning. The Red Team Guide defines it as identifying critical information to see whether your own actions can be observed by the enemy, which for a red team means knowing what the blue team can see and keeping exposure small. In a red team it is a design concern, not a trick: every choice (when to act, how often to check in, what a pipe is named) is weighed against what it leaves for a defender. That is why the rest of this lesson reads each choice from the defender's side.

OPSEC creates a problem that has to be solved before the test starts. If the red team is hard to see, then when the SOC does see something, how does anyone know whether it is the exercise or a real attacker who arrived the same week? **Deconfliction** is the process that separates red team activity from real-world activity. It works only if the red team keeps a complete activity log while it works (the same log [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11) asked for) and the control cell can check an alert against it quickly. The control cell answers one question, "is this us?", and says nothing else: the SOC handles every alert the same way until it is told an alert is the exercise. TIBER-EU's test plan guidance has the red team share its indicators (domains, hashes, emails) with the control team in advance for exactly this reason.

### Worked example: answer "is this the exercise?" from the red log

Operation LANTERN ran against Northstar on December 1, 2026. Its threat profile was a criminal group that phishes a user, runs PowerShell, moves over SMB and goes for files. The red team's log has seven steps; four alerts reached the SOC that afternoon. Priya, the trusted agent in the SOC, has the red log and nobody else in the SOC does. A short script does what she would do by hand: same host, within 15 minutes.

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m22lab/rt && cd ~/m22lab/rt
# Write redlog.csv: the red team's activity log for operation LANTERN, which only the control cell sees (made-up data)
cat > redlog.csv <<'CSV'
step,time_utc,operator,source,target,technique,action
1,2026-12-01T14:05:00Z,rt-ana,internet,ws-041,T1566.002,Link sent to the consenting test user on ws-041; the user clicked it
2,2026-12-01T14:09:30Z,rt-ana,ws-041,ws-041,T1059.001,PowerShell started from the browser's download
3,2026-12-01T14:10:05Z,rt-ana,ws-041,redir-1,T1071.001,First HTTPS check-in through the redirector
4,2026-12-01T15:20:00Z,rt-ben,ws-041,ws-041,T1087.002,Domain account discovery
5,2026-12-01T16:45:00Z,rt-ben,ws-041,srv-07,T1021.002,Lateral movement over SMB to srv-07
6,2026-12-01T17:30:00Z,rt-ben,srv-07,srv-07,T1003.001,Attempt to read LSASS memory
7,2026-12-01T18:10:00Z,rt-ana,srv-07,fs-02,T1039,Read the flag file on the finance share (the objective)
CSV
# Write alerts.csv: four alerts the SOC raised that afternoon (made-up data)
cat > alerts.csv <<'CSV'
alert,time_utc,host,rule,severity
A-301,2026-12-01T14:11:20Z,ws-041,PowerShell started by a browser,medium
A-302,2026-12-01T14:12:00Z,ws-077,PowerShell started by a browser,medium
A-303,2026-12-01T17:31:40Z,srv-07,LSASS opened by an unsigned process,high
A-304,2026-12-01T21:05:00Z,srv-07,New service installed,high
CSV
# Write deconflict.py: answers "is this the exercise?" for each alert, from the red team's log
cat > deconflict.py <<'PY'
import csv, sys
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=15)


def t(s):
    return datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ')


red = list(csv.DictReader(open('redlog.csv')))
for a in csv.DictReader(open(sys.argv[1])):
    hits = [r for r in red if a['host'] in (r['source'], r['target']) and abs(t(a['time_utc']) - t(r['time_utc'])) <= WINDOW]
    if hits:
        r = hits[-1]
        gap = int((t(a['time_utc']) - t(r['time_utc'])).total_seconds())
        print(a['alert'], a['host'], 'EXERCISE: red log step', r['step'], r['technique'], gap, 'seconds after')
    else:
        print(a['alert'], a['host'], 'NOT THE EXERCISE: handle it as a real incident')
PY
# Check every alert against the red log (15-minute window, same host)
python3 deconflict.py alerts.csv
```

```text
A-301 ws-041 EXERCISE: red log step 3 T1071.001 75 seconds after
A-302 ws-077 NOT THE EXERCISE: handle it as a real incident
A-303 srv-07 EXERCISE: red log step 6 T1003.001 100 seconds after
A-304 srv-07 NOT THE EXERCISE: handle it as a real incident
```

Two alerts are the exercise, and two are not. A-302 fired on a machine the red team never touched, two minutes after the red team's own PowerShell step: same rule, same time, different host. A control cell that answered "yes, that's us" because the timing fit would have told the SOC to ignore what may be a real attacker. A-304 is on srv-07, a host the red team did use, but three hours after the red team's last step there; no log line explains it. Both go on as real incidents until someone shows otherwise.

Look at A-301 too. The script matched it to step 3, the check-in, because that step was closest in time, but the rule that fired (PowerShell started by a browser) describes step 2. Deconfliction answers "is this us?", not "which of our steps did you catch?". Matching each alert to the step it really detected is careful work for the end of the operation, and it is where the scoring in the last section of this lesson comes from.

### Check your understanding

1. The SOC sees an alert at the same minute as a red team action, but on a different host. Why should the control cell not say "that's us"?
2. Why does a red team need a control cell when a penetration test usually doesn't?
3. A leg-up gives the red team access to the internal network after phishing failed. What does the report still have to say about phishing?

## C2 at the design level, and how defenders find it

### The problem

At 14:10 on December 1, a machine in Northstar's office started checking in with something on the internet. The red team needs that channel to last three weeks; the blue team needs to find it in less. Both sides are reading the same traffic. What does a C2 design have to get right, and which of its choices can a defender see anyway?

### The shape of a C2 channel

Recall from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6) that C2 is the channel attackers use to send instructions and receive results. Red team C2 frameworks such as Cobalt Strike (a commercial product) and Mythic (open source) have three parts: the server the operators work from (Cobalt Strike calls it the team server), the agent running on the compromised machine (Cobalt Strike's is called Beacon; Mythic calls agents payload types and runs each, and each C2 profile, in a container of its own), and the channel between them, usually HTTPS or DNS.

The agent does not keep a connection open. Cobalt Strike's guide describes Beacon as asynchronous: it checks in on a timer, 60 seconds by default, picks up queued commands and goes back to sleep. A jitter value from 0 to 99 percent randomizes each wait: in the guide's example, `sleep 300 20` gives a wait somewhere between 240 and 300 seconds. Mythic's agents take the same two numbers. That timer is the operator's OPSEC trade: a long sleep is quiet but slow, and a short one is fast but leaves many connections. The guide also notes that the agent must be made interactive, `sleep 0`, checking in several times a second, before traffic can be tunneled through it. To a defender, that is a sudden change from a slow timer to a stream.

### Redirectors and categorized domains

No operator lets the agent talk straight to the team server. In between sits a **redirector**: a machine on the internet that receives the agent's traffic and passes the right requests on to the real server, while anything else is sent somewhere harmless. ATT&CK describes the same thing as an external proxy (T1090.002): an intermediary that masks the destination of C2 traffic, adds resilience if connections are lost, and is chosen because a connection to it is unlikely to be investigated. The Red Team Guide's checklist plans this infrastructure in tiers, with separate addresses, systems and redirectors for each.

Read the design for what it is meant to survive:

- **Burning one piece costs one piece.** When defenders block a redirector's address or domain, the team server behind it is untouched. A separate redirector per tier (one for the first quick check-ins, others for slow long-term access) means one block doesn't end the operation.
- **The destination looks ordinary.** Domains are chosen to blend in. ATT&CK's T1583.001 notes that expired domains may already be trusted because of their history, and that category-based controls may miss a domain until its categorization is updated. A web proxy that blocks "uncategorized" or "newly registered" domains takes that away, which is why red teams care what category their domains are in.
- **The server is not on the internet's front page.** Requests that don't look like the agent's get answered as an ordinary site would answer them.

For a defender, each design aim points at a control: block young and uncategorized domains at the proxy, watch for traffic to cloud and VPS address space from machines that have no reason to go there, and expect that blocking one domain may cut off only part of the attacker's access. In CISA's published red team assessment of a US critical infrastructure organization (advisory AA24-326A), the red team's C2 used HTTPS, domain fronting, content delivery networks and cloud redirectors. When the defenders blocked one C2 domain, the red team lost its access to six SCCM servers. That one block did real damage, because those servers depended on that domain, but the operation went on through other routes.

![The shape of a C2 channel: an agent that checks in on a timer with jitter talks through a redirector, which answers anything else like an ordinary site, to the team server. The defender's controls: block young and uncategorized domains, watch cloud and VPS traffic, and expect one block to cut off only part of the access.](assets/22-21-c2-shape.svg)

### Finding C2 by its timing

The timer is hard to hide, because the agent needs it to work. [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2) looked at six check-ins by eye. Over a working day there are hundreds, so a defender scores them. RITA, an open-source tool from Active Countermeasures that reads Zeek logs, scores every pair of hosts on four things, equally weighted by default: the timing of connections, their data sizes, how long the pair stays active through the day, and the shape of a histogram of connections over time. The next two blocks do a simpler version of the first two, on eight hours of made-up proxy log.

### Worked example: score a day of proxy log for timers

First, the log. 10.20.30.41 runs an agent on a 60-second timer with 20% jitter, and its user also reads mail. 10.20.30.52 is a person reading news. 10.20.30.60 is an antivirus agent that checks for updates every five minutes.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write makelog.py: eight hours of made-up proxy log lines for four machines (fixed seed, so every run is the same)
cat > makelog.py <<'PY'
import random
rnd = random.Random(26)
START = 8 * 3600
END = 16 * 3600
rows = []
t = START
while t < END:
    rows.append((t, '10.20.30.41', 'cdn-assets.example', 300 + rnd.randint(0, 24)))
    t += rnd.uniform(48, 60)
t = START + 17
while t < END:
    rows.append((t, '10.20.30.60', 'av-updates.example', 1810 + rnd.randint(0, 4)))
    t += 300
t = START + 40
while t < END:
    for _ in range(rnd.randint(3, 25)):
        rows.append((t, '10.20.30.52', 'news.example', rnd.randint(900, 90000)))
        t += rnd.uniform(1, 20)
    t += rnd.uniform(120, 2400)
t = START + 300
while t < END:
    rows.append((t, '10.20.30.41', 'mail.example', rnd.randint(2000, 60000)))
    t += rnd.uniform(60, 1800)
for sec, src, dst, size in sorted(rows):
    print('%02d:%02d:%02d %s %s %d' % (sec // 3600, sec // 60 % 60, sec % 60, src, dst, size))
PY
# Write proxy.log from it
python3 makelog.py > proxy.log
# Count the lines
wc -l < proxy.log
# Show the first five
head -n 5 proxy.log
```

```text
1026
08:00:00 10.20.30.41 cdn-assets.example 323
08:00:17 10.20.30.60 av-updates.example 1812
08:00:40 10.20.30.52 news.example 47388
08:00:56 10.20.30.52 news.example 79039
08:00:58 10.20.30.41 cdn-assets.example 321
```

Now the score. For each source and destination, `beacons.py` takes the gaps between connections and their median. It measures how far a typical gap strays from that median, as a fraction of it (`gap_mad`, the median absolute deviation divided by the median), and does the same for the sizes (`size_mad`). A pair with at least 20 connections, gaps within 20% and sizes within 10% is called a timer.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write beacons.py: for each machine and destination, how regular are the gaps and how alike are the sizes?
cat > beacons.py <<'PY'
import sys
from statistics import median
pairs = {}
for line in open(sys.argv[1]):
    hhmmss, src, dst, size = line.split()
    h, m, s = map(int, hhmmss.split(':'))
    pairs.setdefault((src, dst), []).append((h * 3600 + m * 60 + s, int(size)))
print('%-12s %-19s %5s %7s %7s %7s  %s' % ('source', 'destination', 'conns', 'gap', 'gap_mad', 'size_mad', 'verdict'))
for (src, dst), rows in sorted(pairs.items()):
    times = [r[0] for r in rows]
    sizes = [r[1] for r in rows]
    gaps = [b - a for a, b in zip(times, times[1:])]
    g = median(gaps)
    gmad = median(abs(x - g) for x in gaps) / g
    sz = median(sizes)
    smad = median(abs(x - sz) for x in sizes) / sz
    timer = len(rows) >= 20 and gmad <= 0.2 and smad <= 0.1
    print('%-12s %-19s %5d %6ds %7.2f %7.2f  %s' % (src, dst, len(rows), g, gmad, smad, 'TIMER' if timer else '-'))
PY
# Score every pair in the proxy log
python3 beacons.py proxy.log
```

```text
source       destination         conns     gap gap_mad size_mad  verdict
10.20.30.41  cdn-assets.example    531     54s    0.06    0.02  TIMER
10.20.30.41  mail.example           31    995s    0.50    0.44  -
10.20.30.52  news.example          368     11s    0.45    0.49  -
10.20.30.60  av-updates.example     96    300s    0.00    0.00  TIMER
```

The agent stands out: 531 connections, a median gap of 54 seconds, gaps that stray only 6% and sizes only 2%. Jitter did not hide it; it widened the spread of gaps without moving the middle. The person reading news strays by 45% in timing and 49% in size, and so does the same user's mail. So far, so good.

The antivirus agent scores as a timer too, and more perfectly than the attacker: every gap exactly 300 seconds. A timer score finds timers, and much legitimate software runs on timers. The score is the start of a hunt, not the end: the next question is always what the destination is, which process made the connections, and whether that software belongs on that machine. A defender who keeps a list of known timers (update services, monitoring agents, mail clients) and checks it before alerting will spend the hunt on the pairs that remain.

### Finding C2 by its TLS fingerprint

Recall from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5) that a TLS client opens with a ClientHello listing the versions, cipher suites and extensions it supports. Each TLS library builds that message in its own way, so the message identifies the software that sent it. FoxIO's **JA4 fingerprint** turns a ClientHello into a short string of three parts, `a_b_c`. Part a is readable: `t` for TLS over TCP, the TLS version, `d` if the client named a domain (SNI) or `i` if it connected to an address, two digits for the number of cipher suites, two for the number of extensions, and the first and last characters of the first ALPN value. Part b is the first 12 characters of a SHA-256 of the cipher suites, sorted, as four-digit hex codes separated by commas. Part c is a similar hash of the extensions and signature algorithms. JA4 itself is open source (BSD 3-Clause); the rest of the JA4+ family (JA4S for servers, JA4H for HTTP clients, JA4X for certificates and others) is under FoxIO's own license.

### Worked example: build parts a and b, then match a day's fingerprints

The JA4 specification gives a worked example: a ClientHello with 15 cipher suites, 16 extensions and `h2` as its first ALPN value, whose fingerprint begins `t13d1516h2_8daaf6152771`. The block rebuilds both parts from the specification's description, then checks two things the description implies.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write ja4parts.py: builds JA4's first two parts from ClientHello fields, as FoxIO's JA4 specification describes them
cat > ja4parts.py <<'PY'
import hashlib


def part_a(proto, version, sni, ciphers, extensions, alpn):
    return '%s%s%s%02d%02d%s' % (proto, version, 'd' if sni else 'i', min(len(ciphers), 99), min(len(extensions), 99),
                                 (alpn[0] + alpn[-1]) if alpn else '00')


def part_b(ciphers):
    return hashlib.sha256(','.join(sorted(ciphers)).encode()).hexdigest()[:12]


# The cipher list from the specification's own example, in the order the client sent it
ciphers = '1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035'.split(',')
extensions = ['ext%d' % i for i in range(16)]
print('a:', part_a('t', '13', True, ciphers, extensions, 'h2'))
print('b:', part_b(ciphers))
print('b with the list reversed:', part_b(ciphers[::-1]))
print('b with one cipher dropped:', part_b(ciphers[1:]))
PY
# Build the parts for the specification's example ClientHello
python3 ja4parts.py
```

```text
a: t13d1516h2
b: 8daaf6152771
b with the list reversed: 8daaf6152771
b with one cipher dropped: b8b8190c11b0
```

Both parts match the specification. Reversing the order of the cipher suites changes nothing, because they are sorted before hashing: a tool that shuffles its cipher order to change its fingerprint gains nothing. Dropping one cipher suite changes part b completely, because it is a hash. That is why JA4 keeps its parts apart: hunting on a and c together still finds a client that changes only its cipher list.

FoxIO's README publishes example fingerprints for named software, among them Chrome and two tools it lists as Sliver and Evilginx. The second block matches a made-up day of fingerprints from Northstar's network sensor against those three, exactly, on parts a and c only, and on part b only.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write known.csv: three published JA4 fingerprints, copied from the examples table in FoxIO's JA4+ README
cat > known.csv <<'CSV'
ja4,label
t13d1517h2_8daaf6152771_cb7bf5808d99,Chrome
t13d190900_9dc949149365_97f8aa674fd9,Sliver
t13d191000_9dc949149365_e7c285222651,Evilginx
CSV
# Write tls.csv: a day's TLS client fingerprints from the network sensor, one row per machine and fingerprint (made-up data)
cat > tls.csv <<'CSV'
host,ja4,conns
10.20.30.41,t13d1517h2_8daaf6152771_cb7bf5808d99,3311
10.20.30.52,t13d1517h2_8daaf6152771_cb7bf5808d99,5120
10.20.30.60,t12d1209h1_d34a8e72043a_b39be8c56a14,96
10.20.30.88,t13d190900_9dc949149365_97f8aa674fd9,480
10.20.30.90,t13d191000_9dc949149365_aa11bb22cc33,12
CSV
# Write ja4match.py: exact matches first, then matches on the a and c parts only, then on the b part only
cat > ja4match.py <<'PY'
import csv
known = list(csv.DictReader(open('known.csv')))
for row in csv.DictReader(open('tls.csv')):
    a, b, c = row['ja4'].split('_')
    full = [k['label'] for k in known if k['ja4'] == row['ja4']]
    ac = [k['label'] for k in known if k['ja4'].split('_')[0::2] == [a, c]]
    bonly = [k['label'] for k in known if k['ja4'].split('_')[1] == b]
    print(row['host'], row['conns'], 'exact:', full or '-', '| a+c:', ac or '-', '| b:', bonly or '-')
PY
# Match the day's fingerprints against the three published ones
python3 ja4match.py
```

```text
10.20.30.41 3311 exact: ['Chrome'] | a+c: ['Chrome'] | b: ['Chrome']
10.20.30.52 5120 exact: ['Chrome'] | a+c: ['Chrome'] | b: ['Chrome']
10.20.30.60 96 exact: - | a+c: - | b: -
10.20.30.88 480 exact: ['Sliver'] | a+c: ['Sliver'] | b: ['Sliver', 'Evilginx']
10.20.30.90 12 exact: - | a+c: - | b: ['Sliver', 'Evilginx']
```

Most of the office is Chrome. 10.20.30.88 matches Sliver's published fingerprint exactly, 480 times in a day: that is a lead for the hunt, not a verdict, because a fingerprint identifies how the ClientHello was built, and another program built the same way would match too. 10.20.30.90 is the more useful lesson. It matches nothing exactly and nothing on a and c, but its cipher hash is the one Sliver and Evilginx share. Part b alone can't say which, or whether it is either: many programs share a cipher list. A rare client fingerprint on one machine, 12 connections a day, to a destination nobody else uses, is still worth a look. A fingerprint is one sign among several; it becomes strong when it lines up with a timer score and a rare destination.

### Finding C2 on the host: named pipes and memory

Agents also leave traces on the machine they run on. [How an EDR sees Windows](../14_Logging_SIEM_and_security_operations/14-09_how-an-edr-sees-windows.md) (Lesson 14.9) showed that a Windows sensor sees named pipes being created. Cobalt Strike uses named pipes for its own work: its blog lists `postex_####` pipes for post-exploitation jobs that return results, `msagent_##` pipes for agents that talk to each other over SMB, `status_##` pipes for a lateral movement module, and an `MSSE-###-server` pipe used by its default executables. Each `#` in the names stands for a random hex character, and each name can be changed by the operator: the first three in the Malleable C2 profile or the payload's settings, the `MSSE` one in the source of the kit that builds the executables. SigmaHQ's rule "CobaltStrike Named Pipe" looks for the default names in Sysmon's pipe events (event IDs 17 and 18).

### Worked example: check pipe events against the rule and against their maker

The block applies the rule's selections, word for word, to five made-up pipe creations, and adds a second check of its own: was the pipe made by a program that usually makes pipes?

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write pipes.csv: named pipe creations (Sysmon event 17) from three machines (made-up data)
cat > pipes.csv <<'CSV'
time_utc,host,image,pipe
2026-12-01T14:09:41Z,ws-041,C:\Windows\System32\rundll32.exe,\postex_4b1e
2026-12-01T14:22:03Z,ws-041,C:\Program Files\Google\Chrome\Application\chrome.exe,\mojo.5688.8052.183894939787088877
2026-12-01T15:01:17Z,ws-077,C:\Windows\System32\svchost.exe,\srvsvc
2026-12-01T16:46:12Z,srv-07,C:\Windows\System32\rundll32.exe,\MSSE-7d2a-server
2026-12-01T17:29:55Z,srv-07,C:\Windows\System32\dllhost.exe,\winsock_0c2f
CSV
# Write pipes.py: the selections of SigmaHQ's "CobaltStrike Named Pipe" rule, then a second check on who made the pipe
cat > pipes.py <<'PY'
import csv
PREFIXES = ['\\postex_', '\\status_', '\\msagent_', '\\mojo_', '\\interprocess_', '\\samr_', '\\netlogon_',
            '\\srvsvc_', '\\lsarpc_', '\\wkssvc_']
USUAL = ['chrome.exe', 'svchost.exe', 'lsass.exe', 'services.exe']
for r in csv.DictReader(open('pipes.csv')):
    p = r['pipe']
    rule = ('\\MSSE-' in p and '-server' in p) or any(p.startswith(x) for x in PREFIXES)
    maker = r['image'].split('\\')[-1].lower()
    print(r['time_utc'], r['host'], maker, p, '| rule:', 'MATCH' if rule else '-',
          '| maker:', 'usual' if maker in USUAL else 'LOOK')
PY
# Check every pipe against the rule and against the list of usual pipe makers
python3 pipes.py
```

```text
2026-12-01T14:09:41Z ws-041 rundll32.exe \postex_4b1e | rule: MATCH | maker: LOOK
2026-12-01T14:22:03Z ws-041 chrome.exe \mojo.5688.8052.183894939787088877 | rule: - | maker: usual
2026-12-01T15:01:17Z ws-077 svchost.exe \srvsvc | rule: - | maker: usual
2026-12-01T16:46:12Z srv-07 rundll32.exe \MSSE-7d2a-server | rule: MATCH | maker: LOOK
2026-12-01T17:29:55Z srv-07 dllhost.exe \winsock_0c2f | rule: - | maker: LOOK
```

The rule catches the two default names, both made by `rundll32.exe`, a Windows program for running code from a DLL, which is not on the script's list of usual pipe makers. It correctly passes Chrome's `mojo.` pipe (the rule's `mojo_` has an underscore) and Windows' own `srvsvc`. And it misses `winsock_0c2f`, made by `dllhost.exe` a minute before the red team's LSASS step, because an operator who renamed the pipe in the profile is no longer using a default. The maker check still marks it. A rule for default names catches anyone who left the defaults; the relationship between a process and the pipes it makes is what survives a changed profile.

Memory is the last place to look. [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5) ran malfind, which reports memory that is private and executable, the shape of injected code. MDSec's analysis of Cobalt Strike 4.6.1 describes what a defender can hunt there: the agent runs from pages marked execute-read or execute-read-write that are not backed by any file on disk, its single thread spends its time in a sleep call, and without a sleep mask its strings sit in memory in plain text, where Elastic's published YARA rules find them. [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5)'s own run also showed the limit: every malfind hit there was the antivirus scanning memory. Unbacked executable memory is a lead to explain, just like a timer score or a fingerprint.

### Check your understanding

4. The defenders block the redirector's domain and the check-ins stop. Why might the operation not be over?
5. The antivirus updater scored as a timer more perfectly than the attacker. What do you check before raising an alert on a timer?
6. Why did the rule miss `winsock_0c2f` while the maker check marked it?

## Culmination, reporting and metrics

### The problem

At 18:10 the red team read the flag file on the finance share. The SOC had escalated an alert 15 minutes earlier and contained srv-07 at 19:40. Did Northstar win or lose? The board asked a yes-or-no question, but a yes or no would waste three weeks of work by both teams. What does the end of an operation look like, and what should the report measure?

### When an operation ends

An operation's **culmination** is the point where it ends: the objectives are reached, the time runs out, or the control cell stops it. The Red Team Guide's checklist puts several jobs there before any report is written: roll up the data, roll back every change made to systems, check that all the data was collected, draw the critical attack path, hold a technical review between the red team and the defenders, and brief the executives. The rollback matters as much as it did in [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) and [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11): a red team that leaves an account, a scheduled task or a service behind has left a real hole.

Culmination is also when the secret ends. TIBER-EU's closure phase brings both sides together: the red team's report, the blue team's view of the same weeks, a replay of the attack with both sides in the room, and then purple teaming on what was missed. CISA's assessment shows why the replay matters. Its red team kept access to legacy hosts that had no EDR for several months without being detected, and its report says many alerts that did fire were never reviewed. Neither fact is visible from one side alone.

### What to measure

A penetration test is scored by its findings. A red team operation is scored by the defenders' response to each step of a known attack, because that is what the board asked about. For each step the red team took:

- **Was it seen?** Did any control alert on it, or log it where a hunt would find it?
- **How fast?** The time from the action to the first alert: time to detect.
- **Did anyone act?** The time from the alert to a person looking at it, and what they decided: closed, escalated, contained.
- **Did the response beat the objective?** Was the attacker stopped before the flag, or after?

Dwell time ([Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2)) is the incident version of the same idea. In an exercise you can measure it exactly, because the red log says when every step happened.

### Worked example: score Operation LANTERN from the blue team's side

After the replay, the control cell matched each red log step to the first alert that really detected it (not just the nearest in time, as deconfliction did), with when it was triaged and what happened.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write blue.csv: the control cell's matching of each red log step to the blue team's first alert, triage and outcome (made-up data)
cat > blue.csv <<'CSV'
step,alert,alert_utc,triaged_utc,outcome
1,,,,
2,A-301,2026-12-01T14:11:20Z,2026-12-01T14:40:00Z,closed as a false positive
3,,,,
4,,,,
5,A-310,2026-12-01T19:02:00Z,2026-12-01T19:20:00Z,escalated
6,A-303,2026-12-01T17:31:40Z,2026-12-01T17:55:00Z,escalated
7,,,,
CSV
# Write metrics.py: per step, was it seen, how long until the alert and until a person looked; then the totals
cat > metrics.py <<'PY'
import csv
from datetime import datetime


def t(s):
    return datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ')


def mins(a, b):
    return round((t(b) - t(a)).total_seconds() / 60, 1)


red = {r['step']: r for r in csv.DictReader(open('redlog.csv'))}
seen = 0
for b in csv.DictReader(open('blue.csv')):
    r = red[b['step']]
    if b['alert']:
        seen += 1
        print(b['step'], r['technique'], 'seen by', b['alert'], 'after', mins(r['time_utc'], b['alert_utc']), 'min;',
              'triaged after', mins(b['alert_utc'], b['triaged_utc']), 'more;', b['outcome'])
    else:
        print(b['step'], r['technique'], 'NOT SEEN')
print('steps seen:', seen, 'of', len(red))
print('objective reached at', red['7']['time_utc'], '| first escalation at', '2026-12-01T17:55:00Z',
      '| containment of srv-07 at', '2026-12-01T19:40:00Z')
print('objective reached', mins(red['7']['time_utc'], '2026-12-01T19:40:00Z'), 'min before containment')
PY
# Score the operation from the blue team's side
python3 metrics.py
```

```text
1 T1566.002 NOT SEEN
2 T1059.001 seen by A-301 after 1.8 min; triaged after 28.7 more; closed as a false positive
3 T1071.001 NOT SEEN
4 T1087.002 NOT SEEN
5 T1021.002 seen by A-310 after 137.0 min; triaged after 18.0 more; escalated
6 T1003.001 seen by A-303 after 1.7 min; triaged after 23.3 more; escalated
7 T1039 NOT SEEN
steps seen: 3 of 7
objective reached at 2026-12-01T18:10:00Z | first escalation at 2026-12-01T17:55:00Z | containment of srv-07 at 2026-12-01T19:40:00Z
objective reached 90.0 min before containment
```

Three of seven steps were seen. Two of them were seen within two minutes, which says the detections work. The phishing, the first check-in and the account discovery were not seen at all: those are detection gaps to take into purple teaming. The SMB move was seen 137 minutes late.

The most important line is step 2. The SOC caught the PowerShell in under two minutes and then, half an hour later, closed it as a false positive. Had that alert been escalated, ws-041 could have been contained before the red team ever left it. That is not a detection gap; it is a triage gap, and the fix is in the runbook and the training, not in a rule. And the summary line answers the board: the flag was taken 90 minutes before containment. The answer is "no, not this time", followed by exactly which step would have changed it.

### Writing it up

The Red Team Guide's reporting items are an attack narrative, observations and findings, and a finalized attack diagram. [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s finding format still applies to each weakness, with one change of emphasis: the report is written for the defenders. A good red team report says, for each step, what the red team did (with time and ATT&CK ID), what the defenders saw and did, and what would have stopped it, in that order. It credits what worked: the two fast detections in LANTERN are findings too, because they tell Northstar what not to change. Every leg-up is listed, so that nobody reads "the red team got in" when the truth is "the red team was let in after phishing failed".

### Check your understanding

7. Step 2 was detected in under two minutes. Why does the report still count it as a gap?
8. Why is an operation scored per step rather than by whether the flag was taken?
9. Name two things that happen at culmination before the report is written, and say why each matters.

## Common mistakes

**Answering "is this us?" by the clock alone.** Deconfliction matches host and time against the red team's log. An alert that only shares a minute with the exercise is someone else's until shown otherwise.

**Telling the SOC more than the answer.** The trusted agent says "this alert is the exercise" and nothing about what else the red team is doing. Anything more ends the test of everything that comes after.

**Treating a timer, a fingerprint or a pipe name as a verdict.** Update services run on timers, many programs share a TLS fingerprint, and pipe names can be changed. Each is a lead that becomes strong only when several line up.

**Scoring the operation by the flag.** "They got the file" hides which steps were seen, which were caught fast, and which alerts were seen and dropped. Score every step from both sides.

**Leaving the red team's changes behind.** Roll back every account, task, file and setting at culmination, and keep the record that shows it, as [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11) asked.

## Try it

This exercise takes about 30 minutes. Everything runs in WSL2 Ubuntu in `~/m22lab/rt`, after the worked examples, which wrote the files the parts use. Nothing needs sudo or the network. Parts 2 and 3 are written.

**Part 1: How much jitter hides a timer?**

Purpose: see where the timer score stops working, and what that costs the attacker.

Do: add two machines on the same 60-second timer to a copy of the proxy log, one with 50% jitter and one with 90%, and score the copy.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/rt
# Write jitter.py: two more machines on 60-second timers, one with 50% jitter and one with 90% (fixed seed)
cat > jitter.py <<'PY'
import random
rnd = random.Random(7)
for src, low in (('10.20.30.98', 6), ('10.20.30.99', 30)):
    t = 8 * 3600 + 5
    while t < 16 * 3600:
        print('%02d:%02d:%02d %s %s %d' % (t // 3600, t // 60 % 60, t % 60, src, 'cdn-assets.example', 300 + rnd.randint(0, 24)))
        t += rnd.uniform(low, 60)
PY
# Add their lines to a copy of the proxy log
python3 jitter.py | cat proxy.log - > proxy2.log
# Score the copy and show the header and the three timers to the same destination
python3 beacons.py proxy2.log | grep -E '^source|cdn-assets'
```

Expected: three rows to `cdn-assets.example`: the original agent and the 50% machine marked `TIMER`, the 90% machine not. Then answer: what did the operator of the 90% machine pay for hiding, and which other sign from this lesson would still find it?

**Part 2: Deconflict two more alerts**

Purpose: practice the control cell's answer, and its limits.

Do: for each of these alerts, write the answer the trusted agent gives the SOC, one line each, using only `redlog.csv`. A-305 at 2026-12-01T16:52:00Z on srv-07, "Admin share logon from a workstation". A-306 at 2026-12-01T18:30:00Z on fs-02, "Large read from the finance share".

Expected: two lines, each either "exercise" or "not the exercise, handle as real", with the red log step or the reason.

**Part 3: Plan a different operation**

Purpose: practice the papers that come before the first action.

Do: Northstar's board now asks whether an insider with ordinary access could take customer data out without being noticed. Write a threat profile (five lines: who, goal, first step, two ATT&CK techniques with IDs, tempo), one flag, two forbidden actions for the ROE, and a three-sentence CONOPS.

Expected: a profile that describes an insider rather than an outside group, a flag both sides could score, and limits that protect real customer data.

## Summary

- A red team emulates a chosen threat against people, processes and technology without the defenders knowing, to answer whether the organization would notice and stop it; a penetration test finds holes; purple teaming fixes detections with both sides in the room.
- A control cell, with trusted agents inside the organization, can stop the test and answers one question for the SOC: is this the exercise? Deconfliction works only from a complete red team log, matched by host and time.
- Before the first action come the rules of engagement, a threat profile, a CONOPS and concrete flags; leg-ups keep a stuck operation going and are always reported.
- C2 is designed to survive: agents check in on a timer with jitter, through redirectors and well-categorized domains, so that one block costs one piece.
- Defenders find C2 by its timing, its TLS fingerprint, its named pipes and its memory; each is a lead, and leads that line up make a case.
- At culmination the red team rolls back its changes and both sides replay the operation; the report scores every step by whether it was seen, how fast, and what was done.

### Key terms

- **Control cell:** The small group, also called the white cell or control team, that runs a red team operation, referees between the red team and the defenders, and can stop the test.
- **Trusted agent:** A person inside the organization who knows about the operation, keeps it secret and answers questions for the control cell.
- **Threat profile:** The description of the adversary a red team will act as: its goals, first steps, techniques and tempo.
- **Deconfliction:** Separating red team activity from real-world activity, usually by checking an alert against the red team's activity log.
- **Redirector:** A machine between a C2 agent and its server that passes the agent's traffic on and hides where the server is.
- **JA4 fingerprint:** FoxIO's three-part fingerprint of a TLS ClientHello, which identifies how the client software builds its handshake.
- **Culmination:** The end of a red team operation, when its objectives are reached, its time runs out or it is stopped, followed by rollback, data roll-up, a technical review and the report.

## Check your answers

1. **The same minute on a different host is a coincidence until shown otherwise.** If the control cell says "that's us", the SOC stops working on what may be a real attacker. Deconfliction needs the host and the time to match the red team's log.
2. **The defenders don't know about a red team operation.** Someone has to be able to stop it, answer the SOC's questions and tell the exercise from a real attack, and in a penetration test the defenders usually know already.
3. **That phishing failed: the defenses held at that step.** The report lists the leg-up, so nobody reads the later access as something phishing achieved.
4. **Redirectors are built so that losing one doesn't end the operation.** Other redirectors, other domains or other tiers may still reach the same server, as in CISA's assessment, where one block cut off six servers but not the red team.
5. **What the destination is, which process made the connections, and whether that software belongs on that machine.** A known list of legitimate timers removes most of them before anyone is alerted.
6. **The rule looks for default names, and `winsock_0c2f` is not one.** The maker check looks at which program made the pipe, and `dllhost.exe` is not on the list of usual pipe makers, whatever the pipe is called.
7. **The alert fired in time but was closed as a false positive.** The detection worked and the triage did not; containing ws-041 then would have stopped everything after step 2.
8. **The flag alone says only whether the last step succeeded.** Per-step scoring shows which detections worked, which steps were missed entirely and which alerts were seen and dropped, which is what the defenders can fix.
9. **Any two of: rolling back changes, so no real hole is left; rolling up and checking the data, so the report rests on complete evidence; drawing the attack path; the technical review with the defenders; the executive brief.**

**Try it answers.**

1. The real run printed the original agent (54 s, 0.06, `TIMER`), 10.20.30.98 with 90% jitter (897 connections, 32 s, 0.44, not a timer) and 10.20.30.99 with 50% jitter (647 connections, 44 s, 0.16, `TIMER`). **The 90% machine's operator paid in predictability and in noise: check-ins as often as every 6 seconds, 897 connections in a day where the 20% agent needed 531. Its sizes still stray only 2%, its destination is still rare, and its TLS fingerprint and named pipes have not changed.**
2. **A-305 is the exercise: srv-07 is step 5's target, 7 minutes after step 5 (SMB lateral movement). A-306 is not the exercise by the 15-minute rule: fs-02 is step 7's target, but 20 minutes after it. The trusted agent says so, and the SOC handles it as real; if the red team's log was late or incomplete, the control cell has to find out, not guess.**
3. **For example: who: an employee in customer support with ordinary access; goal: take customer records out to sell; first step: queries through the normal support tool; techniques: T1213 Data from Information Repositories and T1567 Exfiltration Over Web Service; tempo: slow, during working hours. Flag: copy a planted file of made-up customer records to a personal web storage account the control cell set up. Forbidden: touching real customer records; using any account but the one the control cell issued. CONOPS: three sentences naming the question, the insider being played and the dates.**

## Sources and further reading

Sources and facts checked as of December 8, 2026. The web pages were read again on December 21, 2026; the SigmaHQ rule, the JA4 specification and README, and RITA's default configuration were read as raw files from GitHub. Every log line, host, person and alert in the blocks is made up.

- NIST CSRC, [Glossary: red team](https://csrc.nist.gov/glossary/term/red_team), citing CNSSI 4009-2022.
- Joe Vest and James Tubberville, [Red Team Guide: Definitions](https://redteam.guide/docs/definitions): red teaming, penetration testing, control cell (white cell), trusted agent, deconfliction, rules of engagement, OPSEC, threat profile, threat emulation, C2; and the [Red Team Checklist](https://redteam.guide/docs/checklists/red-team-checklist/): threat infrastructure in tiers with redirectors, culmination and closeout, reporting.
- European Central Bank, [TIBER-EU framework](https://ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf) (January 2025): phases, the control team and its power to halt, the blue team excluded, flags, leg-ups, 12 weeks of active testing at minimum; [Red Team Test Plan Guidance](https://ecb.europa.eu/pub/pdf/annex/ecb.tiber_red_team_test_plan_guidance_2025.en.pdf): scenarios with threat actor and ATT&CK TTPs, indicators shared with the control team in advance; [news of the update](https://www.ecb.europa.eu/press/intro/news/html/ecb.mipnews250211.en.html) (February 11, 2025): purple teaming made mandatory, White Team renamed Control Team.
- TryHackMe, [Red Team Engagements](https://tryhackme.com/room/redteamengagements) (a premium room; its task list names the concept of operations, resource, operations and mission plans).
- CISA, [AA24-326A: Enhancing Cyber Resilience: Insights from CISA Red Team Assessment of a US Critical Infrastructure Sector Organization](https://cisa.gov/news-events/cybersecurity-advisories/aa24-326a): trusted agents, the C2 design, the blocked domain and six SCCM servers, legacy hosts without EDR, unreviewed alerts.
- MITRE ATT&CK, [T1090.002 Proxy: External Proxy](https://attack.mitre.org/techniques/T1090/002/) (version 1.3) and [T1583.001 Acquire Infrastructure: Domains](https://attack.mitre.org/techniques/T1583/001/) (version 1.4).
- Fortra, Cobalt Strike user guide, [Asynchronous and Interactive Operations](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/post-exploitation_asynch-interactive.htm): check-ins, sleep, jitter and its example, interactive mode; Cobalt Strike blog, [Learn Pipe Fitting for all of your Offense Projects](https://www.cobaltstrike.com/blog/learn-pipe-fitting-for-all-of-your-offense-projects): the default pipe names and what changes them.
- [Mythic documentation](https://docs.mythic-c2.net/): the server, payload types and C2 profiles in separate containers; SpecterOps, [Apollo sleep command](https://docs.specterops.io/mythic-agents/apollo-docs/documentation-payload/apollo/commands/sleep): interval and jitter.
- SigmaHQ, [CobaltStrike Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike.yml) (modified 2022-10-31): the selections used in the pipe block, Sysmon event IDs 17 and 18.
- FoxIO, [JA4+ README](https://github.com/FoxIO-LLC/ja4) (examples table, licensing) and [JA4 technical details](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md): the algorithm and the worked example rebuilt in the JA4 block.
- Active Countermeasures, [RITA](https://github.com/activecm/rita), `default_config.hjson`: the four beacon subscores and their default weights.
- MDSec (Dominic Chell), [How I Met Your Beacon, part 2: Cobalt Strike](https://www.mdsec.co.uk/2022/07/part-2-how-i-met-your-beacon-cobalt-strike/), analysis of Cobalt Strike 4.6.1: memory permissions, unbacked memory, the sleeping thread, the sleep mask; Elastic, [Detecting Cobalt Strike with memory signatures](https://www.elastic.co/blog/detecting-cobalt-strike-with-memory-signatures).

---

Previous: [Python automation in the lab](22-20_python-automation-in-the-lab.md) (Lesson 22.20)

[Module 22 overview](00_Module_overview.md)

Next: [Mission 22](99_Mission.md)
