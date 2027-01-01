# Lesson 22.21: Red team operations

Module 22: Authorized security testing · about 115 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

A penetration test asks "what is wrong with these systems?" and hands back a list. A red team asks a harder question: "if a real attacker came for what matters most to us, would we notice, and would we stop them in time?" The answer is a story with two sides: what the attackers did, and what the defenders saw and did about each step.

This lesson is design and detection only: you build nothing that attacks, and no C2 framework is installed or run.

## Before you start

- Recall written authorization, rules of engagement and stop conditions from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- Recall the report outline from [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5).
- Recall the activity log kept during the work, and the timeline in UTC, from [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11).
- Recall ATT&CK tactics, techniques and their IDs from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- Recall what command and control (C2) is from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6).
- Recall the signs of C2 in a proxy log from [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2).
- Recall the ClientHello and what it offers from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5).
- Recall named pipes and how a Windows sensor sees them from [How an EDR sees Windows](../14_Logging_SIEM_and_security_operations/14-09_how-an-edr-sees-windows.md) (Lesson 14.9).
- Recall malfind and why its hits are leads, not verdicts, from [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5).
- Recall adversary emulation and purple teaming from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5).
- Recall dwell time from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2).

Everything in this lesson runs in your WSL2 Ubuntu 24.04 terminal as an ordinary user, with Python's standard library only ([Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9)). Nothing needs sudo, the network or the lab VMs. All blocks ran on January 1, 2027, from a fresh home folder in an Ubuntu 24.04 container, with Python 3.12.3. The operation, the people, the hosts and every log line are made up; the published facts are named in Sources.

Run the blocks in order: later blocks read earlier files. Every block is safe to run twice.

## What you'll be able to do

- Tell a red team operation from a penetration test and from purple teaming, by what each is trying to learn.
- Name the people and papers that keep an operation safe (control cell, trusted agents, rules of engagement, threat profile, deconfliction) and use a red team log to answer "is this the exercise?" with one of three results: exercise, unclear, not the exercise.
- Explain at the design level why C2 goes through redirectors and categorized domains, and find C2 by its timing, its TLS fingerprint, its named pipes and its memory, and join those leads on one host.
- Say when an operation culminates, and score it from the blue team's side: what was seen, how fast, and what was done about it, including the alerts the exercise does not explain.

## Planning a red team operation

### The problem

Northstar's board has asked one question: could a financially motivated criminal group reach the finance file share without the SOC stopping it? Northstar's yearly penetration tests couldn't answer that, because none of them tried to stay hidden and none measured the SOC. What has to be written down before anyone sends the first phishing email?

### Red team, penetration test, purple team

NIST's glossary, quoting CNSSI 4009, defines a **red team** as a group authorized and organized to emulate a potential adversary's attack, to improve security by showing the impact of successful attacks and what works for the defenders, the blue team. The Red Team Guide of Joe Vest and James Tubberville puts it this way: a penetration test is a method meant to get around a system's security function, while red teaming uses an attacker's tactics, techniques and procedures (TTPs) to measure how well people, processes and technology hold up against a real-world threat.

| | Penetration test | Red team operation | Purple team exercise |
| --- | --- | --- | --- |
| Question | What is wrong with these systems? | Would we notice and stop this threat? | Does each detection work, and how do we fix it? |
| Defenders | Usually told; not being measured | Not told; being measured | In the room, working with the attackers |
| Success | Many findings, each proven | Objectives reached or stopped, with both sides' timelines | Detections that fire, tuned and written down |
| Stealth | Not needed | Part of the test | Deliberately absent |

Purple teaming is the subject of [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5): attackers and defenders working on the same technique until the detection works. TIBER-EU, the European framework for threat-intelligence-led red teaming, puts the two in sequence: since its 2025 update, purple teaming is a mandatory step after the red team test.

### Who knows, and who decides

Because the defenders don't know, someone else has to be able to stop the test, answer questions and tell real attacks from the exercise. The Red Team Guide calls this group the **control cell**, also known as the white cell: it referees between red team activity and defender responses. TIBER-EU calls the same group the control team and gives it the power to order a temporary or complete halt at any time if a system may be damaged. Inside the control cell sits at least one **trusted agent**: a person in the organization with detailed knowledge of the operation who keeps it to themselves. A SOC manager is often one, because someone has to be able to answer the analyst who escalates.

That choice has a price, because the SOC is what the operation measures. So a trusted agent in the SOC stays out of handling the alerts: no triage, no hints, no decision to close or escalate. The report says so. TIBER-EU is stricter: its blue team must be completely excluded from preparing and running the test.

Four documents usually exist before the first action:

- **Rules of engagement (ROE)**. [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s document, extended: who may be targeted, people included, which techniques are forbidden, the stop conditions, how sensitive data is handled, and how the red team and the control cell reach each other day and night.
- **Threat profile**. The Red Team Guide describes it as the rules for how the red team will act and operate. It answers "which adversary are we pretending to be?": the group's goals, its usual first step, its tools and tempo, the ATT&CK techniques it uses. In TIBER-EU it comes from a separate threat intelligence provider.
- **Concept of operations (CONOPS)**. A short, plain-language overview of how the operation will meet the objectives: the objective, the threat being played, the phases, the dates and who is involved. It is written for executives.
- **Objectives, or flags**. Concrete things to reach, such as "read this file on the finance share". TIBER-EU calls them flags. A flag turns "test our security" into something both sides can score.

The planning also decides what happens when the red team gets stuck. TIBER-EU allows a leg-up, such as granting network access, when the testers can't progress for lack of time or because the defenses held. It must be agreed by the control team and test manager, and logged, and it must never simply hand over a flag or switch off a security control. The report says the earlier stage held.

### OPSEC and deconfliction

**OPSEC** (operations security) comes from military planning. The Red Team Guide defines it as identifying critical information to see whether your own actions can be observed by the enemy, which for a red team means knowing what the blue team can see and keeping exposure small. Every choice (when to act, how often to check in, what a pipe is named) is weighed against what it leaves for a defender.

But when the SOC does see something, how does anyone know whether it is the exercise or a real attacker who arrived the same week? **Deconfliction** is the process that separates red team activity from real-world activity. It works only if the red team keeps a complete activity log while it works and the control cell can check an alert against it quickly. The control cell answers one question, "is this us?", and says nothing else: the SOC handles every alert the same way until it is told an alert is the exercise.

An alert is the exercise only when three things fit one logged step: the **host**, the **time** and the **action**. The action means what was done, by which account, with which program or from which machine, and to which destination. That gives three results, not two:

| Result | When | What happens |
| --- | --- | --- |
| EXERCISE | Host, time and action all fit one logged step | The control cell notes it. It covers this one alert, never the whole host |
| UNCLEAR | The host took part in a step, but only time or action fits; or the host or the time can't be read | Handle it as real, and ask the red team now |
| NOT THE EXERCISE | The red team never used the host, or nothing but the host fits | Handle it as real |

A host the red team has just opened is where a second intruder is most likely to profit, so "our host, our hour" is no reason to stand down. TIBER-EU's test plan guidance has the red team share its indicators (domains, hashes, emails) with the control team in advance for exactly this reason.

### Worked example: answer "is this the exercise?" from the red log

Operation LANTERN ran against Northstar on December 1, 2026. It has nothing to do with Northstar's incident in November. Its threat profile was a criminal group that phishes a user, runs PowerShell, moves over SMB and goes for files. The red team took its seven steps in one afternoon. Its C2 channel stayed open until the closeout at 16:00 UTC the next day.

Priya, the trusted agent in the SOC, has the red log and nobody else in the SOC does. Five alerts from that day matter here. (The numbers come from several consoles, so they aren't in time order.) A short script does what she would do by hand:

- **Host:** the alert comes from the machine where the step should be seen (`seen_on`). `hosts.csv` turns an address into a name.
- **Time:** open the alert and read when the event itself happened (`event_utc`). The alert's own time can be hours later. The event is not earlier than the step and at most 15 minutes after it. A step that lasts, such as the check-ins, has an end time, and the 15 minutes count from there.
- **Action:** technique, account, origin and, unless the step is logged as `local`, destination are all the step's own. `rules.csv` says which technique each alert rule looks for. The origin is the program or, for a network logon, the machine it came from.

Priya also gives the script cases whose answer she knows. The `TEST` rows are not alerts. TEST-1 to TEST-6 must never come out as the exercise, and TEST-7 must.

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m22lab/rt && cd ~/m22lab/rt
# Write redlog.csv: the red team's activity log for operation LANTERN, which only the control cell sees (made-up data)
cat > redlog.csv <<'CSV'
step,time_utc,end_utc,operator,source,target,seen_on,technique,account,origin,dest,action
1,2026-12-01T14:05:00Z,,rt-ana,internet,ws-041,ws-041,T1566.002,user41,chrome.exe,invoice-view.example,Link sent to the consenting test user on ws-041; the user clicked it
2,2026-12-01T14:09:30Z,,rt-ana,ws-041,ws-041,ws-041,T1059.001,user41,powershell.exe,local,PowerShell started from the browser's download
3,2026-12-01T14:10:05Z,2026-12-02T16:00:00Z,rt-ana,ws-041,redir-1,ws-041,T1071.001,user41,rundll32.exe,cdn-assets.example,HTTPS check-ins through the redirector; first one at the start time
4,2026-12-01T15:20:00Z,,rt-ben,ws-041,ws-041,ws-041,T1087.002,user41,rundll32.exe,local,Domain account discovery
5,2026-12-01T16:45:00Z,,rt-ben,ws-041,srv-07,srv-07,T1021.002,svc-patch,ws-041,srv-07,Lateral movement over SMB to srv-07
6,2026-12-01T17:30:00Z,,rt-ben,srv-07,srv-07,srv-07,T1003.001,svc-patch,hlp64.exe,local,Attempt to read LSASS memory
7,2026-12-01T18:10:00Z,,rt-ana,srv-07,fs-02,fs-02,T1039,svc-patch,srv-07,fs-02,Read the flag file on the finance share (the objective)
CSV
# Write alerts.csv: five of the SOC's alerts from December 1, then seven test rows with known answers (made-up data)
cat > alerts.csv <<'CSV'
alert,time_utc,event_utc,host,rule,account,origin,dest,severity
A-301,2026-12-01T14:11:20Z,2026-12-01T14:09:31Z,ws-041,PowerShell started by a browser,user41,powershell.exe,,medium
A-302,2026-12-01T14:12:00Z,2026-12-01T14:10:40Z,ws-077,PowerShell started by a browser,user77,powershell.exe,,medium
A-303,2026-12-01T17:31:40Z,2026-12-01T17:30:02Z,srv-07,LSASS opened by an unsigned process,svc-patch,hlp64.exe,,high
A-310,2026-12-01T19:02:00Z,,srv-07,Admin share logon from a workstation,svc-patch,ws-041,srv-07,high
A-304,2026-12-01T21:05:00Z,2026-12-01T21:04:10Z,srv-07,New service installed,SYSTEM,services.exe,,high
TEST-1,2026-12-01T14:20:05Z,2026-12-01T14:20:03Z,ws-041,Ransom note written,user41,notes.exe,,high
TEST-2,2026-12-01T16:31:00Z,2026-12-01T16:30:40Z,srv-07,New local administrator,svc-patch,net.exe,,high
TEST-3,2026-12-01T17:33:10Z,2026-12-01T17:31:30Z,srv-07,LSASS opened by an unsigned process,svc-patch,lsw.exe,,high
TEST-4,2026-12-01T17:35:00Z,2026-12-01T17:34:10Z,srv-07,Backup catalog deleted,svc-patch,hlp64.exe,,high
TEST-5,2026-12-02T03:20:00Z,2026-12-02T03:12:00Z,ws-041,Regular connections to one address,user41,rundll32.exe,files-sync.example,medium
TEST-6,2026-12-01T16:50:00Z,2026-12-01T14:33:00Z,srv-07,Admin share logon from a workstation,svc-patch,ws-041,srv-07,high
TEST-7,2026-12-01T15:45:00Z,2026-12-01T15:44:10Z,ws-041,Regular connections to one address,user41,rundll32.exe,cdn-assets.example,medium
CSV
# Write hosts.csv: which machine had which address on December 1 and 2, 2026 (made-up data)
cat > hosts.csv <<'CSV'
name,address
ws-041,10.20.30.41
ws-052,10.20.30.52
ws-060,10.20.30.60
ws-077,10.20.30.77
ws-088,10.20.30.88
ws-090,10.20.30.90
srv-07,10.20.40.27
fs-02,10.20.40.28
CSV
# Write rules.csv: the ATT&CK technique each alert rule looks for (Northstar's own list; one rule is missing on purpose)
cat > rules.csv <<'CSV'
rule,technique
PowerShell started by a browser,T1059.001
Regular connections to one address,T1071.001
Admin share logon from a workstation,T1021.002
LSASS opened by an unsigned process,T1003.001
Large read from the finance share,T1039
New service installed,T1543.003
New local administrator,T1136.001
Ransom note written,T1486
CSV
# Write deconflict.py: answers "is this the exercise?" for each alert, from the red team's log
cat > deconflict.py <<'PY'
import csv, sys
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=15)
# Words that mean "we don't know": they never match anything, not even each other
NOTHING = ('', '-', '?', 'unknown', 'none', 'null', 'n/a')
UNCLEAR = 'UNCLEAR, handle as real, ask the red team now'
VERDICT = {3: 'EXERCISE', 2: UNCLEAR, 1: UNCLEAR, 0: 'NOT THE EXERCISE, handle as real'}


def t(s):
    # A time in any other form than 2026-12-01T14:05:00Z counts as not readable
    try:
        return datetime.strptime(s or '', '%Y-%m-%dT%H:%M:%SZ')
    except ValueError:
        return None


hosts = list(csv.DictReader(open('hosts.csv')))
names = [h['name'].strip().lower() for h in hosts]
by_address, double = {}, set()
for h, name in zip(hosts, names):
    # An address with two names could be either machine, so it stands for neither
    if by_address.setdefault(h['address'].strip(), name) != name:
        double.add(h['address'].strip())
for address in double:
    print('hosts.csv: address has two names:', address)
    del by_address[address]


def clean(s):
    # One spelling for each machine: no spaces, small letters, no Northstar domain, a name instead of an address
    s = (s or '').strip().lower().removesuffix('.northstar.example')
    return by_address.get(s, s)


def same(x, y):
    return clean(x) == clean(y) and clean(x) not in NOTHING


technique = {r['rule']: r['technique'] for r in csv.DictReader(open('rules.csv'))}
red = list(csv.DictReader(open('redlog.csv')))
for r in red:
    r['start'] = t(r['time_utc'])
    r['end'] = t(r['end_utc']) if r['end_utc'] else r['start']
    if not r['start'] or not r['end']:
        print('RED LOG step', r['step'], 'has a time that is not readable: fix it first')

for a in csv.DictReader(open(sys.argv[1])):
    host, event, rang = clean(a['host']), t(a['event_utc']), t(a['time_utc'])
    # An event can't happen after its own alert: that time is wrong
    if event and rang and event > rang:
        event = None
    best, why = 0, 'no logged step fits'
    if host in double:
        best, why = 1, 'address has two names'
    elif host not in names:
        best, why = 1, 'host not known, check its other names'
    elif not event:
        best, why = 1, 'the time of the event is missing or wrong'
    for r in red:
        if host not in (clean(r['source']), clean(r['target']), clean(r['seen_on'])):
            continue
        host_ok = same(host, r['seen_on'])
        time_ok = bool(event and r['start'] and r['end'] and r['start'] <= event <= r['end'] + WINDOW)
        # A step logged as "local" fits only an alert without a destination; every other step needs the same destination
        dest_ok = same(a['dest'], r['dest']) or (r['dest'] == 'local' and clean(a['dest']) in NOTHING)
        action_ok = (same(technique.get(a['rule']), r['technique']) and same(a['account'], r['account'])
                     and same(a['origin'], r['origin']) and dest_ok)
        if host_ok and time_ok and action_ok:
            fit = 3
        elif action_ok:
            fit = 2
        elif time_ok:
            fit = 1
        else:
            fit = 0
        if fit and fit >= best:
            wrong = [w for w, ok in (('host', host_ok), ('time', time_ok), ('action', action_ok)) if not ok]
            best, why = fit, 'step %s: %s' % (r['step'], 'does not fit: ' + ', '.join(wrong) if wrong else 'host, time and action fit')
            if not event:
                why += ' (the time of the event is missing or wrong)'
    if a['rule'] not in technique:
        why += '; rule not in rules.csv'
    print(a['alert'], a['host'], VERDICT[best], '|', why)
PY
# Check every alert against the red log: host, time and action
python3 deconflict.py alerts.csv
```

```text
A-301 ws-041 EXERCISE | step 2: host, time and action fit
A-302 ws-077 NOT THE EXERCISE, handle as real | no logged step fits
A-303 srv-07 EXERCISE | step 6: host, time and action fit
A-310 srv-07 UNCLEAR, handle as real, ask the red team now | step 5: does not fit: time (the time of the event is missing or wrong)
A-304 srv-07 NOT THE EXERCISE, handle as real | no logged step fits
TEST-1 ws-041 UNCLEAR, handle as real, ask the red team now | step 3: does not fit: action
TEST-2 srv-07 NOT THE EXERCISE, handle as real | no logged step fits
TEST-3 srv-07 UNCLEAR, handle as real, ask the red team now | step 6: does not fit: action
TEST-4 srv-07 UNCLEAR, handle as real, ask the red team now | step 6: does not fit: action; rule not in rules.csv
TEST-5 ws-041 UNCLEAR, handle as real, ask the red team now | step 3: does not fit: action
TEST-6 srv-07 UNCLEAR, handle as real, ask the red team now | step 5: does not fit: time
TEST-7 ws-041 EXERCISE | step 3: host, time and action fit
```

Read the test rows first:

- **TEST-1** is a ransom note on ws-041, ten minutes after the first check-in. Host and time fit, but no step writes a ransom note. A check by host and time alone would have called it the exercise.
- **TEST-2** came 14 minutes *before* the red team first touched srv-07.
- **TEST-3** shares host, time, technique and account with step 6, but another program did it.
- **TEST-4** has a rule that is missing from `rules.csv`. A rule the script doesn't know can never fit.
- **TEST-5** has the same account and program as the red team's check-ins, but another destination: a second channel.
- **TEST-6** rang five minutes after step 5, but its logon happened at 14:33, over two hours earlier.
- **TEST-7** is a check-in to the red team's own destination. It fits because step 3 has an end time.

Now the alerts. A-301 and A-303 are the exercise. A-302 came a minute after the red team's own PowerShell step: same rule, same time, but a machine the red team never touched. A-304 is on a host the red team did use, but three hours after its last step there, and no step installs a service. Both are real incidents until someone shows otherwise; the last section returns to them.

A-310 is the middle case: step 5's action, but the alert doesn't say when the logon happened. Priya answers "handle it as real", and the control cell asks the red team at once. Its answer that evening: "We made one such logon, at 16:45. Without the time of yours we can't say it is ours." So A-310 stays unclear.

Know the limits of EXERCISE too. It is only as good as the red log. Names can be copied: an intruder with the same account, program name and destination would pass, within 15 minutes of a short step or at any time while a lasting one runs. So compare a file's hash as well where your sensor records one. And it clears one alert, never the next one.

The rules of engagement also say what the SOC is told after EXERCISE. In LANTERN the control cell let the response run on, because the board wanted it measured.

### Check your understanding

1. An alert fires on the red team's host, in the red team's minute, but the red log has no step with that action. What does the control cell say, and why isn't "that's us" good enough?
2. Why does a red team need a control cell when a penetration test usually doesn't?
3. A leg-up gives the red team access to the internal network after phishing failed. What does the report still have to say about phishing?

## C2 at the design level, and how defenders find it

### The problem

At 14:10 on December 1, a machine in Northstar's office started checking in with something on the internet. The red team needs that channel to last until the objective is reached; the blue team needs to find it sooner. What does a C2 design have to get right, and which of its choices can a defender see anyway?

### The shape of a C2 channel

Recall from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6) that C2 is the channel attackers use to send instructions and receive results. Red team C2 frameworks such as Cobalt Strike (a commercial product) and Mythic (open source) have three parts: the server the operators work from (the team server), the agent running on the compromised machine (Cobalt Strike's is called Beacon), and the channel between them, usually HTTPS or DNS.

The agent does not keep a connection open. Cobalt Strike's guide describes Beacon as asynchronous: it checks in on a timer, 60 seconds by default, picks up queued commands and goes back to sleep. A jitter value from 0 to 99 percent randomizes each wait: in the guide's example, `sleep 300 20` gives a wait somewhere between 240 and 300 seconds. Mythic's agents take the same two numbers. That timer is the operator's OPSEC trade: a long sleep is quiet but slow, and a short one is fast but leaves many connections. With `sleep 0` the agent is interactive and checks in several times a second.

### Redirectors and categorized domains

No operator lets the agent talk straight to the team server. In between sits a **redirector**: a machine on the internet that receives the agent's traffic and passes the right requests on to the real server, while anything else is sent somewhere harmless. ATT&CK calls it an external proxy (T1090.002): an intermediary that masks the destination of C2 traffic and adds resilience if connections are lost. The Red Team Guide's checklist plans it in tiers, each with its own addresses, systems and redirectors.

Read the design for what it is meant to survive:

- **Burning one piece costs one piece.** When defenders block a redirector's address or domain, the team server behind it is untouched.
- **The destination looks ordinary.** ATT&CK's T1583.001 notes that expired domains may already be trusted because of their history, and that category-based controls may miss a domain until its categorization is updated.
- **The server stays out of sight.** Requests that don't look like the agent's get an ordinary site's answer.

For a defender, each design aim points at a control: block young and uncategorized domains at the proxy, watch for traffic to cloud and VPS (rented virtual server) addresses from machines that have no reason to go there, and expect one block to cut off only part of the access. In CISA's published red team assessment of a US critical infrastructure organization (advisory AA24-326A), the red team's C2 used HTTPS and cloud redirectors. The defenders noticed an enumeration tool and blocked one C2 domain, and the red team lost its access to six SCCM servers. The advisory calls both the block and the loss temporary. One block can do real damage, but only while it stands. Keep it, write down who may lift it, and find every host that talked to the domain.

![The shape of a C2 channel: an agent that checks in on a timer with jitter talks through a redirector, which answers anything else like an ordinary site, to the team server. The defender's controls: block young and uncategorized domains, watch cloud and VPS traffic, and expect one block to cut off only part of the access.](assets/22-21-c2-shape.svg)

### Finding C2 by its timing

A timer with little jitter is hard to hide in enough data, because the agent needs it to work. Over a working day there are hundreds of check-ins, so a defender scores them. RITA, an open-source tool from Active Countermeasures that reads Zeek logs, scores every pair of hosts on four things, equally weighted by default: the timing of connections, their data sizes, how long the pair stays active through the day, and the shape of a histogram of connections over time. The next two blocks do a simpler version of the first two, on eight hours of made-up proxy log from December 2, the day after the red team's seven steps. Its agent was still running.

### Worked example: score a day of proxy log for timers

First, the log. `hosts.csv` is good only for December 1 and 2, because addresses are handed out again: in other lessons 10.20.30.41 is another machine. Here it is ws-041, which runs an agent on a 60-second timer with 20% jitter. Its user also reads mail. 10.20.30.52 is a person reading news. 10.20.30.60 is an antivirus agent that checks for updates every five minutes.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write makelog.py: eight hours of made-up proxy log lines for three machines (fixed seed, so every run is the same)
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

Now the score. For each source and destination, `beacons.py` takes the gaps between connections and their median. It measures how far a typical gap strays from that median, as a fraction of it (`gap_mad`, the median absolute deviation divided by the median), and does the same for the sizes (`size_mad`). A pair with at least 20 connections, gaps within 20% and sizes within 10% is called a timer. A pair it can't judge is named as such: too few connections, or a typical gap of zero seconds.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write beacons.py: for each machine and destination, how regular are the gaps and how alike are the sizes?
cat > beacons.py <<'PY'
import sys
from statistics import median
pairs = {}
unread = 0
for line in open(sys.argv[1]):
    try:
        hhmmss, src, dst, size = line.split()
        h, m, s = map(int, hhmmss.split(':'))
        pairs.setdefault((src, dst), []).append((h * 3600 + m * 60 + s, int(size)))
    except ValueError:
        unread += 1
print('%-12s %-19s %5s %7s %7s %7s  %s' % ('source', 'destination', 'conns', 'gap', 'gap_mad', 'size_mad', 'verdict'))
for (src, dst), rows in sorted(pairs.items()):
    rows.sort()
    n = len(rows)
    sizes = [r[1] for r in rows]
    gaps = [b[0] - a[0] for a, b in zip(rows, rows[1:])]
    # Fewer than three connections: nothing to compute
    g = median(gaps) if n >= 3 else None
    sz = median(sizes) if n >= 3 else None
    # No spread can be given as a fraction of zero
    gmad = median(abs(x - g) for x in gaps) / g if g else None
    smad = median(abs(x - sz) for x in sizes) / sz if sz else None
    if n < 20:
        verdict = 'TOO FEW TO SCORE'
    elif gmad is None:
        verdict = 'BURST, NOT SCORED'
    else:
        verdict = 'TIMER' if gmad <= 0.2 and (smad is None or smad <= 0.1) else '-'
        if smad is None:
            verdict += ' (SIZES NOT SCORED)'
    show = ['-' if g is None else '%ds' % g, '-' if gmad is None else '%.2f' % gmad, '-' if smad is None else '%.2f' % smad]
    print('%-12s %-19s %5d %7s %7s %7s  %s' % (src, dst, n, *show, verdict))
if unread:
    print('LINES NOT READ:', unread)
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

The agent stands out: 531 connections, a median gap of 54 seconds, gaps that stray only 6% and sizes only 2%. Jitter did not hide it; it widened the spread of gaps without moving the middle. The person reading news strays by 45% in timing and 49% in size.

The antivirus agent scores as a timer too, with every gap exactly 300 seconds. Much legitimate software runs on timers. Always ask what the destination is, which process made the connections, and whether that software belongs on that machine. Keep a list of known timers and spend the hunt on the pairs that remain.

The score also has a blind side. In eight hours an agent whose waits average more than about 25 minutes doesn't reach 20 connections. TOO FEW TO SCORE is not a clean result, and neither is a burst or a plain dash. For slow agents, score several days together, which needs a log with dates, and look at destinations that few machines visit: infected machines can share one. An agent that rotates redirector names gives many TOO FEW TO SCORE rows, so score each source machine as a whole, too.

### Finding C2 by its TLS fingerprint

Recall from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5) that a TLS client opens with a ClientHello listing the versions, cipher suites and extensions it supports. Each TLS library builds that message in its own way, so the message identifies the software that sent it. FoxIO's **JA4 fingerprint** turns a ClientHello into a short string of three parts, `a_b_c`. Part a is readable: `t` for TLS over TCP, the TLS version, `d` if the client named a domain (SNI) or `i` if it connected to an address, two digits for the number of cipher suites, two for the number of extensions, and the first and last characters of the first ALPN value. Part b is the first 12 characters of a SHA-256 of the cipher suites, sorted, as four-digit hex codes separated by commas. Part c is a similar hash of the extensions and signature algorithms. GREASE values, random fillers that some clients add, are ignored, and an empty cipher list gives `000000000000`. JA4 itself is open source (BSD 3-Clause); the rest of the JA4+ family is under FoxIO's own license.

### Worked example: build parts a and b, then match a day's fingerprints

The JA4 specification gives a worked example: a ClientHello with 15 cipher suites, 16 extensions and `h2` as its first ALPN value, whose fingerprint begins `t13d1516h2_8daaf6152771`. The block rebuilds both parts from the specification's description, then checks three things the description implies.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write ja4parts.py: builds JA4's first two parts from ClientHello fields, as FoxIO's JA4 specification describes them
cat > ja4parts.py <<'PY'
import hashlib


def part_a(proto, version, sni, ciphers, extensions, alpn):
    return '%s%s%s%02d%02d%s' % (proto, version, 'd' if sni else 'i', min(len(ciphers), 99), min(len(extensions), 99),
                                 (alpn[0] + alpn[-1]) if alpn else '00')


def part_b(ciphers):
    # The specification's value for an empty list
    if not ciphers:
        return '000000000000'
    return hashlib.sha256(','.join(sorted(ciphers)).encode()).hexdigest()[:12]


# The cipher list from the specification's own example, in the order the client sent it
ciphers = '1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035'.split(',')
extensions = ['ext%d' % i for i in range(16)]
print('a:', part_a('t', '13', True, ciphers, extensions, 'h2'))
print('b:', part_b(ciphers))
print('b with the list reversed:', part_b(ciphers[::-1]))
dropped = ciphers[1:]
exchanged = ['c024'] + ciphers[1:]
print('one cipher dropped:', part_a('t', '13', True, dropped, extensions, 'h2'), part_b(dropped))
print('one cipher exchanged:', part_a('t', '13', True, exchanged, extensions, 'h2'), part_b(exchanged))
PY
# Build the parts for the specification's example ClientHello
python3 ja4parts.py
```

```text
a: t13d1516h2
b: 8daaf6152771
b with the list reversed: 8daaf6152771
one cipher dropped: t13d1416h2 b8b8190c11b0
one cipher exchanged: t13d1516h2 f97589bd5e56
```

Both parts match the specification. Reversing the order of the cipher suites changes nothing, because they are sorted before hashing. Dropping one cipher suite changes part b completely, because it is a hash, and it changes part a too: the count goes from 15 to 14. Exchanging one suite for another changes only part b.

That is why JA4 keeps its parts apart. Hunting on a and c together still finds a client that exchanges a cipher suite. It misses one that drops or adds a suite, because part a counts them. For that case the next script also compares part c and the rest of part a without that count. Such a hit is a lead.

FoxIO's README publishes example fingerprints for named software, among them Chrome and two tools it lists as Sliver and Evilginx. The second block matches made-up fingerprints from Northstar's network sensor against those three in four ways.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write known.csv: three published JA4 fingerprints, copied from the examples table in FoxIO's JA4+ README
cat > known.csv <<'CSV'
ja4,label
t13d1517h2_8daaf6152771_cb7bf5808d99,Chrome
t13d190900_9dc949149365_97f8aa674fd9,Sliver
t13d191000_9dc949149365_e7c285222651,Evilginx
CSV
# Write tls.csv: TLS client fingerprints from the network sensor, December 2, 08:00 to 16:00, one row per machine and fingerprint (made-up data)
cat > tls.csv <<'CSV'
host,ja4,conns
10.20.30.41,t13d1517h2_8daaf6152771_cb7bf5808d99,3311
10.20.30.41,t13d210700_5c1e0b7a94d2_3f86d2c01ae9,531
10.20.30.52,t13d1517h2_8daaf6152771_cb7bf5808d99,5120
10.20.30.60,t12d1209h1_d34a8e72043a_b39be8c56a14,96
10.20.30.88,t13d190900_9dc949149365_97f8aa674fd9,480
10.20.30.90,t13d191000_9dc949149365_aa11bb22cc33,12
CSV
# Write ja4match.py: exact matches, then parts a and c, then c and the rest of a without the cipher count, then part b only
cat > ja4match.py <<'PY'
import csv


def no_count(a):
    # Characters 5 and 6 of part a are the number of cipher suites
    return a[:4] + a[6:]


known = [dict(zip('abc', k['ja4'].split('_')), label=k['label']) for k in csv.DictReader(open('known.csv'))]
for row in csv.DictReader(open('tls.csv')):
    parts = (row['ja4'] or '').strip().split('_')
    if len(parts) != 3:
        print(row['host'], row['conns'], 'FINGERPRINT NOT READABLE')
        continue
    a, b, c = parts
    full = [k['label'] for k in known if [k['a'], k['b'], k['c']] == parts]
    ac = [k['label'] for k in known if [k['a'], k['c']] == [a, c]]
    rest = [k['label'] for k in known if [no_count(k['a']), k['c']] == [no_count(a), c]]
    bonly = [k['label'] for k in known if k['b'] == b]
    print(row['host'], row['conns'], 'exact:', full or '-', '| a+c:', ac or '-', '| c+a without count:', rest or '-', '| b:', bonly or '-')
PY
# Match the sensor's fingerprints against the three published ones
python3 ja4match.py
```

```text
10.20.30.41 3311 exact: ['Chrome'] | a+c: ['Chrome'] | c+a without count: ['Chrome'] | b: ['Chrome']
10.20.30.41 531 exact: - | a+c: - | c+a without count: - | b: -
10.20.30.52 5120 exact: ['Chrome'] | a+c: ['Chrome'] | c+a without count: ['Chrome'] | b: ['Chrome']
10.20.30.60 96 exact: - | a+c: - | c+a without count: - | b: -
10.20.30.88 480 exact: ['Sliver'] | a+c: ['Sliver'] | c+a without count: ['Sliver'] | b: ['Sliver', 'Evilginx']
10.20.30.90 12 exact: - | a+c: - | c+a without count: - | b: ['Sliver', 'Evilginx']
```

ws-041 (10.20.30.41) has two rows. One is Chrome, with more connections than our proxy extract shows. The other matches none of the three published fingerprints, appears on no other machine, and has 531 connections: the same number as the timer in the proxy log. That makes it a lead.

10.20.30.88 matches Sliver's published fingerprint exactly, 480 times in eight hours, once a minute on average. That is a strong lead and not a verdict, because another program can build the same ClientHello. It is not in the red log, and the last section comes back to it.

10.20.30.90 matches nothing exactly and nothing on a and c, but its cipher hash is the one Sliver and Evilginx share. Part b alone can't say which, or whether it is either: many programs share a cipher list. A fingerprint is one sign among several; it becomes strong when it lines up with a timer score and a rare destination on the same host. Try it Part 4 makes that join.

### Finding C2 on the host: named pipes and memory

Agents also leave traces on the machine they run on. [How an EDR sees Windows](../14_Logging_SIEM_and_security_operations/14-09_how-an-edr-sees-windows.md) (Lesson 14.9) showed that a Windows sensor sees named pipes being created. Cobalt Strike uses named pipes for its own work: its blog lists `postex_####` pipes for post-exploitation jobs that return results, `msagent_##` pipes for agents that talk to each other over SMB, `status_##` pipes for a lateral movement module, and an `MSSE-###-server` pipe used by its default executables. Each `#` in the names stands for a random hex character, and each name can be changed by the operator: the first three in the Malleable C2 profile or the payload's settings, the `MSSE` one in the source of the kit that builds the executables. SigmaHQ's rule "CobaltStrike Named Pipe" looks for the default names in Sysmon's pipe events (event IDs 17 and 18).

### Worked example: check pipe events against the rule and against their maker

The block applies the rule's selections, word for word, to five made-up pipe creations, and adds a second check of its own: was the pipe made by a program that usually makes pipes?

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write pipes.csv: named pipe creations (Sysmon event 17) on December 1 from three machines (made-up data)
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
USUAL = [r'c:\program files\google\chrome\application\chrome.exe', r'c:\windows\system32\svchost.exe',
         r'c:\windows\system32\lsass.exe', r'c:\windows\system32\services.exe']
# marked.csv keeps the pipes that either check marked, for Try it Part 4
marked = csv.writer(open('marked.csv', 'w', newline=''))
marked.writerow(['host', 'image', 'pipe'])
for r in csv.DictReader(open('pipes.csv')):
    # Windows and Sigma both ignore case, so compare in small letters
    p, image = r['pipe'].lower(), r['image'].lower()
    rule = ('\\msse-' in p and '-server' in p) or any(p.startswith(x) for x in PREFIXES)
    usual = image in USUAL
    print(r['time_utc'], r['host'], r['image'], r['pipe'], '| rule:', 'MATCH' if rule else '-',
          '| maker:', 'usual' if usual else 'LOOK')
    if rule or not usual:
        marked.writerow([r['host'], r['image'], r['pipe']])
PY
# Check every pipe against the rule and against the list of usual pipe makers
python3 pipes.py
```

```text
2026-12-01T14:09:41Z ws-041 C:\Windows\System32\rundll32.exe \postex_4b1e | rule: MATCH | maker: LOOK
2026-12-01T14:22:03Z ws-041 C:\Program Files\Google\Chrome\Application\chrome.exe \mojo.5688.8052.183894939787088877 | rule: - | maker: usual
2026-12-01T15:01:17Z ws-077 C:\Windows\System32\svchost.exe \srvsvc | rule: - | maker: usual
2026-12-01T16:46:12Z srv-07 C:\Windows\System32\rundll32.exe \MSSE-7d2a-server | rule: MATCH | maker: LOOK
2026-12-01T17:29:55Z srv-07 C:\Windows\System32\dllhost.exe \winsock_0c2f | rule: - | maker: LOOK
```

The rule catches the two default names, both made by `rundll32.exe`, a Windows program for running code from a DLL, which is not on the script's list of usual pipe makers. It correctly passes Chrome's `mojo.` pipe (the rule's `mojo_` has an underscore) and Windows' own `srvsvc`. And it misses `winsock_0c2f`, made by `dllhost.exe` five seconds before the red team's LSASS step, because an operator who renamed the pipe in the profile is no longer using a default. The maker check still marks it. That check compares the whole path: a `svchost.exe` in `C:\Users\Public` is not Windows' own.

Memory is the last place to look. [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5) ran malfind, which reports memory that is private and executable, the shape of injected code. MDSec's analysis of Cobalt Strike 4.6.1 describes what a defender can hunt there: the agent runs from pages marked execute-read or execute-read-write that are not backed by any file on disk, its single thread spends its time in a sleep call, and without a sleep mask its strings sit in memory in plain text, where Elastic's published YARA rules find them. In that lesson every malfind hit was the antivirus scanning memory, so unbacked executable memory is a lead to explain, too.

### Check your understanding

4. The defenders block the redirector's domain and the check-ins stop. Why might the operation not be over?
5. The antivirus updater scored as a timer more perfectly than the attacker. What do you check before raising an alert on a timer?
6. Why did the rule miss `winsock_0c2f` while the maker check marked it?

## Culmination, reporting and metrics

### The problem

At 18:10 the red team read the flag file on the finance share. The SOC had escalated an alert 15 minutes earlier and contained srv-07 at 19:40. The board asked a yes-or-no question, but a yes or no would waste the work of both teams. What should the report measure instead?

### When an operation ends

An operation's **culmination** is the point where it ends: the objectives are reached, the time runs out, or the control cell stops it. The Red Team Guide's checklist puts several jobs there before any report is written: roll up the data, roll back every change made to systems, check that all the data was collected, draw the critical attack path, hold a technical review between the red team and the defenders, and brief the executives. A red team that leaves an account, a scheduled task or a service behind has left a real hole.

Undoing changes is not enough, because an operation also takes things. So Northstar's closeout has a second list:

- **Agents.** The red team stops every agent and names the hosts. Northstar checks that the check-ins have ended.
- **Credentials.** The red team lists every credential it obtained or could have read, service accounts included. Northstar replaces them all. The red log calls step 6 an attempt, so count every account that was signed in on srv-07 as exposed.
- **Copied data.** The red team lists the files it took and deletes its copies, with a record.

Culmination is also when the secret ends. TIBER-EU's closure phase brings both sides together: the red team's report, the blue team's view of the same weeks, a replay of the attack with both sides in the room, and then purple teaming on what was missed. CISA's assessment shows why the replay matters. Its red team kept access to legacy hosts without EDR for several months undetected, and many alerts that did fire were never reviewed.

### What to measure

A red team operation is scored by the defenders' response to each step of a known attack. For each step the red team took:

- **Was it seen?** Did any control alert on it, or log it where a hunt would find it?
- **How fast?** The time from the action to the first alert: time to detect.
- **Did anyone act?** The time from the alert to a person looking at it, and what they decided: closed, escalated, contained.
- **How long from the decision to the containment?** An escalated alert stops nobody until a host is cut off or an account is blocked. Ask it for every host the red team used.
- **Did the response beat the objective?** Was the attacker stopped before the flag, or after?

This is dwell time ([Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2)) measured exactly, because the red log says when every step happened.

### Worked example: score Operation LANTERN from the blue team's side

After the replay, the control cell matched each red log step to the first alert that really detected it, with when it was triaged and what happened. For the replay Joe Doe (`jdoe`) pulled the logon's own record from srv-07. It said 16:45, so A-310 was step 5 after all, and the rule had run late.

**Linux**

```bash
# Work in the lesson folder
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

# When a host was cut off. A host the red team used that is not in this list was never contained
CONTAINED = {'srv-07': '2026-12-01T19:40:00Z'}


def t(s):
    try:
        return datetime.strptime(s or '', '%Y-%m-%dT%H:%M:%SZ')
    except ValueError:
        return None


def mins(a, b):
    # Minutes from a to b; None if a time can't be read or b comes before a
    if not t(a) or not t(b) or t(b) < t(a):
        return None
    return round((t(b) - t(a)).total_seconds() / 60, 1)


def show(a, b):
    # Here "before" is a real answer: a containment before the flag means the defenders were in time
    if not t(a) or not t(b):
        return 'NO VALID TIME'
    if t(b) < t(a):
        return 'came %s min BEFORE' % mins(b, a)
    return '%s min' % mins(a, b)


red = {r['step']: r for r in csv.DictReader(open('redlog.csv'))}
blue = list(csv.DictReader(open('blue.csv')))
for b in blue:
    if b['step'] not in red:
        print('ROW NOT COUNTED, no such step in the red log:', b['step'], b['alert'])
seen = set()
escalated = []
for step, r in red.items():
    rows = [b for b in blue if b['step'] == step and b['alert']]
    if not rows:
        print(step, r['technique'], 'NOT SEEN')
    for b in rows:
        late = mins(r['time_utc'], b['alert_utc'])
        if late is None:
            print(step, r['technique'], b['alert'], 'REFUSED: alert time not readable or before the step')
            continue
        seen.add(step)
        wait = mins(b['alert_utc'], b['triaged_utc'])
        outcome = (b['outcome'] or '').strip()
        triage = 'triaged after %s more; %s' % (wait, outcome or 'NO OUTCOME') if b['triaged_utc'] else 'NEVER TRIAGED'
        if b['triaged_utc'] and wait is None:
            triage = 'REFUSED: triage time not readable or before the alert'
        print(step, r['technique'], 'seen by', b['alert'], 'after', late, 'min;', triage)
        if wait is not None and outcome.lower().startswith('escalated'):
            escalated.append(b['triaged_utc'])
print('steps seen:', len(seen), 'of', len(red))
# Step 7 is the flag; without it in the red log the flag was not taken
flag = red['7']['time_utc'] if '7' in red else None
first = min(escalated) if escalated else None
if first:
    print('first escalation at', first, '| last at', max(escalated))
else:
    print('NO ESCALATION')
if flag:
    print('flag taken at', flag, '| first escalation to flag:', show(first, flag))
else:
    print('FLAG NOT TAKEN')
for host in sorted({r['seen_on'] for r in red.values()}):
    when = CONTAINED.get(host)
    if when:
        print(host, 'contained at', when, '| escalation to containment:', show(first, when), '| flag to containment:', show(flag, when))
    else:
        print(host, 'NEVER CONTAINED')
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
first escalation at 2026-12-01T17:55:00Z | last at 2026-12-01T19:20:00Z
flag taken at 2026-12-01T18:10:00Z | first escalation to flag: 15.0 min
fs-02 NEVER CONTAINED
srv-07 contained at 2026-12-01T19:40:00Z | escalation to containment: 105.0 min | flag to containment: 90.0 min
ws-041 NEVER CONTAINED
```

Three of seven steps were seen, two of them within two minutes. The SMB move was seen 137 minutes late. The other four were not seen at all: those are detection gaps to take into purple teaming.

Two gaps in the response need an owner:

- **Step 2, the wrong close.** The SOC caught the PowerShell in under two minutes and then, half an hour later, closed it as a false positive. Had that alert been escalated, ws-041 could have been contained before the red team ever left it. That is a triage gap, and the fix is in the runbook and the training, not in a rule.
- **After 17:55, the wait.** The LSASS alert was escalated 15 minutes before the flag was taken, and srv-07 was cut off 105 minutes after that escalation. Ask who could order the containment, and why the order came only 20 minutes after the second escalation at 19:20. A faster order might not have saved the flag, but 105 minutes is a finding.

And the output answers the board: the flag was taken 90 minutes before srv-07 was contained. The answer is "no, not this time", followed by the steps that would have changed it.

### What the response still had to do

ws-041 was never contained: the proxy log of December 2 shows its agent still checking in. Nobody looked at fs-02, where the file was read. For a real case the whole list, based on [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3), is:

1. **Save the evidence** that the next step would destroy, such as open connections and sessions. Don't let it delay the isolation.
2. **Isolate** ws-041 as well as srv-07: network cut, power on. Then copy the memory. On fs-02 the log shows only a read: search it, and isolate it if anything ran there.
3. **Disable or reset** `user41`, `svc-patch` and every other account that was signed in on srv-07 or used to reach it.
4. **End the sessions** those accounts still have. A new password alone doesn't.
5. **Close the other ways in:** tasks, services, added accounts, and the C2 domain at the proxy and in DNS.
6. **Search for past use:** where else did those accounts sign in, and which other machines talked to the same destination?

### What the exercise does not explain

No red log step explains these three leads, and they don't end with the exercise. Each gets an owner and a next step on the day it is found:

| Lead | Owner | First step | Then |
| --- | --- | --- | --- |
| **A-304:** a new service on srv-07 at 21:05, 85 minutes *after* that server was contained | Pat Walsh (`pwalsh`), who leads it as an incident | Check at once that srv-07 is really cut off, and cut it off if it isn't. Meanwhile the control cell asks the red team whether its log is complete | Copy memory before any restart. Then find the service's file, its account and what installed it |
| **10.20.30.88** (ws-088): Sliver's exact fingerprint, 480 connections | Jordan Lee (`jlee`) | Save the open connections, and find the program, the user and the destination | If nobody can explain the program, isolate ws-088. Search every host for the same fingerprint and destination |
| **A-302:** PowerShell started by a browser on ws-077 | Jordan | Find what was downloaded, what the script did and where it connected | Isolate ws-077 if the script isn't explained. Search other hosts for the same file and destination |

A-304 comes first. Either the containment of srv-07 had a hole, or something already on the server was still at work. The control cell also decides whether the exercise must pause. On the day of the report all three cases were still open, and the report says so.

### Writing it up

The Red Team Guide's reporting items are an attack narrative, observations and findings, and a finalized attack diagram. The report is written for the defenders. A good red team report says, for each step, what the red team did (with time and ATT&CK ID), what the defenders saw and did, and what would have stopped it, in that order. It credits what worked, such as the two fast detections, and names the delays as well as the misses. Every leg-up is listed, so that nobody reads "the red team got in" when the truth is "the red team was let in after phishing failed".

Three more parts are easy to forget:

- **Alerts that were not the exercise.** Each open case is listed with its owner, its state and its next step, and it stays open after the exercise ends.
- **The closeout record.** Agents stopped, credentials replaced, copied files deleted, changes rolled back, each with a date and a name.
- **Who knew,** and that no trusted agent handled an alert.

### Check your understanding

7. Step 2 was detected in under two minutes. Why does the report still count it as a gap?
8. srv-07 was contained at 19:40. Name two things that were still open to an intruder after that.
9. What must the red team hand over or stop at the closeout, besides rolling back its changes? Name two things and say why each matters.

## Common mistakes

**Answering "is this us?" by host and clock alone.** Deconfliction needs the host, the time and the action to fit one logged step. An alert that shares only the host and the hour is unclear, and unclear is handled as real. A ransom note on the red team's own host is still a ransom note.

**Dropping the alerts that were not the exercise.** "Handle it as real" needs an owner and a next step. When the exercise ends, those cases stay open.

**Treating a timer, a fingerprint or a pipe name as a verdict.** Update services run on timers, many programs share a TLS fingerprint, and pipe names can be changed. Each is a lead that becomes strong only when several line up on one host.

**Scoring the operation by the flag.** "They got the file" hides which steps were seen, which were caught fast, and which alerts were seen and dropped. Score every step from both sides.

**Leaving the red team's changes, agents and credentials behind.** Roll back every account, task, file and setting at culmination, and keep the record that shows it, as [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11) asked. Stop every agent, and replace every credential the red team could have read.

## Try it

This exercise takes about 45 minutes. Everything runs in WSL2 Ubuntu in `~/m22lab/rt`, after the worked examples, which wrote the files the parts use. Nothing needs sudo or the network. Part 3 is written, and Part 2 starts on paper.

**Part 1: How much jitter hides a timer?**

Purpose: see where the timer score stops working, and what that costs the attacker.

Do: add three machines to a copy of the proxy log and score the copy. Two run on the same 60-second timer, one with 50% jitter and one with 90%. The third runs on a ten-minute timer with 90% jitter.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write jitter.py: three more machines, each with its shortest and longest wait: 60 s with 90% jitter, 60 s with 50%, 600 s with 90% (fixed seed)
cat > jitter.py <<'PY'
import random
rnd = random.Random(7)
for src, low, high in (('10.20.30.98', 6, 60), ('10.20.30.99', 30, 60), ('10.20.30.97', 60, 600)):
    t = 8 * 3600 + 5
    while t < 16 * 3600:
        print('%02d:%02d:%02d %s %s %d' % (t // 3600, t // 60 % 60, t % 60, src, 'cdn-assets.example', 300 + rnd.randint(0, 24)))
        t += rnd.uniform(low, high)
PY
# Add their lines to a copy of the proxy log
python3 jitter.py | cat proxy.log - > proxy2.log
# Score the copy and show the header and the four machines that talk to the same destination
python3 beacons.py proxy2.log | grep -E '^source|cdn-assets'
```

Expected: four rows to `cdn-assets.example`: the original agent and the "60 seconds, 50%" machine marked `TIMER`, and the two machines with 90% jitter not marked. Then answer: what did the operator of the "60 seconds, 90%" machine pay for hiding, what did the operator of the "ten minutes, 90%" machine pay, and which signs in this lesson's files would still find them?

**Part 2: Deconflict three more alerts**

Purpose: practice the control cell's answer, and its limits.

Do: these three alerts are practice rows and were not part of the scoring above. First, on paper, using only `redlog.csv` and `rules.csv`, write the result for each: exercise, unclear or not the exercise, with the red log step and the reason.

- A-305 on srv-07, "Admin share logon from a workstation", account `svc-patch`, from ws-041 to srv-07, event at 2026-12-01T16:45:20Z.
- A-306 on fs-02, "Large read from the finance share", account `svc-patch`, from srv-07 to fs-02, event at 2026-12-01T18:30:00Z.
- A-309 on srv-07, "New local administrator", account `svc-patch`, program `net.exe`, event at 2026-12-01T17:40:00Z.

Then let the script check you.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Write practice.csv: the three practice alerts (made-up data)
cat > practice.csv <<'CSV'
alert,time_utc,event_utc,host,rule,account,origin,dest,severity
A-305,2026-12-01T16:52:00Z,2026-12-01T16:45:20Z,srv-07,Admin share logon from a workstation,svc-patch,ws-041,srv-07,medium
A-306,2026-12-01T18:31:00Z,2026-12-01T18:30:00Z,fs-02,Large read from the finance share,svc-patch,srv-07,fs-02,high
A-309,2026-12-01T17:41:00Z,2026-12-01T17:40:00Z,srv-07,New local administrator,svc-patch,net.exe,,high
CSV
# Check them against the red log
python3 deconflict.py practice.csv
```

Expected: three lines. One is the exercise and two are unclear, each for a different reason. Say what the SOC is told in each case.

**Part 3: Plan a different operation**

Purpose: practice the papers that come before the first action.

Do: Northstar's board now asks whether an insider with ordinary access could take customer data out without being noticed. Write a threat profile (five lines: who, goal, first step, two ATT&CK techniques with IDs, tempo), one flag, two forbidden actions for the ROE, and a three-sentence CONOPS.

Expected: a profile that describes an insider rather than an outside group, a flag both sides could score, and limits that protect real customer data.

**Part 4: Join the leads on one host**

Purpose: use the rule that leads make a case when they line up.

Do: the files name machines in two ways, by address and by name. `hosts.csv` joins them. The block collects the signs for each machine: a timer, a fingerprint that is published for a tool or that no other machine has, and a pipe that the rule or the maker check marked (`marked.csv`). Its blind spot: an unpublished fingerprint that two machines share shows up on neither. Run it, then rank the machines: which do you work on first, and which one can you explain?

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/rt
# Save the timer scores as a text file
python3 beacons.py proxy.log > timers.txt
# Write leads.py: every sign from the three files, joined per machine through hosts.csv
cat > leads.py <<'PY'
import csv
hosts = list(csv.DictReader(open('hosts.csv')))
names = [h['name'].strip().lower() for h in hosts]
by_address, double = {}, set()
for h, name in zip(hosts, names):
    # An address with two names could be either machine, so it stands for neither
    if by_address.setdefault(h['address'].strip(), name) != name:
        double.add(h['address'].strip())
for address in double:
    print('WARNING, address has two names:', address)
    del by_address[address]
known = {r['ja4']: r['label'] for r in csv.DictReader(open('known.csv'))}
signs = {n: [] for n in names}


def clean(s):
    # The same spelling rule as in deconflict.py
    s = (s or '').strip().lower().removesuffix('.northstar.example')
    return by_address.get(s, s)


def no_count(ja4):
    # Part c and the rest of part a, without the cipher count, as in ja4match.py
    a, b, c = ja4.split('_')
    return a[:4] + a[6:], c


def add(host, sign):
    # A machine that hosts.csv doesn't know keeps its address and is still shown
    signs.setdefault(clean(host), []).append(sign)


for line in open('timers.txt'):
    f = line.split()
    if line.startswith('LINES NOT READ'):
        print('WARNING, proxy log:', line.strip())
    elif f[6] == 'TIMER':
        add(f[0], 'timer to ' + f[1])
tls = list(csv.DictReader(open('tls.csv')))
for r in tls:
    if (r['ja4'] or '').count('_') != 2:
        print('WARNING, no readable fingerprint for', r['host'])
        continue
    label = known.get(r['ja4'])
    near = [known[k] for k in known if no_count(k) == no_count(r['ja4']) and known[k] != 'Chrome']
    others = {clean(x['host']) for x in tls if x['ja4'] == r['ja4']} - {clean(r['host'])}
    # Chrome is the browser everybody uses here, so it is no sign
    if label and label != 'Chrome':
        add(r['host'], 'fingerprint published for %s (%s connections)' % (label, r['conns']))
    elif not label and near:
        add(r['host'], 'fingerprint like %s except for the ciphers (%s connections)' % (near[0], r['conns']))
    elif not label and not others:
        add(r['host'], 'unpublished fingerprint on no other machine (%s connections)' % r['conns'])
for r in csv.DictReader(open('marked.csv')):
    add(r['host'], 'pipe %s made by %s' % (r['pipe'], r['image']))
for host in sorted(signs):
    print(host, '| signs:', len(signs[host]))
    for sign in signs[host]:
        print('   ', sign)
PY
# List the signs for each machine
python3 leads.py
```

Expected: eight machines, in order of name and not of importance. The number of signs is not your ranking: for each machine, ask whether one harmless program explains everything.

## Summary

- A red team emulates a chosen threat against people, processes and technology without the defenders knowing, to answer whether the organization would notice and stop it; a penetration test finds holes; purple teaming fixes detections with both sides in the room.
- A control cell, with trusted agents inside the organization, can stop the test and answers one question for the SOC: is this the exercise? Deconfliction works only from a complete red team log, matched by host, time and action. All three fit one step: exercise. A host the red team used, but only time or action fits, or the time of the event is missing: unclear, handled as real while the red team is asked. Anything less: not the exercise, handled as real.
- Before the first action come the rules of engagement, a threat profile, a CONOPS and concrete flags; leg-ups keep a stuck operation going and are always reported.
- C2 is designed to survive: agents check in on a timer with jitter, through redirectors and well-categorized domains, so that one block costs one piece.
- Defenders find C2 by its timing, its TLS fingerprint, its named pipes and its memory; each is a lead, and leads that line up on one host make a case. A score that finds no timer is not a clean result.
- At culmination the red team rolls back its changes, stops its agents, and hands over the list of credentials and files it took, and Northstar replaces those credentials. Then both sides replay the operation.
- The report scores every step by whether it was seen, how fast, what was done, and how long containment took. Alerts that were not the exercise keep an owner and a next step.

### Key terms

- **Control cell:** The small group, also called the white cell or control team, that runs a red team operation, referees between the red team and the defenders, and can stop the test.
- **Trusted agent:** A person inside the organization who knows about the operation, keeps it secret and answers questions for the control cell, and who stays out of handling the alerts.
- **Threat profile:** The description of the adversary a red team will act as: its goals, first steps, techniques and tempo.
- **Deconfliction:** Separating red team activity from real-world activity, by checking an alert's host, time and action against the red team's activity log. The result is exercise, unclear or not the exercise, and unclear is handled as real.
- **Redirector:** A machine between a C2 agent and its server that passes the agent's traffic on and hides where the server is.
- **JA4 fingerprint:** FoxIO's three-part fingerprint of a TLS ClientHello, which identifies how the client software builds its handshake.
- **Culmination:** The end of a red team operation, when its objectives are reached, its time runs out or it is stopped, followed by rollback, stopping the agents, replacing exposed credentials, data roll-up, a technical review and the report.

## Check your answers

1. **Unclear: handle it as real, and ask the red team now.** Deconfliction needs three things to fit one logged step: host, time and action. A second intruder on a host the red team opened would share the host and the time, so those two alone never make it the exercise.
2. **The defenders don't know about a red team operation.** Someone has to be able to stop it, answer the SOC's questions and tell the exercise from a real attack, and in a penetration test the defenders usually know already.
3. **That phishing failed: the defenses held at that step.** The report lists the leg-up, so nobody reads the later access as something phishing achieved.
4. **Redirectors are built so that losing one doesn't end the operation.** Other redirectors, other domains or other tiers may still reach the same server, as in CISA's assessment, where one block cut off six servers for a time but did not end the operation.
5. **What the destination is, which process made the connections, and whether that software belongs on that machine.** A known list of legitimate timers removes most of them before anyone is alerted.
6. **The rule looks for default names, and `winsock_0c2f` is not one.** The maker check looks at which program made the pipe, and `dllhost.exe` is not on the list of usual pipe makers, whatever the pipe is called.
7. **The alert fired in time but was closed as a false positive.** The detection worked and the triage did not. Containing ws-041 at the triage could have stopped steps 4 to 7; step 3 had already happened.
8. **Any two of: the agent on ws-041, which was never contained; fs-02, which nobody searched; the accounts `user41` and `svc-patch` and any other credential exposed on srv-07; the sessions those accounts still had open.** Cutting off one server ends none of them.
9. **Any two of: stop every agent, so no foothold stays behind; list every credential it obtained or could have read, so Northstar can replace them; list the files it copied and delete the copies, with a record.** Rolling back changes undoes what was done to the systems, not what was taken from them.

**Try it answers.**

1. The real run printed the original agent (531 connections, 54 s, 0.06, `TIMER`), 10.20.30.97 with "ten minutes, 90%" (84 connections, 353 s, 0.26, not a timer), 10.20.30.98 with "60 seconds, 90%" (897 connections, 32 s, 0.44, not a timer) and 10.20.30.99 with "60 seconds, 50%" (647 connections, 44 s, 0.16, `TIMER`). **On 60 seconds the price of hiding is noise: 897 connections in a day where the 20% agent needed 531. On ten minutes the price is time: the log is quiet, with 84 connections, but each command waits up to ten minutes for the next check-in. So a hidden timer isn't always loud. What still finds both is in the proxy log: the sizes stray only 2%, and the destination is one that no ordinary machine visits. A fingerprint or a pipe would help only if a sensor recorded one, and this lesson's files hold none for these two machines.**
2. The real run printed A-305 `EXERCISE` (step 5) and A-306 and A-309 `UNCLEAR`. **A-305: host, time and action fit step 5; what the SOC is told is the control cell's choice. A-306: the host and the action are step 7's, but the read came 20 minutes after it, outside the 15 minutes. It may be a second read nobody logged, or a second reader. A-309: the host and the time fit step 6, but no logged step adds an administrator. For both the SOC hears "handle it as real", and the control cell asks the red team now and doesn't guess.**
3. **For example: who: an employee in customer support with ordinary access; goal: take customer records out to sell; first step: queries through the normal support tool; techniques: T1213 Data from Information Repositories and T1567 Exfiltration Over Web Service; tempo: slow, during working hours. Flag: copy a planted file of made-up customer records to a personal web storage account the control cell set up. Forbidden: touching real customer records; using any account but the one the control cell issued. CONOPS: three sentences naming the question, the insider being played and the dates.**
4. The real run gave ws-041 three signs, srv-07 and ws-060 two each, ws-088 and ws-090 one each, and ws-052, ws-077 and fs-02 none. **First ws-041: a timer, a fingerprint no other machine has with the same 531 connections, and a pipe with a default Cobalt Strike name made by `rundll32.exe`. Three different sensors point at one host. Then srv-07, whose two pipes come from one sensor, and ws-088, where one strong sign, Sliver's fingerprint, is unexplained and not in the red log. ws-090 has one weak lead. ws-060 has two signs and one harmless explanation, the antivirus updater, which you confirm by checking the program. Counting signs alone would have put it above ws-088.**

## Sources and further reading

Sources and facts checked as of December 8, 2026. The web pages were read again on December 21, 2026, and the CISA advisory and the two TIBER-EU documents on January 1, 2027; the SigmaHQ rule, the JA4 specification and README, and RITA's default configuration were read as raw files from GitHub. Every log line, host, person and alert in the blocks is made up.

- NIST CSRC, [Glossary: red team](https://csrc.nist.gov/glossary/term/red_team), citing CNSSI 4009-2022.
- Joe Vest and James Tubberville, [Red Team Guide: Definitions](https://redteam.guide/docs/definitions): red teaming, penetration testing, control cell (white cell), trusted agent, deconfliction, rules of engagement, OPSEC, threat profile, threat emulation, C2; and the [Red Team Checklist](https://redteam.guide/docs/checklists/red-team-checklist/): threat infrastructure in tiers with redirectors, culmination and closeout, reporting.
- European Central Bank, [TIBER-EU framework](https://ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf) (January 2025): phases, the control team and its power to halt, the blue team excluded, flags, leg-ups, 12 weeks of active testing at minimum; [Red Team Test Plan Guidance](https://ecb.europa.eu/pub/pdf/annex/ecb.tiber_red_team_test_plan_guidance_2025.en.pdf): scenarios with threat actor and ATT&CK TTPs, indicators shared with the control team in advance; [news of the update](https://www.ecb.europa.eu/press/intro/news/html/ecb.mipnews250211.en.html) (February 11, 2025): purple teaming made mandatory, White Team renamed Control Team.
- TryHackMe, [Red Team Engagements](https://tryhackme.com/room/redteamengagements) (a premium room; its task list names the concept of operations, resource, operations and mission plans).
- CISA, [AA24-326A: Enhancing Cyber Resilience: Insights from CISA Red Team Assessment of a US Critical Infrastructure Sector Organization](https://cisa.gov/news-events/cybersecurity-advisories/aa24-326a): trusted agents, the C2 design, the temporary block of one domain and the temporary loss of six SCCM servers, legacy hosts without EDR, unreviewed alerts.
- MITRE ATT&CK, [T1090.002 Proxy: External Proxy](https://attack.mitre.org/techniques/T1090/002/) (version 1.3) and [T1583.001 Acquire Infrastructure: Domains](https://attack.mitre.org/techniques/T1583/001/) (version 1.4); the technique names in `rules.csv` were checked in the ATT&CK enterprise data, version 20.2, on January 1, 2027.
- Fortra, Cobalt Strike user guide, [Asynchronous and Interactive Operations](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/post-exploitation_asynch-interactive.htm): check-ins, sleep, jitter and its example, interactive mode; Cobalt Strike blog, [Learn Pipe Fitting for all of your Offense Projects](https://www.cobaltstrike.com/blog/learn-pipe-fitting-for-all-of-your-offense-projects): the default pipe names and what changes them.
- [Mythic documentation](https://docs.mythic-c2.net/): an open source C2 framework; SpecterOps, [Apollo sleep command](https://docs.specterops.io/mythic-agents/apollo-docs/documentation-payload/apollo/commands/sleep): interval and jitter.
- SigmaHQ, [CobaltStrike Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike.yml) (modified 2022-10-31): the selections used in the pipe block, Sysmon event IDs 17 and 18.
- FoxIO, [JA4+ README](https://github.com/FoxIO-LLC/ja4) (examples table, licensing) and [JA4 technical details](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md): the algorithm and the worked example rebuilt in the JA4 block.
- Active Countermeasures, [RITA](https://github.com/activecm/rita), `default_config.hjson`: the four beacon subscores and their default weights.
- MDSec (Dominic Chell), [How I Met Your Beacon, part 2: Cobalt Strike](https://www.mdsec.co.uk/2022/07/part-2-how-i-met-your-beacon-cobalt-strike/), analysis of Cobalt Strike 4.6.1: memory permissions, unbacked memory, the sleeping thread, the sleep mask; Elastic, [Detecting Cobalt Strike with memory signatures](https://www.elastic.co/blog/detecting-cobalt-strike-with-memory-signatures).

---

Previous: [Python automation in the lab](22-20_python-automation-in-the-lab.md) (Lesson 22.20)

[Module 22 overview](00_Module_overview.md)

Next: [Mission 22](99_Mission.md)
