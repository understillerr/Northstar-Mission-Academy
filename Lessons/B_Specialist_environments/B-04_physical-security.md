# Lesson B.4: Physical security and telecom dependencies

Elective B: Specialist environments · about 85 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

At 23:21 on March 20, 2025, a transformer at North Hyde, a 275 kV (275,000-volt) substation in west London, tripped and caught fire. A substation is a site of transformers and switches on the high-voltage grid. The UK's National Energy System Operator (NESO) published its final review on June 30, 2025. The cause was a catastrophic failure of one of the transformer's high-voltage bushings, most likely from moisture getting in. A bushing is the insulated sleeve that carries a live conductor through the transformer's metal case. Oil samples taken in July 2018 had already shown a moisture reading that, under the guidance then in force, meant the bushing should be replaced. The reading was recorded. The fix was not done.

The outage cut power to 71,655 homes and businesses and to one of Heathrow Airport's three supply points, the places where the airport's own electrical network takes power from the public grid. The airfield's generators kept the runways and essential safety systems running, but the lost supply point fed some terminals and shared systems the whole airport needs to operate. Heathrow closed at 01:11 on March 21 and was fully operational again on March 22. The airport had three independent supplies, but they were not normally connected to each other, and switching load onto the healthy two was manual work that the report says took the expected 10 to 12 hours. The energy companies did not know that losing one supply point would do this.

Nobody broke in and no malware ran. A known maintenance warning, a backup that covered safety but not operations, and an unmapped dependency closed one of the world's busiest airports for most of a day. This lesson is about those layers under the computers: doors, power, temperature, and the telecom links an alarm needs to reach a person.

## Before you start

- Recall physical controls and defense in depth from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Recall redundancy, single points of failure (SPOFs) and fault tolerance from [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4): a SPOF is a component whose failure alone stops the whole service, and shared dependencies such as power hide them best.
- Recall out-of-band management from [Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2), the recovery time objective (RTO) from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5), change control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6) and media sanitization from [The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1).
- Work as an ordinary user with Python 3 and Graphviz. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) on November 14, 2026 with Python 3.12.3 and Graphviz 2.43.0 (what `dot -V` prints; Ubuntu's package is 2.42.2-9ubuntu0.1); every output below was confirmed there. No network, no root, no ports.

If Graphviz is missing, install it once (it is not run as part of the lab blocks). Without it, `spof.py` still prints its analysis and only skips the drawing.

This changes your system, needs internet access and your sudo password, and is for WSL2 only:

**Linux**
```
# Install Graphviz, without the optional extras
sudo apt-get install --no-install-recommends graphviz
# Print the version, which proves it's installed
dot -V
```

The course machine installed it with the elective's other tools using `--no-install-recommends` and disabled the mosquitto.service one of them enables.

In May 2027 Northstar takes over Northstar Cold Store (FAKE), a sample-storage site run by Polar Facilities (FAKE). Every log, reading, carrier and graph here is made up; the NESO and FCC reports and the NIST controls are real. This lesson teaches reviewing and designing physical controls, not defeating locks or copying badges. Do not test doors or readers you are not responsible for.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Find tailgating, forced doors, held doors and badge-out-without-badge-in in door and badge logs, and say what an access control vestibule fixes and what it does not.
- Read UPS, generator and temperature telemetry from a power cut and decide whether the UPS covers the generator start and whether an alarm reached a person in time.
- Model a site's telecom and power dependencies as a graph, render it with Graphviz and find single points of failure and shared carriers or conduits with Python.
- Explain carrier diversity using a real nationwide carrier outage, and test a design against a FAKE carrier failure.

## Physical access and environment

### The problem

The Cold Store keeps FAKE research samples at -80 C in three freezers (F1 to F3) in a cold hall behind door D2. Door D3 is the loading dock. Kofi Okafor (`kokafor`) runs the site for Polar Facilities. Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) to review two things before Northstar signs the handover: who actually goes into the cold hall, and what happens to the samples when the power fails.

Both questions leave data: badge grants and denials, door openings, an overhead people counter (a sensor above the door that counts the people who walk through), and readings from the UPS, the generator and the freezers. Physical controls only help if somebody reads that data.

### Tailgating and what the logs show

**Tailgating** is following an authorized person through a controlled door without presenting your own credential, with or without their knowledge. NIST SP 800-53 also calls it piggybacking. It needs no skill: a held door and a polite person are enough.

A badge reader cannot see tailgating on its own. It sees one grant. The evidence comes from comparing logs:

- The door opened on a badge, but the people counter saw more people go in than there were grants in the last few seconds.
- A badge was used to leave a room it never entered. Readers on both sides of a door make this visible. Anti-passback is the rule that enforces the order: the system refuses a badge that tries to leave without having entered, or to enter again without having left, so one card cannot be passed back out to let a second person in.
- The door stayed open longer than a normal passage (held), or opened with no badge and no exit button (forced).

NIST's PE-6 Monitoring Physical Access asks you to review these logs, and its discussion lists out-of-sequence accesses among the suspicious activities to look for.

### Worked example: a day of door D2

The block writes the May 6 badge log, the door controller log and `tailgate.py`, which applies four checks: tailgate, forced, held, and badge-out without badge-in. In the door log, `opened_by` is `badge` (opened after a badge grant), `rex` (request to exit: someone inside pressed the exit button, which is normal and not flagged) or `none` (opened with neither, which is a forced door). `people_in` is what the people counter saw go in, and a `deny` is a badge the reader refused. A badge grant counts for an opening if it came at most 10 seconds before; a door open longer than 30 seconds is held.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the physical lab folder ~/mBlab/physical and move into it
mkdir -p ~/mBlab/physical && cd ~/mBlab/physical
# Write the FAKE badge reader log for May 6
cat > badge-0506-FAKE.csv <<'EOF'
time,door,badge,event
2027-05-06T08:01:10,D2,kokafor,grant-in
2027-05-06T08:15:02,D2,avega,grant-in
2027-05-06T09:40:00,D2,polar-vendor,deny
2027-05-06T09:40:20,D2,kokafor,grant-in
2027-05-06T10:05:00,D2,dana,grant-in
2027-05-06T11:30:05,D2,jlee,grant-out
2027-05-06T12:02:00,D2,avega,grant-out
2027-05-06T15:00:00,D2,jdoe,grant-in
2027-05-06T15:00:03,D2,avega,grant-in
2027-05-06T16:45:00,D2,kokafor,grant-out
2027-05-06T17:05:00,D2,polar-vendor,grant-out
EOF
# Write the FAKE door controller log for May 6
cat > door-0506-FAKE.csv <<'EOF'
time,door,opened_by,seconds_open,people_in
2027-05-06T08:01:12,D2,badge,6,1
2027-05-06T08:15:04,D2,badge,9,2
2027-05-06T09:40:22,D2,badge,48,2
2027-05-06T10:05:03,D2,badge,7,1
2027-05-06T11:30:07,D2,badge,5,0
2027-05-06T12:02:02,D2,badge,4,0
2027-05-06T13:10:30,D2,rex,3,0
2027-05-06T14:22:15,D2,none,12,1
2027-05-06T15:00:05,D2,badge,10,2
2027-05-06T16:45:02,D2,badge,4,0
2027-05-06T17:05:02,D2,badge,5,0
EOF
# Write tailgate.py: reviews the badge and door logs for tailgating, forced doors, held doors and badge-out without badge-in
cat > tailgate.py <<'EOF'
"""Review FAKE badge and door logs for physical access problems.
Usage: tailgate.py BADGE.csv DOOR.csv"""
import csv, sys
from collections import Counter
from datetime import datetime
WINDOW, HELD = 10, 30   # seconds: badge grants that count for an opening; longest normal opening
t = lambda s: datetime.strptime(s, '%Y-%m-%dT%H:%M:%S')
badges = list(csv.DictReader(open(sys.argv[1])))
doors = list(csv.DictReader(open(sys.argv[2])))
findings, stats = [], Counter()
for b in badges:
    stats[b['door'], b['event']] += 1
for d in doors:
    when, door = t(d['time']), d['door']
    stats[door, 'opened'] += 1
    grants = [b for b in badges if b['door'] == door and b['event'] == 'grant-in'
              and 0 <= (when - t(b['time'])).total_seconds() <= WINDOW]
    people = int(d['people_in'])
    if d['opened_by'] == 'none':
        findings.append((d['time'], door, 'FORCED', 'opened with no badge and no exit button, %d in' % people))
    elif d['opened_by'] == 'badge' and people > len(grants):
        who = ' '.join(b['badge'] for b in grants) or 'nobody'
        findings.append((d['time'], door, 'TAILGATE', '%d in on %d grant(s) (%s)' % (people, len(grants), who)))
    if int(d['seconds_open']) > HELD:
        findings.append((d['time'], door, 'HELD', 'open %s s (limit %d)' % (d['seconds_open'], HELD)))
inside = set()
for b in sorted(badges, key=lambda b: b['time']):
    key = (b['door'], b['badge'])
    if b['event'] == 'grant-in':
        inside.add(key)
    elif b['event'] == 'grant-out':
        if key not in inside:
            findings.append((b['time'], b['door'], 'NO-BADGE-IN', '%s badged out but never badged in' % b['badge']))
        inside.discard(key)
for f in sorted(findings):
    print('%s %s %-11s %s' % (f[0][11:], f[1], f[2], f[3]))
for door in sorted({d['door'] for d in doors}):
    print('door %s: opened %d, grant-in %d, grant-out %d, deny %d, findings %d' % (
        door, stats[door, 'opened'], stats[door, 'grant-in'], stats[door, 'grant-out'],
        stats[door, 'deny'], sum(1 for f in findings if f[1] == door)))
EOF
# Review the May 6 logs
python3 tailgate.py badge-0506-FAKE.csv door-0506-FAKE.csv
)
```
```text
08:15:04 D2 TAILGATE    2 in on 1 grant(s) (avega)
09:40:22 D2 HELD        open 48 s (limit 30)
09:40:22 D2 TAILGATE    2 in on 1 grant(s) (kokafor)
11:30:05 D2 NO-BADGE-IN jlee badged out but never badged in
14:22:15 D2 FORCED      opened with no badge and no exit button, 1 in
17:05:00 D2 NO-BADGE-IN polar-vendor badged out but never badged in
door D2: opened 11, grant-in 6, grant-out 4, deny 1, findings 6
```

Six findings on one door in one day. At 08:15 two people went in on Ana's grant, and at 11:30 Jordan Lee (`jlee`) badged out of a room they never badged into: those two findings are very likely the same event, Jordan following Ana. At 09:40 polar-vendor was denied, and 22 seconds later two people went in on Kofi's grant with the door open 48 seconds; polar-vendor's badge-out at 17:05 without a badge-in points to who followed. Most likely Kofi let the vendor in after the system said no. The script checks only the badge-out half of anti-passback: Kofi badged in at 08:01 and again at 09:40 with no badge-out between, which a full anti-passback rule would flag and `tailgate.py` does not. The forced opening at 14:22 needs a camera check; it may be a faulty door contact.

At 15:00 two people went in, but Joe Doe (`jdoe`) and Ana both badged within the window, so nothing was flagged. A rule that flagged every two-person opening would bury the real findings.

Be honest about the evidence: counters miscount, and a badge proves which card was used, not who held it. Logs tell you where to look; video and a conversation tell you what happened.

### Fixing it: the access control vestibule

Training and signs ask people to be rude to colleagues. The structural fix is an **access control vestibule**: a small space between two interlocking doors in which a person's authorization is checked before the inner door opens, so only one authorized person passes per credential. NIST lists it as control enhancement PE-3(8) and describes it as preventing exactly this following. Older texts call it a mantrap.

D2 already has two doors, an airlock that keeps warm air out of the cold hall. On May 10, through change control, the door controller's interlock was enabled with a one-person limit from the people counter. The next block runs the same script on May 13, with D2 and the loading dock D3.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Write the FAKE badge log for May 13, after the interlock change
cat > badge-0513-FAKE.csv <<'EOF'
time,door,badge,event
2027-05-13T08:02:00,D2,kokafor,grant-in
2027-05-13T08:16:00,D2,avega,grant-in
2027-05-13T08:16:20,D2,jlee,deny
2027-05-13T08:16:40,D2,jlee,grant-in
2027-05-13T09:41:00,D2,polar-vendor,deny
2027-05-13T09:41:30,D2,polar-vendor,deny
2027-05-13T09:50:00,D2,kokafor,grant-in
2027-05-13T09:50:20,D2,polar-vendor,grant-in
2027-05-13T10:12:00,D3,jdoe,grant-in
2027-05-13T13:30:00,D3,dana,grant-in
2027-05-13T16:40:00,D2,jlee,grant-out
2027-05-13T16:41:00,D2,avega,grant-out
EOF
# Write the FAKE door log for May 13 (D2 and the loading dock D3)
cat > door-0513-FAKE.csv <<'EOF'
time,door,opened_by,seconds_open,people_in
2027-05-13T08:02:03,D2,badge,6,1
2027-05-13T08:16:03,D2,badge,7,1
2027-05-13T08:16:43,D2,badge,6,1
2027-05-13T09:50:03,D2,badge,6,1
2027-05-13T09:50:23,D2,badge,7,1
2027-05-13T10:12:03,D3,badge,95,1
2027-05-13T13:30:02,D3,badge,8,2
2027-05-13T16:40:02,D2,badge,4,0
2027-05-13T16:41:02,D2,badge,4,0
EOF
# Review the May 13 logs
python3 tailgate.py badge-0513-FAKE.csv door-0513-FAKE.csv
)
```
```text
10:12:03 D3 HELD        open 95 s (limit 30)
13:30:02 D3 TAILGATE    2 in on 1 grant(s) (dana)
door D2: opened 7, grant-in 5, grant-out 2, deny 3, findings 0
door D3: opened 2, grant-in 2, grant-out 0, deny 0, findings 2
```

D2 had no findings. The three denials are the vestibule working: Jordan was denied at 08:16 and then badged themselves in, and polar-vendor was denied twice and entered only on his own grant. D3 still had a 95-second held door and a tailgate. A vestibule protects only its own door, and a loading dock cannot be an airlock for pallets, so D3 needs a held-door alarm that someone answers, camera review of flagged openings and a badge-only inner door to the cold hall.

### Environmental controls and power

An **environmental control** keeps the physical conditions that equipment or stored material depend on (temperature, humidity, power, water, fire) within limits, and monitors them and raises an alarm when they drift. NIST's PE-14 Environmental Controls says it in two parts for levels such as temperature and humidity: maintain them, and monitor them; PE-14(2) adds an alarm or notification to named people or roles. Power, fire and water have their own NIST controls: PE-11 Emergency Power, PE-13 Fire Protection and PE-15 Water Damage Protection. For the Cold Store the levels are simple: the FAKE samples must stay at or below -70 C.

An **uninterruptible power supply (UPS)** powers connected equipment from batteries the moment mains power fails, long enough to ride through a short outage or until a generator takes over. NIST's PE-11 asks for one so a system can shut down in an orderly way or move to long-term alternate power. Its runtime at a given load is usually minutes, too short for freezer compressors, so at the Cold Store it carries the control load (PLCs, site router, alarm server) and the compressors wait for the diesel generator. Heathrow had the same split: generators kept safety systems running, not the whole operation.

So the questions are: does the UPS outlast the generator start, how warm do the freezers get, and does the alarm reach a person in time to act?

### Worked example: the power cut of May 9

At 02:10 UTC on May 9, 2027 (FAKE), the grid failed. The generator failed its first start and came online 22 minutes later. `make_telemetry.py` writes the per-minute readings the site's monitoring kept; `power_event.py` reads them like an analyst would, from the CSV only. In it, a `lambda` is a one-line function without a name, and `first(...)` uses `next(...)` to return the first row that passes a test, or `None` if no row does. The `sed -n '1p;11,14p;35,36p'` line prints only the header (line 1) and a few rows; line 11 is 02:09 because line 2 is 02:00.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Write make_telemetry.py: writes FAKE per-minute telemetry for the May 9 power cut (optional: minutes until the generator starts)
cat > make_telemetry.py <<'EOF'
"""Write FAKE per-minute telemetry for the Cold Store power cut of 2027-05-09 (02:00 to 03:30 UTC).
Usage: make_telemetry.py OUT.csv [GENERATOR-START-MINUTES]"""
import sys
out, gen_start = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 22
CUT, RUNTIME, CABINET = 10, 30, 3      # grid lost at 02:10; UPS runtime at this load; carrier cabinet battery
RATE = {'F1': 4, 'F2': 6, 'F3': 3}     # warming, tenths of a degree C per minute with compressors off
temp, ups, used = {f: -800 for f in RATE}, 100, 0
rows = ['time,grid,generator,ups_pct,ups_output,fiber,cellular,alarm_server,F1,F2,F3']
for m in range(91):
    grid = m < CUT
    gen = m >= CUT + gen_start
    power = grid or gen
    if not power:
        used += 1
        ups = max(0, 100 - round(100 * used / RUNTIME))
    elif m > CUT:
        ups = min(100, ups + 2)
    ups_out = power or ups > 0                       # UPS feeds router, alarm server, PLCs (not compressors)
    fiber = ups_out and m < CUT + CABINET            # the street cabinet loses power 3 minutes later
    cell = grid or (gen and m >= CUT + gen_start + 2)   # cellular router is on a grid-only outlet; 2 min boot
    for f in RATE:
        temp[f] = max(-800, temp[f] - 5) if power else temp[f] + RATE[f]
    rows.append('2027-05-09T%02d:%02d,%s,%s,%d,%s,%s,%s,%s,%.1f,%.1f,%.1f' % (
        2 + m // 60, m % 60, *['up' if x else 'down' for x in (grid, gen)], ups,
        *['up' if x else 'down' for x in (ups_out, fiber, cell, ups_out)],
        temp['F1'] / 10, temp['F2'] / 10, temp['F3'] / 10))
open(out, 'w').write('\n'.join(rows) + '\n')
EOF
# Write power_event.py: reads the telemetry CSV and reports what the power cut did
cat > power_event.py <<'EOF'
"""Read FAKE Cold Store telemetry and report what a power cut did.
Usage: power_event.py TELEMETRY.csv"""
import csv, sys
LIMIT = -70.0   # FAKE storage limit for the samples, degrees C
rows = list(csv.DictReader(open(sys.argv[1])))
hm = lambda r: r['time'][11:]
first = lambda cond: next((r for r in rows if cond(r)), None)
lost = first(lambda r: r['grid'] == 'down')
gen = first(lambda r: r['generator'] == 'up')
print('grid lost %s; generator online %s' % (hm(lost), hm(gen) if gen else 'never'))
low = min(rows, key=lambda r: int(r['ups_pct']))
print('UPS lowest charge %s%% at %s; UPS output lost: %s' % (
    low['ups_pct'], hm(low), hm(first(lambda r: r['ups_output'] == 'down')) if first(lambda r: r['ups_output'] == 'down') else 'never'))
print('compressors without power: %d min' % sum(1 for r in rows if r['grid'] == 'down' and r['generator'] == 'down'))
for f in ('F1', 'F2', 'F3'):
    hot = [r for r in rows if float(r[f]) > LIMIT]
    peak = max(float(r[f]) for r in rows)
    print('%s peak %.1f C: %s' % (f, peak, 'above %.1f from %s, %d min' % (LIMIT, hm(hot[0]), len(hot)) if hot else 'within limit'))
raised = first(lambda r: r['alarm_server'] == 'up' and any(float(r[f]) > LIMIT for f in ('F1', 'F2', 'F3')))
if not raised:
    print('alarm: none raised' + (' (alarm server had no power)' if any(r['alarm_server'] == 'down' for r in rows) else ''))
else:
    i = rows.index(raised)
    sent = next((r for r in rows[i:] if r['alarm_server'] == 'up' and (r['fiber'] == 'up' or r['cellular'] == 'up')), None)
    path = 'never' if not sent else '%s over %s' % (hm(sent), 'fiber' if sent['fiber'] == 'up' else 'cellular')
    print('alarm raised %s (fiber %s, cellular %s); reached on-call: %s' % (
        hm(raised), raised['fiber'], raised['cellular'], path))
    gap = first(lambda r: r['time'] > raised['time'] and r['alarm_server'] == 'down')
    if gap and (not sent or gap['time'] < sent['time']):
        print('WARNING: alarm server lost power at %s with the alarm still queued' % hm(gap))
EOF
# Write the May 9 telemetry to power-0509-FAKE.csv
python3 make_telemetry.py power-0509-FAKE.csv
# Print only the header (line 1) and a few rows (-n: print nothing else)
sed -n '1p;11,14p;35,36p' power-0509-FAKE.csv
# Report what the power cut did
python3 power_event.py power-0509-FAKE.csv
)
```
```text
time,grid,generator,ups_pct,ups_output,fiber,cellular,alarm_server,F1,F2,F3
2027-05-09T02:09,up,down,100,up,up,up,up,-80.0,-80.0,-80.0
2027-05-09T02:10,down,down,97,up,up,down,up,-79.6,-79.4,-79.7
2027-05-09T02:11,down,down,93,up,up,down,up,-79.2,-78.8,-79.4
2027-05-09T02:12,down,down,90,up,up,down,up,-78.8,-78.2,-79.1
2027-05-09T02:33,down,up,31,up,down,down,up,-72.2,-67.8,-74.4
2027-05-09T02:34,down,up,33,up,down,up,up,-72.7,-68.3,-74.9
grid lost 02:10; generator online 02:32
UPS lowest charge 27% at 02:31; UPS output lost: never
compressors without power: 22 min
F1 peak -71.2 C: within limit
F2 peak -66.8 C: above -70.0 from 02:26, 12 min
F3 peak -73.4 C: within limit
alarm raised 02:26 (fiber down, cellular down); reached on-call: 02:34 over cellular
```

The UPS did its job: it fell to 27 percent and never dropped its load. F1 and F3 stayed within limit. F2 warmed faster (its door seal is worn, in this FAKE data) and was above -70 C for 12 minutes, from 02:26. Each minute is one row, so the 12 minutes are 6 rows before the generator came on at 02:32 and 6 after it, because the model cools a freezer by only 0.5 C a minute. The model is deliberately simple: fixed warming and cooling rates, a battery that drains evenly, and a generator that carries the load the minute it starts. Real compressors, batteries and transfer switches are less tidy, so use the numbers your own site measures.

The alarm is the real finding. It was raised at 02:26, on time, and reached the on-call phone at 02:34. Fiber was down because the FAKE carrier's street cabinet ran out of battery at 02:13, three minutes into the cut. The cellular backup router was on a grid-only outlet, so it came back only after the generator started and it rebooted. The backup failed for the same reason as the thing it backed up, and no network diagram shows that, because the problem is on the power side.

### Check your understanding

1. In the May 6 log, Jordan's badge-out at 11:30 was flagged NO-BADGE-IN. Which earlier finding most likely explains it, and why is a badge-out record useful evidence?
2. The vestibule removed every finding at D2, but D3 still had two. What does that tell you about where a vestibule helps, and what would you use at D3?
3. On May 9 the UPS never ran out, yet the alarm reached on-call 8 minutes after it was raised. Explain to a facilities manager why, and the one change that would fix most of it.

## Telecommunications dependencies

### The problem

The power cut showed that an alarm is only as good as the path that carries it. Pat asks Jordan to map everything the freezer alarm needs, from the alarm server to the person on call, and find what one failure can stop. Polar Facilities says the site is covered: it has fiber and a cellular backup.

### A real carrier outage

On February 22, 2024, AT&T Mobility had a nationwide outage. The FCC's Public Safety and Homeland Security Bureau reported on it on July 22, 2024: a misconfigured network element was added during a routine night maintenance window, and about three minutes later, around 2:45 a.m. Central time, all voice and 5G data service for AT&T wireless customers was unavailable. It affected more than 125 million devices, blocked more than 92 million voice calls and prevented more than 25,000 calls from reaching 911. Full restoration took at least 12 hours. FirstNet, the first-responder network, was restored first, by about 5:00 a.m. The report found that the change did not follow AT&T's procedures, which require peer review, that post-installation testing should have caught the error, and that safeguards and controls over approving changes to the core network were insufficient.

On the carrier's side, this is change control with peer review and testing. On the customer's side, it is a dependency question: a site whose fiber, cellular backup, alarm dialer and staff phones all ran on that carrier lost all of them at once. Two links from one carrier are redundancy against a cut cable, not against the carrier.

### Carrier diversity

**Carrier diversity** means getting primary and backup telecommunications from providers, and over physical paths, that do not share equipment, networks or routes, so one failure cannot take both. NIST SP 800-53 control CP-8 asks for alternate telecommunications services, with enhancements that say exactly this: obtain them so they are unlikely to share a single point of failure with the primary (CP-8(2)), and from providers separated from the primary so they are not exposed to the same threats (CP-8(3)). CP-8(4) adds: ask the providers for their contingency plans and evidence that they test them. CP-8 itself asks you to set the time within which service must resume, which is the RTO from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5) applied to the alarm path.

Diversity is harder than a second contract. A cellular plan can be resold on the same carrier's network, and two fiber providers can share one duct, the buried pipe that carries cables along a street. You find these by writing the dependencies down one level deeper than the contract.

![Carrier diversity: one carrier for fiber, cellular backup, alarm dialer and phones fails all at once, while diverse providers and paths share no equipment, networks or routes. Hidden sharing, such as resold cellular plans or one duct, shows up one level below the contract, and NIST SP 800-53 CP-8 and its enhancements set the requirements.](assets/b-04-carrier-diversity.svg)

### Worked example: mapping the alarm path

`deps-v1-FAKE.json` writes the alarm path as a graph.

Each node lists what it `needs`: every group is required, and any one member of a group is enough, so `[["fiber-path", "cell-path"]]` means fiber or cellular. Logical nodes cannot fail on their own; everything else can. A `conduit` node here is a physical cable route, such as a street duct, not the network conduit of [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1).

`spof.py` fails each node in turn and checks whether the alarm still reaches on-call. Its function `up()` is recursive: a node is up if it has not failed and every group in its `needs` has at least one member that is up, which it finds by calling itself on that member; `all(any(...))` says exactly that. It then checks each group of alternatives for a shared carrier or conduit, writes the graph in Graphviz's DOT language and renders it with `dot -Tsvg`.

A dashed edge points to one member of a group of alternatives (an "or"); a solid edge is a plain requirement. It counts nodes and edges from `dot -Tplain`, a text format with one `node` line per node and one `edge` line per edge. Open `deps-v1-FAKE.svg` in a browser to see it.

If Graphviz is missing, `spof.py` says so, skips the drawing and still prints the analysis; it stops with a message if the JSON file is missing, names a node it does not define, or `--fail` names a node that does not exist, so a typo cannot pass as a clean result.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Write the v1 FAKE alarm path as a dependency graph: each node lists what it needs
cat > deps-v1-FAKE.json <<'EOF'
{"design": "v1 (as found, FAKE)", "target": "alarm-reaches-oncall",
 "nodes": {
  "alarm-reaches-oncall": {"kind": "logical", "needs": [["sms-channel"], ["oncall-kokafor"]]},
  "sms-channel": {"kind": "logical", "needs": [["alarm-server"], ["sms-provider"], ["fiber-path", "cell-path"]]},
  "fiber-path": {"kind": "logical", "needs": [["site-router"], ["fiber-link"]]},
  "cell-path": {"kind": "logical", "needs": [["cell-router"]]},
  "fiber-link": {"kind": "link", "owner": "jdoe", "needs": [["carrier-a"], ["duct-n1"]]},
  "cell-router": {"kind": "device", "owner": "jdoe", "needs": [["carrier-a"], ["circuit-grid-only"]]},
  "site-router": {"kind": "device", "owner": "jdoe", "needs": [["ups-1"]]},
  "alarm-server": {"kind": "device", "owner": "kokafor", "needs": [["ups-1"]]},
  "ups-1": {"kind": "power", "owner": "kokafor", "needs": [["grid", "generator"]]},
  "circuit-grid-only": {"kind": "power", "owner": "kokafor", "needs": [["grid"]]},
  "grid": {"kind": "power", "owner": "kokafor"},
  "generator": {"kind": "power", "owner": "kokafor"},
  "carrier-a": {"kind": "carrier", "owner": "jdoe"},
  "duct-n1": {"kind": "conduit", "owner": "jdoe"},
  "sms-provider": {"kind": "vendor", "owner": "jdoe"},
  "oncall-kokafor": {"kind": "person", "owner": "pwalsh"}
 }}
EOF
# Write spof.py: finds single points of failure in the graph, optionally fails named nodes (--fail), and draws it with graphviz if present
cat > spof.py <<'EOF'
"""Find single points of failure in a FAKE dependency graph and render it with graphviz.
needs = list of groups; every group is required, any one member of a group is enough.
Usage: spof.py DEPS.json [--fail a,b,...]
Without Graphviz it skips the drawing and still prints the analysis."""
import json, shutil, subprocess, sys
if len(sys.argv) < 2:
    sys.exit(__doc__)
try:
    d = json.load(open(sys.argv[1]))
    N, T = d['nodes'], d['target']
except (OSError, ValueError, KeyError) as err:
    sys.exit('spof.py: cannot read %s (%s); rerun the worked example blocks in order' % (sys.argv[1], err))
named = {a for n in N for g in N[n].get('needs', []) for a in g} | {T}
if named - set(N):
    sys.exit('spof.py: %s needs nodes it does not define: %s' % (sys.argv[1], ' '.join(sorted(named - set(N)))))

def up(n, failed):
    return n not in failed and all(any(up(a, failed) for a in g) for g in N[n].get('needs', []))

def below(n):
    out = set()
    for g in N[n].get('needs', []):
        for a in g:
            out |= {a} | below(a)
    return out

if '--fail' in sys.argv:
    failed = set(sys.argv[sys.argv.index('--fail') + 1].split(','))
    if failed - set(N):
        sys.exit('spof.py: no node named %s in %s' % (' '.join(sorted(failed - set(N))), sys.argv[1]))
    down = sorted(n for n in N if not up(n, failed) and n not in failed and n != T)
    print('%s, failed %s: target %s; also down: %s' % (
        d['design'], ','.join(sorted(failed)), 'UP' if up(T, failed) else 'DOWN', ' '.join(down) or 'nothing'))
    sys.exit(0)
stem = sys.argv[1].rsplit('.', 1)[0]
dot = ['digraph deps {', '  rankdir=LR;']
for n in sorted(N):
    dot.append('  "%s" [label="%s\\n(%s)"];' % (n, n, N[n]['kind']))
    for g in N[n].get('needs', []):
        for a in g:
            dot.append('  "%s" -> "%s"%s;' % (n, a, ' [style=dashed]' if len(g) > 1 else ''))
dot.append('}')
open(stem + '.dot', 'w').write('\n'.join(dot) + '\n')
if shutil.which('dot'):
    subprocess.run(['dot', '-Tsvg', '-o', stem + '.svg', stem + '.dot'], check=True)
    plain = subprocess.run(['dot', '-Tplain', stem + '.dot'], check=True, capture_output=True, text=True).stdout
    count = lambda w: sum(1 for line in plain.splitlines() if line.startswith(w + ' '))
    print('%s: rendered %s.svg with %d nodes and %d edges' % (d['design'], stem, count('node'), count('edge')))
else:
    print('%s: dot not found, so %s.svg was not drawn; install the graphviz package (see Before you start)' % (d['design'], stem))
spofs = [n for n in sorted(N) if N[n]['kind'] != 'logical' and not up(T, {n})]
for n in spofs:
    print('  SPOF %-15s %-8s owner %s' % (n, N[n]['kind'], N[n]['owner']))
print('  single points of failure: %d' % len(spofs))
for n in sorted(N):
    for g in N[n].get('needs', []):
        if len(g) > 1:
            shared = set.intersection(*[below(a) | {a} for a in g])
            shared = sorted(x for x in shared if N[x]['kind'] in ('carrier', 'conduit'))
            print('  alternatives %s: shared carrier or conduit: %s' % (' / '.join(g), ' '.join(shared) or 'none'))
EOF
# Find the single points of failure in v1
python3 spof.py deps-v1-FAKE.json
)
```
```text
v1 (as found, FAKE): rendered deps-v1-FAKE.svg with 16 nodes and 18 edges
  SPOF alarm-server    device   owner kokafor
  SPOF carrier-a       carrier  owner jdoe
  SPOF oncall-kokafor  person   owner pwalsh
  SPOF sms-provider    vendor   owner jdoe
  SPOF ups-1           power    owner kokafor
  single points of failure: 5
  alternatives fiber-path / cell-path: shared carrier or conduit: carrier-a
  alternatives grid / generator: shared carrier or conduit: none
```

Five single points of failure, each with an owner. The carrier, `carrier-a`, is the one Polar Facilities missed: the cellular plan rides carrier A's network, so the two "independent" links share a carrier, and the shared-carrier check names it. The others are just as real: one alarm server, one SMS provider, one UPS and one person on call can each let a freezer warm up in silence. Kofi as the only on-call person is a SPOF owned by Pat, because staffing is a security decision too.

### Worked example: a diversified design

Design v2 changes four things: the cellular router moves to carrier B, it moves onto the UPS, a battery-backed autodialer in the freezer panel (a device that phones a person with a recorded message when the alarm trips) calls the on-call person over carrier B as a second channel, and a second on-call person is added. Then both designs face a FAKE repeat of February 22: carrier A down for 12 hours.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Run the Python below: copy v1 into deps-v2-FAKE.json with carrier B, the UPS-backed router, the autodialer and a night on-call added
python3 - <<'EOF'
import json
d = json.load(open('deps-v1-FAKE.json'))
n = d['nodes']
d['design'] = 'v2 (diversified, FAKE)'
n['alarm-reaches-oncall']['needs'] = [['sms-channel', 'dialer-channel'], ['oncall-kokafor', 'oncall-night']]
n['cell-router']['needs'] = [['carrier-b'], ['ups-1']]
n['dialer-channel'] = {'kind': 'logical', 'needs': [['autodialer'], ['carrier-b']]}
n['autodialer'] = {'kind': 'device', 'owner': 'kokafor'}
n['carrier-b'] = {'kind': 'carrier', 'owner': 'jdoe'}
n['oncall-night'] = {'kind': 'person', 'owner': 'pwalsh'}
del n['circuit-grid-only']
json.dump(d, open('deps-v2-FAKE.json', 'w'), indent=1, sort_keys=True)
EOF
# Find the single points of failure in v2
python3 spof.py deps-v2-FAKE.json
# Print a heading
echo "--- what-if: carrier A fails nationwide for 12 hours (FAKE)"
# Fail carrier A in v1 and show what still works
python3 spof.py deps-v1-FAKE.json --fail carrier-a
# Fail carrier A in v2
python3 spof.py deps-v2-FAKE.json --fail carrier-a
)
```
```text
v2 (diversified, FAKE): rendered deps-v2-FAKE.svg with 19 nodes and 21 edges
  single points of failure: 0
  alternatives sms-channel / dialer-channel: shared carrier or conduit: carrier-b
  alternatives oncall-kokafor / oncall-night: shared carrier or conduit: none
  alternatives fiber-path / cell-path: shared carrier or conduit: none
  alternatives grid / generator: shared carrier or conduit: none
--- what-if: carrier A fails nationwide for 12 hours (FAKE)
v1 (as found, FAKE), failed carrier-a: target DOWN; also down: cell-path cell-router fiber-link fiber-path sms-channel
v2 (diversified, FAKE), failed carrier-a: target UP; also down: fiber-link fiber-path
```

Design v2 has no single point of failure, and the alarm still reaches someone with carrier A gone. The output also shows it is not perfect: the SMS channel's cellular path and the autodialer share carrier B. That is not a SPOF, because fiber over carrier A survives carrier B failing alone, but both carriers failing together would silence both channels. Single-failure analysis is the floor; real outages are often two things at once, which you test with `--fail a,b`.

Two more limits. The graph is only as true as what you wrote into it: take nodes from site walks, carrier route documents and power drawings, and update it with every change. And the alarm path has the same requirement as an out-of-band management path: it must work when the main network does not. At handover, the old alarm server's disks go through media sanitization like any other storage.

### Check your understanding

4. A manager thought v1's fiber plus cellular backup removed every single point of failure. Explain why carrier-a still was one and which output line shows it.
5. Design v2 shows the SMS channel and the dialer channel sharing carrier-b, but zero SPOFs. Explain why, and when that shared carrier would matter.
6. A manager assumed carrier outages come from cut cables, but the AT&T one followed a network change. Explain which control broke at the carrier and which one a customer can rely on.

## Common mistakes

**Reading a badge log as a head count.** A grant shows which card was used, not how many people went through. Compare it with door and counter logs before you trust it.

**Buying a backup link from the same carrier.** A resold cellular plan or a second circuit through the same duct shares the failure. Ask the provider which network and which route it uses, and write the answer into the dependency graph.

**Sizing the UPS without timing the generator.** Runtime on a label is not runtime at today's load. Test the full failover under load and record how long the generator really takes.

**Building an alarm that needs what failed.** An alarm path that needs grid power, the site network or the main carrier will be quiet exactly when it matters. Power it from the UPS and give it a second channel.

**Treating zero SPOFs as done.** Single failures are the minimum test. Check common-cause pairs (storm, regional power, carrier) and redo the graph after every change.

## Try it

This exercise takes about 20 minutes. Every part runs in `~/mBlab/physical`, the folder the worked examples made, and reads files they wrote. If a file is missing (for example `make_telemetry.py` or `deps-v2-FAKE.json`), rerun the worked examples' blocks in order, from "a day of door D2" to "a diversified design"; they rewrite their files from scratch, so running them twice is safe. Parts 1 to 3 need no sudo, network or ports; Part 4 needs no commands.

**Part 1: a slower generator**

Purpose: practice reading power telemetry to decide whether the UPS covers the generator start and whether the alarm reached a person.

Do: suppose the generator takes 40 minutes to start instead of 22. Rebuild the telemetry with that start time and read it. Does the UPS cover the gap, and does the alarm reach anyone?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Rebuild the telemetry with the generator starting after 40 minutes
python3 make_telemetry.py power-gen40-FAKE.csv 40
# Report what that power cut did
python3 power_event.py power-gen40-FAKE.csv
)
```
```text
grid lost 02:10; generator online 02:50
UPS lowest charge 0% at 02:39; UPS output lost: 02:39
compressors without power: 40 min
F1 peak -64.0 C: above -70.0 from 02:35, 26 min
F2 peak -56.0 C: above -70.0 from 02:26, 51 min
F3 peak -68.0 C: above -70.0 from 02:43, 10 min
alarm raised 02:26 (fiber down, cellular down); reached on-call: 02:52 over cellular
WARNING: alarm server lost power at 02:39 with the alarm still queued
```

Expected: the output above. Read the UPS line first, then the three freezer lines, then the alarm line and the WARNING under it.

If it differs: an error that `make_telemetry.py` cannot be opened means you are not in `~/mBlab/physical` or skipped the May 9 worked example; rerun that block. Different times mean the `40` was mistyped; rerun the block as shown, which overwrites `power-gen40-FAKE.csv`.

**Part 2: a storm takes two things at once**

Purpose: test a common-cause pair, which a single-failure check misses.

Do: a storm cuts the street duct and the grid at the same time. Fail both in each design. Which design keeps the alarm path working, and why does v1 fail even though neither failure alone is a SPOF in v1?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Print a heading
echo "--- a storm: the street duct is cut and the grid is down at the same time (FAKE)"
# Fail the street duct and the grid together in v1
python3 spof.py deps-v1-FAKE.json --fail duct-n1,grid
# The same two failures in v2
python3 spof.py deps-v2-FAKE.json --fail duct-n1,grid
)
```
```text
--- a storm: the street duct is cut and the grid is down at the same time (FAKE)
v1 (as found, FAKE), failed duct-n1,grid: target DOWN; also down: cell-path cell-router circuit-grid-only fiber-link fiber-path sms-channel
v2 (diversified, FAKE), failed duct-n1,grid: target UP; also down: fiber-link fiber-path
```

Expected: the output above, with `target DOWN` for v1 and `target UP` for v2. The `also down` list shows which paths the two failures took with them.

If it differs: if `spof.py` says it cannot read a `deps-v...` file, rerun the two worked-example blocks under Telecommunications dependencies. If it says there is no node with a name you typed, check the names after `--fail` against the JSON file; a misspelled name is refused rather than counted as a failure that changed nothing.

**Part 3: a second carrier that is not**

Purpose: test a provider's claim of diversity by mapping one level deeper than the contract.

Do: Polar Facilities proposes v3: v2, but with "carrier B" bought from a reseller that uses carrier A's core network. The block copies v2 into a new file, `deps-v3-FAKE.json`, adds that one dependency and runs both checks; your v1 and v2 files are not changed. What did the analysis find?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the physical lab folder ~/mBlab/physical
cd ~/mBlab/physical
# Run the Python below: copy v2 into deps-v3-FAKE.json and make carrier B need carrier A's core
python3 - <<'EOF'
import json
d = json.load(open('deps-v2-FAKE.json'))
d['design'] = 'v3 (Polar Facilities proposal, FAKE)'
d['nodes']['carrier-b']['needs'] = [['carrier-a']]   # carrier B resells capacity on carrier A's core
json.dump(d, open('deps-v3-FAKE.json', 'w'), indent=1, sort_keys=True)
EOF
# Find the single points of failure in v3
python3 spof.py deps-v3-FAKE.json
# Fail carrier A in v3
python3 spof.py deps-v3-FAKE.json --fail carrier-a
)
```
```text
v3 (Polar Facilities proposal, FAKE): rendered deps-v3-FAKE.svg with 19 nodes and 22 edges
  SPOF carrier-a       carrier  owner jdoe
  single points of failure: 1
  alternatives sms-channel / dialer-channel: shared carrier or conduit: carrier-a carrier-b
  alternatives oncall-kokafor / oncall-night: shared carrier or conduit: none
  alternatives fiber-path / cell-path: shared carrier or conduit: carrier-a
  alternatives grid / generator: shared carrier or conduit: none
v3 (Polar Facilities proposal, FAKE), failed carrier-a: target DOWN; also down: carrier-b cell-path cell-router dialer-channel fiber-link fiber-path sms-channel
```

Expected: the output above. Look at the SPOF count, the two `alternatives` lines that name carrier-a, and the last line.

If it differs: if the first line says `dot` was not found, Graphviz is not installed; the lines under it still hold, and the install command in Before you start adds the drawing. If `deps-v2-FAKE.json` is missing, rerun the "diversified design" block first. Rerunning this block is safe: it rebuilds v3 from v2 each time.

**Part 4: write it up**

Purpose: practice the reviewer's writing: a finding someone can act on, and a question a provider must answer.

Do: write two short answers; no commands are needed.

1. Write the May 6 09:40 finding at D2 for Pat in four or five sentences: what the logs show (times, badges, seconds open, people counted), what they cannot prove, what video must confirm, and one fix with an owner.
2. Write one or two questions for the reseller selling "carrier B" in Part 3, worded so the answer can go straight into the dependency graph.

Expected: compare with the model answers under Check your answers. Yours need not match word for word, but they should give the times and the evidence, keep what the logs show apart from what they prove, and ask about the network and the physical route, not only the contract.

If it differs: if your finding states as fact who walked in behind Kofi, reread the paragraph after the May 6 output: logs show which cards were used, and video and a conversation show who did what.

## Summary

- Badge, door and people-counter logs together show tailgating, forced and held doors and badge-out-without-badge-in; a badge grant alone shows none of it.
- An access control vestibule stops tailgating at the door it is on; other doors, such as a loading dock, need held-door alarms and camera review.
- Environmental controls keep conditions within limits and alarm on drift; an alarm is only useful if it reaches a person in time.
- A UPS carries the control load until the generator starts; check its runtime at real load against the measured generator start, and keep alarm equipment on it.
- Carrier diversity means backup telecom links that share no carrier, network, route or power with the primary; NIST CP-8(2) and CP-8(3) ask for exactly that.
- A dependency graph with every failable node and an owner finds single points of failure that contracts and diagrams hide, including people and vendors.
- Single-failure checks are the minimum; test common-cause pairs and redo the graph after every change.

### Key terms

- **Tailgating:** following an authorized person through a controlled door without presenting your own credential, with or without their knowledge; also called piggybacking.
- **Access control vestibule:** a small space between two interlocking doors in which a person's authorization is checked before the inner door opens, so only one authorized person passes per credential.
- **Environmental control:** a control that keeps the physical conditions equipment or stored material depend on, such as temperature, humidity, power, water and fire, within limits, and monitors and alarms when they drift.
- **Uninterruptible power supply (UPS):** a device that powers connected equipment from batteries the moment mains power fails, long enough to ride through a short outage or until a generator takes over.
- **Carrier diversity:** getting primary and backup telecommunications from providers and over physical paths that share no equipment, network or route, so one failure cannot take both.

## Check your answers

1. **The 08:15 tailgate behind Ana.** Two people went in on one grant, and Jordan is the one person who later left without ever badging in. A badge-out record is useful because it names the person, which the people counter cannot; together they turn "someone followed" into "`jlee` followed Ana", which is then confirmed by asking or by video.
2. **A vestibule protects only its own door.** D2's findings went to zero because the interlock allows one person per grant. D3, a loading dock, cannot work as an airlock, so it needs a held-door alarm that someone answers, camera review of each flagged opening and a badge-only inner door to the cold hall.
3. **Both alarm paths were down.** Fiber failed at 02:13 when the carrier's street cabinet lost power, and the cellular router was on a grid-only outlet, so it came back only after the generator started and the router rebooted at 02:34. Moving the cellular router onto the UPS would have sent the alarm at 02:26, provided the carrier's own cell site stayed up.
4. **The cellular plan rode carrier A's network.** Both telecom paths needed carrier-a, so one carrier failure stopped both. The line `alternatives fiber-path / cell-path: shared carrier or conduit: carrier-a` named it, and `SPOF carrier-a` confirmed it.
5. **Fiber over carrier A still works when carrier B fails alone.** A SPOF is one failure that stops the service, and no single failure does that in v2. The shared carrier matters when carrier B fails at the same time as carrier A or the duct, a common-cause pair. Whether to accept that is a risk decision with an owner.
6. **Change control on the carrier's side; carrier diversity on the customer's.** The change skipped the peer review AT&T's own procedures required and was not tested well enough, which is the control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6). A customer cannot fix a carrier's change process, but can make sure its alarm and backup links do not all depend on that one carrier.

**Try it answers.**

1. The run printed `UPS lowest charge 0% at 02:39; UPS output lost: 02:39` and `WARNING: alarm server lost power at 02:39 with the alarm still queued`. **No: the UPS ran out 11 minutes before the generator came online.** All three freezers went above the limit (F2 for 51 minutes), and the alarm raised at 02:26 is shown reaching on-call at 02:52, but only because this model keeps a queued alarm through a power loss; check whether your real alarm server does, because it may not. A 30-minute UPS does not cover a 40-minute generator start.
2. Design v1 printed `target DOWN` and v2 `target UP`. **Design v2 survives because its cellular router is on the UPS and uses carrier B.** In v1 the duct cut stops fiber and the grid loss stops the cellular router, which is on a grid-only outlet. Neither failure alone is a SPOF, because each leaves the other path; together they are a common-cause pair, which is why single-failure checks are not enough.
3. The run printed `SPOF carrier-a` with `single points of failure: 1`, `shared carrier or conduit: carrier-a carrier-b` for the two channels, and with carrier A failed `target DOWN`, with carrier-b, the cellular path and the dialer all down. **Two contracts, one network.** A reseller on carrier A's core is not carrier diversity; ask every provider whose network and route it really uses.
4. **A finding states evidence, limits and a fix.** A model finding: "On May 6 at 09:40:00 the D2 reader denied polar-vendor's badge. At 09:40:20 Kofi badged in, and at 09:40:22 the door opened for 48 seconds (limit 30) while the people counter counted two people in on that one grant. polar-vendor badged out at 17:05 with no badge-in that day. The logs show which cards were used and how many people the counter saw; they do not prove who walked in, so video for 09:40:00 to 09:41:10 must confirm who followed Kofi. Fix: enable the D2 interlock through change control (owner `kokafor`) and confirm the vendor escort rule with Pat." A model provider question: "Whose core and radio network carries your service from our site, and does any part of your route (duct, street cabinet, cell site or core) depend on carrier A? Please send the route document and evidence of your last contingency test."

## Sources and further reading

Sources checked November 14, 2026 (UTC) and rechecked November 20, 2026 (Module B review; the FCC report now opens, so the two trade-press summaries that could not be opened again were dropped). Northstar, Northstar Cold Store, Polar Facilities and every person, log, reading and carrier in the labs are made-up teaching data.

- National Energy System Operator (NESO), [NESO publishes final report from the review into the North Hyde Substation outage](https://www.neso.energy/national-energy-system-operator-publishes-final-report-review-north-hyde-substation-outage) (July 2, 2025) and the [North Hyde Review Final Report](https://www.neso.energy/document/363891/download) (June 30, 2025): the 23:21 trip, the bushing failure most likely from moisture, the July 2018 oil sample, 71,655 customers, Heathrow's three supply points, closure at 01:11 on March 21, airfield generators for runways and safety systems, the 10 to 12 hour manual reconfiguration, and the 12 recommendations.
- FCC Public Safety and Homeland Security Bureau, [February 22, 2024 AT&T Mobility Network Outage Report and Findings](https://docs.fcc.gov/public/attachments/DOC-404150A1.pdf) (July 22, 2024): the primary report, read November 20, 2026: the misconfigured network element placed into production at 2:42 a.m. in a routine night maintenance window, the outage from 2:45 a.m. Central, more than 125 million devices, more than 92 million blocked calls and more than 25,000 calls to 911, FirstNet infrastructure restored by 5:00 a.m., at least 12 hours to full restoration, and the missing peer review, testing and change-approval safeguards.
- Dan Robinson, The Register, [Failure to follow proper procedures caused US-wide AT&T outage, FCC says](https://www.theregister.com/2024/07/23/atandt_outage_fcc_report) (July 23, 2024): the misconfigured element added in a night maintenance window, start at 2:45 a.m. CST three minutes later, post-installation testing, missing peer review, insufficient safeguards and controls over approving core network changes, FirstNet restored by 5:00 a.m., at least 12 hours to full restoration.
- Benton Institute, [February 22, 2024 AT&T Mobility Network Outage Report and Findings](https://benton.org/headlines/february-22-2024-att-mobility-network-outage-report-and-findings) (July 23, 2024): summary of the report and the link to the FCC PDF.
- NIST, SP 800-53 Rev. 5.2.0 controls, read from the OSCAL catalog in [usnistgov/oscal-content](https://github.com/usnistgov/oscal-content) v1.6.0: PE-3 Physical Access Control and PE-3(8) Access Control Vestibules (the discussion names piggybacking and tailgating), PE-6 Monitoring Physical Access (its discussion lists out-of-sequence accesses), PE-11 Emergency Power and PE-11(1), PE-13 Fire Protection, PE-14 Environmental Controls and PE-14(2) Monitoring with Alarms and Notifications, PE-15 Water Damage Protection, CP-8 Telecommunications Services with CP-8(2), CP-8(3) and CP-8(4).
- Graphviz, [plain output format](https://graphviz.org/docs/outputs/plain/): one node line per node and one edge line per edge, used to count the rendered graph.

---

Previous: [Mobile, macOS and sector contexts](B-03_mobile-and-macos.md) (Lesson B.3)

[Elective B overview](00_Module_overview.md)

Next: [Hardware attacks and tamper evidence](B-05_hardware-attacks.md) (Lesson B.5)
