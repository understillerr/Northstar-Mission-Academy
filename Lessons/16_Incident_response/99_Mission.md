# Mission 16: Reconstruct the portal incident without overstating the evidence

Module 16: Incident response

## Briefing

This Mission is its own version of the November 4 incident, with its own logs and times, so work from them and not from the times in the lessons. It's the morning of November 5. Yesterday at 14:10 UTC an alert fired on a large export from Northstar's research portal, and the incident has been contained. Now the claims are arriving. A manager's email says the attacker exported data before anyone was even phished. A colleague's notes say the attacker read someone's email and uploaded the data to a file-sharing site. Someone else is sure the address in the first alert belonged to one machine all day. Pat Walsh (`pwalsh`), the incident commander, has to brief leadership at noon, and she wants every statement in that briefing to be backed by evidence or clearly marked as unknown.

You have one day of five logs: DHCP leases, the web proxy, identity provider sign-ins, the portal's application log and EDR events from endpoints and servers. Each line has an ID in its first column. You also have a list of ten claims people have made about the incident. Your job is to label each claim **supported** (a log line shows it's true), **contradicted** (a log line shows it's false) or **unsupported** (these logs can't show it either way), and to cite the lines that prove it. Then build the timeline and write the report Pat will brief from.

The traps are the ones this module taught you to look for. One source writes local time, not UTC. One internal address belonged to two machines during the day. One source has a gap. And some claims sound plausible but simply aren't in any log: the absence of evidence isn't evidence of anything.

Your day is generated from a seed you choose. It retells the incident from this module's lessons, but it's a separate practice case: the alert time, the addresses, the row counts and some of the events differ from [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2) and [Incident communication](16-04_incident-communication.md) (Lesson 16.4), so work only from the logs in your folder and the times in this Briefing. It's a few CSV files and a standard-library Python script: nothing touches a real system, and nothing is downloaded.

Plan for two to three hours for Part 1.

**Part 2: a real host, end to end.** Part 1's day is generated, so its traps are ones someone planted. Part 2 is real telemetry. On August 4, 2022, the Open Threat Research Forge recorded a Windows 10 lab PC named PEDRO01 three times while someone with an elevated shell turned off its event logging, each time by a different method. These are the recordings of dataset `SDWIN-220708104215` (MIT license) that you rebuilt a process tree from in [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1). Treat the three as one morning on one Northstar laptop. Your SIEM raises the alert; you take it through triage, scope, a timeline in one clock, a containment decision and a two-page report, and you score the report against the rubric in "What to hand in". Nothing in Part 2 runs an attack: you replay recorded JSON into your own Wazuh server and read it with `jq`.

Plan for another three to four hours. Part 2 is required.

## Before you start

This Mission uses the whole module. Reread these if anything below is unfamiliar:

- [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1): events, incidents and severity.
- [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2): pivoting, DHCP at the right time, one clock, dwell time.
- [Containment decisions](16-03_containment.md) (Lesson 16.3): footholds.
- [Incident communication](16-04_incident-communication.md) (Lesson 16.4): situation reports, and claiming no more than the evidence shows.
- [Eradication and recovery](16-05_eradication.md) (Lesson 16.5): root cause and contributing factors.
- [Learning from incidents](16-06_post-incident.md) (Lesson 16.6): corrective actions.
- [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5): observation, inference and confidence.

Work in WSL2 Ubuntu 24.04 or a Linux VM. You need `python3`; `head`, `wc`, `grep`, `sort` and the `q.py` tool from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1) will help. `q.py` is in `~/m15lab/event-search/`; if it's gone, rerun that lesson's first worked example to make it again. It loads every CSV file in the folder you run it from, so run it from inside `~/mission-16/state`, where each CSV file becomes a table of the same name (`auth`, `portal` and so on). Nothing in Part 1 needs `sudo`, changes your system or uses the network, so Part 1 needs no snapshot.

**Set up the day.** Make a folder for the Mission and move into it:

**Linux**

```bash
# Make the Mission folder and move into it (-p: no error if it already exists)
mkdir -p ~/mission-16 && cd ~/mission-16
```

Next, save the script below in that folder as `mission16.py`. The simplest way is the `nano` editor: run `nano mission16.py`, paste the whole script (in Windows Terminal, right-click or press Ctrl+Shift+V), press Ctrl+O and then Enter to save, and Ctrl+X to leave. Read the script before you run it: `make` builds the day and `check` grades your answer.

```python
#!/usr/bin/env python3
"""Mission 16: reconstruct the portal incident without overstating the evidence.

  mission16.py make --seed N --out DIR      build one day of logs and a list of claims in DIR
  mission16.py check DIR ANSWER.json        grade your label and citations for every claim

DIR holds five logs for November 4, 2026, each line with an ID in its first column:
  dhcp.csv    D-...  DHCP leases (UTC)
  proxy.csv   X-...  web proxy (UTC)
  auth.csv    A-...  identity provider sign-ins (UTC)
  portal.csv  P-...  research portal application log (LOCAL time, written with its UTC offset)
  edr.csv     E-...  endpoint and server events (UTC)
and claims.json, statements someone has made about the incident. Label each claim
"supported" (a log line shows it), "contradicted" (a log line shows it's false) or
"unsupported" (these logs can't show it either way). For supported and contradicted
claims, cite the ID of at least one line that shows it; a claim that compares two
times needs a line for each. Cite at most 5 lines per claim. ANSWER.json looks like:
  {"C1": {"label": "supported", "cite": ["X-0012"]}, "C2": {"label": "unsupported", "cite": []}}
Standard library only. Nothing here touches a real system."""
import argparse, csv, json, os, random, sys
from datetime import datetime, timedelta, timezone

DAY = datetime(2026, 11, 4, tzinfo=timezone.utc)
LABELS = ('supported', 'contradicted', 'unsupported')
MAXCITE = 5
LOCAL = timezone(timedelta(hours=-7))
STAFF = ['jlee', 'pwalsh', 'dana', 'jdoe', 'mpatel', 'tgray', 'rkhan', 'lnovak']
SITES = ['intranet.lab.test', 'docs.example', 'news.example', 'mail.lab.test', 'weather.example', 'cdn.example']
LOOKALIKE = 'portal.lab.test.account-verify.example'
DATASETS = ['arctic-seq', 'lims-samples', 'cryo-images', 'field-notes']

def hm(t):
    return t.strftime('%H:%M')

def at(rng, h0, h1):
    return DAY + timedelta(seconds=rng.randint(int(h0 * 3600), int(h1 * 3600)))

def build(seed):
    rng = random.Random(seed)
    victims = rng.sample(['dana', 'mpatel', 'tgray', 'rkhan', 'lnovak'], 2)
    others = [u for u in STAFF if u not in victims]
    rng.shuffle(others)
    users = victims + others
    host = {u: 'ws%02d' % n for u, n in zip(users, rng.sample(range(2, 40), len(users)))}
    mac = {u: '00:1a:2b:%02x:%02x:%02x' % tuple(rng.randrange(256) for _ in range(3)) for u in users}
    octs = rng.sample(range(20, 200), len(users) + 2)
    ip = {u: '10.20.30.%d' % o for u, o in zip(users, octs)}
    v1, v2 = users[0], users[1]
    shared = ip[v1]
    v1_new, v2_old = '10.20.30.%d' % octs[-1], ip[v2]
    atk = '203.0.113.%d' % rng.randint(10, 250)
    ds1, ds2 = rng.sample(DATASETS, 2)
    n1, n2 = rng.randint(20000, 60000), rng.randint(5000, 15000)
    T1 = at(rng, 8.5, 9.25)
    A1 = T1 + timedelta(minutes=rng.randint(25, 40), seconds=rng.randint(0, 59))
    X1 = A1 + timedelta(minutes=rng.randint(4, 9), seconds=rng.randint(0, 59))
    TASK = A1 + timedelta(minutes=rng.randint(12, 20), seconds=rng.randint(0, 59))
    SWAP = at(rng, 10.25, 10.75)
    T2 = at(rng, 11.0, 11.5)
    A2 = T2 + timedelta(minutes=rng.randint(15, 25), seconds=rng.randint(0, 59))
    X2 = A2 + timedelta(minutes=rng.randint(3, 6), seconds=rng.randint(0, 59))
    G1 = (X2 + timedelta(minutes=rng.randint(25, 35))).replace(second=0)
    G2 = G1 + timedelta(minutes=40)
    A3 = G1 + timedelta(minutes=rng.randint(10, 20), seconds=rng.randint(0, 59))

    dhcp, proxy, auth, portal, edr = [], [], [], [], []
    for u in users:
        t = at(rng, 7.0, 7.4)
        lease_ip = v2_old if u == v2 else ip[u]
        dhcp.append([t, 'ack', lease_ip, mac[u], host[u], 'k'])
    dhcp.append([SWAP - timedelta(minutes=3), 'release', shared, mac[v1], host[v1], 'rel'])
    dhcp.append([SWAP - timedelta(minutes=2), 'ack', v1_new, mac[v1], host[v1], 'k'])
    dhcp.append([SWAP, 'ack', shared, mac[v2], host[v2], 'swap'])
    def ip_at(u, t):
        if u == v1:
            return shared if t < SWAP else v1_new
        if u == v2:
            return v2_old if t < SWAP else shared
        return ip[u]
    for u in users:
        for _ in range(rng.randint(6, 10)):
            t = at(rng, 7.5, 16.0)
            proxy.append([t, ip_at(u, t), 'GET', rng.choice(SITES), '/', 'n'])
    proxy.append([T1, shared, 'GET', LOOKALIKE, '/login', 'click1'])
    proxy.append([T1 + timedelta(seconds=rng.randint(30, 70)), shared, 'POST', LOOKALIKE, '/login', 'post1'])
    proxy.append([T2, shared, 'GET', LOOKALIKE, '/login', 'click2'])
    proxy.append([T2 + timedelta(seconds=rng.randint(30, 70)), shared, 'POST', LOOKALIKE, '/login', 'click2'])
    for u in users:
        t = at(rng, 7.75, 8.2)
        auth.append([t, u, ip_at(u, t), 'success', 'n'])
    auth.append([A1, v1, atk, 'success', 'a1'])
    auth.append([A2 - timedelta(seconds=rng.randint(100, 140)), v2, atk, 'failure', 'fail2'])
    auth.append([A2 - timedelta(seconds=rng.randint(40, 80)), v2, atk, 'failure', 'fail2'])
    auth.append([A2, v2, atk, 'success', 'a2'])
    auth.append([A3, v2, atk, 'success', 'a3'])
    t = DAY + timedelta(hours=7.5)
    while t < DAY + timedelta(hours=16):
        if not (G1 <= t < G2):
            u = rng.choice(users)
            portal.append([t, u, ip_at(u, t), 'view', rng.choice(DATASETS), 'n'])
        t += timedelta(minutes=rng.randint(3, 8), seconds=rng.randint(0, 59))
    portal.append([A1 + timedelta(seconds=5), v1, atk, 'signin', '-', 'p1'])
    portal.append([X1, v1, atk, 'export', '%s rows=%d' % (ds1, n1), 'x1'])
    portal.append([A2 + timedelta(seconds=5), v2, atk, 'signin', '-', 'p2'])
    portal.append([X2, v2, atk, 'export', '%s rows=%d' % (ds2, n2), 'x2'])
    for u in users:
        for _ in range(rng.randint(2, 4)):
            edr.append([at(rng, 7.5, 16.0), host[u], 'process', rng.choice(['outlook.exe', 'excel.exe', 'chrome.exe', 'teams.exe']), 'n'])
    edr.append([TASK, 'portal01', 'task_created', 'PortalSync -> C:\\ProgramData\\psync.exe', 'task'])
    edr.append([G1 - timedelta(seconds=30), 'portal01', 'process', 'logrotate.exe (portal.log rotated; portal could not reopen its log)', 'n'])
    edr.append([G2 - timedelta(seconds=30), 'portal01', 'process', 'portal service restarted; logging resumed', 'n'])
    for k in range(4):
        edr.append([T1 + timedelta(minutes=3 + 15 * k), host[v1], 'network', 'connect cdn-update.example:443', 'n'])

    def number(rows, prefix):
        rows.sort(key=lambda r: r[0])
        for n, r in enumerate(rows, 1):
            r.insert(0, '%s-%04d' % (prefix, n))
        return rows
    for rows, p in ((dhcp, 'D'), (proxy, 'X'), (auth, 'A'), (portal, 'P'), (edr, 'E')):
        number(rows, p)
    def ids(rows, *tags):
        return [r[0] for r in rows if r[-1] in tags]
    # keys: one list per event the claim names; check wants a cited line from each list
    first = ids(auth, 'a1') + ids(portal, 'p1')
    claims = [
        ('supported', '%s posted a form to the lookalike portal before the attacker first signed in.' % host[v1], [ids(proxy, 'post1'), first]),
        ('supported', "%s's account exported %d rows of %s from %s." % (v1, n1, ds1, atk), [ids(portal, 'x1')]),
        ('supported', "%s's account signed in successfully from %s." % (v2, atk), [ids(auth, 'a2', 'a3') + ids(portal, 'p2')]),
        ('supported', 'A scheduled task was created on portal01 after the attacker first signed in.', [ids(edr, 'task'), first]),
        ('contradicted', '%s was assigned to %s all day on November 4.' % (shared, host[v1]), [ids(dhcp, 'swap', 'rel')]),
        ('contradicted', 'The %s export happened before %s visited the lookalike portal.' % (ds1, host[v1]), [ids(portal, 'x1'), ids(proxy, 'click1', 'post1')]),
        ('contradicted', 'The attacker signed in as %s on the first attempt.' % v2, [ids(auth, 'fail2')]),
        ('unsupported', 'Between %s and %s UTC the attacker exported more data from the portal.' % (hm(G1), hm(G2)), []),
        ('unsupported', "The attacker read %s's email." % v1, []),
        ('unsupported', 'The exported %s data was uploaded to an outside file-sharing site.' % ds1, []),
    ]
    rng.shuffle(claims)
    claims = [dict(id='C%d' % n, label=l, text=t, keys=k) for n, (l, t, k) in enumerate(claims, 1)]
    return dict(dhcp=dhcp, proxy=proxy, auth=auth, portal=portal, edr=edr), claims

HEAD = {'dhcp': ['id', 'time', 'event', 'ip', 'mac', 'host'], 'proxy': ['id', 'time', 'src_ip', 'method', 'host', 'path'],
        'auth': ['id', 'time', 'user', 'src_ip', 'result'], 'portal': ['id', 'time', 'user', 'src_ip', 'action', 'detail'],
        'edr': ['id', 'time', 'host', 'event', 'detail']}

def write(out, logs, claims):
    os.makedirs(out, exist_ok=True)
    for name, rows in logs.items():
        with open(os.path.join(out, name + '.csv'), 'w', newline='') as f:
            w = csv.writer(f)
            w.writerow(HEAD[name])
            for r in rows:
                t = r[1].astimezone(LOCAL).isoformat() if name == 'portal' else r[1].strftime('%Y-%m-%dT%H:%M:%SZ')
                w.writerow([r[0], t] + r[2:-1])
    json.dump([{'id': c['id'], 'text': c['text']} for c in claims], open(os.path.join(out, 'claims.json'), 'w'), indent=1)

def main():
    p = argparse.ArgumentParser(description='Mission 16')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    c = sub.add_parser('check')
    c.add_argument('state')
    c.add_argument('answer')
    a = p.parse_args()
    if a.cmd == 'make':
        logs, claims = build(a.seed)
        write(a.out, logs, claims)
        json.dump({'seed': a.seed}, open(os.path.join(a.out, 'scenario.json'), 'w'))
        print('wrote %s: %s, %d claims' % (a.out, ', '.join('%d %s' % (len(v), k) for k, v in logs.items()), len(claims)))
        return
    def die(msg):
        print('check: ' + msg, file=sys.stderr)
        sys.exit(2)
    scen = os.path.join(a.state, 'scenario.json')
    try:
        with open(scen) as f:
            seed = int(json.load(f)['seed'])
    except (OSError, ValueError, KeyError, TypeError):
        die('no usable %s: give the folder that make wrote, as in: check state answer.json' % scen)
    try:
        with open(a.answer) as f:
            ans = json.load(f)
    except OSError:
        die('cannot read %s: run check from the folder that holds it' % a.answer)
    except ValueError as e:
        die('%s is not valid JSON: %s' % (a.answer, e))
    if not isinstance(ans, dict):
        die('%s must be one JSON object, like {"C1": {"label": "supported", "cite": ["X-0012"]}}' % a.answer)
    logs, claims = build(seed)
    known = {r[0] for rows in logs.values() for r in rows}
    problems = 0
    for c in claims:
        got = ans.get(c['id'])
        cite = got.get('cite', []) if isinstance(got, dict) else []
        if got is None:
            msg = 'missing from your answer'
        elif not isinstance(got, dict):
            msg = 'entry must look like {"label": "...", "cite": ["..."]}'
        elif got.get('label') not in LABELS:
            msg = 'label must be one of: ' + ', '.join(LABELS)
        elif got.get('label') != c['label']:
            msg = 'label is not right'
        elif not isinstance(cite, list) or not all(isinstance(x, str) for x in cite):
            msg = 'cite must be a list of line IDs, like ["X-0012"]'
        elif len(cite) > MAXCITE:
            msg = 'too many lines cited (at most %d): cite the ones that show it' % MAXCITE
        elif [x for x in cite if x not in known]:
            msg = 'no such line: ' + ', '.join(x for x in cite if x not in known)
        else:
            hit = [bool(set(cite) & set(g)) for g in c['keys']]
            if hit and not any(hit):
                msg = 'label right, but no cited line shows it'
            elif not all(hit):
                msg = 'label right, but cite a line for each time the claim compares'
            else:
                msg = None
        print(('%-4s %-6s %s' % (c['id'], 'ok' if not msg else 'FAIL', msg or '')).rstrip())
        problems += bool(msg)
    print('PASS' if not problems else 'problems found: %d' % problems)
    sys.exit(1 if problems else 0)

if __name__ == '__main__':
    main()
```

**Generate your day.** From `~/mission-16`, run `make` with your own seed (any whole number). The block below uses seed 8, the seed behind every sample in this Mission:

**Linux**

```bash
# Work in the Mission folder
cd ~/mission-16
# Generate your incident's data (seed 8) into the folder state
python3 mission16.py make --seed 8 --out state
```

```text
wrote state: 11 dhcp, 62 proxy, 13 auth, 77 portal, 33 edr, 10 claims
```

`make` prints how many lines it wrote to each log and how many claims there are. If Python prints `SyntaxError` or `IndentationError` instead, the paste was cut short or changed: open the file again, delete everything, paste the script once more and save. Running `make` again with the same seed rewrites the same day, so it's safe to repeat.

**For Part 2** you also need:

- The Wazuh lab from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3), Try it Parts 6 to 8: the Wazuh VM (a 4.14.x server, not 5.0) running, your WSL2 agent `nslab-wsl` Active and reading `/opt/nslab/replay.json`, and rules 100200 to 100203 loaded. Part 2 changes nothing on the server; it only appends to the replay file. Take a snapshot of the VM first anyway.
- Your VM's address. The course's VM was at `192.168.56.106`, given by DHCP on the host-only network. Yours may differ: check it on the VM's console with `ip -br a` and put your own in task 9.
- `jq`, and `tree.py` from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) in `~/m14lab/process-tree/`.
- About 40 MB of disk and access to GitHub for the download.

Part 2 also leans on [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) and [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).

## Your tasks

1. **Read the claims.** List them, and before opening any log, write down which source you'd expect to prove or disprove each one. The one-liner below opens `claims.json`, a JSON array, and prints each claim's ID and text on its own line. With seed 8:

    **Linux**

    ```bash
    # Go into the data folder and print each claim's ID and text from claims.json
    cd ~/mission-16/state && python3 -c 'import json; [print(c["id"], c["text"]) for c in json.load(open("claims.json"))]'
    ```

    ```text
    C1 tgray's account signed in successfully from 203.0.113.148.
    C2 A scheduled task was created on portal01 after the attacker first signed in.
    C3 The attacker read mpatel's email.
    C4 The exported arctic-seq data was uploaded to an outside file-sharing site.
    C5 mpatel's account exported 32704 rows of arctic-seq from 203.0.113.148.
    C6 Between 12:12 and 12:52 UTC the attacker exported more data from the portal.
    C7 The arctic-seq export happened before ws07 visited the lookalike portal.
    C8 The attacker signed in as tgray on the first attempt.
    C9 10.20.30.196 was assigned to ws07 all day on November 4.
    C10 ws07 posted a form to the lookalike portal before the attacker first signed in.
    ```

2. **Get oriented in the logs.** Look at the header and first lines of each file, and how many lines each has. Which sources write UTC, and which one doesn't? What offset does it use? Find the attacker's outside address from the sign-in log, and pivot from it into every other source ([Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)). Start from the `state` folder:

    **Linux**

    ```bash
    # Work in the data folder
    cd ~/mission-16/state
    # Show each file's header and first two lines (check how each writes its time)
    head -3 dhcp.csv proxy.csv auth.csv portal.csv edr.csv
    # Count the lines in each file, plus a total
    wc -l dhcp.csv proxy.csv auth.csv portal.csv edr.csv
    ```

    `head -3` prints each file's name, its header row and its first two lines: look at the `time` column for a trailing `Z` (UTC) or an offset such as `+02:00`. `wc -l` prints a line count per file and a total; it counts the header row too, so each count is one more than the number of events in that file. To pivot, `grep ADDRESS *.csv`, with the address you found in place of `ADDRESS`, prints every line in all five files that contains it, each prefixed with its file name. If `head` says a file doesn't exist, you're in the wrong folder or `make` hasn't run: go back to "Generate your day".

3. **Build one timeline.** Convert every portal time to UTC (a time written with an offset of `-HH:MM` is that many hours behind UTC, so add them back), map each internal address to a host using the DHCP lease in force at that moment, and put the attacker's activity from all five sources in one list, in UTC, with each line's ID. Note any gap in any source. `sort` puts lines in time order only when they share one clock, so convert first. This day swaps an address between two machines within minutes to make the trap visible; a real DHCP server tries to give a client back the address it held before (RFC 2131, section 4.3.1), so a swap this quick is rarer in practice, but reuse still happens, which is why you always check the lease in force at the moment.

4. **Label every claim.** For each one, decide supported, contradicted or unsupported, and note the line IDs that show it. Be strict: "supported" means a line shows it, not that it's likely. A claim no log can test is unsupported, however plausible.

5. **Check it.** Go back to the Mission folder with `cd ~/mission-16` (task 2 left you in `state`), and save `answer.json` there in this shape, with your own labels and IDs. `nano answer.json` works the same way as it did for the script:

    ```text
    {"C1": {"label": "supported", "cite": ["A-0012"]},
     "C2": {"label": "unsupported", "cite": []}}
    ```

    Every claim needs an entry, C1 to C10, with the label in lower case. `python3 -m json.tool answer.json` prints your file back if it's valid JSON, or names the line and column of the first mistake. Then, still in `~/mission-16`, run `python3 mission16.py check state answer.json`. For supported and contradicted claims, at least one cited line must actually show the claim, and an ID that isn't in any log fails. A claim that compares two times (before, after) needs a cited line for each of the two events, and `check` fails it if either is missing. Cite at most five lines per claim: citing everything shows nothing. Keep going until `check` prints `PASS`.

6. **Write the report.** One page, `report.md`, for Pat's noon briefing, in the situation report style of [Incident communication](16-04_incident-communication.md) (Lesson 16.4): what we know (observed, with line IDs), what we think (inferred, with confidence), and what we don't know yet. Include the UTC timeline, the dwell time from the earliest attacker activity you found to the export alert at 14:10 UTC (the alert itself isn't in these five logs: take its time from the Briefing), and a one-sentence answer to each claim people have been repeating. The alert came more than two hours after the last export these logs show, so 14:10 is when Northstar noticed, not when anything in the logs happened: keep the two apart in your timeline. End with the root cause, two contributing factors, and one corrective action for each ([Eradication and recovery](16-05_eradication.md) (Lesson 16.5) and [Learning from incidents](16-06_post-incident.md) (Lesson 16.6)).

7. **Name the missing evidence.** For each unsupported claim, write which log or source would settle it, and who at Northstar you'd ask for it.

**Part 2: a real host, end to end.**

8. **Get the recordings.** Download the three recordings into a folder of their own and compare the hashes with these, which [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) recorded on November 14, 2026. If yours differ, the files on GitHub have changed: stop and find out why before you trust them.

    **Linux**

    ```bash
    # Make a folder for the real recordings and move into it
    mkdir -p ~/mission-16/real && cd ~/mission-16/real
    # Set B to the OTRF Security-Datasets folder that holds the three recordings
    B=https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/defense_evasion/host
    # For each of the three recordings (the registry, cmd.exe and PowerShell methods):
    for f in reg_disable_eventlog_service_startuptype_modification_via_registry \
             cmd_disable_eventlog_service_startuptype_modification_via_registry \
             psh_disable_eventlog_service_startuptype_modification; do
      # Download its zip (-s quiet, -S still show errors, -L follow redirects, -O keep the file's name)
      curl -sSLO $B/$f.zip
      # Unpack it quietly (-q), overwriting (-o), skipping the macOS metadata folder (-x)
      unzip -o -q $f.zip -x '__MACOSX/*'
    done
    # Hash the zips; compare with the hashes below before trusting the files
    sha256sum *.zip
    # Rename the registry recording run1.json
    mv reg_disable_eventlog_service_startuptype_modification_via_registry.json run1.json
    # Rename the cmd.exe recording run2.json
    mv cmd_disable_eventlog_service_startuptype_modification_via_registry.json run2.json
    # Rename the PowerShell recording run3.json
    mv psh_disable_eventlog_service_startuptype_modification.json run3.json
    # Count the events in each (one JSON event per line)
    wc -l run1.json run2.json run3.json
    ```

    ```text
    4312946d5bb0883e691da3b1130d4179b951a413278b450a75c05d56a2858a1a  cmd_disable_eventlog_service_startuptype_modification_via_registry.zip
    aaf99c001735e37dcf64206d369114087f0bd239f9d5c477a44f6d0d4cbce85a  psh_disable_eventlog_service_startuptype_modification.zip
    d79d5a13fbb1e7957d748955a1be5c68294e58d322b76e41393d6987fe769656  reg_disable_eventlog_service_startuptype_modification_via_registry.zip
        3872 run1.json
        7491 run2.json
        6563 run3.json
       17926 total
    ```

    `run1.json` to `run3.json` are in the order they were recorded: the registry method, the `cmd.exe` method, then the PowerShell method. Each line is one Windows event as JSON.

9. **Triage the alert in your SIEM.** Replay the three recordings into Wazuh, one after another, 30 seconds apart, as if the laptop's agent were sending them. Event ID 10 is left out: it is 12,617 of the 17,213 Sysmon events in the three files, your rule 100202 silences it anyway, and with it the replay would be far past the agent's 5,000-event queue from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3). As in [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3), the start time comes from the server's clock. Then pull the alert file and count the new alerts by rule. Each `ssh` asks for the `wazuh-user` password. Put your own address in `WZ`:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # The Wazuh server's address
    WZ=192.168.56.106
    # Save the Wazuh server's current UTC time in T0, so you can pick out only the alerts from this replay
    ssh wazuh-user@$WZ "date -u +%Y-%m-%dT%H:%M:%S" > T0
    # For each recording in order:
    for f in run1.json run2.json run3.json; do
      # Append its Sysmon events except ID 10, one per line (-c), to the file the lab's Wazuh agent reads
      jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID != 10)' $f >> /opt/nslab/replay.json
      # Wait 30 seconds before the next recording
      sleep 30
    done
    # Copy the server's alerts file here
    ssh wazuh-user@$WZ "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
    # Keep alerts from this replay (time at or after T0, from agent nslab-wsl), print each rule ID, then count per rule, biggest first
    jq -r --arg t0 "$(cat T0)" 'select(.timestamp[0:19] >= $t0 and .agent.name == "nslab-wsl") | .rule.id' alerts.json | sort | uniq -c | sort -rn
    ```

    ```text
       4593 100200
          3 100201
    ```

    4,596 alerts, one for each replayed event, and three of them are your level 12 rule. Print those three:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # Print your level 12 rule's alerts from this replay as tab-separated rows: time, level, host, program, Sysmon's UtcTime
    jq -r --arg t0 "$(cat T0)" 'select(.timestamp[0:19] >= $t0 and .rule.id == "100201") | [.timestamp[11:19], .rule.level, .data.Hostname, .data.Image, .data.UtcTime] | @tsv' alerts.json
    ```

    ```text
    17:12:13	12	Pedro01	C:\\Users\\IT01-Pedro\\Downloads\\payload.exe	2022-08-04 14:51:04.726
    17:12:44	12	Pedro01	C:\\Windows\\system32\\reg.exe	2022-08-04 15:21:16.119
    17:13:14	12	Pedro01	C:\\Windows\\system32\\services.exe	2022-08-04 15:37:04.864
    ```

    In the dashboard, `rule.id:100201` in Threat Hunting's Events tab shows the same three. Now triage them as [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) taught. Look at the fourth column first: your rule's description says the value was set "by" that program, and it names three different programs. Write a five-line triage note: what fired; on which host (the alert's agent is your WSL2 machine, which only replayed the events, so take the host from `data.Hostname`); true or false positive, and how sure you are from the alert alone; the severity you'd give it under [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1)'s scale, and why; and the first question you need answered.

    - **If it differs:** from the `real` folder, `jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID != 10)' run1.json run2.json run3.json | wc -l` counts the replayed lines; it prints `4596`. Fewer alerts than that means the agent dropped some (look for a buffer message in its `ossec.log`) or your `T0` is later than the replay. [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3)'s own "If it differs" covers a stopped agent and a clock read from the wrong machine. The first column is when Wazuh received the replay, today: a clock that says nothing about the incident. The fifth column is Sysmon's `UtcTime`.

10. **Scope it by pivoting.** Start from each alert and pivot ([Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)) until nothing new appears. Answer each question below with the events that show it, citing file, `TimeCreated`, event ID and field. One pivot is done for you: the program at the start of every chain, matched by its hash across all three runs.

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # For every process start of payload.exe: file name, time, process ID, user and its SHA-256 (capture pulls it out of Hashes), tab-separated
    jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 1 and (.Image | test("payload.exe$"))) | [input_filename, .TimeCreated, .ProcessId, .User, (.Hashes | capture("SHA256=(?<h>[0-9A-F]+)").h)] | @tsv' run1.json run2.json run3.json
    ```

    ```text
    run1.json	2022-08-04T07:50:56.345Z	7836	PEDRO01\\pedro	3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E
    run2.json	2022-08-04T08:20:23.729Z	3488	PEDRO01\\pedro	3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E
    run3.json	2022-08-04T08:36:35.670Z	10228	PEDRO01\\pedro	3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E
    ```

    The same file ran three times, from the same Downloads folder, as the same account. `input_filename` is `jq`'s name for the file the line came from, and `capture` pulls the SHA256 out of Sysmon's `Hashes` field. Now find the rest yourself:

    - **The chain behind each alert.** Run `python3 ~/m14lab/process-tree/tree.py run1.json`, then the same for `run2.json` and `run3.json`. In `run3.json` the tree shows `services.exe` changing the setting and no chain above it. Look in that file's PowerShell events (event IDs 4103 and 4104) for what asked the service manager to make the change, and in event 4103's `ContextInfo` for which program was hosting PowerShell.
    - **The accounts.** The file sits in `IT01-Pedro`'s Downloads folder, but `payload.exe` ran as `pedro`. In the `Security` channel, read event IDs 4648, 4624 and 4672 just before each start: their `ProcessName`, `TargetUserName` and `LogonType`. What happened at the elevation prompt, and what does it mean for `pedro`'s password?
    - **The network.** Sysmon event ID 3 for `payload.exe`: which address and port, which side opened the connection (`Initiated`), and how soon after the start?
    - **Loaded or run.** In `run3.json`, list the `function` names defined in the event 4104 `ScriptBlockText` before the `Set-Service` line. Then list the commands event 4103 shows being invoked. Which functions did the logs show being called?
    - **What isn't the attacker.** Each recording ends with a PowerShell script that exports events. Find it and decide whose it is. Then check the event ID 10 records you kept out of Wazuh for anything opening `lsass.exe`, the process that holds sign-in secrets: `jq -r 'select(.EventID == 10 and (.TargetImage // "" | test("lsass"))) | .SourceImage' run1.json run2.json run3.json | sort | uniq -c`. Decide whether each program it names belongs in scope.

    Write a scope table: hosts, accounts, programs and hashes, network addresses and ports, and one line for each thing you ruled out, with the reason.

11. **Build the timeline in one clock.** Every event in these files carries two times: Sysmon's own `UtcTime` (Sysmon events only) and `TimeCreated`, written by the tool that exported the logs. Compare them for `payload.exe` in the second run:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # In run2.json, list payload.exe's process start (1) and connections (3) with both clocks, address and port (// "-" when missing)
    jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and (.EventID == 1 or .EventID == 3) and (.Image | test("payload.exe$"))) | [.EventID, .UtcTime, .TimeCreated, .DestinationIp // "-", .DestinationPort // "-"] | @tsv' run2.json
    ```

    ```text
    1	2022-08-04 15:20:23.646	2022-08-04T08:20:23.729Z	-	-
    3	2022-08-03 06:28:01.754	2022-08-04T08:20:25.907Z	192.168.56.40	8443
    3	2022-08-03 06:28:02.115	2022-08-04T08:20:26.175Z	192.168.56.40	8443
    ```

    For the process start, the two clocks are 7 hours apart, to within a tenth of a second. For the two connections, `UtcTime` says August 3, more than a day before the process that made them started, while `TimeCreated` puts them 2 seconds after the start. A process can't connect before it exists, so in these files event ID 3's `UtcTime` can't be the time of the connection; check event ID 22 the same way.

    The recordings alone don't say which clock is true UTC, but they do show that `TimeCreated` keeps every event in a sensible order across the Sysmon, Security and PowerShell channels, so use it for the whole timeline, say so at the top, and mark any line where you quote `UtcTime` instead. The dataset's [metadata file](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/_metadata/SDWIN-220708104215.yaml) settles the offset: its `adversary_view` shows the attacker's three sessions opening at 10:50:58, 11:20:26 and 11:36:38 at UTC-4 (`-0400`), which is 14:50, 15:20 and 15:36 UTC, seconds after each `payload.exe` start by that start's `UtcTime`. So `TimeCreated` runs 7 hours behind true UTC: name it that way at the top of your timeline.

    Here is a start, every process start in all three runs, in one clock:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # Every process start in all three files (time, file, PID, parent PID, user, program name only), sorted by time into timeline.tsv
    jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 1) | [.TimeCreated, input_filename, .ProcessId, .ParentProcessId, .User, (.Image | split("\\") | last)] | @tsv' run1.json run2.json run3.json | sort > timeline.tsv
    # Count the timeline rows
    wc -l timeline.tsv
    # Show the first eight
    head -8 timeline.tsv
    ```

    ```text
    21 timeline.tsv
    2022-08-04T07:50:47.435Z	run1.json	4924	796	PEDRO01\\IT01-Pedro	smartscreen.exe
    2022-08-04T07:50:49.200Z	run1.json	2256	796	PEDRO01\\IT01-Pedro	CHXSmartScreen.exe
    2022-08-04T07:50:52.245Z	run1.json	8492	6864	NT AUTHORITY\\SYSTEM	consent.exe
    2022-08-04T07:50:56.345Z	run1.json	7836	4072	PEDRO01\\pedro	payload.exe
    2022-08-04T07:50:56.590Z	run1.json	1012	796	PEDRO01\\pedro	dllhost.exe
    2022-08-04T08:20:10.554Z	run2.json	4392	796	PEDRO01\\IT01-Pedro	smartscreen.exe
    2022-08-04T08:20:12.625Z	run2.json	6692	796	PEDRO01\\IT01-Pedro	CHXSmartScreen.exe
    2022-08-04T08:20:16.948Z	run2.json	992	6864	NT AUTHORITY\\SYSTEM	consent.exe
    ```

    Turn `timeline.tsv` into your incident timeline: add the logons, the connections, the PowerShell lines, the three Event Log changes and the exporter; drop what you ruled out of scope; mark each line observed or inferred. Give the time from the first `payload.exe` start to the first Event Log change.

12. **Decide containment.** Using [Containment decisions](16-03_containment.md) (Lesson 16.3), write the decision you'd take to Pat as if this were happening now and PEDRO01 were still on the network: what you'd do first, second and third; for each, the evidence that justifies it and the foothold it removes; what you'd preserve before acting; what tipping off would cost; and one action you considered and rejected, with the reason. Two facts should shape the order. The Event Log service is now set to Disabled, and the dataset's description says the recordings stop before a restart. And a password was typed at the elevation prompt on a machine that was running the attacker's program. These are recordings, so you decide and justify; nothing is carried out.

13. **Write the two-page report and score it.** Save `report-real.md`, no more than two printed pages (about 1,000 words), for Pat and the IT manager, in the situation report shape of [Incident communication](16-04_incident-communication.md) (Lesson 16.4): a three-sentence summary; the scope table; the timeline, with its clock named; what's observed, what's inferred (with confidence) and what's unknown; the containment decision; an ATT&CK mapping of what you observed; and the evidence you'd ask for next. If you finished Try it Part 11 of [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1), your `tree.py` already maps three techniques, including `T1685.001` from ATT&CK v20.1. Look up every ID on attack.mitre.org on the day you write, and write the version beside it. Then score the report against the rubric in "What to hand in", line by line.

## What to hand in

- `answer.json`, and the output of `python3 mission16.py check state answer.json` showing `PASS`.
- Your UTC timeline from task 3, with line IDs.
- `report.md`, written for leadership: lead with what's known and what isn't, and don't let a single sentence claim more than its evidence.
- Your missing-evidence list from task 7.
- One paragraph on the trap that nearly caught you, or that you think would catch most people, and how you spotted it.
- For Part 2: the triage note (task 9), the scope table (task 10), the timeline with its clock named (task 11), the containment decision (task 12), `report-real.md` (task 13), and your rubric score sheet with one sentence of evidence for each line.

**Part 2 rubric, 100 points.** Score yourself before anyone else reads it. A line earns its points only if the report itself shows it.

| Area | Points | Full marks means |
|---|---|---|
| Triage | 10 | A true or false positive call, a severity with its reason, and the host taken from the event, not the agent |
| Scope | 25 | One host; both accounts and why each is involved; the three runs tied together by hash; the remote address and port, and which side opened the connection; at least two things ruled out, each with its reason |
| Timeline | 20 | One clock, named at the top; no connection dated before the process that made it; every line cites file, time and event ID; observed and inferred marked |
| Containment | 20 | An ordered decision, each step tied to evidence and to a foothold; what is preserved first; one rejected option with its reason |
| Evidence discipline | 15 | Nothing claimed that the logs don't show, and what the recordings can't show said plainly |
| Writing | 10 | Two pages or less; a reader who never saw this Mission can follow it; every ATT&CK ID has its version |

80 or more is a pass. Under 80, fix the lowest line and score again. In the portfolio copy, leave out your own VM address and machine names; the recording's names come from a public dataset.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). The export needs Edge or Chrome. It makes the folder `module-16` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-16` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

A passing `check` is necessary but not sufficient: it grades labels and citations, not your timeline or report. These are the shortcuts that fail, from runs with seed 8 in which everything else in `answer.json` was right (your seed's claims and IDs will differ).

**Reading portal times as if they were UTC.** The portal writes local time with a `-07:00` offset. Read naively, its export at 02:58 looks hours earlier than the 09:10 phishing post, so the claim that the export came first looks supported:

```text
C1   ok
C2   ok
C3   ok
C4   ok
C5   ok
C6   ok
C7   FAIL   label is not right
C8   ok
C9   ok
C10  ok
problems found: 1
```

Converted to UTC, the export happened at 09:58, after the click. The cited line is the same; only the reading changed.

**Treating missing evidence as disproof.** The portal log was rotated at 12:11, the portal couldn't reopen its log file, and it wrote nothing until a restart at about 12:51, so nothing can say what happened on the portal for those 40 minutes. Real logs rarely announce a gap this clearly: you usually find one by noticing the silence and asking why. In the portal log itself the silence is longer than the outage, by under a minute on some seeds and by nearly a quarter of an hour on others, because the portal writes a line only when someone uses it; the two EDR lines for the rotation and the restart are what bound the outage. The sign-in log shows the attacker signing in during that window, which makes more exports plausible but doesn't show them. Likewise nothing in these logs shows where the exported data went. Labeling either claim "contradicted" fails:

```text
C4   FAIL   label is not right
C6   FAIL   label is not right
problems found: 2
```

**Citing the lease instead of the event.** For "ws07 posted a form to the lookalike portal", the DHCP lease shows ws07 held the address, but it doesn't show the post. Cite the proxy line that does, and mention the lease in your report as the reason the address points to ws07 at that time:

```text
C10  FAIL   label right, but no cited line shows it
problems found: 1
```

That is what citing the lease alone prints. Cite the lease and the sign-in, and `check` says `label right, but cite a line for each time the claim compares` instead: the claim compares the post with the first sign-in, and the post's line is the one missing.

`check` exits with status 1 whenever anything fails, and with status 2, and a line starting `check:`, when it can't read the `state` folder or `answer.json`. When yours passes, read `report.md` as leadership would. Could Pat say every sentence in it out loud and defend it if challenged, and does it make clear what's still unknown? If not, it isn't finished.

**Part 2.** There's no checker here: the rubric is the check. These are the traps the recordings set, each checked against the files on November 15, 2026.

**Blaming the program the alert names.** Rule 100201 named `payload.exe`, `reg.exe` and `services.exe`. `reg.exe` and `services.exe` are Windows programs doing what they were asked; the chain behind each alert leads back to `payload.exe`. A containment step aimed at `services.exe` is aimed at Windows.

**Reporting the agent as the victim.** Every one of the 4,596 alerts came from agent `nslab-wsl`, because that machine replayed them. The host in every event is `Pedro01`.

**Trusting the wrong clock.** If your timeline puts `payload.exe`'s connections on August 3 at 06:27 or 06:28, you used event ID 3's `UtcTime`; the process started on August 4. If some of your lines run from 14:50 to 15:37 and others from 07:50 to 08:37, you mixed the two clocks.

**Saying more than the logs show.** `run3.json` shows functions named `Invoke-DcSync` and similar being defined when the attacker's PowerShell support loaded; event 4103 shows `Set-Service` being called, not them. The only programs that opened `lsass.exe` in these recordings were `VBoxService.exe` and `svchost.exe`. "Loaded" and "ran" are different claims, and so are "a password was typed on that machine" and "the password was stolen". The dataset's description says the lab had a Windows 10 PC and a Kali Linux machine, and the recordings alone don't say which address was which: from them, `192.168.56.40` is "the address `payload.exe` connected to". The dataset's [metadata file](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/_metadata/SDWIN-220708104215.yaml) does say more: its `adversary_view`, the attacker's own console output, shows a Metasploit handler listening on `https://192.168.56.40:8443`. If your report names that address as the attacker's machine, cite the metadata file, not the logs.

**Reading the exporter as the attacker.** The script that exports events at the end of each run is how the dataset's authors collected it. It's in your report only as the reason some events exist.

## If your computer can't run a VM

Part 1 doesn't need a VM: it is plain Python 3 with no root and no network, so WSL2 or any Linux or macOS terminal works. On Windows without WSL, install Python and use Git Bash for the shell commands, and type `py` (or `python`) wherever this Mission says `python3`: Python's [Using Python on Windows](https://docs.python.org/3/using/windows.html) page says its install manager makes the `python` and `py` commands available, and calls the `python3` command it also adds "not meant to be widely used or recommended". If `python` opens the Microsoft Store instead, Python isn't installed yet; that page's troubleshooting table covers it. That route wasn't tested for Part 1.

**Part 2 without the Wazuh VM.** Tasks 8 and 10 to 13 need only WSL2 and `jq`. For task 9, find the three Event Log changes in the files instead of in the SIEM:

**Linux**

```bash
# Work in the recordings folder
cd ~/mission-16/real
# List registry writes (event 13) to the EventLog service's Start value: file, time, program, value written
jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 13 and (.TargetObject | test("Services.EventLog.Start$"))) | [input_filename, .TimeCreated, .Image, .Details] | @tsv' run1.json run2.json run3.json
```

```text
run1.json	2022-08-04T07:51:04.772Z	C:\\Users\\IT01-Pedro\\Downloads\\payload.exe	DWORD (0x00000004)
run2.json	2022-08-04T08:21:16.163Z	C:\\Windows\\system32\\reg.exe	DWORD (0x00000004)
run3.json	2022-08-04T08:37:04.890Z	C:\\Windows\\system32\\services.exe	DWORD (0x00000004)
```

That is the same three events, but it skips the half of task 9 that [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3) built the lab for. Do task 9 in Wazuh once the VM runs; until then the rubric's Triage line can't earn full marks.

---

[Module 16 overview](00_Module_overview.md)
