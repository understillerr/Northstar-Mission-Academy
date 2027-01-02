# Mission 19: Turn an uncertain report into a hunt and a detection

Module 19: Threat intelligence and hunting

## Briefing

A sharing partner has sent Northstar another report about the account-verify campaign. Some of it is solid, some of it is repetition dressed up as confirmation, and some of its indicators are stale or sit on shared infrastructure. Your job is to do with it what Module 19 taught: decide which parts deserve trust, turn the one behavior in it into a hunt across a week of Northstar telemetry, say honestly what the hunt could and couldn't see, and then write a detection that would catch the behavior next week without burying the SOC in approved activity.

This is a new, seed-generated training case. Every record is made up: the report, its sources, the hosts, the telemetry, the change record and the people. Addresses come only from the documentation ranges and domains end in `.example`. The only real data is a small table of ATT&CK v20.0 mitigation links for three techniques, copied from the bundle you used in [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2). The course pins ATT&CK v20.0; v20.1 followed on November 5 and v20.2 on December 23, 2026. Nothing touches a real network or your Windows host.

## Before you start

- Work through [Intelligence that drives decisions](19-01_threat-intelligence.md) (Lesson 19.1), [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2), [Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3) and [From hunt to detection](19-04_hunt-to-detection.md) (Lesson 19.4). The rules in this mission are the ones those lessons used, written into `policy.json`.
- Allow 60 to 90 minutes. Work in WSL2 Ubuntu 24.04 or a Linux VM with Python 3.10 or later; only the standard library is needed. Nothing here needs `sudo`, changes your system or uses the network, so no snapshot is needed.
- Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3 (seeds 1 to 42 and 124). The generator uses Python's seeded random module, so the same seed produces the same case on the same Python version.

The complete setup and checker script is printed here, byte-identical to the tested file. Make the folder with `mkdir -p ~/m19lab/mission`, and save the script there as `mission19.py`. Before you run it, read `make`, `check` and `main`, so you know what it writes and what it checks. Leave `build` and `expected` until after your attempt: they hold the answers, including the hidden second week used to test your detection. Nothing stops you from looking; this is practice, not an exam.

```python
#!/usr/bin/env python3
"""Mission 19: turn an uncertain report into a hunt and a detection.
Made-up, seed-generated training case. Standard library only.
  python3 mission19.py make --seed N --out state
  python3 mission19.py check state answer.json"""
import argparse, csv, hashlib, json, random, sys
from datetime import datetime, timedelta
from pathlib import Path

SCHED = r'C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule'
EXPL = r'C:\Windows\explorer.exe'
IMAGES = {'powershell': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
          'wscript': r'C:\Windows\System32\wscript.exe'}
# Real ATT&CK v20.0 mitigation links for three techniques, copied from the bundle used in Lesson 19.2.
ATTACK = {'T1053.005': {'name': 'Scheduled Task', 'mitigations': ['M1018', 'M1026', 'M1028', 'M1047']},
          'T1059.001': {'name': 'PowerShell', 'mitigations': ['M1026', 'M1038', 'M1042', 'M1045', 'M1049']},
          'T1543.003': {'name': 'Windows Service', 'mitigations': ['M1018', 'M1028', 'M1040', 'M1045', 'M1047']}}
START = datetime(2026, 11, 16)
DAYS = 7


def ts(t):
    return t.strftime('%Y-%m-%dT%H:%M:%SZ')


def build(seed):
    """Everything the case contains, including the hidden second week used by check."""
    rnd = random.Random(seed)
    interp = rnd.choice(sorted(IMAGES))
    every = rnd.choice([15, 30])
    ext = {'powershell': 'ps1', 'wscript': 'vbs'}[interp]
    names = ['ws%02d' % n for n in rnd.sample(range(10, 40), 5)] + ['lab-%02d' % n for n in rnd.sample(range(1, 9), 3)]
    rnd.shuffle(names)
    hosts = [{'host': h, 'os': 'windows', 'audit_4698': 'yes'} for h in names] + \
            [{'host': 'files%02d' % rnd.randint(2, 9), 'os': 'linux', 'audit_4698': 'n/a'}]
    win = [h['host'] for h in hosts if h['os'] == 'windows']
    labs = sorted(h for h in win if h.startswith('lab'))
    others = [h for h in win if not h.startswith('lab')]
    rnd.shuffle(others)
    hit, gap_host, quiet_host, noaudit_host, clean = others[0], others[1], others[2], others[3], others[4]
    for h in hosts:
        if h['host'] == noaudit_host:
            h['audit_4698'] = 'no'
    gap_from = START + timedelta(days=rnd.randint(2, 3), hours=6)
    quiet_from = START + timedelta(days=rnd.randint(3, 4))
    gap_has_hit = seed % 2 == 1
    copy_on = clean if seed % 3 == 0 else None

    def sysmon_on(h, t):
        return h in win and not (h == gap_host and t >= gap_from) and not (h == quiet_host and t >= quiet_from)

    def security_on(h, t):
        return h in win and not (h == quiet_host and t >= quiet_from)

    approved = '%s.exe -File \\\\files02\\it$\\inventory\\collect.%s' % (interp, ext)
    evil = '%s.exe -NoProfile -File C:\\ProgramData\\%s\\sync.%s' % (interp, rnd.choice(['VendorSync', 'UpdaterSvc', 'PortalAgent']), ext)

    def week(offset, plant):
        tasks, proc = [], []
        base = START + timedelta(days=offset)

        def task(t, h, user, name, cmd, mins):
            if security_on(h, t) and next(x for x in hosts if x['host'] == h)['audit_4698'] == 'yes':
                tasks.append([ts(t), h, user, name, cmd, mins])

        def runs(h, image, cmd, t, mins, parent=SCHED):
            end = base + timedelta(days=DAYS)
            while t < end:
                if sysmon_on(h, t):
                    proc.append([ts(t), h, 'SYSTEM' if parent == SCHED else 'jdoe', image, parent, cmd])
                t += timedelta(minutes=mins)

        for h in win:
            for d in range(DAYS):
                for _ in range(rnd.randint(8, 14)):
                    t = base + timedelta(days=d, seconds=rnd.randint(7 * 3600, 19 * 3600))
                    if sysmon_on(h, t):
                        proc.append([ts(t), h, 'user', r'C:\Program Files\Office\OUTLOOK.EXE', EXPL, 'OUTLOOK.EXE'])
        for i, h in enumerate(labs):
            t = base + timedelta(hours=9, seconds=11 + 7 * i)
            task(t, h, 'jdoe', r'\Northstar\InvSync', approved, every)
            runs(h, IMAGES[interp], approved, t + timedelta(minutes=every), every)
        for h, when in plant:
            t = base + when
            task(t, h, rnd.choice(['tgray', 'svc-backup2', 'mpatel']), r'\%s' % rnd.choice(['VendorUpdaterSvc', 'AdobeSyncTask', 'PortalUpdate']), evil if h != copy_on else approved, every)
            runs(h, IMAGES[interp], evil if h != copy_on else approved, t + timedelta(minutes=every), every)
        t = base + timedelta(days=1, hours=10, minutes=rnd.randint(0, 59))
        task(t, others[4], 'SYSTEM', r'\BrowserUpdateCheck', r'"C:\Program Files\Browser\update.exe" /check', 60)
        runs(others[4], r'C:\Program Files\Browser\update.exe', 'update.exe /check', t + timedelta(hours=1), 60)
        for h in rnd.sample(labs, 2):
            t = base + timedelta(days=rnd.randint(0, 6), hours=14, minutes=rnd.randint(0, 59))
            if sysmon_on(h, t):
                proc.append([ts(t), h, 'jdoe', IMAGES[interp], EXPL, '%s.exe -File .\\collect.%s -Test' % (interp, ext)])
        return sorted(tasks), sorted(proc)

    plant1 = [(hit, timedelta(days=1, hours=3, minutes=rnd.randint(0, 59)))]
    if gap_has_hit:
        plant1.append((gap_host, gap_from - START + timedelta(hours=20)))
    if copy_on:
        plant1.append((copy_on, timedelta(days=2, hours=2, minutes=rnd.randint(0, 59))))
    tasks, proc = week(0, plant1)
    coverage = []
    for h in hosts:
        for d in range(DAYS):
            day = START + timedelta(days=d)
            n_sys = sum(1 for p in proc if p[1] == h['host'] and p[0].startswith(day.strftime('%Y-%m-%d')))
            sec = rnd.randint(600, 1400) if security_on(h['host'], day + timedelta(hours=12)) else 0
            aud = rnd.randint(2000, 4000) if h['os'] == 'linux' and d < 3 else 0
            coverage.append([h['host'], day.strftime('%Y-%m-%d'), n_sys, sec, aud])
    # Hidden second week for the detection: a new attacker host and a copy of the approved command elsewhere.
    sysmon_backup = (gap_host, quiet_host)
    new_hit, copy_host = rnd.sample([clean, noaudit_host, hit], 2)
    gap_host = quiet_host = None
    plant2 = [(new_hit, timedelta(days=2, hours=4))]
    tasks2, proc2 = week(DAYS, plant2)
    proc2.append([ts(START + timedelta(days=DAYS + 4, hours=2)), copy_host, 'SYSTEM', IMAGES[interp], SCHED, approved])
    gap_host, quiet_host = sysmon_backup

    as_of = START + timedelta(days=DAYS)
    ind = []
    kinds = [('ipv4', '203.0.113.%d' % rnd.randint(2, 250), rnd.randint(1, 10), 1),
             ('ipv4', '203.0.113.%d' % rnd.randint(2, 250), rnd.randint(35, 60), 0),
             ('ipv4', '198.51.100.%d' % rnd.randint(2, 250), rnd.randint(1, 10), rnd.randint(300, 9000)),
             ('domain', 'portal.%s.account-verify.example' % rnd.choice(['lab.test', 'corp.test']), rnd.randint(20, 80), 1),
             ('domain', 'files.%s.example' % rnd.choice(['share-cdn', 'syncbox']), rnd.randint(95, 140), 1),
             ('path', 'C:\\ProgramData\\%s' % evil.split('\\')[-2], rnd.randint(1, 5), 0)]
    rnd.shuffle(kinds)
    pdns = {}
    for i, (kind, value, age, domains) in enumerate(kinds, 1):
        ind.append({'id': 'I%d' % i, 'type': kind, 'value': value, 'last_seen': (as_of - timedelta(days=age)).strftime('%Y-%m-%d')})
        if kind == 'ipv4':
            pdns[value] = {'domains': domains}
    sources = [{'id': 'S1', 'name': 'RSX member incident report', 'reliability': 'b'},
               {'id': 'S2', 'name': 'second RSX member telemetry', 'reliability': 'c'},
               {'id': 'S3', 'name': 'vendor blog', 'reliability': 'f'}]
    for k in range(4, 4 + rnd.randint(2, 3)):
        sources.append({'id': 'S%d' % k, 'name': 'news site %d' % (k - 3), 'reliability': 'c', 'derived_from': 'S3'})
    news = [s['id'] for s in sources if s.get('derived_from')]
    items = [{'id': 'R1', 'kind': 'ttp', 'sources': ['S1', 'S2'],
              'text': 'After access, a scheduled task runs %s every %d minutes' % (interp, every)},
             {'id': 'R2', 'kind': 'indicator', 'sources': ['S1'], 'text': 'indicators in indicators.json'},
             {'id': 'R3', 'kind': 'trend', 'sources': news, 'text': 'the campaign will expand to research portals'},
             {'id': 'R4', 'kind': 'warning', 'sources': ['S2', rnd.choice(news)], 'text': 'a new lookalike domain is expected soon'}]
    if seed % 4 == 0:
        items.append({'id': 'R5', 'kind': 'warning', 'sources': [news[0], news[-1]], 'text': 'payroll staff will be targeted next'})
    policy = {'as_of': as_of.strftime('%Y-%m-%d'), 'lifetime_days': {'ipv4': 30, 'domain': 90, 'path': 365},
              'shared_domains_over': 50, 'hunt': {'interpreter': interp, 'image': IMAGES[interp],
              'every_max_min': every, 'from': ts(START), 'to': ts(START + timedelta(days=DAYS))}}
    changes = [{'change': 'CHG-2026-4%02d' % rnd.randint(10, 99), 'owner': 'jdoe', 'hosts': ' '.join(labs),
                'command': approved, 'review': (as_of + timedelta(days=90)).strftime('%Y-%m-%d')}]
    return {'seed': seed, 'hosts': hosts, 'tasks': tasks, 'proc': proc, 'coverage': coverage, 'proc2': proc2,
            'indicators': ind, 'pdns': pdns, 'sources': sources, 'items': items, 'policy': policy,
            'changes': changes, 'labs': labs}


def write_csv(path, header, rows):
    with open(path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def make(seed, out):
    c = build(seed)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    write_csv(out / 'hosts.csv', ['host', 'os', 'audit_4698'], [[h['host'], h['os'], h['audit_4698']] for h in c['hosts']])
    write_csv(out / 'tasks.csv', ['time', 'host', 'user', 'task', 'command', 'every_min'], c['tasks'])
    write_csv(out / 'proc.csv', ['time', 'host', 'user', 'image', 'parent', 'command_line'], c['proc'])
    write_csv(out / 'coverage.csv', ['host', 'day', 'sysmon', 'security', 'auditd'], c['coverage'])
    write_csv(out / 'changes.csv', ['change', 'owner', 'hosts', 'command', 'review'],
              [[x['change'], x['owner'], x['hosts'], x['command'], x['review']] for x in c['changes']])
    files = {'report.json': {'id': 'RSX-2026-%03d' % (100 + seed), 'tlp': 'AMBER', 'items': c['items']},
             'sources.json': c['sources'], 'indicators.json': c['indicators'], 'passive-dns.json': c['pdns'],
             'policy.json': c['policy'], 'attack-mini.json': ATTACK, 'case.json': {'seed': seed}}
    for name, data in files.items():
        (out / name).write_text(json.dumps(data, indent=1) + '\n')
    names = sorted(p.name for p in out.iterdir())
    manifest = {n: hashlib.sha256((out / n).read_bytes()).hexdigest() for n in names}
    (out / 'manifest.json').write_text(json.dumps({'files': manifest}, indent=1) + '\n')
    print('Generated seed %d case in %s' % (seed, out))
    print('Hosts: %d | task events: %d | process events: %d | report items: %d'
          % (len(c['hosts']), len(c['tasks']), len(c['proc']), len(c['items'])))


def expected(c):
    origin = {s['id']: s.get('derived_from', s['id']) for s in c['sources']}
    circular = sorted(i['id'] for i in c['items'] if len(i['sources']) > 1 and len({origin[s] for s in i['sources']}) == 1)
    p, as_of = c['policy'], datetime.strptime(c['policy']['as_of'], '%Y-%m-%d')
    ind = {}
    for i in c['indicators']:
        age = (as_of - datetime.strptime(i['last_seen'], '%Y-%m-%d')).days
        if age > p['lifetime_days'][i['type']]:
            ind[i['id']] = 'retire'
        elif i['type'] == 'ipv4' and i['value'] not in c['pdns']:
            ind[i['id']] = 'alert'   # no passive DNS record: sharing unknown, so don't block
        elif c['pdns'].get(i['value'], {}).get('domains', 0) > p['shared_domains_over']:
            ind[i['id']] = 'alert'
        else:
            ind[i['id']] = 'block' if i['type'] in ('ipv4', 'domain') else 'alert'
    h = p['hunt']
    ch = c['changes'][0]
    hits = {}
    for t in c['tasks']:
        if h['interpreter'] in t[4].lower() and int(t[5]) <= h['every_max_min']:
            hits.setdefault(t[1], set()).add(t[4])
    for r in c['proc']:
        if r[3] == h['image'] and r[4] == SCHED:
            hits.setdefault(r[1], set()).add(r[5])
    days = {}
    for host, day, sysm, sec, aud in c['coverage']:
        d = days.setdefault(host, [0, 0, 0])
        d[0] += int(sysm) > 0
        d[1] += int(sec) > 0
        d[2] += int(aud) > 0
    hunt = {}
    for x in c['hosts']:
        host = x['host']
        if x['os'] == 'linux':
            hunt[host] = 'not observable'
        elif host in hits:
            ok = host in ch['hosts'].split() and hits[host] == {ch['command']}
            hunt[host] = 'explained' if ok else 'found'
        elif days[host][0] == DAYS and days[host][1] == DAYS and x['audit_4698'] == 'yes':
            hunt[host] = 'not found'
        else:
            hunt[host] = 'partial'
    return {'circular': circular, 'indicators': ind, 'hunt': hunt}


def rule_cases(rule, proc, image):
    alerts = set()
    for r in proc:
        if r[3].lower() != image.lower() or r[4] != SCHED:
            continue
        if any((not e['hosts'] or r[1] in e['hosts']) and r[5] == e['command'] for e in rule.get('exceptions', [])):
            continue
        alerts.add((r[1], r[5]))
    return alerts


def check(state, answer_path):
    state = Path(state)
    manifest = json.loads((state / 'manifest.json').read_text())['files']
    for n, digest in manifest.items():
        if hashlib.sha256((state / n).read_bytes()).hexdigest() != digest:
            print('FAIL: supplied file %s was changed' % n)
            return 1
    c = build(json.loads((state / 'case.json').read_text())['seed'])
    a = json.loads(Path(answer_path).read_text())
    exp = expected(c)
    fails = [k for k in ('circular', 'indicators', 'hunt') if a.get(k) != exp[k]]
    rule = a.get('rule', {})
    truth = {(r[1], r[5]) for r in c['proc2'] if r[3] == c['policy']['hunt']['image'] and r[4] == SCHED
             and not (r[1] in c['labs'] and r[5] == c['changes'][0]['command'])}
    got = rule_cases(rule, c['proc2'], rule.get('image', ''))
    tp = len(got & truth)
    recall = tp / len(truth) if truth else 1.0
    precision = tp / len(got) if got else 0.0
    if recall < 1.0 or precision < 0.75:
        fails.append('rule (recall %.2f, precision %.2f on the hidden week)' % (recall, precision))
    ex = [e for e in rule.get('exceptions', []) if isinstance(e, dict)]
    if sorted((str(e.get('change')), str(e.get('owner')), str(e.get('review'))) for e in ex) != \
            sorted((x['change'], x['owner'], x['review']) for x in c['changes']):
        fails.append('rule exceptions (change, owner and review must match changes.csv)')
    att = a.get('attack', {})
    if att.get('technique') != 'T1053.005' or att.get('mitigation') not in ATTACK['T1053.005']['mitigations']:
        fails.append('attack')
    if fails:
        print('FAIL: ' + ', '.join(fails))
        return 1
    print('PASS: circular reporting, indicators, hunt verdicts, rule on the hidden week '
          '(recall %.2f, precision %.2f), ATT&CK mapping' % (recall, precision))
    print('Manual review still required: report, hypothesis, gap list and analyst notes')
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    k = sub.add_parser('check')
    k.add_argument('state')
    k.add_argument('answer')
    args = ap.parse_args()
    if args.cmd == 'make':
        try:
            make(args.seed, args.out)
        except FileExistsError:
            print('FAIL: %s already exists; delete it or choose another --out folder' % args.out)
            sys.exit(1)
    else:
        try:
            code = check(args.state, args.answer)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
            print('FAIL: could not read or check the files (%s: %s)' % (type(err).__name__, err))
            code = 1
        sys.exit(code)


if __name__ == '__main__':
    main()
```

## Your tasks

1. **Generate and verify the case.** Run `python3 mission19.py make --seed N --out state` with a seed of your choice. Check every file in `state/manifest.json` before you use it, and don't edit anything in `state`. Expected: a `Generated seed N case` line and a `Hosts:` line, then every hash in the manifest matching (the seed-8 block below shows a check). If a hash doesn't match, or `make` says the folder already exists, delete the folder with `rm -r state` and generate it again.
2. **Grade the report.** Read `report.json` and `sources.json`. Trace every cited source to its origin through `derived_from`. List the items that cite more than one source but have only one independent origin: those are circular reporting, and they can't be rated "confirmed by other sources". Expected: a list of item IDs, which may be empty. If an item looks corroborated, write each cited source's origin next to it: two citations with one origin are still one source.
3. **Decide what each indicator does.** Using `indicators.json`, `passive-dns.json` and the lifetimes in `policy.json`, label each indicator `retire` (older than its lifetime on the `as_of` date), `alert` (shared infrastructure above the policy's threshold, an address with no passive DNS record at all, or a type you can't block, such as a path), or `block`. On real work two checks come first, as in [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2): renew each entry from newer reports and your own logs, and stop at an address that is your own or a partner's. This case gives you neither a newer report nor a list of your own addresses, so skip both here. Apply the tests in the order retire, alert, block: an indicator past its lifetime is retired even if it's also shared. Count age in whole days from `last_seen` to `as_of`; an indicator exactly at its lifetime is still live. Expected: one label for every indicator ID.
4. **Write the hypothesis and hunt.** State the actor, behavior, location and evidence for report item R1, using the interpreter and maximum interval in `policy.json`. A real 4698 event carries the whole task definition as XML in its Task Content field; `tasks.csv` flattens the command and the repeat interval into its `command` and `every_min` columns. Search `tasks.csv` for task creations whose command uses that interpreter with an interval at or below the maximum, and `proc.csv` for that interpreter started by the Task Scheduler service. First test both queries on a host listed in `changes.csv`: it runs an approved task that both should return. If they don't, fix them before you trust an empty result anywhere else.
5. **Give every host a verdict.** Use `found` (a match no change record explains), `explained` (the host and the exact command are in `changes.csv`), `not found` (no match, with Sysmon and Security events on every day and 4698 audited), `partial` (no match, but at least one of those is missing) or `not observable` (the platform can't produce the behavior as the hypothesis defines it: a Windows scheduled task can't appear on a Linux host, though Linux has its own scheduled jobs). Read `coverage.csv` and `hosts.csv` for the gaps. A host is `explained` only if every command it matched is the change's exact command; one extra matching command makes it `found`. Expected: one verdict for every host in `hosts.csv`, Linux included. For every unexplained task, also write down who created it (`user` in `tasks.csv`) and what the incident in Modules 16 and 19 told you about that account. Without a 4698 event the creator is unknown: write that.
6. **Write the detection and map it.** Write a rule in `answer.json` that names the interpreter's image and lists each approved activity as an exact exception with its change, owner, review date, hosts and command. Give `hosts` as a JSON list of host names, as the schema below shows, not the space-separated string `changes.csv` stores, and don't leave it empty: the checker treats an exception with an empty `hosts` list as covering every host. Expected: the checker reports recall 1.00 and precision of at least 0.75 for your rule. If recall is lower, an exception is hiding an unapproved case; if precision is lower, approved activity still alerts. Pick the ATT&CK technique in `attack-mini.json` that describes the behavior and one of its mitigations. The checker's rule is a teaching model: you supply only the image and the exact exceptions, and the checker adds the Task Scheduler parent itself. In a Sigma rule ([Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)) you'd write all of that yourself, as a selection on image and parent plus a filter for each exception.
7. **Write for the decider.** The incident commander acts on your words, not your JSON. `sources.json` carries the partner's own reliability letters, in lowercase: check each one and say whether you agree. Give each source an Admiralty reliability letter and each report item a credibility number, with a reason for each. Then write the statement: what was found and where, whose account created it, which hosts and days you couldn't see, one likelihood sentence in estimative language, a separate confidence sentence that says what limits it, and the next steps in the order of [Containment](../16_Incident_response/16-03_containment.md) (Lesson 16.3). Expected: a reader who sees only that statement knows what to do next. The checker can't judge this part; the model and the rubric in Check your work can.

Every example below uses seed 8. The first blocks generate the case, check the manifest, and print the report and the hunt definition:

**Linux**

```bash
# Make the Mission folder and move into it (-p: no error if it already exists)
mkdir -p ~/m19lab/mission && cd ~/m19lab/mission
# Generate the seed-8 case into the folder state
python3 mission19.py make --seed 8 --out state
```
```text
Generated seed 8 case in state
Hosts: 9 | task events: 5 | process events: 1899 | report items: 5
```

**Linux**

```bash
# Work in the Mission folder
cd ~/m19lab/mission
# Run the Python below (reads only): check every file against the manifest's SHA-256, then print the report items and the hunt definition
python3 - <<'PY'
import hashlib, json
from pathlib import Path
s = Path('state')
manifest = json.loads((s / 'manifest.json').read_text())['files']
bad = [n for n, d in manifest.items() if hashlib.sha256((s / n).read_bytes()).hexdigest() != d]
print('manifest: %d files, %s' % (len(manifest), 'all OK' if not bad else 'MISMATCH ' + ', '.join(bad)))
report = json.loads((s / 'report.json').read_text())
print('%s TLP:%s' % (report['id'], report['tlp']))
for i in report['items']:
    print('  %s %-9s %-22s %s' % (i['id'], i['kind'], ','.join(i['sources']), i['text']))
print('hunt:', json.loads((s / 'policy.json').read_text())['hunt'])
PY
```
```text
manifest: 12 files, all OK
RSX-2026-108 TLP:AMBER
  R1 ttp       S1,S2                  After access, a scheduled task runs powershell every 30 minutes
  R2 indicator S1                     indicators in indicators.json
  R3 trend     S4,S5,S6               the campaign will expand to research portals
  R4 warning   S2,S5                  a new lookalike domain is expected soon
  R5 warning   S4,S6                  payroll staff will be targeted next
hunt: {'interpreter': 'powershell', 'image': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'every_max_min': 30, 'from': '2026-11-16T00:00:00Z', 'to': '2026-11-23T00:00:00Z'}
```

Notice that R3 cites three sources and R5 two, and that R4 cites two as well. Count origins, not citations, before you decide which of them is corroborated.

The next block prints the rest of the seed-8 inputs the examples below rely on: the policy values, each indicator with its passive DNS count, every task creation with its creator, and each host's coverage. `csv.DictReader` reads each CSV row as a dictionary keyed by the header row. If you can't run Python, read its output.

**Linux**

```bash
# Work in the Mission folder
cd ~/m19lab/mission
# Run the Python below (reads only): print the policy values, each indicator with its passive DNS count, every task creation with its creator and each host's coverage
python3 - <<'PY'
import csv, json
from pathlib import Path
s = Path('state')
p = json.loads((s / 'policy.json').read_text())
print('as_of', p['as_of'], '| lifetime_days', p['lifetime_days'], '| shared_domains_over', p['shared_domains_over'])
pdns = json.loads((s / 'passive-dns.json').read_text())
for i in json.loads((s / 'indicators.json').read_text()):
    n = pdns.get(i['value'], {}).get('domains', '-')
    print('  %s %-6s %-40s last_seen %s  pdns domains %s' % (i['id'], i['type'], i['value'], i['last_seen'], n))
with open(s / 'tasks.csv', newline='') as f:
    for row in csv.DictReader(f):
        print('task %s %-7s by %-11s every %s min: %s' % (row['time'], row['host'], row['user'], row['every_min'], row['command']))
days = {}
with open(s / 'coverage.csv', newline='') as f:
    for row in csv.DictReader(f):
        d = days.setdefault(row['host'], [0, 0])
        d[0] += int(row['sysmon']) > 0
        d[1] += int(row['security']) > 0
with open(s / 'hosts.csv', newline='') as f:
    for row in csv.DictReader(f):
        d = days[row['host']]
        print('host %-8s %-7s audit_4698 %-3s Sysmon %d/7 days, Security %d/7 days' % (row['host'], row['os'], row['audit_4698'], d[0], d[1]))
PY
```
```text
as_of 2026-11-23 | lifetime_days {'ipv4': 30, 'domain': 90, 'path': 365} | shared_domains_over 50
  I1 ipv4   203.0.113.239                            last_seen 2026-09-27  pdns domains 0
  I2 domain files.share-cdn.example                  last_seen 2026-08-02  pdns domains -
  I3 ipv4   198.51.100.219                           last_seen 2026-11-14  pdns domains 985
  I4 domain portal.corp.test.account-verify.example  last_seen 2026-09-06  pdns domains -
  I5 path   C:\ProgramData\VendorSync                last_seen 2026-11-18  pdns domains -
  I6 ipv4   203.0.113.84                             last_seen 2026-11-22  pdns domains 1
task 2026-11-16T09:00:11Z lab-02  by jdoe        every 30 min: powershell.exe -File \\files02\it$\inventory\collect.ps1
task 2026-11-16T09:00:18Z lab-07  by jdoe        every 30 min: powershell.exe -File \\files02\it$\inventory\collect.ps1
task 2026-11-16T09:00:25Z lab-08  by jdoe        every 30 min: powershell.exe -File \\files02\it$\inventory\collect.ps1
task 2026-11-17T03:44:00Z ws14    by svc-backup2 every 30 min: powershell.exe -NoProfile -File C:\ProgramData\VendorSync\sync.ps1
task 2026-11-17T10:10:00Z ws22    by SYSTEM      every 60 min: "C:\Program Files\Browser\update.exe" /check
host ws11     windows audit_4698 yes Sysmon 3/7 days, Security 7/7 days
host ws16     windows audit_4698 no  Sysmon 7/7 days, Security 7/7 days
host ws14     windows audit_4698 yes Sysmon 7/7 days, Security 7/7 days
host lab-08   windows audit_4698 yes Sysmon 7/7 days, Security 7/7 days
host ws22     windows audit_4698 yes Sysmon 7/7 days, Security 7/7 days
host lab-02   windows audit_4698 yes Sysmon 7/7 days, Security 7/7 days
host lab-07   windows audit_4698 yes Sysmon 7/7 days, Security 7/7 days
host ws32     windows audit_4698 yes Sysmon 3/7 days, Security 3/7 days
host files08  linux   audit_4698 n/a Sysmon 0/7 days, Security 0/7 days
```

## What to hand in

Submit a `submission` directory containing:

- `answer.json`, using the schema below.
- `hunt.md`, with your hypothesis in actor, behavior, location and evidence form, the queries you ran and their output, the test you ran on a known match, every host's verdict with its reason, and the creator of each unexplained task.
- `report.md`, with your source grading (Admiralty letters and numbers, and why), the circular items, each indicator's decision, the gaps your hunt found and what should be fixed, your detection rule with its exceptions, its ATT&CK mapping with one sentence on why your mitigation applies to this behavior, and a short statement for Northstar's incident commander that states what was found and what couldn't be seen, using separate likelihood and confidence sentences.

The answer structure, with placeholders rather than values:

```json
{
  "circular": ["report item IDs"],
  "indicators": {"I1": "block, alert or retire"},
  "hunt": {"host": "found, explained, not found, partial or not observable"},
  "rule": {"image": "full path of the interpreter",
           "exceptions": [{"change": "ID", "owner": "name", "review": "date",
                           "hosts": ["hosts the change covers"], "command": "exact command line"}]},
  "attack": {"technique": "T-number", "mitigation": "M-number"}
}
```

Include every indicator and every host. Use an empty list if you find no circular items. A correct JSON file without a defensible hunt and report is not a complete submission.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-19` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-19` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

After your independent attempt, run `python3 mission19.py check state submission/answer.json`.

The checker verifies the supplied files first, then your circular items, indicator decisions and host verdicts. It runs your rule over a hidden second week that it builds from the seed, grouping alerts by host and command line, and requires recall 1.00 and precision of at least 0.75. It also checks that each exception's change, owner and review date match `changes.csv`. Finally it checks that your technique describes the behavior and that your mitigation is one ATT&CK links to it; it accepts any of them, so the sentence in your report is what shows you chose well (M1047, "Audit", is about reviewing task permissions, not about turning on event logging, as [From hunt to detection](19-04_hunt-to-detection.md) (Lesson 19.4) showed).

It can't judge your hypothesis, your source grades, your report or your statement for the incident commander. For those, use the model, the weak example and the rubric below.

If `answer.json` isn't valid JSON, has the wrong shape (a list, or a string where an object belongs), has an exception without its `hosts` or `command`, or a file in `state` is missing, the checker prints one `FAIL:` line naming the problem and exits with status 1: fix the file and run it again. `make` also prints one `FAIL:` line if the `--out` folder already exists.

For comparison, here is the course's reference examiner on the same seed-8 case. You don't have `reference-solve.py`: it's the course's own script, kept outside this lesson, so these commands are shown with their real output for comparison rather than as a block to run. It reads only the generated files and doesn't import the setup code or read an answer key.

```
cd ~/m19lab/mission
python3 reference-solve.py state submission
python3 mission19.py check state submission/answer.json
python3 - <<'PY'
import json
a = json.load(open('submission/answer.json'))
print('circular:', a['circular'])
print('indicators:', ' '.join('%s=%s' % kv for kv in sorted(a['indicators'].items())))
for host, verdict in a['hunt'].items():
    print('  %-8s %s' % (host, verdict))
print('rule image:', a['rule']['image'], '| exceptions:', [(e['change'], e['hosts']) for e in a['rule']['exceptions']])
print('attack:', a['attack'])
PY
cat submission/hunt-notes.txt
```
```text
Reference examination completed; inspect answer.json and hunt-notes.txt
PASS: circular reporting, indicators, hunt verdicts, rule on the hidden week (recall 1.00, precision 1.00), ATT&CK mapping
Manual review still required: report, hypothesis, gap list and analyst notes
circular: ['R3', 'R5']
indicators: I1=retire I2=retire I3=alert I4=block I5=alert I6=block
  ws11     partial
  ws16     partial
  ws14     found
  lab-08   explained
  ws22     not found
  lab-02   explained
  lab-07   explained
  ws32     partial
  files08  not observable
rule image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe | exceptions: [('CHG-2026-444', ['lab-02', 'lab-07', 'lab-08'])]
attack: {'technique': 'T1053.005', 'mitigation': 'M1018'}
ws11: Sysmon 3/7 days, Security 7/7 days, 4698 audited: yes
ws16: Sysmon 7/7 days, Security 7/7 days, 4698 audited: no
ws14: powershell.exe -NoProfile -File C:\ProgramData\VendorSync\sync.ps1
lab-08: powershell.exe -File \\files02\it$\inventory\collect.ps1
lab-02: powershell.exe -File \\files02\it$\inventory\collect.ps1
lab-07: powershell.exe -File \\files02\it$\inventory\collect.ps1
ws32: Sysmon 3/7 days, Security 3/7 days, 4698 audited: yes
```

R3 and R5 are circular: R3's three news sites and R5's two all derive from the vendor blog. R4 also cites a news site, but it cites S2 as well, an independent origin, so it isn't circular. Two indicators are retired by age, two are alerts (one on an address that 985 domains share, one a path), and two are blocked.

The hunt found the behavior on ws14 with a command no change explains. Only ws22 is a clean negative.

**Who created the task on ws14 matters most.** It was `svc-backup2`. In the incident the intruder made that account on portal01, and it went when the server was rebuilt ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)). So the account works again here: it was never off everywhere, it was made anew, or something restored it. The records don't say which. Tell the incident commander first. Then use the order of [Containment](../16_Incident_response/16-03_containment.md) (Lesson 16.3):

1. **Save the evidence:** the task's definition, a copy of the script, and the account's groups, sessions and sign-ins.
2. **Act in one go at an agreed time:** disable the account wherever it exists (the domain, ws14, other hosts), end its sessions, and isolate ws14 but leave it switched on. Don't stop at the account: the task runs as `SYSTEM`, so it goes on running when its creator is disabled. Take a copy of ws14's memory after the isolation; don't delay the isolation for it.
3. **Look for other ways in:** added sign-in factors, more tasks, services and accounts.
4. **Search for past use:** every log for what the account did since November 3. Find out what brought it back and what the script did.

In other seeds the creator can be `tgray` or `mpatel`: real staff whose passwords were stolen on November 3. Treat the account as stolen again: save its sessions and sign-ins, then in one go reset the password, end the sessions, remove unknown sign-in factors and isolate the host. Ask the owner by phone, but a yes isn't enough: the task also needs a change record. Then do steps 3 and 4 for this account too.

This Mission is practice, not a later chapter of Northstar's case.

The rule keeps the change's exact hosts and command as its exception, and on the hidden week it alerts on both unapproved cases, a new attacker task and the approved command copied to a host the change doesn't cover, and nothing else.

### Judge your writing

The model is one good answer for seed 8, not the only one.

**Model, `hunt.md`.**

- **Hypothesis.** "The actor in RSX-2026-108, once inside, creates a scheduled task that runs PowerShell every 30 minutes or less, on any Northstar Windows host, November 16 to 22. Event 4698 would show the creation, and Sysmon would show `powershell.exe` started by the Task Scheduler service. It's wrong if no host with full records shows either."
- **Known match.** "Both queries return the approved task on lab-02, lab-07 and lab-08, so they work."
- **Found.** "ws14: `\PortalUpdate`, created November 17, 03:44:00 UTC by `svc-backup2`, then 280 runs from 04:14 that day to November 22, 23:44. No change record covers it."
- **Not seen.** "ws11: no Sysmon from November 19. ws32: nothing from November 19. ws16: 4698 isn't audited, all seven days. files08: Linux, needs its own hunt."
- **Verdicts.** "ws14 found. lab-02, lab-07, lab-08 explained: only the exact command of CHG-2026-444. ws22 not found: Sysmon and Security on 7 of 7 days, 4698 audited. ws11, ws16, ws32 partial. files08 not observable."
- **Next.** "Tell Pat about ws14 today. Then list the tasks on ws11, ws16 and ws32 directly."

**Model, `report.md`.**

- **Sources.** "S1: B, we agree, a member's own incident. S2: C, we agree, telemetry without its method. S3: F, we can't judge the blog. S4 to S6: the partner says C; for this report we use F, because they only repeat S3."
- **Items.** "R1: B1, two independent members. R2: B2, one source, but its path I5 is the folder of the script on ws14. R4: C3, one real source and nothing to test it with. R3 and R5: F6, one blog counted several times."
- **Indicators.** "I1 (57 days) and I2 (113 days): retire. I3 (9 days): alert, 985 domains share it. I4 (78 of 90 days) and I6 (1 day, 1 domain): block. I5: alert, a path."
- **Rule.** "Alert when the Task Scheduler service starts `powershell.exe`. One exception: CHG-2026-444, owner `jdoe`, lab-02, lab-07 and lab-08, that exact command, review February 21, 2027."
- **Gaps to fix.** "Repair Sysmon on ws11, turn on 4698 auditing on ws16, find out why ws32 is silent. Until then, list the tasks on all three directly."
- **Mitigation.** "M1018, User Account Management: only the admin tier should be able to create tasks, and this account isn't in it."
- **Statement.** "We found an unapproved task on ws14 that has run a PowerShell script every 30 minutes since November 17. `svc-backup2`, the intruder's account from November 3, created it, so that account works again. We couldn't fully check ws11, ws16 and ws32. It's very likely (80 to 95 percent) that the same intruder is back. Another reading is that an administrator restored the old account and used it; Joe can tell us today. Our confidence is moderate: the account and the pattern match, but nobody has read the script or the sign-ins yet, and three hosts are only partly visible. Please approve now: we save the task, the script and the account's sign-ins, then in one step disable the account everywhere, end its sessions and isolate ws14 switched on. After that we check the three hosts, look for other ways in, search for everything the account did since November 3, and find what brought it back."

**A weak statement that sounds fine.** "We found malware on ws14, created by `svc-backup2`. All other hosts are clean. Three news sites confirm that research portals are next. We have high confidence that the attacker is probably back. We'll keep monitoring ws14."

- "Malware": nobody has opened the script. The finding is a task.
- It names the account and doesn't say that it's the intruder's.
- "Clean" hides three partial hosts and a Linux host nobody searched.
- Three news sites are one blog.
- Confidence and likelihood share a sentence, and neither has a reason.
- Monitoring leaves the account and the task working.

**Rubric.** Score the two files together, 0, 1 or 2 on each line. 0 means it's missing.

| Line | Full marks (2) | Half marks (1) |
| --- | --- | --- |
| Evidence for each claim | Every verdict, grade, indicator decision and finding names its record: time, host, account or source ID | Right claims, but a reader must search for the proof of some |
| Rival explanation | The strongest other reading of the finding, and what would settle it. In the hypothesis: what result would prove it wrong | Another reading is named, without a test |
| What is unknown | Each partial host with its days and its missing record, the account's return, the limits on your confidence | "Some gaps" or a host list without days or reasons |
| Next step | Actions in order: save the evidence, then account, sessions and host together, then the search for other ways in and past use; and who decides. Each gap has a repair | Sensible actions without order or owner |

6 or more of 8, with no 0, is ready to send. The weak statement earns at most half marks on the first line and 0 on the rest.

Other seeds differ. In odd seeds, the host that loses Sysmon also has a matching task, visible only through its 4698 event. In seeds divisible by three, someone has copied the approved command to a host outside the change, which must be `found`, not `explained`. Generate a few seeds and confirm your process handles both.

The four shortcuts below were tried against the same seed-8 answer. The checker fails each one.

**Linux**
```
# Go to the Mission folder
cd ~/m19lab/mission
# Write one wrong answer per shortcut and check each
python3 - <<'PY'
import json, subprocess
from pathlib import Path
original = json.loads(Path('submission/answer.json').read_text())
for shortcut in ('citations-as-corroboration', 'empty-means-clean', 'exception-by-command-only', 'powershell-technique'):
    a = json.loads(json.dumps(original))
    if shortcut == 'citations-as-corroboration':
        a['circular'] = []
    elif shortcut == 'empty-means-clean':
        a['hunt'] = {h: ('not found' if v == 'partial' else v) for h, v in a['hunt'].items()}
    elif shortcut == 'exception-by-command-only':
        for e in a['rule']['exceptions']:
            e['hosts'] = []
    else:
        a['attack'] = {'technique': 'T1059.001', 'mitigation': 'M1045'}
    path = Path('submission') / (shortcut + '.json')
    path.write_text(json.dumps(a))
    r = subprocess.run(['python3', 'mission19.py', 'check', 'state', str(path)], capture_output=True, text=True)
    print(shortcut, 'exit', r.returncode, '|', (r.stdout + r.stderr).strip())
PY
```
```text
citations-as-corroboration exit 1 | FAIL: circular
empty-means-clean exit 1 | FAIL: hunt
exception-by-command-only exit 1 | FAIL: rule (recall 0.50, precision 1.00 on the hidden week)
powershell-technique exit 1 | FAIL: attack
```

The broad exception still catches the new attacker task. But on the hidden week someone runs the approved command on a host the change doesn't cover, and an exception that ignores hosts lets that through. Recall drops to 0.50.

The reference passed seeds 1 to 42 and 124 on Ubuntu 24.04 under WSL2 (Python 3.12.3), and seeds 1 to 300 on January 2, 2027 in a cloud machine with Ubuntu 24.04.

## If your computer can't run a VM

`mission19.py` needs only Python 3.10 or later and the standard library, so it runs on Linux, macOS and Windows. The inspection blocks are bash heredocs: on Windows, save the lines between `<<'PY'` and `PY` as a `.py` file and run it with `py`, and run the mission as `py mission19.py`. Python writes Windows line endings into the JSON files there, so the manifest hashes differ from a Linux run of the same seed; the checker compares them on the same machine, so that's expected. If you can't run Python at all, work from the seed-8 outputs above: grade the five items, decide the six indicators and nine hosts by hand, write the report, and compare it with the model.

---

[Module 19 overview](00_Module_overview.md)
