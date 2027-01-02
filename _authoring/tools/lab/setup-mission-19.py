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
