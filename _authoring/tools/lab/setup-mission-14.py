#!/usr/bin/env python3
"""Mission 14: work a SOC shift (teaching scenario).

  mission14.py make --seed N --out DIR     build a seeded shift in DIR
  mission14.py check DIR ANSWER.json       grade an answer, and after.json beside it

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

# --- after you close it: start ---
AFTER_KEYS = ('used', 'exposed', 'replace', 'not_known')

def after_read(path):
    """Read after.json. Returns (the object, None) or (None, what is wrong with the file)."""
    if not os.path.isfile(path):
        return None, 'after.json is missing: the four answers of "After you close it" are not there yet'
    try:
        with open(path, encoding='utf-8') as f:
            got = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        return None, 'after.json cannot be read as JSON: %s' % e
    if not isinstance(got, dict):
        return None, 'after.json must hold one JSON object with an entry for each case'
    return got, None

def after_grade(want, got):
    """want: {case: {'used': word, 'shown': [groups], 'known': names that exist, 'exposed': (must, may),
    'replace': (must, may), 'order': [groups], 'not_known': (must, may)}}. Returns one line for each problem."""
    bad = []
    def texts(x):
        return isinstance(x, list) and all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in x)
    for case in sorted(got):
        if case not in want:
            bad.append('%s: this case does not need the four answers' % case)
    for case, w in want.items():
        g = got.get(case)
        if not isinstance(g, dict):
            bad.append('%s: the four answers are missing' % case)
            continue
        for key in AFTER_KEYS:
            if key not in g:
                bad.append('%s, %s: no answer' % (case, key))
        if 'used' in g:
            u = g['used'] if isinstance(g['used'], dict) else {}
            shown = u.get('shown_by')
            if u.get('answer') != w['used']:
                bad.append('%s, used: "%s" is not what the case shows (yes, no or not-known)' % (case, u.get('answer')))
            elif not texts(shown) or not shown or len(shown) > 8:
                bad.append('%s, used: shown_by must be a list of 1 to 8 entries' % case)
            elif [x for x in shown if x not in w['known']]:
                bad.append('%s, used: shown_by names something that does not exist here, or that holds no record of a use' % case)
            elif not all(set(shown) & set(group) for group in w['shown']):
                bad.append('%s, used: shown_by does not name everything that shows it' % case)
        for key, what in (('exposed', 'something was exposed that you do not name'), ('replace', 'an action is missing')):
            if key not in g:
                continue
            must, may = w[key]
            if not texts(g[key]) or len(set(g[key])) != len(g[key]):
                bad.append('%s, %s: must be a list of codes, each once' % (case, key))
                continue
            if set(must) - set(g[key]):
                bad.append('%s, %s: %s' % (case, key, what))
            extra = [x for x in g[key] if x not in must and x not in may]
            if extra:
                bad.append('%s, %s: nothing in the case supports %s' % (case, key, ', '.join(map(str, extra))))
            if key == 'replace' and not extra:
                place = [next(i for i, group in enumerate(w['order']) if x in group) for x in g[key]]
                if place != sorted(place):
                    bad.append('%s, replace: the order lets the attacker back in or loses evidence' % case)
        if 'not_known' in g:
            must, may = w['not_known']
            rows = g['not_known'] if isinstance(g['not_known'], list) else []
            if not rows or not all(isinstance(r, dict) and len(str(r.get('question', '')).split()) >= 4 and r.get('ask') for r in rows):
                bad.append('%s, not_known: must be a list of {"question": a whole question, "ask": a code}' % case)
            else:
                ask = [str(r['ask']) for r in rows]
                if set(must) - set(ask):
                    bad.append('%s, not_known: a question these files cannot answer is missing' % case)
                if [x for x in ask if x not in must and x not in may]:
                    bad.append('%s, not_known: %s cannot answer it, or you already have it' % (
                        case, ', '.join(x for x in ask if x not in must and x not in may)))
    return bad

def after_report(want, path):
    """Grade the file at path, print the result, and return True when all four questions are answered for every case."""
    got, wrong = after_read(path)
    bad = [wrong] if wrong else after_grade(want, got)
    for line in bad:
        print('FAIL after: ' + line)
    print('After you close it: %s' % ('the four answers hold for %d case%s' % (len(want), '' if len(want) == 1 else 's')
                                     if not bad else 'not finished'))
    return not bad
# --- after you close it: end ---

# The codes that close each kind of case, as task 7 explains them: (must be there, may be there)
CLOSE = {
    'A-signin': {'exposed': (('password', 'sessions', 'account-data'), ()),
                 'replace': (('save-lines', 'reset-account', 'end-sessions', 'check-additions', 'change-reused',
                              'block-page', 'block-address', 'search-logs'), ('remove-mail',)),
                 'not_known': (('app-logs',), ('owner', 'device', 'dc-log'))},
    'B': {'exposed': (('domain',), ('password', 'sessions', 'account-data', 'device')),
          'replace': (('save-lines', 'reset-account', 'end-sessions', 'remove-membership', 'check-additions',
                       'search-logs'), ()),
          'not_known': (('dc-log',), ('owner', 'change-owner', 'app-logs', 'device'))},
    'C': {'exposed': (('device',), ('neighbors',)),
          'replace': (('isolate', 'save-lines', 'copy-device', 'search-logs'), ('check-additions', 'rebuild')),
          'not_known': (('device',), ())},
    'E': {'exposed': (('password', 'sessions', 'account-data', 'device'), ('neighbors',)),
          'replace': (('isolate', 'save-lines', 'copy-device', 'reset-account', 'end-sessions', 'check-additions',
                       'other-accounts', 'remove-mail', 'block-address', 'search-logs', 'rebuild'), ('change-reused',)),
          'not_known': (('device',), ('owner', 'app-logs', 'dc-log'))}}
ORDER = [('isolate',), ('save-lines', 'copy-device'), ('reset-account',), ('end-sessions',),
         ('remove-membership', 'check-additions', 'change-reused', 'other-accounts', 'remove-mail', 'block-page',
          'block-address'), ('search-logs', 'rebuild')]
ASK = ('app-logs', 'dc-log', 'device', 'owner', 'change-owner', 'silent-source')

def after_want(w):
    """The four answers for this seed: each escalated alert except "Web traffic before sign-in"."""
    key = {r['seq']: (r['source'], r['raw']) for r in w['spool']}
    def seqs(tag):                                  # every delivery of the events behind a tag
        events = {key[s] for s in w['seq_of'][tag]}
        return [s for s in key if key[s] in events]
    tried = dict.fromkeys(e for e in key.values() if e[0] == 'fw01' and 'src=%s ' % PRINTER_IP in e[1])
    scan = [[s for s in key if key[s] == e] for e in tried]     # every connection of the scan, each a group of its own
    used = {'A-signin': ('yes', [seqs('A-post'), seqs('A-signin')]), 'B': ('not-known', [['dc-log']]),
            'C': ('no', scan), 'E': ('yes', [seqs('E'), seqs('E-beacon')])}
    sources = {'A-signin': ('proxy01', 'idp'), 'B': (key[w['seq_of']['B'][0]][0],), 'C': ('fw01',), 'E': ('edr', 'fw01')}
    want = {}
    for tag in sorted(CLOSE, key=lambda g: w['truth'][g]):
        if w['want'].get(tag, 'escalate') != 'escalate':
            continue
        must, may = CLOSE[tag]['not_known']
        if w['silent'] in sources[tag]:             # the case's own source stopped: a question of its own
            must += ('silent-source',)
        want[w['truth'][tag]] = dict(CLOSE[tag], used=used[tag][0], shown=used[tag][1], order=ORDER,
                                     known=set(key) | {s for s, _ in key.values()} | set(ASK),
                                     not_known=(must, may + ('silent-source',)))
    return want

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
    closed = after_report(after_want(w), os.path.join(os.path.dirname(answer_file), 'after.json'))
    print('Result: the triage %s, the four answers %s' % (
        'holds' if not problems else 'is not finished', 'hold' if closed else 'are not finished'))
    return closed and not problems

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
