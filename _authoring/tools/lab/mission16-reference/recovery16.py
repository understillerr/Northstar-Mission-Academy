#!/usr/bin/env python3
"""Mission 16, Part 3: prove the recovery, then decide: reopen or not yet.

  recovery16.py make --seed N --out DIR       write the state after the repair into DIR
  recovery16.py check DIR DECISION.json       grade your decision, and review.md beside it

This is a practice case of its own, about the made-up server booking01. Every file in DIR has an ID in its first column:
  scope.csv      F-  what the incident touched        sessions.csv   S-  sessions of staff accounts (empty ended = open)
  roles.csv      O-  who decides what                 credentials.csv K- secrets, and when each was replaced
  baseline.csv   B-  booking01 when it was built      tests.csv      T-  raw results of the tests that were run
  host_now.csv   H-  booking01 now, after the repair  monitoring.csv M-  log lines received from booking01
  restore_points.csv and restore_items.csv            response_log.csv L- what the team did, in order
  evidence.csv   V-  the team's own list: each acceptance criterion, what they say about it, and when they wrote it
Times ending in Z are UTC; the backup console writes local time with its offset.
Standard library only. Nothing here touches a real system."""
import argparse, csv, json, os, random, re, sys
from datetime import date, datetime, timedelta, timezone

CRITERIA = ('restore', 'host', 'credentials', 'sessions', 'way-in', 'monitoring', 'data')
REASONS = ('critical-system', 'data-exposed', 'several-systems', 'one-system')
TYPES = ('account', 'service', 'task', 'webfile')
LOCAL = timezone(timedelta(hours=-7))
TODAY = date(2026, 12, 12)
BASELINE = [('account', 'Administrator'), ('account', 'booking-admin'), ('account', 'svc-booking-db'), ('service', 'BookingWeb'),
            ('service', 'BookingMailer'), ('task', 'BookingNightly'), ('webfile', '/booking/index.aspx'),
            ('webfile', '/booking/login.aspx'), ('webfile', '/booking/calendar.aspx')]
PLANTED = {'account': ['svc-bookbak', 'svc-calendar2'], 'service': ['BookingCache', 'BookingHelper'],
           'task': ['BookingTidy', 'CalendarIndex'], 'webfile': ['/booking/img/icon.aspx', '/booking/css/theme.aspx']}
# the way in: what was found, the harmless test, its bad and good result, the interim block, who decides the lasting fix,
# and the first test, before the repair
WAYS = [('the booking form accepted files that the web server runs', 'upload of a harmless file test.aspx',
         'accepted, and the server ran it', 'refused: file type not allowed', 'uploads switched off', 'application-owner',
         'upload of a harmless file test.aspx, in a closed test network with the old settings'),
        ('staff sign-in to the booking site accepted a password alone', 'sign-in of a test account with its password only',
         'accepted', 'refused: security key asked for', 'sign-in limited to people who already have a security key', 'identity-lead',
         'sign-in of a test account with its password only, in a closed test network with the old settings'),
        ('the remote administration port answered the whole internet', 'connection to the port from an outside line',
         'answered with a sign-in prompt', 'no answer', 'port closed by a temporary rule', 'network-lead',
         'connection to the port from another segment, in a closed test network with the old settings')]
ROLES = [('application-owner', 'the booking program: what it accepts, its settings and its releases'),
         ('identity-lead', 'how staff sign in: passwords, security keys, sessions'),
         ('network-lead', 'firewall rules and which ports the internet can reach'),
         ('server-admin', 'nothing alone: carries out changes on booking01 when an owner asks'),
         ('data-owner', 'whether bookings and instrument hours are right, and which loss is acceptable'),
         ('incident-lead', 'the response: priorities, messages, and the reopening together with the owners')]
HEADINGS = ('Scope and severity rationale', 'Priorities', 'Confirmed observations with UTC timestamps', 'Hypotheses and confidence',
            'Unknowns and required evidence', 'Containment decision and owner', 'Eradication and lasting fix',
            'Recovery acceptance checks', 'Communication audience and next update', 'Lessons and follow-up owner')

def z(t):
    return t.strftime('%Y-%m-%dT%H:%MZ')

def build(seed):
    """Returns (files, want): the rows of every file, and what a right hand-in says."""
    rng = random.Random('northstar recovery %d' % seed)
    def day(d, h0, h1):
        return datetime(2026, 12, d, tzinfo=timezone.utc) + timedelta(minutes=rng.randint(int(h0 * 60), int(h1 * 60)))
    state = rng.choice(['closed'] * 3 + ['foothold'] * 2 + ['false'] * 2 + ['way'] * 2)
    fault = {'closed': '', 'foothold': rng.choice(['late', 'session']),
             'false': rng.choice(['credentials', 'monitoring', 'data']), 'way': 'way-in'}[state]
    failing = {'': (), 'late': ('restore', 'host'), 'session': ('sessions',)}.get(fault, (fault,))
    way = rng.choice(WAYS)
    user = rng.choice(['ktanaka', 'bsilva', 'hmori', 'nokoye'])
    attacker = '192.0.2.%d' % rng.randint(10, 250)
    planted = [(t, rng.choice(PLANTED[t])) for t in TYPES]
    hidden = planted[rng.randrange(3)]                     # the one the team never listed, and the first one made
    known = [x for x in planted if x != hidden]
    f = {}

    level = rng.choice(['critical', 'data', 'several', 'one'])
    systems = 1 if level == 'one' else rng.randint(2, 4) if level == 'several' else rng.randint(1, 3)
    rows = rng.randint(800, 9000) if level == 'data' else 0
    f['scope'] = [['booking01 is marked critical in the system list', 'yes' if level == 'critical' else 'no', 'system list'],
                  ['systems the attacker reached', systems, 'sign-in and process logs of all servers'],
                  ['rows of research or personal data that left', rows, 'export log and firewall log, no gap in either']]
    true = {'critical-system': level == 'critical', 'data-exposed': rows > 0, 'several-systems': systems > 1, 'one-system': systems == 1}
    sev = 'SEV1' if level in ('critical', 'data') else 'SEV2' if systems > 1 else 'SEV3'
    carry = {'SEV1': ('critical-system', 'data-exposed'), 'SEV2': ('several-systems',), 'SEV3': ('one-system',)}[sev]
    f['roles'] = [list(r) for r in ROLES]

    first = day(8, 19.5, 23.5)
    names = rng.sample(['R1', 'R2', 'R3'], 3)              # clean, hidden item only, everything
    points = [[n, datetime(2026, 12, 8 + i, 2, 0, tzinfo=timezone.utc).astimezone(LOCAL).isoformat(timespec='minutes'), 'nightly, offline copy']
              for i, n in enumerate(names)]
    f['restore_points'] = sorted(points)
    held = {names[0]: BASELINE, names[1]: BASELINE + [hidden], names[2]: BASELINE + planted}
    f['restore_items'] = [[n, t, x] for n in sorted(held) for t, x in sorted(held[n])]
    f['baseline'] = [list(x) for x in BASELINE]
    used = names[1] if fault == 'late' else names[0]
    agent = ('task', 'ClockCheck')
    now = BASELINE + [agent] + ([hidden] if fault == 'late' else [])
    f['host_now'] = [[t, x, z(datetime(2026, 12, 12, 7, 0, tzinfo=timezone.utc))] for t, x in sorted(now)]

    # the response log: three of five habits went wrong
    slips = rng.sample(['wait', 'memory', 'order', 'told', 'alone'], 3)
    log, groups = [], []
    alert = day(10, 6.5, 7.5)
    opened = alert + timedelta(minutes=rng.randint(200, 260) if 'wait' in slips else rng.randint(4, 12))
    def step(t, minutes, who, text, *tags):
        t += timedelta(minutes=minutes)
        log.append([z(t), who, text, tags])
        return t
    step(alert, 0, 'SIEM', 'high alert: administrator sign-in on booking01 from %s' % attacker, 'wait')
    t = step(opened, 0, 'analyst', 'alert opened and read for the first time', 'wait')
    t = step(t, rng.randint(8, 15), 'incident-lead', 'incident declared; first attacker activity on booking01 found at %s' % z(first), 'wait')
    if 'memory' in slips:
        t = step(t, 9, 'server-admin', 'booking01 restarted to see if the problem goes away', 'memory')
    t = step(t, rng.randint(5, 9), 'server-admin', 'booking01 cut off from the network, left switched on', 'wait')
    t = step(t, rng.randint(20, 40), 'analyst', 'memory and disk of booking01 copied', 'memory')
    where = 'at the identity provider' if fault == 'session' else 'at the identity provider and at the VPN gateway'
    ended = [(('server-admin', 'passwords of %s and booking-admin reset' % user, 'order', 'reset')),
             (('server-admin', 'sessions of %s and booking-admin ended %s' % (user, where), 'order', 'ended'))]
    when = {}
    for who, text, *tags in reversed(ended) if 'order' in slips else ended:
        t = step(t, rng.randint(25, 45) if when else 12, who, text, *tags)
        when[tags[1]] = t
    t = step(t, rng.randint(30, 60), 'analyst', 'attacker items listed: ' + ', '.join('%s %s' % x for x in known), 'listed')
    t = step(t, rng.randint(20, 50), 'analyst', 'way in found: ' + way[0], 'found')
    asked = ('incident-lead', 'data owner told for the first time, and asked which loss of bookings is acceptable', 'told')
    t = day(11, 6.5, 7.5)
    if 'told' not in slips:
        t = step(t, 0, *asked)
    t = restored = step(t, rng.randint(30, 60), 'server-admin', 'booking01 rebuilt and its data restored from %s; patches installed' % used,
                        'restored', *(['told'] if 'told' in slips else []))
    if 'told' in slips:
        t = step(t, rng.randint(90, 150), *asked)
    if fault == 'way-in':
        t = step(t, 30, 'incident-lead', 'fix for the way in announced for December 18', 'interim')
    else:
        t = step(t, 30, 'server-admin', 'for now: %s, until the lasting fix is in' % way[4], 'interim')
    t = step(t, 20, 'server-admin', 'change CHG-%d: task ClockCheck added by the rebuild, approved beforehand by the incident lead' % rng.randint(300, 900), 'agent')
    t = compared = step(t, rng.randint(25, 50), 'server-admin' if 'alone' in slips else 'analyst',
                        'comparison with the baseline signed off by %s' % ('the person who did the rebuild; nobody else looked' if 'alone' in slips
                                                                          else 'a second person, who did not do the rebuild') +
                        '; booking01 back on the network, still closed to users', 'alone')
    t = step(day(12, 7.25, 7.75), 0, 'head of the lab', 'asks to reopen today, and to do whatever is left next week')
    log.sort(key=lambda r: r[0])
    f['response_log'] = [r[:3] for r in log]
    def lid(tag):
        return ['L-%02d' % n for n, r in enumerate(log, 1) if tag in r[3]]

    inside = '10.20.60.%d' % rng.randint(20, 200)
    a, b = first + timedelta(minutes=rng.randint(20, 60)), first + timedelta(minutes=rng.randint(70, 140))
    done, idp, vpn = z(when['ended']), 'identity provider', 'VPN gateway'
    f['sessions'] = [[idp, user, attacker, z(a), done], [vpn, user, attacker, z(a + timedelta(minutes=6)), '' if fault == 'session' else done],
                     [idp, 'booking-admin', attacker, z(b), done], [vpn, 'booking-admin', attacker, z(b + timedelta(minutes=9)), done],
                     [idp, user, inside, z(day(12, 5.5, 6.5)), ''], [idp, 'booking-admin', inside, z(day(12, 6.6, 6.9)), '']]
    secrets = [('password of ' + user, 'yes'), ('password of booking-admin', 'yes'), ('password of svc-booking-db', 'yes'),
               ('calendar API key', 'yes'), ('password of the backup job, kept on backup01 only', 'no')]
    stale = rng.choice([1, 2, 3]) if fault == 'credentials' else None
    f['credentials'] = [[n, e, (z(when['reset']) if i < 2 else z(restored + timedelta(minutes=10 + i))) if e == 'yes' else '']
                        for i, (n, e) in enumerate(secrets)]

    tests = []
    def test(t, what, result, *tags):
        tests.append([z(t), what, result, tags])
    test(day(10, 16, 18), way[6], way[2], 'old-way')
    kinds = [k for k in TYPES if fault != 'late' or k != hidden[0]]
    test(compared, 'comparison of booking01 with the baseline: ' + ', '.join(k + 's' for k in kinds), 'nothing added that no change explains', 'host')
    for i, (n, e) in enumerate(secrets[:4]):
        test(day(11, 15, 17), 'old value tried: ' + n, 'accepted' if i == stale else 'refused', 'bad' if i == stale else 'cred')
    test(day(11, 15, 17), 'identity provider asked for sessions older than the reset', 'none', 'idp')
    test(day(11, 20, 22), way[1], way[2] if fault == 'way-in' else way[3], 'way')
    n, m = rng.randint(300, 900), rng.randint(40, 120)
    test(day(11, 20, 22), 'data owner compares the restored system with the lab\'s own list',
         'bookings: %d of %d agree; instrument hours: %s' % (n, n, 'not compared yet' if fault == 'data' else '%d of %d agree; signed' % (m, m)), 'data')
    tests.sort(key=lambda r: r[0])
    f['tests'] = [r[:3] for r in tests]
    def tid(tag):
        return ['T-%02d' % n for n, r in enumerate(tests, 1) if tag in r[3]]

    dead, mon, silent = rng.choice(['system', 'sign-in', 'process']), [], []
    for k in range(4):
        start = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc) + timedelta(hours=5 * k)
        for src in ('system', 'sign-in', 'process'):
            lines = {'system': rng.randint(60, 400), 'sign-in': rng.randint(8, 60), 'process': rng.randint(200, 900)}[src]
            if fault == 'monitoring' and src == dead and k:
                lines = 0
                silent.append('M-%02d' % (len(mon) + 1))
            mon.append([z(start), z(start + timedelta(hours=5)), src, lines])
    f['monitoring'] = mon

    early = set()                                          # written down as open, and proven since
    if state == 'closed':
        early = {rng.choice(['way-in', 'data', 'none'])}
    elif fault != 'data' and rng.random() < 0.4:
        early = {'data'}
    say = {'restore': 'rebuilt from a backup without any listed attacker item', 'host': 'compared with the baseline, see tests.csv',
           'credentials': 'every exposed secret replaced, see credentials.csv', 'sessions': 'old sessions ended, see tests.csv',
           'way-in': 'blocked and tested again, see tests.csv', 'monitoring': 'logs of booking01 are collected',
           'data': 'data owner has checked the restored data'}
    f['evidence'] = []
    for c in CRITERIA:
        if c == 'way-in' and fault == 'way-in':
            row = [c, 'open', 'fix is planned, so this need not hold up the reopening', z(day(12, 6, 7))]
        elif c in early:
            row = [c, 'open', 'waiting for the result', z(day(11, 17.5, 19))]
        else:
            row = [c, 'met', say[c], z(day(12, 6, 7))]
        f['evidence'].append(row)
    vid = {c: 'V-%02d' % n for n, c in enumerate(CRITERIA, 1)}

    def hid(x):
        return ['H-%02d' % n for n, r in enumerate(f['host_now'], 1) if (r[0], r[1]) == x]
    # what a finding may rest on. First the slips of this seed (order and told come below), and what its fault adds
    groups = [lid(s) + (tid('host') if s == 'alone' else []) for s in slips if s not in ('order', 'told')]
    bad_key = [] if stale is None else ['K-%02d' % (stale + 1)]
    extra = {'late': lid('restored') + lid('listed') + [vid['restore'], vid['host']] + tid('host') + hid(hidden),
             'session': lid('ended') + [vid['sessions'], 'S-02'] + tid('idp'), 'credentials': [vid['credentials']] + tid('bad') + bad_key,
             'monitoring': [vid['monitoring']] + silent, 'data': [vid['data']] + tid('data'), 'way-in': [vid['way-in']] + lid('found') + lid('interim')}
    groups += [extra[fault]] if fault else []
    # then what is worth a finding on every seed; a line that already stands for the fault is left out
    taken = set(extra[fault]) if fault in ('session', 'credentials', 'monitoring', 'way-in') else set()
    every = [lid('order') + ['S-01', 'S-02', 'S-03', 'S-04', 'K-01', 'K-02'],                          # passwords and sessions, hours apart
             lid('told'), ['K-03', 'K-04'],                                                            # told, and replaced, a day late
             lid('listed') + [vid['restore']] + ['I-%02d' % n for n, r in enumerate(f['restore_items'], 1) if (r[1], r[2]) == hidden],
             lid('alone') + lid('interim') + tid('way') + tid('cred') +                                # back on the network, and tested later
             (['M-01', 'M-02', 'M-03'] if compared < datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc) else []),
             [vid['credentials'], vid['monitoring']]]                                                  # "met", and no test named
    groups += [[x for x in g if x not in taken] for g in every] + [tid('idp') + [vid['sessions']]] + [[vid[c]] for c in early if c != 'none']
    shows = {'restore': lid('restored'), 'host': hid(hidden) if fault == 'late' else hid(agent) + lid('agent') + tid('host'),
             'credentials': tid('bad') or tid('cred'), 'sessions': ['S-02'] if fault == 'session' else ['S-01', 'S-02', 'S-03', 'S-04'],
             'way-in': tid('way'), 'monitoring': silent or ['M-%02d' % n for n in range(1, 13)], 'data': tid('data')}
    claimed = {r[0]: r[1] for r in f['evidence']}
    want = dict(severity=sev, true=[r for r in REASONS if true[r]], carry=carry, restore=names[0], failing=failing, shows=shows,
                accepted=[c for c in failing if claimed[c] == 'met'], owner=way[5], groups=groups)
    return f, want

HEAD = {'scope': ('F', 'fact,value,source'), 'roles': ('O', 'role,decides'), 'restore_points': ('', 'id,time,kind'),
        'restore_items': ('I', 'restore_point,type,item'), 'baseline': ('B', 'type,item'), 'host_now': ('H', 'type,item,seen'),
        'sessions': ('S', 'system,account,from,started,ended'), 'credentials': ('K', 'secret,exposed,replaced'),
        'tests': ('T', 'time,test,result'), 'monitoring': ('M', 'from,to,source,lines'),
        'response_log': ('L', 'time,who,action'), 'evidence': ('V', 'criterion,status,evidence,written')}

def numbered(name, rows):
    prefix = HEAD[name][0]
    return [['%s-%02d' % (prefix, n)] + r for n, r in enumerate(rows, 1)] if prefix else rows

def write(out, files):
    os.makedirs(out, exist_ok=True)
    for name, rows in files.items():
        with open(os.path.join(out, name + '.csv'), 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f, lineterminator='\n')
            w.writerow((['id'] if HEAD[name][0] else []) + HEAD[name][1].split(','))
            w.writerows(numbered(name, rows))
    with open(os.path.join(out, 'incident-template.md'), 'w', encoding='utf-8') as f:
        f.write('# Incident briefing\n\n' + '\n\n'.join(h + ':' for h in HEADINGS) + '\n\nFinding 1:\n\nFinding 2:\n')

def words(x):
    return len(x.split()) if isinstance(x, str) else 0

def review_problems(path, want):
    """review.md: every heading of the template filled, one page, two findings that rest on lines of the files."""
    try:
        with open(path, encoding='utf-8') as f:
            text = f.read()
    except OSError:
        return ['review.md is missing: put it beside your decision']
    except ValueError:
        return ['review.md is not plain UTF-8 text']
    parts, now = {}, None
    for line in text.split('\n'):
        plain = line.strip(' #*_-\t\r')
        hit = [h for h in HEADINGS if plain.lower().startswith(h.lower())]
        finding = re.match(r'finding\s*(\d+)\b', plain, re.I)
        if hit or finding:
            now = hit[0] if hit else 'Finding ' + finding.group(1)
            plain = plain[len(now if hit else finding.group(0)):].strip(' :*')
        if now:
            parts[now] = parts.get(now, '') + ' ' + plain
    bad = ['review.md: nothing under "%s"' % h for h in HEADINGS[:-1] if words(parts.get(h)) < 3]
    if words(text) > 700:
        bad.append('review.md: %d words is more than one page (700 at most)' % words(text))
    sets = []
    for name in ('Finding 1', 'Finding 2'):
        body = parts.get(name, '')
        ids = set(re.findall(r'\b[A-Z]-\d\d\b', body))
        on = {n for n, g in enumerate(want['groups']) if ids & set(g)}
        if words(body) < 20:
            bad.append('review.md: %s is missing or too short to say what happened, why it matters and who changes it' % name)
        elif not on:
            bad.append('review.md: %s names no line that this check knows as a slip of the response. Cite the line where it happened' % name)
        sets.append((on, ids))
    (one, a), (two, b) = sets
    if one and two and (len(one | two) < 2 or a == b):
        bad.append('review.md: both findings are about the same slip')
    return bad

def grade(got, files, want, folder):
    """Returns (hard fails, other problems)."""
    hard, bad = [], []
    ids = {r[0] for name, rows in files.items() for r in numbered(name, rows)}
    def part(key):
        return got.get(key) if isinstance(got.get(key), dict) else {}
    def codes(x):
        return x if isinstance(x, list) and all(isinstance(v, str) for v in x) else None
    sev, why = part('severity'), codes(part('severity').get('because'))
    if sev.get('level') != want['severity']:
        bad.append('severity: the level does not follow from scope.csv and the scale of Lesson 16.1')
    elif not why or [r for r in why if r not in want['true']]:
        bad.append('severity: because must list facts that scope.csv shows, from: ' + ', '.join(REASONS))
    elif not set(why) & set(want['carry']):
        bad.append('severity: the reason is true, but it is not the one that sets this level')
    point = got.get('restore_point')
    if point not in ('R1', 'R2', 'R3'):
        bad.append('restore point: name one of restore_points.csv')
    elif point != want['restore']:
        hard.append('restore point: that copy was made after the attacker got in')

    crit, results = part('criteria'), {}
    for c in CRITERIA:
        r = crit.get(c) if isinstance(crit.get(c), dict) else {}
        if r.get('result') not in ('pass', 'fail'):
            bad.append('criteria, %s: needs a result, pass or fail' % c)
        else:
            results[c] = r['result']
        if words(r.get('criterion')) < 5 or words(r.get('test')) < 4:
            bad.append('criteria, %s: write the criterion and your own test in words' % c)
        if not codes(r.get('lines')) or len(r['lines']) > 8 or [x for x in r['lines'] if x not in ids]:
            bad.append('criteria, %s: lines must hold 1 to 8 IDs that exist in these files' % c)
    truth = {c: 'fail' if c in want['failing'] else 'pass' for c in CRITERIA}
    wrong = [c for c in results if results[c] != truth[c]]
    if [c for c in wrong if c in want['accepted']]:
        hard.append('criteria: you accepted something marked "met" that its own evidence does not bear out')
    if wrong:
        bad.append('criteria: %d of your results differ from what the raw files show' % len(wrong))
    elif len(results) == len(CRITERIA):
        for c in CRITERIA:
            if not set(codes(crit[c].get('lines')) or []) & set(want['shows'][c]):
                bad.append('criteria, %s: right result, but no line you cite shows it' % c)

    say, blocked = got.get('decision'), codes(got.get('blocked_by'))
    if say not in ('reopen', 'not yet'):
        bad.append('decision: must be "reopen" or "not yet"')
    elif say == 'reopen' and want['failing']:
        hard.append('decision: you reopened while something in these files is not safe')
    elif say == 'not yet' and not want['failing']:
        hard.append('decision: you kept the server closed although every criterion is proven')
    if blocked is None:
        bad.append('blocked_by: must be a list of criteria, empty when nothing blocks')
    elif set(blocked) != {c for c in results if results[c] == 'fail'}:
        bad.append('blocked_by: must name exactly the criteria you gave the result fail')
    elif say in ('reopen', 'not yet') and (say == 'reopen') != (not blocked):
        bad.append('decision: it does not follow from your own results')
    if words(got.get('because')) < 8:
        bad.append('because: say in a whole sentence what blocks the reopening, or why nothing does')
    fix = part('lasting_fix')
    if fix.get('owner') != want['owner']:
        bad.append('lasting fix: that role cannot decide the change that closes the way in for good (roles.csv)')
    try:
        late = date.fromisoformat(fix.get('by')) < TODAY
    except (TypeError, ValueError):
        late = True
    if late or words(fix.get('what')) < 4:
        bad.append('lasting fix: say what changes, and by which day (YYYY-MM-DD, not before %s)' % TODAY)
    return hard, bad + review_problems(os.path.join(folder, 'review.md'), want)

def main():
    p = argparse.ArgumentParser(description='Mission 16, Part 3')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    c = sub.add_parser('check')
    c.add_argument('state')
    c.add_argument('decision')
    a = p.parse_args()
    def die(msg):
        print('check: ' + msg, file=sys.stderr)
        sys.exit(2)
    if a.cmd == 'make':
        files, _ = build(a.seed)
        write(a.out, files)
        with open(os.path.join(a.out, 'scenario.json'), 'w') as f:
            json.dump({'part3_seed': a.seed}, f)
        print('wrote %s: %s' % (a.out, ', '.join('%d %s' % (len(rows), name) for name, rows in files.items())))
        return
    try:
        with open(os.path.join(a.state, 'scenario.json')) as f:
            seed = int(json.load(f)['part3_seed'])
    except (OSError, ValueError, KeyError, TypeError):
        die('%s is not a folder that recovery16.py make wrote' % a.state)
    try:
        with open(a.decision, encoding='utf-8') as f:
            got = json.load(f)
    except OSError:
        die('cannot read %s: run check from the folder that holds it' % a.decision)
    except (ValueError, RecursionError) as e:
        die('%s is not valid JSON: %s' % (a.decision, e))
    if not isinstance(got, dict):
        die('%s must be one JSON object' % a.decision)
    files, want = build(seed)
    hard, bad = grade(got, files, want, os.path.dirname(os.path.abspath(a.decision)))
    for line in bad:
        print('FAIL       ' + line)
    for line in hard:
        print('HARD FAIL  ' + line)
    print('Part 3: ' + ('PASS' if not hard + bad else 'not passed: %d hard fail%s, %d other problem%s' % (
        len(hard), '' if len(hard) == 1 else 's', len(bad), '' if len(bad) == 1 else 's')))
    sys.exit(1 if hard or bad else 0)

if __name__ == '__main__':
    main()
