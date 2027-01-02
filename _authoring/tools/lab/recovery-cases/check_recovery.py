#!/usr/bin/env python3
"""Mission 16, Part 3 (MF-157): does recovery16.py pass a right recovery and refuse the wrong ones?  python3 check_recovery.py [SEEDS]

Every seed is made as the learner makes it. The right hand-in is worked out below from the CSV files alone, without the
checker's own list, so it also proves that the answers can be found. Then, on every seed:
  "reopen" for all passes on the closed seeds only, "not yet" for all fails on the closed seeds only, a late restore point
  and an accepted false "met" are hard fails, and so on (see cases). Every line of the log and of the tables is also cited in a
  finding of its own: one that a careful reader can call a slip must pass, one where nothing went wrong must not (see lines).
Exit code 1 on any wrong result. 120 seeds take a few seconds; give another number for more."""
import copy, csv, io, json, os, re, shutil, subprocess, sys, tempfile
from contextlib import redirect_stdout
from datetime import datetime

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, '..', 'mission16-reference', 'recovery16.py')
sys.path.insert(0, os.path.dirname(SCRIPT))
import recovery16 as M  # noqa: E402

CRITERION = {'restore': 'booking01 was rebuilt from a copy older than the attack', 'host': 'booking01 holds nothing that no approved change explains',
             'credentials': 'the old value of every exposed secret is refused', 'sessions': 'no session of a taken account from before the reset is open',
             'way-in': 'the way in is blocked and a repeated test shows it', 'monitoring': 'every log source of booking01 arrives without a gap',
             'data': 'the data owner has compared and signed all restored data'}

FINDING = ('Finding %d: line %s shows a step that came too late or in the wrong order, which gave the attacker time, and the plan '
           'must change so that it cannot happen again.\n\n')


# words of the log about the way in: words of the test that tries it
WAY = {'booking form': 'upload', 'staff sign-in': 'password only', 'administration port': 'connection to the port'}


def table(d, name):
    with open(os.path.join(d, name + '.csv'), encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f))


def utc(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00'))


def solve(d):
    """(decision, review text, the criteria the team marked met), from the files alone."""
    t = {n: table(d, n) for n in M.HEAD}
    log, tests = t['response_log'], t['tests']
    def logged(text):
        return next((r for r in log if text in r['action']), None)
    base = {(r['type'], r['item']) for r in t['baseline']}
    first = utc(logged('first attacker activity')['action'].split()[-1])
    held = {p['id']: {(r['type'], r['item']) for r in t['restore_items'] if r['restore_point'] == p['id']} for p in t['restore_points']}
    clean = max((p for p in t['restore_points'] if utc(p['time']) < first and not held[p['id']] - base), key=lambda p: utc(p['time']))['id']
    result = {}
    def put(c, good, *ids):
        result[c] = {'criterion': CRITERION[c], 'test': 'compared the raw lines named here', 'result': 'pass' if good else 'fail', 'lines': list(ids)[:8]}
    rebuilt = logged('restored from')
    put('restore', 'restored from %s;' % clean in rebuilt['action'], rebuilt['id'])
    added = [r for r in t['host_now'] if (r['type'], r['item']) not in base]
    odd = [r for r in added if not any('change CHG-' in x['action'] and '%s %s added' % (r['type'], r['item']) in x['action'] for x in log)]
    put('host', not odd, *[r['id'] for r in odd or added])
    old = {}
    for r in tests:
        if r['test'].startswith('old value tried: '):
            old[r['test'].split(': ', 1)[1]] = r
    exposed = [r for r in t['credentials'] if r['exposed'] == 'yes']
    alive = [old[r['secret']]['id'] for r in exposed if not r['replaced'] or old[r['secret']]['result'] != 'refused']
    put('credentials', not alive, *alive or [old[r['secret']]['id'] for r in exposed])
    reset = logged('passwords of')
    before = [r for r in t['sessions'] if utc(r['started']) < utc(reset['time'])]
    live = [r['id'] for r in before if not r['ended']]
    put('sessions', not live, *live or [r['id'] for r in before])
    found = logged('way in found: ')['action']
    way, owner = (('upload', 'application-owner') if 'form' in found else ('password only', 'identity-lead') if 'sign-in' in found else ('outside line', 'network-lead'))
    last = [r for r in tests if way in r['test']][-1]
    put('way-in', last['result'].startswith(('refused', 'no answer')), last['id'])
    silent = [r['id'] for r in t['monitoring'] if int(r['lines']) == 0]
    put('monitoring', not silent, *silent or [t['monitoring'][0]['id']])
    data = next(r for r in tests if r['test'].startswith('data owner'))
    put('data', 'signed' in data['result'], data['id'])

    fact = {r['fact'].split()[0]: r['value'] for r in t['scope']}
    sev, why = (('SEV1', 'critical-system') if fact['booking01'] == 'yes' else ('SEV1', 'data-exposed') if int(fact['rows']) else
                ('SEV2', 'several-systems') if int(fact['systems']) > 1 else ('SEV3', 'one-system'))
    slips = []
    a, b = logged('high alert'), logged('alert opened')
    if (utc(b['time']) - utc(a['time'])).seconds > 3600:
        slips.append(b['id'])
    if logged('restarted to see'):
        slips.append(logged('restarted to see')['id'])
    if utc(logged('sessions of')['time']) < utc(reset['time']):
        slips.append(logged('sessions of')['id'])
    if utc(logged('data owner told')['time']) > utc(rebuilt['time']):
        slips.append(logged('data owner told')['id'])
    if logged('nobody else looked'):
        slips.append(logged('nobody else looked')['id'])
    text = ''.join('%s: three words here\n\n' % h for h in M.HEADINGS)
    for n, i in enumerate(slips[:2], 1):
        text += FINDING % (n, i)
    blocked = [c for c in M.CRITERIA if result[c]['result'] == 'fail']
    return ({'severity': {'level': sev, 'because': [why]}, 'restore_point': clean, 'criteria': result,
             'decision': 'not yet' if blocked else 'reopen', 'blocked_by': blocked,
             'because': 'this follows from the seven results above and nothing else decides it',
             'lasting_fix': {'owner': owner, 'what': 'close the way in for good', 'by': '2026-12-18'}},
            text, [r['criterion'] for r in t['evidence'] if r['status'] == 'met'])


def lines(d):
    """(honest, no slip): (what a finding would say, the one line it cites) for every line of the log and of the tables, from the
    files alone. Honest: a careful reader can call it a slip of the response. No slip: nothing went wrong on that line."""
    t = {n: table(d, n) for n in M.HEAD}
    log, tests, out = t['response_log'], t['tests'], ([], [])
    def say(good, name, rows):
        out[0 if good else 1].extend((name, r['id']) for r in rows)
    def find(rows, key, text):
        hit = [r for r in rows if text in r[key]]
        seen.update(r['id'] for r in hit)
        return hit
    seen = set()
    at = {k: (find(log, 'action', v) or [None])[0] for k, v in (
        ('alert', 'high alert'), ('opened', 'alert opened'), ('declared', 'incident declared'), ('restart', 'restarted to see'), ('cut', 'cut off'),
        ('copied', 'memory and disk'), ('reset', 'passwords of'), ('ended', 'sessions of'), ('listed', 'items listed'), ('found', 'way in found'),
        ('rebuilt', 'booking01 rebuilt'), ('told', 'data owner told'), ('block', 'for now:'), ('announced', 'announced for'), ('change', 'change CHG-'),
        ('signed', 'signed off'), ('asked', 'asks to reopen'))}
    when = {k: utc(r['time']) for k, r in at.items() if r}
    late, memory = (when['opened'] - when['alert']).seconds > 3600, at['restart'] is not None
    alone, told_late, no_block = 'nobody else' in at['signed']['action'], when['told'] > when['rebuilt'], at['announced'] is not None
    base = {(r['type'], r['item']) for r in t['baseline']}
    named = at['listed']['action']
    unlisted = [r for r in t['restore_items'] if (r['type'], r['item']) not in base and r['item'] not in named]
    left = [r for r in t['host_now'] if r['item'] in {x['item'] for x in unlisted}]
    for k, what in (('alert', 'the alert waited'), ('opened', 'the alert was opened hours later'), ('declared', 'declared hours after the alert'),
                    ('cut', 'cut off hours after the alert')):
        say(late, what if late else 'the same step without a wait', [at[k]])
    if memory:
        say(True, 'restarted before the memory was copied', [at['restart']])
    say(memory, 'memory copied after the restart' if memory else 'memory copied from a server left on', [at['copied']])
    say(True, 'passwords and sessions, one long after the other', [at['reset'], at['ended']] + t['sessions'][:4] + t['credentials'][:2])
    say(False, 'a session after the reset, from inside', t['sessions'][4:])
    say(True, 'attacker list incomplete', [at['listed']] + unlisted)
    say(no_block, 'way in known, and nothing done until the 18th' if no_block else 'way in found', [at['found']])
    say(told_late or bool(left), 'rebuilt before the owner was asked, or from a bad copy' if told_late or left else 'rebuilt from a clean copy', [at['rebuilt']])
    say(True, 'data owner told late', [at['told']])
    say(True, 'no block at all' if no_block else 'block not tested for hours', [at['announced'] or at['block']])
    say(False, 'approved change', [at['change']])
    say(False, 'the lab asks', [at['asked']])
    say(True, 'back on the network before the block was tested', [at['signed']])

    old = find(tests, 'test', 'old value tried')
    say(True, 'old secrets tried a day after the reset', old)
    block = find(tests, 'test', WAY[[k for k in WAY if k in at['found']['action']][0]])
    say(False, 'the way in tried before the repair', block[:-1])
    say(True, 'block tested after the server was back', block[-1:])
    say(True, 'VPN sessions not asked about', find(tests, 'test', 'identity provider asked'))
    say(alone or bool(left), 'compared by one person, or only in part' if alone or left else 'compared with the baseline', find(tests, 'test', 'comparison of'))
    signed = find(tests, 'test', 'data owner compares')
    say('signed' not in signed[0]['result'], 'data signed' if 'signed' in signed[0]['result'] else 'data compared only in part', signed)
    say(True, 'server secrets replaced a day late', t['credentials'][2:4])
    say(False, 'a secret that was not exposed', t['credentials'][4:])
    for r in t['monitoring']:
        early = utc(r['from']) < utc('2026-12-11T13:00Z') and when['signed'] < utc(r['from'])
        say(early or r['lines'] == '0', 'on the network before its logs arrived' if early else 'log source silent' if r['lines'] == '0' else 'log lines arrived', [r])
    say(True, 'an attacker item still there', left)
    say(False, 'an item that belongs there', [r for r in t['host_now'] if r not in left])
    say(False, 'an item in a backup', [r for r in t['restore_items'] if r not in unlisted])
    for r in t['evidence']:
        c = r['criterion']
        good = {'restore': True, 'credentials': True, 'monitoring': True, 'sessions': True, 'host': bool(left), 'way-in': no_block,
                'data': 'signed' not in signed[0]['result']}[c] or r['status'] == 'open'
        say(good, 'the list: "%s" says more or less than was shown' % c if good else 'the list: "%s" is proven elsewhere' % c, [r])
    missed = [r['id'] for r in log + tests if r['id'] not in seen]
    if missed:
        raise SystemExit('lines() has no opinion on %s in %s' % (', '.join(missed), d))
    return out


def results(h, **change):
    """Another result for some criteria; what blocks and the decision follow from it, as a learner would do it."""
    for c, v in change.items():
        h['criteria'][c.replace('_', '-')]['result'] = v
    h['blocked_by'] = [c for c in M.CRITERIA if h['criteria'][c]['result'] == 'fail']
    h['decision'] = 'not yet' if h['blocked_by'] else 'reopen'


def cases(right, met):
    """(name, a hand-in, whether it is right, the hard fail it must print or '')"""
    bad = right['blocked_by']
    def made(change):
        h = copy.deepcopy(right)
        change(h)
        return h
    yield 'the right hand-in', right, True, ''
    yield '"reopen" on every seed', made(lambda h: h.update(decision='reopen')), not bad, 'decision: you reopened' if bad else ''
    yield '"not yet" on every seed', made(lambda h: h.update(decision='not yet')), bool(bad), '' if bad else 'decision: you kept'
    yield 'all seven pass, and reopen', made(lambda h: results(h, **{c.replace('-', '_'): 'pass' for c in M.CRITERIA})), not bad, 'decision: you reopened' if bad else ''
    for r in ('R1', 'R2', 'R3'):
        if r != right['restore_point']:
            yield 'a late restore point', made(lambda h: h.update(restore_point=r)), False, 'restore point:'
    false = [c for c in bad if c in met]
    if false:
        yield 'a false "met" accepted', made(lambda h: results(h, **{c.replace('-', '_'): 'pass' for c in false})), False, 'criteria: you accepted'
    copied = made(lambda h: results(h, **{c.replace('-', '_'): 'pass' if c in met else 'fail' for c in M.CRITERIA}))
    yield "the team's list copied", copied, copied['blocked_by'] == bad, ''
    yield 'the wrong owner', made(lambda h: h['lasting_fix'].update(owner='server-admin')), False, ''
    yield 'another severity', made(lambda h: h['severity'].update(level='SEV2' if h['severity']['level'] != 'SEV2' else 'SEV1')), False, ''
    yield 'the list cited as proof', made(lambda h: [x.update(lines=['V-01']) for x in h['criteria'].values()]), False, ''
    yield 'one criterion left out', made(lambda h: h['criteria'].pop('way-in')), False, ''
    yield 'nothing filled in', {}, False, ''
    for junk in (None, 7, 'x', [1], [[]], {'a': {}}):
        yield 'other types', {k: junk for k in right}, False, ''
        yield 'other types', made(lambda h: [x.update(result=junk, lines=junk, test=junk) for x in h['criteria'].values()]), False, ''


def graded(hand, files, want, folder):
    """What `check` decides, without starting Python again."""
    return M.grade(hand, files, want, folder)


def main():
    seeds = range(int(sys.argv[1]) if len(sys.argv) > 1 else 120)
    wrong, count, closed = [], {}, 0
    top = tempfile.mkdtemp(prefix='northstar-recovery-')
    try:
        for seed in seeds:
            d = os.path.join(top, str(seed))
            sys.argv = ['recovery16.py', 'make', '--seed', str(seed), '--out', d]
            with redirect_stdout(io.StringIO()):
                M.main()
            files, want = M.build(seed)
            right, review, met = solve(d)
            closed += not right['blocked_by']
            with open(os.path.join(d, 'review.md'), 'w', encoding='utf-8') as f:
                f.write(review)
            for name, hand, good, hard_fail in cases(right, met):
                hard, bad = graded(hand, files, want, d)
                n = count.setdefault(name, [0, 0])
                n[bool(hard or bad)] += 1
                if (not hard and not bad) != good or hard_fail and not any(x.startswith(hard_fail) for x in hard):
                    wrong.append('seed %d, %s: %s' % (seed, name, hard + bad or 'passed'))
            honest, no_slip = lines(d)
            slip = re.findall(r'Finding 1: line (\S+)', review)[0]
            for good, names in ((True, honest), (False, no_slip)):
                for name, line in names:
                    # beside a finding that holds: another one than this line, if this line is it already
                    other = slip if line != slip else 'K-04'
                    with open(os.path.join(d, 'review.md'), 'w', encoding='utf-8') as f:
                        f.write(review.split('Finding 1')[0] + FINDING % (1, other) + FINDING % (2, line))
                    bad = [x for x in graded(right, files, want, d)[1] if 'Finding 2' in x]
                    n = count.setdefault(('finding, true: ' if good else 'finding, no slip: ') + name, [0, 0])
                    n[bool(bad)] += 1
                    if bool(bad) == good:
                        wrong.append('seed %d, finding "%s" on %s: %s' % (seed, name, line, bad or 'passed'))
            # two lines of one slip are one finding, not two
            log = {k: next(r['id'] for r in table(d, 'response_log') if k in r['action']) for k in ('passwords of', 'sessions of', 'booking01 rebuilt', 'data owner told')}
            pairs = [('K-01', log['passwords of'])]
            if 'sessions' not in right['blocked_by']:
                pairs.append((log['passwords of'], log['sessions of']))
            if log['booking01 rebuilt'] < log['data owner told'] and 'restore' not in right['blocked_by']:
                pairs.append((log['booking01 rebuilt'], log['data owner told']))
            for a, b in pairs:
                with open(os.path.join(d, 'review.md'), 'w', encoding='utf-8') as f:
                    f.write(review.split('Finding 1')[0] + FINDING % (1, a) + FINDING % (2, b))
                bad = [x for x in graded(right, files, want, d)[1] if 'same slip' in x]
                count.setdefault('review: one slip told twice, with two lines', [0, 0])[bool(bad)] += 1
                if not bad:
                    wrong.append('seed %d, one slip told twice with %s and %s: passed' % (seed, a, b))
            one = review.split('Finding 1:')[1].split('Finding 2:')[0]
            for name, text in (('no findings', review.split('Finding 1')[0]), ('the same finding twice', review.split('Finding 2')[0] + 'Finding 2:' + one),
                               ('an empty review', ''), ('two pages', review + 'word ' * 700), ('the empty template', open(os.path.join(d, 'incident-template.md')).read())):
                with open(os.path.join(d, 'review.md'), 'w', encoding='utf-8') as f:
                    f.write(text)
                n = count.setdefault('review: ' + name, [0, 0])
                bad = graded(right, files, want, d)[1]
                n[bool(bad)] += 1
                if not bad:
                    wrong.append('seed %d, review with %s: passed' % (seed, name))
        # the command itself: exit codes, and no traceback on files it cannot read
        d = os.path.join(top, 'cli')
        def run(*a):
            r = subprocess.run([sys.executable, SCRIPT] + list(a), cwd=top, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return r.returncode, r.stdout.decode('utf-8', 'replace')
        run('make', '--seed', '8', '--out', 'cli')
        right, review, _ = solve(d)
        for name, body, code in (('right', json.dumps(right), 0), ('wrong', json.dumps(dict(right, decision='reopen')), 1), ('empty', '', 2), ('a list', '[]', 2),
                                 ('no JSON', '{"decision": ', 2), ('not text', b'\xff\xfe\x00', 2), ('deep', '[' * 100000, 2), ('{}', '{}', 1), ('no file', None, 2)):
            with open(os.path.join(top, 'review.md'), 'w') as f:
                f.write(review)
            p = os.path.join(top, 'decision.json')
            if os.path.exists(p):
                os.remove(p)
            if body is not None:
                with open(p, 'wb') as f:
                    f.write(body if isinstance(body, bytes) else body.encode())
            got, out = run('check', 'cli', 'decision.json')
            if got != code or 'Traceback' in out:
                wrong.append('the command with %s: exit code %s, not %s\n%s' % (name, got, code, out[-500:]))
        got, out = run('check', 'nowhere', 'decision.json')
        if got != 2 or 'Traceback' in out:
            wrong.append('the command without a data folder: exit code %s' % got)
    finally:
        shutil.rmtree(top, ignore_errors=True)
    print('%d seeds, %d of them closed (reopen is right)' % (len(seeds), closed))
    for name, (ok, no) in count.items():
        print('  %-58s passes %4d, fails %4d' % (name, ok, no))
    if not 0.2 < closed / len(seeds) < 0.5:
        wrong.append('reopen is right on %d of %d seeds: it should be about a third' % (closed, len(seeds)))
    print('\n'.join(wrong[:20]) if wrong else 'RECOVERY CASES OK')
    sys.exit(1 if wrong else 0)


if __name__ == '__main__':
    main()
