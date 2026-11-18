#!/usr/bin/env python3
"""Mission 13: make Northstar's design measurable and recoverable (teaching scenario).

  mission13.py make --seed N --out DIR    build a seeded service catalog in DIR
  mission13.py score DIR [F1,F2,...]      show every service's status with those fixes bought
  mission13.py check DIR ANSWER.json      grade an answer

Rules used by score and check (the same rules the Mission text gives):
  * Ransomware hits at the incident time. Copies of kind same-host and domain-nas are
    destroyed; offline and immutable copies survive. A surviving copy is "protected".
  * Achieved RPO = hours from the newest protected copy to the incident (null if none).
  * Achieved RTO = the service's restore hours plus the largest achieved RTO among the
    services it depends on (teams restore independent services in parallel).
    Null if the service or anything it depends on has no protected copy.
  * A restore test counts if it was run within 180 days before the incident.
  * A critical service is ready when it has a protected copy, a counted restore test,
    achieved RPO <= its RPO target and achieved RTO <= its RTO target.
Standard library only. Nothing here touches a real system."""
import argparse, itertools, json, os, random, sys
from datetime import datetime, timedelta, timezone

INCIDENT = datetime(2026, 11, 16, 14, 0, tzinfo=timezone.utc)
PROTECTED = ('offline', 'immutable')

def iso(dt):
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')

def parse(s):
    return datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

# name, depends on, critical, rto choices, rpo choices
BASE = [
    ('dns',        [],                       True,  (2, 3),     (24,)),
    ('kms',        [],                       True,  (2, 3),     (24,)),
    ('ad-dc',      ['dns'],                  True,  (4, 5),     (24,)),
    ('idp-sync',   ['ad-dc'],                True,  (6, 8),     (12, 24)),
    ('portal-db',  ['kms'],                  True,  (6, 8),     (1, 2)),
    ('portal-app', ['portal-db', 'idp-sync'], True, (8, 10),    (4, 12)),
]
OPTIONAL = [
    ('file-share',     ['ad-dc'],                True,  (8, 12),  (4, 12)),
    ('lims',           ['portal-db', 'ad-dc'],   True,  (8, 10),  (2, 4)),
    ('payroll-export', ['idp-sync'],             False, (24, 48), (24,)),
]

def make(seed, out):
    for attempt in range(200):
        rng = random.Random(seed * 1000 + attempt)
        state = build(rng)
        if len(state['fixes']) > 14:
            continue
        _, _, everything = evaluate(apply(state['services'], state['fixes'], [f['id'] for f in state['fixes']]))
        if any(everything.values()):
            continue                                # not solvable even with every fix
        best = cheapest(state)
        if best is not None and best[0] >= 4:
            cost, ids = best
            state['budget'] = cost + rng.choice((0, 1))
            os.makedirs(out, exist_ok=True)
            for name in ('services', 'fixes'):
                json.dump(state[name], open(os.path.join(out, name + '.json'), 'w'), indent=1)
            json.dump({'incident': iso(INCIDENT), 'budget': state['budget'], 'seed': seed},
                      open(os.path.join(out, 'scenario.json'), 'w'), indent=1)
            with open(os.path.join(out, 'deps.txt'), 'w') as f:
                for s in state['services']:
                    for d in s['depends_on']:
                        f.write('%s %s\n' % (d, s['name']))
            print('wrote %s: %d services, %d fixes, budget %d, incident %s' % (
                out, len(state['services']), len(state['fixes']), state['budget'], iso(INCIDENT)))
            return
    sys.exit('could not build a solvable scenario for this seed; try another')

def build(rng):
    picks = BASE + rng.sample(OPTIONAL, rng.choice((1, 2)))
    services, fixes = [], []
    def fix(service, text, cost, effect):
        fixes.append({'id': 'F%d' % (len(fixes) + 1), 'service': service, 'fix': text,
                      'cost': cost, 'effect': effect})
    for name, deps, critical, rtos, rpos in picks:
        s = {'name': name, 'depends_on': deps, 'critical': critical,
             'rto_target_hours': rng.choice(rtos), 'rpo_target_hours': rng.choice(rpos),
             'restore_hours': rng.choice((0.5, 1, 1.5, 2, 3)), 'copies': []}
        kinds = rng.sample(('same-host', 'domain-nas', 'offline', 'immutable'), rng.choice((1, 2, 2, 3)))
        for k in kinds:
            every = {'same-host': 1, 'domain-nas': 4, 'offline': 24, 'immutable': rng.choice((4, 12))}[k]
            age = rng.randrange(0, every) + (rng.choice((0, 0, 24)) if k == 'offline' else 0)
            s['copies'].append({'kind': k, 'every_hours': every, 'newest': iso(INCIDENT - timedelta(hours=age))})
        r = rng.random()
        s['last_restore_test'] = (None if r < 0.3 else
            (INCIDENT - timedelta(days=rng.randrange(200, 400))).strftime('%Y-%m-%d') if r < 0.55 else
            (INCIDENT - timedelta(days=rng.randrange(20, 150))).strftime('%Y-%m-%d'))
        services.append(s)
    def newest_protected_age(s):
        prot = [parse(c['newest']) for c in s['copies'] if c['kind'] in PROTECTED]
        return (INCIDENT - max(prot)).total_seconds() / 3600 if prot else None
    for s in services:
        n, target = s['name'], s['rpo_target_hours']
        age = newest_protected_age(s)
        if n == 'portal-db':                    # the trap: frequent, but not protected
            fix(n, 'hourly snapshots on the same host', 1,
                {'add_copy': {'kind': 'same-host', 'every_hours': 1, 'newest': iso(INCIDENT - timedelta(minutes=20))}})
        if age is None or age > target:
            if target >= 24:
                fix(n, 'daily copy to the offline vault', 1,
                    {'add_copy': {'kind': 'offline', 'every_hours': 24, 'newest': iso(INCIDENT - timedelta(hours=rng.randrange(6, 20)))}})
            else:
                every = 1 if target <= 2 else 4
                if rng.random() < 0.6:          # a cheaper copy that is too infrequent
                    fix(n, 'daily copy to the offline vault', 1,
                        {'add_copy': {'kind': 'offline', 'every_hours': 24, 'newest': iso(INCIDENT - timedelta(hours=rng.randrange(6, 20)))}})
                fix(n, 'immutable copy every %d h' % every, 3 if every == 1 else 2,
                    {'add_copy': {'kind': 'immutable', 'every_hours': every, 'newest': iso(INCIDENT - timedelta(minutes=rng.randrange(10, every * 60)))}})
        if s['last_restore_test'] is None or parse(s['last_restore_test'] + 'T00:00:00Z') < INCIDENT - timedelta(days=180):
            fix(n, 'full-size restore test', 1, {'restore_test': (INCIDENT - timedelta(days=7)).strftime('%Y-%m-%d')})
        if s['restore_hours'] >= 2:
            fix(n, 'warm standby (restore in 0.5 h)', 3, {'restore_hours': 0.5})
    return {'services': services, 'fixes': fixes}

def apply(services, fixes, chosen):
    svc = {s['name']: json.loads(json.dumps(s)) for s in services}
    for f in fixes:
        if f['id'] in chosen:
            e, s = f['effect'], svc[f['service']]
            if 'add_copy' in e: s['copies'].append(e['add_copy'])
            if 'restore_test' in e: s['last_restore_test'] = e['restore_test']
            if 'restore_hours' in e: s['restore_hours'] = e['restore_hours']
    return svc

def evaluate(svc):
    rpo, rto, tested = {}, {}, {}
    for n, s in svc.items():
        prot = [parse(c['newest']) for c in s['copies'] if c['kind'] in PROTECTED]
        rpo[n] = round((INCIDENT - max(prot)).total_seconds() / 3600, 2) if prot else None
        t = s['last_restore_test']
        tested[n] = t is not None and parse(t + 'T00:00:00Z') >= INCIDENT - timedelta(days=180)
    def r(n):
        if n not in rto:
            deps = [r(d) for d in svc[n]['depends_on']]
            rto[n] = None if rpo[n] is None or None in deps else round(svc[n]['restore_hours'] + max(deps, default=0), 2)
        return rto[n]
    for n in svc: r(n)
    problems = {}
    for n, s in svc.items():
        p = []
        if not s['critical']: problems[n] = p; continue
        if rpo[n] is None: p.append('no protected copy')
        elif rpo[n] > s['rpo_target_hours']: p.append('RPO %.2f h > target %d h' % (rpo[n], s['rpo_target_hours']))
        if not tested[n]: p.append('no restore test in the last 180 days')
        if rto[n] is None: p.append('cannot be restored (it or a dependency has no protected copy)')
        elif rto[n] > s['rto_target_hours']: p.append('RTO %.2f h > target %d h' % (rto[n], s['rto_target_hours']))
        problems[n] = p
    return rpo, rto, problems

def cost_of(fixes, chosen):
    return sum(f['cost'] for f in fixes if f['id'] in chosen)

def cheapest(state):
    ids = [f['id'] for f in state['fixes']]
    best = None
    for k in range(len(ids) + 1):
        for combo in itertools.combinations(ids, k):
            c = cost_of(state['fixes'], combo)
            if best and c >= best[0]: continue
            _, _, probs = evaluate(apply(state['services'], state['fixes'], combo))
            if not any(probs.values()):
                best = (c, combo)
    return best

def load(d):
    try:
        return tuple(json.load(open(os.path.join(d, n + '.json'))) for n in ('services', 'fixes', 'scenario'))
    except (OSError, ValueError):
        sys.exit('cannot read the catalog in %s: run make first, from ~/mission-13' % d)

def score(d, chosen):
    services, fixes, sc = load(d)
    unknown = [c for c in chosen if c not in {f['id'] for f in fixes}]
    if unknown: sys.exit('unknown fix: %s' % ', '.join(unknown))
    rpo, rto, probs = evaluate(apply(services, fixes, chosen))
    print('chosen: %s  (cost %d of budget %d)' % (', '.join(chosen) or 'none', cost_of(fixes, chosen), sc['budget']))
    for s in services:
        n = s['name']
        status = 'not critical' if not s['critical'] else ('READY' if not probs[n] else 'NOT READY: ' + '; '.join(probs[n]))
        show = lambda v: '-' if v is None else v
        print('%-15s RPO %-6s RTO %-6s %s' % (n, show(rpo[n]), show(rto[n]), status))

def read_answer(path):
    try:
        ans = json.load(open(path))
    except OSError:
        sys.exit('cannot open %s: save it in ~/mission-13 first' % path)
    except ValueError as e:
        sys.exit('%s is not valid JSON (%s)' % (path, e))
    if not isinstance(ans, dict):
        sys.exit('answer.json must be one JSON object: {"order": [...], "rpo_hours": {...}, ...}')
    bad = []
    for key in ('order', 'unprotected', 'fixes'):
        v = ans.get(key)
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            bad.append('%s is missing or is not a list of names in double quotes' % key)
        elif len(set(v)) != len(v):
            bad.append('%s lists the same name more than once' % key)
    for key in ('rpo_hours', 'rto_hours'):
        v = ans.get(key)
        if not isinstance(v, dict):
            bad.append('%s is missing or is not an object like {"dns": 2}' % key)
            continue
        for n, x in v.items():
            if x is not None and (isinstance(x, bool) or not isinstance(x, (int, float))):
                bad.append('%s for %s must be a number or null, not %s' % (key, n, json.dumps(x)))
    if bad:
        for b in bad: print('FAIL answer.json:', b)
        sys.exit('answer.json has the wrong shape; fix it and run check again')
    return ans

def check(d, answer_path):
    services, fixes, sc = load(d)
    ans = read_answer(answer_path)
    rpo, rto, _ = evaluate(apply(services, fixes, ()))
    deps = {s['name']: s['depends_on'] for s in services}
    fails = []
    order = ans.get('order', [])
    if sorted(order) != sorted(deps):
        fails.append('order must list every service exactly once')
    else:
        pos = {n: i for i, n in enumerate(order)}
        for n, ds in deps.items():
            for dep in ds:
                if pos[dep] > pos[n]: fails.append('order: %s comes before %s, which it depends on' % (n, dep))
    for key, truth in (('rpo_hours', rpo), ('rto_hours', rto)):
        got = ans.get(key, {})
        for n, v in truth.items():
            g = got.get(n, 'missing')
            if not ((v is None and g is None) or (isinstance(g, (int, float)) and v is not None and abs(g - v) < 0.01)):
                fails.append('%s for %s: expected a different value (got %s)' % (key, n, g))
    unprot = sorted(n for n, v in rpo.items() if v is None)
    if sorted(ans.get('unprotected', [])) != unprot:
        fails.append('unprotected: missing %s, extra %s' % (sorted(set(unprot) - set(ans.get('unprotected', []))),
                                                          sorted(set(ans.get('unprotected', [])) - set(unprot))))
    chosen = ans.get('fixes', [])
    known = {f['id'] for f in fixes}
    if any(c not in known for c in chosen):
        fails.append('fixes: unknown id in %s' % chosen)
    else:
        c = cost_of(fixes, chosen)
        if c > sc['budget']: fails.append('fixes cost %d, over the budget of %d' % (c, sc['budget']))
        _, _, probs = evaluate(apply(services, fixes, chosen))
        for n, p in probs.items():
            for x in p: fails.append('after your fixes, %s: %s' % (n, x))
    for f in fails: print('FAIL', f)
    print('PASS: every critical service is recoverable within its targets' if not fails else 'problems found: %d' % len(fails))
    sys.exit(1 if fails else 0)

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make'); m.add_argument('--seed', type=int, required=True); m.add_argument('--out', required=True)
    s = sub.add_parser('score'); s.add_argument('dir'); s.add_argument('fixes', nargs='?', default='')
    c = sub.add_parser('check'); c.add_argument('dir'); c.add_argument('answer')
    a = ap.parse_args()
    if a.cmd == 'make': make(a.seed, a.out)
    elif a.cmd == 'score': score(a.dir, [x for x in a.fixes.split(',') if x])
    else: check(a.dir, a.answer)
