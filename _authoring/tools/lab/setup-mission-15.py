#!/usr/bin/env python3
"""Mission 15: investigate a burst of failures followed by success, then write the detection.

  mission15.py make --seed N --out DIR          build a week of sign-in and audit events in DIR
  mission15.py test DIR RULE.json               run a detection rule on DIR's week and score it
  mission15.py check DIR ANSWER.json RULE.json  grade the investigation and the rule

DIR/signins.csv holds a week of sign-ins (time, user, src_ip, result) for Northstar's
identity provider; DIR/audit.csv holds account changes. A rule is a small JSON object:
  {"group_by": "user" | "source" | "user+source", "window_minutes": 10, "min_failures": 5,
   "require_success": true, "exclude_sources": ["10.20.40."], "exclude_users": ["svc-x"]}
It alerts when, at a trigger event (a success if require_success, otherwise a failure),
at least min_failures failures with the same group key happened in the window before it.
check runs the rule on a second, unseen week built from the same seed. test prints only totals
until check has accepted the investigation (check then writes DIR/accepted.txt); after that,
test also labels each alert as on the attack or a false positive.
Standard library only. Nothing here touches a real system."""
import argparse, csv, hashlib, json, os, random, sys
from datetime import datetime, timedelta, timezone

STAFF = {'jlee': 7, 'pwalsh': 12, 'dana': 3, 'jdoe': 15, 'mpatel': 21, 'tgray': 9, 'rkhan': 18, 'lnovak': 24}
VPN = '10.20.99.1'
SERVICE, SERVICE_IP = 'svc-backup', '10.20.40.20'

def iso(t):
    return t.strftime('%Y-%m-%dT%H:%M:%SZ')

def parse(s):
    return datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

def week(rng, start, attacks):
    signins, audit, truth = [], [], []
    def add(t, user, ip, result):
        signins.append((t, user, ip, result))
    users = sorted(STAFF)
    for day in range(7):
        d = start + timedelta(days=day)
        if day < 5:
            for user in users:
                for _ in range(rng.randint(2, 4)):
                    t = d + timedelta(hours=7.5 + rng.random() * 10.5)
                    ip = VPN if rng.random() < 0.3 else '10.20.30.%d' % STAFF[user]
                    if rng.random() < 0.15:
                        for k in range(rng.randint(1, 2)):
                            add(t - timedelta(seconds=20 * (k + 1)), user, ip, 'failure')
                    add(t, user, ip, 'success')
        for half in range(48):
            add(d + timedelta(minutes=30 * half, seconds=rng.randint(0, 59)), SERVICE, SERVICE_IP, 'failure')
    # decoy: one user mistypes several times, then gets in from their own workstation
    u = rng.choice(users)
    t = start + timedelta(days=rng.randint(0, 4), hours=rng.randint(8, 16), minutes=rng.randint(0, 59))
    n = rng.randint(3, 4)
    for k in range(n):
        add(t + timedelta(seconds=40 * k), u, '10.20.30.%d' % STAFF[u], 'failure')
    add(t + timedelta(seconds=40 * n + 15), u, '10.20.30.%d' % STAFF[u], 'success')
    # decoy: a password spray from outside, no success
    sp = '198.51.100.%d' % rng.randint(10, 99)
    t = start + timedelta(days=rng.randint(0, 6), hours=rng.randint(0, 23), minutes=rng.randint(0, 59))
    for k, user in enumerate(users + ['admin', 'test']):
        add(t + timedelta(seconds=30 * k), user, sp, 'failure')
    # decoy: Monday-morning VPN rush, several users mistype once through the shared VPN address
    t = start + timedelta(hours=8, minutes=rng.randint(0, 20))
    for k, user in enumerate(rng.sample(users, 6)):
        add(t + timedelta(seconds=60 * k), user, VPN, 'failure')
        add(t + timedelta(seconds=60 * k + 25), user, VPN, 'success')
    # decoy: a legitimate new MFA device, registered from the user's own workstation
    u = rng.choice(users)
    t = start + timedelta(days=rng.randint(0, 4), hours=rng.randint(9, 15))
    audit.append((t, u, 'mfa_device_registered', 'iPhone (new)', '10.20.30.%d' % STAFF[u]))
    # the attacks
    victims = rng.sample(users, attacks)
    for victim in victims:
        ip = '203.0.113.%d' % rng.randint(10, 250)
        t = start + timedelta(days=rng.randint(0, 6), hours=rng.randint(0, 23), minutes=rng.randint(0, 59))
        first = t
        for _ in range(rng.randint(10, 18)):
            add(t, victim, ip, 'failure')
            t += timedelta(seconds=rng.randint(25, 50))
        success = t + timedelta(seconds=rng.randint(30, 90))
        add(success, victim, ip, 'success')
        reg = success + timedelta(minutes=rng.randint(2, 6), seconds=rng.randint(0, 59))
        audit.append((reg, victim, 'mfa_device_registered', 'Android (unknown)', ip))
        truth.append({'user': victim, 'source_ip': ip, 'first_failure': iso(first),
                      'success_time': iso(success),
                      'failures': sum(1 for s in signins if s[1] == victim and s[2] == ip and s[3] == 'failure'),
                      'follow_on': 'mfa_device_registered', 'follow_on_time': iso(reg)})
    signins.sort()
    audit.sort()
    return signins, audit, truth

def build(seed):
    rng = random.Random(seed)
    visible = week(rng, datetime(2026, 11, 2, tzinfo=timezone.utc), 1)
    hidden = week(rng, datetime(2026, 11, 9, tzinfo=timezone.utc), 2)
    return visible, hidden

def write(out, signins, audit):
    with open(os.path.join(out, 'signins.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['time', 'user', 'src_ip', 'result'])
        w.writerows([iso(t), u, ip, r] for t, u, ip, r in signins)
    with open(os.path.join(out, 'audit.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['time', 'user', 'action', 'detail', 'src_ip'])
        w.writerows([iso(t), u, a, d, ip] for t, u, a, d, ip in audit)

def run_rule(rule, signins):
    keyf = {'user': lambda e: (e[1],), 'source': lambda e: (e[2],),
            'user+source': lambda e: (e[1], e[2])}[rule['group_by']]
    window = timedelta(minutes=rule['window_minutes'])
    def excluded(e):
        return (any(e[2].startswith(p) for p in rule.get('exclude_sources', []))
                or e[1] in rule.get('exclude_users', []))
    fails = {}
    for e in signins:
        if e[3] == 'failure' and not excluded(e):
            fails.setdefault(keyf(e), []).append(e[0])
    want = 'success' if rule.get('require_success', True) else 'failure'
    alerts, last = [], {}
    for e in signins:
        if e[3] != want or excluded(e):
            continue
        k = keyf(e)
        n = sum(1 for t in fails.get(k, []) if e[0] - window <= t < e[0] or (want == 'failure' and t == e[0]))
        if n >= rule['min_failures'] and not (k in last and e[0] - last[k] <= window):
            alerts.append((e[0], k, n))
            last[k] = e[0]
    return alerts

def score(rule, signins, truth, show=False):
    alerts = run_rule(rule, signins)
    def hits(a, t):
        lo, hi = parse(t['first_failure']), parse(t['success_time']) + timedelta(hours=1)
        k = a[1]
        if rule['group_by'] == 'user':
            same = k == (t['user'],)
        elif rule['group_by'] == 'source':
            same = k == (t['source_ip'],)
        else:
            same = k == (t['user'], t['source_ip'])
        return same and lo <= a[0] <= hi
    tp_alerts = [a for a in alerts if any(hits(a, t) for t in truth)]
    caught = [t for t in truth if any(hits(a, t) for a in alerts)]
    precision = len(tp_alerts) / len(alerts) if alerts else 0.0
    recall = len(caught) / len(truth)
    if show:
        for a in alerts:
            print('  alert %s  %-28s %3d failures  %s' % (iso(a[0]), '/'.join(a[1]), a[2],
                  'attack' if a in tp_alerts else 'false positive'))
    return len(alerts), len(tp_alerts), len(caught), len(truth), precision, recall

def accept_key(seed, truth):
    return hashlib.sha256(('%d %s' % (seed, json.dumps(truth[0], sort_keys=True))).encode()).hexdigest()

def accepted(state, key):
    try:
        return open(os.path.join(state, 'accepted.txt')).read().strip() == key
    except OSError:
        return False

def load_json(path, what):
    try:
        with open(path) as f:
            data = json.load(f)
    except OSError as e:
        sys.exit('cannot read %s file %s: %s' % (what, path, e.strerror))
    except ValueError as e:
        sys.exit('%s file %s is not valid JSON: %s' % (what, path, e))
    if not isinstance(data, dict):
        sys.exit('%s file %s must hold one JSON object, in curly braces' % (what, path))
    return data

def load_rule(path):
    rule = load_json(path, 'rule')
    for k in ('group_by', 'window_minutes', 'min_failures'):
        if k not in rule:
            sys.exit('rule is missing %s' % k)
    if rule['group_by'] not in ('user', 'source', 'user+source'):
        sys.exit('rule: group_by must be "user", "source" or "user+source"')
    for k in ('window_minutes', 'min_failures'):
        v = rule[k]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 10080:
            sys.exit('rule: %s must be a number from 0 to 10080, without quotes' % k)
    if not isinstance(rule.get('require_success', True), bool):
        sys.exit('rule: require_success must be true or false, without quotes')
    for k in ('exclude_sources', 'exclude_users'):
        v = rule.get(k, [])
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            sys.exit('rule: %s must be a list of strings in square brackets' % k)
    return rule

def main():
    p = argparse.ArgumentParser(description='Mission 15')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    t = sub.add_parser('test')
    t.add_argument('state')
    t.add_argument('rule')
    c = sub.add_parser('check')
    c.add_argument('state')
    c.add_argument('answer')
    c.add_argument('rule')
    a = p.parse_args()
    if a.cmd == 'make':
        (signins, audit, _), _ = build(a.seed)
        try:
            os.makedirs(a.out, exist_ok=True)
        except OSError as e:
            sys.exit('cannot create folder %s: %s' % (a.out, e.strerror))
        write(a.out, signins, audit)
        json.dump({'seed': a.seed, 'week_start': '2026-11-02'}, open(os.path.join(a.out, 'scenario.json'), 'w'))
        print('wrote %s: %d sign-ins, %d audit events, week of 2026-11-02' % (a.out, len(signins), len(audit)))
        return
    scen = os.path.join(a.state, 'scenario.json')
    if not os.path.isfile(scen):
        sys.exit('%s not found: run "python3 mission15.py make --seed N --out %s" first' % (scen, a.state))
    seed = load_json(scen, 'scenario').get('seed')
    if isinstance(seed, bool) or not isinstance(seed, int):
        sys.exit('%s has no whole-number seed: run make again' % scen)
    (signins, _, truth), (h_signins, _, h_truth) = build(seed)
    rule = load_rule(a.rule)
    if a.cmd == 'test':
        labels = accepted(a.state, accept_key(seed, truth))
        if not labels:
            print('totals only: alert labels appear after check accepts your answer.json')
        n, tp, caught, total, pr, rc = score(rule, signins, truth, show=labels)
        print('%d alerts, %d on the attack; caught %d of %d attacks; precision %.2f, recall %.2f' % (
            n, tp, caught, total, pr, rc))
        return
    ans, problems = load_json(a.answer, 'answer'), []
    for k, v in truth[0].items():
        if ans.get(k) != v:
            problems.append('%s: %r is not right' % (k, ans.get(k)))
    if not problems:
        with open(os.path.join(a.state, 'accepted.txt'), 'w') as f:
            f.write(accept_key(seed, truth) + '\n')
    n, tp, caught, total, pr, rc = score(rule, h_signins, h_truth)
    print('rule on the unseen week: %d alerts, caught %d of %d attacks, precision %.2f, recall %.2f' % (
        n, caught, total, pr, rc))
    if rc < 1.0:
        problems.append('rule: recall %.2f on the unseen week; it must catch every attack' % rc)
    if pr < 0.75:
        problems.append('rule: precision %.2f on the unseen week; at least 0.75 is required' % pr)
    for x in problems:
        print('FAIL ' + x)
    print('PASS' if not problems else 'problems found: %d' % len(problems))
    sys.exit(1 if problems else 0)

if __name__ == '__main__':
    main()
