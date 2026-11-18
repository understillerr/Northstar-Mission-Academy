#!/usr/bin/env python3
"""Mission 8 data generator and checker (stdlib only).

  python3 mission8.py make --seed 4127 --out data
  python3 mission8.py check data report.json

`make` writes data/auth.log (a day of SSH logs from Northstar's portal) and
data/.truth.json (the answers, used by `check`; don't open it until you finish).
`check` compares your tool's JSON report with the truth and prints PASS/FAIL.
Every address is from a documentation range or Northstar's private lab
network (10.20.30.x); nothing here touches a network.
"""
import argparse, json, os, random, sys

ATTACKERS = ['203.0.113.%d' % n for n in range(11, 250)]
OTHERS = ['198.51.100.%d' % n for n in range(11, 250)] + ['192.0.2.%d' % n for n in range(11, 250)]
GUESS_NAMES = ['admin', 'oracle', 'test', 'ubuntu', 'postgres', 'git', 'pi', 'support']


def make(seed, out):
    rng = random.Random(seed)
    events = []        # (second_of_day, kind, fields)
    truth = {}         # source -> dict

    def note(src, ts, user, ok):
        t = truth.setdefault(src, {'failures': 0, 'users': set(), 'first': None, 'last': None,
                                   'accepted_after_failure': False})
        if ok:
            if t['failures']:
                t['accepted_after_failure'] = True
            return
        t['failures'] += 1
        t['users'].add(user)
        t['first'] = ts if t['first'] is None else min(t['first'], ts)
        t['last'] = ts if t['last'] is None else max(t['last'], ts)

    def burst(src, n, start, users, gap=(2, 9)):
        t = start
        for _ in range(n):
            user = rng.choice(users)
            events.append((t, 'fail', src, user))
            t += rng.randint(*gap)
        return t

    pool = rng.sample(ATTACKERS, 4)
    heavy = pool[:rng.choice([2, 3])]
    for src in heavy:                                   # password guessers
        burst(src, rng.randint(15, 40), rng.randint(3600, 70000), GUESS_NAMES + ['root'])
    v6 = '2001:db8:%x::%x' % (rng.randint(1, 0xfff), rng.randint(1, 0xff))
    burst(v6, rng.randint(6, 12), rng.randint(3600, 70000), GUESS_NAMES)
    slow = rng.choice(OTHERS)                           # low and slow, under the threshold
    for _ in range(rng.randint(3, 4)):
        events.append((rng.randint(0, 86000), 'fail', slow, rng.choice(['root', 'admin'])))
    win = rng.choice([a for a in OTHERS if a != slow])  # guessed jlee's password
    end = burst(win, rng.randint(5, 8), rng.randint(20000, 60000), ['jlee'], gap=(20, 60))
    events.append((end + rng.randint(5, 40), 'acceptpw', win, 'jlee'))
    for _ in range(rng.randint(1, 2)):                  # staff typo, then key login
        events.append((rng.randint(28000, 30000), 'fail', '10.20.30.70', 'jdoe'))
    events.append((30500, 'acceptkey', '10.20.30.70', 'jdoe'))
    events.append((31000, 'acceptkey', '10.20.30.71', 'jlee'))
    crafted = pool[3]                                   # user name that contains " from "
    events.append((rng.randint(40000, 80000), 'fail', crafted, 'jdoe from 10.20.30.70'))
    for h in range(0, 24):                              # cron noise every hour
        events.append((h * 3600 + 17 * 60 + 1, 'cron', None, None))

    events.sort(key=lambda e: e[0])
    lines, pid = [], 1200

    def hdr(sec, prog, p):
        return 'Oct 28 %02d:%02d:%02d ns-portal %s[%d]: ' % (sec // 3600, sec % 3600 // 60, sec % 60, prog, p)

    for sec, kind, src, user in events:
        if sec >= 86400:
            sec = 86399
        pid += rng.randint(1, 7)
        ts = 'Oct 28 %02d:%02d:%02d' % (sec // 3600, sec % 3600 // 60, sec % 60)
        port = rng.randint(32768, 60999)
        if kind == 'fail':
            invalid = user not in ('root', 'jlee', 'jdoe')
            if invalid:
                lines.append(hdr(sec, 'sshd', pid) + 'Invalid user %s from %s port %d' % (user, src, port))
            lines.append(hdr(sec, 'sshd', pid) + 'pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s%s'
                         % (src, '' if invalid else '  user=' + user))
            lines.append(hdr(sec, 'sshd', pid) + 'Failed password for %s%s from %s port %d ssh2'
                         % ('invalid user ' if invalid else '', user, src, port))
            lines.append(hdr(sec, 'sshd', pid) + 'Connection closed by %s%s %s port %d [preauth]'
                         % ('invalid user ' if invalid else 'authenticating user ', user, src, port))
            note(src, ts, user, False)
        elif kind in ('acceptpw', 'acceptkey'):
            method = 'password' if kind == 'acceptpw' else 'publickey'
            extra = '' if kind == 'acceptpw' else ': ED25519 SHA256:%s' % ''.join(rng.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789+/') for _ in range(43))
            lines.append(hdr(sec, 'sshd', pid) + 'Accepted %s for %s from %s port %d ssh2%s' % (method, user, src, port, extra))
            lines.append(hdr(sec, 'sshd', pid) + 'pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)'
                         % (user, 1001 if user == 'jlee' else 1002))
            note(src, ts, user, True)
        else:
            lines.append(hdr(sec, 'CRON', pid) + 'pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)')

    # Damage: truncated lines and one line that isn't valid UTF-8.
    malformed = 0
    for _ in range(rng.randint(2, 3)):
        i = rng.randrange(len(lines))
        lines.insert(i, lines[i][:rng.randint(5, 14)])
        malformed += 1
    fails = [i for i, l in enumerate(lines) if 'Failed password for' in l]
    i = rng.choice(fails)                               # cut a failure line mid-address
    cut = lines[i]
    lines.insert(i + 1, cut[:cut.index(' from ') + 9])
    malformed += 1
    data = '\n'.join(lines).encode() + b'\n'
    pos = data.index(b'\n', len(data) // 2) + 1
    data = data[:pos] + b'\xff\xfe\x00garbage from a disk error\n' + data[pos:]
    malformed += 1

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'auth.log'), 'wb') as f:
        f.write(data)
    t = {s: dict(v, users=sorted(v['users'])) for s, v in truth.items() if v['failures']}
    with open(os.path.join(out, '.truth.json'), 'w') as f:
        json.dump({'seed': seed, 'malformed_lines': malformed, 'sources': t}, f, indent=1, sort_keys=True)
    print('wrote %s (%d lines) for seed %d' % (os.path.join(out, 'auth.log'), data.count(b'\n'), seed))


def check(datadir, report_path):
    truth = json.load(open(os.path.join(datadir, '.truth.json')))
    try:
        rep = json.load(open(report_path))
    except (OSError, ValueError) as e:
        print('FAIL report is not readable JSON: %s' % e)
        return 1
    ok = True

    def result(passed, text):
        nonlocal ok
        ok = ok and passed
        print('%s %s' % ('PASS' if passed else 'FAIL', text))

    if not isinstance(rep, dict):
        print('FAIL report must be one JSON object with threshold, malformed_lines and sources')
        print('SOME CHECKS FAILED')
        return 1
    thr = rep.get('threshold')
    result(isinstance(thr, int) and thr > 0, 'threshold is a positive integer (%r)' % thr)
    rows = rep.get('sources', [])
    if not isinstance(rows, list):
        result(False, 'sources is a list (got %s)' % type(rows).__name__)
        rows = []
    bad = [r for r in rows if not isinstance(r, dict)]
    if bad:
        result(False, 'every row in sources is an object (%d are not)' % len(bad))
    rows = [r for r in rows if isinstance(r, dict)]
    got = {r.get('source'): r for r in rows}
    want = truth['sources']
    result(set(got) == set(want) and len(rows) == len(got), 'every source with failures is listed once, and nothing else (%d expected, %d listed)' % (len(want), len(rows)))
    for src in sorted(want):
        w, g = want[src], got.get(src)
        if g is None:
            continue
        result(g.get('failures') == w['failures'], '%s failures %r (expected %d)' % (src, g.get('failures'), w['failures']))
        result(sorted(g.get('users', [])) == w['users'], '%s user names tried' % src)
        result((g.get('first_seen'), g.get('last_seen')) == (w['first'], w['last']), '%s first and last seen' % src)
        if isinstance(thr, int):
            result(g.get('flagged') == (w['failures'] >= thr), '%s flagged is %r' % (src, g.get('flagged')))
        result(g.get('accepted_after_failure') == w['accepted_after_failure'], '%s accepted_after_failure is %r' % (src, g.get('accepted_after_failure')))
    order = [(-r.get('failures', 0), r.get('source', '')) for r in rows]
    result(order == sorted(order), 'sorted by failures (most first), then by source')
    result(rep.get('malformed_lines') == truth['malformed_lines'], 'malformed_lines %r (expected %d)' % (rep.get('malformed_lines'), truth['malformed_lines']))
    print('ALL CHECKS PASSED' if ok else 'SOME CHECKS FAILED')
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description='Mission 8 data generator and checker.')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make', help='write data/auth.log for a seed')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', default='data')
    c = sub.add_parser('check', help='compare a JSON report with the truth')
    c.add_argument('datadir')
    c.add_argument('report')
    a = p.parse_args()
    if a.cmd == 'make':
        make(a.seed, a.out)
        return 0
    return check(a.datadir, a.report)


if __name__ == '__main__':
    sys.exit(main())
