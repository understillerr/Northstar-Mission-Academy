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
