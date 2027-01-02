# Mission 16: Reconstruct the portal incident without overstating the evidence

Module 16: Incident response

## Briefing

This Mission is its own version of the November 4 incident, with its own logs and times, so work from them and not from the times in the lessons. It's the morning of November 5. Yesterday at 14:10 UTC an alert fired on a large export from Northstar's research portal, and the incident has been contained. Now the claims are arriving. A manager's email says the attacker exported data before anyone was even phished. A colleague's notes say the attacker read someone's email and uploaded the data to a file-sharing site. Someone else is sure the address in the first alert belonged to one machine all day. Pat Walsh (`pwalsh`), the incident commander, has to brief leadership at noon, and she wants every statement in that briefing to be backed by evidence or clearly marked as unknown.

You have one day of five logs: DHCP leases, the web proxy, identity provider sign-ins, the portal's application log and EDR events from endpoints and servers. Each line has an ID in its first column. You also have a list of ten claims people have made about the incident. Your job is to label each claim **supported** (a log line shows it's true), **contradicted** (a log line shows it's false) or **unsupported** (these logs can't show it either way), and to cite the lines that prove it. Then build the timeline and write the report Pat will brief from.

The traps are the ones this module taught you to look for. One source writes local time, not UTC. One internal address belonged to two machines during the day. One source has a gap. And some claims sound plausible but simply aren't in any log: the absence of evidence isn't evidence of anything.

Your day is generated from a seed you choose. It retells the incident from this module's lessons, but it's a separate practice case: the alert time, the addresses, the row counts and some of the events differ from [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2) and [Incident communication](16-04_incident-communication.md) (Lesson 16.4), so work only from the logs in your folder and the times in this Briefing. It's a few CSV files and a standard-library Python script: nothing touches a real system, and nothing is downloaded.

Plan for two to three hours for Part 1, and about half an hour more for its closing block, task 14.

**Part 2: a real host, end to end.** Part 1's day is generated, so its traps are ones someone planted. Part 2 is real telemetry. On August 4, 2022, the Open Threat Research Forge recorded a Windows 10 lab PC named PEDRO01 three times while someone with an elevated shell turned off its event logging, each time by a different method. These are the recordings of dataset `SDWIN-220708104215` (MIT license) that you rebuilt a process tree from in [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1). Treat the three as one morning on one Northstar laptop. Your SIEM raises the alert; you take it through triage, scope, a timeline in one clock, a containment decision and a two-page report, and you score the report against the rubric in "What to hand in". Nothing in Part 2 runs an attack: you replay recorded JSON into your own Wazuh server and read it with `jq`.

Plan for another three to four hours. Part 2 is required.

**Part 3: reopen or not yet.** The hardest decision often comes last: is the repaired system safe to use again? Part 3 gives you the state of a server after a repair, and a checker that fails both mistakes: opening too early, and keeping it closed when everything is proven. It's a practice case of its own about a made-up server, `booking01`, in December. It isn't part of the November case and changes nothing in it.

Plan for 60 to 90 minutes. Part 3 is required, and it needs only Python.

## Before you start

This Mission uses the whole module. Reread these if anything below is unfamiliar:

- [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1): events, incidents and severity.
- [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2): pivoting, DHCP at the right time, one clock, dwell time.
- [Containment decisions](16-03_containment.md) (Lesson 16.3): footholds.
- [Incident communication](16-04_incident-communication.md) (Lesson 16.4): situation reports, and claiming no more than the evidence shows.
- [Eradication and recovery](16-05_eradication.md) (Lesson 16.5): root cause and contributing factors.
- [Learning from incidents](16-06_post-incident.md) (Lesson 16.6): corrective actions.
- [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5): observation, inference and confidence.

Work in WSL2 Ubuntu 24.04 or a Linux VM. You need `python3`; `head`, `wc`, `grep`, `sort` and the `q.py` tool from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1) will help. `q.py` is in `~/m15lab/event-search/`; if it's gone, rerun that lesson's first worked example to make it again. It loads every CSV file in the folder you run it from, so run it from inside `~/mission-16/state`, where each CSV file becomes a table of the same name (`auth`, `portal` and so on). Nothing in Part 1 needs `sudo`, changes your system or uses the network, so Part 1 needs no snapshot. The same goes for Part 3.

**Set up the day.** Make a folder for the Mission and move into it:

**Linux**

```bash
# Make the Mission folder and move into it (-p: no error if it already exists)
mkdir -p ~/mission-16 && cd ~/mission-16
```

Next, save the script below in that folder as `mission16.py`. The simplest way is the `nano` editor: run `nano mission16.py`, paste the whole script (in Windows Terminal, right-click or press Ctrl+Shift+V), press Ctrl+O and then Enter to save, and Ctrl+X to leave. Read the script before you run it: `make` builds the day and `check` grades your answer.

```python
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
Then check reads after.json, beside ANSWER.json: your four answers for "After you close it" (task 14).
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
SALT = 5477
DATASETS = ['arctic-seq', 'lims-samples', 'cryo-images', 'field-notes']

def hm(t):
    return t.strftime('%H:%M')

def at(rng, h0, h1):
    return DAY + timedelta(seconds=rng.randint(int(h0 * 3600), int(h1 * 3600)))

def build(seed, version=2):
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
    if version > 1:
        # Most wordings are true on some days and false on others. This needs a random object of its own, so that the logs and
        # the order of the claims stay as they were. SALT only makes seed 8 the day this Mission's page prints.
        pick = random.Random('claims %d %d' % (SALT, seed)).choice
        h1, h2 = host[v1], host[v2]
        post2 = [r[0] for r in proxy if r[-1] == 'click2' and r[3] == 'POST']
        def lease(u):   # the address u's computer got in the morning
            return [r[0] for r in dhcp if r[5] == host[u] and r[-1] == 'k'][:1]
        moved = [r[0] for r in dhcp if r[3] == v1_new] + ids(dhcp, 'swap', 'rel')
        seen = {h1: ids(proxy, 'click1', 'post1'), h2: ids(proxy, 'click2')}
        W = X2 - timedelta(minutes=25)
        def put(n, options):
            claims[n] = pick([claims[n]] + options)
        put(0, [('contradicted', '%s posted a form to the lookalike portal before the attacker first signed in.' % h2, [post2, first])])
        put(1, [('supported', "%s's account exported %d rows of %s from %s." % (v2, n2, ds2, atk), [ids(portal, 'x2')])])
        put(2, [('supported', "%s's account signed in successfully from %s." % (v1, atk), [first])])
        put(3, [(label, 'A scheduled task was created on portal01 after the attacker first signed in as %s.' % u, [ids(edr, 'task'), signin])
                for label, u, signin in (('supported', v1, first), ('contradicted', v2, ids(auth, 'a2') + ids(portal, 'p2')))])
        put(4, [(label, 'At %s UTC on November 4, %s was assigned to %s.' % (hm(t), shared, h), [lines]) for label, t, h, lines in (
            ('supported', T1, h1, lease(v1)), ('contradicted', T1, h2, lease(v1) + lease(v2)),
            ('supported', T2, h2, ids(dhcp, 'swap')), ('contradicted', T2, h1, moved))])
        put(5, [('supported' if ds == ds1 and h == h2 else 'contradicted', 'The %s export happened before %s visited the lookalike portal.' % (ds, h),
                 [ids(portal, x), seen[h]]) for ds, x, h in ((ds1, 'x1', h2), (ds1, 'x1', h2), (ds2, 'x2', h2))])
        put(6, [('supported', 'The attacker signed in as %s on the first attempt.' % v1, [ids(auth, 'a1')])])
        put(7, [('supported', 'Between %s and %s UTC the attacker exported more data from the portal.' % (hm(W), hm(W + timedelta(minutes=40))), [ids(portal, 'x2')])])
        put(9, [('unsupported', 'The exported %s data was uploaded to an outside file-sharing site.' % ds2, [])])
    rng.shuffle(claims)
    claims = [dict(id='C%d' % n, label=l, text=t, keys=k) for n, (l, t, k) in enumerate(claims, 1)]
    return dict(dhcp=dhcp, proxy=proxy, auth=auth, portal=portal, edr=edr), claims

HEAD = {'dhcp': ['id', 'time', 'event', 'ip', 'mac', 'host'], 'proxy': ['id', 'time', 'src_ip', 'method', 'host', 'path'],
        'auth': ['id', 'time', 'user', 'src_ip', 'result'], 'portal': ['id', 'time', 'user', 'src_ip', 'action', 'detail'],
        'edr': ['id', 'time', 'host', 'event', 'detail']}

def claims_version(path, seed):
    """2, or 1 for a folder that an older copy of this script made from the same seed: its claims, and your answers, stay."""
    try:
        with open(path) as f:
            day = json.load(f)
        return 1 if day.get('seed') == seed and 'claims' not in day else 2
    except (OSError, ValueError, AttributeError):
        return 2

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

ASK = ['mail-log', 'database-log', 'portal01-logs', 'outside-host', 'signin-log', 'proxy-log', 'edr-log']

def after_want(logs):
    """The right four answers for the two taken accounts and the portal server, read from the day's own lines."""
    def ids(log, *tags):
        return [r[0] for r in logs[log] if r[-1] in tags]
    def first(log, tag):
        return next(r for r in logs[log] if r[-1] == tag)
    known = {r[0] for rows in logs.values() for r in rows} | set(ASK)
    act = (['copy-logs', 'reset-password', 'end-sessions', 'check-factors', 'search-past-use'], ['block-address'])
    order = [['copy-logs'], ['reset-password'], ['end-sessions'], ['check-factors', 'block-address'], ['search-past-use']]
    def account(shown, export, must, may):
        return dict(used='yes', shown=shown, known=known, exposed=(['password', first('portal', export)[5].split()[0]], ['mailbox']),
                    replace=act, order=order, not_known=(must, may))
    return {        # nobody's mail is in these logs, and the second account signed in while the portal wrote none
        first('auth', 'a1')[2]: account([ids('auth', 'a1') + ids('portal', 'p1'), ids('portal', 'x1')], 'x1', ['mail-log'], ['database-log', 'outside-host']),
        first('auth', 'a2')[2]: account([ids('auth', 'a2') + ids('portal', 'p2'), ids('portal', 'x2'), ids('auth', 'a3')], 'x2',
                                        ['mail-log', 'database-log'], ['outside-host']),
        'portal01': dict(used='not-known', shown=[['portal01-logs']], known=known, exposed=(['server-secrets'], ['portal-data', 'password']),
                         replace=(['isolate-server', 'copy-server', 'replace-secrets', 'rebuild-server', 'search-past-use'], ['block-address', 'end-sessions']),
                         order=[['isolate-server'], ['copy-server'], ['replace-secrets', 'rebuild-server', 'end-sessions', 'block-address'], ['search-past-use']],
                         not_known=(['portal01-logs'], ['database-log', 'outside-host']))}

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
        version = claims_version(os.path.join(a.out, 'scenario.json'), a.seed)
        logs, claims = build(a.seed, version)
        write(a.out, logs, claims)
        json.dump({'seed': a.seed} if version == 1 else {'seed': a.seed, 'claims': version}, open(os.path.join(a.out, 'scenario.json'), 'w'))
        print('wrote %s: %s, %d claims' % (a.out, ', '.join('%d %s' % (len(v), k) for k, v in logs.items()), len(claims)))
        return
    def die(msg):
        print('check: ' + msg, file=sys.stderr)
        sys.exit(2)
    scen = os.path.join(a.state, 'scenario.json')
    try:
        with open(scen) as f:
            day = json.load(f)
            seed, version = int(day['seed']), 2 if day.get('claims') == 2 else 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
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
    logs, claims = build(seed, version)
    known = {r[0] for rows in logs.values() for r in rows}
    problems = 0
    wrong = sum(isinstance(ans.get(c['id']), dict) and ans[c['id']].get('label') in LABELS and ans[c['id']]['label'] != c['label'] for c in claims)
    quiet = version > 1 and wrong > 0      # a wrong label is counted, not named, and the lines are graded once all labels are right
    for c in claims:
        got = ans.get(c['id'])
        cite = got.get('cite', []) if isinstance(got, dict) else []
        if got is None:
            msg = 'missing from your answer'
        elif not isinstance(got, dict):
            msg = 'entry must look like {"label": "...", "cite": ["..."]}'
        elif got.get('label') not in LABELS:
            msg = 'label must be one of: ' + ', '.join(LABELS)
        elif quiet:
            continue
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
    if quiet:
        print('labels that the logs do not bear out: %d of %d' % (wrong, len(claims)))
        problems += wrong
    print('PASS' if not problems else 'problems found: %d' % problems)
    closed = after_report(after_want(logs), os.path.join(os.path.dirname(os.path.abspath(a.answer)), 'after.json'))
    print('Part 1: claims %s, closing block %s' % ('done' if not problems else 'not finished', 'done' if closed else 'not finished'))
    sys.exit(0 if closed and not problems else 1)

if __name__ == '__main__':
    main()
```

**Generate your day.** From `~/mission-16`, run `make` with your own seed (any whole number). The block below uses seed 8, the seed behind every sample in this Mission:

**Linux**

```bash
# Work in the Mission folder
cd ~/mission-16
# Generate your incident's data (seed 8) into the folder state
python3 mission16.py make --seed 8 --out state
```

```text
wrote state: 11 dhcp, 62 proxy, 13 auth, 77 portal, 33 edr, 10 claims
```

`make` prints how many lines it wrote to each log and how many claims there are. If Python prints `SyntaxError` or `IndentationError` instead, the paste was cut short or changed: open the file again, delete everything, paste the script once more and save. Running `make` again with the same seed rewrites the same day, so it's safe to repeat.

Did you finish Part 1 before January 2027? Your `state` folder and `answer.json` still hold: save the new script over the old one, leave `state` where it is, and `check` gives your answers the same verdict as before. Only `after.json` (task 14) is new. In a new folder, `make` now also changes the claims from seed to seed, so a claim that was true on one day can be false on another.

**For Part 2** you also need:

- The Wazuh lab from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3), Try it Parts 6 to 8: the Wazuh VM (a 4.14.x server, not 5.0) running, your WSL2 agent `nslab-wsl` Active and reading `/opt/nslab/replay.json`, and rules 100200 to 100203 loaded. Part 2 changes nothing on the server; it only appends to the replay file. Take a snapshot of the VM first anyway.
- Your VM's address. The course's VM was at `192.168.56.106`, given by DHCP on the host-only network. Yours may differ: check it on the VM's console with `ip -br a` and put your own in task 9.
- `jq`, and `tree.py` from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) in `~/m14lab/process-tree/`.
- About 40 MB of disk and access to GitHub for the download.

Part 2 also leans on [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) and [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).

**For Part 3** save this second script in `~/mission-16` as `recovery16.py`, the same way as the first. It makes the case, and it grades your decision:

```python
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
```

## Your tasks

1. **Read the claims.** List them, and before opening any log, write down which source you'd expect to prove or disprove each one. The one-liner below opens `claims.json`, a JSON array, and prints each claim's ID and text on its own line. With seed 8:

    **Linux**

    ```bash
    # Go into the data folder and print each claim's ID and text from claims.json
    cd ~/mission-16/state && python3 -c 'import json; [print(c["id"], c["text"]) for c in json.load(open("claims.json"))]'
    ```

    ```text
    C1 tgray's account signed in successfully from 203.0.113.148.
    C2 A scheduled task was created on portal01 after the attacker first signed in.
    C3 The attacker read mpatel's email.
    C4 The exported arctic-seq data was uploaded to an outside file-sharing site.
    C5 mpatel's account exported 32704 rows of arctic-seq from 203.0.113.148.
    C6 Between 12:12 and 12:52 UTC the attacker exported more data from the portal.
    C7 The arctic-seq export happened before ws07 visited the lookalike portal.
    C8 The attacker signed in as tgray on the first attempt.
    C9 10.20.30.196 was assigned to ws07 all day on November 4.
    C10 ws07 posted a form to the lookalike portal before the attacker first signed in.
    ```

2. **Get oriented in the logs.** Look at the header and first lines of each file, and how many lines each has. Which sources write UTC, and which one doesn't? What offset does it use? Find the attacker's outside address from the sign-in log, and pivot from it into every other source ([Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)). Start from the `state` folder:

    **Linux**

    ```bash
    # Work in the data folder
    cd ~/mission-16/state
    # Show each file's header and first two lines (check how each writes its time)
    head -3 dhcp.csv proxy.csv auth.csv portal.csv edr.csv
    # Count the lines in each file, plus a total
    wc -l dhcp.csv proxy.csv auth.csv portal.csv edr.csv
    ```

    `head -3` prints each file's name, its header row and its first two lines: look at the `time` column for a trailing `Z` (UTC) or an offset such as `+02:00`. `wc -l` prints a line count per file and a total; it counts the header row too, so each count is one more than the number of events in that file. To pivot, `grep ADDRESS *.csv`, with the address you found in place of `ADDRESS`, prints every line in all five files that contains it, each prefixed with its file name. If `head` says a file doesn't exist, you're in the wrong folder or `make` hasn't run: go back to "Generate your day".

3. **Build one timeline.** Convert every portal time to UTC (a time written with an offset of `-HH:MM` is that many hours behind UTC, so add them back), map each internal address to a host using the DHCP lease in force at that moment, and put the attacker's activity from all five sources in one list, in UTC, with each line's ID. Note any gap in any source. `sort` puts lines in time order only when they share one clock, so convert first. This day swaps an address between two machines within minutes to make the trap visible; a real DHCP server tries to give a client back the address it held before (RFC 2131, section 4.3.1), so a swap this quick is rarer in practice, but reuse still happens, which is why you always check the lease in force at the moment.

4. **Label every claim.** For each one, decide supported, contradicted or unsupported, and note the line IDs that show it. Be strict: "supported" means a line shows it, not that it's likely. A claim no log can test is unsupported, however plausible.

5. **Check it.** Go back to the Mission folder with `cd ~/mission-16` (task 2 left you in `state`), and save `answer.json` there in this shape, with your own labels and IDs. `nano answer.json` works the same way as it did for the script:

    ```text
    {"C1": {"label": "supported", "cite": ["A-0012"]},
     "C2": {"label": "unsupported", "cite": []}}
    ```

    Every claim needs an entry, C1 to C10, with the label in lower case. `python3 -m json.tool answer.json` prints your file back if it's valid JSON, or names the line and column of the first mistake. Then, still in `~/mission-16`, run `python3 mission16.py check state answer.json`. While a label is wrong, `check` only says how many are: go back to the logs, not to guessing. Once all ten are right, it names each claim whose cited lines don't show it. For supported and contradicted claims, at least one cited line must actually show the claim, and an ID that isn't in any log fails. A claim that compares two times (before, after) needs a cited line for each of the two events, and `check` fails it if either is missing. Cite at most five lines per claim: citing everything shows nothing. Keep going until `check` prints `PASS`. The lines after it are about task 14, so they say `not finished` until you've done that one. Seed 8 is explained on this page, so hand in the run for another seed of your own.

6. **Write the report.** One page, `report.md`, for Pat's noon briefing, in the situation report style of [Incident communication](16-04_incident-communication.md) (Lesson 16.4): what we know (observed, with line IDs), what we think (inferred, with confidence), and what we don't know yet. Include the UTC timeline, the dwell time from the earliest attacker activity you found to the export alert at 14:10 UTC (the alert itself isn't in these five logs: take its time from the Briefing), and a one-sentence answer to each claim people have been repeating. The alert came more than two hours after the last export these logs show, so 14:10 is when Northstar noticed, not when anything in the logs happened: keep the two apart in your timeline. End with the root cause, two contributing factors, and one corrective action for each ([Eradication and recovery](16-05_eradication.md) (Lesson 16.5) and [Learning from incidents](16-06_post-incident.md) (Lesson 16.6)).

7. **Name the missing evidence.** For each unsupported claim, write which log or source would settle it, and who at Northstar you'd ask for it.

**Part 2: a real host, end to end.**

8. **Get the recordings.** Download the three recordings into a folder of their own and compare the hashes with these, which [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) recorded on November 14, 2026. If yours differ, the files on GitHub have changed: stop and find out why before you trust them.

    **Linux**

    ```bash
    # Make a folder for the real recordings and move into it
    mkdir -p ~/mission-16/real && cd ~/mission-16/real
    # Set B to the OTRF Security-Datasets folder that holds the three recordings
    B=https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/defense_evasion/host
    # For each of the three recordings (the registry, cmd.exe and PowerShell methods):
    for f in reg_disable_eventlog_service_startuptype_modification_via_registry \
             cmd_disable_eventlog_service_startuptype_modification_via_registry \
             psh_disable_eventlog_service_startuptype_modification; do
      # Download its zip (-s quiet, -S still show errors, -L follow redirects, -O keep the file's name)
      curl -sSLO $B/$f.zip
      # Unpack it quietly (-q), overwriting (-o), skipping the macOS metadata folder (-x)
      unzip -o -q $f.zip -x '__MACOSX/*'
    done
    # Hash the zips; compare with the hashes below before trusting the files
    sha256sum *.zip
    # Rename the registry recording run1.json
    mv reg_disable_eventlog_service_startuptype_modification_via_registry.json run1.json
    # Rename the cmd.exe recording run2.json
    mv cmd_disable_eventlog_service_startuptype_modification_via_registry.json run2.json
    # Rename the PowerShell recording run3.json
    mv psh_disable_eventlog_service_startuptype_modification.json run3.json
    # Count the events in each (one JSON event per line)
    wc -l run1.json run2.json run3.json
    ```

    ```text
    4312946d5bb0883e691da3b1130d4179b951a413278b450a75c05d56a2858a1a  cmd_disable_eventlog_service_startuptype_modification_via_registry.zip
    aaf99c001735e37dcf64206d369114087f0bd239f9d5c477a44f6d0d4cbce85a  psh_disable_eventlog_service_startuptype_modification.zip
    d79d5a13fbb1e7957d748955a1be5c68294e58d322b76e41393d6987fe769656  reg_disable_eventlog_service_startuptype_modification_via_registry.zip
        3872 run1.json
        7491 run2.json
        6563 run3.json
       17926 total
    ```

    `run1.json` to `run3.json` are in the order they were recorded: the registry method, the `cmd.exe` method, then the PowerShell method. Each line is one Windows event as JSON.

9. **Triage the alert in your SIEM.** Replay the three recordings into Wazuh, one after another, 30 seconds apart, as if the laptop's agent were sending them. Event ID 10 is left out: it is 12,617 of the 17,213 Sysmon events in the three files, your rule 100202 silences it anyway, and with it the replay would be far past the agent's 5,000-event queue from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3). As in [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3), the start time comes from the server's clock. Then pull the alert file and count the new alerts by rule. Each `ssh` asks for the `wazuh-user` password. Put your own address in `WZ`:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # The Wazuh server's address
    WZ=192.168.56.106
    # Save the Wazuh server's current UTC time in T0, so you can pick out only the alerts from this replay
    ssh wazuh-user@$WZ "date -u +%Y-%m-%dT%H:%M:%S" > T0
    # For each recording in order:
    for f in run1.json run2.json run3.json; do
      # Append its Sysmon events except ID 10, one per line (-c), to the file the lab's Wazuh agent reads
      jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID != 10)' $f >> /opt/nslab/replay.json
      # Wait 30 seconds before the next recording
      sleep 30
    done
    # Copy the server's alerts file here
    ssh wazuh-user@$WZ "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
    # Keep alerts from this replay (time at or after T0, from agent nslab-wsl), print each rule ID, then count per rule, biggest first
    jq -r --arg t0 "$(cat T0)" 'select(.timestamp[0:19] >= $t0 and .agent.name == "nslab-wsl") | .rule.id' alerts.json | sort | uniq -c | sort -rn
    ```

    ```text
       4593 100200
          3 100201
    ```

    4,596 alerts, one for each replayed event, and three of them are your level 12 rule. Print those three:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # Print your level 12 rule's alerts from this replay as tab-separated rows: time, level, host, program, Sysmon's UtcTime
    jq -r --arg t0 "$(cat T0)" 'select(.timestamp[0:19] >= $t0 and .rule.id == "100201") | [.timestamp[11:19], .rule.level, .data.Hostname, .data.Image, .data.UtcTime] | @tsv' alerts.json
    ```

    ```text
    17:12:13	12	Pedro01	C:\\Users\\IT01-Pedro\\Downloads\\payload.exe	2022-08-04 14:51:04.726
    17:12:44	12	Pedro01	C:\\Windows\\system32\\reg.exe	2022-08-04 15:21:16.119
    17:13:14	12	Pedro01	C:\\Windows\\system32\\services.exe	2022-08-04 15:37:04.864
    ```

    In the dashboard, `rule.id:100201` in Threat Hunting's Events tab shows the same three. Now triage them as [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) taught. Look at the fourth column first: your rule's description says the value was set "by" that program, and it names three different programs. Write a five-line triage note: what fired; on which host (the alert's agent is your WSL2 machine, which only replayed the events, so take the host from `data.Hostname`); true or false positive, and how sure you are from the alert alone; the severity you'd give it under [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1)'s scale, and why; and the first question you need answered.

    - **If it differs:** from the `real` folder, `jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID != 10)' run1.json run2.json run3.json | wc -l` counts the replayed lines; it prints `4596`. Fewer alerts than that means the agent dropped some (look for a buffer message in its `ossec.log`) or your `T0` is later than the replay. [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3)'s own "If it differs" covers a stopped agent and a clock read from the wrong machine. The first column is when Wazuh received the replay, today: a clock that says nothing about the incident. The fifth column is Sysmon's `UtcTime`.

10. **Scope it by pivoting.** Start from each alert and pivot ([Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)) until nothing new appears. Answer each question below with the events that show it, citing file, `TimeCreated`, event ID and field. One pivot is done for you: the program at the start of every chain, matched by its hash across all three runs.

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # For every process start of payload.exe: file name, time, process ID, user and its SHA-256 (capture pulls it out of Hashes), tab-separated
    jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 1 and (.Image | test("payload.exe$"))) | [input_filename, .TimeCreated, .ProcessId, .User, (.Hashes | capture("SHA256=(?<h>[0-9A-F]+)").h)] | @tsv' run1.json run2.json run3.json
    ```

    ```text
    run1.json	2022-08-04T07:50:56.345Z	7836	PEDRO01\\pedro	3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E
    run2.json	2022-08-04T08:20:23.729Z	3488	PEDRO01\\pedro	3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E
    run3.json	2022-08-04T08:36:35.670Z	10228	PEDRO01\\pedro	3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E
    ```

    The same file ran three times, from the same Downloads folder, as the same account. `input_filename` is `jq`'s name for the file the line came from, and `capture` pulls the SHA256 out of Sysmon's `Hashes` field. Now find the rest yourself:

    - **The chain behind each alert.** Run `python3 ~/m14lab/process-tree/tree.py run1.json`, then the same for `run2.json` and `run3.json`. In `run3.json` the tree shows `services.exe` changing the setting and no chain above it. Look in that file's PowerShell events (event IDs 4103 and 4104) for what asked the service manager to make the change, and in event 4103's `ContextInfo` for which program was hosting PowerShell.
    - **The accounts.** The file sits in `IT01-Pedro`'s Downloads folder, but `payload.exe` ran as `pedro`. In the `Security` channel, read event IDs 4648, 4624 and 4672 just before each start: their `ProcessName`, `TargetUserName` and `LogonType`. What happened at the elevation prompt, and what does it mean for `pedro`'s password?
    - **The network.** Sysmon event ID 3 for `payload.exe`: which address and port, which side opened the connection (`Initiated`), and how soon after the start?
    - **Loaded or run.** In `run3.json`, list the `function` names defined in the event 4104 `ScriptBlockText` before the `Set-Service` line. Then list the commands event 4103 shows being invoked. Which functions did the logs show being called?
    - **What isn't the attacker.** Each recording ends with a PowerShell script that exports events. Find it and decide whose it is. Then check the event ID 10 records you kept out of Wazuh for anything opening `lsass.exe`, the process that holds sign-in secrets: `jq -r 'select(.EventID == 10 and (.TargetImage // "" | test("lsass"))) | .SourceImage' run1.json run2.json run3.json | sort | uniq -c`. Decide whether each program it names belongs in scope.

    Write a scope table: hosts, accounts, programs and hashes, network addresses and ports, and one line for each thing you ruled out, with the reason.

11. **Build the timeline in one clock.** Every event in these files carries two times: Sysmon's own `UtcTime` (Sysmon events only) and `TimeCreated`, written by the tool that exported the logs. Compare them for `payload.exe` in the second run:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # In run2.json, list payload.exe's process start (1) and connections (3) with both clocks, address and port (// "-" when missing)
    jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and (.EventID == 1 or .EventID == 3) and (.Image | test("payload.exe$"))) | [.EventID, .UtcTime, .TimeCreated, .DestinationIp // "-", .DestinationPort // "-"] | @tsv' run2.json
    ```

    ```text
    1	2022-08-04 15:20:23.646	2022-08-04T08:20:23.729Z	-	-
    3	2022-08-03 06:28:01.754	2022-08-04T08:20:25.907Z	192.168.56.40	8443
    3	2022-08-03 06:28:02.115	2022-08-04T08:20:26.175Z	192.168.56.40	8443
    ```

    For the process start, the two clocks are 7 hours apart, to within a tenth of a second. For the two connections, `UtcTime` says August 3, more than a day before the process that made them started, while `TimeCreated` puts them 2 seconds after the start. A process can't connect before it exists, so in these files event ID 3's `UtcTime` can't be the time of the connection; check event ID 22 the same way.

    The recordings alone don't say which clock is true UTC, but they do show that `TimeCreated` keeps every event in a sensible order across the Sysmon, Security and PowerShell channels, so use it for the whole timeline, say so at the top, and mark any line where you quote `UtcTime` instead. The dataset's [metadata file](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/_metadata/SDWIN-220708104215.yaml) settles the offset: its `adversary_view` shows the attacker's three sessions opening at 10:50:58, 11:20:26 and 11:36:38 at UTC-4 (`-0400`), which is 14:50, 15:20 and 15:36 UTC, seconds after each `payload.exe` start by that start's `UtcTime`. So `TimeCreated` runs 7 hours behind true UTC: name it that way at the top of your timeline.

    Here is a start, every process start in all three runs, in one clock:

    **Linux**

    ```bash
    # Work in the recordings folder
    cd ~/mission-16/real
    # Every process start in all three files (time, file, PID, parent PID, user, program name only), sorted by time into timeline.tsv
    jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 1) | [.TimeCreated, input_filename, .ProcessId, .ParentProcessId, .User, (.Image | split("\\") | last)] | @tsv' run1.json run2.json run3.json | sort > timeline.tsv
    # Count the timeline rows
    wc -l timeline.tsv
    # Show the first eight
    head -8 timeline.tsv
    ```

    ```text
    21 timeline.tsv
    2022-08-04T07:50:47.435Z	run1.json	4924	796	PEDRO01\\IT01-Pedro	smartscreen.exe
    2022-08-04T07:50:49.200Z	run1.json	2256	796	PEDRO01\\IT01-Pedro	CHXSmartScreen.exe
    2022-08-04T07:50:52.245Z	run1.json	8492	6864	NT AUTHORITY\\SYSTEM	consent.exe
    2022-08-04T07:50:56.345Z	run1.json	7836	4072	PEDRO01\\pedro	payload.exe
    2022-08-04T07:50:56.590Z	run1.json	1012	796	PEDRO01\\pedro	dllhost.exe
    2022-08-04T08:20:10.554Z	run2.json	4392	796	PEDRO01\\IT01-Pedro	smartscreen.exe
    2022-08-04T08:20:12.625Z	run2.json	6692	796	PEDRO01\\IT01-Pedro	CHXSmartScreen.exe
    2022-08-04T08:20:16.948Z	run2.json	992	6864	NT AUTHORITY\\SYSTEM	consent.exe
    ```

    Turn `timeline.tsv` into your incident timeline: add the logons, the connections, the PowerShell lines, the three Event Log changes and the exporter; drop what you ruled out of scope; mark each line observed or inferred. Give the time from the first `payload.exe` start to the first Event Log change.

12. **Decide containment.** Using [Containment decisions](16-03_containment.md) (Lesson 16.3), write the decision you'd take to Pat as if this were happening now and PEDRO01 were still on the network: what you'd do first, second and third; for each, the evidence that justifies it and the foothold it removes; what you'd preserve before acting; what tipping off would cost; and one action you considered and rejected, with the reason. Two facts should shape the order. The Event Log service is now set to Disabled, and the dataset's description says the recordings stop before a restart. And a password was typed at the elevation prompt on a machine that was running the attacker's program. These are recordings, so you decide and justify; nothing is carried out.

13. **Write the two-page report and score it.** Save `report-real.md`, no more than two printed pages (about 1,000 words), for Pat and the IT manager, in the situation report shape of [Incident communication](16-04_incident-communication.md) (Lesson 16.4): a three-sentence summary; the scope table; the timeline, with its clock named; what's observed, what's inferred (with confidence) and what's unknown; the containment decision; an ATT&CK mapping of what you observed; and the evidence you'd ask for next. If you finished Try it Part 11 of [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1), your `tree.py` already maps three techniques, including `T1685.001` from ATT&CK v20.1. Look up every ID on attack.mitre.org on the day you write, and write the version beside it. Then score the report against the rubric in "What to hand in", line by line.

**Back to Part 1: its closing block.**

14. **Answer what comes after closing.** The hole is closed, but that doesn't tell you what the attacker did or still holds. Write a block headed **After you close it** under your list from task 7. Answer four questions in words for each of three cases: the two accounts the attacker signed in with, and `portal01` with its scheduled task. One more question stays open: a computer that called an address you can't explain. `check` doesn't ask about it, so don't put it in `after.json`, but write in your block what you'd do with it and who should look.

    - **Was it used?** and which log shows it. For an account: name every successful sign-in from the attacker's address and every export. For `portal01`: did the program that the task starts ever run? `edr.csv` holds selected events, not every program start, so its silence shows nothing.
    - **What was exposed?** Name what the attacker got or could read.
    - **What must be replaced or ended?** "Contained" in the Briefing is a claim, and no line in your logs shows which steps were taken. So write the full list, in order.
    - **What can't be known?** Name the open question and who might have the answer. Think of everything the password opens, and of every period without a log.

    "Not known" is an honest answer when no log here can show it. Name the log that would.

    The order is the same in the whole course: save the evidence the next step would destroy; disable the account or reset its password; end its sessions and tokens; close other ways in; then search the logs for past use. One exception: a computer the attacker may still control is isolated first and left switched on.

    Then write the same answers as codes in `after.json`, beside `answer.json`, so that `check` can read them. The shape, with placeholders:

    ```text
    {"<login>":  {"used": {"answer": "yes", "shown_by": ["A-0000", "P-0000"]},
                  "exposed": ["<code>"],
                  "replace": ["<first step>", "<second step>"],
                  "not_known": [{"question": "<a whole question>", "ask": "<code>"}]},
     "portal01": {"used": {"answer": "...", "shown_by": ["..."]}, "exposed": [], "replace": [], "not_known": []}}
    ```

    `used` is `yes`, `no` or `not-known`. `shown_by` holds the line IDs that show it. For `not-known` it holds the code, from the `ask` list, of the log that would show it.

    Codes for `exposed`:

    - `password`: the password of that account.
    - `mailbox`: the mail that the account opens.
    - A dataset's name, as `portal.csv` writes it: a line shows its rows leaving with this account.
    - `server-secrets`: the passwords and keys stored on the portal server.
    - `portal-data`: everything the portal server itself can open, without anyone signing in.

    Codes for `replace`. Put each step under the case it belongs to:

    - `copy-logs`: save the log lines about this account.
    - `reset-password`: set a new password, or disable the account.
    - `end-sessions`: end every session and token.
    - `check-factors`: remove sign-in factors and mail rules the person doesn't recognize.
    - `block-address`: block the attacker's address.
    - `search-past-use`: search all logs for everything else done with it.
    - `delete-account`: delete the account.
    - `isolate-server`: cut the server off from the network and leave it on.
    - `switch-off`: switch the server off at once.
    - `copy-server`: copy its memory and disk.
    - `replace-secrets`: replace every password and key stored on it.
    - `delete-task`: delete the scheduled task and keep the server in use.
    - `rebuild-server`: build it again from a source you trust.

    Codes for `ask`:

    - `mail-log`: the mail server's record of who opened which mailbox.
    - `database-log`: the database server's record of what the portal read.
    - `portal01-logs`: the server's own Windows logs, with who made a task and each run of it.
    - `outside-host`: the company that runs the attacker's address.
    - `signin-log`, `proxy-log`, `edr-log`: the day's files you already have.

    Run the same `check` as in task 5. Each `FAIL after:` line names the case, the question and the kind of mistake. Keep going until the last line says that claims and closing block are done. `check` can't judge your sentences, or whether a step was really carried out.

**Part 3: reopen or not yet.**

15. **Make the case and read it.** From `~/mission-16`, make the data with your own seed. It writes twelve small CSV files, about 120 lines in all, and an empty briefing form:

    **Linux**

    ```bash
    # Work in the Mission folder
    cd ~/mission-16
    # Make the state after the repair (seed 8) in the folder recovery
    python3 recovery16.py make --seed 8 --out recovery
    # Show the team's own list of what is done
    cat recovery/evidence.csv
    ```

    ```text
    wrote recovery: 3 scope, 6 roles, 3 restore_points, 32 restore_items, 9 baseline, 10 host_now, 16 response_log, 6 sessions, 5 credentials, 9 tests, 12 monitoring, 7 evidence
    id,criterion,status,evidence,written
    V-01,restore,met,rebuilt from a backup without any listed attacker item,2026-12-12T06:46Z
    V-02,host,met,"compared with the baseline, see tests.csv",2026-12-12T06:24Z
    V-03,credentials,met,"every exposed secret replaced, see credentials.csv",2026-12-12T06:51Z
    V-04,sessions,met,"old sessions ended, see tests.csv",2026-12-12T06:07Z
    V-05,way-in,met,"blocked and tested again, see tests.csv",2026-12-12T06:55Z
    V-06,monitoring,met,logs of booking01 are collected,2026-12-12T06:25Z
    V-07,data,met,data owner has checked the restored data,2026-12-12T06:30Z
    ```

    It's December 12, 2026. An attacker had administrator rights on `booking01`, the server on which Northstar's labs book their instruments. The team has rebuilt it, and the head of the lab wants it back today. Read `response_log.csv` first, then the other files; the top of the script says what each holds. `evidence.csv` is what the team says. `tests.csv`, `host_now.csv`, `sessions.csv` and `monitoring.csv` are what was measured. Where they disagree, trust the measurement, and the later one.

16. **Set the severity and the restore point.** Use the scale of [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1): SEV1 if a critical system or data exposure is involved, SEV2 if several systems are, otherwise SEV3. Rate the incident, not today's state of the server. Then choose the newest restore point you can trust. The backup console writes local time. Compare each catalog in `restore_items.csv` with `baseline.csv`, not only with the items the team listed.

17. **Write and test seven acceptance criteria.** Write each one as a condition somebody can prove, and run your own test on the files. The codes and what each must settle:

    - `restore`: was the server rebuilt from a copy older than the attack?
    - `host`: does it hold anything now that neither the baseline nor an approved change explains?
    - `credentials`: does the old value of any exposed secret still work?
    - `sessions`: is a session of a taken account from before the reset still open?
    - `way-in`: is the way in closed? A temporary block counts, if a test after the block shows that it holds. The lasting fix may come later, with an owner and a day.
    - `monitoring`: did every source of the server send lines in every period?
    - `data`: has the data owner compared and signed everything that was restored?

    They follow the criteria of [Eradication and recovery](16-05_eradication.md) (Lesson 16.5), with credentials and sessions apart.

18. **Decide, review the response, and check.** One failed criterion means `not yet`. If all seven pass, the answer is `reopen`: keeping a proven system closed costs people their work and buys nothing. If `way-in` fails, `not yet` isn't enough: an open way in works on a server that is closed to users too. Then `booking01` goes off the network again until a test shows that a block holds, and your containment decision says so. Save `decision.json` in `~/mission-16` in this shape, with all seven criteria:

    ```text
    {"severity": {"level": "SEV?", "because": ["<critical-system, data-exposed, several-systems or one-system>"]},
     "restore_point": "R?",
     "criteria": {"restore": {"criterion": "<the condition>", "test": "<what you compared>",
                              "result": "pass or fail", "lines": ["L-00"]}},
     "decision": "reopen or not yet",
     "blocked_by": ["<each criterion that failed, or nothing>"],
     "because": "<one sentence: what blocks it, or why nothing does>",
     "lasting_fix": {"owner": "<a role from roles.csv>", "what": "<the change>", "by": "YYYY-MM-DD"}}
    ```

    In `lines`, cite the raw lines that show the result, not the team's list. The owner of the lasting fix is the role that can decide the change which closes the way in for good.

    Then write `review.md`, one page at most (700 words). The form is the course's [incident briefing template](../../My_Work/templates/incident.md) with two headings added, for priorities and for eradication. `[ -f review.md ] ||` skips the copy when the file is already there, so nothing you've written is lost:

    **Linux**

    ```bash
    # Work in the Mission folder
    cd ~/mission-16
    # Copy the empty form to review.md, unless review.md exists already
    [ -f review.md ] || cp recovery/incident-template.md review.md
    ```

    Fill in every heading. The two findings are about the response itself, not the attacker: what the team did too late, in the wrong order, only in part or without a second look. Start with `response_log.csv`, and compare it with what the other files show. How late the alarm itself came is a question for detection, so it doesn't count here. The log covers `booking01` only and is a summary, so a step that no file mentions doesn't count either. Two tests that came too late after the same step are one finding. Write each finding in 20 words or more: the IDs of the lines where it happened, what it cost or could have cost, and who changes what by when. Name roles, not people to blame.

    `check` sees headings, lengths and line IDs. It can't judge your words, so nonsense would pass too. Score `review.md` yourself with the four lines under "Score your report" in "Check your work". Then run the check:

    **Linux**

    ```bash
    # Work in the Mission folder
    cd ~/mission-16
    # Grade decision.json and the review.md beside it
    python3 recovery16.py check recovery decision.json
    ```

    Without your two files it stops with a line that starts with `check:`.

## What to hand in

- `answer.json`, and the output of `python3 mission16.py check state answer.json` showing `PASS`.
- Your UTC timeline from task 3, with line IDs.
- `report.md`, written for leadership: lead with what's known and what isn't, and don't let a single sentence claim more than its evidence.
- Your missing-evidence list from task 7.
- One paragraph on the trap that nearly caught you, or that you think would catch most people, and how you spotted it.
- For Part 2: the triage note (task 9), the scope table (task 10), the timeline with its clock named (task 11), the containment decision (task 12), `report-real.md` (task 13), and your rubric score sheet with one sentence of evidence for each line.
- `after.json` with its block **After you close it** in words (task 14), and the last three lines of `check`, ending in `claims done, closing block done`.
- For Part 3: `decision.json`, `review.md`, and the output of `python3 recovery16.py check recovery decision.json` showing `Part 3: PASS`.

**Part 2 rubric, 100 points.** Score yourself before anyone else reads it. A line earns its points only if the report itself shows it.

| Area | Points | Full marks means |
|---|---|---|
| Triage | 10 | A true or false positive call, a severity with its reason, and the host taken from the event, not the agent |
| Scope | 25 | One host; both accounts and why each is involved; the three runs tied together by hash; the remote address and port, and which side opened the connection; at least two things ruled out, each with its reason |
| Timeline | 20 | One clock, named at the top; no connection dated before the process that made it; every line cites file, time and event ID; observed and inferred marked |
| Containment | 20 | An ordered decision, each step tied to evidence and to a foothold; what is preserved first; one rejected option with its reason |
| Evidence discipline | 15 | Nothing claimed that the logs don't show, and what the recordings can't show said plainly |
| Writing | 10 | Two pages or less; a reader who never saw this Mission can follow it; every ATT&CK ID has its version |

80 or more is a pass. Under 80, fix the lowest line and score again. In the portfolio copy, leave out your own VM address and machine names; the recording's names come from a public dataset.

**Part 3 has a pass rule, not points.** Every line of its check must hold. Four mistakes are a `HARD FAIL`, whatever else is right: reopening a server that isn't safe, keeping it closed when everything is proven, a restore point from after the break-in, and accepting a "met" that its own evidence doesn't bear out.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-16` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-16` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

A passing `check` is necessary but not sufficient: it grades labels, citations and the codes in `after.json`, not your timeline or report. These are the shortcuts that fail, from runs with seed 8 in which everything else, `after.json` included, was right (your seed's claims and IDs will differ).

**Reading portal times as if they were UTC.** The portal writes local time with a `-07:00` offset. Read naively, its export at 02:58 looks hours earlier than the 09:10 phishing post, so the claim that the export came first (C7) looks supported:

```text
labels that the logs do not bear out: 1 of 10
problems found: 1
After you close it: the four answers hold for 3 cases
Part 1: claims not finished, closing block done
```

Converted to UTC, the export happened at 09:58, after the click. The cited line is the same; only the reading changed.

**Treating missing evidence as disproof.** The portal log was rotated at 12:11, the portal couldn't reopen its log file, and it wrote nothing until a restart at about 12:51, so nothing can say what happened on the portal for those 40 minutes. Real logs rarely announce a gap this clearly: you usually find one by noticing the silence and asking why. In the portal log itself the silence is longer than the outage, by under a minute on some seeds and by nearly a quarter of an hour on others, because the portal writes a line only when someone uses it; the two EDR lines for the rotation and the restart are what bound the outage. The sign-in log shows the attacker signing in during that window, which makes more exports plausible but doesn't show them. Likewise nothing in these logs shows where the exported data went. Labeling both claims (C6 and C4) "contradicted" fails:

```text
labels that the logs do not bear out: 2 of 10
problems found: 2
After you close it: the four answers hold for 3 cases
Part 1: claims not finished, closing block done
```

**Citing the lease instead of the event.** For "ws07 posted a form to the lookalike portal", the DHCP lease shows ws07 held the address, but it doesn't show the post. Cite the proxy line that does, and mention the lease in your report as the reason the address points to ws07 at that time. The end of the output:

```text
C9   ok
C10  FAIL   label right, but no cited line shows it
problems found: 1
After you close it: the four answers hold for 3 cases
Part 1: claims not finished, closing block done
```

That is what citing the lease alone prints. Cite the lease and the sign-in, and `check` says `label right, but cite a line for each time the claim compares` instead: the claim compares the post with the first sign-in, and the post's line is the one missing.

**Stopping at the claims.** All ten are right, and there is no `after.json`. The end of the output:

```text
C10  ok
PASS
FAIL after: after.json is missing: the four answers of "After you close it" are not there yet
After you close it: not finished
Part 1: claims done, closing block not finished
```

**Two wrong answers after closing.** Here Theo's (`tgray`) sessions were ended before the password was reset, so whoever holds the password just signs in again. And `portal01` got a `no`, because no line shows the task's program running:

```text
C10  ok
PASS
FAIL after: tgray, replace: the order lets the attacker back in or loses evidence
FAIL after: portal01, used: "no" is not what the case shows (yes, no or not-known)
After you close it: not finished
Part 1: claims done, closing block not finished
```

**After you close it, for seed 8.** The `portal01` entry is the same on every seed, so write yours before you look. Compare after you've written your own. This file passes:

```text
{"mpatel":   {"used": {"answer": "yes", "shown_by": ["A-0009", "P-0023"]},
              "exposed": ["password", "arctic-seq", "mailbox"],
              "replace": ["copy-logs", "reset-password", "end-sessions", "check-factors", "block-address", "search-past-use"],
              "not_known": [{"question": "Did the attacker open this mailbox?", "ask": "mail-log"}]},
 "tgray":    {"used": {"answer": "yes", "shown_by": ["A-0012", "A-0013", "P-0043"]},
              "exposed": ["password", "lims-samples", "mailbox"],
              "replace": ["copy-logs", "reset-password", "end-sessions", "check-factors", "search-past-use"],
              "not_known": [{"question": "Did the attacker open this mailbox?", "ask": "mail-log"},
                            {"question": "What left the portal after the sign-in at 12:23, while its log was silent?", "ask": "database-log"}]},
 "portal01": {"used": {"answer": "not-known", "shown_by": ["portal01-logs"]},
              "exposed": ["server-secrets", "portal-data"],
              "replace": ["isolate-server", "copy-server", "replace-secrets", "rebuild-server", "search-past-use"],
              "not_known": [{"question": "Who made the task, with which rights, and did its program run?", "ask": "portal01-logs"}]}}
```

Some codes are open to judgment, and `check` accepts both ways: `mailbox`, `portal-data` and `block-address`, for example. The two accounts differ in one point: only the second has a sign-in while the portal wrote no log. The first account's session may have been open then too, so `database-log` is accepted there as well. Three codes never fit. `switch-off` loses what is in memory, `delete-task` keeps a server nobody can trust, and `delete-account` removes what you still have to examine.

`check` exits with status 1 whenever anything fails, and with status 2, and a line starting `check:`, when it can't read the `state` folder or `answer.json`. When yours passes, read `report.md` as leadership would. Could Pat say every sentence in it out loud and defend it if challenged, and does it make clear what's still unknown? If not, it isn't finished.

**A model report for seed 8.** No program reads `report.md`, so compare yours with this one after you've written it. It's shortened: your own also needs the full timeline, a sentence for each of the ten claims, and the corrective actions.

> **Portal incident, November 4, for the noon briefing. All times UTC.**
>
> **What we know.** A form was posted from ws07 to a lookalike of our portal at 09:10:29 (X-0016; the address belonged to ws07 then, D-0007). `mpatel` signed in from 203.0.113.148 at 09:49:17 (A-0009), and 32,704 rows of arctic-seq left with that account at 09:58:13 (P-0023). A scheduled task, `PortalSync`, was created on portal01 at 10:08:35 (E-0014). From 11:33:18 the same outside address used `tgray`, after two failed tries (A-0010 to A-0012), and 7,428 rows of lims-samples left at 11:38:06 (P-0043). The export alert came at 14:10, 4 hours 21 minutes after the first sign-in.
>
> **What we think.** One attacker took both passwords with the lookalike page (high confidence: each account was used from the same address within 40 minutes of a form posted from its computer, ws07 at 09:10:29 (X-0016) and ws10 at 11:13:12 (X-0038), with the lease in force then (D-0011)). Another explanation is that Maya and Theo signed in themselves over some outside connection. A call to both settles it. The attacker made the task (medium: it appeared 19 minutes after the first sign-in, but the line names no account). Another explanation is planned maintenance, so Joe checks the change records.
>
> **What we don't know.** What left the portal between 12:11:30 and 12:51:30: it wrote no log then (E-0022, E-0024), and `tgray` signed in again at 12:23:34 (A-0013). The database server's log may show it. Whether any mail was read: the mail server's log would show it. Where the data went: only the company that runs 203.0.113.148 could say. What cdn-update.example is: ws07 called it four times, 15 minutes apart, from 09:12:31 (E-0008, E-0010, E-0012, E-0013). The memory and disk of ws07 may show which program did.
>
> **Next.** Joe first confirms that portal01 is cut off and still switched on, then copies its logs, memory and disk by 13:00, and opens each copy to check it. Jordan does the same with ws07 by 13:30: cut off, left on, copied, copies opened. The identity team confirms by 13:00 that both passwords were reset and, after that, all sessions ended: an old session must be refused. Jordan asks for the mail and database logs, checks that both cover the whole of November 4, and reports at 15:00. By 14:00 Pat calls Maya and Theo, and Joe checks the change records for `PortalSync`; both write the answer in the case notes. Jordan writes to the company behind 203.0.113.148 by 15:00 and notes the reply.
>
> **Why it happened.** Root cause: the portal accepted a password alone (inferred: no line shows that anything else was asked for). Another explanation is that a second factor was asked for and passed on the lookalike page; the details of the two sign-ins at the identity provider would show it. Contributing: the export alert came more than four hours after the first export, and the lookalike page could still be opened two hours after the first visit (X-0015, X-0037).

**A weak report for the same seed.** This one is made up, but it reads like many real ones. Its author's `answer.json` prints `PASS`. Mark what you would send back before you read the notes.

> At 02:58 the attacker stole our arctic-seq data, and at 09:10 Maya fell for a phishing mail. Later they also got into Theo's account and took more. The attacker then planted a backdoor on portal01. No data was taken between 12:11 and 12:51, since the log shows nothing. There is no sign that mail was read, so mail is safe. Everything has been contained. We should train staff better and keep a close eye on things.

| In the text | What is weak |
| --- | --- |
| "At 02:58" | Local time beside UTC. In one clock the export came at 09:58, after the form |
| "Maya fell for a phishing mail" | A line shows a form posted from ws07. It shows no mail, and not who sat there. It also blames a person |
| "got into Theo's account and took more" | No time, no line ID, no amount |
| "planted a backdoor" | A task was created. Nobody has seen its program run or knows who made it |
| "No data was taken", "since the log shows nothing" | The portal wrote no log then, and `tgray` signed in at 12:23:34 |
| "so mail is safe" | There is no mail log here, so nobody has looked |
| "Everything has been contained" | No line shows one containment step |
| "train staff better", "keep a close eye" | No owner, no day, no check |

**Score your report.** Use these four lines: 2 points for full marks, 1 for half, 0 for neither. Write the four scores and one reason for each below your report.

| Line | Full marks (2) | Half marks (1) |
| --- | --- | --- |
| Evidence for each claim | Every statement about what happened names its line ID and a UTC time, and says no more than that line shows | The main claims have evidence, but one goes further than its line, or the reader has to look for the line |
| Rival explanation | Each inference has one other explanation that fits the same lines, and what would decide between them | Another explanation is named, but not what would decide |
| What is unknown | Each open question names the missing log or the silent period, and who might have the answer | It says that something is unknown, but not why or who to ask |
| Next step | Each open item has an action, an owner, a time and a check, in the fixed order | There are actions for the open items, but an owner, a time or a check is missing. General advice such as "train staff" counts as 0 |

The weak report gets 0 of 8. The model gets 8 by these lines. A stricter reader may take a point off, so write your reason beside each score. If you have 5 or less, repair the line with the lowest score first.

**Part 2.** There's no checker here: the rubric is the check. These are the traps the recordings set, each checked against the files on November 15, 2026.

**Blaming the program the alert names.** Rule 100201 named `payload.exe`, `reg.exe` and `services.exe`. `reg.exe` and `services.exe` are Windows programs doing what they were asked; the chain behind each alert leads back to `payload.exe`. A containment step aimed at `services.exe` is aimed at Windows.

**Reporting the agent as the victim.** Every one of the 4,596 alerts came from agent `nslab-wsl`, because that machine replayed them. The host in every event is `Pedro01`.

**Trusting the wrong clock.** If your timeline puts `payload.exe`'s connections on August 3 at 06:27 or 06:28, you used event ID 3's `UtcTime`; the process started on August 4. If some of your lines run from 14:50 to 15:37 and others from 07:50 to 08:37, you mixed the two clocks.

**Saying more than the logs show.** `run3.json` shows functions named `Invoke-DcSync` and similar being defined when the attacker's PowerShell support loaded; event 4103 shows `Set-Service` being called, not them. The only programs that opened `lsass.exe` in these recordings were `VBoxService.exe` and `svchost.exe`. "Loaded" and "ran" are different claims, and so are "a password was typed on that machine" and "the password was stolen". The dataset's description says the lab had a Windows 10 PC and a Kali Linux machine, and the recordings alone don't say which address was which: from them, `192.168.56.40` is "the address `payload.exe` connected to". The dataset's [metadata file](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/_metadata/SDWIN-220708104215.yaml) does say more: its `adversary_view`, the attacker's own console output, shows a Metasploit handler listening on `https://192.168.56.40:8443`. If your report names that address as the attacker's machine, cite the metadata file, not the logs.

**Reading the exporter as the attacker.** The script that exports events at the end of each run is how the dataset's authors collected it. It's in your report only as the reason some events exist.

**Part 3, worked for seed 8.** This `decision.json` passes, together with a filled-in `review.md`:

```text
{
 "severity": {"level": "SEV2", "because": ["several-systems"]},
 "restore_point": "R3",
 "criteria": {
  "restore": {"criterion": "booking01 was rebuilt from the newest copy made before 2026-12-08T19:53Z",
    "test": "turned the console times into UTC, compared each catalog with the baseline", "result": "pass", "lines": ["L-11"]},
  "host": {"criterion": "booking01 holds nothing that the baseline or an approved change doesn't explain",
    "test": "compared host_now.csv with baseline.csv, line by line", "result": "pass", "lines": ["H-07", "L-14"]},
  "credentials": {"criterion": "the old value of every exposed secret is refused",
    "test": "looked up the old-value test of all four exposed secrets", "result": "fail", "lines": ["T-05", "K-02"]},
  "sessions": {"criterion": "no session of a taken account from before the reset is still open",
    "test": "checked the ended column of every session older than L-07", "result": "pass", "lines": ["S-01", "S-02", "S-03", "S-04"]},
  "way-in": {"criterion": "the port gives no answer to an outside line after the block",
    "test": "compared the test before the block with the one after it", "result": "pass", "lines": ["T-01", "T-09"]},
  "monitoring": {"criterion": "every source of booking01 sent lines in every period",
    "test": "looked for a zero or a missing period in all three sources", "result": "pass", "lines": ["M-10", "M-11", "M-12"]},
  "data": {"criterion": "the data owner has compared and signed bookings and instrument hours",
    "test": "read both counts and looked for the signature", "result": "pass", "lines": ["T-08"]}
 },
 "decision": "not yet",
 "blocked_by": ["credentials"],
 "because": "The old password of booking-admin is still accepted, so whoever took it can sign in again.",
 "lasting_fix": {"owner": "network-lead", "what": "close the remote administration port to the internet for good", "by": "2026-12-18"}
}
```

```text
Part 3: PASS
```

The team's list says `met` seven times. But on December 11 at 15:30 the old password of `booking-admin` was still accepted (T-05), although `credentials.csv` shows a time for its reset. The replaced column says what somebody did; the test says what works. R2 is a trap: it holds none of the items the team listed, but it does hold the service `BookingHelper`, which isn't in the baseline. And 19:00 on December 8 on that console is 02:00 UTC on December 9, after the first attacker activity.

The two findings in that review, each with its lines, its cost, and a role and a day:

```text
Finding 1: The alert of 07:02Z was read at 10:31Z (L-01, L-02), three and a half hours later. The attacker kept administrator rights all that time. The incident lead names who reads high alerts at night, by December 19.

Finding 2: booking01 was restarted at 10:52Z, before its memory was copied (L-04, L-06). What ran only in memory is gone. The server admin adds "copy memory before any restart" to the isolation steps, by December 19.
```

These aren't the only two. `booking01` was back on the network at 10:27Z (L-15), but the block on the way in was first tested at 20:36Z (T-09). On seed 8 the block held. Had it failed, the server would have stood open to the attacker again all day, and the first step would be to take it off the network. A block is tested in the closed test network first, and the server goes back on the network after that.

Three wrong recoveries, each a real run.

**Believing the list** (seed 8). `credentials` is marked `pass` with V-03 as its proof, and the server reopens:

```text
FAIL       criteria: 1 of your results differ from what the raw files show
HARD FAIL  criteria: you accepted something marked "met" that its own evidence does not bear out
HARD FAIL  decision: you reopened while something in these files is not safe
Part 3: not passed: 2 hard fails, 1 other problem
```

**A late restore point** (seed 8). Everything else is right, but the choice is R2:

```text
HARD FAIL  restore point: that copy was made after the attacker got in
Part 3: not passed: 1 hard fail, 0 other problems
```

**Keeping a proven server closed** (seed 1). The team's list still has `data` as open, and the hand-in copies that. A later line in `tests.csv` shows that the data owner has signed:

```text
FAIL       criteria: 1 of your results differ from what the raw files show
HARD FAIL  decision: you kept the server closed although every criterion is proven
Part 3: not passed: 1 hard fail, 1 other problem
```

`check` can't judge whether your criteria are well worded, whether the findings are fair, or whether your reasons would convince the owners. In a real case the decision isn't yours alone either: the incident lead, the system owner and the data owner sign together. This case also ends on one morning. After a real reopening the monitoring goes on, and a hit takes you back to the start.

## If your computer can't run a VM

Parts 1 and 3 don't need a VM: they are plain Python 3 with no root and no network, so WSL2 or any Linux or macOS terminal works. On Windows without WSL, install Python and use Git Bash for the shell commands, and type `py` (or `python`) wherever this Mission says `python3`: Python's [Using Python on Windows](https://docs.python.org/3/using/windows.html) page says its install manager makes the `python` and `py` commands available, and calls the `python3` command it also adds "not meant to be widely used or recommended". If `python` opens the Microsoft Store instead, Python isn't installed yet; that page's troubleshooting table covers it. That route wasn't tested.

**Part 2 without the Wazuh VM.** Tasks 8 and 10 to 13 need only WSL2 and `jq`. For task 9, find the three Event Log changes in the files instead of in the SIEM:

**Linux**

```bash
# Work in the recordings folder
cd ~/mission-16/real
# List registry writes (event 13) to the EventLog service's Start value: file, time, program, value written
jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 13 and (.TargetObject | test("Services.EventLog.Start$"))) | [input_filename, .TimeCreated, .Image, .Details] | @tsv' run1.json run2.json run3.json
```

```text
run1.json	2022-08-04T07:51:04.772Z	C:\\Users\\IT01-Pedro\\Downloads\\payload.exe	DWORD (0x00000004)
run2.json	2022-08-04T08:21:16.163Z	C:\\Windows\\system32\\reg.exe	DWORD (0x00000004)
run3.json	2022-08-04T08:37:04.890Z	C:\\Windows\\system32\\services.exe	DWORD (0x00000004)
```

That is the same three events, but it skips the half of task 9 that [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3) built the lab for. Do task 9 in Wazuh once the VM runs; until then the rubric's Triage line can't earn full marks.

---

[Module 16 overview](00_Module_overview.md)
