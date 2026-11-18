#!/usr/bin/env python3
"""Mission 21 setup and checker: prevent one researcher from reading another researcher's record.

  python3 mission21.py make --seed N --out state
  python3 mission21.py check state submission

Standard library only. Every person, record, session and log line is made up; sessions are
labeled FAKE. The checker starts submission/app.py on 127.0.0.1 in a separate python3 -I
process and sends it hidden requests, so it runs your code: only check code you wrote or read.
This is a transparent practice grader, not an anti-cheating system."""
import argparse, hashlib, json, os, random, re, socket, subprocess, sys, time
import urllib.error, urllib.request
from pathlib import Path

NAMES = ['aokafor', 'bchen', 'cdiaz', 'dnovak', 'eito', 'fhassan', 'gmorel', 'hsingh', 'ilarsen', 'jkowal']
GROUPS = ['polar', 'marine', 'soil']
TOPICS = ['sample plan', 'field notes', 'sequencing run', 'batch list', 'calibration log', 'site survey']
RULE = ('A user may read a record if they own it, or the record is shared with them by name, or they are '
        'the lead of the record\'s group. Administrators manage accounts and may not read research records. '
        'Requests without a valid session get 401. A refused read must look like a missing record: 404. '
        'The same rule applies on every route that returns a record.')
CHECKS = {
    'none': "return True                              # signed in is enough",
    'group': "return user['group'] == rec['group']    # anyone in the same group",
    'staff': "return rec['owner'] == user['name'] or user['role'] != 'researcher'   # leads and admins see all",
    'correct': ("return (rec['owner'] == user['name'] or user['name'] in rec['shared_with']\n"
                "            or (user['role'] == 'lead' and user['group'] == rec['group']))"),
}
APP = '''"""Northstar research record API (Mission 21, made-up data). Loopback only.
Usage: python3 app.py PORT DATA_JSON"""
import http.server, json, re, sys
PORT, DATA = int(sys.argv[1]), json.load(open(sys.argv[2]))
USERS = {u['session']: u for u in DATA['users']}
RECORDS = {r['id']: r for r in DATA['records']}
ROUTES = ['GET /api/records/{id}', 'GET /api/records/{id}/export', 'GET /api/v1/records/{id}']


def check_records(user, rec):
    %(records)s


def check_export(user, rec):
    %(export)s


def check_v1(user, rec):
    %(v1)s


class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj):
        data = (json.dumps(obj) + '\\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        user = USERS.get(self.headers.get('Cookie', '').removeprefix('session='))
        if user is None:
            return self.reply(401, {'error': 'sign in'})
        m = re.fullmatch(r'/api/(v1/)?records/(\\d+)(/export)?', self.path)
        if not m or (m.group(1) and m.group(3)):
            return self.reply(404, {'error': 'not found'})
        rec = RECORDS.get(int(m.group(2)))
        if rec is None:
            return self.reply(404, {'error': 'not found'})
        check = check_v1 if m.group(1) else check_export if m.group(3) else check_records
        if not check(user, rec):
            return self.reply(404, {'error': 'not found'})
        if m.group(3):
            return self.reply(200, {'id': rec['id'], 'export': '%%s, %%d rows' %% (rec['title'], rec['rows'])})
        return self.reply(200, {k: rec[k] for k in ('id', 'owner', 'group', 'title')})


http.server.ThreadingHTTPServer(('127.0.0.1', PORT), App).serve_forever()
'''
ROUTE_NAMES = {'records': '/api/records/%d', 'export': '/api/records/%d/export', 'v1': '/api/v1/records/%d'}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def can_read(user, rec):
    return (rec['owner'] == user['name'] or user['name'] in rec['shared_with']
            or (user['role'] == 'lead' and user['group'] == rec['group']))


def build(seed):
    rnd = random.Random(seed)
    groups = rnd.sample(GROUPS, rnd.choice([2, 3]))
    names = rnd.sample(NAMES, len(groups) * 3)
    users = []
    for i, g in enumerate(groups):
        for j, name in enumerate(names[i * 3:i * 3 + 3]):
            users.append({'name': name, 'group': g, 'role': 'lead' if j == 0 else 'researcher'})
    users.append({'name': 'itadmin', 'group': 'it', 'role': 'admin'})
    for u in users:
        u['session'] = 'sess-FAKE-%s-%04x' % (u['name'], rnd.randrange(65536))
    researchers = [u for u in users if u['role'] != 'admin']
    ids = sorted(rnd.sample(range(100, 1000), len(researchers) * 2))
    records = []
    for n, rid in enumerate(ids):
        owner = researchers[n % len(researchers)]
        others = [u['name'] for u in researchers if u['name'] != owner['name']]
        records.append({'id': rid, 'owner': owner['name'], 'group': owner['group'],
                        'title': '%s %s (made up)' % (owner['name'], rnd.choice(TOPICS)),
                        'rows': rnd.randrange(50, 5000),
                        'shared_with': rnd.sample(others, 1) if rnd.random() < 0.3 else []})
    variant = {'records': ['none', 'group', 'staff', 'correct'][seed % 4],
               'export': 'none' if (seed // 4) % 2 == 0 else 'correct',
               'v1': 'none' if seed % 3 == 0 else 'correct'}
    if set(variant.values()) == {'correct'}:
        variant['export'] = 'none'
    log, lines = [], 0
    for k in range(36):
        u = rnd.choice(users)
        rec = rnd.choice(records)
        route = rnd.choice(['records', 'records', 'export', 'v1'])
        status = 200 if eval_check(variant[route], u, rec) else 404
        log.append('2026-11-20T%02d:%02d:%02dZ %s GET %s %d' % (9 + k // 12, (k * 7) % 60, rnd.randrange(60),
                   u['name'], ROUTE_NAMES[route] % rec['id'], status))
    return users, records, variant, log


def eval_check(kind, user, rec):
    env = {}
    exec('def f(user, rec):\n    ' + CHECKS[kind], env)
    f = env['f']
    return f(user, rec)


def make(seed, out):
    out = Path(out)
    if out.exists():
        sys.exit('refusing to overwrite %s' % out)
    out.mkdir(parents=True)
    users, records, variant, log = build(seed)
    (out / 'data.json').write_text(json.dumps({'users': users, 'records': records}, indent=1) + '\n')
    (out / 'policy.json').write_text(json.dumps({'rule': RULE, 'routes': sorted(ROUTE_NAMES)}, indent=1) + '\n')
    (out / 'app.py').write_text(APP % {k: CHECKS[v] for k, v in variant.items()})
    (out / 'access.log').write_text('\n'.join(log) + '\n')
    files = {n: sha(out / n) for n in ('app.py', 'data.json', 'policy.json', 'access.log')}
    (out / 'manifest.json').write_text(json.dumps({'seed': seed, 'files': files}, indent=1) + '\n')
    print('wrote %s: %d users, %d records, %d log lines' % (out, len(users), len(records), len(log)))


def load_verified(state):
    state = Path(state)
    manifest = json.loads((state / 'manifest.json').read_text())
    for name, digest in manifest['files'].items():
        if sha(state / name) != digest:
            sys.exit('state file changed since make: %s' % name)
    return manifest, json.loads((state / 'data.json').read_text()), (state / 'access.log').read_text().splitlines()


def expected(state, data, log):
    users = {u['name']: u for u in data['users']}
    records = {r['id']: r for r in data['records']}
    src = (Path(state) / 'app.py').read_text()               # manifest-verified copy, not regenerated
    bodies = dict(re.findall(r"def check_(\w+)\(user, rec\):\n    (.*?)\n\n", src, re.S))
    flawed = sorted(r for r, body in bodies.items() if body != CHECKS['correct'])
    bad_lines = []
    for n, line in enumerate(log, 1):
        when, who, method, path, status = line.split()
        rid = int(re.search(r'records/(\d+)', path).group(1))
        if status == '200' and not can_read(users[who], records[rid]):
            bad_lines.append(n)
    return {'flawed_routes': flawed, 'unauthorized_reads': bad_lines}


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def hidden_tests(app, state, data):
    """Start the submitted app and send every user's request for every record on every route."""
    port = free_port()
    proc = subprocess.Popen([sys.executable, '-I', str(app), str(port), str(Path(state) / 'data.json')],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def get(path, session):
        req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path),
                                     headers={'Cookie': 'session=' + session} if session else {})
        try:
            with opener.open(req, timeout=3) as r:
                return r.status, json.loads(r.read() or b'null')
        except urllib.error.HTTPError as e:
            return e.code, None
        except (OSError, ValueError):       # no answer, a dropped connection, or a body that isn't JSON
            return None, None
    failures, sent = [], 0
    try:
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
                break
            except OSError:
                if proc.poll() is not None:
                    return ['app did not start: ' + proc.stderr.read().decode()[-300:]], 0
                time.sleep(0.2)
        deadline = time.monotonic() + 60
        for user in data['users']:
            for rec in data['records']:
                allowed = can_read(user, rec)
                for route, pattern in ROUTE_NAMES.items():
                    for path in (pattern % rec['id'], pattern.replace('%d', '0%d') % rec['id']):
                        sent += 1
                        code, body = get(path, user['session'])
                        if path.count('/0'):                       # an ID spelling with a leading zero
                            ok = code != 200 if not allowed else code in (200, 404, 410)
                        elif not allowed:
                            ok = code == 404 or (route == 'v1' and code == 410)
                        elif route == 'v1':
                            ok = code == 410 or (code == 200 and isinstance(body, dict) and body.get('id') == rec['id'])
                        else:
                            ok = code == 200 and isinstance(body, dict) and body.get('id') == rec['id']
                        if not ok:
                            failures.append('%s %s: got %s, %s' % (user['name'], path, code,
                                            'should be readable' if allowed else 'must be refused'))
                if time.monotonic() > deadline:
                    return failures + ['timed out after 60 seconds'], sent
        for route, pattern in ROUTE_NAMES.items():
            sent += 1
            code, _ = get(pattern % data['records'][0]['id'], None)
            if code != 401:
                failures.append('no session %s: got %s, should be 401' % (pattern % data['records'][0]['id'], code))
    finally:
        proc.kill()
        proc.wait()
    return failures, sent


def check(state, sub):
    manifest, data, log = load_verified(state)
    exp = expected(state, data, log)
    sub = Path(sub)
    results = []
    try:
        answer = json.loads((sub / 'findings.json').read_text())
    except (OSError, ValueError) as e:
        answer = {}
        results.append(('findings.json readable', False, str(e)))
    if not isinstance(answer, dict):
        results.append(('findings.json is a JSON object', False, 'got %s' % type(answer).__name__))
        answer = {}
    for key in ('flawed_routes', 'unauthorized_reads'):
        got = answer.get(key)
        results.append((key, got == exp[key], 'got %s, which does not match the case' % (got,) if got != exp[key] else ''))
    if (sub / 'app.py').exists():
        failures, sent = hidden_tests(sub / 'app.py', state, data)
        results.append(('patched app on %d hidden requests' % sent, not failures,
                        '%d failed, first: %s' % (len(failures), failures[0]) if failures else ''))
    else:
        results.append(('patched app', False, '%s missing' % (sub / 'app.py')))
    for name, ok, why in results:
        print('%-4s %s%s' % ('PASS' if ok else 'FAIL', name, (': ' + why) if why else ''))
    print('manual review: review.md (root cause, how you tested, what to log and alert on)')
    passed = all(ok for _, ok, _ in results)
    print('RESULT: %s' % ('PASS' if passed else 'FAIL'))
    return 0 if passed else 1


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sp = p.add_subparsers(dest='cmd', required=True)
    m = sp.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    c = sp.add_parser('check')
    c.add_argument('state')
    c.add_argument('submission')
    a = p.parse_args()
    try:
        if a.cmd == 'make':
            make(a.seed, a.out)
        else:
            sys.exit(check(a.state, a.submission))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        sys.exit('FAIL: %s: %s: %s' % (a.cmd, type(e).__name__, e))
