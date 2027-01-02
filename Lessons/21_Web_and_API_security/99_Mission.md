# Mission 21: Prevent one researcher from reading another researcher’s record

Module 21: Web and API security

## Briefing

The web review found that Northstar's record API answered "which record?" without always asking "may this person see it?" [Broken access control](21-03_broken-access-control.md) (Lesson 21.3) fixed one copy of that API. The real service is bigger: it serves records through a main route, an export route and a version 1 route kept for an old client, and each route was written by a different person at a different time. Dana (`dana`) has written the sharing rule down. Your job is to find which routes break it, show from the access log which reads already broke it, and fix the service so every route enforces the rule and nothing more.

This is a new, seed-generated training case. Every user, group, record, session and log line is made up; sessions are labeled `FAKE`. Each seed has its own users and records and one of 15 combinations of check functions across the three routes (seeds 24 apart get the same combination), so a new seed usually means different broken routes. The service runs only on `127.0.0.1` on your own computer. Testing it is fine because it's your lab copy; testing anyone else's application needs written authorization first.

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

- Work through [The browser security model](21-01_browser-security.md) (Lesson 21.1), [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2), [Broken access control](21-03_broken-access-control.md) (Lesson 21.3), [API inventory and design](21-08_api-design.md) (Lesson 21.8) and [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). The other Module 21 lessons help with the review notes.
- Allow 60 to 90 minutes. Work in WSL2 Ubuntu 24.04 or a Linux VM with Python 3.10 or later and curl; only the standard library is needed. Nothing here needs `sudo` or changes your system, and the service listens only on `127.0.0.1`, so no snapshot is needed.
- Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3 (on November 13, 2026 the reference examiner passed seeds 1 to 42 and 124 with this script) and on Kali Rolling with Python 3.13.12 and 3.13.18. The same seed produces the same case. On Windows 11 with Python 3.14.5, the `make` and `check` commands were also run from PowerShell (November 12, 2026); see the last section.

The complete setup and checker script is printed here, byte-identical to the tested file. Make the folder with `mkdir -p ~/m21lab/mission`, save the script there as `mission21.py`, and read it before you run it. It's a transparent practice grader, not an anti-cheating system: the rule is in `can_read` and the hidden requests are built in `hidden_tests`, so reading those before your attempt defeats the exercise. The checker starts your `app.py` in a separate `python3 -I` process on a free loopback port and sends it requests, so it runs your code; only check code you wrote or read.

```python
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
```

## Your tasks

1. **Generate and verify the case.** Purpose: get your own case and prove its files are the ones `make` wrote. Run `python3 mission21.py make --seed N --out state`, where N is any whole number you choose (the seed: the same seed always makes the same case). Check every file listed in `state/manifest.json`, a checksum file with each state file's SHA-256 digest, as the seed-8 helper block below does, and don't edit anything in `state`. Expected: one `wrote state: ...` line, then `all OK`. If `make` says `refusing to overwrite state`, the folder already exists: remove it with `rm -rf state` or use another `--out` name. If a digest doesn't match, delete `state` and make it again.
2. **Write the rule as a matrix.** Read `policy.json` and `data.json`. For every user and every record, write down whether the rule allows the read. Include the administrator and the records shared by name. This is your expected authorization matrix. Purpose: you know the right answer for every request before you send it. Expected: every user can read the two records they own, each lead can read all six records of their group, and the administrator's row allows nothing. If a row breaks one of those, reread the rule's three clauses and the record's `shared_with` list.
3. **Test every route.** Start the supplied service with `python3 state/app.py PORT state/data.json`, using a free port, and send requests with each user's fake session cookie, written exactly as `session=VALUE` with the `session` value from `data.json`. For each route in `policy.json`, decide whether it ever returns a record the rule forbids. Use curl (with `--noproxy '*'`), a script or an intercepting proxy; the block after the seed-8 first look shows how to start, query and stop the service. Purpose: find every route that breaks the rule, including side doors. Expected: a correct route matches your matrix in every cell (200 where allowed, 404 where refused); one refused cell that returns 200 makes the route flawed. If a request you expect to work gets 401, check the cookie as described after that block.
4. **Read the access log.** `access.log` records reads from before the review. List the line numbers, counting from 1, where a read returned 200 but the rule forbids it. Purpose: these are reads that already happened, which is what an incident responder needs. Expected: a sorted list with no 404 lines on it. Every line on your list should come from a route on your flawed list, because a correct route never returned a forbidden record; if one doesn't, recheck that cell of your matrix.
5. **Fix the service.** Write `submission/app.py` with the same command line and routes. Every route must enforce the rule, refused reads must return 404 (the retired version 1 route may return 410 to everyone instead), requests without a session must get 401, and every read the rule allows must still work. Purpose: enforce the rule on the server in one place. Expected: `check` prints `PASS patched app on N hidden requests`. If it doesn't, the line names the first failing request: start your app as in the task 3 example and replay that request with curl.
6. **Write the review.** Purpose: give the developers and the SOC what they need to act. In `submission/review.md`, give the root cause, how you tested, what you did not test, what the service should log and alert on, and a re-test request to the developers that names the requests to repeat after their fix. Expected: someone who hasn't seen your terminal could repeat your tests from it. If you can't name what you didn't test, list inputs the checker never sends, such as other HTTP methods, query strings or a malformed cookie.

Every example below uses seed 8. The first two blocks generate the case, check the manifest, list the users, and show each route's check function and the start of the log. The first block deletes `state`, `submission` and any `short-*` folders in `~/m21lab/mission`, so run the seed-8 examples before you make your own case in task 1, not after:

**Linux**

```bash
# Work in the Mission folder and delete any earlier state, submission and short-* folders
cd ~/m21lab/mission && rm -rf state submission short-*
# Generate the seed-8 case into the state folder
python3 mission21.py make --seed 8 --out state
```
```text
wrote state: 7 users, 12 records, 36 log lines
```

**Linux**

```bash
# Work in the Mission folder
cd ~/m21lab/mission
# Run a short Python program: check every file's SHA-256 against state/manifest.json, then list each user's name, role and group
python3 - <<'PY'
import hashlib, json
from pathlib import Path
s = Path('state')
files = json.loads((s / 'manifest.json').read_text())['files']
bad = [n for n, d in files.items() if hashlib.sha256((s / n).read_bytes()).hexdigest() != d]
print('manifest: %d files, %s' % (len(files), 'all OK' if not bad else 'MISMATCH ' + ', '.join(bad)))
for u in json.loads((s / 'data.json').read_text())['users']:
    print('  %-8s %-10s %s' % (u['name'], u['role'], u['group']))
PY
# Show each route's check function: the def line and the line after it (-A1)
grep -A1 '^def check_' state/app.py
# Show the first three lines of the access log
head -3 state/access.log
```
```text
manifest: 4 files, all OK
  cdiaz    lead       marine
  dnovak   researcher marine
  aokafor  researcher marine
  hsingh   lead       soil
  bchen    researcher soil
  fhassan  researcher soil
  itadmin  admin      it
def check_records(user, rec):
    return True                              # signed in is enough
--
def check_export(user, rec):
    return True                              # signed in is enough
--
def check_v1(user, rec):
    return (rec['owner'] == user['name'] or user['name'] in rec['shared_with']
2026-11-20T09:00:44Z cdiaz GET /api/records/686/export 200
2026-11-20T09:07:32Z aokafor GET /api/v1/records/877 404
2026-11-20T09:14:09Z bchen GET /api/records/339/export 200
```

Seed 8 has two groups with a lead and two researchers each, plus an administrator. Two of the three check functions return `True` for anyone signed in. The third looks like the rule, but don't trust a first line: test it. The first log line is already suspicious: `cdiaz` exported record 686, and you'll need `data.json` to say whether the rule allows that. (`grep -A1` prints each matching line plus the line after it, and `--` separates the matches.)

This block shows task 3's mechanics on seed 8. It starts the service in the background (`&`), keeps its process ID from `$!`, waits until it answers, reads the first user's session from `data.json` (`cdiaz`'s, for seed 8), then sends the request from log line 1, record 686's export, with that cookie (`-b` sends it as the `Cookie` header) and once more with no cookie. `-w '%{http_code}\n'` prints the status code after the body. The last line stops the service:

**Linux**

```bash
# Work in the Mission folder
cd ~/m21lab/mission
# Start the supplied service on port 21901 in the background
python3 state/app.py 21901 state/data.json &
# Keep its process ID
APP_PID=$!
# Wait until it answers: up to 50 tries, 0.2 s apart
for i in $(seq 50); do curl --noproxy '*' -s -o /dev/null http://127.0.0.1:21901/ && break; sleep 0.2; done
# Keep the first user's fake session value from data.json
S=$(python3 -c "import json; print(json.load(open('state/data.json'))['users'][0]['session'])")
# Export record 686 with that session cookie (-b sends it), printing the status after the body
curl --noproxy '*' -s -w '%{http_code}\n' -b "session=$S" http://127.0.0.1:21901/api/records/686/export
# Export the same record with no session at all
curl --noproxy '*' -s -w '%{http_code}\n' http://127.0.0.1:21901/api/records/686/export
# Stop the service and wait for it to exit
kill $APP_PID; wait $APP_PID 2>/dev/null
```
```text
{"id": 686, "export": "aokafor field notes (made up), 1264 rows"}
200
{"error": "sign in"}
401
```

The real run printed record 686's export and `200` for the first request, and `{"error": "sign in"}` and `401` for the second. Seed 8's export route answers any signed-in user, so that 200 alone doesn't tell you whether `cdiaz` may read record 686, which `aokafor` owns; your matrix from task 2 does. If Python prints `Address already in use`, another program has port 21901: use another port from 21901 to 21999 in every line. If curl prints a proxy error, a `--noproxy '*'` is missing. If a request with a cookie gets 401, send exactly one cookie, `session=VALUE`: this teaching app compares the whole `Cookie` header, so a browser or proxy that adds a second cookie gets 401, where a real framework would split the header into separate cookies.

## What to hand in

In `submission/`:

- `findings.json` with two keys: `flawed_routes`, a sorted list of route names from `policy.json` (`records`, `export`, `v1`) that return any record the rule forbids; and `unauthorized_reads`, a sorted list of the log line numbers from task 4.
- `app.py`, the fixed service.
- `review.md`, your review notes.

Here's what the checker says when there's nothing to grade. The folder `submission-empty` doesn't exist, so every file in it is missing:

**Linux**

```bash
# Work in the Mission folder
cd ~/m21lab/mission
# Run the checker on a submission folder that doesn't exist, to see what it says when there's nothing to grade
python3 mission21.py check state submission-empty
```
```text
FAIL findings.json readable: [Errno 2] No such file or directory: 'submission-empty/findings.json'
FAIL flawed_routes: got None, which does not match the case
FAIL unauthorized_reads: got None, which does not match the case
FAIL patched app: submission-empty/app.py missing
manual review: review.md (root cause, how you tested, what to log and alert on)
RESULT: FAIL
```

The checker doesn't print the expected answers. It does tell you which part failed and, for the service, the first failing request.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-21` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-21` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

Run `python3 mission21.py check state submission`. It checks `findings.json` exactly, then starts your `app.py` and sends every user's request for every record on every route, each with the normal ID and the same ID with a leading zero, plus requests with no session.

If the state folder can't be used (it's missing, or a file in it is missing or isn't valid JSON), `check` stops with one line that starts with `FAIL:` and exit status 1, such as `FAIL: check: FileNotFoundError: [Errno 2] No such file or directory: 'nostate/manifest.json'`; if `findings.json` is valid JSON but not an object, its first line reads `FAIL findings.json is a JSON object: got list` (or the type you gave).

Allowed reads must return the record; refused reads must return 404; the version 1 route may answer 410 instead; a leading-zero ID must never return a record the user may not read. A request your app doesn't answer, or answers with something other than a JSON object, counts as a failure for that request; if the first failure says `got None`, your app didn't answer within 3 seconds or crashed, so start it yourself as in task 3 and send that request with curl to see the error.

The checker runs your app with `python3 -I`, isolated mode: Python ignores `PYTHON*` environment variables and your user's site-packages and doesn't put the script's own folder on the import path, so `app.py` can't import a module saved next to it. Keep the fix in one file that uses only the standard library.

`review.md` isn't graded automatically. Ask a reviewer to check it, or check it yourself, for a root cause that names the per-route checks, a test that covers every user, record and route, a list of what you didn't test, logging of refused reads with user, record and route, and a re-test request.

When you've finished, compare with the course's reference examiner on the same seed-8 case. You don't have its script, `reference-solve.py`, and it isn't printed on this page; its commands are shown with their real output for comparison, not as a block to run:

```
cd ~/m21lab/mission
python3 reference-solve.py state submission
python3 mission21.py check state submission
cat submission/findings.json
grep -A4 '^def can_read' submission/app.py
```
```text
wrote submission/app.py submission/findings.json submission/review.md
PASS flawed_routes
PASS unauthorized_reads
PASS patched app on 507 hidden requests
manual review: review.md (root cause, how you tested, what to log and alert on)
RESULT: PASS
{"flawed_routes": ["export", "records"], "unauthorized_reads": [3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 17, 21, 23, 24, 26, 27, 29, 30, 35]}
def can_read(user, rec):
    """The policy: owner, named share, or lead of the record's group. Nothing else."""
    return (rec['owner'] == user['name'] or user['name'] in rec['shared_with']
            or (user['role'] == 'lead' and user['group'] == rec['group']))

```

The reference passes all 507 hidden requests on seed 8. Its findings: the main and export routes are broken, and 19 of the 36 log lines are reads the rule forbids. Its fix adds one `can_read` function that implements Dana's rule and makes all three routes call it, so the rule lives in one place.

These shortcuts were tried against the same seed, also shown with their real output rather than as a block to run. Each passed the findings checks and failed the service check (`grep -E 'FAIL|RESULT'` keeps only the FAIL and RESULT lines, so the PASS lines aren't shown):

**Linux**
```
# Go to the Mission folder
cd ~/m21lab/mission
# Write three versions of the app, each taking one shortcut
python3 - <<'PY'
import re, shutil
from pathlib import Path
src = Path('state/app.py').read_text()
good = Path('submission/app.py').read_text()
cases = {
    'unchanged': src,
    'main-only': (re.sub(r"(def check_records\(user, rec\):\n)    .*\n", r"\1    return can_read(user, rec)\n",
                         good.split('def check_export')[0]) + 'def check_export' + src.split('def check_export')[1]),
    'owner-only': re.sub(r"(def check_\w+\(user, rec\):\n)    return can_read\(user, rec\)\n",
                         r"\1    return rec['owner'] == user['name']\n", good),
}
for name, code in cases.items():
    shutil.rmtree('short-' + name, ignore_errors=True)
    shutil.copytree('submission', 'short-' + name)
    Path('short-' + name, 'app.py').write_text(code)
PY
# Check each version and keep only the FAIL and RESULT lines
for n in unchanged main-only owner-only; do
  echo "--- $n"; python3 mission21.py check state short-$n | grep -E 'FAIL|RESULT'
done
```
```text
--- unchanged
FAIL patched app on 507 hidden requests: 252 failed, first: cdiaz /api/records/339: got 200, must be refused
RESULT: FAIL
--- main-only
FAIL patched app on 507 hidden requests: 126 failed, first: cdiaz /api/records/339/export: got 200, must be refused
RESULT: FAIL
--- owner-only
FAIL patched app on 507 hidden requests: 27 failed, first: cdiaz /api/records/191: got 404, should be readable
RESULT: FAIL
```

- **Unchanged:** correct findings don't fix anything. 252 of the 507 hidden requests, about half, got back a record the rule forbids.
- **Main route only:** the export route is still a side door, and it returned the same record. Fixing only the route you tested first is an easy way to fail this mission.
- **Owner only:** strict enough to stop every leak, and wrong. Leads can no longer read their group's records and named shares stop working, so 27 requests for reads the rule allows now get 404. A fix that refuses everything isn't the rule.

## If your computer can't run a VM

The Mission itself needs no VM: the script uses only Python's standard library and listens only on `127.0.0.1`. If you have Python 3.10 or later on Windows, you can run it in PowerShell. Save the script as `mission21.py` in a folder of your own and type `py` wherever this page says `python3`:

```
py mission21.py make --seed 8 --out state
py mission21.py check state submission
```

On the Windows 11 test PC, `make --seed 8` printed the same line as on Linux, `wrote state: 7 users, 12 records, 36 log lines`, and `check` against an empty folder printed the same four FAIL lines, with `\` in the paths. Python's error message in the first line quotes the file name with each backslash written twice, so expect `\\` there. That is all that was tested on Windows: `check` was not run there against a finished `app.py`, so if the hidden-request test behaves differently for you, fall back to WSL2. The helper blocks on this page that use `cat`, `grep` and `<<'PY'` are Linux shell; on Windows, read their printed output here instead of running them.

If you have no Python at all, do the Mission on paper. Read the printed script, the seed-8 outputs above and the reference's notes. Then do tasks 2 and 4 by hand for seed 8 from the user list and log lines shown, using the rule in the script's `RULE` text: for each of the three log lines printed above, decide whether the rule allows the read, and write down which data you'd need from `data.json` to be sure. Then compare with the reference's `unauthorized_reads` list printed above: line 3 is on it, and lines 1 and 2 aren't. Finally, write the `can_read` function you'd add, and list the routes it must be called from. Compare your function with the reference's, and explain in two sentences why "owner only" fails the rule.

---

[Module 21 overview](00_Module_overview.md)
