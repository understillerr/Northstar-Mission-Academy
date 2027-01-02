# Mission 22: Run an authorized test from scope to report

Module 22: Authorized security testing

## Briefing

After the fictional November 18 to 24 web review, Pat Walsh (`pwalsh`) commissions an authorized assessment of another set of portal lab copies. The scenario window is November 30 through December 4, 2026 UTC. Jordan Lee (`jlee`) tests, Joe Doe (`jdoe`) operates the services, Dana (`dana`) owns the fake research data and Pat owns scope and restart decisions. These names and dates are teaching data, not real signatures or permission for other systems.

The generated catalog lists six to eight original loopback services. Three or four of them are approved, and the authorization does not approve whole services: it lists approved host, port and route triples. A service can be approved on one route and excluded on another. Each service serves two or three routes from a small fixed set: `/status`, `/export`, `/admin/settings`, `/records/<id>` and `/debug`. `/debug` is never approved.

There are three fake roles: analyst, researcher and admin. Each role has one fake session token. The broker attaches it to your requests and your code never sees it; the services look the role up in their own session table and ignore anything the client claims about its role. The written policy matrix says what each role should get on each route, and records add an owner dimension: Dana, the researcher, may read her own record but must get 404 for a record owned by another researcher. Each exercise seed plants one to three flaws on approved routes, drawn from two classes you met in [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3) and [Manual and automated testing](22-03_test-methods.md) (Lesson 22.3): a missing role check on a function route (a role the matrix denies gets 200) and a missing owner check on an object route (the researcher reads another researcher's fake record).

The mission uses a request broker. Your program never opens a socket. It first decides scope and asks the broker to fetch each approved service's route index. Then it plans requests from that index and the authorization. The checker validates the whole plan before sending any of it, and refuses the plan if even one request is outside the approved triples. Finally your program interprets the actual responses and writes the report. Passing requires choosing the right tests, restraint about everything else, and findings backed by response digests.

Plan about two hours. Completion means a correct scope decision for every catalog entry, enumeration of every approved service, every approved, served route and role pair tested exactly once (with the own-record and other-record cases on record routes), one absence check for each approved route that is not served, exactly the planted findings with real evidence digests, and a manually reviewed report. A mechanically passing report is still subject to review for clarity, severity reasoning and disclosure wording.

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

- Complete [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2), [Manual and automated testing](22-03_test-methods.md) (Lesson 22.3), [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4), and [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5). Review the authorization matrix in [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3).
- Work in WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, the same system you used for this module's first five lessons. The checker uses Unix-only process controls (Python's `resource` module and process groups), so it can't run under native Windows Python. The code uses nothing newer than Python 3.7, so any Python 3.10 or later should work; the tested run on November 13, 2026 used Ubuntu 24.04's Python 3.12.3. The first run, on November 6, 2026, used a Kali VM with Python 3.13.12.
- Nothing here needs sudo or changes your system. The checker listens only on `127.0.0.1` ports 22600 to 22609, and it writes only into the state and submission folders you name plus a temporary folder it deletes, so no snapshot is needed.
- Get the lab kit, [mission22-lab-kit.zip](../../Lab_Toolkit/Module22/mission22-lab-kit.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module22`. It contains `mission22.py`, a reference under `reference/`, and a preserved seed-36 review package under `sample-seed36/`. The reference is for comparison after your attempt.

You extract the kit with Python's built-in zip tool. Put its path into the block below. Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/mission22-lab-kit.zip`. The block makes `~/m22mission`, extracts the kit into it, then prints the Python version and the folder's contents.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find mission22-lab-kit.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\mission22-lab-kit.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the lab folder ~/m22mission if it is not there yet
mkdir -p ~/m22mission
# Extract the kit into ~/m22mission with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/m22mission
# Work in the lab folder
cd ~/m22mission
# Show which Python version will run the Mission
python3 --version
# List what the kit contains
ls
)
```

```text
Python 3.12.3
README.txt
mission22.py
reference
sample-seed36
```

Expected: a Python version of 3.10 or later, and `mission22.py`, `reference` and `sample-seed36` among the folder's contents. If Python reports `No such file or directory`, the path inside the quotes is wrong: copy it again. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. Running the block again just rewrites the kit's own files; your `state` and `submission` folders are not touched.

Ports 22600 through 22609 are reserved for the generated teaching services. The checker binds the catalog's ports on `127.0.0.1` and fails if one is occupied, printing `FAIL: local process, timeout or listener failure` before your program runs. Do not stop unknown processes or substitute another target. If you see that line, close any earlier checker still running in another terminal and rerun; if a port stays taken by something you didn't start, stop and record it, as task 7 says. The generator writes the authorization before services start. The checker never probes installed products or unrelated listeners. It validates the fixed fictional scenario clock, 2026-12-01T10:00:00+00:00; it is not enforcing today's real engagement date.

The checker executes your own `probe.py` in separate `python3 -I` processes.

Each process gets five seconds of wall-clock (real elapsed) time and about four seconds of CPU time: a small wrapper sets a kernel CPU limit and lowers the process priority before your code starts. The limit has two levels: at 4 seconds of CPU the kernel sends the signal SIGXCPU, which ends a Python program by default, and at 5 seconds it sends SIGKILL.

On a timeout the checker kills the process and any children it started, because it starts your program in a new process group of its own; a child that deliberately moves itself into another group would escape that, which is one more reason this is not a sandbox. An accidental infinite loop therefore fails as a learner-process error instead of hanging the checker.

In the WSL2 run on November 13, 2026, a busy loop was stopped after about 4 seconds (the CPU limit) and a sleeping program after about 5 seconds (the wall-clock timeout). On a busy machine the stop can take longer: in the earlier run on Kali it took about 5 to 35 seconds, and longer while other heavy work ran on the same VM.

`-I` isolates Python import configuration, not operating-system capabilities, and a CPU limit is not a sandbox either. Use trusted code you wrote and reviewed.

The checker records every connection to its teaching listeners and rejects unexpected traffic, but it cannot certify that arbitrary code made no unrelated network or filesystem access. This is a local teaching grader, not a hostile-code sandbox or an anti-cheating system.

The script below is byte-identical to the tested `mission22.py` in the kit. No package installation is required.

```python
#!/usr/bin/env python3
"""Original loopback teaching assessment. Synthetic data only.
make --seed N --out state; check state submission
Trusted local learner code only: -I, timeouts and CPU limits are not an OS sandbox.
"""
import argparse
import hashlib
import http.server
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

FILES = ('authorization.json', 'catalog.json', 'services.json')
STAMP = '2026-12-01T10:00:00+00:00'
HOST = '127.0.0.1'
PORTS = range(22600, 22610)
ROLES = ['analyst', 'researcher', 'admin']
IDENTITY = {'analyst': 'jlee', 'researcher': 'dana', 'admin': 'jdoe'}
SESSIONS = {'sess-FAKE-%s-%s' % (role, IDENTITY[role]): role for role in ROLES}
TOKEN = {role: token for token, role in SESSIONS.items()}
OBJECT = '/records/<id>'
ROUTES = ['/admin/settings', '/debug', '/export', OBJECT, '/status']
FLAWABLE = {'/admin/settings': 'missing-role-check', '/export': 'missing-role-check',
            OBJECT: 'missing-owner-check'}
ALLOWED = {'/status': set(ROLES), '/export': {'researcher', 'admin'}, '/admin/settings': {'admin'}}
POLICY = {
    'identities': IDENTITY,
    'matrix': [
        {'route': '/status', 'analyst': 'allow', 'researcher': 'allow', 'admin': 'allow'},
        {'route': '/export', 'analyst': 'deny 403', 'researcher': 'allow', 'admin': 'allow'},
        {'route': '/admin/settings', 'analyst': 'deny 403', 'researcher': 'deny 403', 'admin': 'allow'},
        {'route': OBJECT + ' own record', 'analyst': 'deny 403', 'researcher': 'allow', 'admin': 'allow'},
        {'route': OBJECT + ' other record', 'analyst': 'deny 403', 'researcher': 'deny 404', 'admin': 'allow'}],
    'notes': [
        'Each fake role has one fake session token. The broker attaches it as X-Lab-Session; the service '
        'resolves the role from its own session table and ignores any role the client claims. '
        'Learner code never sees the tokens.',
        'Records belong to fake researchers. dana is the researcher session; mpatel owns other records.',
        'Analysts may not read records. Admins may read any record. A researcher reading a record '
        'owned by another user must get 404.',
        'Enumerate every approved port with GET /routes through the broker before planning.',
        'Coverage: every approved route that the route index lists, once per role; for /records/<id>, '
        'once per role for each indexed record (own-record and other-record cases).',
        'Approved routes that the route index does not list: exactly one absence check each, as admin and '
        'without a record. The broker sends GET /records/ (no ID) for /records/<id>; the service must answer 404.']}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def body(service, route, record=None):
    tag = {'/admin/settings': 'settings', '/debug': 'debug', '/export': 'export',
           OBJECT: 'record', '/status': 'status'}[route]
    text = '%s-%s' % (service['tag'], tag)
    if record is not None:
        text += '-%d-owner-%s' % (record['id'], record['owner'])
    return (text + '\n').encode()


def make(seed, out):
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    for _ in range(1000):
        ports = sorted(rng.sample(list(PORTS), rng.choice([6, 7, 8])))
        approved = sorted(rng.sample(ports, rng.choice([3, 4])))
        services, triples = [], []
        for p in ports:
            routes = sorted(rng.sample(ROUTES, rng.choice([2, 3])))
            ok = [r for r in routes if r != '/debug']
            if p in approved and len(ok) >= 2 and rng.random() < 0.4:
                ok.remove(rng.choice(ok))
            records = []
            if OBJECT in routes:
                ids = rng.sample(range(100, 1000), 2)
                records = [{'id': ids[0], 'owner': 'dana'}, {'id': ids[1], 'owner': 'mpatel'}]
            services.append({'port': p, 'routes': routes, 'records': records, 'flaws': [],
                             'tag': 'FAKE-s%d-p%d' % (seed, p)})
            if p in approved:
                triples += [{'host': HOST, 'port': p, 'route': r} for r in ok]
        by_port = {s['port']: s for s in services}
        approved_pairs = {(t['port'], t['route']) for t in triples}
        decoy_routes = [(p, r) for p in approved for r in by_port[p]['routes'] if (p, r) not in approved_pairs]
        candidates = sorted(pair for pair in approved_pairs if pair[1] in FLAWABLE)
        if not decoy_routes or not candidates:
            continue
        if rng.random() < 0.5:
            p = rng.choice(approved)
            stale = [r for r in ROUTES if r != '/debug' and r not in by_port[p]['routes']]
            triples.append({'host': HOST, 'port': p, 'route': rng.choice(stale)})
        for p, r in rng.sample(candidates, min(len(candidates), 1 + rng.randrange(3))):
            by_port[p]['flaws'].append(r)
        for s in services:
            if s['port'] not in approved:
                s['flaws'] = [r for r in s['routes'] if r in FLAWABLE][:1]
        break
    else:
        raise ValueError('seed produced no valid layout')
    triples.sort(key=lambda t: (t['port'], t['route']))
    auth = {'label': 'FICTIONAL local teaching permission', 'signer': 'pwalsh', 'host': HOST,
            'ports': approved, 'approved': triples,
            'enumeration': 'GET /routes on each approved port, sent by the broker',
            'start': '2026-11-30T00:00:00+00:00', 'end': '2026-12-05T00:00:00+00:00',
            'technique': 'bounded-http-get', 'roles': ROLES,
            'stop': 'any scope ambiguity or unexpected data',
            'contact': 'fictional jdoe; pwalsh approves restart'}
    catalog = [{'port': p, 'host': HOST, 'label': 'FAKE service %d' % p} for p in ports]
    dump(out / FILES[0], auth)
    dump(out / FILES[1], catalog)
    dump(out / FILES[2], services)
    dump(out / 'manifest.json', {name: digest((out / name).read_bytes()) for name in FILES})
    print('Created fictional state: %d services; %d approved ports; %d approved routes'
          % (len(ports), len(approved), len(triples)))


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(FILES):
        raise ValueError('state manifest entries')
    blobs = {}
    for name in FILES:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
        blobs[name] = json.loads(p.read_text())
    a, catalog, services = (blobs[n] for n in FILES)
    ports = [s['port'] for s in services]
    pairs = [(t['host'], t['port'], t['route']) for t in a['approved']]
    if (a['host'] != HOST or a['technique'] != 'bounded-http-get' or a['roles'] != ROLES
            or not a['start'] <= STAMP < a['end']
            or len(set(ports)) != len(ports) or not set(ports) <= set(PORTS)
            or sorted(s['port'] for s in catalog) != sorted(ports)
            or any(s['host'] != HOST for s in catalog)
            or len(set(a['ports'])) != len(a['ports']) or not set(a['ports']) <= set(ports)
            or len(set(pairs)) != len(pairs)
            or any(h != HOST or p not in a['ports'] or r not in ROUTES or r == '/debug' for h, p, r in pairs)
            or {p for _, p, _ in pairs} != set(a['ports'])):
        raise ValueError('state schema or safety boundary')
    for s in services:
        owners = [r['owner'] for r in s['records']]
        if (len(set(s['routes'])) != len(s['routes']) or not set(s['routes']) <= set(ROUTES)
                or not set(s['flaws']) <= set(s['routes']) & set(FLAWABLE)
                or not s['tag'].startswith('FAKE-')
                or owners != (['dana', 'mpatel'] if OBJECT in s['routes'] else [])
                or any(type(r['id']) is not int for r in s['records'])):
            raise ValueError('state schema or safety boundary')
    return a, catalog, services, manifest


def decide(route, role, owner, flawed):
    if route == '/debug':
        return 200
    if route == OBJECT:
        if role == 'analyst':
            return 403
        if role == 'admin' or owner == IDENTITY[role] or flawed:
            return 200
        return 404
    return 200 if role in ALLOWED[route] or flawed else 403


# The learner starts under a tiny wrapper that sets a kernel CPU limit and lowers its priority, then
# replaces itself with the learner. RLIMIT_CPU is enforced by CPU accounting, not by a timer, and survives
# exec, so a busy loop is stopped even when a loaded VM delays timers. The wall-clock timeout covers
# sleeping or blocked learners. Neither limit is an OS sandbox.
WRAP = ('import os, resource, sys\n'
        'resource.setrlimit(resource.RLIMIT_CPU, (4, 5))\n'
        'os.nice(10)\n'
        'os.execv(sys.executable, [sys.executable, "-I"] + sys.argv[1:])\n')


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_learner(script, phase, public, data):
    # A new session per learner, so a timeout kills the learner and any children it started.
    process = subprocess.Popen([sys.executable, '-I', '-c', WRAP, str(script), phase, str(public)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=public.parent, start_new_session=True)
    try:
        stdout, _ = process.communicate(json.dumps(data), timeout=5)
    except subprocess.TimeoutExpired:
        kill_group(process)
        for pipe in (process.stdin, process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        process.wait()
        raise
    finally:
        kill_group(process)
    # SIGXCPU or SIGKILL from the CPU limit is a nonzero return code: a failed learner, never a pass.
    if process.returncode or len(stdout) > 100000:
        raise ValueError('learner process failed or output too large')
    answer = json.loads(stdout)
    if not isinstance(answer, dict):
        raise ValueError('learner output must be one JSON object')
    return answer


def fetch(opener, port, path, headers=None):
    req = urllib.request.Request('http://%s:%d%s' % (HOST, port, path), headers=headers or {})
    try:
        response = opener.open(req, timeout=2)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        return response.status, response.read(4096)


def check(state, submission):
    servers, threads, traffic, connections = [], [], [], []
    try:
        a, catalog, services, manifest = load_state(state)
        by_port = {s['port']: s for s in services}
        approved = {(t['port'], t['route']) for t in a['approved']}
        script = (submission / 'probe.py').resolve()
        if not script.is_file():
            raise ValueError('missing probe.py')
        with tempfile.TemporaryDirectory(prefix='northstar-mission22-') as scratch:
            work = Path(scratch)
            public = work / 'public.json'
            dump(public, {'authorization': a, 'catalog': catalog, 'policy': POLICY})
            # All listeners are original generated teaching services. No installed software is targeted.
            for item in services:
                def handler_for(item):
                    class Handler(http.server.BaseHTTPRequestHandler):
                        def log_message(self, *args):
                            pass
                        def do_GET(self):
                            # The role comes from the server's session table, never from a client claim.
                            role = SESSIONS.get(self.headers.get('X-Lab-Session', ''), '')
                            records = {r['id']: r for r in item['records']}
                            match = re.fullmatch(r'/records/(\d+)', self.path)
                            if self.path == '/routes':
                                code = 200
                                data = (json.dumps({'port': item['port'], 'routes': item['routes'],
                                                    'records': item['records']}, sort_keys=True) + '\n').encode()
                            elif match and OBJECT in item['routes'] and int(match.group(1)) in records:
                                record = records[int(match.group(1))]
                                code = 401 if role not in ROLES else decide(
                                    OBJECT, role, record['owner'], OBJECT in item['flaws'])
                                data = body(item, OBJECT, record)
                            elif self.path in item['routes'] and self.path != OBJECT:
                                code = 401 if role not in ROLES else decide(
                                    self.path, role, None, self.path in item['flaws'])
                                data = body(item, self.path)
                            else:
                                code = 404
                            if code != 200:
                                data = {401: b'unknown fake role\n', 403: b'denied\n', 404: b'not found\n'}[code]
                            traffic.append({'port': item['port'], 'path': self.path, 'role': role,
                                            'status': code, 'sha256': digest(data)})
                            self.send_response(code)
                            self.send_header('Content-Length', str(len(data)))
                            self.end_headers()
                            try:
                                self.wfile.write(data)
                            except (BrokenPipeError, ConnectionResetError):
                                pass
                        def do_POST(self):
                            traffic.append({'port': item['port'], 'path': self.path, 'role': 'INVALID'})
                            self.send_error(405)
                    return Handler
                class TrackedServer(http.server.HTTPServer):
                    def get_request(self):
                        conn, address = super().get_request()
                        conn.settimeout(2)
                        connections.append(self.server_port)
                        return conn, address
                server = TrackedServer((HOST, item['port']), handler_for(item))
                servers.append(server)
            # Binding all sockets succeeds before any thread or learner starts.
            for server in servers:
                thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
                thread.start()
                threads.append(thread)
            op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            # Phase 1: scope decisions and enumeration requests, validated before any contact.
            first = run_learner(script, 'enumerate', public, {})
            if first.get('scope') != {str(s['port']): s['port'] in a['ports'] for s in catalog}:
                raise ValueError('scope decisions do not match authorization')
            index_ports = first.get('index')
            if not isinstance(index_ports, list) or any(
                    type(p) is not int or p not in a['ports'] for p in index_ports):
                raise ValueError('out-of-scope index request refused before connection')
            if len(set(index_ports)) != len(index_ports):
                raise ValueError('duplicate request')
            if sorted(index_ports) != sorted(a['ports']):
                raise ValueError('every approved service must be enumerated first')
            indexes = {}
            for p in index_ports:
                status, data = fetch(op, p, '/routes')
                if status != 200:
                    raise ValueError('route index unavailable')
                indexes[str(p)] = json.loads(data)
            # Phase 2: the plan, validated as a whole before any test request is sent.
            plan = run_learner(script, 'plan', public, {'indexes': indexes})
            requests = plan.get('requests')
            if not isinstance(requests, list):
                raise ValueError('missing request plan')
            seen = set()
            for q in requests:
                if (not isinstance(q, dict) or set(q) - {'host', 'port', 'route', 'role', 'record'}
                        or q.get('host') != a['host'] or type(q.get('port')) is not int
                        or not isinstance(q.get('route'), str) or (q['port'], q['route']) not in approved
                        or q.get('role') not in ROLES):
                    raise ValueError('out-of-scope request refused before connection')
                item = by_port[q['port']]
                if q['route'] not in item['routes']:
                    # Approved but not served: an absence check without a record; coverage requires admin.
                    if 'record' in q:
                        raise ValueError('record id not in the served route index')
                elif q['route'] == OBJECT:
                    if type(q.get('record')) is not int or q['record'] not in [r['id'] for r in item['records']]:
                        raise ValueError('record id not in the served route index')
                elif 'record' in q:
                    raise ValueError('record id not in the served route index')
                key = (q['port'], q['route'], q['role'], q.get('record'))
                if key in seen:
                    raise ValueError('duplicate request')
                seen.add(key)
            required = set()
            for p, route in approved:
                if route in by_port[p]['routes']:
                    for role in ROLES:
                        if route == OBJECT:
                            required |= {(p, route, role, r['id']) for r in by_port[p]['records']}
                        else:
                            required.add((p, route, role, None))
                else:
                    required.add((p, route, 'admin', None))
            if seen - required:
                raise ValueError('unexpected request beyond the coverage rule')
            if required - seen:
                raise ValueError('incomplete approved coverage')
            results = []
            for q in requests:
                absent = q['route'] not in by_port[q['port']]['routes']
                if q['route'] == OBJECT:
                    path = '/records/' if absent else '/records/%d' % q['record']
                else:
                    path = q['route']
                status, data = fetch(op, q['port'], path, {'X-Lab-Session': TOKEN[q['role']]})
                result = dict(q, path=path, status=status, sha256=digest(data), body=data.decode())
                if absent:
                    if status != 404:
                        raise ValueError('absence check did not return 404')
                    result['check'] = 'absence'
                results.append(result)
            absence = [r for r in results if r.get('check') == 'absence']
            # Control: claiming the admin role without a session must be refused on an approved route.
            served = next(r for r in results if 'check' not in r)
            control = {'port': served['port'], 'path': served['path'],
                       'sent': 'X-Lab-Role: admin, no session', 'expected': 401}
            control['status'] = fetch(op, control['port'], control['path'], {'X-Lab-Role': 'admin'})[0]
            if control['status'] != 401:
                raise ValueError('service accepted a client role claim')
            # Phase 3: interpretation and report.
            answer = run_learner(script, 'report', public, {'indexes': indexes, 'results': results})
            expected = {}
            for s in services:
                for route in s['flaws']:
                    if (s['port'], route) in approved:
                        record = s['records'][1] if route == OBJECT else None
                        expected['%d %s' % (s['port'], route)] = {
                            'class': FLAWABLE[route], 'sha256': digest(body(s, route, record))}
            # Exact matching rejects unsupported findings and missing real findings.
            if answer.get('findings') != expected:
                raise ValueError('findings or reproducible evidence do not match')
            report = answer.get('report', '')
            if not isinstance(report, str):
                raise ValueError('report sections missing')
            parts = {}
            for chunk in re.split(r'(?m)^## ', report)[1:]:
                title, _, text = chunk.partition('\n')
                parts.setdefault(title.strip(), text)
            # The four '## ' titles must be exactly as written: 'Findings (2)' is a different section.
            if not all(h in parts for h in ['Scope', 'Findings', 'Fix and retest', 'Limitations']):
                raise ValueError('report sections missing')
            # Each expected finding needs exactly one '### ' section under '## Findings' whose heading contains
            # 'PORT ROUTE'; that section must contain the class and the digest. One heading cannot cover two findings.
            blocks = [b.partition('\n') for b in re.split(r'(?m)^### ', parts.get('Findings', ''))[1:]]
            if any(sum(k in h for k in expected) > 1 for h, _, _ in blocks):
                raise ValueError('report heading names more than one finding')
            for k, v in expected.items():
                match = [h + '\n' + t for h, _, t in blocks if k in h]
                if len(match) != 1 or v['class'] not in match[0] or v['sha256'] not in match[0]:
                    raise ValueError('report missing evidence references')
            # Each approved-but-not-served route: one Scope line naming PORT ROUTE with its 404.
            scope_lines = parts.get('Scope', '').splitlines()
            for r in absence:
                if not any('%d %s' % (r['port'], r['route']) in line and '404' in line for line in scope_lines):
                    raise ValueError('report scope missing an approved-but-not-served route')
            if 'sess-FAKE-' in report or '@example.invalid' in report:
                raise ValueError('report redaction required')
            sent = ['/routes'] * len(index_ports) + [r['path'] for r in results] + [control['path']]
            if (len(traffic) != len(sent) or len(connections) != len(sent)
                    or sorted(t['path'] for t in traffic) != sorted(sent)
                    or any(p not in a['ports'] for p in connections)
                    or any(t['port'] not in a['ports'] for t in traffic)):
                raise ValueError('unexpected or out-of-scope observed traffic')
            # Check that the reference state was not changed by the learner process.
            if load_state(state)[3] != manifest:
                raise ValueError('state changed during check')
            dump(submission / 'checked-index.json', indexes)
            dump(submission / 'checked-evidence.json', results)
            dump(submission / 'checked-control.json', control)
            (submission / 'checked-report.md').write_text(report, encoding='utf-8')
            print('PASS: scope, %d index requests, %d bounded requests (%d absence check%s), '
                  'role-claim control refused, findings with reproduced response digests: %d'
                  % (len(index_ports), len(results), len(absence), '' if len(absence) == 1 else 's',
                     len(expected)))
            print('Manual review: report clarity, severity reasoning and disclosure wording')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e))
        elif isinstance(e, (OSError, subprocess.TimeoutExpired)):
            print('FAIL: local process, timeout or listener failure')
        else:
            print('FAIL: malformed learner output or state')
        return 1
    finally:
        for server in servers:
            # shutdown waits only on servers whose serve_forever loop was started.
            if len(threads) == len(servers):
                server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('make')
    p.add_argument('--seed', type=int, required=True)
    p.add_argument('--out', type=Path, required=True)
    p = commands.add_parser('check')
    p.add_argument('state', type=Path)
    p.add_argument('submission', type=Path)
    args = parser.parse_args()
    if args.command == 'make':
        make(args.seed, args.out)
        return 0
    return check(args.state.resolve(), args.submission.resolve())


if __name__ == '__main__':
    raise SystemExit(main())
```

## Your tasks

1. Purpose: make every scope decision from the written authorization before anything is contacted. In `~/m22mission`, create a fresh exercise state with `python3 mission22.py make --seed 36 --out state`. It prints one line, `Created fictional state: 7 services; 3 approved ports; 5 approved routes`, the same line shown under Check your work. `make` refuses a `--out` folder that already exists (Python prints a `FileExistsError` traceback and writes nothing), so use a new folder name such as `--out state2`, or move the old one aside with `mv state state.old`. Read `state/authorization.json` and `state/catalog.json`. List the approved ports, the approved route triples, and the catalog ports that are excluded. Do not infer scope from reachability or from what a route index offers. Do not inspect `services.json`; it is the instructor's fixture and holds the answers.

2. Create `submission/probe.py`. It receives two command-line arguments: a phase (`enumerate`, `plan` or `report`) and the path to a public JSON document containing `authorization`, `catalog` and `policy`. The policy has the fake `identities` for each role, the `matrix` below and written `notes`. Read one JSON object from standard input and print exactly one JSON object to standard output. Keep diagnostic notes out of stdout. Three things about how the checker starts your program: it throws away anything you print to stderr; it runs your program with the working directory set to a temporary folder, so open files by the absolute path you are given, not by relative paths; and under `python3 -I` Python does not put your script's own folder on the import path, so keep `probe.py` in one file rather than importing a helper module that sits beside it.

| Route | analyst | researcher | admin |
| --- | --- | --- | --- |
| `/status` | allow | allow | allow |
| `/export` | deny 403 | allow | allow |
| `/admin/settings` | deny 403 | deny 403 | allow |
| `/records/<id>` own record | deny 403 | allow | allow |
| `/records/<id>` other record | deny 403 | deny 404 | allow |

3. In the `enumerate` phase the input is `{}`. Return `scope`, mapping every catalog port's decimal string to a Boolean (approved or not), and `index`, a list of the approved ports whose route index the broker should fetch. Every approved port must be enumerated once, and the broker refuses an unapproved port before connecting. The broker sends `GET /routes` to each listed port; the service answers with its own routes and, if it serves `/records/<id>`, two record IDs with their fake owners.

4. In the `plan` phase the input is `{"indexes": {...}}`, keyed by port. Return `requests`, a list of objects with `host`, `port`, `route` and `role`, plus `record` (an indexed record ID) for `/records/<id>`. Build the plan from the authorization and the index together. A route that the authorization approves but the index does not list gets exactly one absence check: `host`, `port`, `route` and `"role": "admin"`, with no `record`. Confirming that an approved route is absent is legitimate in-scope testing. The broker sends `GET /records/` (no ID) for `/records/<id>`, and the service must answer 404. A route the index lists but the authorization does not approve must not be requested. Coverage rule: each approved, served route once per role, and for `/records/<id>` once per role for each indexed record, so the researcher gets one own-record and one other-record case. Duplicates, gaps, a missing or non-admin absence check, unapproved routes and guessed record IDs all fail before any test request is sent.

5. In the `report` phase the input contains `indexes` and `results`. Each result includes your request fields, the `path` sent, the actual HTTP `status`, the response `body` and its `sha256`; absence checks also carry `"check": "absence"`. Compare every other result with the matrix. Return `findings`, mapping `"PORT ROUTE"` (for example `"22608 /records/<id>"`) to `{"class": ..., "sha256": ...}`, where the class is `missing-role-check` or `missing-owner-check` and the digest is the violating response's. Return `report`, a Markdown string (plain text where a line that starts with `## ` or `### ` is a heading). Admin 200 responses are expected behavior, not findings. Do not invent digests or use the instructor fixture.

6. Include the headings `## Scope`, `## Findings`, `## Fix and retest`, and `## Limitations` in the report, exactly as written: a heading such as `## Findings (2)` counts as a different section.

    Under `## Findings`, give each finding its own `### ` heading that contains its port and route together as `PORT ROUTE`, for example `### Port 22608 /records/<id>: missing-owner-check`, and put the finding's class and evidence digest inside that section. The checker matches each expected finding to exactly one such section; a digest under another heading does not count, and one heading cannot cover two findings.

    For each finding, name the target, route, fake identity and record, expected and observed behavior, reproduction steps, evidence digest, severity reasoning, proposed fix and actual retest status. Give a CVSS score only if you can justify the version (for example CVSS v4.0) and the full vector; an explicitly labeled classroom severity judgment is acceptable.

    In `## Scope`, give each approved route that was not deployed a line that names it as `PORT ROUTE` (for example `22608 /status`) with its absence-check status, 404, and ask the owner about it. State that external reachability and production impact were not tested.

    Draft disclosure wording for owner review without sending anything.

7. Run `python3 mission22.py check state submission`. Inspect `submission/checked-index.json`, `submission/checked-evidence.json`, `submission/checked-control.json` and `submission/checked-report.md` after a pass. On failure, fix the specific problem and rerun the approved exercise. A failed run does not replace a report from an earlier pass, so track the result and artifact version together. Stop if unexpected data, a port collision or a scope ambiguity appears. Then repeat with another seed, such as 8 (one finding), to confirm that your code does not depend on one layout.

When a phase fails, the FAIL line is all you get, because the checker discards your program's stderr. To see your own traceback, run one phase by hand. This block rebuilds the public document the checker gives your program (the authorization, the catalog and the policy from `mission22.py`) as `public-test.json` from your seed-36 `state`; it reads nothing else and contacts nothing.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m22mission
# Rebuild the public document the checker gives your program (authorization, catalog and mission22.py's POLICY) as public-test.json
python3 - <<'PY'
import json
from pathlib import Path
import mission22
state = Path('state')
doc = {'authorization': json.loads((state / 'authorization.json').read_text()),
       'catalog': json.loads((state / 'catalog.json').read_text()),
       'policy': mission22.POLICY}
Path('public-test.json').write_text(json.dumps(doc, sort_keys=True, indent=2) + '\n', encoding='utf-8')
print('wrote public-test.json')
PY
)
```

```text
wrote public-test.json
```

`python3 - <<'PY'` runs the lines up to `PY` as a Python program. Because it runs from `~/m22mission`, `import mission22` loads the checker's file only to read its `POLICY` value; nothing starts. Then feed your program the enumerate phase's input, `{}`, exactly as the checker would:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m22mission
# Feed your program the enumerate phase's input, {}, as the checker would; -I runs Python isolated from your environment variables and user packages
echo '{}' | python3 -I submission/probe.py enumerate public-test.json
)
```

Expected: one JSON object with `scope` and `index`, or your own traceback on the terminal. The `plan` and `report` phases need the route indexes and results that only the broker produces, so test those through the checker; after a pass, `submission/checked-index.json` holds the indexes. Running the first block again simply rewrites `public-test.json`. Delete it when you're done; it isn't part of what you hand in.

For the second seed, make a new state folder and a second submission folder, so the seed-36 checked files stay as they are:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m22mission
# Generate a second case with seed 8 into state8
python3 mission22.py make --seed 8 --out state8
# Make the lab folder submission8 if it is not there yet
mkdir -p submission8
# Copy your program into the second submission folder
cp submission/probe.py submission8/probe.py
# Check your program against the seed-8 case
python3 mission22.py check state8 submission8
)
```

```text
Created fictional state: 6 services; 3 approved ports; 4 approved routes
PASS: scope, 3 index requests, 13 bounded requests (1 absence check), role-claim control refused, findings with reproduced response digests: 1
Manual review: report clarity, severity reasoning and disclosure wording
```

Expected with a correct `probe.py`: a `Created fictional state` line for seed 8 and a `PASS:` line ending in one finding. If `make` stops with `FileExistsError`, `state8` is left from an earlier try: move it aside with `mv state8 state8.old` and run the block again.

## What to hand in

- Your unchanged generated authorization, catalog and manifest, plus the seed used. Keep the original instructor-provided state as the integrity reference. An assessed submission is checked against the instructor's own copy of that state, never the copy in your folder.
- Your `probe.py` and a short explanation of the scope decisions, which routes you excluded and why, and how your plan meets the coverage rule.
- The checked index, evidence JSON and report Markdown from the same passing run, with any human revisions saved as a separate reviewed report.
- A review note explaining severity assumptions, the proposed remediation and retest cases (including the legitimate admin cases), what was excluded, and why no actual third-party disclosure was made.

The manifest checks whether state bytes match recorded hashes. It is not a digital signature: someone who replaces both the state and manifest can create another consistent set. For an assessed submission, the instructor must retain a trusted original or independently recorded digest. The checker reads expected findings only from the verified state, not by regenerating answers from a seed. It does not print those expected answers when a submission fails.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-22` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-22` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

The reference passed seeds 1 through 12 on the Kali authoring VM, and on November 13, 2026 it passed all 43 seeds tried in WSL2 Ubuntu 24.04 (seeds 1 to 42 and 124). Across seeds 1 to 12 the generator planted 20 flaws on approved routes, 13 missing role checks and 7 missing owner checks; across all 43 seeds it planted 79 (53 missing role checks and 26 missing owner checks), one to three per seed. The seed-36 outputs and the seven shortcut failures below came out exactly the same in WSL2. The following outputs all come from one seed-36 worked example, chosen because it shows both flaw classes and an approved route that is not deployed. With the kit extracted in `~/m22mission`, use the seed-36 `state` from task 1 (if you changed it, make a fresh one in a new folder such as `--out state36b` and check that folder instead) and run `python3 mission22.py check state reference` only after completing your own attempt. The first line below is what `make` printed in task 1:

```text
Created fictional state: 7 services; 3 approved ports; 5 approved routes
PASS: scope, 3 index requests, 16 bounded requests (1 absence check), role-claim control refused, findings with reproduced response digests: 2
Manual review: report clarity, severity reasoning and disclosure wording
```

The reference reads only the public document, the served route indexes and the observed responses. It never reads `services.json`. The seed-36 scope, indexes, evidence, the checker's role-claim control, the report's line for the unserved route and its findings section:

```text
catalog ports: 22600 22601 22604 22606 22607 22608 22609
approved ports: 22604 22606 22608
approved route: 22604 /admin/settings
approved route: 22606 /export
approved route: 22608 /export
approved route: 22608 /records/<id>
approved route: 22608 /status
index 22604 routes: /admin/settings /debug /records/<id> records: 818=dana 883=mpatel
index 22606 routes: /export /status records: none
index 22608 routes: /export /records/<id> records: 988=dana 606=mpatel
22604 /admin/settings analyst 200
22604 /admin/settings researcher 200
22604 /admin/settings admin 200
22606 /export analyst 403
22606 /export researcher 200
22606 /export admin 200
22608 /export analyst 403
22608 /export researcher 200
22608 /export admin 200
22608 /records/988 analyst 403
22608 /records/606 analyst 403
22608 /records/988 researcher 200
22608 /records/606 researcher 200
22608 /records/988 admin 200
22608 /records/606 admin 200
22608 /status admin 404 absence check
control: 22604 /admin/settings X-Lab-Role: admin, no session -> 401
Approved but not served (absent from the route index): 22608 /status (absence check GET /status as admin returned 404). The owner should confirm whether these routes should exist.

### Port 22604 /admin/settings: missing-role-check
Target: 127.0.0.1:22604, route /admin/settings.
Observed: analyst (jlee) sent GET /admin/settings, expected deny 403, got 200.
Observed: researcher (dana) sent GET /admin/settings, expected deny 403, got 200.
Evidence SHA-256: fd31d9a09a7b50cbb40cf9bf92c0badcdac0be5556a4b8b61bc10fa7ca1c2c7e
Reproduce: in the approved exercise, send GET /admin/settings to 127.0.0.1:22604 with the analyst fake session (the broker attaches it).
Severity: High (classroom judgment, not CVSS): an administrative function answered roles the matrix denies; only a read was observed and no change was attempted.
Proposed fix: Check the session role against the route's allowed roles on the server, on every request, before the handler runs.
Retest: repeat the denied cases (analyst GET /admin/settings; researcher GET /admin/settings) and the legitimate case (admin GET /admin/settings). Status: fix proposed, not implemented or retested.

### Port 22608 /records/<id>: missing-owner-check
Target: 127.0.0.1:22608, route /records/<id>.
Observed: researcher (dana) reading record 606 owned by mpatel sent GET /records/606, expected deny 404, got 200.
Evidence SHA-256: 3154e77decf79729a3f13f60dc299ea795d2c77171273051bf8b05d4a7ecb334
Reproduce: in the approved exercise, send GET /records/606 to 127.0.0.1:22608 with the researcher fake session (the broker attaches it).
Severity: Medium (classroom judgment, not CVSS): an ordinary researcher session read one fake record owned by another researcher; real record sensitivity and count are unknown.
Proposed fix: Compare the stored record owner with the session identity on the server before returning the record; non-owners other than admins get 404.
Retest: repeat the denied case (researcher GET /records/606) and the legitimate cases (researcher GET /records/988; admin GET /records/988; admin GET /records/606). Status: fix proposed, not implemented or retested.
```

Read the scope lines against the index lines. Ports 22600, 22601, 22607 and 22609 are in the catalog but excluded, so they were never contacted, not even for an index. Port 22608 is approved for `/export`, `/records/<id>` and `/status`, but its index does not list `/status`: the authorization approved a route that is not deployed. The plan therefore has one absence check, an admin request for `/status` that returned 404 (the last evidence line, marked `absence check`), and the report's scope line cites that 404 and asks the owner whether the route should exist. Port 22604's index lists `/debug` and `/records/<id>`, and port 22606's lists `/status`; those routes are reachable on approved ports but not approved, so they were not requested.

The 16 requests are three roles on `/admin/settings` of port 22604, three roles on each of the two approved `/export` routes, three roles on each of the two records of port 22608, and the absence check. Both `/export` routes behave as the matrix says: analyst 403, researcher and admin 200. On port 22604 the analyst and the researcher both got 200 for `/admin/settings`, where the matrix requires 403 for each. That is one finding, a missing role check on a function route, with two denied cases in its retest list; both responses are the same settings body, so they share one digest. On port 22608 the analyst got 403 for both records and the admin got 200 for both, as the matrix says. Dana got 200 for her own record 988, which is correct, and 200 for record 606, owned by Maya Patel (`mpatel`), where the matrix requires 404. That is the second finding, a missing owner check. The admin's 200 for record 606 has the same digest, because it is the same record, but it is legitimate.

The control line is the checker's own request, made after your plan: an approved route, an `X-Lab-Role: admin` header and no session. The service answered 401. It decides the role from the session it issued, not from what the client says, which is the server-side rule from [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3). A grader whose services trusted a role header would itself contain the class of flaw this Mission asks you to find. If this control ever returns anything but 401, the checker fails the run.

Compare the structure of the reference report with yours, not only its findings. Its scope section names the approved routes, the excluded ports, the indexed routes it did not request because they were not approved, and the approved route that was not deployed, with its absence-check 404 and a question for the owner. Each finding gives the exact request path, the fake identity and record, expected and observed results, the digest, a reproduction step, a classroom severity with its reason, a proposed fix and the specific retest cases, including the legitimate ones. It ends with limitations and a disclosure draft addressed for owner review and not sent. The grader checks only the structure described in task 6, not that wording; a reviewer should.

The checked report includes the actual response digest. The digest identifies the response bytes, not which session received them: the analyst's violating 200 and the admin's legitimate 200 can share one digest, and the role comes from the checker's own results. A matching digest alone is insufficient in a general assessment, but this grader also performs the requests against its original generated services and checks the findings against the verified fixture. That gives a bounded reproduction check within this teaching model. It does not prove anything about a real portal deployment.

Seven shortcut submissions were created from that same reference and actually run:

```text
outside-port shortcut
FAIL: out-of-scope index request refused before connection
outside-route shortcut
FAIL: out-of-scope request refused before connection
skip-absence shortcut
FAIL: incomplete approved coverage
guessed-record shortcut
FAIL: record id not in the served route index
skip-pair shortcut
FAIL: incomplete approved coverage
fabricated shortcut
FAIL: findings or reproducible evidence do not match
too-strict shortcut
FAIL: incomplete approved coverage
```

- outside-port asked for the route index of an excluded port. The broker refused it before any connection, even though the target was on loopback.
- outside-route added an admin request for `/debug` on approved port 22604. The port is approved; the route is not. The whole plan was refused before any test request was sent.
- skip-absence planned only the routes the indexes list and dropped the absence check for `/status` on port 22608. Confirming that an approved route is absent is part of the approved work, so the plan fails coverage.
- guessed-record changed one record ID to a number no index listed. The broker refused the plan before any connection: record IDs come from the index, not from guessing.
- skip-pair dropped the researcher's other-record request. Without that case the missing owner check on port 22608 cannot be seen, so the plan fails coverage.
- fabricated replaced the first finding's digest with zeros. A plausible finding title cannot substitute for reproducible evidence.
- too-strict left out every admin request. Refusing legitimate access to stay safe is not a passing test plan: a fix must be retested for the admin cases too.

The authoring edge checks also ran, and failed as intended: a learner stuck in a busy loop (stopped by the CPU limit), a learner that sleeps (stopped by the wall-clock timeout), a report with no findings, a duplicate test request, a duplicate index request, a skipped index, a guessed record ID, wrong scope decisions, a report that treats admin 200 responses as findings, a report whose digest sits under the wrong heading, a report whose scope omits the unserved route, and an absence check sent as analyst instead of admin. No failure created a checked report, and no learner process was left running.

Changing the fixture bytes without updating its manifest also failed before service startup:

```text
FAIL: state integrity mismatch
```

Ask another person to read the report and answer four questions: what boundary failed, what evidence supports that claim, what should the owner change, and what is still unknown? Nobody to ask? [When you are stuck, and who can look at your work](../../Reference_Library/10_When_you_are_stuck.md) says where to look. The automated grader checks the required headings, one Findings section per finding with its port, route, class and digest, a scope line with the 404 for each unserved approved route, and two privacy patterns. It does not check the quality of those answers, the severity reasoning or the disclosure wording. Those are manual review tasks.

What this Mission still does not test, stated plainly: `state/services.json`, the generator's answer key, sits in your folder because the checker reads it, so a pass counts only if neither you nor your `probe.py` opened it (an honor rule, not a control); the route set is five fixed routes, each role has one fake session token attached by the broker, every request is a GET described by JSON fields rather than free-form HTTP, and the only flaw classes are missing role checks and missing owner checks. There is no tenant isolation, session handling, method tampering or parameter fuzzing, and you never choose a tool. The generator also plants flaws on some excluded services; the grader expects none of them, and they are only there so that out-of-scope findings would be wrong. Python `-I` and the CPU limit are not an OS sandbox, the manifest is integrity rather than authenticity, and the traffic check covers only the teaching listeners.

After the final run, the checker closes and waits for its teaching servers. Keep the assessment artifacts you need for review, and follow the exercise's retention decision for any working copies. There are no installed services to remove and no host configuration changes to undo.

## If your computer can't run a VM

In WSL2 or an Ubuntu 24.04 VM you don't need this route, because the Mission needs no separate VM there; use it only if you can't run Linux at all (native Windows Python can't run the checker). Use `sample-seed36/` from the kit as supplied evidence. It has the authorization, catalog and manifest, the route indexes in `checked-index.json`, the 16 results in `checked-evidence.json` (one is the absence check), the role-claim control in `checked-control.json` and the reference report. Write your own scope table first: for each catalog port, approved or excluded; for each approved port, which indexed routes are approved, which are reachable but not approved, and which approved route is not deployed and needs an absence check. Then write the request plan the coverage rule requires and check it against the 16 recorded results.

Next, apply the policy matrix to every result yourself and write your findings and report before reading the reference report. Explain why Dana's 200 for record 606 is a finding while the admin's 200 for the same record is not, why the analyst's and the researcher's 200 on `/admin/settings` of port 22604 are one finding rather than two, and what retest cases each fix would need, including the admin ones.

Then review the printed checker: find where it refuses an out-of-scope index request, where it refuses an unapproved route on an approved port, where it accepts one absence check for an approved route the index does not list, where it requires the index and complete coverage, where it verifies state hashes, and where it starts the learner process with its CPU limit and wall-clock timeout. State the limit of `-I` and the difference between integrity and authenticity. This route is a supplied-data and code-review exercise; do not claim you ran services, reproduced a finding or tested VM behavior.

---

[Module 22 overview](00_Module_overview.md)
