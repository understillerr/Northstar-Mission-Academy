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
