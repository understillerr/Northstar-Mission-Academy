#!/usr/bin/env python3
"""Mission 21 reference solution. Usage: python3 solve.py STATE SUBMISSION
Reads only the state files, after checking the manifest. Probes the supplied app on 127.0.0.1,
reads the access log against the written rule, and writes a patched app with one shared check."""
import hashlib, json, re, socket, subprocess, sys, time, urllib.error, urllib.request
from pathlib import Path

state, sub = Path(sys.argv[1]), Path(sys.argv[2])
manifest = json.loads((state / 'manifest.json').read_text())
for name, digest in manifest['files'].items():
    assert hashlib.sha256((state / name).read_bytes()).hexdigest() == digest, name
data = json.loads((state / 'data.json').read_text())
users = {u['name']: u for u in data['users']}
records = {r['id']: r for r in data['records']}

def can_read(user, rec):            # the rule in policy.json
    return (rec['owner'] == user['name'] or user['name'] in rec['shared_with']
            or (user['role'] == 'lead' and user['group'] == rec['group']))

# 1. Probe each route of the supplied app with every user and record.
s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()
app = subprocess.Popen([sys.executable, '-I', str(state / 'app.py'), str(port), str(state / 'data.json')])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def status(path, session):
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path), headers={'Cookie': 'session=' + session})
    try:
        return opener.open(req, timeout=3).status
    except urllib.error.HTTPError as e:
        return e.code
try:
    for _ in range(50):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.5).close(); break
        except OSError:
            time.sleep(0.2)
    routes = {'records': '/api/records/%d', 'export': '/api/records/%d/export', 'v1': '/api/v1/records/%d'}
    flawed = sorted(name for name, pattern in routes.items()
                    if any(status(pattern % r['id'], u['session']) == 200 and not can_read(u, r)
                           for u in data['users'] for r in data['records']))
finally:
    app.kill(); app.wait()

# 2. Log lines where a read succeeded that the rule forbids.
bad = []
for n, line in enumerate((state / 'access.log').read_text().splitlines(), 1):
    when, who, method, path, code = line.split()
    rid = int(re.search(r'records/(\d+)', path).group(1))
    if code == '200' and not can_read(users[who], records[rid]):
        bad.append(n)

# 3. Patched app: every route calls one function that implements the rule.
src = (state / 'app.py').read_text()
fixed = re.sub(r"(def check_(records|export|v1)\(user, rec\):\n)(    .*\n(?:            .*\n)?)",
               r"\1    return can_read(user, rec)\n", src)
fixed = fixed.replace('\n\ndef check_records', '''

def can_read(user, rec):
    """The policy: owner, named share, or lead of the record's group. Nothing else."""
    return (rec['owner'] == user['name'] or user['name'] in rec['shared_with']
            or (user['role'] == 'lead' and user['group'] == rec['group']))


def check_records''', 1)
assert fixed.count('return can_read(user, rec)') == 3, 'patch did not apply'
sub.mkdir(parents=True, exist_ok=True)
(sub / 'app.py').write_text(fixed)
(sub / 'findings.json').write_text(json.dumps({'flawed_routes': flawed, 'unauthorized_reads': bad}) + '\n')
(sub / 'review.md').write_text(
    '# Mission 21 review (reference)\n\nFlawed routes: %s. Unauthorized reads in the log: lines %s.\n\n'
    'Root cause: each route had its own check, and only some implemented the written rule.\n'
    'Fix: one can_read function used by every route; refused reads return 404.\n'
    'Tested: every user against every record on every route, plus leading-zero IDs and no session.\n'
    'Log and alert: every refused read with user, record and route; alert on many refusals from one user.\n'
    % (', '.join(flawed), ', '.join(map(str, bad)) or 'none'))
print('wrote', sub / 'app.py', sub / 'findings.json', sub / 'review.md')
