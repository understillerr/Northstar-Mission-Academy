#!/usr/bin/env python3
"""Reference examiner for Mission 18. Reads the generated files and uses only the
mission script's apply, health, probe and rollback commands. It does not import the
setup script or read an answer key. Usage: solve.py MISSION_SCRIPT STATE SUBMISSION"""
import hashlib, json, subprocess, sys
from datetime import date
from pathlib import Path

script, state, sub = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
sub.mkdir(parents=True, exist_ok=True)
load = lambda p: json.loads(Path(p).read_text())
log = []

def run(*args):
    r = subprocess.run([sys.executable, script] + [str(a) for a in args], capture_output=True, text=True)
    log.append('$ mission18.py ' + ' '.join(str(a) for a in args) + '\n' + r.stdout + r.stderr)
    return r.returncode

manifest = load(state / 'manifest.json')
for name, digest in manifest['files'].items():
    assert hashlib.sha256((state / name).read_bytes()).hexdigest() == digest, name
policy, findings = load(state / 'policy.json'), load(state / 'findings.json')
assets, edges, controls = load(state / 'assets.json'), load(state / 'edges.json'), load(state / 'controls.json')
as_of = date.fromisoformat(policy['as_of'])
counted = sorted(c['id'] for c in controls if c['verified'] and date.fromisoformat(c['expires']) >= as_of)
gone = {c['removes'] for c in controls if c['id'] in counted}
live = [e for e in edges if e['id'] not in gone]
seen, queue = {'internet'}, ['internet']
while queue:
    n = queue.pop(0)
    for e in live:
        if e['from'] == n and e['to'] not in seen:
            seen.add(e['to'])
            queue.append(e['to'])
exposure, priorities = {}, {}
for f in findings:
    a = f['asset']
    direct = any(e['from'] == 'internet' and e['to'] == a for e in live)
    exp = ('public' if direct else 'path') if a in seen else ('internal' if any(e['to'] == a for e in live) else 'unknown')
    exposure[f['id']] = exp
    exposed, hit = exp != 'internal', f['catalog'] or f['exploitation'] == 'active'
    if hit and exposed and f['impact'] == 'total':
        p = 'P1'
    elif exposed and (hit or f['automatable'] == 'yes'):
        p = 'P2'
    elif exposed and f['impact'] == 'total' and assets[a]['mission'] == 'high':
        p = 'P2'
    else:
        p = 'P3' if hit or f['impact'] == 'total' else 'P4'
    priorities[f['id']] = p
cvss = {f['id']: f['cvss'] for f in findings}
order = sorted(priorities, key=lambda k: (priorities[k], -cvss[k]))

advisory = load(state / 'advisory.json')
bundle = state / 'updates' / advisory['bundle']
digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
target = next(f['id'] for f in findings if f['vuln'] == advisory['vuln'])
staging = next((state / 'fleet' / 'staging').iterdir())
prod = next((state / 'fleet' / 'prod').iterdir())
rollout = {'staging': 'not run', 'prod': 'not run'}
if digest == advisory['sha256']:
    run('apply', staging, bundle)
    if run('health', staging) == 0:
        rollout['staging'] = 'pass'
        run('apply', prod, bundle)
        rollout['prod'] = 'pass' if run('health', prod) == 0 else 'fail'
        if rollout['prod'] == 'fail':
            run('rollback', prod)
    else:
        rollout['staging'] = 'fail'
        run('rollback', staging)
run('probe', state, prod)
closure = {target: 'closed' if rollout['prod'] == 'pass' and 'not detected' in log[-1] else 'not closed'}
answer = dict(priorities=priorities, exposure=exposure, order=order, controls_counted=counted,
              bundle={'sha256': digest, 'matches_advisory': digest == advisory['sha256']},
              rollout=rollout, closure=closure)
if (state / 'exposure.json').exists():
    from urllib.parse import unquote
    rec = load(state / 'exposure.json')
    lines = (state / rec['log']).read_text().splitlines()
    start = lines[0].split()[0]
    used = []
    for line in lines:
        when, ip, rest = line.split(' ', 2)
        request, status = rest.rsplit(' ', 1)
        decoded = unquote(request)
        if '/render?page=${run:' in decoded.lower() and status == '200' and when >= rec['vulnerable_since']:
            used.append(when)
    result = 'used' if used else ('not knowable' if start > rec['vulnerable_since'] else 'no trace found')
    answer['use_check'] = {'result': result, 'first_use': used[0] if used else None, 'log_from': start}
(sub / 'answer.json').write_text(json.dumps(answer, indent=2, sort_keys=True) + '\n')
(sub / 'rollout-log.txt').write_text('\n'.join(log))
print('Reference examination completed; inspect answer.json and rollout-log.txt')
