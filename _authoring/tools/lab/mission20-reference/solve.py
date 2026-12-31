#!/usr/bin/env python3
"""Mission 20 reference examiner. Reads only the generated case files; never imports the setup script.
Usage: python3 reference-solve.py STATE SUBMISSION_DIR"""
import base64, binascii, hashlib, json, re, sys
from pathlib import Path

state, out = Path(sys.argv[1]), Path(sys.argv[2])
load = lambda n: json.loads((state / n).read_text())
policy = load('policy.json')
notes = []

# 1. Pipeline: compare each job's grants, credential, trigger, action refs and runner with the rules from 20.6.
pipeline = {}
for name, j in load('pipeline.json')['jobs'].items():
    codes = []
    if set(j['granted']) - set(j['needs']):
        codes.append('extra-permission')
    if j['credential'] == 'stored-token':
        codes.append('long-lived-credential')
    if j['trigger'] == 'pull_request' and j['secrets']:
        codes.append('untrusted-code-with-secrets')
    if any(not re.fullmatch(r'[0-9a-f]{40}', u.rsplit('@', 1)[1]) for u in j['uses']):
        codes.append('mutable-action-ref')
    if j['runner'] == 'self-hosted-persistent':
        codes.append('reused-runner')
    pipeline[name] = sorted(codes)

# 2. Environments: nothing outside production may reach production's database, secret or data.
envs = load('environments.json')
prod = envs['prod']
environments = {}
for name in ('dev', 'staging'):
    e = envs[name]
    environments[name] = sorted([code for code, hit in (('shared-database', e['database'] == prod['database']),
                                                       ('shared-secret', e['secret'] == prod['secret']),
                                                       ('production-data', 'production' in e['data'])) if hit])

# 3. Secret history: added lines with the token pattern, in plain text or inside Base64.
TOKEN = re.compile(r'NSFAKE-LAB-ONLY-[A-Z0-9]{12}')
def has_token(line):
    if TOKEN.search(line):
        return True
    for chunk in re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', line):
        try:
            if TOKEN.search(base64.b64decode(chunk, validate=True).decode('ascii', 'ignore')):
                return True
        except (binascii.Error, ValueError):
            pass
    return False
secret_commits = []
for c in load('commits.json'):
    hits = [path for path, lines in c['added'].items() if any(has_token(l) for l in lines)]
    if hits:
        secret_commits.append(c['id'])
        notes.append('commit %s (%s) added the token in %s' % (c['id'], c['message'], ', '.join(hits)))

# 4. Artifacts: digest first, then builder, then source ref.
artifacts = {}
for f in sorted((state / 'artifacts').iterdir()):
    digest = hashlib.sha256(f.read_bytes()).hexdigest()
    s = json.loads((state / 'provenance' / f.name.replace('.tar.gz', '.provenance.json')).read_text())
    if s['subject'][0]['digest']['sha256'] != digest:
        artifacts[f.name] = 'digest-mismatch'
    elif s['predicate']['runDetails']['builder']['id'] not in policy['trusted_builders']:
        artifacts[f.name] = 'untrusted-builder'
    elif not s['predicate']['buildDefinition']['externalParameters']['ref'].startswith(policy['release_ref_prefix']):
        artifacts[f.name] = 'untagged-ref'
    else:
        artifacts[f.name] = 'release'
    notes.append('%s sha256:%s... %s' % (f.name, digest[:16], artifacts[f.name]))
good = [n for n, v in artifacts.items() if v == 'release']
release = 'sha256:' + hashlib.sha256((state / 'artifacts' / good[0]).read_bytes()).hexdigest()
tested = envs['staging']['artifact']
if tested != release:
    names = [n for n in artifacts if 'sha256:' + hashlib.sha256((state / 'artifacts' / n).read_bytes()).hexdigest() == tested]
    notes.append('staging tested %s (%s), not the build to release' % (names[0], artifacts[names[0]]))
tags = load('registry.json')['tags']
history = {r['version']: r['digest'] for r in load('releases.json')}
for version in ('1.3.0', '1.4.0'):
    want = history.get(version, release if version == '1.4.0' else None)
    if tags.get(version) != want:
        notes.append('registry tag %s points to %s..., not %s...' % (version, tags.get(version, '')[:23], want[:23]))
rollback_to = history['1.3.0']

# 5. Change record: detections that read a renamed field without the new name, and the schema plan.
old = load('config-1.3.0.json')['log_fields']
new = load('config-1.4.0.json')['log_fields']
renamed = {old[k] for k in old if old[k] != new[k]}
new_names = {new[k] for k in new if old[k] != new[k]}
to_update = sorted(d['id'] for d in load('detections.json') if set(d['fields']) & renamed and not set(d['fields']) & new_names)
sql = (state / 'migration.sql').read_text().upper()
draft = load('change-draft.json')
destructive = 'RENAME' in sql or 'DROP' in sql
change = dict(draft, approver=policy['approvers'][0], artifact=release, rollback_to=rollback_to,
              schema_plan='expand-contract' if destructive else 'single-step',
              before_release=['new-build'] if destructive else ['staging-test'] if tested != release else [],
              detections_to_update=to_update,
              window=draft['window'] if draft['window'][:10] <= policy['patch_due'] else policy['patch_due'][:8] + '17 18:00',
              rollback_plan='Redeploy %s by digest; detections updated before release' % rollback_to[:23])

# 6. Decommissioning: owners for everything, nothing active for a retired system.
decommission = {}
for x in load('inventory.json'):
    codes = (['active-after-retirement'] if x['system'] in policy['retired_systems'] and x['state'] == 'active' else []) + \
            (['no-owner'] if not x['owner'] else [])
    if codes:
        decommission[x['id']] = sorted(codes)

# 7. The patched function, written from policy.count_rule.
code = '''def export_count(text):
    if not isinstance(text, str) or not text or not text.isascii() or not text.isdecimal():
        raise ValueError('count must be ASCII decimal digits')
    if len(text) > 3:
        raise ValueError('count representation too long')
    value = int(text)
    if not 1 <= value <= 100:
        raise ValueError('count outside 1..100')
    return value
'''
answer = {'pipeline': pipeline, 'environments': environments, 'secret_commits': secret_commits,
          'artifacts': artifacts, 'release': release, 'change': change, 'decommission': decommission}
out.mkdir(parents=True, exist_ok=True)
(out / 'answer.json').write_text(json.dumps(answer, indent=1) + '\n')
(out / 'counts.py').write_text(code)
(out / 'review-notes.txt').write_text('\n'.join(notes) + '\n')
print('Reference examination completed; inspect answer.json, counts.py and review-notes.txt')
