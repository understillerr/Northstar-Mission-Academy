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
# 8. After you close it: read audit.json, one answer set for each case.
log = load('audit.json')
state_of = {x['item']: x['state'] for x in load('inventory.json')}
def lost_since(name, day):
    """Days from `day` on for which this log has no record, days before the log starts included."""
    l = log['logs'][name]
    return day < l['first_day'] or [d for d in l['no_record_for'] if d >= day]
def one(used, shown, exposed, steps, asks):
    order = ['save-logs', 'revoke-leaked-token', 'revoke-v1-token', 'stop-job', 'withdraw-build', 'move-tag',
             'cancel-links', 'redeploy', 'remove-dns', 'search-logs']
    return {'used': {'answer': used, 'shown_by': shown}, 'exposed': exposed, 'replace': [x for x in order if x in steps],
            'not_known': [{'question': q, 'ask': a} for q, a in asks]}
def token(name, day, steps, asks):
    strangers = [r for r in log['export_api'] if r['token'] == name and r['result'] == 'accepted'
                 and r['client'] not in log['own_clients'] and r['time'][:10] >= day]
    gap = lost_since('export-api', day)
    exposed = [{'read exports': 'export-data', 'change export settings': 'export-settings'}[a] for a in log['tokens'][name]['allows']]
    if any(r['call'] == 'make download link' for r in strangers):
        steps = steps + ['cancel-links']
    if gap:
        asks = asks + [('Who used the token on each day the log does not cover?', 'export-api-admin')]
    return one('yes' if strangers else 'not-known' if gap else 'no', [r['id'] for r in strangers] or ['export-api'], exposed,
               ['save-logs', 'search-logs'] + steps, asks)
commits = load('commits.json')
leaked = next(m.group() for c in commits for lines in c['added'].values() for l in lines for m in [TOKEN.search(l)] if m)
name = next(n for n, t in log['tokens'].items() if t['sha256'] == hashlib.sha256(leaked.encode()).hexdigest())
after = {'leaked-token': token(name, next(c['date'] for c in commits if c['id'] == secret_commits[0]), ['revoke-leaked-token'],
                               [('Who has read or copied the repository since the commit?', 'git-admin')])}
wrong = ['sha256:' + hashlib.sha256((state / 'artifacts' / n).read_bytes()).hexdigest() for n, v in artifacts.items() if v == 'digest-mismatch']
pulls = [r for r in log['registry_pulls'] if r['delivered'] in wrong]
gap, moved = lost_since('registry-pulls', commits[-1]['date']), tags['1.4.0'] in wrong
asks = [('Why do the bytes differ from the statement?', 'build-admin')]
if moved:
    asks.append(('Who pointed tag 1.4.0 at the wrong build, and when?', 'registry-admin'))
if gap:
    asks.append(('Which system pulled the wrong build on the day without a record?', 'registry-admin'))
after['wrong-build'] = one('yes' if pulls else 'not-known' if gap else 'no', [r['id'] for r in pulls] or ['registry-pulls'],
                           [r['client'] for r in pulls], ['save-logs', 'withdraw-build', 'search-logs'] + ['move-tag'] * moved
                           + ['redeploy'] * bool(pulls), asks)
if state_of['export-v1 API token'] == 'active':
    after['v1-token'] = token('export-v1', log['export_v1_retired'], ['revoke-v1-token', 'remove-dns']
                              + ['stop-job'] * (state_of['nightly-export-v1 job'] == 'active'), [])

answer = {'pipeline': pipeline, 'environments': environments, 'secret_commits': secret_commits,
          'artifacts': artifacts, 'release': release, 'change': change, 'decommission': decommission}
out.mkdir(parents=True, exist_ok=True)
(out / 'answer.json').write_text(json.dumps(answer, indent=1) + '\n')
(out / 'counts.py').write_text(code)
(out / 'after.json').write_text(json.dumps(after, indent=1) + '\n')
(out / 'review-notes.txt').write_text('\n'.join(notes) + '\n')
print('Reference examination completed; inspect answer.json, counts.py and review-notes.txt')
