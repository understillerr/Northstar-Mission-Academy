#!/usr/bin/env python3
"""Mission 20: protect Northstar's release pipeline and make a small change reviewable.
Made-up, seed-generated training case. Standard library only.
  python3 mission20.py make --seed N --out state
  python3 mission20.py check state submission"""
import argparse, base64, datetime, gzip, hashlib, io, json, random, subprocess, sys, tarfile
from pathlib import Path

TRUSTED = 'https://build.northstar.example/hosted-runner'
LAPTOP = 'https://laptop.jlee.example/manual'
APPROVERS = ['jdoe', 'pwalsh']
PATCH_DUE = '2026-11-20'
JOBS = ['test', 'lint', 'build', 'publish', 'deploy']
FLAWS = [('test', 'untrusted-code-with-secrets'), ('test', 'extra-permission'), ('lint', 'mutable-action-ref'),
         ('lint', 'untrusted-code-with-secrets'), ('build', 'reused-runner'), ('build', 'mutable-action-ref'),
         ('publish', 'long-lived-credential'), ('deploy', 'extra-permission')]
BUGS = {
    0: ("def export_count(text):\n"
        "    value = int(text)\n"
        "    if not 1 <= value <= 100:\n"
        "        raise ValueError('count outside 1..100')\n"
        "    return value\n"),
    1: ("def export_count(text):\n"
        "    if not isinstance(text, str) or not text or not text.isascii() or not text.isdecimal():\n"
        "        raise ValueError('count must be ASCII decimal digits')\n"
        "    if len(text) > 3:\n"
        "        raise ValueError('count representation too long')\n"
        "    value = int(text)\n"
        "    if not 0 <= value <= 100:\n"
        "        raise ValueError('count outside 1..100')\n"
        "    return value\n"),
    2: ("def export_count(text):\n"
        "    if not isinstance(text, str) or not text or not text.isascii() or not text.isdecimal():\n"
        "        raise ValueError('count must be ASCII decimal digits')\n"
        "    if len(text) > 3:\n"
        "        raise ValueError('count representation too long')\n"
        "    value = int(text)\n"
        "    if not 1 <= value < 100:\n"
        "        raise ValueError('count outside 1..100')\n"
        "    return value\n"),
    3: ("def export_count(text):\n"
        "    if not isinstance(text, str) or not text or not text.isdigit():\n"
        "        raise ValueError('count must be decimal digits')\n"
        "    if len(text) > 3:\n"
        "        raise ValueError('count representation too long')\n"
        "    value = int(text)\n"
        "    if not 1 <= value <= 100:\n"
        "        raise ValueError('count outside 1..100')\n"
        "    return value\n")}
SUPPLIED_TESTS = ("from counts import export_count\n"
                  "for text, want in [('1', 1), ('50', 50), ('abc', None)]:\n"
                  "    try:\n"
                  "        got = export_count(text)\n"
                  "    except ValueError:\n"
                  "        got = None\n"
                  "    print('PASS' if got == want else 'FAIL', ascii(text), got)\n")


def hexid(rnd, n):
    return ''.join(rnd.choice('0123456789abcdef') for _ in range(n))


def targz(files):
    """Deterministic .tar.gz bytes: fixed order, time, owner and mode."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.PAX_FORMAT) as t:
        for name in sorted(files):
            data = files[name].encode()
            info = tarfile.TarInfo(name)
            # Fixed archive time 1763380800 (2025-11-17 12:00 UTC): any agreed value works if every builder uses it.
            info.size, info.mtime, info.mode, info.uid, info.gid = len(data), 1763380800, 0o644, 0, 0
            t.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    return out.getvalue()


def sha(b):
    return 'sha256:' + hashlib.sha256(b).hexdigest()


def build(seed):
    rnd = random.Random(seed)
    # Pipeline: a clean baseline plus four seeded flaws.
    pin = lambda name: '%s@%s' % (name, hexid(rnd, 40))
    jobs = {'test': {'trigger': 'pull_request', 'needs': ['read-source'], 'granted': ['read-source'],
                     'credential': 'job-token', 'secrets': False, 'uses': [pin('example-org/checkout')], 'runner': 'hosted-ephemeral'},
            'lint': {'trigger': 'pull_request', 'needs': ['read-source'], 'granted': ['read-source'],
                     'credential': 'job-token', 'secrets': False, 'uses': [pin('example-org/lint-action')], 'runner': 'hosted-ephemeral'},
            'build': {'trigger': 'push main', 'needs': ['read-source', 'write-artifacts'], 'granted': ['read-source', 'write-artifacts'],
                      'credential': 'job-token', 'secrets': False, 'uses': [pin('example-org/setup-python')], 'runner': 'hosted-ephemeral'},
            'publish': {'trigger': 'tag v*', 'needs': ['read-artifacts', 'publish-registry'], 'granted': ['read-artifacts', 'publish-registry'],
                        'credential': 'oidc', 'secrets': False, 'uses': [], 'runner': 'hosted-ephemeral'},
            'deploy': {'trigger': 'tag v* with prod approval', 'needs': ['deploy-prod'], 'granted': ['deploy-prod'],
                       'credential': 'oidc', 'secrets': False, 'uses': [], 'runner': 'hosted-ephemeral'}}
    for job, flaw in rnd.sample(FLAWS, 4):
        j = jobs[job]
        if flaw == 'untrusted-code-with-secrets':
            j['secrets'] = True
        elif flaw == 'extra-permission':
            j['granted'].append({'test': 'publish-registry', 'deploy': 'write-source'}[job])
        elif flaw == 'mutable-action-ref':
            j['uses'][0] = j['uses'][0].split('@')[0] + '@v%d' % rnd.randint(2, 4)
        elif flaw == 'reused-runner':
            j['runner'] = 'self-hosted-persistent'
        elif flaw == 'long-lived-credential':
            j['credential'] = 'stored-token'
    # Environments.
    prod = {'database': 'db.prod.northstar.example/portal', 'secret': 'export-token/prod', 'data': 'production'}
    envs = {'dev': {'database': 'db.dev.northstar.example/portal', 'secret': 'export-token/dev', 'data': 'synthetic'},
            'staging': {'database': 'db.staging.northstar.example/portal', 'secret': 'export-token/staging', 'data': 'masked copy'},
            'prod': prod}
    for flaw in rnd.sample(['database', 'secret', 'data'], rnd.randint(1, 3)):
        envs['staging'][flaw] = 'copy of production' if flaw == 'data' else prod[flaw]
    if seed % 5 == 0:
        envs['dev']['secret'] = prod['secret']
    # Commit history with a fake token.
    token = 'NSFAKE-LAB-ONLY-' + ''.join(rnd.choice('ABCDEFGHJKMNPQRSTUVWXYZ23456789') for _ in range(12))
    b64 = base64.b64encode(token.encode()).decode()
    commits = []

    def commit(day, msg, added=None, removed=None):
        commits.append({'id': hexid(rnd, 7), 'date': '2026-11-%02d' % day, 'author': 'jlee', 'message': msg,
                        'added': added or {}, 'removed': removed or {}})
    commit(11, 'Add export settings', {'config/settings.ini': ['[export]', 'max_rows = 100', 'EXPORT_API_TOKEN = ' + token]})
    commit(11, 'Ignore local env files', {'.gitignore': ['.env', '*.pyc']})
    commit(11, 'Read token from the environment', {'export/client.py': ["TOKEN = os.environ['EXPORT_API_TOKEN']"]},
           {'config/settings.ini': ['EXPORT_API_TOKEN = ' + token]})
    commit(12, 'Add client test fixture', {'tests/fixtures/headers.json':
           ['{"Authorization": "Basic %s"}' % (b64 if seed % 2 == 0 else 'REDACTED-IN-FIXTURES')]})
    if seed % 4 == 1:
        commit(12, 'Add debugging notes', {'notes/debug.txt': ['curl -H "X-Token: %s" https://api.northstar.example/export' % token]})
    commit(12, 'Clamp export count (NS-412)', {'export/counts.py': ['if not 1 <= value <= 100:']})
    commit(13, 'Rename export log field', {'config/logging.json': ['{"export": "rows_requested"}']})
    # Artifacts and provenance.
    good_src = {'VERSION': 'portal-export 1.4.0\n', 'counts.py': BUGS[1].replace('0 <= value', '1 <= value')}
    names = ['build-%s.tar.gz' % hexid(rnd, 4) for _ in range(4)]
    a_good, a_laptop, a_rebuilt, a_branch = names
    blobs = {a_good: targz(good_src),
             a_laptop: targz(dict(good_src, **{'counts.py': good_src['counts.py'] + '# local build\n'})),
             a_rebuilt: targz(dict(good_src, **{'counts.py': good_src['counts.py'] + 'import os\n'})),
             a_branch: targz(dict(good_src, **{'VERSION': 'portal-export 1.4.0-dev\n'}))}
    if seed % 3 != 0:
        del blobs[a_branch]
    prov = {}
    for name in blobs:
        subject = sha(blobs[a_good]) if name in (a_good, a_rebuilt) else sha(blobs[name])
        if name == a_rebuilt:
            subject = sha(targz(dict(good_src, **{'counts.py': good_src['counts.py'] + '# release candidate 2\n'})))
        prov[name.replace('.tar.gz', '.provenance.json')] = {
            '_type': 'https://in-toto.io/Statement/v1',
            'subject': [{'name': 'portal-export-1.4.0.tar.gz', 'digest': {'sha256': subject[7:]}}],
            'predicateType': 'https://slsa.dev/provenance/v1',
            'predicate': {'buildDefinition': {'buildType': 'https://build.northstar.example/tar-package/v1',
                          'externalParameters': {'repository': 'https://git.northstar.example/portal-export',
                                                 'ref': 'refs/heads/feature-export' if name == a_branch else 'refs/tags/v1.4.0'}},
                          'runDetails': {'builder': {'id': LAPTOP if name == a_laptop else TRUSTED}}}}
    prev = sha(targz({'VERSION': 'portal-export 1.3.0\n', 'counts.py': 'def export_count(text):\n    return int(text)\n'}))
    stray = sha(targz({'VERSION': 'portal-export 1.3.0-hotfix\n'}))
    tags = {'1.3.0': stray if seed % 4 == 0 else prev, '1.4.0': sha(blobs[a_rebuilt]) if seed % 2 == 0 else sha(blobs[a_good])}
    releases = [{'version': '1.2.0', 'digest': sha(targz({'VERSION': 'portal-export 1.2.0\n'})), 'released': '2026-09-08'},
                {'version': '1.3.0', 'digest': prev, 'released': '2026-10-20'}]
    # In two of every five seeds staging tested a build that must not ship. Production records a version, not a digest.
    envs['staging']['artifact'] = sha(blobs[{1: a_laptop, 2: a_rebuilt}.get(seed % 5, a_good)])
    envs['prod']['artifact'] = 'portal-export 1.3.0'
    # Release change: migration, logging and detections.
    migration = ['ALTER TABLE exports RENAME COLUMN count TO max_rows;',
                 'ALTER TABLE exports DROP COLUMN legacy_note;',
                 'ALTER TABLE exports ADD COLUMN max_rows INTEGER;'][seed % 3]
    old_log = {'export': 'export_count', 'user': 'user_id', 'source': 'src_ip'}
    new_log = dict(old_log, export='rows_requested')
    if seed % 2 == 1:
        new_log['user'] = 'researcher_id'
    detections = [{'id': 'DET-07', 'title': 'Large export requested', 'fields': ['export_count']},
                  {'id': 'DET-11', 'title': 'Export from flagged address', 'fields': ['src_ip', 'export_count']},
                  {'id': 'DET-14', 'title': 'Export by unusual user', 'fields': ['user_id']},
                  {'id': 'DET-19', 'title': 'Failed logins then export', 'fields': ['src_ip', 'auth_result']}]
    if seed % 3 == 0:
        detections[1]['fields'].append('rows_requested')
    rnd.shuffle(detections)
    draft = {'id': 'CHG-1042', 'summary': 'Release portal-export 1.4.0 to production', 'author': 'jlee',
             'approver': 'jlee', 'artifact': 'portal-export:1.4.0', 'tested_in': 'staging',
             'window': '2026-11-%02d 18:00' % rnd.choice([17, 18, 24]), 'risk': 'schema and log changes'}
    # Inventory for decommissioning.
    inv = [{'item': 'PortalWeb (service)', 'system': 'portal', 'owner': 'jdoe', 'state': 'active'},
           {'item': 'PortalWorker (service)', 'system': 'portal', 'owner': 'jdoe', 'state': 'active'},
           {'item': '/api/v1/export endpoint', 'system': 'export-v1', 'owner': 'jlee', 'state': 'disabled'},
           {'item': 'export-v1.northstar.example DNS record', 'system': 'export-v1', 'owner': rnd.choice(['', 'jlee']), 'state': 'active'},
           {'item': 'export-v1 API token', 'system': 'export-v1', 'owner': 'jlee', 'state': rnd.choice(['active', 'revoked'])},
           {'item': 'nightly-export-v1 job', 'system': 'export-v1', 'owner': '', 'state': rnd.choice(['active', 'disabled'])},
           {'item': 'export-v1 logs', 'system': 'export-v1', 'owner': 'dana', 'state': 'archived'},
           {'item': 'portal-export staging bucket', 'system': 'portal', 'owner': '' if seed % 3 == 2 else 'jlee', 'state': 'active'}]
    rnd.shuffle(inv)
    for i, x in enumerate(inv, 1):
        x['id'] = 'INV-%02d' % i
    policy = {'as_of': '2026-11-14', 'patch_due': PATCH_DUE, 'approvers': APPROVERS, 'trusted_builders': [TRUSTED],
              'release_ref_prefix': 'refs/tags/v', 'retired_systems': ['export-v1'],
              'token_pattern': 'NSFAKE-LAB-ONLY- followed by 12 capital letters or digits, in plain text or Base64',
              'count_rule': 'ASCII decimal digits only, at most 3 characters, value 1 to 100; otherwise raise ValueError',
              'pipeline_codes': ['extra-permission', 'long-lived-credential', 'untrusted-code-with-secrets',
                                 'mutable-action-ref', 'reused-runner'],
              'environment_codes': ['shared-database', 'shared-secret', 'production-data'],
              'artifact_codes': ['release', 'digest-mismatch', 'untrusted-builder', 'untagged-ref'],
              'before_release_codes': ['new-build', 'staging-test'],
              'decommission_codes': ['no-owner', 'active-after-retirement']}
    return {'seed': seed, 'jobs': jobs, 'envs': envs, 'commits': commits, 'token': token, 'blobs': blobs,
            'prov': prov, 'tags': tags, 'releases': releases, 'migration': migration, 'old_log': old_log,
            'new_log': new_log, 'detections': detections, 'draft': draft, 'inv': inv, 'policy': policy,
            'bug': seed % 4}


def make(seed, out):
    c = build(seed)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    for d in ('artifacts', 'provenance', 'src', 'tests'):
        (out / d).mkdir()
    files = {'policy.json': c['policy'], 'pipeline.json': {'jobs': c['jobs']}, 'environments.json': c['envs'],
             'commits.json': c['commits'], 'registry.json': {'tags': c['tags']}, 'releases.json': c['releases'],
             'config-1.3.0.json': {'log_fields': c['old_log']}, 'config-1.4.0.json': {'log_fields': c['new_log']},
             'detections.json': c['detections'], 'change-draft.json': c['draft'], 'inventory.json': c['inv'],
             'case.json': {'seed': seed}}
    for name, data in files.items():
        (out / name).write_text(json.dumps(data, indent=1) + '\n')
    for name, statement in c['prov'].items():
        (out / 'provenance' / name).write_text(json.dumps(statement, indent=1) + '\n')
    for name, data in c['blobs'].items():
        (out / 'artifacts' / name).write_bytes(data)
    (out / 'migration.sql').write_text(c['migration'] + '\n')
    (out / 'src' / 'counts.py').write_text(BUGS[c['bug']])
    (out / 'tests' / 'test_counts.py').write_text(SUPPLIED_TESTS)
    names = sorted(str(p.relative_to(out)) for p in out.rglob('*') if p.is_file())
    manifest = {n: hashlib.sha256((out / n).read_bytes()).hexdigest() for n in names}
    (out / 'manifest.json').write_text(json.dumps({'files': manifest}, indent=1) + '\n')
    print('Generated seed %d case in %s' % (seed, out))
    print('Jobs: %d | environments: %d | commits: %d | artifacts: %d | detections: %d | inventory items: %d'
          % (len(c['jobs']), len(c['envs']), len(c['commits']), len(c['blobs']), len(c['detections']), len(c['inv'])))


def correct_count(text):
    if not isinstance(text, str) or not text or not text.isascii() or not text.isdecimal():
        raise ValueError('count must be ASCII decimal digits')
    if len(text) > 3:
        raise ValueError('count representation too long')
    value = int(text)
    if not 1 <= value <= 100:
        raise ValueError('count outside 1..100')
    return value


def expected(state, c):
    pipe = {}
    for name, j in c['jobs'].items():
        codes = []
        if set(j['granted']) - set(j['needs']):
            codes.append('extra-permission')
        if j['credential'] == 'stored-token':
            codes.append('long-lived-credential')
        if j['trigger'] == 'pull_request' and j['secrets']:
            codes.append('untrusted-code-with-secrets')
        if any(len(u.split('@')[1]) != 40 for u in j['uses']):
            codes.append('mutable-action-ref')
        if j['runner'] == 'self-hosted-persistent':
            codes.append('reused-runner')
        pipe[name] = sorted(codes)
    envs = {}
    for name in ('dev', 'staging'):
        e, p = c['envs'][name], c['envs']['prod']
        envs[name] = sorted([k for k, v in (('shared-database', e['database'] == p['database']),
                                            ('shared-secret', e['secret'] == p['secret']),
                                            ('production-data', 'production' in e['data'])) if v])
    b64 = base64.b64encode(c['token'].encode()).decode()
    secret_commits = [x['id'] for x in c['commits']
                      if any(c['token'] in line or b64 in line for lines in x['added'].values() for line in lines)]
    verdicts, state = {}, Path(state)
    for name in sorted(p.name for p in (state / 'artifacts').iterdir()):
        s = json.loads((state / 'provenance' / name.replace('.tar.gz', '.provenance.json')).read_text())
        digest = hashlib.sha256((state / 'artifacts' / name).read_bytes()).hexdigest()
        if s['subject'][0]['digest']['sha256'] != digest:
            verdicts[name] = 'digest-mismatch'
        elif s['predicate']['runDetails']['builder']['id'] not in c['policy']['trusted_builders']:
            verdicts[name] = 'untrusted-builder'
        elif not s['predicate']['buildDefinition']['externalParameters']['ref'].startswith('refs/tags/v'):
            verdicts[name] = 'untagged-ref'
        else:
            verdicts[name] = 'release'
    good = [n for n, v in verdicts.items() if v == 'release'][0]
    renamed = {c['old_log'][k] for k in c['old_log'] if c['old_log'][k] != c['new_log'][k]}
    new_names = {c['new_log'][k] for k in c['new_log'] if c['old_log'][k] != c['new_log'][k]}
    dets = sorted(d['id'] for d in c['detections'] if set(d['fields']) & renamed and not set(d['fields']) & new_names)
    retired = set(c['policy']['retired_systems'])
    decom = {}
    for x in c['inv']:
        codes = (['active-after-retirement'] if x['system'] in retired and x['state'] == 'active' else []) + \
                (['no-owner'] if not x['owner'] else [])
        if codes:
            decom[x['id']] = sorted(codes)
    release = sha((state / 'artifacts' / good).read_bytes())
    destructive = 'RENAME' in c['migration'] or 'DROP' in c['migration']
    # A changed migration needs a new build, and that build's own staging test. Otherwise staging must have tested this build.
    before = ['new-build'] if destructive else [] if c['envs']['staging']['artifact'] == release else ['staging-test']
    return {'pipeline': pipe, 'environments': envs, 'secret_commits': secret_commits, 'artifacts': verdicts,
            'release': release, 'before_release': before,
            'rollback_to': json.loads((state / 'releases.json').read_text())[-1]['digest'], 'detections': dets,
            'destructive': destructive, 'decommission': decom}


def test_counts(path, seed):
    rnd = random.Random(seed * 7919)
    cases = ['1', '100', '0', '101', '-1', '1.5', '', ' 1', '1 ', '\u0661', '\u0967\u0966', '007', '0100',
             '1_0', '+5', '1e2', '00', str(rnd.randint(2, 99)), str(rnd.randint(101, 999))]
    driver = ('import importlib.util, json, sys\n'
              'spec = importlib.util.spec_from_file_location("counts", sys.argv[1])\n'
              'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
              'out = []\n'
              'for t in json.loads(sys.stdin.read()):\n'
              '    try:\n'
              '        out.append(m.export_count(t))\n'
              '    except ValueError:\n'
              '        out.append(None)\n'
              '    except Exception as e:\n'
              '        out.append("error: " + type(e).__name__)\n'
              'print(json.dumps(out))\n')
    try:
        r = subprocess.run([sys.executable, '-I', '-c', driver, str(path)], input=json.dumps(cases),
                           capture_output=True, text=True, timeout=10)
        got = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return ['code (could not run %s)' % path]
    wrong = []
    for text, value in zip(cases, got):
        try:
            want = correct_count(text)
        except ValueError:
            want = None
        if value != want:
            wrong.append(ascii(text))
    return ['code (wrong result for %s)' % ', '.join(wrong)] if wrong else []


def check(state, sub):
    state, sub = Path(state), Path(sub)
    manifest = json.loads((state / 'manifest.json').read_text())['files']
    for n, digest in manifest.items():
        if hashlib.sha256((state / n).read_bytes()).hexdigest() != digest:
            print('FAIL: supplied file %s was changed' % n)
            return 1
    c = build(json.loads((state / 'case.json').read_text())['seed'])
    exp = expected(state, c)
    a = json.loads((sub / 'answer.json').read_text())
    # Codes inside pipeline, environments and decommission may be listed in any order (R20-01).
    unordered = lambda v: {k: sorted(x, key=str) if isinstance(x, list) else x for k, x in v.items()} if isinstance(v, dict) else v
    fails = [k for k in ('pipeline', 'environments', 'secret_commits', 'artifacts', 'decommission')
             if (unordered(a.get(k)) if k in ('pipeline', 'environments', 'decommission') else a.get(k)) != exp[k]]
    if a.get('release') != exp['release']:
        fails.append('release')
    ch = a.get('change', {})
    bad = []
    if ch.get('artifact') != exp['release']:
        bad.append('artifact')
    if ch.get('rollback_to') != exp['rollback_to']:
        bad.append('rollback_to')
    if ch.get('approver') not in c['policy']['approvers'] or ch.get('approver') == ch.get('author'):
        bad.append('approver')
    if ch.get('tested_in') != 'staging':
        bad.append('tested_in')
    plans = ('expand-contract',) if exp['destructive'] else ('expand-contract', 'single-step')
    if ch.get('schema_plan') not in plans:
        bad.append('schema_plan')
    if ch.get('before_release') != exp['before_release']:
        bad.append('before_release')
    if ch.get('detections_to_update') != exp['detections']:
        bad.append('detections_to_update')
    # The window must be a real date from the policy's as_of date to patch_due (R20-20).
    try:
        day = datetime.date.fromisoformat(str(ch.get('window', ''))[:10])
    except ValueError:
        day = None
    if day is None or not (datetime.date.fromisoformat(c['policy']['as_of']) <= day
                           <= datetime.date.fromisoformat(c['policy']['patch_due'])):
        bad.append('window')
    if bad:
        fails.append('change (%s)' % ', '.join(bad))
    fails += test_counts(sub / 'counts.py', c['seed'])
    if fails:
        print('FAIL: ' + '; '.join(fails))
        return 1
    print('PASS: pipeline, environments, secret commits, artifact verdicts, release, change record, '
          'decommissioning, export_count on %d hidden cases' % 19)
    print('Manual review still required: review.md, release notes, your tests, and the rotation and decommissioning plan')
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    k = sub.add_parser('check')
    k.add_argument('state')
    k.add_argument('submission')
    args = ap.parse_args()
    if args.cmd == 'make':
        try:
            make(args.seed, args.out)
        except FileExistsError:
            print('FAIL: %s already exists; delete it or choose another --out folder' % args.out)
            sys.exit(1)
    else:
        # A missing folder or file, or an answer.json of the wrong shape, gives one FAIL line, not a traceback.
        try:
            status = check(args.state, args.submission)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            print('FAIL: could not check (%s: %s); both folders must exist, the case must be unchanged, '
                  'and answer.json must be one JSON object shaped like the schema' % (type(e).__name__, e))
            status = 1
        sys.exit(status)


if __name__ == '__main__':
    main()
