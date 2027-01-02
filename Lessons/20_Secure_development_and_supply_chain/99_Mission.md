# Mission 20: Protect Northstar’s release pipeline and make a small change reviewable

Module 20: Secure development and supply chain

## Briefing

Jordan Lee's (`jlee`) export fix is ready to ship. It's the change that came out of the portal incident: export counts limited to 1 through 100 (NS-412), with the log field renamed so the new behavior is visible. The fix is small. Everything around it isn't. The pipeline that builds it has grown permissions nobody reviewed, the history behind it holds a credential, the registry offers more than one "1.4.0", the change record was written in a hurry, the old export service never quite went away, and the code itself passes the tests it shipped with.

Your job is to apply Module 20 to this release. Review the pipeline and the environments, find every commit that added the credential, decide which build may be released and what to roll back to, write a change record an approver can sign, list what the retired service left behind, and fix the code so it meets its requirement, not just its tests.

This is a new, seed-generated training case. Every record is made up: the pipeline, environments, commits, builds, provenance, registry, detections, inventory and people. The lessons' small models differ from it in places: here the leaked token hasn't been replaced yet, and some items have another owner. Go by the files of your case. Hostnames end in `.example`, the action pins are random hex, and the credential is a labeled fake that grants nothing. The case doesn't claim, and nothing in it shows, that Northstar's build system was compromised. Nothing touches a real network, a real CI service or your Windows host.

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

- Work through [The secure development lifecycle](20-01_secure-sdlc.md) (Lesson 20.1), [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2), [Security testing tools: SAST, DAST and SCA](20-03_sast-dast-sca.md) (Lesson 20.3), [Dependencies and SBOMs](20-04_sbom.md) (Lesson 20.4), [Secrets in code and pipelines](20-05_secrets-in-code.md) (Lesson 20.5), [Build and release integrity](20-06_build-integrity.md) (Lesson 20.6) and [Releasing safely](20-07_safe-releases.md) (Lesson 20.7). The rules in this mission are the ones those lessons used, written into `policy.json`.
- Allow 95 to 145 minutes. Work in WSL2 Ubuntu 24.04 or a Linux VM with Python 3.10 or later; only the standard library is needed. Nothing here needs `sudo`, changes your system or uses the network, so no snapshot is needed.
- Tested on Ubuntu 24.04 with Python 3.12.3 (seeds 1 to 300) and with Python 3.13.18 (seeds 1 to 60). The generator uses Python's seeded random module and builds its archives with Python's `tarfile` and `gzip` modules, so the same seed produces the same case on the same Python version; the seed-8 digests below came out the same on both. The archive bytes also depend on the compression library Python uses: a Python linked against a different one, such as zlib-ng, which some Linux distributions ship in place of zlib, can produce different digests. The checker still works, because it hashes the files in your own `state` folder.

The complete setup and checker script is printed here, byte-identical to the tested file. Make the folder with `mkdir -p ~/m20lab/mission`, save the script there as `mission20.py`, and read it before you run it. It's a transparent practice grader, not an anti-cheating system: the expected results and the hidden code tests are computed in `expected`, `after_want` and `test_counts`, and `audit_log` draws what happened, so reading those before your attempt defeats the exercise. The checker runs your `counts.py` in a separate Python process with a 10-second limit, using `-I` (isolated mode, which ignores Python's environment variables and your user site-packages folder). That isn't a sandbox: the process runs as you, with your permissions, so treat it like any code you execute.

```python
#!/usr/bin/env python3
"""Mission 20: protect Northstar's release pipeline and make a small change reviewable.
Made-up, seed-generated training case. Standard library only.
  python3 mission20.py make --seed N --out state
  python3 mission20.py check state submission"""
import argparse, base64, datetime, gzip, hashlib, io, json, os, random, subprocess, sys, tarfile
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


def audit_log(c):
    """audit.json: seven days of two logs. Its own random object, so no other file of the case changes."""
    rnd = random.Random('audit-%d' % c['seed'])
    days = ['2026-11-%02d' % d for d in range(8, 15)]
    bad, good = rebuilt_and_release(c)
    tested = c['envs']['staging']['artifact']
    states = {x['item']: x['state'] for x in c['inv']}
    job_on = states['nightly-export-v1 job'] == 'active'
    scopes = lambda: ['read exports'] + rnd.choice([[], ['change export settings']])
    tokens = {'portal-export': {'sha256': hashlib.sha256(c['token'].encode()).hexdigest(), 'allows': scopes()},
              'export-v1': {'sha256': hexid(rnd, 64), 'allows': scopes()}}
    api, pulls = [], []
    clock = lambda lo, hi: '%02d:%02d:%02d' % (rnd.randint(lo, hi), rnd.randint(0, 59), rnd.randint(0, 59))

    def call(day, hours, token, client, what, result='accepted'):
        api.append({'time': '%sT%sZ' % (day, clock(*hours)), 'token': token, 'client': client, 'call': what, 'result': result})

    def pull(day, hours, client, asked, digest):
        pulls.append({'time': '%sT%sZ' % (day, clock(*hours)), 'client': client, 'asked': asked, 'delivered': digest})
    # The leaked token: used by a stranger, not used, or no record for a day that matters. Some lost days don't matter.
    story = rnd.choice(['used', 'not used', 'no record'])
    lost_api = {'used': rnd.choice([None, '2026-11-09', '2026-11-11']), 'not used': rnd.choice([None, '2026-11-08', '2026-11-10']),
                'no record': rnd.choice(days[3:6])}[story]
    addresses = ['192.0.2.%d' % n for n in rnd.sample(range(20, 230), 3)]
    for day in days:
        call(day, (7, 11), 'portal-export', rnd.choice(['portal', 'portal', 'staging']), 'read exports')
        if job_on:
            call(day, (2, 2), 'export-v1', 'job-runner', 'read exports',
                 'accepted' if states['export-v1 API token'] == 'active' else 'refused')
    call(rnd.choice([d for d in days[2:6] if d != lost_api]), (12, 20), 'portal-export', 'portal', 'make download link')
    call(rnd.choice([d for d in days[1:6] if d != lost_api]), (1, 5), 'not recognized', addresses[0], 'read exports', 'refused')
    if story == 'used':
        for what in ['read exports'] + rnd.choice([[], ['make download link']]):
            call(rnd.choice([d for d in days[4:6] if d != lost_api]), (13, 22), 'portal-export', addresses[1], what)
    if states['export-v1 API token'] == 'active' and rnd.random() < 0.5:
        for what in ['read exports'] + rnd.choice([[], ['make download link']]):
            call(rnd.choice([d for d in days[1:6] if d != lost_api]), (13, 22), 'export-v1', addresses[2], what)
    # The build whose bytes don't match. No 1.4.0 build is older than the last commit, November 13.
    staged = tested == bad
    story = 'pulled' if staged else rnd.choice(['pulled', 'not pulled', 'no record'])
    lost_pulls = {'pulled': rnd.choice([None, '2026-11-09', '2026-11-12']), 'not pulled': rnd.choice([None, '2026-11-08', '2026-11-11']),
                  'no record': rnd.choice(days[5:])}[story]
    moved = c['tags']['1.4.0'] == bad
    late = '2026-11-14' if lost_pulls != '2026-11-14' else '2026-11-13'
    for day in rnd.sample(days[:5], 2):
        pull(day, (6, 9), 'production', c['releases'][-1]['digest'], c['releases'][-1]['digest'])
    first = '2026-11-13' if lost_pulls != '2026-11-13' else '2026-11-14'
    pull(first, (9, 9), 'staging', '1.4.0' if staged and moved else tested, tested)
    pull(first, (8, 8), 'build-check', good, good)
    if story == 'pulled':
        for client in rnd.sample(['demo-host', 'training-host'], rnd.choice([0, 1] if staged else [1, 1, 2])):
            pull(late, (10, 11), client, '1.4.0' if moved else bad, bad)
    out = {'note': 'Made-up log of two services. An entry holds the name of a token, never the token. Times are UTC.',
           'kept': 'seven days; the oldest day is deleted every night', 'download_links': 'work for 7 days without any token',
           'own_clients': ['portal', 'staging', 'job-runner', 'build-check', 'production', 'demo-host', 'training-host'],
           'tokens': tokens, 'export_v1_retired': '2026-10-01',
           'logs': {'export-api': {'first_day': days[0], 'last_day': days[-1], 'no_record_for': [lost_api] if lost_api else []},
                    'registry-pulls': {'first_day': days[0], 'last_day': days[-1], 'no_record_for': [lost_pulls] if lost_pulls else []}}}
    for key, label, rows, lost in (('export_api', 'API', api, lost_api), ('registry_pulls', 'PULL', pulls, lost_pulls)):
        rows = sorted((r for r in rows if r['time'][:10] != lost), key=lambda r: r['time'])
        out[key] = [dict({'id': '%s-%02d' % (label, i)}, **r) for i, r in enumerate(rows, 1)]
    return out


def rebuilt_and_release(c):
    """The digests of the build that doesn't match its statement and of the build to release."""
    found = {}
    for name, data in c['blobs'].items():
        s = c['prov'][name.replace('.tar.gz', '.provenance.json')]
        if 'sha256:' + s['subject'][0]['digest']['sha256'] != sha(data):
            found['bad'] = sha(data)
        elif s['predicate']['runDetails']['builder']['id'] == TRUSTED and \
                s['predicate']['buildDefinition']['externalParameters']['ref'].startswith('refs/tags/v'):
            found['good'] = sha(data)
    return found['bad'], found['good']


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
             'case.json': {'seed': seed}, 'audit.json': audit_log(c)}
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


AFTER_ORDER = [('save-logs',), ('revoke-leaked-token', 'revoke-v1-token', 'stop-job', 'withdraw-build', 'move-tag'),
               ('cancel-links', 'redeploy'), ('remove-dns', 'block-address'), ('search-logs',)]


def after_want(c):
    """The four answers for each case, worked out from audit.json, the inventory and the registry tags."""
    log = audit_log(c)
    bad = rebuilt_and_release(c)[0]
    states = {x['item']: x['state'] for x in c['inv']}
    known = set(log['logs']) | {r['id'] for r in log['export_api'] + log['registry_pulls']}
    lost = {name: log['logs'][name]['no_record_for'] for name in log['logs']}
    want = {}

    def token_case(name, since):
        hits = [r for r in log['export_api'] if r['token'] == name and r['result'] == 'accepted'
                and r['client'] not in log['own_clients'] and r['time'][:10] >= since]
        gap = since < log['logs']['export-api']['first_day'] or any(d >= since for d in lost['export-api'])
        links = any(r['call'] == 'make download link' for r in hits)
        allows = log['tokens'][name]['allows']
        return {'used': 'yes' if hits else 'not-known' if gap else 'no',
                'shown': [(r['id'],) for r in hits] or [('export-api',)], 'known': known, 'order': AFTER_ORDER,
                'exposed': ([code for code, what in (('export-data', 'read exports'), ('export-settings', 'change export settings'))
                             if what in allows], []),
                'replace': (['save-logs', 'search-logs'] + ['cancel-links'] * links,
                            ['block-address'] * bool(hits) + ['cancel-links'] * (gap and not links)),
                'not_known': (['export-api-admin'] * gap, ['data-owner'] + ['export-api-admin'] * (not gap and bool(hits)))}
    w = want['leaked-token'] = token_case('portal-export', min(x['date'] for x in c['commits'] if any(
        c['token'] in line for lines in x['added'].values() for line in lines)))
    w['replace'][0].append('revoke-leaked-token')
    w['not_known'][0].append('git-admin')
    w['not_known'][1].append('build-admin')
    # No build of 1.4.0 is older than its last commit.
    since = max(x['date'] for x in c['commits'])
    hits = [r for r in log['registry_pulls'] if r['delivered'] == bad]
    gap, moved = any(d >= since for d in lost['registry-pulls']), c['tags']['1.4.0'] == bad
    want['wrong-build'] = {
        'used': 'yes' if hits else 'not-known' if gap else 'no',
        'shown': [(r['id'],) for r in hits] or [('registry-pulls',)], 'known': known, 'order': AFTER_ORDER,
        'exposed': ([r['client'] for r in hits], ['export-data'] * any(r['client'] == 'staging' for r in hits)),
        'replace': (['save-logs', 'withdraw-build', 'search-logs'] + ['move-tag'] * moved + ['redeploy'] * bool(hits),
                    ['redeploy'] * (gap and not hits)),
        'not_known': (['build-admin'] + ['registry-admin'] * (moved or gap), ['registry-admin'] + ['system-owner'] * (gap or bool(hits))
                      + ['data-owner'] * any(r['client'] == 'staging' for r in hits))}
    if states['export-v1 API token'] == 'active':
        w = want['v1-token'] = token_case('export-v1', log['export_v1_retired'])
        w['replace'][0].extend(['revoke-v1-token', 'remove-dns'] + ['stop-job'] * (states['nightly-export-v1 job'] == 'active'))
    return want


def after_check(c, state, sub):
    """The second half of the check: after.json. Returns True when it is done."""
    if not (state / 'audit.json').is_file():
        print('FAIL after: this case has no audit.json, because an earlier mission20.py made it: make the same seed again '
              'in a new folder and check against that one; your other files stay as they are')
        print('After you close it: not finished')
        return False
    return after_report(after_want(c), str(sub / 'after.json'))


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
    else:
        print('PASS: pipeline, environments, secret commits, artifact verdicts, release, change record, '
              'decommissioning, export_count on %d hidden cases' % 19)
        print('Manual review still required: review.md, release notes, your tests, and the rotation and decommissioning plan')
    after = after_check(c, state, sub)
    if fails or not after:
        print('Still open: ' + ' and '.join(['answer.json or counts.py'] * bool(fails) + ['after.json'] * (not after)))
        return 1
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
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            print('FAIL: could not check (%s: %s); both folders must exist, the case must be unchanged, '
                  'and answer.json must be one JSON object shaped like the schema' % (type(e).__name__, e))
            status = 1
        sys.exit(status)


if __name__ == '__main__':
    main()
```

After you save it, confirm your copy matches the printed script. A missing or changed line is the usual reason a copied script fails:

**Linux**

```bash
# Work in the Mission folder
cd ~/m20lab/mission
# Hash your saved copy of mission20.py, to compare with the hash printed below
sha256sum mission20.py
```
```text
bdab8e83381b9415812ab4df161bdf9ba1c4023a1f547315167a39449c260d14  mission20.py
```

If your digest differs, copy the whole block again, from the first line to the last, and save it over the old file.

**If you did this Mission before it had a task 9:** the script has grown by one file, `state/audit.json`, and by task 9. Your `answer.json` and `counts.py` still hold: the same seed makes the same other files, and the old script still checks the old answers. To add task 9, save the new script, make your seed again in a new folder, and write only `after.json`.

## Your tasks

1. **Generate and verify the case.** Run `python3 mission20.py make --seed N --out state` with a seed of your choice. Check every file in `state/manifest.json` before you use it, and don't edit anything in `state`. The purpose is to know your inputs are exactly what the generator made. Expected: the two summary lines `make` prints, and every manifest digest matching (the first example below does this check). If `make` says the folder already exists, you generated it before: delete it with `rm -r state` or choose another `--out` folder. If a digest doesn't match, delete `state` and generate it again.
2. **Review the pipeline.** The purpose is to keep each job from reaching more than it needs. For each job in `pipeline.json`, list every finding code from `policy.json` that applies: `extra-permission` (granted beyond needs), `long-lived-credential` (a stored token), `untrusted-code-with-secrets` (a pull request job with secrets), `mutable-action-ref` (an action not pinned to a 40-character commit) and `reused-runner` (a persistent self-hosted runner). Use an empty list for a clean job. This case checks only the length of the ref; a real review also confirms the commit is in the action's own repository, not a fork, as GitHub's hardening guidance says.
3. **Check the environments.** For `dev` and `staging` in `environments.json`, list `shared-database`, `shared-secret` or `production-data` where they apply. Each one means testing outside production can reach or expose production.
4. **Find the credential in history.** `token_pattern` in `policy.json` describes the token in words; turn it into a regular expression such as `NSFAKE-LAB-ONLY-[A-Z0-9]{12}`. List, in the order they appear in `commits.json`, every commit whose added lines contain the token in plain text or Base64. A Base64 copy doesn't contain the prefix, so decode Base64-looking strings in added lines and search the decoded text. The checker counts a commit when an added line contains the whole token or the Base64 of the whole token. Removed lines don't count: the commit that removed the token didn't add it.
5. **Decide what ships.** For each file in `artifacts`, compute its SHA-256 and read its statement in `provenance`. Give the first failing check, in this order: `digest-mismatch`, `untrusted-builder` (not in `trusted_builders`), `untagged-ref` (the source ref doesn't start with `refs/tags/v`); a build that passes all three is `release`. Compare your answer with `registry.json`, `releases.json` and the artifact staging tested, under `staging` in `environments.json`: in some seeds staging tested a build that must not ship. The statements in this case are unsigned, because Python's standard library has no Ed25519. In a real release, check the signature first, as in [Build and release integrity](20-06_build-integrity.md) (Lesson 20.6), then these three checks. A real verifier also compares the predicate type, the build type and the source repository with what you expect; this case varies only the three checks named here.
6. **Write the change record.** Start from `change-draft.json`. Set the artifact and `rollback_to` as `sha256:` digests, an approver from `policy.json` who isn't the author, `tested_in` (the environment where the final test must run), a `schema_plan` (`expand-contract` is required if `migration.sql` renames or drops anything), `detections_to_update` (sorted IDs of rules in `detections.json` that read a log field renamed between the two configs and don't already read the new name), and a `window` dated from the policy's `as_of` date to `patch_due`, inclusive. Then fill `before_release`, the list of what must still happen before this record can be approved. Use `new-build` when the migration must change: `migration.sql` ships with the release, so a changed one means a new commit, a new build and a new digest, as in [Releasing safely](20-07_safe-releases.md) (Lesson 20.7), and that code includes the new build's own staging test. Use `staging-test` when the migration can stay but staging tested another build than the one you release. Use an empty list when neither applies. `artifact` names the candidate you checked; after a new build passes staging, its digest replaces this one.
7. **List what the retired service left behind.** For each item in `inventory.json` with a problem, list `no-owner` and, for a system in `retired_systems` whose item is still `active`, `active-after-retirement`. Each of these is something nobody will turn off, patch or answer for.
8. **Fix the code and test it.** `src/counts.py` is the copy from before Jordan's change was reviewed, kept here for practice; the build that passes your checks holds the reviewed version, so your fix doesn't change any digest. Don't open a build's `counts.py` until your own is finished. The old copy passes the supplied `tests/test_counts.py`. Read `count_rule` in `policy.json`, write a corrected `counts.py` with the same function name, and write tests that would have caught the bug.
9. **Say what the finds mean.** You found a credential, a wrong build and the leftovers of a retired service. Finding them doesn't tell you whether anyone used them. Answer four questions for each in the block **After you close it**, described below the seed 8 examples. The purpose is that Northstar knows what still has to be replaced, and what nobody knows yet.

Every example below uses seed 8. The first blocks generate the case, check the manifest, summarize the pipeline, and print the draft change and the migration:

**Linux**

```bash
# Make the Mission folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/mission && cd ~/m20lab/mission
# Generate the seed-8 case into the folder state
python3 mission20.py make --seed 8 --out state
```
```text
Generated seed 8 case in state
Jobs: 5 | environments: 3 | commits: 6 | artifacts: 3 | detections: 4 | inventory items: 8
```

**Linux**

```bash
# Work in the Mission folder
cd ~/m20lab/mission
# Run the Python below (reads only): check every file against the manifest, then print the pipeline jobs, the change draft and the migration
python3 - <<'PY'
import hashlib, json
from pathlib import Path
s = Path('state')
manifest = json.loads((s / 'manifest.json').read_text())['files']
bad = [n for n, d in manifest.items() if hashlib.sha256((s / n).read_bytes()).hexdigest() != d]
print('manifest: %d files, %s' % (len(manifest), 'all OK' if not bad else 'MISMATCH ' + ', '.join(bad)))
for name, j in json.loads((s / 'pipeline.json').read_text())['jobs'].items():
    print('  %-8s %-26s granted=%s credential=%s secrets=%s runner=%s uses=%s' % (name, j['trigger'], ','.join(j['granted']),
          j['credential'], j['secrets'], j['runner'], ','.join(u.split('/')[1][:24] for u in j['uses']) or '-'))
print('draft:', json.loads((s / 'change-draft.json').read_text()))
print('migration:', (s / 'migration.sql').read_text().strip())
PY
```
```text
manifest: 22 files, all OK
  test     pull_request               granted=read-source,publish-registry credential=job-token secrets=True runner=hosted-ephemeral uses=checkout@7bc4612476c0efe
  lint     pull_request               granted=read-source credential=job-token secrets=False runner=hosted-ephemeral uses=lint-action@421f64ee9bd4
  build    push main                  granted=read-source,write-artifacts credential=job-token secrets=False runner=self-hosted-persistent uses=setup-python@5065930ca5d
  publish  tag v*                     granted=read-artifacts,publish-registry credential=oidc secrets=False runner=hosted-ephemeral uses=-
  deploy   tag v* with prod approval  granted=deploy-prod,write-source credential=oidc secrets=False runner=hosted-ephemeral uses=-
draft: {'id': 'CHG-1042', 'summary': 'Release portal-export 1.4.0 to production', 'author': 'jlee', 'approver': 'jlee', 'artifact': 'portal-export:1.4.0', 'tested_in': 'staging', 'window': '2026-11-24 18:00', 'risk': 'schema and log changes'}
migration: ALTER TABLE exports ADD COLUMN max_rows INTEGER;
```

Read with `policy.json` beside it, the draft already shows three problems: Jordan approves Jordan's own change, the artifact is a tag, not a digest, and the window is after `patch_due`. The summary also cuts each `uses` entry to 24 characters to fit the line, so open `pipeline.json` for the full ref; in seed 8 all three are full 40-character pins. Then run the supplied tests against the supplied code:

**Linux**

```bash
# Work in the Mission folder
cd ~/m20lab/mission
# Run the supplied tests against the supplied code (PYTHONPATH lets Python import from state/src)
PYTHONPATH=state/src python3 state/tests/test_counts.py
```
```text
PASS '1' 1
PASS '50' 50
PASS 'abc' None
```

Every supplied test passes. That's the point of task 8: three cases say almost nothing about a requirement with a character-set rule, a length limit and two boundaries.

**After you close it**

This is task 9. `state/audit.json` holds seven days of two logs: `export-api`, the calls to the export service, and `registry-pulls`, which system fetched which build. Write `submission/after.json` with four answers for each of these cases:

| Case | It is about | It counts as used when | Look from |
| --- | --- | --- | --- |
| `leaked-token` | The credential in the commit history | The export service accepted a call with this token from a client that isn't in `own_clients` | The date of the first commit that added it |
| `wrong-build` | The build whose bytes don't match its statement | Any system was given this digest, whatever it asked for | November 13, the day of the last commit: no build of 1.4.0 is older |
| `v1-token` | The API token of the retired service. Leave this case out if the inventory says the token is revoked | The same as for `leaked-token` | `export_v1_retired` in `audit.json` |

The questions are the same in every case you close, here and at work:

- **Was it used?** Answer `yes`, `no` or `not-known`, and say what shows it. For `yes`, name the `id` of every entry that shows a use. For `no` and `not-known`, name the log: `export-api` or `registry-pulls`. Say `no` only when that log covers every day from the date in the last column. If a day is missing and no entry shows a use, `not-known` is the right and honest answer.
- **What was exposed?** For a token, everything it allows, used or not. For the build, only the systems that the log shows received it. An empty list is an answer too.
- **What must be replaced or ended?** The actions, in order: save the evidence the next step would destroy; disable what is wrong (a token, a job, a build, a tag); end what was already handed out with it (links, copies of the build); close other ways in (a DNS name, an address); then search the logs for past use. Ending links or sessions before the token is revoked doesn't help, because the token makes new ones. Actions of the same step can be in any order.
- **What can't be known?** Each question that these files leave open, and who holds the record that would answer it. A day without a record, or from before the log starts, is such a question, also when other entries already show a use. For `leaked-token`, ask at least who could have copied the token from the repository. For `wrong-build`, ask at least how its bytes came to differ from its statement, and if a registry tag points to it, who pointed the tag there.

The codes for `exposed`:

| Code | Meaning |
| --- | --- |
| `export-data` | Everything the exports hold (`read exports`) |
| `export-settings` | The limits and settings of the export service (`change export settings`) |
| `staging`, `demo-host`, `training-host`, `build-check`, `production` | That system received bytes nobody reviewed |
| `build-system` | Someone had control of the build system |
| `user-passwords` | The passwords of the portal's users |

The codes for `replace`. Not every one fits your case, and some are bad ideas in any case:

| Code | Action |
| --- | --- |
| `save-logs` | Copy `audit.json`, the build and its statement to the evidence folder. The service deletes its oldest day every night |
| `revoke-leaked-token` | Revoke the token from the commit history and give the portal a new one |
| `revoke-v1-token` | Revoke the token of export-v1. Nothing needs a new one |
| `stop-job` | Disable the nightly job of export-v1, if the inventory says it is still active |
| `withdraw-build` | Block the wrong build in the registry, so that no system can pull it. The file stays as evidence |
| `move-tag` | Point registry tag 1.4.0 back to the build you release |
| `cancel-links` | End the download links that an outside client made. They work without the token |
| `redeploy` | Put the reviewed build on each system that received the wrong one |
| `remove-dns` | Delete the DNS record of export-v1 |
| `block-address` | Block the outside address that used the token of this case, at the export service |
| `search-logs` | Search again for past use, in older logs and in the records you ask for |
| `rewrite-history` | Remove the token from the Git history and keep it in use |
| `new-statement` | Write a new provenance statement that fits the bytes of the wrong build |
| `rebuild-build-system` | Set up the whole build system again |
| `delete-build` | Delete the wrong build and its statement now |

The codes for `ask` in `not_known`:

| Code | Who it is, and what they have |
| --- | --- |
| `git-admin` | Runs the Git server: who read or copied the repository |
| `export-api-admin` | Runs the export service: a copy of its log for other days, and the rows each call returned |
| `registry-admin` | Runs the registry: who uploaded a build or moved a tag, and a copy of the pull log |
| `build-admin` | Runs the build system: what each build job did, and with which files |
| `system-owner` | Runs a system that pulled a build: whether the program was started there |
| `data-owner` | Dana: what the exports hold and whom it concerns |
| `provenance` | The statements in `state/provenance` |
| `release-history` | The list in `releases.json` |
| `outside-caller` | Whoever used the outside address |

The shape of `after.json`, with placeholders. Leave out `v1-token` if your inventory says it is revoked:

```json
{
  "leaked-token": {"used": {"answer": "yes, no or not-known", "shown_by": ["API-xx, or the name of a log"]},
                   "exposed": ["codes, or an empty list"],
                   "replace": ["codes in the order you would do them"],
                   "not_known": [{"question": "One whole question?", "ask": "code"}]},
  "wrong-build": {"used": {}, "exposed": [], "replace": [], "not_known": []},
  "v1-token": {"used": {}, "exposed": [], "replace": [], "not_known": []}
}
```

The log doesn't hold a token itself, only its name and its SHA-256. So first make sure which name the token from the commit history has. With seed 8:

**Linux**

```bash
# Work in the Mission folder
cd ~/m20lab/mission
# Run the Python below (reads only): find the token in the commits, compare its SHA-256 with audit.json, then print both logs
python3 - <<'PY'
import hashlib, json, re
log = json.load(open('state/audit.json'))
token = re.search('NSFAKE-LAB-ONLY-[A-Z0-9]{12}', open('state/commits.json').read()).group()
digest = hashlib.sha256(token.encode()).hexdigest()
for name, t in log['tokens'].items():
    print(name, 'allows', t['allows'], '<- from the commits' if t['sha256'] == digest else '<- another token')
print('own clients:', ', '.join(log['own_clients']))
for name, l in log['logs'].items():
    print(name, l['first_day'], 'to', l['last_day'], 'no record for', l['no_record_for'])
for r in log['export_api']:
    print(r['id'], r['time'], r['token'], r['client'], r['call'], r['result'])
for r in log['registry_pulls']:
    print(r['id'], r['time'], r['client'], 'asked', r['asked'][:15], 'got', r['delivered'][:15])
PY
```
```text
portal-export allows ['read exports', 'change export settings'] <- from the commits
export-v1 allows ['read exports', 'change export settings'] <- another token
own clients: portal, staging, job-runner, build-check, production, demo-host, training-host
export-api 2026-11-08 to 2026-11-14 no record for ['2026-11-12']
registry-pulls 2026-11-08 to 2026-11-14 no record for ['2026-11-09']
API-01 2026-11-08T02:09:11Z export-v1 job-runner read exports refused
API-02 2026-11-08T10:14:58Z portal-export staging read exports accepted
API-03 2026-11-09T02:55:12Z export-v1 job-runner read exports refused
API-04 2026-11-09T11:41:45Z portal-export portal read exports accepted
API-05 2026-11-10T02:34:54Z export-v1 job-runner read exports refused
API-06 2026-11-10T09:08:32Z portal-export portal read exports accepted
API-07 2026-11-11T02:35:26Z export-v1 job-runner read exports refused
API-08 2026-11-11T07:58:35Z portal-export portal read exports accepted
API-09 2026-11-13T02:27:13Z export-v1 job-runner read exports refused
API-10 2026-11-13T05:59:48Z not recognized 192.0.2.103 read exports refused
API-11 2026-11-13T11:16:07Z portal-export staging read exports accepted
API-12 2026-11-13T20:46:26Z portal-export portal make download link accepted
API-13 2026-11-14T02:35:26Z export-v1 job-runner read exports refused
API-14 2026-11-14T11:14:22Z portal-export portal read exports accepted
PULL-01 2026-11-08T06:25:11Z production asked sha256:efa823c2 got sha256:efa823c2
PULL-02 2026-11-11T06:43:50Z production asked sha256:efa823c2 got sha256:efa823c2
PULL-03 2026-11-13T08:42:08Z build-check asked sha256:872acdab got sha256:872acdab
PULL-04 2026-11-13T09:49:20Z staging asked sha256:872acdab got sha256:872acdab
PULL-05 2026-11-14T10:00:55Z training-host asked 1.4.0 got sha256:d2745163
PULL-06 2026-11-14T10:45:03Z demo-host asked 1.4.0 got sha256:d2745163
```

`asked` is what the system asked the registry for, a tag or a digest. `delivered` is what it got, cut to eight characters here. Compare the full digests with those from task 5. A call with the result `refused` gave the caller nothing. The addresses in this log are made up and have nothing to do with the portal incident.

Write the same answers in words in `review.md`, with who does each action and the check that proves it worked. The checker can't judge those words, your questions, or whether an extra entry in `shown_by` belongs there: it looks at the codes, their order and the entries you name.

## What to hand in

Submit a `submission` directory containing:

- `answer.json`, using the schema below.
- `counts.py`, your corrected function, and `test_counts.py`, your tests, with the cases you chose and why.
- `review.md`, with each pipeline and environment finding and its fix, the commits that added the credential and your rotation plan, the digest of every build and why it is or isn't released, what the registry tags point to and why you didn't trust them, release notes for operators and the SOC, your rollback plan, and the decommissioning actions with an owner for each.
- `after.json`, the four answers of **After you close it** for each case (task 9), and the same answers in words at the end of `review.md`.

The answer structure, with placeholders rather than values:

```json
{
  "pipeline": {"job": ["finding codes, or an empty list"]},
  "environments": {"dev": ["codes"], "staging": ["codes"]},
  "secret_commits": ["commit IDs in commits.json order"],
  "artifacts": {"build-xxxx.tar.gz": "release, digest-mismatch, untrusted-builder or untagged-ref"},
  "release": "sha256:digest of the build to release",
  "change": {"id": "CHG-1042", "author": "jlee", "approver": "name", "artifact": "sha256:...",
             "rollback_to": "sha256:...", "tested_in": "staging", "schema_plan": "expand-contract or single-step",
             "before_release": ["new-build or staging-test, or an empty list"],
             "detections_to_update": ["sorted rule IDs"], "window": "YYYY-MM-DD HH:MM",
             "rollback_plan": "your plan"},
  "decommission": {"INV-xx": ["codes"]}
}
```

Include every job, every artifact and both non-production environments. Include only inventory items with a problem. A correct JSON file without a defensible review, tests and release notes is not a complete submission.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-20` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-20` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

After your independent attempt, run `python3 mission20.py check state submission`. The checker verifies the supplied files first, then compares your pipeline, environment, commit, artifact, release and decommissioning answers with what the case contains. The codes in a pipeline, environment or inventory list can be in any order; the commits must follow `commits.json` (task 4). It checks the change record field by field and reports which fields are wrong. Finally it runs your `export_count` on 19 hidden inputs, including boundaries, whitespace, signs, underscores, leading zeros and non-ASCII digits, and compares each result with the rule. It can't judge your tests, your review, your release notes, your rotation plan or your rollback plan.

Then it grades `after.json`. Every problem there has a line that starts with `FAIL after:`, and the line `After you close it:` says whether the four answers hold. If one half isn't done, the last line starts with `Still open:` and names the files. You're finished when the first line starts with `PASS` and the last line says `the four answers hold`.

If the checker prints `FAIL:`, the line names the parts that differ, for example `FAIL: secret_commits; change (window)`. Go back to that task, reread its rule, and fix only that part. If it can't read the case or your answer (a missing folder, a changed file in `state`, or an `answer.json` that isn't one JSON object), it prints one `FAIL: could not check` line that names what went wrong.

For comparison, here is the course's reference examiner on the same seed-8 case. You don't have `reference-solve.py`: it's the course's own script, kept outside the lesson, so its commands are shown with their real output for comparison, not as a block to run. It reads only the generated files and doesn't import the setup code or read an answer key; its `counts.py` is written from `count_rule`.

```
cd ~/m20lab/mission
python3 reference-solve.py state submission
python3 mission20.py check state submission
python3 - <<'PY'
import json
a = json.load(open('submission/answer.json'))
for k in ('pipeline', 'environments', 'secret_commits', 'artifacts', 'release', 'decommission'):
    print('%s: %s' % (k, a[k]))
c = a['change']
print('change:', {k: c[k] for k in ('approver', 'artifact', 'rollback_to', 'schema_plan', 'before_release', 'detections_to_update', 'window')})
PY
cat submission/review-notes.txt
```
```text
Reference examination completed; inspect answer.json, counts.py and review-notes.txt
PASS: pipeline, environments, secret commits, artifact verdicts, release, change record, decommissioning, export_count on 19 hidden cases
Manual review still required: review.md, release notes, your tests, and the rotation and decommissioning plan
After you close it: the four answers hold for 2 cases
pipeline: {'test': ['extra-permission', 'untrusted-code-with-secrets'], 'lint': [], 'build': ['reused-runner'], 'publish': [], 'deploy': ['extra-permission']}
environments: {'dev': [], 'staging': ['production-data']}
secret_commits: ['f4c33e4', '00bd267']
artifacts: {'build-36fb.tar.gz': 'untrusted-builder', 'build-a9b9.tar.gz': 'release', 'build-c969.tar.gz': 'digest-mismatch'}
release: sha256:872acdab7edf3d9c483f1a88418ba7ff0df83d3e41ff73196c4b4e3398a47bf2
decommission: {'INV-02': ['no-owner'], 'INV-06': ['active-after-retirement', 'no-owner'], 'INV-07': ['active-after-retirement', 'no-owner']}
change: {'approver': 'jdoe', 'artifact': 'sha256:872acdab7edf3d9c483f1a88418ba7ff0df83d3e41ff73196c4b4e3398a47bf2', 'rollback_to': 'sha256:efa823c21d3a16d9ff270a5400f9430fc4a0dceb6b2d01880123924ab0340fc8', 'schema_plan': 'single-step', 'before_release': [], 'detections_to_update': ['DET-07', 'DET-11'], 'window': '2026-11-17 18:00'}
commit f4c33e4 (Add export settings) added the token in config/settings.ini
commit 00bd267 (Add client test fixture) added the token in tests/fixtures/headers.json
build-36fb.tar.gz sha256:049c22f6331294f1... untrusted-builder
build-a9b9.tar.gz sha256:872acdab7edf3d9c... release
build-c969.tar.gz sha256:d27451632380a919... digest-mismatch
registry tag 1.3.0 points to sha256:037ecaa058755dc9..., not sha256:efa823c21d3a16d9...
registry tag 1.4.0 points to sha256:d27451632380a919..., not sha256:872acdab7edf3d9c...
```

The test job has two findings: it can publish to the registry without needing to, and it runs pull request code with secrets available. The build job runs on a persistent self-hosted runner, and deploy holds `write-source` it doesn't need. Staging keeps its own database and token but holds a copy of production data.

Two commits added the credential. `f4c33e4` put it in plain text in `config/settings.ini`. `00bd267` put it in a test fixture as Base64, where a plain-text search can't see it. `161e336` removed it from the settings file, but the earlier commit still has it, so the token must be rotated whatever the history now shows.

Only `build-a9b9.tar.gz` passes all three checks, and in this seed it's also the build staging tested. `build-36fb` came from Jordan's laptop. `build-c969` is the most dangerous: its statement names the trusted builder and the release tag, but its bytes don't match the digest the statement names, and registry tag `1.4.0` now points to it. Tag `1.3.0` has moved too, to a digest that isn't in the release history, so the rollback target comes from `releases.json`, the archived record, not from the registry. `environments.json` gives only the version production runs, not a digest.

The change record now has Joe Doe (`jdoe`) as approver, both digests, a window on November 17, and DET-07 and DET-11 to update, because both read `export_count`. DET-11 is the rule that watches exports from flagged addresses such as 203.0.113.77; shipping 1.4.0 without updating it would quietly blind it. This seed's migration only adds a column, so either schema plan passes. It can ship as it is, in the build staging tested, so `before_release` is empty. Three inventory items need action: the staging bucket has no owner, and the export-v1 nightly job and DNS record have no owner and are still active. A DNS name left pointing at a retired service is a risk of its own: if the address or hosting it points to is given up, someone else may be able to claim it and serve content under Northstar's name.

**After you close it, for seed 8.** Compare this with your own after you've written it. In words:

| Question | `leaked-token` | `wrong-build` |
| --- | --- | --- |
| Was it used? | Not known. No outside client used it on the days the log covers, but November 12 has no record, and the token was in the history from November 11 | Yes. `training-host` and `demo-host` asked for tag 1.4.0 on November 14 and got the wrong bytes (`PULL-05`, `PULL-06`) |
| What was exposed? | The export data and the export settings, because the token allows both, used or not | The two hosts that received it. Production and staging got other builds |
| What must be replaced or ended? | Save the log, revoke the token, search again | Save the log and the build, block the build and move the tag back, put the reviewed build on both hosts, search again |
| What can't be known? | Who copied the repository (Git server), and who used the token on November 12 (export service) | Why the bytes differ (build system), and who moved the tag (registry) |

As `after.json`, which the checker accepts:

```json
{
  "leaked-token": {"used": {"answer": "not-known", "shown_by": ["export-api"]},
                   "exposed": ["export-data", "export-settings"],
                   "replace": ["save-logs", "revoke-leaked-token", "search-logs"],
                   "not_known": [{"question": "Who has read or copied the repository since the commit?", "ask": "git-admin"},
                                 {"question": "Who used the token on each day the log does not cover?", "ask": "export-api-admin"}]},
  "wrong-build": {"used": {"answer": "yes", "shown_by": ["PULL-05", "PULL-06"]},
                  "exposed": ["training-host", "demo-host"],
                  "replace": ["save-logs", "withdraw-build", "move-tag", "redeploy", "search-logs"],
                  "not_known": [{"question": "Why do the bytes differ from the statement?", "ask": "build-admin"},
                                {"question": "Who pointed tag 1.4.0 at the wrong build, and when?", "ask": "registry-admin"}]}
}
```

Four points decide this case. The refused call from 192.0.2.103 carried a token the service doesn't know, so it says nothing about the leaked one. The day without a record in the pull log, November 9, is before any 1.4.0 build, so it doesn't matter; the one in the export log does. The nightly job of export-v1 still calls with its old token and is refused, but that token is revoked in the inventory, so there is no third case: task 7 already lists the job. And `build-system` isn't exposed: nothing here shows how the bytes came to differ. An honest report asks for the build log and doesn't name a culprit.

In other seeds the token and the build can each be used, not used or not known, and about half of the seeds have the third case. The export log starts on November 8 and export-v1 was retired on October 1, so keep that in mind before you write `no`.

Two real failed runs with seed 8. In the first, `after.json` isn't there yet:

```text
PASS: pipeline, environments, secret commits, artifact verdicts, release, change record, decommissioning, export_count on 19 hidden cases
Manual review still required: review.md, release notes, your tests, and the rotation and decommissioning plan
FAIL after: after.json is missing: the four answers of "After you close it" are not there yet
After you close it: not finished
Still open: after.json
```

In the second, the token is called unused, and the Git history is rewritten instead of revoking the token. For the build, the past is searched before anything is saved:

```text
PASS: pipeline, environments, secret commits, artifact verdicts, release, change record, decommissioning, export_count on 19 hidden cases
Manual review still required: review.md, release notes, your tests, and the rotation and decommissioning plan
FAIL after: leaked-token, used: "no" is not what the case shows (yes, no or not-known)
FAIL after: leaked-token, replace: an action is missing
FAIL after: leaked-token, replace: nothing in the case supports rewrite-history
FAIL after: wrong-build, replace: the order lets the attacker back in or loses evidence
After you close it: not finished
Still open: after.json
```

Other seeds differ. In seeds divisible by three, a fourth build comes from a feature branch (`untagged-ref`) and the migration renames a column, so `expand-contract` and `new-build` are required. Seeds with a remainder of 1 when divided by three drop a column instead, with the same two consequences. In seeds with a remainder of 1 or 2 when divided by five, staging tested the laptop build or the build whose digest doesn't match. If such a seed's migration can stay as it is, `before_release` needs `staging-test`; seed 2 is the first. In odd seeds the registry tags haven't moved and there's no Base64 copy, but a second log field is renamed. Seeds with a remainder of 1 when divided by four add a plain-text copy in debugging notes. The supplied code has four different bugs across seeds. Generate a few seeds and confirm your process handles each.

The five shortcuts below were actually tried against the same seed-8 answer. Each gets a nonzero checker exit, and each matches a mistake Module 20 warned about: deploying by tag, trusting the registry for rollback, approving your own change, scanning for the plain token only, and trusting the tests that shipped with the code. This block is shown for comparison too. Once your own seed-8 submission passes, you can run it from `~/m20lab/mission`: it reads `submission/answer.json`, `submission/counts.py` and `submission/after.json`, writes copies under `shortcuts`, and prints the first line of each check. On other seeds some shortcuts pass, and that's the point, not a checker fault: in odd seeds tag 1.4.0 still points to the good build, tag 1.3.0 moves only in seeds divisible by four, and in seeds with a remainder of 3 when divided by four only one commit added the token. A tag that happens to be right this time still isn't evidence.

**Linux**
```
# Go to the Mission folder
cd ~/m20lab/mission
# Write one wrong submission per shortcut and check each
python3 - <<'PY'
import json, shutil, subprocess
from pathlib import Path
original = json.loads(Path('submission/answer.json').read_text())
tags = json.loads(Path('state/registry.json').read_text())['tags']
for shortcut in ('release-by-tag', 'rollback-to-tag', 'self-approved', 'plain-text-only', 'supplied-code'):
    a = json.loads(json.dumps(original))
    d = Path('shortcuts') / shortcut
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy('submission/counts.py', d / 'counts.py')
    shutil.copy('submission/after.json', d / 'after.json')
    if shortcut == 'release-by-tag':
        a['release'] = a['change']['artifact'] = tags['1.4.0']
    elif shortcut == 'rollback-to-tag':
        a['change']['rollback_to'] = tags['1.3.0']
    elif shortcut == 'self-approved':
        a['change']['approver'] = a['change']['author']
    elif shortcut == 'plain-text-only':
        a['secret_commits'] = a['secret_commits'][:1]
    else:
        shutil.copy('state/src/counts.py', d / 'counts.py')
    (d / 'answer.json').write_text(json.dumps(a))
    r = subprocess.run(['python3', 'mission20.py', 'check', 'state', str(d)], capture_output=True, text=True)
    print(shortcut, 'exit', r.returncode, '|', (r.stdout + r.stderr).splitlines()[0])
PY
```
```text
release-by-tag exit 1 | FAIL: release; change (artifact)
rollback-to-tag exit 1 | FAIL: change (rollback_to)
self-approved exit 1 | FAIL: change (approver)
plain-text-only exit 1 | FAIL: secret_commits
supplied-code exit 1 | FAIL: code (wrong result for ' 1', '1 ', '\u0661', '\u0967\u0966', '0100', '1_0', '+5')
```

The supplied code is the instructive one. It converts with `int()` before checking anything, so it accepts surrounding spaces, a plus sign, an underscore separator and non-ASCII digits, all of which Python's `int()` allows, and it accepts `0100` because it never checks length. Every one of those passed the three supplied tests.

The reference, `after.json` included, passed seeds 1 to 300 on Ubuntu 24.04 (Python 3.12.3). In the same run, a submission that copied both digests from `environments.json` got the rollback target wrong in every seed and the release wrong in 120 of the 300.

## If your computer can't run a VM

The mission needs only Python 3.10 or later. The script also runs in any Linux or macOS terminal and in Python on Windows (there the command may be `py` or `python` rather than `python3`), because it reads and writes only files in its own folder and runs your `counts.py` with the same Python. The example blocks are written for bash, so on Windows save each heredoc's Python lines as a `.py` file and run that instead. Generate and check on the same computer: the manifest records file paths in that system's style. Keep the case in its own folder and delete it when you finish. If you can't run Python at all, you can't do the tasks independently, because the commits, provenance statements and inventory aren't printed here. Use seed 8 as a worked case instead: remember that the pipeline summary shortens each `uses` entry, trace each answer in the reference output back to its rule in the tasks, write the corrected function and its test cases on paper, draft the review, and compare your reasoning with the explanation of the reference result.

---

[Module 20 overview](00_Module_overview.md)
