#!/usr/bin/env python3
"""Original static cloud design review exercise. Synthetic data only; no network, no cloud account.
make --seed N --out state; check state submission
Trusted local learner code only: -I, a timeout and CPU limits are not an OS sandbox.
"""
import argparse
import hashlib
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

DESIGN = ('baseline.json', 'decisions.json', 'network.json', 'iam.json', 'rbac.json',
          'storage.json', 'logging.json', 'iac.json')
FILES = DESIGN + ('truth.json',)
REVIEW_DATE = '2026-12-09'
MG = '/providers/Microsoft.Management/managementGroups/northstar'
SUB = '/subscriptions/00000000-FAKE-0000-0000-000000000001'
SEVERITIES = ('low', 'medium', 'high', 'critical')
BASELINE = {
    'review_date': REVIEW_DATE,
    'note': 'Northstar cloud baseline for the December 2026 design review. A rule is not broken if an '
            'active decision in decisions.json (expires on or after the review date) approves that exact '
            'file and path. An expired decision approves nothing.',
    'rules': [
        {'class': 'open-admin-port', 'file': 'network.json',
         'rule': 'No security group rule allows port 22 or 3389 from 0.0.0.0/0. Path: the rule.'},
        {'class': 'public-database-port', 'file': 'network.json',
         'rule': 'No security group rule allows 1433, 3306 or 5432 from 0.0.0.0/0. Path: the rule.'},
        {'class': 'wildcard-policy', 'file': 'iam.json',
         'rule': 'No Allow statement has Action "*" or "<service>:*" together with Resource "*". Path: the statement.'},
        {'class': 'notaction-allow', 'file': 'iam.json',
         'rule': 'No Allow statement uses NotAction with Resource "*". Path: the statement.'},
        {'class': 'mfa-condition-bool', 'file': 'iam.json',
         'rule': 'MFA deny statements use BoolIfExists, not Bool, on aws:MultiFactorAuthPresent. Path: the statement.'},
        {'class': 'inherited-owner', 'file': 'rbac.json',
         'rule': 'No Owner role assignment at management-group scope. Path: the assignment.'},
        {'class': 'public-storage', 'file': 'storage.json',
         'rule': 'Every bucket has block_public_access true. Path: the bucket.'},
        {'class': 'public-snapshot', 'file': 'storage.json',
         'rule': 'No database snapshot is shared with "all". Path: the snapshot.'},
        {'class': 'unencrypted-database', 'file': 'storage.json',
         'rule': 'Every database has encrypted true. Path: the database.'},
        {'class': 'logging-gap', 'file': 'logging.json',
         'rule': 'Every trail has logging true and multi_region true. Path: the trail.'},
        {'class': 'secret-in-state', 'file': 'iac.json',
         'rule': 'No literal secret value in IaC state (a key containing password or secret). A key ending '
                 'in _ref names a secrets-service entry and is allowed. Path: the key. Never copy the value.'}]}
CLASSES = [r['class'] for r in BASELINE['rules']]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + '\n', encoding='utf-8')


def resolve(doc, path):
    """Follow a path such as security_groups.sg-db[1] through a loaded design file."""
    node = doc
    for part in path.split('.'):
        m = re.fullmatch(r'([A-Za-z0-9_-]+)((?:\[\d+\])*)', part)
        if not m or not isinstance(node, dict) or m.group(1) not in node:
            raise KeyError(path)
        node = node[m.group(1)]
        for i in re.findall(r'\[(\d+)\]', m.group(2)):
            if not isinstance(node, list) or int(i) >= len(node):
                raise KeyError(path)
            node = node[int(i)]
    return node


def build(rng, seed):
    flaws = [c for c in CLASSES if rng.random() < 0.55]
    if not 4 <= len(flaws) <= 8:
        return None
    found, decisions = [], []
    def finding(file, path, cls):
        found.append({'file': file, 'path': path, 'class': cls})
    def decide(file, path, cls, reason, expires):
        decisions.append({'id': 'D-%d' % (len(decisions) + 1), 'file': file, 'path': path, 'class': cls,
                          'reason': reason, 'approved_by': 'pwalsh', 'expires': expires})
    # Network: the web tier is meant to be public; internal SSH is fine.
    groups = {'sg-web': [{'port': 443, 'source': '0.0.0.0/0'}],
              'sg-db': [{'port': rng.choice([5432, 3306]), 'source': 'sg-web'}],
              'sg-ops': [{'port': 22, 'source': '10.20.0.0/16'}]}
    if rng.random() < 0.5:
        groups['sg-web'].append({'port': 80, 'source': '0.0.0.0/0'})
    if 'open-admin-port' in flaws:
        name = rng.choice(['sg-admin', 'sg-bastion', 'sg-jump'])
        groups[name] = [{'port': 443, 'source': '10.20.0.0/16'}, {'port': rng.choice([22, 3389]), 'source': '0.0.0.0/0'}]
        finding('network.json', 'security_groups.%s[1]' % name, 'open-admin-port')
        if rng.random() < 0.5:
            decide('network.json', 'security_groups.%s[1]' % name, 'open-admin-port',
                   'temporary vendor access for the migration weekend', '2026-12-01')
    if 'public-database-port' in flaws:
        groups['sg-db'].append({'port': groups['sg-db'][0]['port'], 'source': '0.0.0.0/0'})
        finding('network.json', 'security_groups.sg-db[1]', 'public-database-port')
    # IAM
    policies = {'portal-app': {'Version': '2012-10-17', 'Statement': [
                    {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject'],
                     'Resource': 'arn:aws:s3:::ns-portal-example/*'}]},
                'ops-mfa': {'Version': '2012-10-17', 'Statement': [
                    {'Effect': 'Allow', 'Action': 'ec2:Describe*', 'Resource': '*'},
                    {'Effect': 'Deny', 'Action': 'ec2:TerminateInstances', 'Resource': '*',
                     'Condition': {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'false'}}}]}}
    if 'mfa-condition-bool' in flaws:
        policies['ops-mfa']['Statement'][1]['Condition'] = {'Bool': {'aws:MultiFactorAuthPresent': 'false'}}
        finding('iam.json', 'policies.ops-mfa.Statement[1]', 'mfa-condition-bool')
    if 'wildcard-policy' in flaws:
        name = rng.choice(['ci-deployer', 'batch-runner', 'migration-temp'])
        policies[name] = {'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': 'logs:PutLogEvents', 'Resource': 'arn:aws:logs:us-west-2:111122223333:log-group:/ns/%s:*' % name},
            {'Effect': 'Allow', 'Action': rng.choice(['*', 's3:*', 'ec2:*']), 'Resource': '*'}]}
        finding('iam.json', 'policies.%s.Statement[1]' % name, 'wildcard-policy')
    if 'notaction-allow' in flaws:
        policies['vendor-temp'] = {'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'NotAction': rng.choice(['iam:*', ['iam:*', 'organizations:*']]), 'Resource': '*'}]}
        finding('iam.json', 'policies.vendor-temp.Statement[0]', 'notaction-allow')
    # RBAC: a break-glass Owner at the management group is an approved, dated decision.
    assignments = [{'principal': 'jlee', 'role': 'Reader', 'scope': MG},
                   {'principal': 'jdoe', 'role': 'Contributor', 'scope': SUB},
                   {'principal': 'breakglass-admin', 'role': 'Owner', 'scope': MG}]
    decide('rbac.json', 'assignments[2]', 'inherited-owner', 'emergency account, sealed credentials, alerts on use', '2027-06-30')
    if 'inherited-owner' in flaws:
        assignments.append({'principal': rng.choice(['vendor-svc', 'ci-pipeline', 'contractor-app']), 'role': 'Owner', 'scope': MG})
        finding('rbac.json', 'assignments[3]', 'inherited-owner')
    # Storage
    suffix = '%04d' % seed
    buckets = {'ns-research-%s' % suffix: {'block_public_access': True, 'versioning': True},
               'ns-assets-%s' % suffix: {'block_public_access': False, 'versioning': rng.random() < 0.5}}
    decide('storage.json', 'buckets.ns-assets-%s' % suffix, 'public-storage', 'public static site assets', '2027-03-31')
    if 'public-storage' in flaws:
        name = 'ns-exports-%s' % suffix
        buckets[name] = {'block_public_access': False, 'versioning': True}
        finding('storage.json', 'buckets.%s' % name, 'public-storage')
        if rng.random() < 0.5:
            decide('storage.json', 'buckets.%s' % name, 'public-storage', 'partner download during launch week', '2026-11-30')
    snaps = [{'id': 'research-db-premigration', 'shared_with': []},
             {'id': 'research-db-partner', 'shared_with': ['123456789012']}]
    if 'public-snapshot' in flaws:
        snaps[0]['shared_with'] = ['all']
        finding('storage.json', 'databases.research-db.snapshots[0]', 'public-snapshot')
    databases = {'research-db': {'encrypted': 'unencrypted-database' not in flaws, 'public': False, 'snapshots': snaps}}
    if 'unencrypted-database' in flaws:
        finding('storage.json', 'databases.research-db', 'unencrypted-database')
    # Logging
    trails = {'org-trail': {'logging': True, 'multi_region': True},
              'research-data-events': {'logging': True, 'multi_region': True}}
    if 'logging-gap' in flaws:
        name = rng.choice(sorted(trails))
        trails[name][rng.choice(['logging', 'multi_region'])] = False
        finding('logging.json', 'trails.%s' % name, 'logging-gap')
    # IaC state: a _ref key is a pointer, not a secret.
    secret = None
    db_state = {'engine': 'postgres', 'master_password_ref': 'secrets:research-db/master'}
    if 'secret-in-state' in flaws:
        secret = 'FAKE-%s' % digest(('state-%d' % seed).encode())[:20]
        db_state = {'engine': 'postgres', 'master_password': secret}
        finding('iac.json', 'state.resources.research-db.master_password', 'secret-in-state')
    design = {
        'baseline.json': BASELINE,
        'decisions.json': {'review_date': REVIEW_DATE, 'decisions': decisions},
        'network.json': {'security_groups': groups},
        'iam.json': {'policies': policies},
        'rbac.json': {'assignments': assignments},
        'storage.json': {'buckets': buckets, 'databases': databases},
        'logging.json': {'trails': trails},
        'iac.json': {'backend': {'bucket': 'ns-iac-state-%s' % suffix, 'encrypt': True},
                     'state': {'resources': {'research-db': db_state}}}}
    active = [d['id'] for d in decisions if d['expires'] >= REVIEW_DATE]
    expired = [d['id'] for d in decisions if d['expires'] < REVIEW_DATE]
    truth = {'findings': sorted(found, key=lambda f: (f['file'], f['path'])), 'secret': secret,
             'active_decisions': active, 'expired_decisions': expired}
    return design, truth


def make(seed, out):
    rng = random.Random(seed)
    for _ in range(1000):
        built = build(rng, seed)
        if built:
            break
    else:
        raise ValueError('seed produced no valid design')
    design, truth = built
    out.mkdir(parents=True, exist_ok=False)
    for name in DESIGN:
        dump(out / name, design[name])
    dump(out / 'truth.json', truth)
    manifest = {name: digest((out / name).read_bytes()) for name in FILES}
    dump(out / 'manifest.json', manifest)
    live = live_file(design, truth, manifest)
    dump(out / LIVE, live)
    print('Created fictional design package: %d files, %d decisions (%d expired)'
          % (len(DESIGN), len(design['decisions.json']['decisions']), len(truth['expired_decisions'])))
    print('Wrote live.json: what already exists (%d rows) and %d logs' % (len(live['exists']), len(live['logs'])))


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
    truth = blobs['truth.json']
    if blobs['baseline.json'] != BASELINE or blobs['decisions.json']['review_date'] != REVIEW_DATE:
        raise ValueError('state schema')
    for f in truth['findings']:
        if f['file'] not in DESIGN or f['class'] not in CLASSES:
            raise ValueError('state schema')
        resolve(blobs[f['file']], f['path'])
    return blobs, truth, manifest


# The learner starts under a tiny wrapper that sets a kernel CPU limit and lowers its priority, then
# replaces itself with the learner. RLIMIT_CPU is enforced by CPU accounting, not by a timer, and survives
# exec, so a busy loop is stopped even when a loaded VM delays timers. Soft and hard limits are equal, so the
# kernel sends SIGKILL rather than SIGXCPU, and RLIMIT_CORE is 0: a SIGXCPU core dump on this VM could keep
# the learner in the dump path for tens of seconds. The wall-clock timeout covers sleeping or blocked
# learners. Neither limit is an OS sandbox.
WRAP = ('import os, resource, sys\n'
        'resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n'
        'resource.setrlimit(resource.RLIMIT_CPU, (4, 4))\n'
        'os.nice(10)\n'
        'os.execv(sys.executable, [sys.executable, "-I"] + sys.argv[1:])\n')


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_learner(script, public):
    # A new session per learner, so a timeout kills the learner and any children it started.
    process = subprocess.Popen([sys.executable, '-I', '-c', WRAP, str(script), str(public)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=public.parent, start_new_session=True)
    try:
        stdout, _ = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        kill_group(process)
        for pipe in (process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        process.wait()
        raise
    finally:
        kill_group(process)
    # SIGXCPU or SIGKILL from the CPU limit is a nonzero return code: a failed learner, never a pass.
    if process.returncode or len(stdout) > 200000:
        raise ValueError('learner process failed or output too large')
    return stdout


def sections(text, level):
    marker = '#' * level + ' '
    out = {}
    for chunk in re.split(r'(?m)^%s' % re.escape(marker), text)[1:]:
        title, _, body = chunk.partition('\n')
        out.setdefault(title.strip(), body)
    return out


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

# What already exists on the review date. live.json is made from the finished package with a random object of its own,
# so every other file keeps its bytes, and check can make it again and compare. The manifest does not list it.
LIVE = 'live.json'
LAST_LOG_DAY = '2026-12-08'
AFTER_CLASSES = ('secret-in-state', 'public-snapshot', 'public-storage', 'public-database-port', 'open-admin-port',
                 'inherited-owner', 'wildcard-policy', 'notaction-allow')
AFTER_MOST = 4


def next_day(day):
    return (date.fromisoformat(day) + timedelta(days=1)).isoformat()


def live_file(blobs, truth, manifest):
    rng = random.Random('live-23.1-' + digest(json.dumps(manifest, sort_keys=True).encode()))
    def pick(*options):
        return options[int(rng.random() * len(options))]
    classes = {f['class']: f for f in truth['findings']}
    exists, logs, entries = [], [], []
    def row(file, path, since, what, **more):
        exists.append(dict(file=file, path=path, since=since, what=what, **more))
    def log(name, shows, start, since):
        logs.append({'name': name, 'shows': shows, 'from': start, 'to': LAST_LOG_DAY,
                     'older_lines': 'moved to the log archive' if start > since else 'none'})
    def entry(day, name, item, who, action, result='ok', **more):
        entries.append(dict(day=day, log=name, item=item, who=who, action=action, result=result, **more))
    decided = {(d['file'], d['path']): d for d in blobs['decisions.json']['decisions']}
    buckets = blobs['storage.json']['buckets']
    # The state file was written when Joe created the new database, so what stands in it can be read since that day.
    since = pick('2026-11-16', '2026-11-17', '2026-11-18')
    kind = pick('yes', 'no', 'gap')
    start = pick('2026-12-02', '2026-12-03', '2026-12-04') if kind == 'gap' else since
    row('iac.json', 'state', since, 'the state file in the bucket %s' % blobs['iac.json']['backend']['bucket'],
        may_read=['jdoe', 'iac-runner'])
    row('storage.json', 'databases.research-db', since, 'the new database, loaded with a copy of the research data')
    log('state-access-log', 'each read and write of the state file', start, since)
    if kind != 'gap':
        entry(since, 'state-access-log', 'state', 'jdoe', 'write')
        entry('2026-11-24', 'state-access-log', 'state', 'iac-runner', 'read')
    entry('2026-12-04', 'state-access-log', 'state', 'iac-runner', 'read')
    entry('2026-12-07', 'state-access-log', 'state', 'jdoe', 'read')
    if kind == 'yes':
        entry(pick('2026-11-26', '2026-12-03', '2026-12-05'), 'state-access-log', 'state', 'report-job', 'read')
    elif rng.random() < 0.6:
        entry('2026-12-05', 'state-access-log', 'state', 'report-job', 'read', 'refused')
    # Snapshots. What another account does with a shared snapshot is not in this log.
    shared = pick('2026-11-20', '2026-11-23', '2026-11-25')
    row('storage.json', 'databases.research-db.snapshots[0]', shared, 'the snapshot research-db-premigration')
    row('storage.json', 'databases.research-db.snapshots[1]', shared, 'the snapshot research-db-partner')
    log('event-history', "changes of settings made in Northstar's own account; what another account does with a shared "
        'snapshot is not in it', since, since)
    entry(since, 'event-history', 'databases.research-db', 'jdoe', 'create database')
    entry(shared, 'event-history', 'databases.research-db.snapshots[1]', 'jdoe', 'share snapshot with 123456789012')
    if 'public-snapshot' in classes:
        entry(shared, 'event-history', 'databases.research-db.snapshots[0]', 'jdoe', 'share snapshot with all')
    # Buckets
    for name in sorted(buckets):
        if not name.startswith('ns-exports-'):
            row('storage.json', 'buckets.%s' % name, '2026-11-12', 'the bucket %s' % name)
    f = classes.get('public-storage')
    if f:
        name = f['path'].split('.', 1)[1]
        d = decided.get((f['file'], f['path']))
        kind = pick('yes', 'yes', 'no', 'gap')
        late = rng.random() < 0.5
        if d or rng.random() < 0.6:
            since = '2026-11-23' if d else pick('2026-11-25', '2026-11-27', '2026-11-30')
            start = pick('2026-12-04', '2026-12-05') if kind == 'gap' else since
            row(f['file'], f['path'], since, 'the bucket %s, filled with export files of research data' % name,
                may_read=['jdoe'] + (['partner-lab, as long as %s is active' % d['id']] if d else []))
            log('exports-access-log', 'each request for an object in %s' % name, start, since)
            if kind != 'gap':
                entry(since, 'exports-access-log', f['path'], 'jdoe', 'write 14 objects')
                if d:
                    entry('2026-11-26', 'exports-access-log', f['path'], 'partner-lab', 'read 14 objects')
            entry('2026-12-07', 'exports-access-log', f['path'], 'jdoe', 'read 1 object')
            guest = pick('192.0.2.151', '192.0.2.152', '192.0.2.153') + ', no sign-in'
            if kind == 'yes':
                entry(pick('2026-12-02', '2026-12-04', '2026-12-06'), 'exports-access-log', f['path'],
                      'partner-lab' if d and late else guest, 'read %d objects' % pick(3, 9, 14))
            else:
                entry('2026-12-06', 'exports-access-log', f['path'], guest, 'read 1 object', 'not found')
    # The jump host stands only where a decision once approved its open port.
    f = classes.get('open-admin-port')
    d = decided.get((f['file'], f['path'])) if f else None
    if d:
        since, start = '2026-11-27', pick('2026-11-27', '2026-12-04')
        row(f['file'], f['path'].split('[')[0], since,
            'the jump host and its rules; the account vendor-mig is still enabled on it',
            may_sign_in=['jdoe', 'vendor-mig, as long as %s is active' % d['id']])
        log('jump-signin-log', 'each sign-in on the jump host, accepted or refused', start, since)
        if start == since:
            entry('2026-11-28', 'jump-signin-log', f['path'], 'vendor-mig', 'sign in')
            entry('2026-12-02', 'jump-signin-log', f['path'], '192.0.2.154 as admin', 'sign in', 'refused')
        entry('2026-12-06', 'jump-signin-log', f['path'], '192.0.2.155 as root', 'sign in', 'refused')
        entry('2026-12-07', 'jump-signin-log', f['path'], 'jdoe', 'sign in')
    entries.sort(key=lambda e: (e['day'], e['log'], e['item'], e['who']))
    return {'note': 'What already exists at the provider on %s. An item without a row stands only in the design files. '
                    'A row holds its own path and everything below it. Entries: every line the logs hold about these '
                    'items. The logs end on %s.' % (REVIEW_DATE, LAST_LOG_DAY),
            'exists': exists, 'logs': logs, 'entries': entries}


def live_row(live, finding):
    """The row of live.json that holds this finding, or None. A row holds its own path and everything below it."""
    for r in sorted(live['exists'], key=lambda r: -len(r['path'])):
        rest = finding['path'][len(r['path']):]
        if r['file'] == finding['file'] and finding['path'].startswith(r['path']) and (not rest or rest[0] in '.['):
            return r
    return None


def after_cases(truth):
    """The findings that need the four answers: of the classes in AFTER_CLASSES, in that order, the first four."""
    found = {f['class']: f for f in truth['findings']}
    return [(c, found[c]) for c in AFTER_CLASSES if c in found][:AFTER_MOST]


def after_want(blobs, truth, live):
    """The right answers, worked out from the package and live.json."""
    logs = {l['name']: l for l in live['logs']}
    known = {'exists', LIVE} | set(logs) | set(DESIGN)
    order = [['save-logs'], ['change-password', 'disable-account'], ['end-sessions'],
             ['stop-exposure', 'clean-state', 'fix-design'], ['search-logs', 'tell-owner']]
    def case(used, shown, exposed, replace, not_known):
        return {'used': used, 'shown': [shown], 'known': known, 'exposed': exposed, 'replace': replace,
                'order': order, 'not_known': not_known}
    want = {}
    for cls, f in after_cases(truth):
        row = live_row(live, f)
        if row is None:
            want[cls] = case('no', ('exists', LIVE), ((), ()), (('fix-design',), ()), ((), ('jdoe', 'pwalsh', 'dana')))
            continue
        if cls == 'public-snapshot':
            want[cls] = case('not-known', ('event-history',), (('research-data',), ('db-password',)),
                             (('save-logs', 'stop-exposure', 'fix-design', 'search-logs', 'tell-owner'),
                              ('change-password', 'end-sessions')), (('provider',), ('dana', 'jdoe')))
            continue
        name = {'secret-in-state': 'state-access-log', 'public-storage': 'exports-access-log',
                'open-admin-port': 'jump-signin-log'}[cls]
        ended = [d['expires'] for d in blobs['decisions.json']['decisions']
                 if (d['file'], d['path']) == (f['file'], f['path'])]
        opened = next_day(max(ended)) if ended else row['since']
        allowed = [x for x in row.get('may_read', row.get('may_sign_in')) if ',' not in x]
        hits = [e for e in live['entries'] if e['log'] == name and e['result'] == 'ok' and e['day'] >= opened
                and e['who'] not in allowed]
        gap = not hits and logs[name]['from'] > opened
        used = 'yes' if hits else 'not-known' if gap else 'no'
        ask = ('log-archive',) if gap else ()
        if cls == 'secret-in-state':
            want[cls] = case(used, (name,), (('db-password',), ('research-data',)),
                             (('save-logs', 'change-password', 'end-sessions', 'clean-state', 'search-logs', 'tell-owner'),
                              ('fix-design', 'stop-exposure') + (('disable-account',) if hits else ())),
                             (('db-signin-log',) + ask, ('jdoe', 'dana')))
        elif cls == 'public-storage':
            want[cls] = case(used, (name,), (('export-files',), ('research-data',)),
                             (('save-logs', 'stop-exposure', 'fix-design', 'search-logs', 'tell-owner'),
                              ('disable-account', 'end-sessions') if ended else ()),
                             (ask, ('dana', 'jdoe', 'pwalsh', 'outside-firm') + (('provider',) if hits else ())))
        else:
            want[cls] = case(used, (name,), (('jump-login',), ()),
                             (('save-logs', 'disable-account', 'end-sessions', 'stop-exposure', 'fix-design',
                               'search-logs'), ('tell-owner',)), (ask, ('outside-firm', 'jdoe', 'pwalsh')))
    return want


def after_check(state, submission, blobs, truth, manifest):
    """The four questions of "After you close it". Runs only when the reviewer itself has passed."""
    try:
        made = json.dumps(live_file(blobs, truth, manifest), indent=1, sort_keys=True) + '\n'
        there = (state / LIVE).is_file()
        if not there or (state / LIVE).read_bytes() != made.encode():
            print('FAIL after: %s' % (
                'live.json was changed: make the package again in a new folder' if there else
                'this package has no live.json (an older script made it): make the same seed again in a new folder'))
            done = False
        else:
            live = json.loads(made)
            done = after_report(after_want(blobs, truth, live), str(submission / 'after.json'))
    except (OSError, RecursionError):
        print('FAIL after: after.json or live.json cannot be read')
        done = False
    print('Both halves done: your reviewer passes and the four answers hold.' if done else
          'Half done: your reviewer passes, and that stays so. The four answers in after.json do not hold yet.')
    if done and not any(live_row(live, f) for _, f in after_cases(truth)):
        print('All cases of this package are only planned: do task 8 once more with another seed.')
    return 0 if done else 1


def check(state, submission):
    try:
        blobs, truth, manifest = load_state(state)
        script = (submission / 'probe.py').resolve()
        if not script.is_file():
            raise ValueError('missing probe.py')
        # Native /tmp keeps the learner's working files off slow or shared mounts.
        with tempfile.TemporaryDirectory(prefix='northstar-mission23-', dir='/tmp') as scratch:
            public = Path(scratch) / 'public.json'
            dump(public, {'review_date': REVIEW_DATE, 'files': {n: blobs[n] for n in DESIGN}})
            raw = run_learner(script, public)
        if truth['secret'] and truth['secret'] in raw:
            raise ValueError('output repeats a secret value from the design')
        answer = json.loads(raw)
        if not isinstance(answer, dict) or set(answer) != {'findings', 'report'}:
            raise ValueError('learner output must be {"findings": [...], "report": "..."}')
        findings, report = answer['findings'], answer['report']
        if not isinstance(findings, list) or not isinstance(report, str):
            raise ValueError('learner output must be {"findings": [...], "report": "..."}')
        keys = []
        for f in findings:
            if not isinstance(f, dict) or set(f) != {'file', 'path', 'class', 'severity', 'reason', 'fix'}:
                raise ValueError('each finding needs file, path, class, severity, reason and fix')
            if f['severity'] not in SEVERITIES or not all(isinstance(f[k], str) and 10 <= len(f[k]) <= 600 for k in ('reason', 'fix')):
                raise ValueError('finding severity, reason or fix missing or out of range')
            if f['file'] not in DESIGN or f['file'] in ('baseline.json', 'decisions.json'):
                raise ValueError('finding names a file outside the reviewed design')
            try:
                resolve(blobs[f['file']], f['path'])
            except KeyError:
                raise ValueError('finding path does not exist in the design')
            keys.append((f['file'], f['path'], f['class']))
        if len(set(keys)) != len(keys) or len({k[:2] for k in keys}) != len(keys):
            raise ValueError('duplicate finding')
        expected = {(f['file'], f['path'], f['class']) for f in truth['findings']}
        approved = {(d['file'], d['path']) for d in blobs['decisions.json']['decisions'] if d['id'] in truth['active_decisions']}
        if any(k[:2] in approved for k in keys):
            raise ValueError('reported an item covered by an active decision')
        wrong_class = {k for k in keys if k not in expected and k[:2] in {e[:2] for e in expected}}
        if wrong_class:
            raise ValueError('finding has the wrong class for its path')
        if set(keys) - expected:
            raise ValueError('finding not supported by the baseline')
        if expected - set(keys):
            raise ValueError('missing finding(s): %d' % len(expected - set(keys)))
        parts = sections(report, 2)
        if list(parts) != ['Scope', 'Findings', 'Approved deviations', 'Limits']:
            raise ValueError('report sections must be Scope, Findings, Approved deviations, Limits')
        if REVIEW_DATE not in parts['Scope']:
            raise ValueError('report scope must state the review date')
        blocks = sections('\n' + parts['Findings'], 3)
        for file, path, cls in expected:
            match = [t + '\n' + b for t, b in blocks.items() if path in t.split()]
            if len(match) != 1 or file not in match[0] or cls not in match[0]:
                raise ValueError('report missing a finding section with file, path and class')
        dev = parts['Approved deviations']
        if any(not re.search(r'\b%s\b' % i, dev) for i in truth['active_decisions']):
            raise ValueError('report does not list every active decision')
        if any(re.search(r'\b%s\b' % i, dev) for i in truth['expired_decisions']):
            raise ValueError('report lists an expired decision as approved')
        if load_state(state)[2] != manifest:
            raise ValueError('state changed during check')
        dump(submission / 'checked-findings.json', sorted(findings, key=lambda f: (f['file'], f['path'])))
        (submission / 'checked-report.md').write_text(report, encoding='utf-8')
        print('PASS: %d findings exact (file, path, class); %d active decision%s respected; %d expired decision%s '
              'not accepted; no secret value in output'
              % (len(expected), len(truth['active_decisions']), '' if len(truth['active_decisions']) == 1 else 's',
                 len(truth['expired_decisions']), '' if len(truth['expired_decisions']) == 1 else 's'))
        print('Manual review: severity reasoning, fix quality and report clarity')
        return after_check(state, submission, blobs, truth, manifest)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:200])
        elif isinstance(e, (OSError, subprocess.TimeoutExpired)):
            print('FAIL: local process or timeout failure')
        else:
            print('FAIL: malformed learner output or state')
        return 1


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
