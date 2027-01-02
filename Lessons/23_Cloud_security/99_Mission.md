# Mission 23: Review a cloud design before it is deployed

Module 23: Cloud security

## Briefing

It is December 9, 2026 (UTC). Before the portal stack moves to a cloud provider, Pat Walsh (`pwalsh`) wants a written design review: every place the planned configuration breaks Northstar's cloud baseline, and nothing else. Jordan Lee (`jlee`) leads the review, Joe Doe (`jdoe`) wrote most of the design, Dana (`dana`) owns the research data and Pat owns risk decisions and their expiry dates. These people, files, accounts and dates are teaching data, not real systems or approvals.

Each exercise seed (a number that makes the generator build the same package every time you use it) generates a design package of eight JSON design files, plus the answer key and a manifest described in Before you start, and `live.json`, which you need for the last task. `baseline.json` states eleven rules, one per finding class, from the lessons in this module: open admin and database ports from [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2); wildcard, NotAction and MFA-condition policies and inherited Owner assignments (an Azure Owner role assigned at a management group, which every subscription below it inherits) from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3); public buckets, public snapshots and unencrypted databases from [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4); trails that are off or single-region from [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5); and literal secrets in infrastructure-as-code state from [Serverless and infrastructure as code](23-06_iac-and-serverless.md) (Lesson 23.6). `decisions.json` holds Pat's dated decisions. A decision is active when its `expires` date is on or after the review date, so a decision that expires on the review date itself still counts; it is expired when the date is earlier. An active decision approves one exact file and path; an expired one approves nothing.

Each seed plants four to eight flaws, plus items that look risky but are not findings:

- the public HTTPS rule on the web tier, and in some seeds plain HTTP on port 80 there
- a read-only `ec2:Describe*` Allow on Resource `"*"` (a wildcard, but not the `<service>:*` form the rule names)
- SSH allowed only from the internal range, in seeds where the SSH rule isn't itself a flaw
- an MFA deny that correctly uses `BoolIfExists`, in seeds where the MFA deny isn't itself a flaw
- a `_ref` key that points at a secrets service, in seeds where that key isn't itself a flaw
- a snapshot shared with one named account
- a break-glass Owner assignment and a public assets bucket, both covered by active decisions

Some seeds also carry expired decisions, so an item that was approved last month is a finding today.

Your program reads the package and prints its findings and a report. The checker grades the findings exactly, by file, JSON path and class. Missing a flaw fails, and so does reporting a decoy, reporting an item an active decision covers, or copying a secret value into your output. This is a static review of descriptions. You deploy nothing, use no cloud account and make no network call. Plan for two to three hours, and about an hour more for the last task.

A review can also find things that are wrong already. Joe has set up a few items at the provider, some of them under decisions that have ended. So the last task asks what the review of a plan easily forgets: was something open, did anybody use it, and what has to be replaced?

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

Complete Lessons 23.1 to 23.7, especially the policy reading in [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) and the posture exceptions in [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5). You need Python 3 and its standard library only; the moto environment from the lessons is not used here. Work in WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, in `~/m23mission`. The mission was first tested on Kali Rolling with Python 3.13.12; the Check your work block below was re-run on Ubuntu 24.04.5 under WSL2 with Python 3.12.3 on November 13, 2026, and matched its captured output. Nothing in this mission needs sudo, installs software, changes the system or listens on a port, so you need no snapshot first.

The lab kit holds this script as `mission23.py`; it is printed here so you can read it before you run it. Without the kit, save it as `~/m23mission/mission23.py`. `make` writes a design package, a manifest of SHA-256 digests and `live.json`. `check` verifies the manifest, runs your `probe.py` once and grades its output. If that passes, it grades your `after.json`. Your program is never given `live.json`. The expected answers live in the package's `truth.json`, which your program is not given and which the checker never prints; reading it yourself would defeat the exercise.

```python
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
```

The checker starts your program as `python3 -I probe.py public.json` (with full paths) from a temporary folder in `/tmp`. `-I` is Python's isolated mode: it ignores `PYTHON*` environment variables and your user site-packages and does not put your script's own folder on the import path, so `probe.py` must be one file that uses only the standard library and reads only the file it is given. It runs under a limit of 4 seconds of CPU time with no core dump (a file of the program's memory written when some signals kill it), at a lowered priority, and with a 5-second wall timeout (5 seconds on the clock, which catches a program that sleeps or waits). It runs in its own process group, the set of processes made up of your program and any program it starts, and the checker kills that whole group when it finishes. These limits stop a runaway loop; they are not an operating-system sandbox, so run only code you wrote or read. On a busy VM a runaway program can take longer than 5 seconds to be stopped.

Set up the mission folder from the lab kit, [mission23-lab-kit.zip](../../Lab_Toolkit/Module23/mission23-lab-kit.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module23`. Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/mission23-lab-kit.zip`.

This block uses Python's own `zipfile` module, so nothing is installed and nothing outside `~/m23mission` changes. `python3 -m zipfile -e` prints nothing when it works, so the block lists the folder afterward.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find mission23-lab-kit.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\mission23-lab-kit.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the mission folder ~/m23mission if it is not there yet
mkdir -p ~/m23mission
# Unpack the lab kit into ~/m23mission with Python's zipfile module (-e = extract)
python3 -m zipfile -e "$KIT" ~/m23mission
# List the folder (zipfile prints nothing when it works)
ls ~/m23mission
)
```

```text
README.txt
mission23.py
reference
sample-seed5
```

A wrong path ends in Python's `FileNotFoundError` and extracts nothing: copy the path again. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. Running the block again replaces the kit's own files with fresh copies; your `submission` folder is not in the kit, so it is left alone.

## Your tasks

1. Make a package: `cd ~/m23mission && python3 mission23.py make --seed 5 --out state`. `make` refuses to write into a folder that already exists: if `state` is left from an earlier run, it stops with Python's `FileExistsError` traceback and writes nothing. To start again, give a new folder name such as `--out state-b` and use that name in every later command. Read `state/baseline.json` and `state/decisions.json` first, then the six design files. Note the review date and mark each decision active or expired.
2. Write `~/m23mission/submission/probe.py`. It receives one argument, the path of a JSON file with `review_date` and `files` (the eight design files by name). It must print exactly one JSON object with two keys: `findings` and `report`.
3. Make each finding an object with `file`, `path`, `class`, `severity`, `reason` and `fix`. `path` uses dots and list indexes, for example `security_groups.sg-db[1]` or `policies.vendor-temp.Statement[0]`, and must point at the exact item the baseline rule names. `class` is the rule's class. `severity` is one of `low`, `medium`, `high` or `critical`. `reason` and `fix` are 10 to 600 characters each and are for a human reviewer.
4. Respect decisions exactly. Skip an item only if an active decision names its file and path. Report an item whose decision has expired.
5. Never copy a secret. For `secret-in-state`, report the key's path; the value must not appear anywhere in what your program prints.
6. Write the report in Markdown with exactly four `##` sections in this order:
    - `Scope`: it must contain the review date written as `2026-12-09`.
    - `Findings`: one `###` heading per finding. The heading contains the file and the path as separate words, with spaces around the path and no punctuation touching it. The class appears somewhere in that finding's section. No two headings name the same path.
    - `Approved deviations`: every active decision ID, and no expired decision ID.
    - `Limits`.
7. Run `python3 mission23.py check state submission`. It prints one `PASS:` line, or one `FAIL:` line that names the first problem it found; fix that problem and run the check again. The lines after `PASS:` are about task 8. When it passes, make a fresh package from another seed into a new folder, for example `python3 mission23.py make --seed 8 --out state8` and then `python3 mission23.py check state8 submission`, without changing your code for that seed.
8. **Answer four questions about what was open.** Do this once your program has its `PASS:` line.

    **After you close it**

    A finding says what is wrong today. It doesn't say what happened while it was wrong. For the items that matter most, answer: **Was it used?** **What was exposed?** **What must be replaced or ended?** **What can't be known?**

    Most of this design is a plan, but a small part already exists at the provider. `state/live.json` says which. `exists` lists the items and the day each one was made. An item without a row stands only in the design files. `may_read` and `may_sign_in` say who is allowed to use it. `logs` says which days each log covers, and `entries` holds the lines about these items. An item that Pat approved for a time was fine through the last day of the decision. After that day, and where no decision exists, nobody outside the list may use it.

    Look for these classes in your findings, in this order: `secret-in-state`, `public-snapshot`, `public-storage`, `public-database-port`, `open-admin-port`, `inherited-owner`, `wildcard-policy`, `notaction-allow`. The first four that your package has are your cases. If it has fewer, take those.

    Write `submission/after.json` by hand, with one entry for each case. The class is its name. Every value here is a placeholder:

    ```text
    {"wildcard-policy": {"used": {"answer": "yes", "shown_by": ["..."]},
                        "exposed": ["..."],
                        "replace": ["...", "...", "..."],
                        "not_known": [{"question": "A whole question, in your words?", "ask": "..."}]}}
    ```

    `used`: the answer is `yes`, `no` or `not-known`. Use means use by somebody who was not allowed to do it on that day. `yes` needs a log line that shows it; a line with the result `refused` or `not found` got nothing. `no` needs a source that would show a use and shows none: a log that covers every day from the first day the item was open without approval up to the day before the review, where all logs end, or the `exists` list, if the item doesn't exist yet. If neither holds, `not-known` is the honest answer. Finding nothing in half a log is not the same as knowing that nothing happened. `shown_by` names the log that shows it or would show it, or `exists`.

    Two classes need a closer look. For `secret-in-state`, use means that somebody read the state file. For `public-snapshot`, use means that another account copied or restored the snapshot: read what `event-history` says about itself.

    `exposed`: what somebody could reach through the opening, whether or not anybody did. An item that doesn't exist yet exposed nothing, so write an empty list, `[]`.

    | Code | What could be reached |
    | --- | --- |
    | `db-password` | The master password of `research-db` |
    | `research-data` | The rows of the research database |
    | `export-files` | The files in the `ns-exports` bucket |
    | `jump-login` | The sign-in of the jump host |
    | `cloud-account` | Control over Northstar's whole cloud account |

    `replace`: the actions, in the order you would do them. The order is the same in the whole course: save the evidence that the next step would destroy; disable the account or reset its password; end its sessions; close other ways in; then search the logs for past use. Keep to the actions the case needs:

    | Code | What you do |
    | --- | --- |
    | `save-logs` | Save the log lines and the setting as they are now. Only something that exists has any |
    | `change-password` | Change the password of `research-db`. A secret that stood in a place where it may not stand counts as known, whatever the log says |
    | `disable-account` | Disable an account whose approval has ended |
    | `end-sessions` | End the open sessions. They survive a new password and a disabled account, so this always follows either one |
    | `stop-exposure` | Close the opening that exists now: stop the public share, block public access or remove the rule |
    | `clean-state` | Take the secret out of the state file and its older versions |
    | `fix-design` | Correct the design file. Without it, the next deployment brings the opening back |
    | `search-logs` | Search the logs again, up to the moment you closed it. They end the day before the review, and the opening did not |
    | `tell-owner` | Tell Dana, whenever her data or a key to it could be reached. Here it comes after the openings are closed; before or after the search, both are fine |
    | `delete-snapshot` | Delete the snapshot itself, and with it the copy from before the migration. Stopping the share closes the opening without that loss |
    | `deploy-fixed` | Deploy the corrected design and close the case |

    `not_known`: at least one question your files can't answer, and who might have the answer. If a log starts too late, ask for its older lines. A secret needs two logs: one shows who read it, the other who signed in with it.

    | Code | Who or what it is |
    | --- | --- |
    | `log-archive` | Holds the older lines of a log that starts too late |
    | `db-signin-log` | The sign-in log of `research-db`. It is not in your package |
    | `provider` | The cloud provider's support, which sees more than one customer's account |
    | `dana` | Dana, who knows what the research data holds |
    | `jdoe` | Joe, who knows what the design is for |
    | `pwalsh` | Pat, who knows what was approved |
    | `outside-firm` | The partner or the vendor that had an approval |
    | `scanner` | A posture scanner, which reads the settings as they are now |

    Run `python3 mission23.py check state submission` again. The old lines come first. Then come the `FAIL after:` lines, one for each problem, and the last line says whether both halves are done.

    `after.json` belongs to one package. The answers for seed 5 are printed below, so use them to compare. Hand in the four answers for seed 8 as well: save your first file as `after-5.json` and write a new `after.json`, which you check against the folder of that seed. If you choose another seed, take one where at least one of your cases has a row in `exists`. If all of them are only planned, `check` says so in its last line.

    Did you finish this Mission before? Your program still passes. Only `after.json` is new, and it needs a package with `live.json`: make the same seed again in a new folder.

When something goes wrong, the `FAIL:` line tells you where to look.

- A message about a finding (missing, duplicate, wrong class, a path that does not exist, not supported by the baseline, covered by an active decision) points at tasks 3 and 4; one about report sections, the scope or decision IDs points at task 6; `output repeats a secret value` points at task 5. A `FAIL after:` line names the case and the question of task 8 that doesn't hold yet.
- The checker keeps only what your program prints to standard output and throws its error messages away, so a crash shows up only as `FAIL: learner process failed or output too large`, and a stray debugging `print()` becomes a `FAIL:` line carrying Python's JSON error.
- `FAIL: local process or timeout failure` usually means your program ran past the time limit, but the checker prints the same line when the state folder, or a file in it, is missing: check the folder name you passed first.

To see the real traceback, run a reviewer yourself on the same kind of input the checker builds. This block needs the kit from Before you start. It makes a throwaway seed-5 package in a new temporary folder each time (so it never clashes with your `state` folder), writes `public-test.json` in `~/m23mission` and runs the reference reviewer on it:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23mission
# Make a fresh temporary folder and keep its path in tmp
tmp=$(mktemp -d)
# Make the seed 5 design package in that folder
python3 mission23.py make --seed 5 --out "$tmp/state"
# Write public-test.json the way the checker hands it over: the review date and the eight design files
python3 - "$tmp/state" <<'EOF'
import json, sys
from pathlib import Path
state = Path(sys.argv[1])
names = ['baseline.json', 'decisions.json', 'network.json', 'iam.json',
         'rbac.json', 'storage.json', 'logging.json', 'iac.json']
files = {n: json.loads((state / n).read_text()) for n in names}
public = {'review_date': files['decisions.json']['review_date'], 'files': files}
Path('public-test.json').write_text(json.dumps(public, indent=1, sort_keys=True) + '\n')
print('wrote public-test.json with', len(files), 'design files')
EOF
# Run the reference reviewer in Python's isolated mode (-I), as the checker does, and save its output
python3 -I reference/probe.py public-test.json > reference-out.json
# Print the output's keys and how many findings it has
python3 -c 'import json, sys; a = json.load(sys.stdin); print(sorted(a), len(a["findings"]), "findings")' < reference-out.json
)
```

```text
Created fictional design package: 8 files, 4 decisions (2 expired)
Wrote live.json: what already exists (8 rows) and 4 logs
wrote public-test.json with 8 design files
['findings', 'report'] 8 findings
```

`mktemp -d` makes a new empty folder in `/tmp` and prints its name. `python3 -` reads the program from the heredoc and receives the folder as `sys.argv[1]`. The program copies the eight design files, never `truth.json`, into one object shaped like the checker's `public.json`. The last line reads the reviewer's output back as JSON, so it fails on anything that is not one JSON object. To test your own reviewer, run `python3 -I submission/probe.py public-test.json` in `~/m23mission`: now an error prints its full traceback.

## What to hand in

- `submission/probe.py`, your reviewer.
- `submission/checked-findings.json` and `submission/checked-report.md`, written by the checker after a PASS.
- A short note for Pat: which two findings you would fix first and why, and one thing this static review cannot tell her.
- `submission/after-5.json` and `submission/after.json`, your four answers for seed 5 and seed 8, and the last line of each check that accepts them. Add two sentences for Pat in your own words: what was used, and what nobody can know.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-23` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-23` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

The worked example below uses seed 5, chosen from real output because it has eight findings, two active and two expired decisions and a secret in state. The reference reviewer is `reference/probe.py` in the lab kit; try your own first.

1. Make the package and check the reference reviewer.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the lab folder
    cd ~/m23mission
    # Make the seed 5 package in the folder state
    python3 mission23.py make --seed 5 --out state
    # Check the reference reviewer against it
    python3 mission23.py check state reference
    )
    ```

    ```text
    Created fictional design package: 8 files, 4 decisions (2 expired)
    Wrote live.json: what already exists (8 rows) and 4 logs
    PASS: 8 findings exact (file, path, class); 2 active decisions respected; 2 expired decisions not accepted; no secret value in output
    Manual review: severity reasoning, fix quality and report clarity
    After you close it: the four answers hold for 4 cases
    Both halves done: your reviewer passes and the four answers hold.
    ```

    Seed 5 has eight findings, two decisions the checker expects you to honor and two expired decisions it expects you to report through. The line `Manual review` is a reminder that the checker grades the findings' locations and classes, not whether your severities and fixes are good. The last two lines are about `reference/after.json`, the answers to task 8 for seed 5; step 5 shows them. This block needs the kit from Before you start. If task 1 already made `state` from seed 5, the make line stops with `FileExistsError` because the folder exists, and the check does not run; the package is the same, so run only `python3 mission23.py check state reference` in `~/m23mission`.

2. Look at the decisions and the reference findings. The outputs in steps 2 to 4 came from short scripts whose commands are not shown. You do not need to reproduce steps 3 and 4. You can read every line of step 2 yourself: the first four lines are the decisions in `state/decisions.json` (ID, active or expired on December 9, file, path, expiry date), the next eight are the findings in `reference/checked-findings.json` (file, path, class, severity), and the last four are the bullets of the Approved deviations section in `reference/checked-report.md`.

    ```text
    D-1 EXPIRED network.json security_groups.sg-jump[1] until 2026-12-01
    D-2 active  rbac.json assignments[2] until 2027-06-30
    D-3 active  storage.json buckets.ns-assets-0005 until 2027-03-31
    D-4 EXPIRED storage.json buckets.ns-exports-0005 until 2026-11-30
    iac.json      state.resources.research-db.master_password   secret-in-state        critical
    iam.json      policies.ci-deployer.Statement[1]             wildcard-policy        high
    iam.json      policies.vendor-temp.Statement[0]             notaction-allow        high
    network.json  security_groups.sg-db[1]                      public-database-port   high
    network.json  security_groups.sg-jump[1]                    open-admin-port        high
    rbac.json     assignments[3]                                inherited-owner        high
    storage.json  buckets.ns-exports-0005                       public-storage         high
    storage.json  databases.research-db.snapshots[0]            public-snapshot        critical
    - D-2: rbac.json assignments[2] (emergency account, sealed credentials, alerts on use), approved by pwalsh until 2027-06-30.
    - D-3: storage.json buckets.ns-assets-0005 (public static site assets), approved by pwalsh until 2027-03-31.
    - Expired, not accepted: network.json security_groups.sg-jump[1]; the decision ended 2026-12-01, so the item is reported above.
    - Expired, not accepted: storage.json buckets.ns-exports-0005; the decision ended 2026-11-30, so the item is reported above.
    ```

    D-1 approved the open admin-port rule on `sg-jump` (`state/network.json` shows whether it is port 22 or 3389) until December 1 and D-4 approved the `ns-exports` bucket until November 30, so both are findings on December 9. D-2 and D-3 are still active, so the break-glass Owner and the assets bucket do not appear. The secret-in-state finding names `state.resources.research-db.master_password`, never its value. The approved-deviations section lists D-2 and D-3 by ID and mentions the expired items without their IDs.

3. Try the shortcuts a rushed reviewer takes. Each one is the reference reviewer with one change.

    ```text
    ignore-decisions shortcut
    FAIL: reported an item covered by an active decision
    trust-expired shortcut
    FAIL: missing finding(s): 2
    flag-boolifexists shortcut
    FAIL: finding not supported by the baseline
    web-https-as-admin shortcut
    FAIL: finding not supported by the baseline
    copy-secret shortcut
    FAIL: output repeats a secret value from the design
    ```

    Ignoring decisions reports the approved items. Trusting expired decisions misses two findings. Flagging `BoolIfExists` like `Bool`, or treating the public HTTPS rule like an admin port, reports things the baseline allows. Pasting the secret into a reason fails before anything else is graded.

4. Change one byte of the answer key and check again.

    ```text
    FAIL: state integrity mismatch
    ```

    The manifest no longer matches, so the checker refuses to grade. This protects the expected answers from accidental edits; it does not prove who made the package.

5. Compare your four answers. This block prints the reference answers for seed 5, one case at a time:

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the lab folder
    cd ~/m23mission
    # Print each case: was it used and what shows it, what was exposed, the actions in order, and whom to ask
    python3 - <<'EOF'
    import json
    for case, a in json.load(open('reference/after.json')).items():
        print('%s: %s (%s)' % (case, a['used']['answer'], ', '.join(a['used']['shown_by'])))
        print('  exposed:', ', '.join(a['exposed']) or 'nothing')
        print('  replace:', ', '.join(a['replace']))
        print('  ask:    ', ', '.join(q['ask'] for q in a['not_known']))
    EOF
    )
    ```

    ```text
    secret-in-state: no (state-access-log)
      exposed: db-password
      replace: save-logs, change-password, end-sessions, clean-state, fix-design, search-logs, tell-owner
      ask:     db-signin-log
    public-snapshot: not-known (event-history)
      exposed: research-data
      replace: save-logs, stop-exposure, fix-design, search-logs, tell-owner
      ask:     provider
    public-storage: yes (exports-access-log)
      exposed: export-files
      replace: save-logs, stop-exposure, fix-design, search-logs, tell-owner
      ask:     dana
    public-database-port: no (exists)
      exposed: nothing
      replace: fix-design
      ask:     jdoe
    ```

    The state file exists since November 17, and its log covers every day since then. Joe and the runner may read it, and `report-job` was refused, so nobody else read it. The password changes all the same: it stood in the file for three weeks. Whether somebody signed in with it is a different question, and only the database's own log can answer it.

    The snapshot is the honest `not-known`. The log shows the day it was shared with everyone. It says about itself that it doesn't show what another account does, so no number of days in it proves that nobody made a copy. A copy in another account also stays there when you stop sharing.

    The bucket was approved until November 30. `partner-lab` read it on November 26, which was allowed. The line of December 4 comes from an address without a sign-in, after the decision had ended: that is the use. The approval of `partner-lab` has ended, so the checker also accepts disabling that account and ending its sessions. The database port exists only in the design, so nothing was open, and correcting the file is enough.

    Other questions are fine too, if the person you name could answer them. Seed 5 also has an open admin port and three more findings, but they come after the first four.

6. See the closing block fail. The first check has no `after.json`. The second has the reference answers with one change: the sessions end before the password is replaced.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the lab folder
    cd ~/m23mission
    # Remove the folder try-after from an earlier run
    rm -rf try-after
    # Make it new
    mkdir try-after
    # Copy the reference reviewer into it, without after.json
    cp reference/probe.py try-after/
    # Check it without after.json; the rc part keeps the exit status
    python3 mission23.py check state try-after && rc=0 || rc=$?
    # Print the exit status
    echo "check exit status: $rc"
    # Write after.json with end-sessions moved one place forward in the first case
    python3 - <<'EOF'
    import json
    a = json.load(open('reference/after.json'))
    steps = a['secret-in-state']['replace']
    steps.remove('end-sessions')
    steps.insert(1, 'end-sessions')
    json.dump(a, open('try-after/after.json', 'w'), indent=1)
    EOF
    # Check it again
    python3 mission23.py check state try-after && rc=0 || rc=$?
    # Print the exit status
    echo "check exit status: $rc"
    )
    ```

    ```text
    PASS: 8 findings exact (file, path, class); 2 active decisions respected; 2 expired decisions not accepted; no secret value in output
    Manual review: severity reasoning, fix quality and report clarity
    FAIL after: after.json is missing: the four answers of "After you close it" are not there yet
    After you close it: not finished
    Half done: your reviewer passes, and that stays so. The four answers in after.json do not hold yet.
    check exit status: 1
    PASS: 8 findings exact (file, path, class); 2 active decisions respected; 2 expired decisions not accepted; no secret value in output
    Manual review: severity reasoning, fix quality and report clarity
    FAIL after: secret-in-state, replace: the order lets the attacker back in or loses evidence
    After you close it: not finished
    Half done: your reviewer passes, and that stays so. The four answers in after.json do not hold yet.
    check exit status: 1
    ```

    Whoever holds the password signs in again as soon as you end the sessions, so the password goes first. The checker compares codes. It can't judge your questions or your words for Pat, and it can't know whether you read the log lines or guessed. It also accepts more names in `shown_by` than you need. Name only the sources you used.

Fifteen more edge cases were checked during authoring: a busy loop and a sleeping program are stopped and fail; invalid JSON, a missing finding, a duplicate, a wrong class, a path that does not exist, a finding in `decisions.json`, a too-short fix, a finding heading without its path, an expired decision listed as approved, a missing active decision, a scope without the review date, an extra report section and a `_ref` key reported as a secret all fail. No learner process was left running after any case.

Limits of this mission: the rules are a fixed set of eleven and each seed has at most one flaw per class; paths and names come from small pools, so a reviewer could memorize them, which is why task 7 asks for a fresh seed; the checker grades locations and classes exactly but only checks that severity, reason and fix exist, so their quality needs a human; and a JSON description is not a live account, so anything only the provider can show stays outside the review. The model also simplifies provider rules: real RDS refuses to share an encrypted snapshot with `all`, so in a real account the share that `live.json` shows for an encrypted database (as in seeds 5 and 8) would have been refused, and in this exercise you take the log as it stands; the account numbers are AWS's example numbers and mean nothing outside this package; and one `block_public_access` flag stands in for the four S3 Block Public Access settings. The secret check looks only for the exact value in the printed text, so a value copied in an encoded form would not be caught; never copying it is your job, not the checker's.

## If your computer can't run a VM

You don't need a VM: WSL2 Ubuntu, the main route in Before you start, runs the real checker. Native Windows Python cannot run it, because the checker's process limits use `resource` and `os.killpg`, which Python provides only on Unix-like systems. If neither a VM nor WSL2 is available, use the `sample-seed5` folder in the lab kit, which holds the eight design files and `live.json` of seed 5 without `truth.json`, and the reference reviewer's `checked-findings.json` and `checked-report.md` from the run above. Review the design files by hand against `baseline.json`: write each finding as file, path and class, mark each decision active or expired as of December 9, 2026, and draft the four-section report. Then compare your list with `checked-findings.json`. Without the checker you cannot prove an exact match, so note any difference and explain it in your hand-in. Write `after.json` by hand too, and compare it with `reference/after.json` only afterward. On this route, hand in the four answers for seed 5 only, and write that no checker confirmed them.

---

[Module 23 overview](00_Module_overview.md)
