# Mission 23: Review a cloud design before it is deployed

Module 23: Cloud security

## Briefing

It is December 9, 2026 (UTC). Before the portal stack moves to a cloud provider, Pat Walsh (`pwalsh`) wants a written design review: every place the planned configuration breaks Northstar's cloud baseline, and nothing else. Jordan Lee (`jlee`) leads the review, Joe Doe (`jdoe`) wrote most of the design, Dana (`dana`) owns the research data and Pat owns risk decisions and their expiry dates. These people, files, accounts and dates are teaching data, not real systems or approvals.

Each exercise seed (a number that makes the generator build the same package every time you use it) generates a design package of eight JSON design files, plus the answer key and a manifest described in Before you start. `baseline.json` states eleven rules, one per finding class, from the lessons in this module: open admin and database ports from [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2); wildcard, NotAction and MFA-condition policies and inherited Owner assignments (an Azure Owner role assigned at a management group, which every subscription below it inherits) from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3); public buckets, public snapshots and unencrypted databases from [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4); trails that are off or single-region from [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5); and literal secrets in infrastructure-as-code state from [Serverless and infrastructure as code](23-06_iac-and-serverless.md) (Lesson 23.6). `decisions.json` holds Pat's dated decisions. A decision is active when its `expires` date is on or after the review date, so a decision that expires on the review date itself still counts; it is expired when the date is earlier. An active decision approves one exact file and path; an expired one approves nothing.

Each seed plants four to eight flaws, plus items that look risky but are not findings:

- the public HTTPS rule on the web tier, and in some seeds plain HTTP on port 80 there
- a read-only `ec2:Describe*` Allow on Resource `"*"` (a wildcard, but not the `<service>:*` form the rule names)
- SSH allowed only from the internal range, in seeds where the SSH rule isn't itself a flaw
- an MFA deny that correctly uses `BoolIfExists`, in seeds where the MFA deny isn't itself a flaw
- a `_ref` key that points at a secrets service, in seeds where that key isn't itself a flaw
- a snapshot shared with one named account
- a break-glass Owner assignment and a public assets bucket, both covered by active decisions

Some seeds also carry expired decisions, so an item that was approved last month is a finding today.

Your program reads the package and prints its findings and a report. The checker grades the findings exactly, by file, JSON path and class. Missing a flaw fails, and so does reporting a decoy, reporting an item an active decision covers, or copying a secret value into your output. This is a static review of descriptions. Nothing is deployed, no cloud account is used and no network call is made. Plan for two to three hours.

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

Complete Lessons 23.1 to 23.7, especially the policy reading in [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) and the posture exceptions in [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5). You need Python 3 and its standard library only; the moto environment from the lessons is not used here. Work in WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, in `~/m23mission`. The mission was first tested on Kali Rolling with Python 3.13.12; the Check your work block below was re-run on Ubuntu 24.04.5 under WSL2 with Python 3.12.3 on November 13, 2026, and matched its captured output. Nothing in this mission needs sudo, installs software, changes the system or listens on a port, so you need no snapshot first.

The lab kit holds this script as `mission23.py`; it is printed here so you can read it before you run it. Without the kit, save it as `~/m23mission/mission23.py`. `make` writes a design package and a manifest of SHA-256 digests. `check` verifies the manifest, runs your `probe.py` once and grades its output. The expected answers live in the package's `truth.json`, which your program is not given and which the checker never prints; reading it yourself would defeat the exercise.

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
    dump(out / 'manifest.json', {name: digest((out / name).read_bytes()) for name in FILES})
    print('Created fictional design package: %d files, %d decisions (%d expired)'
          % (len(DESIGN), len(design['decisions.json']['decisions']), len(truth['expired_decisions'])))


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
        return 0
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
7. Run `python3 mission23.py check state submission`. It prints `PASS:` lines, or one `FAIL:` line that names the first problem it found; fix that problem and run the check again. When it passes, make a fresh package from another seed into a new folder, for example `python3 mission23.py make --seed 8 --out state8` and then `python3 mission23.py check state8 submission`, without changing your code for that seed.

When something goes wrong, the `FAIL:` line tells you where to look.

- A message about a finding (missing, duplicate, wrong class, a path that does not exist, not supported by the baseline, covered by an active decision) points at tasks 3 and 4; one about report sections, the scope or decision IDs points at task 6; `output repeats a secret value` points at task 5.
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
wrote public-test.json with 8 design files
['findings', 'report'] 8 findings
```

`mktemp -d` makes a new empty folder in `/tmp` and prints its name. `python3 -` reads the program from the heredoc and receives the folder as `sys.argv[1]`. The program copies the eight design files, never `truth.json`, into one object shaped like the checker's `public.json`. The last line reads the reviewer's output back as JSON, so it fails on anything that is not one JSON object. To test your own reviewer, run `python3 -I submission/probe.py public-test.json` in `~/m23mission`: now an error prints its full traceback.

## What to hand in

- `submission/probe.py`, your reviewer.
- `submission/checked-findings.json` and `submission/checked-report.md`, written by the checker after a PASS.
- A short note for Pat: which two findings you would fix first and why, and one thing this static review cannot tell her.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). The export needs Edge or Chrome. It makes the folder `module-23` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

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
    PASS: 8 findings exact (file, path, class); 2 active decisions respected; 2 expired decisions not accepted; no secret value in output
    Manual review: severity reasoning, fix quality and report clarity
    ```

    Seed 5 has eight findings, two decisions the checker expects you to honor and two expired decisions it expects you to report through. The last line is a reminder that the checker grades the findings' locations and classes, not whether your severities and fixes are good. This block needs the kit from Before you start. If task 1 already made `state` from seed 5, the make line stops with `FileExistsError` because the folder exists, and the check does not run; the package is the same, so run only `python3 mission23.py check state reference` in `~/m23mission`.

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

Fifteen more edge cases were checked during authoring: a busy loop and a sleeping program are stopped and fail; invalid JSON, a missing finding, a duplicate, a wrong class, a path that does not exist, a finding in `decisions.json`, a too-short fix, a finding heading without its path, an expired decision listed as approved, a missing active decision, a scope without the review date, an extra report section and a `_ref` key reported as a secret all fail. No learner process was left running after any case.

Limits of this mission: the rules are a fixed set of eleven and each seed has at most one flaw per class; paths and names come from small pools, so a reviewer could memorize them, which is why task 7 asks for a fresh seed; the checker grades locations and classes exactly but only checks that severity, reason and fix exist, so their quality needs a human; and a JSON description is not a live account, so anything only the provider can show stays outside the review. The model also simplifies provider rules: real RDS refuses to share an encrypted snapshot with `all`, so a design that pairs an encrypted database with a public snapshot (as seed 5 does) would fail at deployment, though the review still flags the intent; and one `block_public_access` flag stands in for the four S3 Block Public Access settings. The secret check looks only for the exact value in the printed text, so a value copied in an encoded form would not be caught; never copying it is your job, not the checker's.

## If your computer can't run a VM

You don't need a VM: WSL2 Ubuntu, the main route in Before you start, runs the real checker. Native Windows Python cannot run it, because the checker's process limits use `resource` and `os.killpg`, which Python provides only on Unix-like systems. If neither a VM nor WSL2 is available, use the `sample-seed5` folder in the lab kit, which holds the eight design files of seed 5 without `truth.json`, and the reference reviewer's `checked-findings.json` and `checked-report.md` from the run above. Review the design files by hand against `baseline.json`: write each finding as file, path and class, mark each decision active or expired as of December 9, 2026, and draft the four-section report. Then compare your list with `checked-findings.json`. Without the checker you cannot prove an exact match, so note any difference and explain it in your hand-in.

---

[Module 23 overview](00_Module_overview.md)
