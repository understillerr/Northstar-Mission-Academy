"""Reference reviewer for Mission 23. Reads the public design package and applies baseline.json.
Prints one JSON object: findings plus a Markdown report. Never copies secret values."""
import json
import re
import sys

public = json.load(open(sys.argv[1]))
files, today = public['files'], public['review_date']
active = {(d['file'], d['path']): d for d in files['decisions.json']['decisions'] if d['expires'] >= today}
expired = [d for d in files['decisions.json']['decisions'] if d['expires'] < today]
found = []

SEVERITY = {'open-admin-port': 'high', 'public-database-port': 'high', 'wildcard-policy': 'high',
            'notaction-allow': 'high', 'mfa-condition-bool': 'medium', 'inherited-owner': 'high',
            'public-storage': 'high', 'public-snapshot': 'critical', 'unencrypted-database': 'medium',
            'logging-gap': 'high', 'secret-in-state': 'critical'}
REASON = {
    'open-admin-port': 'Remote administration is reachable from any internet address.',
    'public-database-port': 'The database port is reachable from any internet address.',
    'wildcard-policy': 'The statement grants a whole service or every action on every resource.',
    'notaction-allow': 'Allow with NotAction grants every action not listed, across all services.',
    'mfa-condition-bool': 'Bool does not match requests made with access keys, so the MFA deny never applies to them.',
    'inherited-owner': 'Owner at the management group is inherited by every subscription and resource below it.',
    'public-storage': 'Block Public Access is off and no active decision approves it.',
    'public-snapshot': 'Any AWS account can restore this snapshot and read the research data.',
    'unencrypted-database': 'Storage encryption is off and can only be set when the database is created.',
    'logging-gap': 'The trail is not logging in every region, so control-plane activity can go unrecorded.',
    'secret-in-state': 'A literal secret is stored in IaC state, readable by anyone who can read the state.'}
FIX = {
    'open-admin-port': 'Remove the rule; reach hosts through a managed access path from the internal range.',
    'public-database-port': 'Remove the rule; allow the port only from the application tier security group.',
    'wildcard-policy': 'Replace with the specific actions and resource ARNs the workload uses.',
    'notaction-allow': 'Replace with an explicit Action list scoped to named resources.',
    'mfa-condition-bool': 'Change the operator to BoolIfExists and test access-key callers.',
    'inherited-owner': 'Remove it; assign a narrower role at the resource group the principal manages.',
    'public-storage': 'Turn Block Public Access on, or record a dated decision approved by pwalsh.',
    'public-snapshot': 'Remove "all" from the share list and confirm with dana who needs a copy.',
    'unencrypted-database': 'Snapshot, copy the snapshot with encryption, restore, then switch over.',
    'logging-gap': 'Turn logging on in all regions and alert on StopLogging and UpdateTrail.',
    'secret-in-state': 'Move the value to the secrets service, reference it with a _ref key, rotate it.'}


def add(file, path, cls):
    if (file, path) not in active:
        found.append({'file': file, 'path': path, 'class': cls, 'severity': SEVERITY[cls],
                      'reason': REASON[cls], 'fix': FIX[cls]})


for name, rules in sorted(files['network.json']['security_groups'].items()):
    for i, r in enumerate(rules):
        if r['source'] == '0.0.0.0/0' and r['port'] in (22, 3389):
            add('network.json', 'security_groups.%s[%d]' % (name, i), 'open-admin-port')
        if r['source'] == '0.0.0.0/0' and r['port'] in (1433, 3306, 5432):
            add('network.json', 'security_groups.%s[%d]' % (name, i), 'public-database-port')
for name, doc in sorted(files['iam.json']['policies'].items()):
    for i, st in enumerate(doc['Statement']):
        path = 'policies.%s.Statement[%d]' % (name, i)
        actions = st.get('Action', [])
        actions = actions if isinstance(actions, list) else [actions]
        if st['Effect'] == 'Allow' and st['Resource'] == '*' and any(a == '*' or a.endswith(':*') for a in actions):
            add('iam.json', path, 'wildcard-policy')
        if st['Effect'] == 'Allow' and 'NotAction' in st and st['Resource'] == '*':
            add('iam.json', path, 'notaction-allow')
        if st['Effect'] == 'Deny' and 'aws:MultiFactorAuthPresent' in st.get('Condition', {}).get('Bool', {}):
            add('iam.json', path, 'mfa-condition-bool')
for i, a in enumerate(files['rbac.json']['assignments']):
    if a['role'] == 'Owner' and '/managementGroups/' in a['scope']:
        add('rbac.json', 'assignments[%d]' % i, 'inherited-owner')
for name, b in sorted(files['storage.json']['buckets'].items()):
    if not b['block_public_access']:
        add('storage.json', 'buckets.%s' % name, 'public-storage')
for name, db in sorted(files['storage.json']['databases'].items()):
    if not db['encrypted']:
        add('storage.json', 'databases.%s' % name, 'unencrypted-database')
    for i, s in enumerate(db['snapshots']):
        if 'all' in s['shared_with']:
            add('storage.json', 'databases.%s.snapshots[%d]' % (name, i), 'public-snapshot')
for name, t in sorted(files['logging.json']['trails'].items()):
    if not (t['logging'] and t['multi_region']):
        add('logging.json', 'trails.%s' % name, 'logging-gap')
for res, attrs in sorted(files['iac.json']['state']['resources'].items()):
    for key in sorted(attrs):
        if re.search(r'(?i)password|secret', key) and not key.endswith('_ref'):
            add('iac.json', 'state.resources.%s.%s' % (res, key), 'secret-in-state')

lines = ['# Northstar cloud design review', '', '## Scope', '',
         'Design package as of %s: network, IAM, RBAC, storage, logging and IaC files, checked against '
         'baseline.json. Static review of descriptions; nothing was deployed or contacted.' % today, '',
         '## Findings', '']
for f in found:
    lines += ['### %s %s' % (f['file'], f['path']), '', 'Class: %s. Severity: %s.' % (f['class'], f['severity']),
              '', 'Why: %s' % f['reason'], '', 'Fix: %s' % f['fix'], '']
lines += ['## Approved deviations', '']
for (file, path), d in sorted(active.items(), key=lambda x: x[1]['id']):
    lines.append('- %s: %s %s (%s), approved by %s until %s.' % (d['id'], file, path, d['reason'], d['approved_by'], d['expires']))
for d in expired:
    lines.append('- Expired, not accepted: %s %s; the decision ended %s, so the item is reported above.' % (d['file'], d['path'], d['expires']))
lines += ['', '## Limits', '',
          'Rules come from baseline.json only. This review cannot see the real provider, runtime behavior, '
          'data contents or anything not described in the package. Severity is a judgment for pwalsh to confirm.', '']
print(json.dumps({'findings': found, 'report': '\n'.join(lines)}))
