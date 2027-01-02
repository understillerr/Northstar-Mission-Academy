"""Report statements that break Northstar's four house rules for AWS policies."""
import json
import sys

READS = ('get', 'list', 'describe')
OURS = 'arn:aws:s3:::ns-'


def as_list(x):
    return x if isinstance(x, list) else [x]


def rules_broken(st):
    if not st.get('Sid'):
        yield 'no-sid'
    if st['Effect'] != 'Allow':
        return
    if str(st.get('Condition', {}).get('Bool', {}).get('aws:MultiFactorAuthPresent')).lower() == 'true':
        return
    names = [a.lower().split(':')[-1] for a in as_list(st.get('Action', []))]
    if any('*' in n and not n.startswith(READS) for n in names):
        yield 'wide-action'
    mfa = st.get('Condition', {}).get('Bool', {}).get('aws:MultiFactorAuthPresent')
    if any(n.startswith('delete') for n in names) and str(mfa).lower() != 'true':
        yield 'delete-without-mfa'
    if not all(r.startswith(OURS) for r in as_list(st['Resource'])):
        yield 'outside-northstar'


try:
    with open(sys.argv[1]) as f:
        policies = json.load(f)['policies']
except (OSError, ValueError) as e:
    print('cannot read the policies: %s' % e, file=sys.stderr)
    sys.exit(2)
found = [(name, i, rule) for name, doc in policies.items()
         for i, st in enumerate(as_list(doc['Statement'])) for rule in rules_broken(st)]
print(json.dumps({'findings': [{'policy': p, 'statement': i, 'rule': r} for p, i, r in sorted(found)]}, indent=1))
