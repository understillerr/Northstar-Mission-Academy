import json, re, sys

def load(path):
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError('%s does not hold one JSON object' % path)
    return data

def reasons(record, policy):
    found = []
    digest = record.get('artifact')
    if not re.fullmatch('sha256:[0-9a-f]{64}', str(digest)):
        found.append('artifact: not a full digest')
    people = {a.get('by') for a in record.get('approvals', []) if a.get('digest') == digest}
    valid = (people & set(policy['approvers'])) - {record.get('author')}
    if len(valid) < policy['min_approvals']:
        found.append('approvals: %d of %d' % (len(valid), policy['min_approvals']))
    for name in policy['required_tests']:
        test = record.get('tests', {}).get(name)
        if test is None:
            found.append('test %s: missing' % name)
        elif test.get('digest') != digest:
            found.append('test %s: other build' % name)
        elif test.get('result') != 'pass':
            found.append('test %s: failed' % name)
    day = record.get('day')
    if not day:
        found.append('freeze: no day')
    for f in policy['freezes']:
        if day and f['first'] <= day <= f['last']:
            found.append('freeze: ' + f['why'])
    return found

def main():
    try:
        if len(sys.argv) != 3:
            raise ValueError('usage: python3 gate.py RECORD POLICY')
        record, policy = load(sys.argv[1]), load(sys.argv[2])
        for key in ('approvers', 'required_tests', 'freezes'):
            if not policy[key]:
                raise ValueError('the policy lacks %s' % key)
        found = reasons(record, policy)
    except KeyError as e:
        print('gate: the policy lacks %s' % e, file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print('gate: %s' % e, file=sys.stderr)
        return 2
    for reason in found:
        print('STOP ' + reason)
    if not found:
        print('GO ' + record['id'])
    return 1 if found else 0

sys.exit(main())
