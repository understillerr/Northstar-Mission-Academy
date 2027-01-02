"""decide.py FOLDER: one decision for each finding, with the reasons it can't close."""
import json, os, sys

def load(name):
    with open(os.path.join(sys.argv[1], name)) as f:
        return json.load(f)

def reasons(finding, retests):
    """Why this finding can't close. An empty list means it may."""
    if not finding['fixed']:
        return ['no fix']
    found = []
    for host in finding['hosts']:
        counts = [t for t in retests
                  if t['finding'] == finding['id'] and t['host'] == host and t['date'] > finding['fixed']
                  and t['method'] == finding['found_by'] and t['coverage'] == 'ok']
        if not counts:
            found.append(host + ' not retested')
        elif max(counts, key=lambda t: t['date'])['detected']:
            found.append(host + ' still detected')
    return found

if len(sys.argv) != 2:
    print('usage: decide.py FOLDER', file=sys.stderr)
    sys.exit(2)
try:
    register, retests, exceptions = load('findings.json'), load('retests.json'), load('exceptions.json') if os.path.exists(os.path.join(sys.argv[1], 'exceptions.json')) else []
except (OSError, ValueError) as err:
    print('cannot read the register: %s' % err, file=sys.stderr)
    sys.exit(2)

today, all_closed = register['as_of'], True
for f in register['findings']:
    why = reasons(f, retests)
    valid = [e['expires'] for e in exceptions
             if e['finding'] == f['id'] and e['approved_by'] != e['requested_by'] and e['expires'] >= today]
    if not why:
        print(f['id'], 'CLOSE')
        continue
    all_closed = False
    word = 'ACCEPTED ' + max(valid) if valid else 'OVERDUE' if f['due'] < today else 'OPEN'
    print('%s %s: %s' % (f['id'], word, ', '.join(why)))
sys.exit(0 if all_closed else 1)
