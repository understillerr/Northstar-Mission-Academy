#!/usr/bin/env python3
"""Mission 19 reference examiner. Reads only the generated case files; never imports the setup script.
Usage: python3 reference-solve.py STATE SUBMISSION_DIR"""
import csv, json, sys
from datetime import date
from pathlib import Path

state, out = Path(sys.argv[1]), Path(sys.argv[2])
load = lambda n: json.loads((state / n).read_text())
rows = lambda n: list(csv.DictReader(open(state / n, newline='')))
SCHED_SUFFIX = '-s Schedule'

# 1. Circular reporting: several citations that trace back to one origin.
origin = {}
for s in load('sources.json'):
    origin[s['id']] = s.get('derived_from', s['id'])
circular = sorted(i['id'] for i in load('report.json')['items']
                  if len(i['sources']) > 1 and len({origin[s] for s in i['sources']}) == 1)

# 2. Indicators: lifetime first, then shared infrastructure (or no data on sharing), then block or alert.
policy, pdns = load('policy.json'), load('passive-dns.json')
as_of = date.fromisoformat(policy['as_of'])
indicators = {}
for i in load('indicators.json'):
    age = (as_of - date.fromisoformat(i['last_seen'])).days
    if age > policy['lifetime_days'][i['type']]:
        indicators[i['id']] = 'retire'
    elif i['type'] == 'ipv4' and i['value'] not in pdns:
        indicators[i['id']] = 'alert'
    elif pdns.get(i['value'], {}).get('domains', 0) > policy['shared_domains_over']:
        indicators[i['id']] = 'alert'
    else:
        indicators[i['id']] = 'block' if i['type'] in ('ipv4', 'domain') else 'alert'

# 3. Hunt: task creations and scheduled runs that match the behavior, then coverage.
hunt_def = policy['hunt']
hits = {}
for t in rows('tasks.csv'):
    if hunt_def['interpreter'] in t['command'].lower() and int(t['every_min']) <= hunt_def['every_max_min']:
        hits.setdefault(t['host'], set()).add(t['command'])
for p in rows('proc.csv'):
    if p['image'].lower() == hunt_def['image'].lower() and p['parent'].endswith(SCHED_SUFFIX):
        hits.setdefault(p['host'], set()).add(p['command_line'])
changes = rows('changes.csv')
days = {}
for c in rows('coverage.csv'):
    d = days.setdefault(c['host'], {'sysmon': 0, 'security': 0, 'total': 0})
    d['total'] += 1
    d['sysmon'] += int(c['sysmon']) > 0
    d['security'] += int(c['security']) > 0
hunt, notes = {}, []
for h in rows('hosts.csv'):
    host, d = h['host'], days[h['host']]
    if h['os'] != 'windows':
        hunt[host] = 'not observable'
    elif host in hits:
        approved = [c for c in changes if host in c['hosts'].split() and hits[host] == {c['command']}]
        hunt[host] = 'explained' if approved else 'found'
        notes.append('%s: %s' % (host, '; '.join(sorted(hits[host]))))
    elif d['sysmon'] == d['total'] and d['security'] == d['total'] and h['audit_4698'] == 'yes':
        hunt[host] = 'not found'
    else:
        hunt[host] = 'partial'
        notes.append('%s: Sysmon %d/%d days, Security %d/%d days, 4698 audited: %s'
                     % (host, d['sysmon'], d['total'], d['security'], d['total'], h['audit_4698']))

# 4. Detection: the behavior, with exact exceptions copied from the change records.
rule = {'image': hunt_def['image'], 'parent': 'Task Scheduler service',
        'exceptions': [{'change': c['change'], 'owner': c['owner'], 'review': c['review'],
                        'hosts': c['hosts'].split(), 'command': c['command']} for c in changes]}

# 5. ATT&CK: the technique whose name describes the behavior, and one of its mitigations.
attack = load('attack-mini.json')
tech = [t for t, v in attack.items() if v['name'] == 'Scheduled Task'][0]
answer = {'circular': circular, 'indicators': indicators, 'hunt': hunt, 'rule': rule,
          'attack': {'technique': tech, 'mitigation': attack[tech]['mitigations'][0]}}
out.mkdir(parents=True, exist_ok=True)
(out / 'answer.json').write_text(json.dumps(answer, indent=1) + '\n')
(out / 'hunt-notes.txt').write_text('\n'.join(notes) + '\n')
print('Reference examination completed; inspect answer.json and hunt-notes.txt')
