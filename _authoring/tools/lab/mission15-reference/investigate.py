#!/usr/bin/env python3
"""Reference investigation for Mission 15 (authoring only). Usage: investigate.py STATE > answer.json"""
import csv, json, os, sys
from datetime import datetime, timedelta
state = sys.argv[1]
rows = list(csv.DictReader(open(os.path.join(state, 'signins.csv'))))
audit = list(csv.DictReader(open(os.path.join(state, 'audit.csv'))))
T = lambda s: datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ')
best = None
for i, r in enumerate(rows):
    if r['result'] != 'success':
        continue
    before = [x for x in rows[:i] if x['user'] == r['user'] and x['src_ip'] == r['src_ip']
              and x['result'] == 'failure' and T(r['time']) - T(x['time']) <= timedelta(minutes=30)]
    if len(before) >= 8 and (best is None or len(before) > len(best[1])):
        best = (r, before)
r, before = best
follow = next(a for a in audit if a['user'] == r['user'] and a['src_ip'] == r['src_ip'] and a['time'] > r['time'])
print(json.dumps({'user': r['user'], 'source_ip': r['src_ip'], 'first_failure': before[0]['time'],
                  'success_time': r['time'], 'failures': len(before),
                  'follow_on': follow['action'], 'follow_on_time': follow['time']}, indent=1))
