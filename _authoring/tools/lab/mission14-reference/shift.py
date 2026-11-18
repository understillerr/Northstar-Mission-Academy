#!/usr/bin/env python3
"""Reference solution for Mission 14 (authoring only).
Usage: shift.py STATE [EVENTS.jsonl] > answer.json   (optionally writes normalized events)"""
import json, os, re, statistics, sys
from datetime import datetime, timedelta, timezone

state = sys.argv[1]
def T(s, fmt):
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)

def parse(r):
    raw, src = r['raw'], r['source']
    if src == 'fw01':
        m = re.match(r'<\d+>(\w+ +\d+ [\d:]+) fw01 nft: (.*)', raw)
        f = dict(kv.split('=') for kv in m.group(2).split())
        return T('2026 ' + m.group(1), '%Y %b %d %H:%M:%S'), f
    if src == 'edr':
        f = json.loads(raw)
        return datetime.fromtimestamp(f['ts'] / 1000, timezone.utc), f
    if src == 'idp':
        t, user, result, ip = raw.split(',')
        return T(t, '%Y-%m-%dT%H:%M:%SZ'), {'user': user, 'result': result, 'ip': ip}
    if src == 'proxy01':
        f = dict(kv.split('=') for kv in raw[20:].split())
        return T(raw[:19], '%Y-%m-%d %H:%M:%S'), f
    f = json.loads(raw)
    return T(f['TimeCreated'], '%Y-%m-%dT%H:%M:%S.000Z'), f

spool = [json.loads(l) for l in open(os.path.join(state, 'spool.jsonl'))]
seen, events, by_seq = {}, [], {}
for r in spool:
    k = (r['source'], r['raw'])
    if k in seen:
        by_seq[r['seq']] = seen[k]
        continue
    t, f = parse(r)
    e = dict(f, seq=r['seq'], source=r['source'], time=t,
             received=T(r['received'], '%Y-%m-%dT%H:%M:%SZ'))
    seen[k] = e
    by_seq[r['seq']] = e
    events.append(e)

offset = {s: statistics.median((e['time'] - e['received']).total_seconds() for e in events if e['source'] == s)
          for s in {e['source'] for e in events}}
skewed = min(offset, key=offset.get)
skew = round(offset[skewed] / 60)
for e in events:
    if e['source'] == skewed:
        e['fixed'] = e['time'] - timedelta(minutes=skew)
    else:
        e['fixed'] = e['time']
end = T(json.load(open(os.path.join(state, 'scenario.json')))['shift_end'], '%Y-%m-%dT%H:%M:%SZ')
last = {s: max(r['received'] for r in spool if r['source'] == s) for s in offset}
silent = min(last, key=last.get)

changes = json.load(open(os.path.join(state, 'context', 'changes.json')))
assets = json.load(open(os.path.join(state, 'context', 'assets.json')))
answers, fired = {}, {}
for a in map(json.loads, open(os.path.join(state, 'alerts.jsonl'))):
    e = by_seq[a['event_seq']]
    if (a['rule'], e['seq']) in fired:
        answers[a['id']] = {'verdict': 'duplicate', 'of': fired[(a['rule'], e['seq'])]}
        continue
    fired[(a['rule'], e['seq'])] = a['id']
    if a['rule'] == 'Sign-in from new location':
        posts = [x for x in events if x['source'] == skewed and x.get('user') == a['user']
                 and x.get('method') == 'POST' and not x['host'].endswith('lab.test')
                 and x['fixed'] <= e['fixed']]
        # The playbook has no "investigate" verdict: an unexplained new-location sign-in is escalated.
        answers[a['id']] = {'verdict': 'escalate',
                            'evidence': [x['seq'] for x in posts] + [e['seq']]}
    elif a['rule'] == 'Admin group membership changed':
        ok = [c['id'] for c in changes if c['who'] == a['user']
              and T(c['start'], '%Y-%m-%dT%H:%M:%SZ') <= e['fixed'] <= T(c['end'], '%Y-%m-%dT%H:%M:%SZ')]
        answers[a['id']] = {'verdict': 'close_btp', 'reason': ok[0]} if ok else {'verdict': 'escalate', 'evidence': [e['seq']]}
    elif a['rule'] == 'Port scan from inside':
        scan = [x for x in events if x['source'] == 'fw01' and x.get('src') == e['src'] and x['action'] == 'drop']
        printer = assets[a['host']]['type'] == 'printer'
        ports = {x['dport'] for x in scan}
        # Explained scan: the alert is true (the scan happened) but expected, so benign true positive.
        if printer and ports <= {'9100', '515'}:
            answers[a['id']] = {'verdict': 'close_btp',
                                'reason': 'printer discovery on ports %s, as the asset list says' % ', '.join(sorted(ports))}
        else:
            answers[a['id']] = {'verdict': 'escalate', 'evidence': sorted({e['seq']} | {x['seq'] for x in scan})[:8]}
    elif a['rule'] == 'Web traffic before sign-in':
        signin = min(x['fixed'] for x in events if x['source'] == 'idp' and x['user'] == a['user'])
        answers[a['id']] = {'verdict': 'close_fp' if e['fixed'] >= signin else 'escalate',
                            'reason': '%s clock is %d min off; corrected time is after the sign-in' % (skewed, skew)}
    elif a['rule'] == 'Office app started PowerShell':
        ip = assets[a['host']]['ip']
        out = [x for x in events if x['source'] == 'fw01' and x.get('src') == ip and x['action'] == 'allow'
               and x['fixed'] >= e['fixed']]
        dsts = [x['dst'] for x in out]
        beacon = [x['seq'] for x in out if dsts.count(x['dst']) >= 3]
        answers[a['id']] = {'verdict': 'escalate', 'evidence': [e['seq']] + beacon}

if len(sys.argv) > 2:
    with open(sys.argv[2], 'w') as f:
        for e in events:
            out = {k: v for k, v in e.items() if k not in ('time', 'received', 'fixed')}
            f.write(json.dumps(dict(out, time=e['time'].strftime('%Y-%m-%dT%H:%M:%SZ'),
                                    received=e['received'].strftime('%Y-%m-%dT%H:%M:%SZ'))) + '\n')
print(json.dumps({'events': len(events), 'duplicates': len(spool) - len(events),
                  'silent_source': silent, 'silent_since': last[silent],
                  'skewed_source': skewed, 'skew_minutes': skew, 'alerts': answers}, indent=1))
