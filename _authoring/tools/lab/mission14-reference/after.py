#!/usr/bin/env python3
"""Reference for the four answers of Mission 14, task 7 (authoring only).
Usage: after.py STATE ANSWER.json > after.json
It works from the spool, the queue and a finished answer.json, as a learner does, and never from the checker."""
import json, os, sys

state, answer = sys.argv[1], json.load(open(sys.argv[2]))
spool = {r['seq']: r for r in map(json.loads, open(os.path.join(state, 'spool.jsonl')))}
silent = answer['silent_source']

def ask(rows, evidence_sources):
    if silent in evidence_sources:
        rows.append(('What happened after %s stopped sending?' % silent, 'silent-source'))
    return [{'question': q, 'ask': a} for q, a in rows]

out = {}
for alert in map(json.loads, open(os.path.join(state, 'alerts.jsonl'))):
    a = answer['alerts'][alert['id']]
    if a['verdict'] != 'escalate' or alert['rule'] == 'Web traffic before sign-in':
        continue
    source = spool[alert['event_seq']]['source']
    evidence = a['evidence']
    if alert['rule'] == 'Sign-in from new location':
        out[alert['id']] = {
            'used': {'answer': 'yes', 'shown_by': evidence},
            'exposed': ['password', 'sessions', 'account-data'],
            'replace': ['save-lines', 'reset-account', 'end-sessions', 'check-additions', 'change-reused', 'block-page',
                        'block-address', 'search-logs'],
            'not_known': ask([('What was read or changed with the account?', 'app-logs')], {'idp', 'proxy01'})}
    elif alert['rule'] == 'Admin group membership changed':
        out[alert['id']] = {
            'used': {'answer': 'not-known', 'shown_by': ['dc-log']},
            'exposed': ['domain'],
            'replace': ['save-lines', 'reset-account', 'end-sessions', 'remove-membership', 'check-additions', 'search-logs'],
            'not_known': ask([('Who added the account, and what did it do afterwards?', 'dc-log'),
                              ('Did anybody approve this after the change had ended?', 'change-owner')], {source})}
    elif alert['rule'] == 'Port scan from inside':
        assets = json.load(open(os.path.join(state, 'context', 'assets.json')))
        src = ' src=%s ' % assets[alert['host']]['ip']
        tried = list({r['raw']: r for r in spool.values() if r['source'] == 'fw01' and src in r['raw']}.values())
        through = [r for r in tried if 'action=allow' in r['raw']]
        out[alert['id']] = {
            'used': {'answer': 'yes' if through else 'no', 'shown_by': [r['seq'] for r in tried]},
            'exposed': ['device'],
            'replace': ['isolate', 'save-lines', 'copy-device', 'search-logs'],
            'not_known': ask([('Why did it try those ports at all?', 'device')], {'fw01'})}
    else:
        out[alert['id']] = {
            'used': {'answer': 'yes', 'shown_by': evidence[:8]},
            'exposed': ['password', 'sessions', 'account-data', 'device'],
            'replace': ['isolate', 'save-lines', 'copy-device', 'reset-account', 'end-sessions', 'check-additions',
                        'other-accounts', 'remove-mail', 'block-address', 'search-logs', 'rebuild'],
            'not_known': ask([('What did the encoded command do?', 'device')], {'edr', 'fw01'})}
print(json.dumps(out, indent=1))
