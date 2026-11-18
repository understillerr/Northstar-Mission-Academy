#!/usr/bin/env python3
"""Reference solution for Mission 16 (pass 3: cites both sides of a time comparison): label each claim from the logs alone (not from the setup script).
Usage: solve.py STATE > answer.json"""
import csv, json, os, re, sys
from datetime import datetime, timezone

d = sys.argv[1]
def load(name):
    return list(csv.DictReader(open(os.path.join(d, name + '.csv'))))
def utc(s):
    return datetime.fromisoformat(s.replace('Z', '+00:00')).astimezone(timezone.utc)
dhcp, proxy, auth, portal, edr = (load(n) for n in ('dhcp', 'proxy', 'auth', 'portal', 'edr'))
claims = json.load(open(os.path.join(d, 'claims.json')))

def host_of(ip, t):
    best = None
    for r in dhcp:
        if r['ip'] == ip and utc(r['time']) <= t:
            best = r['host'] if r['event'] == 'ack' else None
    return best
def lookalike_lines(host, method=None):
    return [r for r in proxy if 'account-verify' in r['host'] and host_of(r['src_ip'], utc(r['time'])) == host
            and (method is None or r['method'] == method)]
outside = [r for r in auth if not r['src_ip'].startswith('10.')]
first_row = min((r for r in outside if r['result'] == 'success'), key=lambda r: utc(r['time']))
first_atk = utc(first_row['time'])
ans = {}
for c in claims:
    s, label, cite = c['text'], 'unsupported', []
    m = re.match(r'(ws\d+) posted a form to the lookalike portal before the attacker first signed in', s)
    if m:
        hits = [r for r in lookalike_lines(m.group(1), 'POST') if utc(r['time']) < first_atk]
        label, cite = ('supported', [hits[0]['id'], first_row['id']]) if hits else ('contradicted', [])
    m = re.match(r"(\w+)'s account exported (\d+) rows of ([\w-]+) from (\d+\.\d+\.\d+\.\d+)", s)
    if m:
        hits = [r for r in portal if r['action'] == 'export' and r['user'] == m.group(1) and r['src_ip'] == m.group(4)
                and r['detail'] == '%s rows=%s' % (m.group(3), m.group(2))]
        if hits:
            label, cite = 'supported', [hits[0]['id']]
    m = re.match(r"(\w+)'s account signed in successfully from (\d+\.\d+\.\d+\.\d+)", s)
    if m:
        hits = [r for r in auth if r['user'] == m.group(1) and r['src_ip'] == m.group(2) and r['result'] == 'success']
        if hits:
            label, cite = 'supported', [hits[0]['id']]
    if s.startswith('A scheduled task was created on portal01 after'):
        hits = [r for r in edr if r['host'] == 'portal01' and r['event'] == 'task_created' and utc(r['time']) > first_atk]
        if hits:
            label, cite = 'supported', [hits[0]['id'], first_row['id']]
    m = re.match(r'([\d.]+) was assigned to (ws\d+) all day', s)
    if m:
        hits = [r for r in dhcp if r['ip'] == m.group(1) and r['host'] != m.group(2) and r['event'] == 'ack']
        if hits:
            label, cite = 'contradicted', [hits[0]['id']]
    m = re.match(r'The ([\w-]+) export happened before (ws\d+) visited the lookalike portal', s)
    if m:
        ex = [r for r in portal if r['action'] == 'export' and r['detail'].startswith(m.group(1) + ' ')][0]
        vrow = min(lookalike_lines(m.group(2)), key=lambda r: utc(r['time']))
        label, cite = ('supported' if utc(ex['time']) < utc(vrow['time']) else 'contradicted'), [ex['id'], vrow['id']]
    m = re.match(r'The attacker signed in as (\w+) on the first attempt', s)
    if m:
        rows = sorted((r for r in outside if r['user'] == m.group(1)), key=lambda r: r['time'])
        if rows and rows[0]['result'] == 'failure':
            label, cite = 'contradicted', [rows[0]['id']]
    # "Between HH:MM and HH:MM ... exported": portal.log for that window was rotated away, so no line can show it
    ans[c['id']] = {'label': label, 'cite': cite}
json.dump(ans, sys.stdout, indent=1)
print()
