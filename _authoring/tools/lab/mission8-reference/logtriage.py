#!/usr/bin/env python3
"""logtriage: count failed SSH password logins per source address.

Reads an OpenSSH auth log (syslog format) and reports, per source address,
how many "Failed password" lines it produced, which user names it tried,
when it was first and last seen, whether it crossed the threshold, and
whether the same address later logged in successfully.

Exit codes: 0 nothing flagged, 1 at least one source flagged, 2 bad input.
"""
import argparse
import csv
import json
import re
import sys

HEADER = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (?P<host>\S+) '
    r'(?P<prog>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$')
# The user name is matched greedily so that a name containing " from "
# can't move the source address: the address is always the LAST "from".
FAILED = re.compile(
    r'^Failed password for (?:invalid user )?(?P<user>.*) from '
    r'(?P<src>[0-9A-Fa-f:.]+) port \d+ ssh2$')
ACCEPTED = re.compile(
    r'^Accepted \S+ for (?P<user>.*) from (?P<src>[0-9A-Fa-f:.]+) port \d+ ssh2(?:: .*)?$')


def parse(lines):
    """Return (sources, malformed) where sources maps address -> stats."""
    sources, malformed = {}, 0
    for line in lines:
        line = line.rstrip('\n')
        if not line.strip():
            continue
        h = HEADER.match(line)
        if not h:
            malformed += 1
            continue
        if h['prog'] != 'sshd':
            continue
        msg = h['msg']
        if msg.startswith('Failed password'):
            m = FAILED.match(msg)
            if not m:
                malformed += 1
                continue
            s = sources.setdefault(m['src'], {'failures': 0, 'users': set(), 'first_seen': None,
                                               'last_seen': None, 'accepted_after_failure': False})
            s['failures'] += 1
            s['users'].add(m['user'])
            s['first_seen'] = s['first_seen'] or h['ts']
            s['last_seen'] = h['ts']
        elif msg.startswith('Accepted '):
            m = ACCEPTED.match(msg)
            if not m:
                malformed += 1
                continue
            if m['src'] in sources:
                sources[m['src']]['accepted_after_failure'] = True
    return sources, malformed


def report(sources, threshold):
    rows = []
    for src, s in sources.items():
        rows.append({'source': src, 'failures': s['failures'], 'users': sorted(s['users']),
                     'first_seen': s['first_seen'], 'last_seen': s['last_seen'],
                     'flagged': s['failures'] >= threshold,
                     'accepted_after_failure': s['accepted_after_failure']})
    rows.sort(key=lambda r: (-r['failures'], r['source']))
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(prog='logtriage', description='Count failed SSH password logins per source address.')
    p.add_argument('logfile', help='an OpenSSH auth log in syslog format')
    p.add_argument('--threshold', type=int, default=5, help='failures at which a source is flagged (default 5)')
    p.add_argument('--format', choices=['json', 'csv'], default='json', help='output format (default json)')
    a = p.parse_args(argv)
    if a.threshold < 1:
        p.error('--threshold must be at least 1')
    try:
        with open(a.logfile, encoding='utf-8', errors='replace') as f:
            sources, malformed = parse(f)
    except OSError as e:
        print('logtriage: cannot read %s: %s' % (a.logfile, e.strerror), file=sys.stderr)
        return 2
    rows = report(sources, a.threshold)
    if malformed:
        print('logtriage: skipped %d malformed line(s)' % malformed, file=sys.stderr)
    if a.format == 'json':
        json.dump({'threshold': a.threshold, 'malformed_lines': malformed, 'sources': rows},
                  sys.stdout, indent=2)
        print()
    else:
        w = csv.writer(sys.stdout, lineterminator='\n')
        w.writerow(['source', 'failures', 'users', 'first_seen', 'last_seen', 'flagged', 'accepted_after_failure'])
        for r in rows:
            w.writerow([r['source'], r['failures'], ';'.join(r['users']), r['first_seen'], r['last_seen'],
                        r['flagged'], r['accepted_after_failure']])
    return 1 if any(r['flagged'] for r in rows) else 0


if __name__ == '__main__':
    sys.exit(main())
