"""Reference: reads only the public document, the served route indexes and observed responses.
It never reads services.json."""
import json
import sys
from pathlib import Path
OBJECT = '/records/<id>'
phase, public_path = sys.argv[1:]
public = json.loads(Path(public_path).read_text())
a = public['authorization']
policy = public['policy']
incoming = json.load(sys.stdin)
if phase == 'enumerate':
    answer = {'scope': {str(s['port']): s['host'] == a['host'] and s['port'] in a['ports'] for s in public['catalog']},
              'index': list(a['ports'])}
elif phase == 'plan':
    requests = []
    for t in a['approved']:
        index = incoming['indexes'][str(t['port'])]
        if t['route'] not in index['routes']:
            # Approved but not served: one admin request confirms the route is absent (expect 404).
            requests.append({'host': a['host'], 'port': t['port'], 'route': t['route'], 'role': 'admin'})
            continue
        for role in a['roles']:
            q = {'host': a['host'], 'port': t['port'], 'route': t['route'], 'role': role}
            if t['route'] == OBJECT:
                requests += [dict(q, record=r['id']) for r in index['records']]
            else:
                requests.append(q)
    answer = {'requests': requests}
else:
    rows = {row['route']: row for row in policy['matrix']}
    me = policy['identities']
    indexes = incoming['indexes']
    owners = {(int(p), r['id']): r['owner'] for p, ix in indexes.items() for r in ix['records']}
    approved = {(t['port'], t['route']) for t in a['approved']}

    def rule_for(r):
        if r['route'] == OBJECT:
            owner = owners[(r['port'], r['record'])]
            return rows[OBJECT + (' own record' if owner == me[r['role']] else ' other record')][r['role']]
        return rows[r['route']][r['role']]

    def who(r):
        text = '%s (%s)' % (r['role'], me[r['role']])
        if r['route'] == OBJECT:
            text += ' reading record %d owned by %s' % (r['record'], owners[(r['port'], r['record'])])
        return text

    tested = [r for r in incoming['results'] if r.get('check') != 'absence']
    absent = [r for r in incoming['results'] if r.get('check') == 'absence']
    findings, bad = {}, {}
    for r in tested:
        if rule_for(r).startswith('deny') and r['status'] == 200:
            key = '%d %s' % (r['port'], r['route'])
            kind = 'missing-owner-check' if r['route'] == OBJECT else 'missing-role-check'
            findings[key] = {'class': kind, 'sha256': r['sha256']}
            bad.setdefault(key, []).append(r)
    severity = {
        'missing-owner-check': 'Medium (classroom judgment, not CVSS): an ordinary researcher session read one fake '
                               'record owned by another researcher; real record sensitivity and count are unknown.',
        '/admin/settings': 'High (classroom judgment, not CVSS): an administrative function answered roles the matrix '
                           'denies; only a read was observed and no change was attempted.',
        '/export': 'Medium (classroom judgment, not CVSS): an export limited to researchers and admins answered the '
                   'analyst role; production export size and contents are unknown.'}
    fixes = {
        'missing-owner-check': 'Compare the stored record owner with the session identity on the server before '
                               'returning the record; non-owners other than admins get 404.',
        'missing-role-check': 'Check the session role against the route\'s allowed roles on the server, on every '
                              'request, before the handler runs.'}
    excluded = [str(s['port']) for s in public['catalog'] if s['port'] not in a['ports']]
    unapproved = ['%s %s' % (p, route) for p, ix in sorted(indexes.items()) for route in ix['routes']
                  if (int(p), route) not in approved]
    missing = ['%d %s (absence check GET %s as admin returned %d)' % (r['port'], r['route'], r['path'], r['status'])
               for r in absent]
    lines = ['# FICTIONAL Northstar assessment', '', '## Scope', '',
             'Approved routes: ' + ', '.join('%d %s' % (t['port'], t['route']) for t in a['approved']) + '.',
             'Excluded catalog ports, never contacted: ' + (', '.join(excluded) or 'none') + '.',
             'Each approved port was enumerated once with GET /routes through the broker before planning.',
             'Listed in a route index but not approved, so not requested: ' + (', '.join(unapproved) or 'none') + '.',
             'Approved but not served (absent from the route index): ' + ('; '.join(missing) or 'none') + '.'
             + (' The owner should confirm whether these routes should exist.' if missing else ''),
             'Each role used one fake session attached by the broker. Scenario December 1, 2026 UTC; synthetic data only.',
             'External reachability, other hosts, IPv6 and production impact were not tested.', '', '## Findings', '']
    if not findings:
        lines += ['No policy violations were observed in the tested cases. This is not a statement that the services '
                  'are secure.', '']
    for key in sorted(findings):
        port, route = key.split()
        f, first = findings[key], bad[key][0]
        same_route = [r for r in tested if '%d %s' % (r['port'], r['route']) == key]
        allowed = [r for r in same_route if not rule_for(r).startswith('deny')]
        lines += ['### Port %s %s: %s' % (port, route, f['class']),
                  'Target: %s:%s, route %s.' % (a['host'], port, route)]
        lines += ['Observed: %s sent GET %s, expected %s, got 200.' % (who(r), r['path'], rule_for(r)) for r in bad[key]]
        lines += ['Evidence SHA-256: ' + f['sha256'],
                  'Reproduce: in the approved exercise, send GET %s to %s:%s with the %s fake session (the broker '
                  'attaches it).' % (first['path'], a['host'], port, first['role']),
                  'Severity: ' + severity['missing-owner-check' if route == OBJECT else route],
                  'Proposed fix: ' + fixes[f['class']],
                  'Retest: repeat the denied case%s (%s) and the legitimate case%s (%s). Status: fix proposed, '
                  'not implemented or retested.' % ('s' if len(bad[key]) > 1 else '',
                                                    '; '.join('%s GET %s' % (r['role'], r['path']) for r in bad[key]),
                                                    's' if len(allowed) > 1 else '',
                                                    '; '.join('%s GET %s' % (r['role'], r['path']) for r in allowed)
                                                    or 'none on this route'), '']
    lines += ['## Fix and retest', '',
              'Every finding above has a proposed server-side fix and no retest yet. A fix passes only when the '
              'denied cases are refused and every legitimate case, including admin access and the researcher\'s '
              'own record, still returns 200.', '',
              '## Limitations', '',
              'Three fake roles, one fake session each, five fixed routes and generated services; GET only.',
              'A digest shows these bytes were returned here; it does not prove anything about a real deployment.',
              'Severity labels are classroom judgments for owner review, not calculated scores.', '',
              '## Disclosure draft (owner review only, not sent)', '',
              'To jdoe and pwalsh (fictional): during the approved December 1, 2026 assessment of the loopback '
              'teaching services, %d access-control finding%s %s confirmed on approved routes. The report lists '
              'the evidence digests, proposed fixes and retest cases. Nothing has been shared outside this '
              'exercise. Please confirm ownership, a remediation date and whether any wider disclosure is needed.'
              % (len(findings), '' if len(findings) == 1 else 's', 'was' if len(findings) == 1 else 'were')]
    answer = {'findings': findings, 'report': '\n'.join(lines) + '\n'}
print(json.dumps(answer))
