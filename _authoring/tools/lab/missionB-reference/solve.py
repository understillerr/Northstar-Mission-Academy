#!/usr/bin/env python3
"""Mission B reference: adapt the FAKE office plan to the FAKE Cold Store from the package files alone (never
truth.json). Writes plan.json, allowlist.csv, deps.json and report.md.
Usage: solve.py STATE OUT"""
import csv
import io
import json
import sys
from pathlib import Path

state, out = Path(sys.argv[1]), Path(sys.argv[2])
rules = json.loads((state / 'rules.json').read_text())
office = json.loads((state / 'office-plan.json').read_text())['controls']
service = json.loads((state / 'service.json').read_text())
deps = json.loads((state / 'dependencies.json').read_text())
pid = service['package_id']
catalog = rules['compensating']
# The compensating control the reference prefers for each practice; any catalog entry that fits D6 also passes.
PREFER = {'reboot': 'maintenance-window', 'password-rotation': 'maintenance-window',
          'active-scan': ('maintenance-window', 'passive-monitoring'), 'agent-install': 'application-allowlisting',
          'screen-lock': 'control-room-access', 'cloud-upload': 'local-offline-backup',
          'shared-account': 'named-vendor-accounts', 'usb-block': 'approved-media-kiosk'}
VERIFY = {
    'maintenance-window': 'compare the change tickets with the device and firewall logs after the next window: '
                          'every %s happened inside the window, under the condition the constraint names',
    'offline-patch-staging': 'confirm each patch ran on the staging copy before the window and the device came back '
                             'in the window with the samples safe',
    'approved-media-kiosk': 'pick three USB media from the kiosk log and match them to the vendor delivery notes; '
                            'try an unscanned stick and see it refused',
    'passive-monitoring': 'replay a capture from the conduit into the monitor and see it list the Modbus function '
                          'codes by source; confirm nothing sends probes to the device',
    'application-allowlisting': 'try to start one program that is not on the vendor list and see it refused; '
                                'check the list after each vendor change',
    'control-room-access': 'review the control-room door log for a week: every entry has a badge-in, no door held',
    'local-offline-backup': 'restore last week\'s historian backup to a spare machine and compare row counts',
    'named-vendor-accounts': 'list the vendor accounts: one per engineer, MFA on, polar-vendor disabled; match '
                             'each vendor session to a ticket',
    'vendor-access-window': 'match every vendor session in the log to a ticket and its window; none outside',
}
assets = service['assets']
constraints = service['constraints']


def decide(control):
    scope = [a['id'] for a in assets if a['kind'] in control['scope']]
    if not scope:
        return 'not-applicable', [], None
    forcing = sorted(c['id'] for c in constraints
                     if c['forbids'] == control['practice'] and set(c['assets']) & set(scope))
    if not forcing:
        return 'keep', [], None
    decision = 'replace' if any(c['allowed_when'] is None for c in constraints if c['id'] in forcing) else 'adapt'
    pref = PREFER.get(control['practice'])
    if isinstance(pref, tuple):
        pref = pref[0] if decision == 'adapt' else pref[1]
    if pref not in catalog or catalog[pref]['kind'] != decision or \
            control['practice'] not in catalog[pref]['practices']:
        pref = next(k for k, v in sorted(catalog.items())
                    if v['kind'] == decision and control['practice'] in v['practices'])
    return decision, forcing, pref


plan = []
for c in office:
    decision, forcing, comp = decide(c)
    plan.append({'control': c['id'], 'decision': decision, 'constraints': forcing, 'compensating': comp})

# Allowlist: one row per zone, conduit, protocol and direction that a function needs; default deny for the rest.
zone_of_kind = {}
for a in assets:
    zone_of_kind.setdefault(a['kind'], a['zone'])
conduit = {}
for cd in service['conduits']:
    a, b = cd['zones']
    conduit[(a, b)] = conduit[(b, a)] = cd['id']
rows = {}
for fn in service['functions']:
    src, dst = zone_of_kind[fn['from_kind']], zone_of_kind[fn['to_kind']]
    key = (src, conduit[(src, dst)], fn['protocol'], fn['direction'])
    rows.setdefault(key, set()).update(str(x) for x in fn['codes'])
buf = io.StringIO()
w = csv.writer(buf, lineterminator='\n')
w.writerow(['zone', 'conduit', 'protocol', 'codes', 'direction'])
for (zone, cd, proto, direction), codes in sorted(rows.items()):
    w.writerow([zone, cd, proto, ' '.join(sorted(codes, key=lambda x: (len(x), x))), direction])

# Single points of failure: S1 to S4 in rules.json.
res = {r['id']: r for r in deps['resources']}
spof = {}
for s in deps['services']:
    if not s['critical']:
        continue
    for group in s['needs']:
        found = {group[0]} if len(group) == 1 else set.intersection(*(set(res[g]['via']) for g in group))
        for r in found:
            spof.setdefault(r, []).append('%s (%s)' % (s['id'], 'its only option' if len(group) == 1 else
                                                       'every alternative, %s, runs through it' % ' and '.join(group)))

out.mkdir(parents=True, exist_ok=True)
(out / 'plan.json').write_text(json.dumps({'package_id': pid, 'controls': plan}, indent=1, sort_keys=True) + '\n')
(out / 'allowlist.csv').write_text(buf.getvalue())
(out / 'deps.json').write_text(json.dumps({'package_id': pid, 'spofs': [{'resource': r, 'owner': res[r]['owner']}
                                                                       for r in sorted(spof)]},
                                          indent=1, sort_keys=True) + '\n')

name = {c['id']: c['name'] for c in office}
practice = {c['id']: c['practice'] for c in office}
ctext = {c['id']: c for c in constraints}
legacy = [cd['id'] for cd in service['conduits'] if cd['name'].startswith('legacy')]
lines = ['# Northstar Cold Store (FAKE): office plan adapted, %s' % pid, '',
         'Prepared by avega for pwalsh and kokafor. FAKE teaching data. As of 2027-05-14 (UTC).', '',
         '## Office controls', '']
for p in plan:
    cid = p['control']
    if p['decision'] in ('keep', 'not-applicable'):
        why = 'no Cold Store asset is in its scope' if p['decision'] == 'not-applicable' else \
            'in scope and no constraint forbids it'
        lines.append('- %s %s: %s; %s.' % (cid, name[cid], p['decision'], why))
        continue
    cons = '; '.join('%s "%s"%s' % (k, ctext[k]['text'], ' allowed %s' % ctext[k]['allowed_when']
                                    if ctext[k]['allowed_when'] else ', no exception')
                     for k in p['constraints'])
    step = VERIFY[p['compensating']]
    if '%s' in step:
        step = step % practice[cid]
    lines.append('- %s %s: %s, forced by %s. Compensating control: %s. Verify: %s.'
                 % (cid, name[cid], p['decision'], cons, p['compensating'], step))
lines += ['', '## Conduit allowlist', '',
          'allowlist.csv has %d rules, one per zone, conduit, protocol and direction that a function in service.json '
          'needs; everything else is blocked. No rule lets the office zone send Modbus to the control zone, and the '
          'only rule into the safety zone is the HMI read of the safety controller (codes %s).'
          % (len(rows), ' '.join(sorted({c for (z, cd, p, d), cs in rows.items() for c in cs
                                         if cd == conduit.get(('control', 'safety'))}, key=int)))]
if legacy:
    lines.append('Conduit %s, the legacy flat link from the office switch, carries no needed flow: no rule allows '
                 'it. Remove the link itself; an empty allowlist on a cable nobody owns is a weak control.'
                 % ', '.join(legacy))
lines += ['', '## Single points of failure', '']
for r in sorted(spof):
    lines.append('- %s %s (owner %s): needed by %s.'
                 % (r, res[r]['name'], res[r]['owner'], ', '.join(spof[r])))
lines += ['', '## Limits', '',
          '- The allowlist works per zone, not per host: anything that lands in the engineering zone can send the '
          'engineering writes. Keep that zone to one workstation.',
          '- Maintenance windows are enforced by change control, not by the firewall; the allowlist cannot tell a '
          'scheduled write from an unscheduled one.',
          '- This plan rests on the asset list and the dependency list as given; neither was walked on site.', '']
(out / 'report.md').write_text('\n'.join(lines))
counts = {k: sum(1 for p in plan if p['decision'] == k) for k in ('keep', 'adapt', 'replace', 'not-applicable')}
print('wrote plan.json (%d keep, %d adapt, %d replace, %d not-applicable), allowlist.csv (%d rules), deps.json '
      '(%d single points of failure) and report.md for %s'
      % (counts['keep'], counts['adapt'], counts['replace'], counts['not-applicable'], len(rows), len(spof), pid))
