#!/usr/bin/env python3
"""Mission B reference: adapt the FAKE office plan to the FAKE Cold Store from the package files alone (never
truth.json). Writes plan.json, allowlist.csv, deps.json and report.md.
Usage: solve.py STATE OUT"""
import csv
import io
import json
import re
import sys
from pathlib import Path

state, out = Path(sys.argv[1]), Path(sys.argv[2])
rules = json.loads((state / 'rules.json').read_text())
office = json.loads((state / 'office-plan.json').read_text())['controls']
service = json.loads((state / 'service.json').read_text())
deps = json.loads((state / 'dependencies.json').read_text())
flows = [json.loads(line) for line in (state / 'flows.jsonl').read_text().splitlines() if line.strip()]
pid = service['package_id']
catalog = rules['compensating']
# The compensating control the reference prefers for each practice; any catalog entry that fits D6 also passes.
PREFER = {'reboot': 'maintenance-window', 'password-rotation': 'maintenance-window',
          'active-scan': 'passive-monitoring', 'agent-install': 'application-allowlisting',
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
    'local-offline-backup': 'restore last week\'s local backup of each machine to a spare one and compare file digests '
                            'and row counts',
    'named-vendor-accounts': 'list the vendor accounts: one per engineer, MFA on, polar-vendor disabled; match '
                             'each vendor session to a ticket',
    'vendor-access-window': 'match every vendor session in the log to a ticket and its window; none outside',
}
assets = service['assets']
constraints = service['constraints']


def decide(control, kind):
    scope = {a['id'] for a in assets if a['kind'] == kind}
    if not scope:
        return 'not-applicable', [], None
    forcing = sorted(c['id'] for c in constraints if c['forbids'] == control['practice'] and set(c['assets']) & scope)
    if not forcing:
        return 'keep', [], None
    decision = 'replace' if any(c['allowed_when'] is None for c in constraints if c['id'] in forcing) else 'adapt'
    pref = PREFER.get(control['practice'])
    if pref not in catalog or catalog[pref]['kind'] != decision or \
            control['practice'] not in catalog[pref]['practices']:
        pref = next(k for k, v in sorted(catalog.items())
                    if v['kind'] == decision and control['practice'] in v['practices'])
    return decision, forcing, pref


# One decision per office control and asset kind in its scope.
plan = []
for c in office:
    for kind in c['scope']:
        decision, forcing, comp = decide(c, kind)
        plan.append({'control': c['id'], 'kind': kind, 'decision': decision, 'constraints': forcing,
                     'compensating': comp})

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
kind_of = {a['id']: a['kind'] for a in assets}


def cite(fs):
    return ', '.join('%s at %s from %s' % (f['id'], f['time'], f['src']) for f in fs)


ids = {}
for a in assets:
    ids.setdefault(a['kind'], []).append(a['id'])
groups = {}   # kinds of one control that get the same answer share a line
for p in plan:
    groups.setdefault((p['control'], p['decision'], tuple(p['constraints']), p['compensating']), []).append(p['kind'])
for (cid, decision, cons, comp), kinds in groups.items():
    where = '%s %s, %s' % (cid, name[cid], ', '.join(
        '%s (%s)' % (k, ', '.join(sorted(ids[k]))) if k in ids else '%s (none on site)' % k for k in kinds))
    if decision in ('keep', 'not-applicable'):
        lines.append('- %s: %s; %s.' % (where, decision, 'nothing to protect here' if decision == 'not-applicable'
                                        else 'no constraint of this site forces a change'))
        continue
    why = '; '.join('%s "%s"%s' % (k, ctext[k]['text'], ' allowed %s' % ctext[k]['allowed_when']
                                   if ctext[k]['allowed_when'] else ', no exception') for k in cons)
    step = VERIFY[comp]
    if '%s' in step:
        step = step % practice[cid]
    seen = [f for f in flows if kind_of[f['src']] == 'scanner' and kind_of[f['dst']] in kinds]
    if comp == 'passive-monitoring' and seen:   # the log already holds the event this control must catch
        step = ('show that the target list of %s no longer holds these machines and that %s, the link it used, no longer '
                'lets it through to them; replay a made-up flow like %s on a test bench and see the monitor list it with '
                'its source; then read a week of flows for anything from %s'
                % (seen[0]['src'], seen[0]['conduit'], cite(seen), seen[0]['src']))
    lines.append('- %s: %s, forced by %s. Compensating control: %s. Verify: %s.' % (where, decision, why, comp, step))

retire = []
if 'password-rotation' in practice.values():
    retire.append('- %s 90-day password rotation: NIST SP 800-63B-4, section 3.1.1.2, says verifiers shall not require '
                  'periodic changes and shall force one when there is evidence of compromise. Change passwords on '
                  'evidence instead. Keep in plan.json means only that no Cold Store constraint stands against it.'
                  % next(c for c, p in practice.items() if p == 'password-rotation'))
if 'shared-account' in practice.values():
    retire.append('- %s shared vendor account: nobody can tell which engineer used it. Use named accounts at the '
                  'office too, not only here.' % next(c for c, p in practice.items() if p == 'shared-account'))
if retire:
    lines += ['', '## Office rules to retire for another reason', ''] + retire

# Act now: the flows no function describes, read as events.


def matches(filt, topic):
    return re.fullmatch('/'.join('[^/]+' if x == '+' else re.escape(x) for x in filt.split('/')), topic)


def described(f):
    for fn in service['functions']:
        if (kind_of[f['src']], kind_of[f['dst']], f['protocol'], f['direction']) == \
                (fn['from_kind'], fn['to_kind'], fn['protocol'], fn['direction']) and \
                (f['code'] in fn['codes'] if f['protocol'] == 'modbus' else
                 any(matches(x, f['code']) for x in fn['codes'])):
            return True
    return False


bad = {}
for f in flows:
    if not described(f):
        bad.setdefault((kind_of[f['src']], f['direction']), []).append(f)
sis = [f for f in flows if not described(f) and kind_of[f['dst']] == 'sis']
office_wrote, office_published = bad.get(('office-ws', 'write'), []), bad.get(('office-ws', 'publish'), [])
office_sent = office_wrote + office_published
sensor_sent, his_sent = bad.get(('sensor', 'publish'), []), bad.get(('historian', 'write'), [])
eng_sent = bad.get(('eng-ws', 'write'), [])
dash_sent = bad.get(('dashboard', 'read'), [])
scans = bad.get(('scanner', 'read'), []) + bad.get(('scanner', 'write'), [])
steps = ['Call Kofi (kokafor) before you touch anything. He and his operators decide the order on site. The HMI stays on and '
         'connected, because it is their view of the freezers. Only Kofi may decide otherwise, after somebody reads the '
         'values at the machines.']
if sis:
    steps.append('Safety controller first: with Kofi and Polar Facilities, compare its program, settings and state '
                 'with the approved ones (%s wrote to it), and block writes at the safety zone gateway but '
                 'leave the HMI\'s reads. Until the HMI is cleared, operators also check readings at the machines, and '
                 'Kofi reads the setpoints back there again and again, not only once: the HMI may still publish them.'
                 % cite(sis))
steps.append('Stop the writes. Take the office workstations that wrote off the network and leave them powered on (%s). '
             'Ask what still uses the legacy link %s, which carried %s, then close it%s.' % (
                 cite(office_sent), ', '.join(legacy), ' and '.join(f['id'] for f in office_wrote),
                 ' (the dashboard reads PLCs over it, %s, and can get its '
                 'temperatures from the broker)' % cite(dash_sent) if dash_sent else ''))
if sensor_sent or office_published:
    steps.append('At the broker, refuse setpoint publishes from every account but the HMI (%s published a setpoint). '
                 'Find the account in the broker log: the last "New client connected" line from that machine\'s '
                 'address before that time ends with it. Mosquitto logs these lines by default, but no publish, allowed '
                 'or denied. For those set log_type all, which helps only from now on. If the account was the HMI\'s, '
                 'this rule does not stop it: with Kofi, change the HMI\'s password at the broker and on the HMI in one '
                 'go, with somebody at the freezers while its screen is without readings.' % cite(office_published + sensor_sent))
if sensor_sent:
    sent_by = sorted({f['src'] for f in sensor_sent})
    steps.append('Change the broker password of %s at the broker. %s' % (
        ' and '.join(sent_by),
        'Its readings stop, so check its freezer with a separate thermometer, and set the new password on the sensor '
        'only when it is cleared or replaced.' if len(sent_by) == 1 else
        'Their readings stop, so check their freezers with a separate thermometer, and set the new passwords on the '
        'sensors only when they are cleared or replaced.'))
if his_sent:
    steps.append('At the ops-control firewall, block the historian\'s writes and leave its reads (%s).'
                 % cite(his_sent))
if scans:
    steps.append('Take the Cold Store out of the office scanner\'s targets today (%s).' % cite(scans))
steps.append('Kofi writes down every setpoint and compressor state as found and compares them with the approved values. '
             'Before he restores anything, write down which setpoint the broker holds for each freezer: it gives a '
             'retained message to every PLC that connects again, so an old wrong value comes back. Replace it with the '
             'approved one. Nobody starts a compressor while somebody may be working on it. If Kofi does not trust the broker or the HMI, he first takes the PLCs off the broker and '
             'sets the values at the chillers, or the next message overwrites them. Then he reads them back and '
             'checks the samples. The log holds function codes and topics, '
             'no values, so it cannot say what was changed.')
steps.append('Save the flow log and the captures with their SHA-256 digests, and the logs of the broker, the HMI and '
             'the PLCs. Examine the machines that sent the flows after that.')
steps.append('Ask who used %s at those times.' % ' and '.join(sorted({f['src'] for f in office_sent + sis})))
if eng_sent:
    steps.append('Ask who owns %s: %s is a function code 8 write that no function needs, ticket or not. No more '
                 'engineering changes until that is explained.'
                 % (' and '.join(sorted({f['change'] for f in eng_sent})), cite(eng_sent)))
if his_sent:
    steps.append('Compare the historian\'s readings with the PLCs before anyone relies on them: a machine that wrote '
                 'when it should only read may not be trustworthy.')
steps.append('Search older logs for the same senders and codes: this log starts on %s.'
             % min(f['time'] for f in flows)[:10])
lines += ['', '## Act now', '', 'These flows are possible incidents, not only rows to block.', '']
lines += ['%d. %s' % (n, s) for n, s in enumerate(steps, 1)]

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
lines += ['', 'The firewall on each conduit enforces zone, conduit and port, and the Modbus codes if it understands '
          'Modbus. With TLS on the broker port it sees no topic, so the broker enforces the MQTT rows, one account at a '
          'time. The sensor row alone would let every sensor report for every freezer. As broker rules, one topic per '
          'sensor:', '', '```']
for a in assets:
    if a['kind'] == 'sensor':
        lines += ['user %s' % a['id'], 'topic write %s' % re.search(r'coldstore/\S+', a['name'])[0]]
lines += ['```']
# One Suricata rule. Modbus flows only: the sensor cannot read topics behind TLS. The addresses are made up.
first = office_wrote[0]
lines += ['', '## A sensor rule for the writes', '',
          'For %s. The package holds no addresses, so these are made up: 192.0.2.17 is %s, 192.0.2.66 the '
          'engineering workstation, the only machine that may write to it.' % (cite([first]), first['dst']), '',
          '    alert modbus !192.0.2.66 any -> 192.0.2.17 502 (msg:"Write to a chiller PLC, not from the engineering '
          'workstation"; modbus: access write; sid:1000701; rev:1;)', '',
          'The sensor reads a copy of the traffic on the control zone\'s side, where %s and the ops-control firewall '
          'both reach the PLCs. A sensor at the ops-control firewall alone would miss this flow. It watches and '
          'blocks nothing. The Modbus parser must be on. Code 8 is not a write to Suricata and needs a rule of its own. '
          'Not tested against this site: the package holds a flow list, no capture.' % first['conduit']]

# The next step per single point of failure: what would remove it.
NEXT = (('support contract', 'sign a second integrator who knows these chillers'),
        ('On-call technician', 'train a second technician and have both take turns on call'),
        ('UPS-', 'add a second UPS on another feed for the control cabinet'),
        ('core network', 'move the backup link to another carrier, because both links stop with this one'),
        ('Duct bank', 'bring the backup in by another route, because one digger cuts both links here'),
        ('transfer switch', 'add a bypass around the switch and practice using it, because utility and generator both '
                            'pass through it'))
lines += ['', '## Single points of failure', '']
for r in sorted(spof):
    lines.append('- %s %s (owner %s): needed by %s. Next step: %s.'
                 % (r, res[r]['name'], res[r]['owner'], ', '.join(spof[r]),
                    next(step for key, step in NEXT if key in res[r]['name'])))

# What the list leaves open: resources that nothing needs and nothing runs through.
used = {r for s in deps['services'] for g in s['needs'] for r in g} | {v for r in res.values() for v in r['via']}
unused = [r for r in sorted(res) if r not in used]
lines += ['', '## Questions for Kofi about the list', '']
for r in unused:
    lines.append('- Nothing in the list needs %s %s or runs through it. What does it do on site?' % (r, res[r]['name']))
lines += ['- %s, and when did the generator last start and carry the real load?'
          % ('What switches from the utility feed to the generator'
             if any('transfer switch' in res[r]['name'] for r in unused) else
             'Can somebody switch to the generator by hand if the transfer switch fails'),
          '- The list gives no power source for the links and none for the broker. What feeds them in an outage?']
lines += ['', '## Limits', '',
          '- The allowlist works per zone, not per host: anything that lands in the engineering zone can send the '
          'engineering writes. Keep that zone to one workstation.',
          '- Maintenance windows are enforced by people and tickets (change control), not by the firewall; the '
          'allowlist cannot tell a scheduled write from an unscheduled one.',
          '- Updates, EDR reports and sign-ins also cross conduits, but the functions do not list them. Add a function '
          'with Kofi before you open a row for one.',
          '- This plan rests on the asset list and the dependency list as given; neither was walked on site.', '']
(out / 'report.md').write_text('\n'.join(lines))
keys = ('keep', 'adapt', 'replace', 'not-applicable')
counts = {k: sum(1 for p in plan if p['decision'] == k) for k in keys}
print('wrote plan.json (%d decisions: %d keep, %d adapt, %d replace, %d not-applicable), allowlist.csv (%d rules), '
      'deps.json (%d single points of failure) and report.md for %s'
      % (len(plan), counts['keep'], counts['adapt'], counts['replace'], counts['not-applicable'], len(rows),
         len(spof), pid))
