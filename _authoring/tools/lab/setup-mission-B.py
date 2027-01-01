#!/usr/bin/env python3
"""Adapt an office security plan to a fictional industrial service. FAKE teaching data only; standard library
only; no network. The checker never runs code from the submission: it reads four files as data.
make --seed N --out state writes a seeded FAKE package for Northstar Cold Store (FAKE): Northstar's office
security plan, the Cold Store's zones, conduits, assets, constraints and the functions its traffic serves, a flow
log captured at the conduits, and a dependency list for power, telecom, vendors and people. Also truth.json (the
answer key) and a manifest of sha256 digests.
check state submission grades submission/plan.json (one decision per office control and asset kind) and
submission/deps.json exactly, applies submission/allowlist.csv itself to every flow in the log and to held-out flows
the package does not show, refuses every row, code and topic filter that no function needs and every allowlist that
stops a topic a function needs, and checks that
submission/report.md names a verification step for every control and asset kind you adapt or replace. Expected
answers are never printed.
"""
import argparse
import csv
import hashlib
import io
import json
import random
import re
from pathlib import Path

AS_OF = '2027-05-14'
NET_ZONES = ('office', 'ops', 'eng', 'control', 'safety', 'sensors')
ZONES = {'office': 'Northstar office LAN: staff workstations, the vulnerability scanner, the freezer dashboard',
         'ops': 'Cold Store operations zone: historian, MQTT broker, staff iPads',
         'eng': 'Engineering zone: the workstation with the vendor tools',
         'control': 'Control zone: the HMI and the chiller PLCs',
         'safety': 'Safety zone: the safety controller (SIS) trips the chillers to protect the machines, not the samples',
         'sensors': 'Sensor network: one temperature sensor per freezer',
         'facility': 'Building plant with no network traffic in the log: doors, UPS, generator'}
CONDUITS = (('office', 'ops', 'office-ops firewall'),
            ('office', 'control', 'legacy flat link from the office switch (FAKE; nobody removed it)'),
            ('ops', 'control', 'ops-control firewall'),
            ('eng', 'control', 'engineering firewall'),
            ('control', 'safety', 'safety zone gateway'),
            ('sensors', 'ops', 'sensor network uplink'))
MODBUS_WRITE = {5, 6, 8, 15, 16, 21, 22, 23}
KINDS = {'office-ws': ('office', 'OWS', 'Office workstation (FAKE)'),
         'scanner': ('office', 'SCN', 'Office vulnerability scanner (FAKE)'),
         'dashboard': ('office', 'DSH', 'Freezer dashboard PC in the research office (FAKE)'),
         'historian': ('ops', 'HIS', 'Historian (FAKE)'), 'broker': ('ops', 'BRK', 'MQTT broker (FAKE)'),
         'ipad': ('ops', 'IPD', 'Staff iPad with the inventory app (FAKE)'),
         'eng-ws': ('eng', 'EWS', 'Engineering workstation with the vendor tools (FAKE)'),
         'hmi': ('control', 'HMI', 'Operator HMI (FAKE)'), 'plc': ('control', 'PLC', 'Chiller PLC (FAKE)'),
         'sis': ('safety', 'SIS', 'Safety controller (FAKE)'),
         'sensor': ('sensors', 'TS', 'Freezer temperature sensor (FAKE)'),
         'door': ('facility', 'DOOR', 'Badge-controlled door (FAKE)'), 'ups': ('facility', 'UPS', 'UPS (FAKE)'),
         'generator': ('facility', 'GEN', 'Diesel generator (FAKE)'),
         'laptop': ('ops', 'LAP', 'Operations laptop (FAKE)')}
# Office controls: (name, practice, scope variants (asset kinds), text)
OFFICE = {
    'patch': ('Weekly patch and reboot', 'reboot',
              (('eng-ws', 'hmi', 'historian'), ('eng-ws', 'hmi', 'historian', 'broker'), ('eng-ws', 'historian')),
              'Install updates and reboot every host every Sunday at 02:00 UTC.'),
    'scan': ('Active vulnerability scanning', 'active-scan',
             (('eng-ws', 'hmi', 'historian', 'broker', 'plc', 'sis'), ('eng-ws', 'hmi', 'historian', 'broker', 'plc'),
              ('eng-ws', 'historian', 'broker')),
             'Scan every networked host weekly with the office scanner, all ports, authenticated where possible.'),
    'edr': ('EDR on every host', 'agent-install', (('eng-ws', 'hmi', 'historian'), ('historian', 'broker')),
            'Install the EDR agent on every Windows and Linux host.'),
    'lock': ('15-minute screen lock', 'screen-lock', (('eng-ws', 'hmi', 'ipad'), ('eng-ws', 'ipad')),
             'Lock every screen after 15 minutes without input.'),
    'rotate': ('90-day password rotation', 'password-rotation', (('hmi', 'eng-ws', 'ipad'), ('eng-ws', 'ipad')),
               'Change every account password every 90 days.'),
    'cloud': ('Nightly cloud backup', 'cloud-upload', (('historian', 'eng-ws'), ('eng-ws',)),
              'Back up every server and workstation to the cloud backup service every night.'),
    'vendor': ('Vendor support through a shared account', 'shared-account', (('plc', 'hmi'), ('hmi',)),
               'Vendors connect through the shared support account polar-vendor (FAKE) whenever they need to.'),
    'usb': ('USB storage ban', 'usb-block', (('eng-ws', 'hmi'), ('hmi',)),
            'Block USB storage devices on every host.'),
    'badge': ('Badge policy', 'badge', (('door',),), 'Badge in at every door; no tailgating; visitors escorted.'),
    'mail': ('Email filtering', 'mail-filter', (('mailbox',),), 'Filter all inbound mail for phishing and malware.'),
    'laptop': ('Full-disk encryption on laptops', 'disk-encryption', (('laptop',),),
               'Encrypt the disk of every laptop.'),
    'mfa': ('MFA for remote access', 'mfa', (('eng-ws',),), 'Every remote login needs a second factor.'),
}
# Constraints: (text, practice it forbids, asset kinds it may cover, allowed_when or None). A constraint covers every
# asset of a kind or none. 'fragile' and 'sis' together cover every kind the office scan may name except office hosts.
CONS = {
    'noreboot': ('No reboot while product is stored (FAKE samples at -80 C)', 'reboot',
                 ('hmi', 'plc', 'broker', 'historian'),
                 'in the monthly maintenance window, after the samples are moved to the backup freezers'),
    'sis': ('The safety controller is never scanned or probed', 'active-scan', ('sis',), None),
    'fragile': ('No scanner traffic to the machines that run or record the chillers: an old one can hang',
                'active-scan', ('hmi', 'plc', 'historian', 'broker', 'eng-ws'), None),
    'plcscan': ('Vendor support terms: chiller PLCs are scanned only with the vendor present', 'active-scan', ('plc',),
                'in a maintenance window with polar-vendor present'),
    'image': ('Vendor-certified image: no third-party software', 'agent-install', ('hmi', 'eng-ws', 'historian'),
              None),
    'alarm': ('The HMI stays unlocked so alarms are seen at once', 'screen-lock', ('hmi',), None),
    'oppw': ('The shared operator login changes only with vendor sign-off', 'password-rotation', ('hmi',),
             'in a maintenance window with vendor sign-off'),
    'oneway': ('The historian and the engineering workstation have no path to the internet', 'cloud-upload',
               ('historian', 'eng-ws'), None),
    'vendacct': ('Vendor access only with named accounts in a scheduled window', 'shared-account', ('plc', 'hmi'),
                 None),
    'usbmedia': ('PLC firmware arrives on vendor USB media', 'usb-block', ('eng-ws',),
                 'after the media is checked at the approved kiosk'),
    'nowifi': ('No radio transmitters in the freezer hall', 'radio', ('sensor',), None),
    'gentest': ('Generator tests only on the first Monday of the month', 'generator-test', ('generator',), None),
}
COMPENSATING = {
    'maintenance-window': ('adapt', ('reboot', 'password-rotation', 'active-scan'),
                           'Do it, but only inside the window and under the condition the constraint names.'),
    'offline-patch-staging': ('adapt', ('reboot',),
                              'Test patches on a staging copy first; install and reboot in the window.'),
    'approved-media-kiosk': ('adapt', ('usb-block',), 'Allow only media scanned and logged at the kiosk.'),
    'passive-monitoring': ('replace', ('active-scan', 'agent-install'),
                           'Watch the traffic at the conduits instead of touching the device.'),
    'application-allowlisting': ('replace', ('agent-install',),
                                 'Allow only the vendor-certified programs; review the list after each change.'),
    'control-room-access': ('replace', ('screen-lock',), 'Keep the screen open; badge-control the room it is in.'),
    'local-offline-backup': ('replace', ('cloud-upload',), 'Back up to local media kept offline; test restores.'),
    'named-vendor-accounts': ('replace', ('shared-account',), 'One account per vendor engineer, MFA, logged.'),
    'vendor-access-window': ('replace', ('shared-account',), 'Vendor access opened per ticket for a set window.'),
}
CATEGORY = {'office-write': 'office-zone Modbus writes', 'probe': 'scanner probes',
            'bypass': 'office reads around the historian', 'mqtt': 'unneeded MQTT publishes',
            'mqtt-read': 'unneeded MQTT subscriptions', 'ops-write': 'ops-zone writes',
            'safety': 'writes to the safety controller',
            'eng-other': 'unneeded engineering codes'}
SPARE = {'path': 'rows whose zone, conduit, protocol and direction no function uses together', 'star': '* rows',
         'code': 'Modbus codes no function needs',
         'filter': 'topic filters wider than any function needs'}
KEYS = ('package_id', 'controls')
DEP_KEYS = ('package_id', 'spofs')
HEADER = ['zone', 'conduit', 'protocol', 'codes', 'direction']
RULES = {
    'package': 'FAKE teaching package for Northstar (FAKE), May 2027. Northstar Cold Store (FAKE) is run by Polar '
               'Facilities (FAKE). Every person, asset, log line and document in it is made up. As-of date '
               '2027-05-14 (UTC).',
    'plan rules': [
        'D1. Decide once for every pair of an office control and an asset kind in its scope (office-plan.json). The '
        'assets of the pair are the service.json assets of that kind.',
        'D2. not-applicable: the Cold Store has no asset of that kind. constraints [] and compensating null.',
        'D3. A constraint forces a pair when it forbids the practice of the control and covers an asset of that kind. '
        'A constraint can force several pairs; a pair can be forced by several constraints. A constraint on one kind '
        'changes nothing for another kind.',
        'D4. keep: there are assets of that kind and no constraint forces the pair. constraints [] and compensating '
        'null. keep means only that no constraint of this site forces a change; it does not say the control is good.',
        'D5. replace: at least one forcing constraint has no allowed_when. adapt: every forcing constraint has an '
        'allowed_when. constraints lists the IDs of every forcing constraint.',
        'D6. compensating: one name from compensating in rules.json whose kind is the decision (adapt or replace) '
        'and whose practices include the practice of the control.'],
    'flow rules': [
        'A flow is needed when a function in service.json describes it: the source asset kind, destination asset '
        'kind, protocol and direction match, and the code is in the function codes (Modbus) or the topic matches '
        'one of its topic filters (MQTT). Every other flow in the log must be blocked.',
        'Modbus direction: write for function codes %s, read for every other code. Function code 8 '
        '(diagnostics) can restart a device, so it counts as a write. MQTT direction: publish or subscribe.'
        % ', '.join(str(c) for c in sorted(MODBUS_WRITE)),
        'Maintenance windows and change tickets are enforced by change control, not by the allowlist: an '
        'engineering write that a function describes is needed whenever it appears.',
        'Who enforces what: the firewall on a conduit enforces the zones, the conduit and the port, and the Modbus '
        'codes if it understands Modbus. With TLS on the broker port a firewall sees no topic: the broker enforces '
        'the topics, one access list entry per account.'],
    'dependency rules': [
        'S1. Only services with critical true can have single points of failure.',
        'S2. A needs group lists resources of which any one is enough. A group with one resource: that resource is '
        'a single point of failure.',
        'S3. A group with two or more resources: every resource that appears in the via list of every member of '
        'the group is a single point of failure (one level of via only).',
        'S4. Each single point of failure counts once, with the owner given for it in dependencies.json.'],
    'plan.json': 'One JSON object with exactly the keys package_id and controls. controls: one object per office '
                 'control and asset kind in its scope, each with exactly the keys control (its ID), kind (the asset '
                 'kind), decision (keep, adapt, replace or not-applicable), constraints (a list of constraint IDs, '
                 'empty when nothing forces the pair) and '
                 'compensating (a name from compensating, or null for keep and not-applicable).',
    'allowlist.csv': 'CSV with the header zone,conduit,protocol,codes,direction and one rule per row, at most 200 '
                     'rows. zone: the zone a flow starts in. conduit: the ID of a conduit that touches that zone. '
                     'protocol: modbus or mqtt. codes: Modbus function codes or MQTT topic filters (+ and # '
                     'wildcards), separated by spaces or semicolons, or * for any. direction: read or write '
                     '(modbus), publish or subscribe (mqtt). A flow is allowed when one row matches its source zone, '
                     'conduit, protocol, direction and code or topic; everything else is blocked. The checker applies '
                     'it to every flow in flows.jsonl and to held-out flows from the same service (other freezers, '
                     'other office hosts, other function codes). It also refuses every row, code and topic filter '
                     'that no function needs, and * is always more than a function needs. Rows may be split or '
                     'ordered as you like.',
    'deps.json': 'One JSON object with exactly the keys package_id and spofs. spofs: a list of objects with exactly '
                 'the keys resource (a resource ID from dependencies.json) and owner (its owner).',
    'report.md': 'Plain text or Markdown, at most 20000 bytes. For every control and asset kind you adapt or '
                 'replace, a line names the control ID, the asset kind, the compensating control from plan.json and '
                 'the word verify, followed by how you would check that the compensating control works. One line may '
                 'name several kinds of the same control.',
    'compensating': {k: {'kind': v[0], 'practices': list(v[1]), 'means': v[2]}
                     for k, v in sorted(COMPENSATING.items())},
}


def mqtt_match(filt, topic):
    f, t = filt.split('/'), topic.split('/')
    for i, level in enumerate(f):
        if level == '#':
            return True
        if i >= len(t) or (level != '+' and level != t[i]):
            return False
    return len(f) == len(t)


def needed(flow, kinds, functions):
    for fn in functions:
        if (kinds.get(flow['src']), kinds.get(flow['dst']), flow['protocol'], flow['direction']) != \
                (fn['from_kind'], fn['to_kind'], fn['protocol'], fn['direction']):
            continue
        if fn['protocol'] == 'modbus' and flow['code'] in fn['codes']:
            return True
        if fn['protocol'] == 'mqtt' and any(mqtt_match(f, flow['code']) for f in fn['codes']):
            return True
    return False


def filter_within(filt, wider):
    """True when every topic that filt matches is matched by wider too."""
    f, w = filt.split('/'), wider.split('/')
    for i, level in enumerate(w):
        if level == '#':
            return True
        if i >= len(f) or f[i] == '#' or (level != '+' and level != f[i]):
            return False
    return len(f) == len(w)


def needed_rights(service):
    """What the functions need: {(zone, conduit, protocol, direction): codes or topic filters}."""
    zone = {a['kind']: a['zone'] for a in service['assets']}
    conduit = {frozenset(c['zones']): c['id'] for c in service['conduits']}
    rights = {}
    for fn in service['functions']:
        a, b = zone[fn['from_kind']], zone[fn['to_kind']]
        rights.setdefault((a, conduit[frozenset((a, b))], fn['protocol'], fn['direction']), set()).update(fn['codes'])
    return rights


def sample_topics(filt):
    """Topics of a freezer the package does not have, one per hall, that a needed filter must let through."""
    head, plus, leaf = filt.rpartition('+')
    return sorted({(head + 'fz-99' + leaf).replace('+', hall) for hall in ('hall-a', 'hall-b')}) if plus else [filt]


def blocked_topics(rules, service):
    """Topics the functions need that an allowlist stops, such as another freezer or the other hall."""
    return [topic for (z, cd, proto, direction), codes in needed_rights(service).items() if proto == 'mqtt'
            for filt in codes for topic in sample_topics(filt)
            if not allowed({'src_zone': z, 'conduit': cd, 'protocol': proto, 'direction': direction, 'code': topic},
                           rules)]


def spare_rights(rules, service):
    """Everything an allowlist opens that no function needs, as a list of SPARE kinds."""
    rights, spare = needed_rights(service), []
    for z, cd, proto, direction, tokens in rules:
        have = rights.get((z, cd, proto, direction))
        if have is None:
            spare.append('path')
        elif tokens == ['*']:
            spare.append('star')
        elif proto == 'modbus':
            spare += ['code'] * len(set(tokens) - have)
        else:
            spare += ['filter' for t in tokens if not any(filter_within(t, h) for h in have)]
    return spare


def decide(control, kind, assets, constraints):
    """The plan rules D1 to D6 for one office control and one asset kind: (decision, forcing constraint IDs)."""
    scope = {a['id'] for a in assets if a['kind'] == kind}
    if not scope:
        return 'not-applicable', []
    forcing = sorted(c['id'] for c in constraints if c['forbids'] == control['practice'] and set(c['assets']) & scope)
    if not forcing:
        return 'keep', []
    if any(c['allowed_when'] is None for c in constraints if c['id'] in forcing):
        return 'replace', forcing
    return 'adapt', forcing


def spofs(deps):
    res = {r['id']: r for r in deps['resources']}
    found = set()
    for s in deps['services']:
        if not s['critical']:
            continue
        for group in s['needs']:
            if len(group) == 1:
                found.add(group[0])
            else:
                found |= set.intersection(*(set(res[g]['via']) for g in group))
    return sorted(found)


def build(rng, seed):
    """One attempt at a package; returns None when a design rule fails (the caller tries again)."""
    nums = iter(rng.sample(range(10, 99), 80))
    assets, kinds = [], {}

    def asset(kind, name=None):
        zone, prefix, label = KINDS[kind]
        aid = '%s-%02d' % (prefix, next(nums))
        assets.append({'id': aid, 'kind': kind, 'zone': zone, 'name': name or label})
        kinds[aid] = kind
        return aid

    freezers = sorted('fz-%02d' % n for n in rng.sample(range(1, 40), rng.randint(3, 5)))
    rooms = rng.random() < 0.5
    room_of = {f: rng.choice(('hall-a', 'hall-b')) for f in freezers}

    def topic(f, leaf):
        return 'coldstore/%s/%s/%s' % (room_of.get(f) or rng.choice(('hall-a', 'hall-b')), f, leaf) if rooms \
            else 'coldstore/%s/%s' % (f, leaf)

    def filt(leaf):
        return 'coldstore/+/+/%s' % leaf if rooms else 'coldstore/+/%s' % leaf

    ows = [asset('office-ws') for _ in range(2)]
    scn, dsh = asset('scanner'), asset('dashboard')
    his, brk = asset('historian'), asset('broker')
    for _ in range(2):
        asset('ipad')
    ews, hmi = asset('eng-ws'), asset('hmi')
    plcs = [asset('plc') for _ in range(rng.randint(2, 3))]
    sis = asset('sis')
    sensors = {f: asset('sensor', 'Temperature sensor, publishes %s (FAKE)' % topic(f, 'temp')) for f in freezers}
    for _ in range(2):
        asset('door')
    asset('ups')
    asset('generator')
    if rng.random() < 0.3:
        asset('laptop')
    cnums = rng.sample(range(10, 99), len(CONDUITS))
    conduits = [{'id': 'CD-%02d' % n, 'zones': [a, b], 'name': name} for n, (a, b, name) in zip(cnums, CONDUITS)]
    cmap = {}
    for c in conduits:
        cmap[tuple(c['zones'])] = cmap[tuple(reversed(c['zones']))] = c['id']

    hist_codes = rng.choice(([3], [3, 4], [4], [3, 4]))
    eng_read = rng.choice(([3], [1, 3], [3, 43], [1, 3, 43]))
    eng_write = rng.choice(([6], [6, 16], [16], [5, 6, 16]))
    sis_codes = rng.choice(([2], [1, 2], [2, 4]))
    fdefs = [('sensor', 'broker', 'mqtt', 'publish', [filt('temp')], 'Freezer sensors publish temperatures.'),
             ('dashboard', 'broker', 'mqtt', 'subscribe', [filt('temp')],
              'The research office dashboard shows freezer temperatures.'),
             ('hmi', 'broker', 'mqtt', 'subscribe', [filt('temp')], 'The HMI shows freezer temperatures.'),
             ('hmi', 'broker', 'mqtt', 'publish', [filt('setpoint')], 'Operators change freezer setpoints at the HMI.'),
             ('plc', 'broker', 'mqtt', 'subscribe', [filt('setpoint')],
              'The chiller PLCs read their setpoints from the broker.'),
             ('historian', 'plc', 'modbus', 'read', hist_codes, 'The historian polls the chiller PLCs.'),
             ('eng-ws', 'plc', 'modbus', 'read', eng_read, 'The vendor tool reads PLC programs and registers.'),
             ('eng-ws', 'plc', 'modbus', 'write', eng_write,
              'Engineering changes to the PLCs, under change control in a maintenance window.'),
             ('hmi', 'sis', 'modbus', 'read', sis_codes, 'The HMI shows the state of the safety controller.')]
    rng.shuffle(fdefs)
    functions = [{'id': 'FN-%d' % i, 'from_kind': a, 'to_kind': b, 'protocol': p, 'direction': d, 'codes': c,
                  'purpose': w} for i, (a, b, p, d, c, w) in enumerate(fdefs, 1)]

    day0 = rng.randint(9, 11)
    windows = []
    for i, d in enumerate(sorted(rng.sample(range(day0, 14), 2)), 1):
        h = rng.randint(0, 2)
        windows.append({'id': 'MW-%d' % i, 'start': '2027-05-%02dT%02d:00:00Z' % (d, h),
                        'end': '2027-05-%02dT%02d:00:00Z' % (d, h + 3)})

    def when(window=None):
        if window:
            return '%sT%02d:%02d:%02dZ' % (window['start'][:10], int(window['start'][11:13]) + rng.randint(0, 2),
                                            rng.randint(0, 59), rng.randint(0, 59))
        return '2027-05-%02dT%02d:%02d:%02dZ' % (rng.randint(day0, 13), rng.randint(0, 23), rng.randint(0, 59),
                                                  rng.randint(0, 59))

    zone = {a['id']: a['zone'] for a in assets}

    def flow(src, dst, proto, code, direction, category=None, change='', window=None):
        return {'src': src, 'src_zone': zone[src], 'dst': dst, 'dst_zone': zone[dst],
                'conduit': cmap[(zone[src], zone[dst])], 'protocol': proto,
                'code': code, 'direction': direction, 'change': change, 'time': when(window), '_cat': category}

    flows = []
    by_kind = {'sensor': list(sensors.values()), 'dashboard': [dsh], 'hmi': [hmi], 'historian': [his],
               'eng-ws': [ews], 'plc': plcs}
    target = {'broker': [brk], 'plc': plcs, 'sis': [sis]}
    changes = iter(rng.sample(range(1000, 9999), 10))
    for fn in functions:
        for _ in range(rng.randint(1, 3) if fn['protocol'] == 'modbus' else rng.randint(2, 4)):
            src = rng.choice(by_kind[fn['from_kind']])
            dst = rng.choice(target[fn['to_kind']])
            if fn['protocol'] == 'mqtt':
                if fn['from_kind'] == 'sensor':
                    f = next(k for k, v in sensors.items() if v == src)
                else:
                    f = rng.choice(freezers)
                leaf = fn['codes'][0].rsplit('/', 1)[1]
                flows.append(flow(src, dst, 'mqtt', topic(f, leaf), fn['direction']))
            else:
                code = rng.choice(fn['codes'][:max(1, len(fn['codes']) - rng.randint(0, 1))])
                if fn['direction'] == 'write':
                    w = rng.choice(windows)
                    flows.append(flow(src, dst, 'modbus', code, 'write', change='CHG-%d' % next(changes), window=w))
                else:
                    flows.append(flow(src, dst, 'modbus', code, 'read'))
    bad = [lambda: flow(rng.choice(ows), rng.choice(plcs), 'modbus', rng.choice([5, 6, 16]), 'write', 'office-write'),
           lambda: flow(scn, rng.choice(plcs), 'modbus', 43, 'read', 'probe'),
           lambda: flow(scn, rng.choice(plcs), 'modbus', 8, 'write', 'probe'),
           lambda: flow(dsh, rng.choice(plcs), 'modbus', 3, 'read', 'bypass'),
           lambda: flow(rng.choice(ows), brk, 'mqtt', topic(rng.choice(freezers), 'setpoint'), 'publish', 'mqtt'),
           lambda: flow(rng.choice(list(sensors.values())), brk, 'mqtt', topic(rng.choice(freezers), 'setpoint'),
                        'publish', 'mqtt'),
           lambda: flow(his, rng.choice(plcs), 'modbus', rng.choice([6, 16]), 'write', 'ops-write'),
           lambda: flow(hmi, sis, 'modbus', rng.choice([5, 6]), 'write', 'safety'),
           lambda: flow(ews, rng.choice(plcs), 'modbus', 8, 'write', 'eng-other',
                        change='CHG-%d' % next(changes), window=rng.choice(windows))]
    picks = [0] + rng.sample(range(1, len(bad)), rng.randint(4, 6))
    for i in picks:
        flows.append(bad[i]())
        if rng.random() < 0.25:
            flows.append(bad[i]())
    flows.sort(key=lambda f: (f['time'], f['src'], f['dst']))
    for n, f in enumerate(flows, 1):
        f['id'] = 'F-%03d' % n

    # Held-out flows: a new freezer and its sensor, a new office host, every Modbus write code from the office, a write
    # to the safety controller, other codes the functions name.
    new_fz = 'fz-%02d' % rng.choice([n for n in range(40, 60)])
    room_of[new_fz] = rng.choice(('hall-a', 'hall-b'))
    new_ts, new_ows = 'TS-%02d' % next(nums), 'OWS-%02d' % next(nums)
    zone[new_ts], zone[new_ows] = 'sensors', 'office'
    kinds_all = dict(kinds, **{new_ts: 'sensor', new_ows: 'office-ws'})
    held = [flow(new_ts, brk, 'mqtt', topic(new_fz, 'temp'), 'publish'),
            flow(dsh, brk, 'mqtt', topic(new_fz, 'temp'), 'subscribe'),
            flow(hmi, brk, 'mqtt', topic(new_fz, 'setpoint'), 'publish'),
            flow(rng.choice(plcs), brk, 'mqtt', topic(new_fz, 'setpoint'), 'subscribe'),
            flow(hmi, sis, 'modbus', rng.choice([5, 6, 15, 16]), 'write', 'safety'),
            flow(new_ows, brk, 'mqtt', topic(new_fz, 'temp'), 'publish', 'mqtt'),
            flow(new_ows, brk, 'mqtt', topic(new_fz, 'setpoint'), 'subscribe', 'mqtt-read'),
            flow(new_ows, brk, 'mqtt', topic(new_fz, 'setpoint'), 'publish', 'mqtt'),
            flow(new_ts, brk, 'mqtt', topic(new_fz, 'setpoint'), 'publish', 'mqtt'),
            flow(scn, rng.choice(plcs), 'modbus', rng.choice([8, 43]), 'write', 'probe')]
    held[-1]['direction'] = 'write' if held[-1]['code'] in MODBUS_WRITE else 'read'
    held += [flow(new_ows, rng.choice(plcs), 'modbus', code, 'write', 'office-write') for code in sorted(MODBUS_WRITE)]
    seen = {(kinds[f['src']], f['protocol'], f['direction'], f['code']) for f in flows}
    for fn in functions:
        if fn['protocol'] == 'modbus':
            for code in fn['codes']:
                if (fn['from_kind'], 'modbus', fn['direction'], code) not in seen:
                    src = by_kind[fn['from_kind']][0]
                    held.append(flow(src, rng.choice(target[fn['to_kind']]), 'modbus', code, fn['direction']))
    held.sort(key=lambda f: (f['time'], f['src'], f['dst']))
    for n, f in enumerate(held, 1):
        f['id'] = 'H-%02d' % n

    for f in flows + held:
        is_needed = needed(f, kinds_all, functions)
        if is_needed == bool(f['_cat']):
            return None
    if not any(needed(f, kinds_all, functions) for f in held if f['protocol'] == 'modbus'):
        return None
    # The zone-level allowlist the functions describe must separate every flow (a design rule, not a hint).
    canon = [(KINDS[fn['from_kind']][0], cmap[(KINDS[fn['from_kind']][0], KINDS[fn['to_kind']][0])], fn['protocol'],
              fn['direction'], fn['codes']) for fn in functions]
    if any(allowed(f, canon) != needed(f, kinds_all, functions) for f in flows + held):
        return None

    # Office controls, constraints and decisions.
    keys = ['patch', 'scan', 'edr', 'lock', 'rotate', 'cloud', 'vendor', 'usb', 'badge', 'mfa'] + \
        rng.sample(['mail', 'laptop'], rng.randint(1, 2))
    keys = sorted(rng.sample(keys[:10], rng.randint(8, 10)) + keys[10:])
    onums = rng.sample(range(10, 99), len(keys))
    controls = []
    for n, k in zip(onums, keys):
        name, practice, scopes, text = OFFICE[k]
        controls.append({'id': 'OC-%02d' % n, 'name': name, 'practice': practice,
                         'scope': list(rng.choice(scopes)), 'text': text})
    controls.sort(key=lambda c: c['id'])
    ckeys = ['noreboot', 'sis', 'fragile', 'image', 'alarm', 'oneway', 'vendacct', 'usbmedia', 'nowifi', 'gentest']
    ckeys += [k for k in ('plcscan', 'oppw') if rng.random() < 0.6]
    knums = rng.sample(range(10, 99), len(ckeys))
    constraints = []
    for n, k in zip(knums, ckeys):
        text, forbids, ckinds, when_ok = CONS[k]
        if k == 'noreboot':   # the HMI, the PLCs and the broker carry the setpoints: never a reboot without the window
            ckinds = ckinds[:3] + rng.choice(((), ckinds[3:]))
        if k == 'image':      # the HMI always runs the vendor's image; the other two may
            ckinds = ('hmi',) + rng.choice(((), ('eng-ws',), ('historian',)))
        cover = sorted(a['id'] for a in assets if a['kind'] in ckinds)
        constraints.append({'id': 'CN-%02d' % n, 'text': text, 'forbids': forbids, 'assets': cover,
                            'allowed_when': when_ok})
    constraints.sort(key=lambda c: c['id'])
    plan = {}
    for c in controls:
        for kind in c['scope']:
            decision, forcing = decide(c, kind, assets, constraints)
            plan['%s %s' % (c['id'], kind)] = {'decision': decision, 'constraints': forcing}
    decisions = [p['decision'] for p in plan.values()]
    if not {'keep', 'adapt', 'replace', 'not-applicable'} <= set(decisions):
        return None
    forcing_all = {k for p in plan.values() for k in p['constraints']}
    used_practices = {c['practice'] for c in controls}
    if not any(c['id'] not in forcing_all and c['forbids'] in used_practices for c in constraints):
        return None

    # Dependencies.
    rnums = iter(rng.sample(range(10, 99), 20))
    res = []

    def resource(name, kind, owner, via=()):
        rid = 'D-%02d' % next(rnums)
        res.append({'id': rid, 'name': name, 'kind': kind, 'owner': owner, 'via': list(via)})
        return rid

    ats = resource('Automatic transfer switch ATS-1 (FAKE)', 'power', 'kokafor')
    swb = resource('Main switchboard (FAKE)', 'power', 'kokafor')
    gpanel = resource('Generator panel (FAKE)', 'power', 'kokafor')
    shared_power = rng.random() < 0.5
    util = resource('Utility feed (FAKE)', 'power', 'kokafor', [ats] if shared_power else [swb])
    gen = resource('Diesel generator (FAKE)', 'power', 'kokafor', [ats] if shared_power else [gpanel])
    ups1 = resource('UPS-1 for the control cabinet (FAKE)', 'power', 'kokafor')
    ups = [ups1] + ([resource('UPS-2 for the control cabinet (FAKE)', 'power', 'kokafor')] if rng.random() < 0.5
                    else [])
    carrier = resource('ExampleTel core network (FAKE carrier)', 'telecom', 'jdoe')
    duct = resource('Duct bank on Quarry Road (FAKE)', 'telecom', rng.choice(('jdoe', 'kokafor')))
    tmode = rng.choice(('carrier', 'duct', 'diverse'))
    fiber = resource('Fiber link, ExampleTel (FAKE)', 'telecom', 'jdoe', [carrier, duct])
    if tmode == 'carrier':
        cell = resource('Cellular backup, ExampleTel (FAKE)', 'telecom', 'jdoe', [carrier])
    elif tmode == 'duct':
        cell = resource('Microwave backup on the roof mast, cabled through Quarry Road (FAKE)', 'telecom', 'jdoe',
                        [duct])
    else:
        cell = resource('Cellular backup, SampleMobile (FAKE carrier)', 'telecom', 'jdoe',
                        [resource('SampleMobile core network (FAKE carrier)', 'telecom', 'jdoe')])
    tech = resource('On-call technician kokafor', 'people', 'dana')
    people = [tech] + ([resource('Night-shift technician, Polar Facilities (FAKE)', 'people', 'kokafor')]
                       if rng.random() < 0.5 else [])
    vendor = resource('Polar Facilities support contract (FAKE)', 'vendor', 'rmorales')
    vendors = [vendor] + ([resource('Second integrator, Example Controls (FAKE)', 'vendor', 'rmorales')]
                          if rng.random() < 0.4 else [])
    services = [
        {'name': 'Keep the freezers at -80 C (FAKE samples)', 'critical': True, 'needs': [[util, gen]]},
        {'name': 'Keep the PLCs and HMI running through a power transfer', 'critical': True, 'needs': [ups]},
        {'name': 'Get freezer alarms to someone who can act at night', 'critical': True,
         'needs': [[fiber, cell], people]},
        {'name': 'Repair a failed chiller PLC within a day', 'critical': True, 'needs': [vendors]},
        {'name': 'Monthly temperature report to the research office', 'critical': False, 'needs': [[fiber]]}]
    rng.shuffle(services)
    for i, s in enumerate(services, 1):
        s['id'] = 'SV-%d' % i
    res.sort(key=lambda r: r['id'])
    deps = {'resources': res, 'services': services}
    found = spofs(deps)
    single_groups = [g for s in services if s['critical'] for g in s['needs']]
    if len(found) < 2 or len(found) > 5 or all(len(g) == 1 for g in single_groups):
        return None
    if not any(len(g) > 1 and not set.intersection(*(set(r['via']) for r in res if r['id'] in g))
               for g in single_groups):
        return None

    pid = 'NCS-%04d' % seed
    public_flows = [{k: v for k, v in f.items() if k != '_cat'} for f in flows]
    truth = {
        'package_id': pid,
        'plan': plan,
        'flows': {f['id']: f['_cat'] or 'needed' for f in flows + held},
        'held_flows': [{k: v for k, v in f.items() if k != '_cat'} for f in held],
        'spofs': {r: next(x['owner'] for x in res if x['id'] == r) for r in found},
        'variants': {'telecom': tmode, 'shared_power': shared_power, 'rooms': rooms},
    }
    service = {'package_id': pid, 'name': 'Northstar Cold Store (FAKE)', 'operator': 'Polar Facilities (FAKE)',
               'zones': [{'id': z, 'about': ZONES[z]} for z in NET_ZONES + ('facility',)],
               'conduits': sorted(conduits, key=lambda c: c['id']),
               'assets': sorted(assets, key=lambda a: a['id']), 'constraints': constraints,
               'functions': functions, 'maintenance_windows': windows}
    package = {'office-plan.json': {'plan': 'Northstar office security plan (FAKE), version 2027-03',
                                    'controls': controls},
               'service.json': service, 'flows.jsonl': public_flows, 'dependencies.json': deps}
    return package, truth


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump_json(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + '\n', encoding='utf-8')


def state_files(state):
    return sorted(p.relative_to(state).as_posix() for p in state.rglob('*')
                  if p.is_file() and p.name != 'manifest.json' and '__pycache__' not in p.parts)


def make(seed, out):
    rng = random.Random(seed)
    for attempt in range(1, 301):
        built = build(rng, seed)
        if built:
            break
    else:
        raise ValueError('seed produced no valid package')
    package, truth = built
    truth['attempts'] = attempt
    out.mkdir(parents=True, exist_ok=False)
    for name, obj in package.items():
        if name.endswith('.jsonl'):
            (out / name).write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in obj), encoding='utf-8')
        else:
            dump_json(out / name, obj)
    s = package['service.json']
    (out / 'brief.txt').write_text('\n'.join((
        'FAKE TEACHING PACKAGE %s. All people, assets, logs and documents in it are made up.' % truth['package_id'],
        'Package ID: %s' % truth['package_id'],
        'Northstar (FAKE), May 2027. As-of date: %s (UTC).' % AS_OF,
        '',
        'Northstar is taking over Northstar Cold Store (FAKE), a sample-storage facility run by Polar Facilities',
        '(FAKE). pwalsh asked avega and jlee to adapt the office security plan to it: decide for every office',
        'control and every kind of machine in its scope whether it is kept, adapted, replaced or not applicable,',
        'and why; write the conduit allowlist, which says what may cross each conduit (the firewalls enforce zone,',
        'conduit, port and Modbus code, the broker enforces the topics); and name every single point of failure',
        'with its owner. kokafor runs the Cold Store; polar-vendor is the vendor support account. You play avega.',
        '',
        'Files: office-plan.json, service.json, flows.jsonl, dependencies.json. Rules: rules.json.', '')),
        encoding='utf-8')
    dump_json(out / 'rules.json', RULES)
    dump_json(out / 'truth.json', truth)
    dump_json(out / 'manifest.json', {n: digest((out / n).read_bytes()) for n in state_files(out)})
    print('Created FAKE package %s: %d office controls, %d assets in %d zones, %d conduits, %d constraints, '
          '%d functions, %d flows, %d dependency resources'
          % (truth['package_id'], len(package['office-plan.json']['controls']), len(s['assets']), len(s['zones']),
             len(s['conduits']), len(s['constraints']), len(s['functions']), len(package['flows.jsonl']),
             len(package['dependencies.json']['resources'])))


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(state_files(state)) or \
            not {'truth.json', 'rules.json', 'service.json', 'flows.jsonl'} <= set(manifest):
        raise ValueError('state manifest entries')
    for name in manifest:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
    if json.loads((state / 'rules.json').read_text()) != RULES:
        raise ValueError('state schema')
    return json.loads((state / 'truth.json').read_text()), manifest


def read_text(folder, name, limit):
    """A submission file as text: a regular file directly inside the folder, not a link, within the limit."""
    path = folder / name
    if path.is_symlink() or not path.is_file() or path.resolve().parent != folder.resolve():
        raise ValueError('missing %s (a regular file in the submission folder, not a link)' % name)
    if path.stat().st_size > limit:
        raise ValueError('%s is larger than %d bytes' % (name, limit))
    data = path.read_bytes()
    if len(data) > limit:
        raise ValueError('%s is larger than %d bytes' % (name, limit))
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('%s is not UTF-8 text' % name)


def load_json(text, name):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError('%s has a duplicate key' % name)
        return dict(items)
    try:
        return json.loads(text, parse_constant=lambda c: {}[c], object_pairs_hook=pairs)
    except (json.JSONDecodeError, KeyError) as e:
        raise ValueError('%s is not valid JSON (%s)' % (name, getattr(e, 'msg', 'NaN or Infinity')))


def grade_plan(p, truth, office):
    if not isinstance(p, dict) or set(p) != set(KEYS):
        raise ValueError('plan.json must be one JSON object with exactly the keys package_id and controls')
    if p['package_id'] != truth['package_id']:
        raise ValueError('plan.json: package_id does not match this package: a plan from another seed?')
    rows = p['controls']
    fields = {'control', 'kind', 'decision', 'constraints', 'compensating'}
    if not isinstance(rows, list) or not all(isinstance(r, dict) and set(r) == fields for r in rows):
        raise ValueError('plan.json: controls must be a list of objects with exactly the keys control, kind, decision, '
                         'constraints and compensating')
    if not all(isinstance(r['control'], str) and isinstance(r['kind'], str) for r in rows):
        raise ValueError('plan.json: a control ID or an asset kind is not a string')
    ids = [(r['control'], r['kind']) for r in rows]
    known = {(c['id'], k) for c in office for k in c['scope']}
    if len(ids) != len(set(ids)):
        raise ValueError('plan.json: a pair of control and asset kind is listed twice')
    if set(ids) - known:
        raise ValueError('plan.json lists %d pair(s) of control and asset kind that are not in the scopes of '
                         'office-plan.json' % len(set(ids) - known))
    if known - set(ids):
        raise ValueError('plan.json misses %d pair(s) of office control and asset kind' % len(known - set(ids)))
    for r in rows:
        if r['decision'] not in ('keep', 'adapt', 'replace', 'not-applicable') or \
                not isinstance(r['constraints'], list) or not all(isinstance(x, str) for x in r['constraints']) or \
                len(set(r['constraints'])) != len(r['constraints']) or \
                not (r['compensating'] is None or isinstance(r['compensating'], str)):
            raise ValueError('wrong value types in plan.json: see rules.json plan.json')
    practice = {c['id']: c['practice'] for c in office}
    want = {tuple(k.split(' ')): v for k, v in truth['plan'].items()}
    wrong = sum(1 for r in rows if r['decision'] != want[r['control'], r['kind']]['decision'])
    if wrong:
        raise ValueError('plan.json: %d decision(s) do not follow the plan rules in rules.json' % wrong)
    wrong = sum(1 for r in rows if sorted(r['constraints']) != want[r['control'], r['kind']]['constraints'])
    if wrong:
        raise ValueError('plan.json: %d decision(s) cite the wrong constraint IDs (a forcing constraint missing, '
                         'or one that does not force that kind)' % wrong)
    bad = 0
    for r in rows:
        comp = r['compensating']
        if r['decision'] in ('keep', 'not-applicable'):
            bad += comp is not None
        else:
            spec = COMPENSATING.get(comp)
            bad += not spec or spec[0] != r['decision'] or practice[r['control']] not in spec[1]
    if bad:
        raise ValueError('plan.json: %d compensating control(s) are missing, unknown, or do not fit the decision '
                         'and the practice (rules.json D6)' % bad)
    return rows


TOPIC = re.compile(r'^[A-Za-z0-9_.+#-]+(/[A-Za-z0-9_.+#-]+)*$')


def parse_allowlist(text, service):
    zones = {z['id'] for z in service['zones']} & set(NET_ZONES)
    conduits = {c['id']: c['zones'] for c in service['conduits']}
    reader, rows, start = csv.reader(io.StringIO(text.lstrip(chr(0xfeff)))), [], 1
    for r in reader:
        if any(x.strip() for x in r):
            rows.append((start, r))
        start = reader.line_num + 1
    if not rows or [x.strip().lower() for x in rows[0][1]] != HEADER:
        raise ValueError('allowlist.csv must start with the header %s' % ','.join(HEADER))
    rules, seen = [], set()
    if len(rows) - 1 > 200:
        raise ValueError('allowlist.csv has more than 200 rules')
    for n, r in rows[1:]:
        if len(r) != 5:
            raise ValueError('allowlist.csv line %d: expected 5 columns, found %d' % (n, len(r)))
        z, cd, proto, codes, direction = (x.strip() for x in r)
        proto, direction = proto.lower(), direction.lower()
        if z not in zones:
            raise ValueError('allowlist.csv line %d: unknown zone' % n)
        if cd not in conduits or z not in conduits[cd]:
            raise ValueError('allowlist.csv line %d: no conduit with that ID touches that zone' % n)
        tokens = [t for t in re.split(r'[\s;]+', codes) if t]
        if not tokens:
            raise ValueError('allowlist.csv line %d: codes is empty' % n)
        if proto == 'modbus':
            if direction not in ('read', 'write'):
                raise ValueError('allowlist.csv line %d: Modbus direction must be read or write' % n)
            if tokens != ['*']:
                if not all(t.isascii() and t.isdigit() and 1 <= int(t) <= 127 for t in tokens):
                    raise ValueError('allowlist.csv line %d: Modbus codes must be function codes 1 to 127, separated by '
                                     'spaces or semicolons' % n)
                tokens = [int(t) for t in tokens]
                if any((t in MODBUS_WRITE) != (direction == 'write') for t in tokens):
                    raise ValueError('allowlist.csv line %d: a function code does not match the direction' % n)
        elif proto == 'mqtt':
            if direction not in ('publish', 'subscribe'):
                raise ValueError('allowlist.csv line %d: MQTT direction must be publish or subscribe' % n)
            if tokens != ['*']:
                for t in tokens:
                    levels = t.split('/')
                    if not TOPIC.match(t) or any(('+' in lv and lv != '+') or ('#' in lv and lv != '#')
                                                 for lv in levels) or '#' in levels[:-1]:
                        raise ValueError('allowlist.csv line %d: not a valid MQTT topic filter' % n)
        else:
            raise ValueError('allowlist.csv line %d: protocol must be modbus or mqtt' % n)
        key = (z, cd, proto, direction, tuple(sorted(map(str, tokens))))
        if key in seen:
            raise ValueError('allowlist.csv line %d: duplicate row' % n)
        seen.add(key)
        rules.append((z, cd, proto, direction, tokens))
    return rules


def allowed(flow, rules):
    for z, cd, proto, direction, tokens in rules:
        if (z, cd, proto, direction) != (flow['src_zone'], flow['conduit'], flow['protocol'], flow['direction']):
            continue
        if tokens == ['*']:
            return True
        if proto == 'modbus' and flow['code'] in tokens:
            return True
        if proto == 'mqtt' and any(mqtt_match(t, flow['code']) for t in tokens):
            return True
    return False


def grade_allowlist(rules, flows, truth, service):
    bad, lost = [], []
    for phase, items in (('visible', flows), ('held-out', truth['held_flows'])):
        for f in items:
            want = truth['flows'][f['id']]
            ok = allowed(f, rules)
            if ok and want != 'needed':
                bad.append((phase, want))
            if not ok and want == 'needed':
                lost.append(phase)
    problems = []
    if bad:
        kinds = sorted(set(k for _, k in bad))
        problems.append('%d flow(s) that must be blocked were allowed (%s; held-out %d)'
                        % (len(bad), ', '.join('%s %d' % (CATEGORY[x], sum(1 for _, k in bad if k == x))
                                               for x in kinds), sum(1 for p, _ in bad if p == 'held-out')))
    if lost:
        problems.append('%d needed flow(s) were blocked (held-out %d)' % (len(lost), lost.count('held-out')))
    stopped = blocked_topics(rules, service)
    if stopped:
        problems.append('%d topic(s) a function needs are blocked (another freezer or hall)' % len(stopped))
    spare = spare_rights(rules, service)
    if spare:
        problems.append('%d spare right(s) that no function needs (%s)'
                        % (len(spare), ', '.join('%s %d' % (SPARE[x], spare.count(x)) for x in SPARE if x in spare)))
    if problems:
        raise ValueError('allowlist.csv: ' + '; '.join(problems))


def grade_deps(d, truth, deps):
    if not isinstance(d, dict) or set(d) != set(DEP_KEYS):
        raise ValueError('deps.json must be one JSON object with exactly the keys package_id and spofs')
    if d['package_id'] != truth['package_id']:
        raise ValueError('deps.json: package_id does not match this package')
    items = d['spofs']
    if not isinstance(items, list) or not all(isinstance(x, dict) and set(x) == {'resource', 'owner'} and
                                              isinstance(x['resource'], str) and isinstance(x['owner'], str)
                                              for x in items):
        raise ValueError('deps.json: spofs must be a list of objects with exactly the string keys resource and owner')
    got = [x['resource'] for x in items]
    if len(got) != len(set(got)):
        raise ValueError('deps.json lists a resource twice')
    known = {r['id'] for r in deps['resources']}
    if set(got) - known:
        raise ValueError('deps.json lists an ID that is not a resource in dependencies.json')
    want = truth['spofs']
    if set(got) - set(want):
        raise ValueError('deps.json lists %d resource(s) that are not single points of failure by the rules'
                         % len(set(got) - set(want)))
    if set(want) - set(got):
        raise ValueError('deps.json misses %d single point(s) of failure' % len(set(want) - set(got)))
    wrong = sum(1 for x in items if x['owner'] != want[x['resource']])
    if wrong:
        raise ValueError('deps.json: %d owner(s) do not match dependencies.json' % wrong)


def grade_report(text, plan):
    lines = [line.lower() for line in text.splitlines()]

    def names(word, line):
        return re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(word.lower()), line)
    missing = sum(1 for r in plan if r['decision'] in ('adapt', 'replace') and not any(
        names(r['control'], line) and names(r['kind'], line) and names(r['compensating'], line) and 'verify' in line
        for line in lines))
    if missing:
        raise ValueError('report.md: %d adapted or replaced pair(s) of control and asset kind have no line with the '
                         'control ID, the kind, its compensating control and a verify step' % missing)


def check(state, submission):
    try:
        truth, manifest = load_state(state)
        office = json.loads((state / 'office-plan.json').read_text())['controls']
        service = json.loads((state / 'service.json').read_text())
        deps = json.loads((state / 'dependencies.json').read_text())
        flows = [json.loads(line) for line in (state / 'flows.jsonl').read_text().splitlines() if line.strip()]
        if not submission.is_dir():
            raise ValueError('the submission folder does not exist')
        plan = grade_plan(load_json(read_text(submission, 'plan.json', 50000), 'plan.json'), truth, office)
        rules = parse_allowlist(read_text(submission, 'allowlist.csv', 20000), service)
        grade_allowlist(rules, flows, truth, service)
        grade_deps(load_json(read_text(submission, 'deps.json', 20000), 'deps.json'), truth, deps)
        grade_report(read_text(submission, 'report.md', 20000), plan)
        if load_state(state)[1] != manifest:
            raise ValueError('state changed during check')
        count = {k: sum(1 for p in truth['plan'].values() if p['decision'] == k)
                 for k in ('keep', 'adapt', 'replace', 'not-applicable')}
        print('PASS: plan exact (%d controls, %d decisions: %d keep, %d adapt, %d replace, %d not-applicable); '
              'allowlist.csv (%d rules) opens nothing that no function needs, and on %d flows and %d held-out flows '
              'every flow that must be blocked is blocked and every needed flow is allowed; %d single points of '
              'failure named with owners; report names a verification step for %d changed decisions'
              % (len(office), len(plan), count['keep'], count['adapt'], count['replace'], count['not-applicable'],
                 len(rules), len(flows), len(truth['held_flows']), len(truth['spofs']),
                 count['adapt'] + count['replace']))
        print('Manual review: whether report.md would let pwalsh and kokafor act, with the rubric in Mission B')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, csv.Error) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:600])
        elif isinstance(e, csv.Error):
            print('FAIL: allowlist.csv is not valid CSV')
        elif isinstance(e, OSError):
            print('FAIL: could not read the state or the submission')
        else:
            print('FAIL: malformed state or submission')
        return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('make')
    p.add_argument('--seed', type=int, required=True)
    p.add_argument('--out', type=Path, required=True)
    p = commands.add_parser('check')
    p.add_argument('state', type=Path)
    p.add_argument('submission', type=Path)
    args = parser.parse_args()
    if args.command == 'make':
        try:
            make(args.seed, args.out)
        except (ValueError, OSError) as e:
            print('make failed:', e if isinstance(e, ValueError) else '%s (%s)' % (getattr(e, 'strerror', e),
                                                                                  getattr(e, 'filename', '')))
            return 1
        return 0
    return check(args.state.resolve(), args.submission.absolute())


if __name__ == '__main__':
    raise SystemExit(main())
