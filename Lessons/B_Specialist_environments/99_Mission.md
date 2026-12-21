# Mission B: Adapt an office security plan to a fictional industrial service

Elective B: Specialist environments

## Briefing

It is May 14, 2027 (UTC). Northstar is taking over Northstar Cold Store (FAKE), a small sample-storage facility run by Polar Facilities (FAKE): chiller PLCs and an operator HMI in a control zone, a safety controller that trips the chillers to a safe state, an engineering workstation with the vendor's tools, a historian (the server that records the PLCs' readings over time) and an MQTT broker in an operations zone, one temperature sensor per freezer, a UPS, a diesel generator, a fiber link and a backup link. The freezers hold research samples, so an outage is a research loss, not an inconvenience. Pat Walsh (`pwalsh`) wants Northstar's office security plan applied to the Cold Store by the end of the month and asked Ana Vega (`avega`) and Jordan Lee (`jlee`) to do it properly: Kofi Okafor (`kokafor`), who runs the Cold Store, has already said that a weekly reboot of the HMI would cost him a freezer hall. You play Ana. These people, assets, logs and documents are teaching data, not real systems or records.

Each exercise seed generates one FAKE package.

- `office-plan.json` is the office plan as it stands: weekly patch and reboot, active vulnerability scanning, EDR on every host, a 15-minute screen lock, 90-day password rotation, nightly cloud backup, vendor support through a shared account, a USB ban, a badge policy and a few others, each with the practice it relies on and the kinds of asset it covers.
- `service.json` describes the Cold Store: zones, the conduits between them, every asset with its kind and zone, the constraints Polar Facilities works under (each with an ID, the practice it forbids, the assets it covers and, for some, the condition under which the practice is still allowed), the functions the network traffic serves, and the maintenance windows.
- `flows.jsonl` is a week of Modbus and MQTT flows captured at the conduits.
- `dependencies.json` lists what the Cold Store's services need: power, telecom, a vendor, people.

Some of it is there to mislead (not every seed has every one of these): controls that transfer unchanged, a constraint that sounds relevant but covers no asset the control touches, engineering writes with a change ticket that are exactly what the service needs, an engineering write with a change ticket that is not, a backup link that is not independent of the main one.

You hand in four files. `plan.json` gives every office control a decision (keep, adapt, replace or not-applicable), the IDs of the constraints that force it, and the compensating control. `allowlist.csv` is the conduit allowlist the firewalls will enforce, one rule per row: zone, conduit, protocol, function codes or MQTT topics, direction. `deps.json` names every single point of failure with its owner. `report.md` says how you would check each adapted or replaced control. The checker grades `plan.json` and `deps.json` exactly, and it does not trust your allowlist: it applies `allowlist.csv` itself to every flow in the log and to held-out flows, ones kept back from the package so you have never seen them (another freezer, another office host, function codes the service needs but the week's log never showed), and fails it if one flow that must be blocked gets through or one flow the service needs is stopped. It runs none of your code; there is nothing of yours to run. Whether your report would let Pat and Kofi act is yours to judge, with the rubric in Check your work.

## Before you start

Complete Lessons B.1 to B.5. Zones, conduits, Modbus function codes, passive monitoring and legacy constraints come from [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1); MQTT topics and what a sensor should be allowed to publish from [IoT and embedded devices](B-02_iot.md) (Lesson B.2); how sector rules change patching and evidence from [Mobile, macOS and sector contexts](B-03_mobile-and-macos.md) (Lesson B.3); dependency maps, carrier diversity and the shared duct that defeats them from [Physical security and telecom dependencies](B-04_physical-security.md) (Lesson B.4); vendor and supply-chain checks from [Hardware attacks and tamper evidence](B-05_hardware-attacks.md) (Lesson B.5). From earlier modules you need compensating controls from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), default deny from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1), zones from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5), why active scans are risky on fragile devices from [Vulnerability scanning](../18_Vulnerability_management/18-02_vulnerability-scanning.md) (Lesson 18.2), maintenance windows from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6), single points of failure from [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4), and the Unitronics case and secure-by-default thinking from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9).

You need Python 3; the Mission script uses the standard library only and installs nothing. Its outputs were confirmed on Ubuntu 24.04.5 under WSL2 on November 14, 2026 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3, and the optional graph with Graphviz, whose `dot -V` prints 2.43.0 (Ubuntu package 2.42.2-9ubuntu0.1); other systems were not tested. The optional graph at the end of Check your work uses graphviz; [Physical security and telecom dependencies](B-04_physical-security.md) (Lesson B.4) shows how to install it. The core Mission does not need it.

Work in your Linux home folder. Save this script as `~/missionB/missionB.py`, or extract the lab kit `Lab_Toolkit/ModuleB/missionB-lab-kit.zip` into `~/missionB`: it holds the same `missionB.py`, the reference program `reference/solve.py` that Check your work uses, the `seed115` and `reference-seed115` folders for the route without a VM, and a `README.txt`. If `unzip` is not installed, `python3 -m zipfile -e missionB-lab-kit.zip ~/missionB`, run from the folder that holds the zip, extracts it with Python alone. `make` writes the package (`brief.txt`, `rules.json`, `office-plan.json`, `service.json`, `flows.jsonl` and `dependencies.json`) plus `truth.json` and a manifest of SHA-256 digests. `check` verifies the manifest, then grades the four files in your submission folder. The expected answers and the held-out flows live in `truth.json`, which the checker never prints; reading it yourself would defeat the exercise.

```python
#!/usr/bin/env python3
"""Adapt an office security plan to a fictional industrial service. FAKE teaching data only; standard library
only; no network. The checker never runs code from the submission: it reads four files as data.
make --seed N --out state writes a seeded FAKE package for Northstar Cold Store (FAKE): Northstar's office
security plan, the Cold Store's zones, conduits, assets, constraints and the functions its traffic serves, a flow
log captured at the conduits, and a dependency list for power, telecom, vendors and people. Also truth.json (the
answer key) and a manifest of sha256 digests.
check state submission grades submission/plan.json and submission/deps.json exactly, applies
submission/allowlist.csv itself to every flow in the log and to held-out flows the package does not show, and
checks that submission/report.md names a verification step for every adapted or replaced control. Expected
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
         'safety': 'Safety zone: the safety controller (SIS) that trips the chillers to a safe state',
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
# Constraints: (text, practice it forbids, asset kinds it may cover, allowed_when or None)
CONS = {
    'noreboot': ('No reboot while product is stored (FAKE samples at -80 C)', 'reboot',
                 ('hmi', 'historian', 'plc', 'broker'),
                 'in the monthly maintenance window, after the samples are moved to the backup freezers'),
    'sis': ('The safety controller is never scanned or probed', 'active-scan', ('sis',), None),
    'plcscan': ('Chiller PLCs: active scans only with the vendor present', 'active-scan', ('plc',),
                'in a maintenance window with polar-vendor present'),
    'image': ('Vendor-certified image: no third-party software', 'agent-install', ('hmi', 'eng-ws', 'historian'),
              None),
    'alarm': ('The HMI stays unlocked so alarms are seen at once', 'screen-lock', ('hmi',), None),
    'oppw': ('The shared operator login changes only with vendor sign-off', 'password-rotation', ('hmi',),
             'in a maintenance window with vendor sign-off'),
    'oneway': ('The historian has no path to the internet', 'cloud-upload', ('historian',), None),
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
            'ops-write': 'ops-zone writes', 'safety': 'writes to the safety controller',
            'eng-other': 'unneeded engineering codes'}
KEYS = ('package_id', 'controls')
DEP_KEYS = ('package_id', 'spofs')
HEADER = ['zone', 'conduit', 'protocol', 'codes', 'direction']
RULES = {
    'package': 'FAKE teaching package for Northstar (FAKE), May 2027. Northstar Cold Store (FAKE) is run by Polar '
               'Facilities (FAKE). Every person, asset, log line and document in it is made up. As-of date '
               '2027-05-14 (UTC).',
    'plan rules': [
        'D1. A control is in scope for an asset when the asset kind (service.json assets) is in the control scope '
        '(office-plan.json).',
        'D2. not-applicable: no asset is in scope. constraints [] and compensating null.',
        'D3. A constraint forces a control when it forbids the practice of the control and at least one asset it '
        'covers is in scope of the control. A constraint can force several controls; a control can be forced by '
        'several constraints.',
        'D4. keep: in scope and no constraint forces it. constraints [] and compensating null.',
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
        'engineering write that a function describes is needed whenever it appears.'],
    'dependency rules': [
        'S1. Only services with critical true can have single points of failure.',
        'S2. A needs group lists resources of which any one is enough. A group with one resource: that resource is '
        'a single point of failure.',
        'S3. A group with two or more resources: every resource that appears in the via list of every member of '
        'the group is a single point of failure (one level of via only).',
        'S4. Each single point of failure counts once, with the owner given for it in dependencies.json.'],
    'plan.json': 'One JSON object with exactly the keys package_id and controls. controls: one object per office '
                 'control, each with exactly the keys control (its ID), decision (keep, adapt, replace or '
                 'not-applicable), constraints (a list of constraint IDs, empty when nothing forces the control) and '
                 'compensating (a name from compensating, or null for keep and not-applicable).',
    'allowlist.csv': 'CSV with the header zone,conduit,protocol,codes,direction and one rule per row, at most 200 '
                     'rows. zone: the zone a flow starts in. conduit: the ID of a conduit that touches that zone. '
                     'protocol: modbus or mqtt. codes: Modbus function codes or MQTT topic filters (+ and # '
                     'wildcards), separated by spaces or semicolons, or * for any. direction: read or write '
                     '(modbus), publish or subscribe (mqtt). A flow is allowed when one row matches its source zone, '
                     'conduit, protocol, direction and code or topic; everything else is blocked. The checker applies '
                     'it to every flow in flows.jsonl and to held-out flows from the same service (other freezers, '
                     'other office hosts, other function codes the functions name).',
    'deps.json': 'One JSON object with exactly the keys package_id and spofs. spofs: a list of objects with exactly '
                 'the keys resource (a resource ID from dependencies.json) and owner (its owner).',
    'report.md': 'Plain text or Markdown, at most 20000 bytes. For every control you adapt or replace, one line '
                 'names the control ID, the compensating control from plan.json and the word verify, followed by '
                 'how you would check that the compensating control works.',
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


def decide(control, assets, constraints):
    """The plan rules D1 to D6 for one office control: (decision, forcing constraint IDs)."""
    scope = [a['id'] for a in assets if a['kind'] in control['scope']]
    if not scope:
        return 'not-applicable', []
    forcing = sorted(c['id'] for c in constraints
                     if c['forbids'] == control['practice'] and set(c['assets']) & set(scope))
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
    sensors = {f: asset('sensor', 'Temperature sensor for freezer %s (FAKE)' % f) for f in freezers}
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
               'eng-ws': [ews]}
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

    # Held-out flows: a new freezer and its sensor, a new office host, other codes the functions name.
    new_fz = 'fz-%02d' % rng.choice([n for n in range(40, 60)])
    room_of[new_fz] = rng.choice(('hall-a', 'hall-b'))
    new_ts, new_ows = 'TS-%02d' % next(nums), 'OWS-%02d' % next(nums)
    zone[new_ts], zone[new_ows] = 'sensors', 'office'
    kinds_all = dict(kinds, **{new_ts: 'sensor', new_ows: 'office-ws'})
    held = [flow(new_ts, brk, 'mqtt', topic(new_fz, 'temp'), 'publish'),
            flow(dsh, brk, 'mqtt', topic(new_fz, 'temp'), 'subscribe'),
            flow(hmi, brk, 'mqtt', topic(new_fz, 'setpoint'), 'publish'),
            flow(new_ows, rng.choice(plcs), 'modbus', rng.choice([15, 16, 6]), 'write', 'office-write'),
            flow(new_ows, brk, 'mqtt', topic(new_fz, 'setpoint'), 'publish', 'mqtt'),
            flow(new_ts, brk, 'mqtt', topic(new_fz, 'setpoint'), 'publish', 'mqtt'),
            flow(scn, rng.choice(plcs), 'modbus', rng.choice([8, 43]), 'write', 'probe')]
    held[-1]['direction'] = 'write' if held[-1]['code'] in MODBUS_WRITE else 'read'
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
    ckeys = ['noreboot', 'sis', 'image', 'alarm', 'oneway', 'vendacct', 'usbmedia', 'nowifi', 'gentest']
    ckeys += [k for k in ('plcscan', 'oppw') if rng.random() < 0.6]
    knums = rng.sample(range(10, 99), len(ckeys))
    constraints = []
    for n, k in zip(knums, ckeys):
        text, forbids, ckinds, when_ok = CONS[k]
        pool = sorted(a['id'] for a in assets if a['kind'] in ckinds)
        cover = sorted(rng.sample(pool, rng.randint(1, len(pool)))) if k == 'noreboot' else pool
        if k == 'image':
            cover = sorted(a['id'] for a in assets if a['kind'] in rng.choice((('hmi', 'eng-ws'), ('hmi',),
                                                                                  ('eng-ws', 'historian'))))
        constraints.append({'id': 'CN-%02d' % n, 'text': text, 'forbids': forbids, 'assets': cover,
                            'allowed_when': when_ok})
    constraints.sort(key=lambda c: c['id'])
    plan = {}
    for c in controls:
        decision, forcing = decide(c, assets, constraints)
        plan[c['id']] = {'decision': decision, 'constraints': forcing}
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
        'control whether it is kept, adapted, replaced or not applicable, and why; write the conduit allowlist the',
        'firewalls will enforce; and name every single point of failure with its owner. kokafor runs the Cold',
        'Store; polar-vendor is the vendor support account. You play avega.',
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
    fields = {'control', 'decision', 'constraints', 'compensating'}
    if not isinstance(rows, list) or not all(isinstance(r, dict) and set(r) == fields for r in rows):
        raise ValueError('plan.json: controls must be a list of objects with exactly the keys control, decision, '
                         'constraints and compensating')
    ids = [r['control'] for r in rows]
    known = {c['id'] for c in office}
    if not all(isinstance(i, str) for i in ids) or len(ids) != len(set(ids)):
        raise ValueError('plan.json: a control is listed twice or a control ID is not a string')
    if set(ids) - known:
        raise ValueError('plan.json lists %d control ID(s) that are not in office-plan.json' % len(set(ids) - known))
    if known - set(ids):
        raise ValueError('plan.json misses %d office control(s)' % len(known - set(ids)))
    for r in rows:
        if r['decision'] not in ('keep', 'adapt', 'replace', 'not-applicable') or \
                not isinstance(r['constraints'], list) or not all(isinstance(x, str) for x in r['constraints']) or \
                len(set(r['constraints'])) != len(r['constraints']) or \
                not (r['compensating'] is None or isinstance(r['compensating'], str)):
            raise ValueError('wrong value types in plan.json: see rules.json plan.json')
    practice = {c['id']: c['practice'] for c in office}
    want = truth['plan']
    wrong = sum(1 for r in rows if r['decision'] != want[r['control']]['decision'])
    if wrong:
        raise ValueError('plan.json: %d decision(s) do not follow the plan rules in rules.json' % wrong)
    wrong = sum(1 for r in rows if sorted(r['constraints']) != want[r['control']]['constraints'])
    if wrong:
        raise ValueError('plan.json: %d control(s) cite the wrong constraint IDs (a forcing constraint missing, '
                         'or one that does not force the control)' % wrong)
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
    return {r['control']: r for r in rows}


TOPIC = re.compile(r'^[A-Za-z0-9_.+#-]+(/[A-Za-z0-9_.+#-]+)*$')


def parse_allowlist(text, service):
    zones = {z['id'] for z in service['zones']} & set(NET_ZONES)
    conduits = {c['id']: c['zones'] for c in service['conduits']}
    rows = list(csv.reader(io.StringIO(text.lstrip(chr(0xfeff)))))
    rows = [r for r in rows if any(x.strip() for x in r)]
    if not rows or [x.strip().lower() for x in rows[0]] != HEADER:
        raise ValueError('allowlist.csv must start with the header %s' % ','.join(HEADER))
    rules, seen = [], set()
    if len(rows) - 1 > 200:
        raise ValueError('allowlist.csv has more than 200 rules')
    for n, r in enumerate(rows[1:], 2):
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
                if not all(t.isdigit() and 1 <= int(t) <= 127 for t in tokens):
                    raise ValueError('allowlist.csv line %d: Modbus codes must be function codes 1 to 127 or *' % n)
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


def grade_allowlist(rules, flows, truth):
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
    missing = 0
    for cid, r in sorted(plan.items()):
        if r['decision'] not in ('adapt', 'replace'):
            continue
        pat = re.compile(r'(?<![\w-])%s(?![\w-])' % re.escape(cid.lower()))
        if not any(pat.search(line) and r['compensating'].lower() in line and 'verify' in line for line in lines):
            missing += 1
    if missing:
        raise ValueError('report.md: %d adapted or replaced control(s) have no line with the control ID, its '
                         'compensating control and a verify step' % missing)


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
        grade_allowlist(rules, flows, truth)
        grade_deps(load_json(read_text(submission, 'deps.json', 20000), 'deps.json'), truth, deps)
        grade_report(read_text(submission, 'report.md', 20000), plan)
        if load_state(state)[1] != manifest:
            raise ValueError('state changed during check')
        count = {k: sum(1 for p in truth['plan'].values() if p['decision'] == k)
                 for k in ('keep', 'adapt', 'replace', 'not-applicable')}
        print('PASS: plan exact (%d controls: %d keep, %d adapt, %d replace, %d not-applicable); allowlist.csv '
              '(%d rules) applied to %d flows and %d held-out flows: every flow that must be blocked is blocked, '
              'every needed flow is allowed; %d single points of failure named with owners; report names a '
              'verification step for %d controls'
              % (len(office), count['keep'], count['adapt'], count['replace'], count['not-applicable'], len(rules),
                 len(flows), len(truth['held_flows']), len(truth['spofs']), count['adapt'] + count['replace']))
        print('Manual review: whether report.md would let pwalsh and kokafor act, with the rubric in Mission B')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, csv.Error) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:300])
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
```

What `check` does with your files.

It reads `plan.json`, `allowlist.csv`, `deps.json` and `report.md` as data and executes nothing. Each must be a regular file directly inside the submission folder: a symbolic link to a file is refused (the submission folder itself may be a link), so a submission cannot point the checker at the answer key or at a file elsewhere on your system. It refuses a file over its size limit (50,000 bytes for `plan.json`, 20,000 for the others) before reading it, and a file that is not UTF-8. JSON with NaN, Infinity or a duplicate key is rejected.

The CSV must start with the header line from `rules.json`, every row needs five columns, every zone and conduit must exist and the conduit must touch the zone, a Modbus function code must match the direction, an MQTT filter must be valid, and a duplicate row is an error. Then the checker applies the allowlist the way a firewall would: a flow passes only if one row matches its source zone, conduit, protocol, direction and code or topic.

A failure message names the rule you broke and counts what went wrong by kind, never the IDs it expected.

## Your tasks

1. Make a package: `cd ~/missionB && python3 missionB.py make --seed 115 --out state`. Read `state/rules.json` first: the plan rules (D1 to D6), the flow rules, the dependency rules (S1 to S4), the catalog of compensating controls and the format of every file you hand in are there. Then read `state/brief.txt`. The tasks below name the rules by those labels, D1 to D6 and S1 to S4, and restate each one in plain words. `make` refuses to write into a folder that exists (`make failed: File exists (state)`): to start again, rename the old folder first, for example `mv state state-old`.
2. Decide every office control. For each one, list the Cold Store assets in its scope (D1), then every constraint that forbids its practice and covers at least one of those assets (D3). No asset in scope: not-applicable. In scope and nothing forces it: keep. Forced, and every forcing constraint has an `allowed_when`: adapt. Forced by at least one constraint with no exception: replace. Pick the compensating control from the catalog that fits the decision and the practice. Write the result to `submission/plan.json` in the format `rules.json` gives; make the folder first with `mkdir -p ~/missionB/submission`. A constraint that covers the wrong assets forces nothing, however close its wording sounds.
3. Write the allowlist from the functions in `service.json`, not from the log. Each function names a source asset kind, a destination asset kind, a protocol, a direction and the codes or topic filters it needs. Find the zone of each asset kind and the conduit between the two zones, and write one row per zone, conduit, protocol and direction. Use topic filters, not single topics: in a filter, `+` stands for exactly one topic level and `#`, only at the end, for every remaining level, so `coldstore/+/temp` matches `coldstore/fz-11/temp` and a freezer added next year. Use every code the function lists, even codes the week's log never shows. Leave out everything no function needs: that is default deny. Save the rows as `submission/allowlist.csv`.
4. Check the allowlist against the log before the checker does. For each flow in `flows.jsonl`, decide whether a function describes it, and whether your rows allow it. A change ticket does not make a flow needed; a function does. Look hardest at the conduit nobody owns.
5. Find the single points of failure in `dependencies.json` with S1 to S4: a needs group with one resource, or a group whose members all run through the same resource. Each resource in `dependencies.json` has a `via` list: the resources it runs through, one level deep (a fiber link runs through its carrier's core network and a duct). Skip services that are not critical. Write `submission/deps.json` with each one and its owner.
6. Write `submission/report.md`. For every control you adapt or replace, one line with the control ID, the compensating control and the word Verify, followed by a check you could actually run: a log to read, a capture to compare, a restore to test. Add what the allowlist cannot do and what you would remove rather than filter.
7. Run `python3 missionB.py check state submission`. When it passes, make fresh packages from other seeds, such as 74 and 1, and work them again from the rules. Give each seed its own folders, for example `python3 missionB.py make --seed 74 --out state-74`, your files in `submission-74`, and `python3 missionB.py check state-74 submission-74`. If your method needed to know the answer, it will fail on a new seed.
8. Score `report.md` with the self-assessment rubric in Check your work, and revise it once.

## What to hand in

- `submission/plan.json`, `submission/allowlist.csv`, `submission/deps.json` and `submission/report.md` for seed 115 and for at least one other seed.
- The PASS line from `check` for each.
- Your rubric scores, with one sentence per criterion saying why.
- One short paragraph for Pat and Kofi: what the plan does not fix (the allowlist works per zone, not per host; maintenance windows are enforced by people and tickets, not by the firewall; the legacy conduit should be removed, not just filtered; every single point of failure still needs money or a contract to fix), and what you would walk on site before signing off.

**Portfolio record.** When this Mission is finished, copy your hand-in files to a folder named `module-B` in your portfolio repository (a public repository of your own work, described in [Building a portfolio](../28_Professional_practice_and_portfolio/28-03_portfolio.md) (Lesson 28.3)). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Before anything is published, check that every file is your own work on FAKE or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead. The module is not finished until this folder exists.

## Check your work

The worked example below uses seed 115, chosen from a scan of real output for seeds 1 to 500: its scanning control is forced by two constraints, one with an exception and one without; all four decisions appear; two constraints sound relevant but cover no asset the control touches; its log has six of the seven kinds of flow that must be blocked, including an engineering write with a change ticket; four held-out flows use function codes the week's log never shows; and its dependencies have single points of failure of both kinds (a lone resource and a shared carrier) next to a power pair that really is redundant. Seed 74 is the second seed in the shortcut table. The reference program is `reference/solve.py` in the lab kit; it reads only the package, never `truth.json`. Try your own answer first.

1. Make the package and check the reference answer.

    **Linux**

    ```bash
    # Make the Mission folder ~/missionB with a reference folder in it, and move into ~/missionB
    mkdir -p ~/missionB/reference && cd ~/missionB
    # copy missionB.py and reference/solve.py from the lab kit first
    python3 missionB.py make --seed 115 --out state
    # Write the reference answer for the package into reference
    python3 reference/solve.py state reference
    # Grade the reference answer against the package
    python3 missionB.py check state reference
    ```

    ```text
    Created FAKE package NCS-0115: 11 office controls, 21 assets in 7 zones, 6 conduits, 11 constraints, 8 functions, 26 flows, 12 dependency resources
    wrote plan.json (4 keep, 1 adapt, 5 replace, 1 not-applicable), allowlist.csv (8 rules), deps.json (4 single points of failure) and report.md for NCS-0115
    PASS: plan exact (11 controls: 4 keep, 1 adapt, 5 replace, 1 not-applicable); allowlist.csv (8 rules) applied to 26 flows and 11 held-out flows: every flow that must be blocked is blocked, every needed flow is allowed; 4 single points of failure named with owners; report names a verification step for 6 controls
    Manual review: whether report.md would let pwalsh and kokafor act, with the rubric in Mission B
    ```

    The PASS line counts what the checker did. Eleven office controls were graded exactly. The 8 allowlist rules were applied to 26 flows from the log and 11 held-out flows, and none landed on the wrong side. "A verification step for 6 controls" is the 1 adapted control plus the 5 replaced ones. The last line is a reminder that the checker grades facts and decisions, not whether Kofi could act on the report.

    If it differs: `can't open file` means `missionB.py` or `reference/solve.py` is not in `~/missionB` yet (extract the lab kit there). If the first line is `make failed: File exists (state)`, you already made seed 115 in task 1; that package is the same, so the other three lines still apply.

2. Read the package the way a reviewer would. The block prints, in order: the office controls (ID, name, practice, scope), the constraints (`never` means no `allowed_when`, `if-allowed` means one), the networked assets with their kinds, the conduits, the functions, and every flow in the log (the last column is the change ticket, if any). A spec such as `%-17s` pads a value to 17 characters so the columns line up.

    **Linux**

    ```bash
    # Work in the package folder ~/missionB/state
    cd ~/missionB/state
    # Run the Python below: print the office controls, constraints, assets, conduits and functions, then every flow in the log
    python3 - <<'PY'
    # The office plan, the Cold Store's constraints, conduits and functions, then every flow in the log.
    import json
    for c in json.load(open('office-plan.json'))['controls']:
        print('%s %-41s %-17s %s' % (c['id'], c['name'], c['practice'], ','.join(c['scope'])))
    s = json.load(open('service.json'))
    for k in s['constraints']:
        print('%s forbids %-17s %-11s %s' % (k['id'], k['forbids'], 'if-allowed' if k['allowed_when'] else 'never',
                                              ','.join(k['assets'])))
    print(' '.join('%s=%s' % (a['id'], a['kind']) for a in s['assets'] if a['zone'] not in ('facility',)))
    for cd in s['conduits']:
        print('%s %s-%s %s' % (cd['id'], cd['zones'][0], cd['zones'][1], cd['name']))
    for f in s['functions']:
        print('%s %-9s -> %-6s %-6s %-9s %s' % (f['id'], f['from_kind'], f['to_kind'], f['protocol'], f['direction'],
                                                ' '.join(str(x) for x in f['codes'])))
    for line in open('flows.jsonl'):
        f = json.loads(line)
        print('%s %-6s %-7s %s %-6s %-6s %-24s %-9s %s' % (f['id'], f['src'], f['src_zone'], f['conduit'], f['dst'],
                                                            f['protocol'], f['code'], f['direction'], f['change']))
    PY
    ```

    ```text
    OC-12 15-minute screen lock                     screen-lock       eng-ws,hmi,ipad
    OC-13 Active vulnerability scanning             active-scan       eng-ws,hmi,historian,broker,plc,sis
    OC-32 90-day password rotation                  password-rotation eng-ws,ipad
    OC-34 Weekly patch and reboot                   reboot            eng-ws,hmi,historian
    OC-37 Vendor support through a shared account   shared-account    hmi
    OC-45 MFA for remote access                     mfa               eng-ws
    OC-52 Nightly cloud backup                      cloud-upload      historian,eng-ws
    OC-70 EDR on every host                         agent-install     eng-ws,hmi,historian
    OC-74 Full-disk encryption on laptops           disk-encryption   laptop
    OC-91 USB storage ban                           usb-block         hmi
    OC-98 Badge policy                              badge             door
    CN-17 forbids agent-install     never       EWS-98,HIS-96,HMI-53
    CN-40 forbids reboot            if-allowed  HIS-96,HMI-53,PLC-71
    CN-47 forbids radio             never       TS-15,TS-28,TS-29,TS-86
    CN-51 forbids screen-lock       never       HMI-53
    CN-52 forbids usb-block         if-allowed  EWS-98
    CN-61 forbids cloud-upload      never       HIS-96
    CN-65 forbids shared-account    never       HMI-53,PLC-17,PLC-71
    CN-76 forbids active-scan       never       SIS-92
    CN-80 forbids password-rotation if-allowed  HMI-53
    CN-84 forbids generator-test    never       GEN-41
    CN-96 forbids active-scan       if-allowed  PLC-17,PLC-71
    BRK-52=broker DSH-78=dashboard EWS-98=eng-ws HIS-96=historian HMI-53=hmi IPD-47=ipad IPD-80=ipad OWS-35=office-ws OWS-46=office-ws PLC-17=plc PLC-71=plc SCN-24=scanner SIS-92=sis TS-15=sensor TS-28=sensor TS-29=sensor TS-86=sensor
    CD-33 sensors-ops sensor network uplink
    CD-53 ops-control ops-control firewall
    CD-75 eng-control engineering firewall
    CD-77 control-safety safety zone gateway
    CD-80 office-ops office-ops firewall
    CD-97 office-control legacy flat link from the office switch (FAKE; nobody removed it)
    FN-1 hmi       -> broker mqtt   publish   coldstore/+/setpoint
    FN-2 sensor    -> broker mqtt   publish   coldstore/+/temp
    FN-3 dashboard -> broker mqtt   subscribe coldstore/+/temp
    FN-4 eng-ws    -> plc    modbus write     5 6 16
    FN-5 eng-ws    -> plc    modbus read      1 3 43
    FN-6 historian -> plc    modbus read      4
    FN-7 hmi       -> sis    modbus read      2 4
    FN-8 hmi       -> broker mqtt   subscribe coldstore/+/temp
    F-001 EWS-98 eng     CD-75 PLC-17 modbus 8                        write     CHG-9047
    F-002 DSH-78 office  CD-80 BRK-52 mqtt   coldstore/fz-11/temp     subscribe 
    F-003 SCN-24 office  CD-97 PLC-71 modbus 43                       read      
    F-004 EWS-98 eng     CD-75 PLC-17 modbus 3                        read      
    F-005 OWS-35 office  CD-97 PLC-17 modbus 6                        write     
    F-006 HIS-96 ops     CD-53 PLC-17 modbus 6                        write     
    F-007 EWS-98 eng     CD-75 PLC-71 modbus 6                        write     CHG-4905
    F-008 TS-28  sensors CD-33 BRK-52 mqtt   coldstore/fz-19/temp     publish   
    F-009 HMI-53 control CD-53 BRK-52 mqtt   coldstore/fz-24/setpoint publish   
    F-010 HMI-53 control CD-77 SIS-92 modbus 4                        read      
    F-011 EWS-98 eng     CD-75 PLC-71 modbus 3                        read      
    F-012 HMI-53 control CD-53 BRK-52 mqtt   coldstore/fz-24/temp     subscribe 
    F-013 DSH-78 office  CD-80 BRK-52 mqtt   coldstore/fz-11/temp     subscribe 
    F-014 TS-86  sensors CD-33 BRK-52 mqtt   coldstore/fz-27/setpoint publish   
    F-015 SCN-24 office  CD-97 PLC-71 modbus 8                        write     
    F-016 HMI-53 control CD-53 BRK-52 mqtt   coldstore/fz-19/temp     subscribe 
    F-017 HIS-96 ops     CD-53 PLC-71 modbus 4                        read      
    F-018 DSH-78 office  CD-97 PLC-71 modbus 3                        read      
    F-019 EWS-98 eng     CD-75 PLC-71 modbus 3                        read      
    F-020 TS-29  sensors CD-33 BRK-52 mqtt   coldstore/fz-24/temp     publish   
    F-021 OWS-46 office  CD-97 PLC-71 modbus 5                        write     
    F-022 HMI-53 control CD-53 BRK-52 mqtt   coldstore/fz-27/setpoint publish   
    F-023 HMI-53 control CD-77 SIS-92 modbus 2                        read      
    F-024 HMI-53 control CD-53 BRK-52 mqtt   coldstore/fz-27/temp     subscribe 
    F-025 HMI-53 control CD-53 BRK-52 mqtt   coldstore/fz-24/temp     subscribe 
    F-026 HIS-96 ops     CD-53 PLC-17 modbus 4                        read      
    ```

    Start with the plan. OC-13, active scanning, covers six asset kinds, the safety controller (`sis`) among them. Two constraints forbid active scans: CN-76 covers SIS-92 and has no exception, CN-96 covers both PLCs and allows a scan in a maintenance window with the vendor present. Both force OC-13, and because one of them never allows it, the decision is replace, with both IDs. OC-34, weekly patch and reboot, covers the HMI and the historian; CN-40 forbids reboots on both but allows one in the monthly window after the samples are moved, so OC-34 is adapted, not dropped. Now the decoys. CN-52 forbids the USB ban on EWS-98, but OC-91's scope here is the HMI only, so it forces nothing and OC-91 is kept. CN-80 forbids password rotation on HMI-53, but OC-32 covers the engineering workstation and the iPads, so OC-32 is kept too. CN-47 and CN-84 forbid practices no office control uses. OC-74 covers laptops, and this Cold Store has none.

    Then the flows. The functions say what the service needs: eight of them, from sensors publishing temperatures to the HMI reading the safety controller with function codes 2 and 4.

    Eight of the 26 flows match no function.

    - F-005 and F-021 are office workstations writing to a PLC (function codes 6 and 5), over CD-97, the legacy flat link from the office switch that nobody removed.
    - F-003 and F-015 are the office scanner probing a PLC. F-003 uses function code 43 (Encapsulated Interface Transport); with MEI type 14, Read Device Identification, it asks the device for its vendor name, product code and version, which is how a scanner fingerprints a PLC. The vendor tool in FN-5 uses the same code legitimately; what makes F-003 wrong is who sends it.
    - F-015 uses function code 8 (Diagnostics), whose Restart Communications Option makes the device restart its communications port and run its power-up tests.
    - F-018 is the research dashboard reading a PLC directly instead of through the historian.
    - F-006 is the historian writing to a PLC; it only ever needs to read.
    - F-014 is a freezer sensor publishing a setpoint, which only the HMI should do.
    - F-001 is the one that looks safest: the engineering workstation, inside a maintenance window, with change ticket CHG-9047. But it is function code 8, and FN-4 lists 5, 6 and 16.
    - F-007, a function code 6 write from the same workstation with its own ticket, is exactly what FN-4 describes and must pass. A ticket is not a reason to allow a flow; a function is.

3. Look at the reference answer.

    **Linux**

    ```bash
    # Work in the reference answer folder ~/missionB/reference
    cd ~/missionB/reference
    # Print each control's decision, constraints and compensating control from plan.json, then the single points of failure from deps.json
    python3 -c "
    import json
    for c in json.load(open('plan.json'))['controls']:
        print(c['control'], c['decision'], ','.join(c['constraints']) or '-', c['compensating'] or '-')
    print(json.dumps(json.load(open('deps.json'))['spofs']))"
    # Print the reference allowlist
    cat allowlist.csv
    # Print report.md from the "## Single" heading through the "## Limits" heading (-n with p: only those lines)
    sed -n '/^## Single/,/^## Limits/p' report.md
    # Print the report's line for control OC-13
    grep -E '^- OC-13 ' report.md
    ```

    ```text
    OC-12 replace CN-51 control-room-access
    OC-13 replace CN-76,CN-96 passive-monitoring
    OC-32 keep - -
    OC-34 adapt CN-40 maintenance-window
    OC-37 replace CN-65 named-vendor-accounts
    OC-45 keep - -
    OC-52 replace CN-61 local-offline-backup
    OC-70 replace CN-17 application-allowlisting
    OC-74 not-applicable - -
    OC-91 keep - -
    OC-98 keep - -
    [{"owner": "dana", "resource": "D-21"}, {"owner": "kokafor", "resource": "D-47"}, {"owner": "rmorales", "resource": "D-49"}, {"owner": "jdoe", "resource": "D-71"}]
    zone,conduit,protocol,codes,direction
    control,CD-53,mqtt,coldstore/+/setpoint,publish
    control,CD-53,mqtt,coldstore/+/temp,subscribe
    control,CD-77,modbus,2 4,read
    eng,CD-75,modbus,1 3 43,read
    eng,CD-75,modbus,5 6 16,write
    office,CD-80,mqtt,coldstore/+/temp,subscribe
    ops,CD-53,modbus,4,read
    sensors,CD-33,mqtt,coldstore/+/temp,publish
    ## Single points of failure

    - D-21 On-call technician kokafor (owner dana): needed by SV-1 (its only option).
    - D-47 UPS-1 for the control cabinet (FAKE) (owner kokafor): needed by SV-4 (its only option).
    - D-49 Polar Facilities support contract (FAKE) (owner rmorales): needed by SV-2 (its only option).
    - D-71 ExampleTel core network (FAKE carrier) (owner jdoe): needed by SV-1 (every alternative, D-24 and D-81, runs through it).

    ## Limits
    - OC-13 Active vulnerability scanning: replace, forced by CN-76 "The safety controller is never scanned or probed", no exception; CN-96 "Chiller PLCs: active scans only with the vendor present" allowed in a maintenance window with polar-vendor present. Compensating control: passive-monitoring. Verify: replay a capture from the conduit into the monitor and see it list the Modbus function codes by source; confirm nothing sends probes to the device.
    ```

    The `sed -n` line prints the report from the line that starts with `## Single` through the line that starts with `## Limits`; the last line comes from `grep`, which finds the OC-13 verify line wherever it sits in the report.

    The allowlist has one row per zone, conduit, protocol and direction that a function needs, and nothing else: no row for CD-97, no Modbus row from the office zone at all, and one row into the safety zone, the HMI's read with codes 2 and 4. The engineering rows carry every code FN-4 and FN-5 list (1, 3 and 43; 5, 6 and 16) although the log shows only 3, 6 and 8 from that workstation. That is why the reference passes the held-out flows: they include function codes 1, 43, 5 and 16 from the same workstation, and a new freezer's sensor publishing on a topic the log never shows, which `coldstore/+/temp` covers and a list of exact topics would not.

    The dependency answer has both kinds of single point of failure. D-21, the on-call technician, is the only resource in one of SV-1's needs groups; so are UPS-1 for SV-4 and the support contract for SV-2. D-71 is the other kind: SV-1 can get alarms out over the fiber D-24 or the cellular backup D-81, but both run through the same carrier's core network, so the backup is not independent. The utility feed and the generator, by contrast, run through different panels in this seed, so the power pair really is redundant, and the monthly report's lone fiber link is not a single point of failure because that service is not critical.

    Now a weakness the checker cannot see. The verification step for OC-13 says to replay a capture into the monitor and confirm nothing probes the device. That is a real check, but on this seed the scanner already probed PLC-71 twice in one week (F-003 and F-015). The report should also say who turns the office scanner's Cold Store targets off, and when. A script can confirm that every adapted control has a line with a verify step; it cannot tell whether the step would have caught what the log already shows. That is what the rubric below is for.

4. Try the shortcuts a rushed review takes. Each one is the reference answer with one file replaced or changed, checked against seed 115 (`state`) and seed 74 (`state-74`). The table comes from the course's authoring run; the block after the explanation lets you rerun two of the shortcuts.

    ```text
    copy-office   state    FAIL: plan.json: 7 decision(s) do not follow the plan rules in rules.json
    copy-office   state-74 FAIL: plan.json: 7 decision(s) do not follow the plan rules in rules.json
    no-ids        state    FAIL: plan.json: 6 control(s) cite the wrong constraint IDs (a forcing constraint missing, or one that does not force the control)
    no-ids        state-74 FAIL: plan.json: 6 control(s) cite the wrong constraint IDs (a forcing constraint missing, or one that does not force the control)
    allow-all     state    FAIL: allowlist.csv: 12 flow(s) that must be blocked were allowed (office reads around the historian 1, unneeded engineering codes 1, unneeded MQTT publishes 3, office-zone Modbus writes 3, ops-zone writes 1, scanner probes 3; held-out 4)
    allow-all     state-74 FAIL: allowlist.csv: 11 flow(s) that must be blocked were allowed (unneeded engineering codes 1, unneeded MQTT publishes 4, office-zone Modbus writes 2, ops-zone writes 1, scanner probes 2, writes to the safety controller 1; held-out 4)
    deny-all      state    FAIL: allowlist.csv: 25 needed flow(s) were blocked (held-out 7)
    deny-all      state-74 FAIL: allowlist.csv: 23 needed flow(s) were blocked (held-out 6)
    office-writes state    FAIL: allowlist.csv: 3 flow(s) that must be blocked were allowed (office-zone Modbus writes 3; held-out 1)
    office-writes state-74 FAIL: allowlist.csv: 2 flow(s) that must be blocked were allowed (office-zone Modbus writes 2; held-out 1)
    log-only      state    FAIL: allowlist.csv: 7 needed flow(s) were blocked (held-out 7)
    log-only      state-74 FAIL: allowlist.csv: 6 needed flow(s) were blocked (held-out 6)
    every-single  state    FAIL: deps.json lists 1 resource(s) that are not single points of failure by the rules
    every-single  state-74 FAIL: deps.json lists 1 resource(s) that are not single points of failure by the rules
    ```

    - `copy-office` keeps every office control as it is: 7 decisions are wrong on both seeds, which is the point of the Mission.
    - `no-ids` has every decision right but cites no constraint: the decisions may be right by luck, and a plan that cannot say which constraint forced a change cannot be reviewed when the constraint changes.
    - `allow-all` lets every zone use every conduit with every code, and the checker counts what that would have let through on both seeds: office writes, scanner probes, a sensor publishing setpoints, and on seed 74 a write to the safety controller.
    - `deny-all` is a header and nothing else; the Cold Store stops working.
    - `office-writes` is the reference plus one row that lets the office zone write over the legacy link "for the vendor's remote sessions": every office write in the log and the held-out office write goes through.
    - `log-only` is the reference with each row narrowed to the codes and topics the week's log actually showed. It is exact on all 26 flows and fails only on the held-out flows, which is why the checker has them: a week of traffic is not a specification.
    - `every-single` names every resource that stands alone in a needs group, critical or not, and so names the monthly report's fiber link while missing the shared carrier.

    Every shortcut fails on both seeds.

    Rerun two of the shortcuts yourself, and the reference on seed 74. Purpose: see the checker catch a rushed allowlist on a seed you did not study. Do: run the block below from `~/missionB` after step 1. It makes seed 74 in `state-74` if that folder is missing, writes the reference answer for it to `reference-74`, then builds `deny-all` (the header only) and `office-writes` (the reference plus one row that lets the office zone write function codes 5, 6, 15 and 16 over the legacy link) under `shortcuts/`. The block reads the legacy link's ID from each seed's `service.json`, because every seed numbers its conduits differently. It is safe to run twice: it copies the reference files again before it changes them.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the Mission folder ~/missionB
    cd ~/missionB
    # Stop with a message unless missionB.py and step 1's reference answer exist
    test -f missionB.py && test -f reference/plan.json || { echo "run step 1 of Check your work first"; exit 1; }
    # Make seed 74's package in state-74 unless that folder already exists
    [ -d state-74 ] || python3 missionB.py make --seed 74 --out state-74
    # Make the folder for seed 74's reference answer
    mkdir -p reference-74
    # Write the reference answer for seed 74
    python3 reference/solve.py state-74 reference-74
    # Grade it (|| true: a FAIL does not stop the block)
    python3 missionB.py check state-74 reference-74 || true
    # For each package and its reference answer:
    for pair in state:reference state-74:reference-74; do
        # Split the pair at the colon: package folder in st, reference folder in ref
        st=${pair%%:*}; ref=${pair#*:}
        # For each of the two shortcuts:
        for s in deny-all office-writes; do
            # Make a folder for this shortcut on this seed
            mkdir -p "shortcuts/$st/$s"
            # Start the shortcut from a copy of the reference hand-in files
            cp "$ref/plan.json" "$ref/allowlist.csv" "$ref/deps.json" "$ref/report.md" "shortcuts/$st/$s/"
        done
        # deny-all: replace the allowlist with its header line only
        echo "zone,conduit,protocol,codes,direction" > "shortcuts/$st/deny-all/allowlist.csv"
        # Find the ID of the conduit whose name starts with "legacy" in the package's service.json
        legacy=$(python3 -c "import json, sys; print(next(c['id'] for c in json.load(open(sys.argv[1]))['conduits'] if c['name'].startswith('legacy')))" "$st/service.json")
        # office-writes: add a row that lets the office zone write function codes 5, 6, 15 and 16 over the legacy conduit
        echo "office,$legacy,modbus,5 6 15 16,write" >> "shortcuts/$st/office-writes/allowlist.csv"
        # For each shortcut:
        for s in deny-all office-writes; do
            # Print the shortcut and seed names in fixed-width columns, with no newline
            printf '%-14s%-9s' "$s" "$st"
            # Grade the shortcut (|| true: a FAIL does not stop the block)
            python3 missionB.py check "$st" "shortcuts/$st/$s" || true
        done
    done
    )
    ```

    ```text
    Created FAKE package NCS-0074: 11 office controls, 22 assets in 7 zones, 6 conduits, 10 constraints, 8 functions, 24 flows, 13 dependency resources
    wrote plan.json (4 keep, 2 adapt, 4 replace, 1 not-applicable), allowlist.csv (8 rules), deps.json (3 single points of failure) and report.md for NCS-0074
    PASS: plan exact (11 controls: 4 keep, 2 adapt, 4 replace, 1 not-applicable); allowlist.csv (8 rules) applied to 24 flows and 10 held-out flows: every flow that must be blocked is blocked, every needed flow is allowed; 3 single points of failure named with owners; report names a verification step for 6 controls
    Manual review: whether report.md would let pwalsh and kokafor act, with the rubric in Mission B
    deny-all      state    FAIL: allowlist.csv: 25 needed flow(s) were blocked (held-out 7)
    office-writes state    FAIL: allowlist.csv: 3 flow(s) that must be blocked were allowed (office-zone Modbus writes 3; held-out 1)
    deny-all      state-74 FAIL: allowlist.csv: 23 needed flow(s) were blocked (held-out 6)
    office-writes state-74 FAIL: allowlist.csv: 2 flow(s) that must be blocked were allowed (office-zone Modbus writes 2; held-out 1)
    ```

    Expected: the reference program's summary for seed 74, its PASS and Manual review lines, then four FAIL lines, one per shortcut and seed. Compare each FAIL line with the `deny-all` or `office-writes` line for the same seed in the table above. `|| true` keeps the block going after a FAIL, because `check` ends with exit status 1 when it fails a submission. If it differs: `run step 1 of Check your work first` means `state` or `reference` is missing; a FAIL line for seed 74's reference means `state-74` was made from another seed or edited, so rename it (`mv state-74 state-74-old`) and run the block again.

5. See what happens to a submission that is broken or tries to read the answer key. Each case below is the reference answer with one change, checked against seed 115; the last line is a changed answer key. These lines come from the course's authoring run; there is no block to run here.

    ```text
    link-to-answers  FAIL: missing plan.json (a regular file in the submission folder, not a link)
    huge-report      FAIL: report.md is larger than 20000 bytes
    bad-csv          FAIL: allowlist.csv line 2: expected 5 columns, found 2
    duplicate-row    FAIL: allowlist.csv line 10: duplicate row
    nan-json         FAIL: deps.json is not valid JSON (NaN or Infinity)
    missing-deps     FAIL: missing deps.json (a regular file in the submission folder, not a link)
    FAIL: state integrity mismatch
    ```

    `link-to-answers` replaces `plan.json` with a symbolic link to `../state/truth.json`; the checker refuses links before it opens anything. `huge-report` is 300,000 bytes, refused by size before it is read. `bad-csv` has an unclosed quote; Python's CSV reader takes everything after the quote, to the end of the file, as one field, so the checker sees two columns and says so. `duplicate-row` repeats the last rule. `nan-json` puts NaN where a string belongs. The changed answer key no longer matches the manifest, so the checker refuses to grade. That protects the expected answers from accidental edits; it does not prove who made the package.

During authoring, on November 8, 2026, fifty-two edge cases were checked in five runs in a row of 4 seconds or less each, on seed 115 and seed 74; a rerun on November 14, 2026 gave the expected result for all 52 in about 3 seconds.

These all fail:

- Missing `plan.json`, `allowlist.csv`, `deps.json` or `report.md`.
- A missing submission folder.
- Each file as a symbolic link (to the answer key, to `/etc/passwd`, to a file in the same folder).
- Invalid JSON, NaN, a duplicate key, a list instead of an object, an extra key, another seed's package ID, an unknown control, a control listed twice, a control left out, a decision outside the four, a wrong decision, a missing forcing constraint, an extra constraint that forces nothing, a compensating control on a kept control, one of the wrong kind, one for another practice.
- A CSV with no header, a wrong header, four columns, an unknown zone, a conduit that does not touch the zone, protocol `http`, Modbus code 300, a write code with direction read, an MQTT filter with `#` in the middle, a duplicate row, 201 rules, a NUL byte in a rule, Latin-1 bytes.
- A `deps.json` with an unknown resource, a resource listed twice, a wrong owner, a missing single point of failure, a resource that is not one.
- A report with no verify lines, and one with every ID but no compensating control names.
- A 300,000-byte report.
- A changed answer key, an extra file in the state.

These pass: the reference answer on both seeds, the allowlist with CRLF line endings and a byte-order mark, codes separated by semicolons, and a plan in which every compensating control that has a second catalog entry fitting D6 is swapped for it (on seed 115, OC-12, OC-13 and OC-52 have only one).

The reference also passed every one of seeds 1 to 500, solving from a copy of each package without `truth.json`; the generator needed at most 9 attempts per seed (mean 1.64).

**Self-assessment rubric (the part a script cannot grade).** Score `report.md` 0, 1 or 2 on each line, then ask someone who has not seen the package to read it and tell you what they would change first.

- **Each decision is traceable.** 2: every adapted or replaced control names the constraint, the assets it covers and its exception, so Kofi can check it against `service.json`. 1: IDs are there, the reason is missing for some. 0: a list of decisions.
- **The verification steps would catch a failure.** 2: each step names something you can read, replay or restore, and at least one is tied to what the log already shows (a probe, an office write). 1: steps are generic ("monitor the network"). 0: "verified by policy".
- **What the allowlist cannot do is said.** 2: the report says the allowlist works per zone, that windows are enforced by tickets and people, and that the legacy conduit should be removed rather than filtered. 1: one of these. 0: it claims the conduits are now secure.
- **Single points of failure have a next step.** 2: each one names its owner and what would remove it (a second carrier, a second trained technician, a second UPS, a second integrator), with the shared carrier explained. 1: owners only. 0: a list of IDs.
- **Plain, specific wording.** 2: short sentences with IDs, names and rules. 1: some vague lines. 0: it reads like a sales sheet.

A total of 8 to 10 is a plan Pat could take to Kofi. Below 6, rewrite the decisions and verification steps before anything else. At 6 or 7, revise the line with the lowest score first.

**Optional: draw the dependencies.** graphviz renders `dependencies.json` as a graph: services as ellipses, resources as boxes, "needs" as solid arrows, "runs through" as dashed ones, single points of failure in red. Open `deps.svg` in a browser. The block prints counts only. It renders the graph twice and compares the two files with `cmp` to show that the same input gives the same bytes. It needs step 1 of Check your work first; if it prints `dot not found`, install Graphviz as [Physical security and telecom dependencies](B-04_physical-security.md) (Lesson B.4) shows, or skip this optional part.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Stop with a message if graphviz's dot is not installed
command -v dot >/dev/null || { echo "dot not found: install graphviz first (Lesson B.4 shows how)"; exit 1; }
# Work in the Mission folder ~/missionB
cd ~/missionB
# Stop with a message unless the package and the reference deps.json exist
test -f state/dependencies.json && test -f reference/deps.json || { echo "run step 1 of Check your work first"; exit 1; }
# Run the Python below: write dependencies.json as a graphviz graph to deps.dot, single points of failure in red
python3 - <<'PY' > deps.dot
# dependencies.json as a graph: services need resources (solid), resources run through others (dashed).
import json
d = json.load(open('state/dependencies.json'))
spof = {x['resource'] for x in json.load(open('reference/deps.json'))['spofs']}
print('digraph deps {\n  rankdir=LR;')
for r in d['resources']:
    print('  "%s" [label="%s\\n%s", shape=box%s];' % (r['id'], r['id'], r['kind'], ', color=red' if r['id'] in spof else ''))
    for v in r['via']:
        print('  "%s" -> "%s" [style=dashed];' % (r['id'], v))
for s in d['services']:
    print('  "%s" [shape=ellipse%s];' % (s['id'], '' if s['critical'] else ', style=dotted'))
    for g in s['needs']:
        for r in g:
            print('  "%s" -> "%s";' % (s['id'], r))
print('}')
PY
# Render the graph as an SVG picture, deps.svg
dot -Tsvg deps.dot > deps.svg
# Render it again and compare the bytes with deps.svg (cmp - reads the new render from the pipe)
dot -Tsvg deps.dot | cmp - deps.svg && echo "two renders: byte-identical"
# Count nodes and edges in the plain-text render (awk counts lines starting with node or edge)
dot -Tplain deps.dot | awk '$1 == "node" {n++} $1 == "edge" {e++} END {print "nodes", n, "edges", e}'
# Count the red outlines in deps.svg (grep -c), the single points of failure
echo "drawn in red (single points of failure): $(grep -c 'stroke="red"' deps.svg)"
)
```

```text
two renders: byte-identical
nodes 17 edges 13
drawn in red (single points of failure): 4
```

Seventeen nodes are the 12 resources and 5 services; the 13 edges are the needs and the via links. In the picture, the shared carrier is the box with two dashed arrows coming in, one from the fiber and one from the cellular backup. Use your own `deps.json` in place of the reference's to see your answer drawn.

Limits of this Mission: every package comes from one small generator with a fixed set of office controls, constraint types, functions and dependency patterns, so a real site, with undocumented links, devices nobody listed and constraints that live in people's heads, is harder. The decision rules (D1 to D6) and dependency rules (S1 to S4) are course rules written to be gradable, not an industry standard; a real plan weighs cost, risk and the vendor's support contract. The allowlist model has no hosts, ports or time, so it cannot express "only EWS-98" or "only in the window", and real firewalls and Modbus-aware gateways can. The flow log is FAKE and complete; a real capture misses traffic that did not happen that week. The checker grades `plan.json`, `allowlist.csv` and `deps.json` exactly, but grades `report.md` only for a line with the control ID, the compensating control and the word verify. The owner in `deps.json` is copied from `dependencies.json`, so that part checks copying; naming the right resources is the real test.

## If your computer can't run a VM

The Mission needs only Python 3 and reads and writes plain files; it was tested only under WSL2, but nothing in it is Linux-specific apart from the shell commands shown. If you cannot run it, use the `seed115` folder in the lab kit: the same `brief.txt`, `rules.json`, `office-plan.json`, `service.json`, `flows.jsonl` and `dependencies.json` that `make --seed 115` writes, without `truth.json` and the manifest. Read them in any text editor or with Python for Windows.

Do tasks 2 to 6 on that folder, then compare your files with `reference-seed115/`: `plan.json`, `allowlist.csv`, `deps.json`, `report.md` and `flows.txt`, the decision the reference allowlist makes for every flow in the log. Your decisions and constraint IDs should match `plan.json` exactly, your single points of failure `deps.json`, and your allowlist should give the same decision as `flows.txt` on every line.

Without `truth.json` you cannot run `check`, and there are no held-out flows, so check by hand that every rule uses every code its function lists and topic filters rather than topics, say in your hand-in that you compared by hand, and score your report with the rubric above. This route was not tested on Windows.

---

[Elective B overview](00_Module_overview.md)
