#!/usr/bin/env python3
"""Tests of the Mission B generator, checker and reference. Authoring only; not in the kit.
test-mission-B.py seeds FROM TO   every seed: the reference solves a copy without truth.json and passes; no control
                                  changes for an asset kind without a constraint; every published topic has a reader;
                                  each bad hand-in fails when tried alone; the same rights in other rows pass
test-mission-B.py cases           edge cases and wrong but plausible hand-ins on seeds 458 and 74, halls on 39
test-mission-B.py page            prints the shortcut table and the broken hand-ins of Check your work, steps 4 and 5
Exit 1 when one expectation fails."""
import collections
import contextlib
import csv
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('missionB', HERE.parent / 'setup-mission-B.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
HEAD = 'zone,conduit,protocol,codes,direction'


def run(state, sub):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = M.check(state.resolve(), sub.absolute())
    return code == 0, out.getvalue().splitlines()[0]


class Seed:
    """One package with its reference answer, and a way to check a changed copy of that answer."""
    def __init__(self, seed, tmp):
        self.dir = Path(tmp) / str(seed)
        self.state, self.ref, copy = self.dir / 'state', self.dir / 'ref', self.dir / 'copy'
        self.dir.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            M.make(seed, self.state)
        shutil.copytree(self.state, copy, ignore=shutil.ignore_patterns('truth.json', 'manifest.json'))
        subprocess.run([sys.executable, str(HERE / 'solve.py'), str(copy), str(self.ref)], check=True,
                       stdout=subprocess.DEVNULL)
        self.service = json.loads((self.state / 'service.json').read_text())
        self.office = json.loads((self.state / 'office-plan.json').read_text())['controls']
        self.truth = json.loads((self.state / 'truth.json').read_text())
        self.rows = (self.ref / 'allowlist.csv').read_text().splitlines()[1:]
        self.plan = json.loads((self.ref / 'plan.json').read_text())
        self.deps = json.loads((self.ref / 'deps.json').read_text())
        self.report = (self.ref / 'report.md').read_text()
        self.cd = {}
        for c in self.service['conduits']:
            a, b = c['zones']
            self.cd[a, b] = self.cd[b, a] = c['id']
        self.ids = {c['practice']: c['id'] for c in self.office}
        fn = self.service['functions']
        self.temp = next(f['codes'][0] for f in fn if f['from_kind'] == 'sensor')
        self.setpoint = self.temp.replace('temp', 'setpoint')
        self.n = 0

    def sub(self, rows=None, plan=None, deps=None, report=None, edit=None):
        self.n += 1
        d = self.dir / ('sub%d' % self.n)
        shutil.copytree(self.ref, d)
        if rows is not None:
            (d / 'allowlist.csv').write_text('\n'.join([HEAD] + rows) + '\n')
        for name, obj in (('plan.json', plan), ('deps.json', deps)):
            if obj is not None:
                (d / name).write_text(json.dumps(obj))
        if report is not None:
            (d / 'report.md').write_text(report)
        if edit:
            edit(d)
        r = run(self.state, d)
        shutil.rmtree(d) if d.is_dir() else None
        return r

    def planned(self, change):
        p = json.loads(json.dumps(self.plan))
        for r in p['controls']:
            change(r)
        return p

    def split_rows(self):
        out = []
        for z, cd, proto, codes, d in csv.reader(self.rows):
            out += [','.join((z, cd, proto, c, d)) for c in codes.split()]
        return out[::-1]


def bad_rows(s):
    """The four kinds of row from the audit, with this seed's own conduit IDs, then more of the same family."""
    cd, t, p = s.cd, s.temp, s.setpoint
    return collections.OrderedDict((
        ('safety-write-star', 'control,%s,modbus,*,write' % cd['control', 'safety']),
        ('office-22-23', 'office,%s,modbus,22 23,write' % cd['office', 'control']),
        ('office-false-temp', 'office,%s,mqtt,%s,publish' % (cd['office', 'ops'], t)),
        ('office-subscribe-all', 'office,%s,mqtt,#,subscribe' % cd['office', 'ops']),
        ('office-subscribe-star', 'office,%s,mqtt,*,subscribe' % cd['office', 'ops']),
        ('office-subscribe-setpoint', 'office,%s,mqtt,%s,subscribe' % (cd['office', 'ops'], p)),
        ('safety-writes-plc', 'safety,%s,modbus,*,write' % cd['control', 'safety']),
        ('dashboard-reads-plc', 'office,%s,modbus,3,read' % cd['office', 'control']),
        ('historian-writes', 'ops,%s,modbus,6,write' % cd['ops', 'control']),
        ('historian-reads-1', 'ops,%s,modbus,1,read' % cd['ops', 'control']),
        ('eng-code-8', 'eng,%s,modbus,8,write' % cd['eng', 'control']),
        ('eng-read-star', 'eng,%s,modbus,*,read' % cd['eng', 'control']),
        ('sensor-setpoint', 'sensors,%s,mqtt,%s,publish' % (cd['sensors', 'ops'], p)),
        ('sensor-wide', 'sensors,%s,mqtt,%s,publish' % (cd['sensors', 'ops'], t.rsplit('/', 1)[0] + '/+')),
        ('sensor-below-temp', 'sensors,%s,mqtt,%s/#,publish' % (cd['sensors', 'ops'], t)),
        ('sensor-any-site', 'sensors,%s,mqtt,%s,publish' % (cd['sensors', 'ops'], t.replace('coldstore', '+'))),
        ('broker-to-plc', 'ops,%s,mqtt,%s,publish' % (cd['ops', 'control'], p)),
        ('control-subscribe-all', 'control,%s,mqtt,coldstore/#,subscribe' % cd['ops', 'control'])))


def narrowed(s):
    """Allowlists that stop a topic the functions need: the reference with exact topics or one hall in place of +."""
    kind = {a['id']: a['kind'] for a in s.service['assets']}
    flows = [json.loads(x) for x in (s.state / 'flows.jsonl').read_text().splitlines()]
    seen = sorted({f['code'] for f in flows if kind[f['src']] == 'hmi' and f['direction'] == 'subscribe'})
    out = {'HMI temperatures only as logged': [
        r.replace(s.temp, ' '.join(seen)) if r.startswith('control') and r.endswith('subscribe') else r for r in s.rows]}
    if '/+/+/' in s.temp:
        for hall in ('hall-a', 'hall-b'):
            out['every MQTT row, %s only' % hall] = [r.replace('/+/+/', '/%s/+/' % hall) for r in s.rows]
            for i, r in enumerate(s.rows):
                for f in r.split(',')[3].split():
                    if '/+/+/' in f:
                        out['row %d %s, %s only' % (i, f.rsplit('/', 1)[1], hall)] = s.rows[:i] + [
                            r.replace(f, f.replace('/+/+/', '/%s/+/' % hall))] + s.rows[i + 1:]
    return out


def both_halls(s):
    out = []
    for r in s.rows:
        z, cd, proto, codes, d = r.split(',')
        codes = ' '.join(f.replace('/+/+/', '/%s/+/' % h) for f in codes.split()
                         for h in (('hall-a', 'hall-b') if '/+/+/' in f else ('',)))
        out.append(','.join((z, cd, proto, codes, d)))
    return out


def old_rule(s):
    """The plan this Mission graded as right until this version: one decision for a whole control."""
    p = s.planned(lambda r: None)
    by = collections.defaultdict(list)
    for r in p['controls']:
        by[r['control']].append(r)
    for rows in by.values():
        ids = sorted({c for r in rows for c in r['constraints']})
        d = next((x for x in ('replace', 'adapt') if any(r['decision'] == x for r in rows)), None)
        if d:
            comp = next(r['compensating'] for r in rows if r['decision'] == d)
            for r in rows:
                r.update(decision=d, constraints=ids, compensating=comp)
    return p


def seeds(a, b):
    c, wrong = collections.Counter(), []
    with tempfile.TemporaryDirectory() as tmp:
        for seed in range(a, b + 1):
            s = Seed(seed, tmp)
            c['attempts'] += s.truth['attempts']
            c['most attempts'] = max(c['most attempts'], s.truth['attempts'])

            def expect(name, want, got):
                c[name + (': PASS' if got[0] else ': FAIL')] += 1
                if got[0] != want:
                    wrong.append('seed %d %s: %s' % (seed, name, got[1]))
            expect('reference', True, run(s.state, s.ref))
            expect('same rights, one code per row, other order', True, s.sub(rows=s.split_rows()))
            for name, row in bad_rows(s).items():
                expect('row ' + name, False, s.sub(rows=s.rows + [row]))
            expect('PLCs cannot read setpoints', False, s.sub(rows=[
                r.replace(s.setpoint, '').replace(', ', ',').replace(' ,', ',') if r.endswith('subscribe') else r
                for r in s.rows]))
            expect('one decision per whole control', False, s.sub(plan=old_rule(s)))
            for name, rows in narrowed(s).items():
                expect('needed topics narrowed: ' + ('one row, one hall' if name.startswith('row') else name), False,
                       s.sub(rows=rows))
            if '/+/+/' in s.temp:
                expect('both halls written out', True, s.sub(rows=both_halls(s)))
            kinds = {x['id']: x['kind'] for x in s.service['assets']}
            fl = [json.loads(x) for x in (s.state / 'flows.jsonl').read_text().splitlines()]
            act = s.report.split('## Act now')[1].split('\n## ')[0]
            lost = [f for f, k in s.truth['flows'].items() if f[0] == 'F' and k != 'needed' and f not in act]
            if lost:
                wrong.append('seed %d: Act now leaves out %s' % (seed, lost))
            sent = [f['id'] for f in fl if f['direction'] == 'publish' and str(f['code']).endswith('setpoint') and
                    kinds[f['src']] != 'hmi']
            step = next((x for x in act.splitlines() if 'refuse setpoint publishes' in x), '')
            c['seeds with a setpoint published by others than the HMI'] += bool(sent)
            if any(i not in step for i in sent):
                wrong.append('seed %d: no broker step for %s' % (seed, sent))
            # Counted here without decide(): a changed pair needs a constraint on that practice that names that kind.
            kind = {x['id']: x['kind'] for x in s.service['assets']}
            cover = {(k['forbids'], kind[i]) for k in s.service['constraints'] for i in k['assets']}
            of = {x['id']: x for x in s.office}
            for r in s.plan['controls']:
                practice, changed = of[r['control']]['practice'], r['decision'] in ('adapt', 'replace')
                c['decisions'] += 1
                c['changed decisions'] += changed
                if changed != ((practice, r['kind']) in cover):
                    c['changed without a constraint, or constraint ignored'] += 1
                    wrong.append('seed %d %s' % (seed, r))
                if practice in ('active-scan', 'cloud-upload') and r['decision'] != 'replace':
                    c['fragile machine scanned or sent to the cloud'] += 1
                    wrong.append('seed %d %s' % (seed, r))
                if (practice, r['kind'], r['decision']) == ('reboot', 'hmi', 'keep'):
                    wrong.append('seed %d weekly reboot of the HMI' % seed)
            for k in s.service['constraints']:
                part = {kind[i] for i in k['assets']}
                if any(kind[x] in part and x not in k['assets'] for x in kind):
                    wrong.append('seed %d %s covers part of a kind' % (seed, k['id']))
            sent, read = (({x for f in s.service['functions'] if f['direction'] == d for x in f['codes']})
                          for d in ('publish', 'subscribe'))
            if sent - read:
                wrong.append('seed %d: nobody reads %s' % (seed, sent - read))
            shutil.rmtree(s.dir)
    for k in sorted(c):
        print('%6d  %s' % (c[k], k))
    print('%6d  changed without a constraint' % c['changed without a constraint, or constraint ignored'])
    return wrong


def cases():
    wrong, count = [], collections.Counter()
    with tempfile.TemporaryDirectory() as tmp:
        for seed in (458, 74):
            s = Seed(seed, tmp)

            def expect(name, want, got):
                count[want] += 1
                print('%-4d %-38s %s' % (seed, name, got[1]))
                if got[0] != want:
                    wrong.append('seed %d %s' % (seed, name))
            rows, plan, deps = s.rows, s.plan, s.deps
            first = next(r for r in plan['controls'] if r['decision'] == 'replace')

            def change(test, **kw):
                return s.planned(lambda r: r.update(kw) if test(r) else None)

            def is_(practice, *kinds):
                return lambda r: r['control'] == s.ids.get(practice) and (not kinds or r['kind'] in kinds)

            def write(name, data):
                return lambda d: (d / name).write_bytes(data)
            expect('reference', True, run(s.state, s.ref))
            # Wrong but plausible plans
            lock = next(r for r in plan['controls'] if r['control'] == s.ids['screen-lock'] and r['kind'] == 'hmi')
            expect('plan: lock dropped everywhere', False, s.sub(plan=change(
                is_('screen-lock'), decision='replace', constraints=lock['constraints'],
                compensating='control-room-access')))
            expect('plan: lock kept on the HMI too', False, s.sub(plan=change(
                is_('screen-lock'), decision='keep', constraints=[], compensating=None)))
            expect('plan: workstation scanned as usual', False, s.sub(plan=change(
                is_('active-scan', 'eng-ws'), decision='keep', constraints=[], compensating=None)))
            if any(is_('active-scan', 'plc')(r) for r in plan['controls']):
                expect('plan: PLC scan in the window', False, s.sub(plan=change(
                    is_('active-scan', 'plc'), decision='adapt', compensating='maintenance-window')))
            reb = next(r for r in plan['controls'] if r['control'] == s.ids.get('reboot') and r['decision'] == 'adapt')
            expect('plan: every reboot in the window', False, s.sub(plan=change(
                is_('reboot'), decision='adapt', constraints=reb['constraints'], compensating='maintenance-window')))
            expect('plan: one decision per control', False, s.sub(plan=old_rule(s)))
            expect('plan: old format without kinds', False, s.sub(plan={
                'package_id': plan['package_id'], 'controls': [{k: v for k, v in r.items() if k != 'kind'}
                                                               for r in plan['controls']]}))
            expect('plan: office plan copied', False, s.sub(plan=change(
                lambda r: True, decision='keep', constraints=[], compensating=None)))
            # Wrong but plausible allowlists
            for name, row in bad_rows(s).items():
                expect('row: ' + name, False, s.sub(rows=rows + [row]))
            expect('rows: PLC reads via the HMI row only', False, s.sub(rows=[
                r for r in rows if not (r.startswith('control') and r.endswith('subscribe'))] +
                ['control,%s,mqtt,%s,subscribe' % (s.cd['ops', 'control'], s.temp)]))
            expect('rows: a star in place of the codes', False, s.sub(rows=[
                ','.join((r.split(',')[0], r.split(',')[1], r.split(',')[2], '*', r.split(',')[4])) for r in rows]))
            expect('rows: allow nothing', False, s.sub(rows=[]))
            for name, narrow in narrowed(s).items():
                expect('rows: ' + name, False, s.sub(rows=narrow))
            expect('rows: same rights, split', True, s.sub(rows=s.split_rows()))
            exact = s.temp.replace('/+/+/', '/hall-a/fz-11/').replace('/+/', '/fz-11/')
            expect('rows: reference plus a narrower topic', True, s.sub(rows=rows + [
                'sensors,%s,mqtt,%s,publish' % (s.cd['sensors', 'ops'], exact)]))
            expect('rows: CRLF and byte-order mark', True, s.sub(edit=write(
                'allowlist.csv', b'\xef\xbb\xbf' + '\r\n'.join([HEAD] + rows + ['']).encode())))
            expect('rows: semicolons', True, s.sub(rows=[
                ','.join(x.replace(' ', ';') for x in r.split(',')) for r in rows]))
            # Compensating controls swapped for the second fitting one
            prac = {c['id']: c['practice'] for c in s.office}

            def other(r):
                fit = [k for k, v in M.COMPENSATING.items() if v[0] == r['decision'] and prac[r['control']] in v[1]
                       and k != r['compensating']]
                if fit:
                    r['compensating'] = fit[0]
            swapped = s.planned(other)
            lines = ['- %s %s: %s. Verify: read the log.' % (r['control'], r['kind'], r['compensating'])
                     for r in swapped['controls'] if r['compensating']]
            expect('plan: other fitting controls', True, s.sub(plan=swapped, report='\n'.join(lines)))
            # Files
            for name in ('plan.json', 'allowlist.csv', 'deps.json', 'report.md'):
                expect('missing ' + name, False, s.sub(edit=lambda d: (d / name).unlink()))
                for label, target in (('the key', s.state / 'truth.json'), ('/etc/passwd', '/etc/passwd')):
                    expect('%s links to %s' % (name, label), False, s.sub(edit=lambda d: (
                        (d / name).unlink(), os.symlink(target, d / name))))
            expect('no submission folder', False, run(s.state, s.dir / 'nothing'))
            expect('300,000-byte report', False, s.sub(report='x' * 300000))
            # JSON
            raw = json.dumps(plan)
            expect('plan: not JSON', False, s.sub(edit=write('plan.json', b'{')))
            expect('plan: a list', False, s.sub(edit=write('plan.json', b'[]')))
            expect('plan: duplicate key', False, s.sub(edit=write(
                'plan.json', ('{"package_id": "x", ' + raw[1:]).encode())))
            expect('plan: extra key', False, s.sub(plan=dict(plan, note='x')))
            expect('plan: another seed', False, s.sub(plan=dict(plan, package_id='NCS-9999')))
            expect('plan: unknown control', False, s.sub(plan=change(lambda r: r['control'] == first['control'],
                                                                     control='OC-00')))
            expect('plan: unknown kind', False, s.sub(plan=change(is_('screen-lock', 'hmi'), kind='plc')))
            expect('plan: pair twice', False, s.sub(plan=dict(plan, controls=plan['controls'] + [first])))
            expect('plan: pair left out', False, s.sub(plan=dict(plan, controls=plan['controls'][1:])))
            expect('plan: fifth decision', False, s.sub(plan=change(lambda r: r['decision'] == 'keep', decision='drop')))
            expect('plan: no constraint IDs', False, s.sub(plan=change(lambda r: True, constraints=[])))
            extra = next(c['id'] for c in s.service['constraints'] if c['forbids'] == 'radio')
            expect('plan: constraint that forces nothing', False, s.sub(plan=s.planned(
                lambda r: r['constraints'].append(extra) if r['constraints'] else None)))
            expect('plan: control on a keep', False, s.sub(plan=change(lambda r: r['decision'] == 'keep',
                                                                       compensating='passive-monitoring')))
            expect('plan: control of the wrong kind', False, s.sub(plan=change(
                is_('active-scan'), compensating='maintenance-window')))
            expect('plan: control for another practice', False, s.sub(plan=change(
                is_('screen-lock', 'hmi'), compensating='passive-monitoring')))
            # CSV
            z, cd = rows[0].split(',')[:2]
            last = rows[-1]
            for name, text in (('no header', '\n'.join(rows)), ('wrong header', 'a,b\n' + last),
                               ('four columns', HEAD + '\n%s,%s,mqtt,a/b' % (z, cd)),
                               ('unclosed quote', HEAD + '\ncontrol,"%s' % '\n'.join(rows)),
                               ('unknown zone', HEAD + '\ndmz,%s,mqtt,a/b,publish' % cd),
                               ('conduit off the zone', HEAD + '\neng,%s,mqtt,a/b,publish' % s.cd['office', 'ops']),
                               ('protocol http', HEAD + '\n%s,%s,http,1,read' % (z, cd)),
                               ('code 300', HEAD + '\n%s,%s,modbus,300,read' % (z, cd)),
                               ('write code as read', HEAD + '\n%s,%s,modbus,6,read' % (z, cd)),
                               ('# in the middle', HEAD + '\n%s,%s,mqtt,a/#/b,publish' % (z, cd)),
                               ('superscript 3 as a code', HEAD + '\n%s,%s,modbus,\u00b3,read' % (z, cd)),
                               ('duplicate row', '\n'.join([HEAD] + rows + [last])),
                               ('201 rules', '\n'.join([HEAD] + ['%s,%s,mqtt,a/%d,publish' % (z, cd, i)
                                                                 for i in range(201)])),
                               ('NUL byte', HEAD + '\n%s,%s,mqtt,a\0b,publish' % (z, cd))):
                expect('csv: ' + name, False, s.sub(edit=write('allowlist.csv', text.encode())))
            got = s.sub(edit=write('allowlist.csv', ('\n'.join([HEAD, '', ''] + rows) + '\nbad').encode()))
            expect('csv: blank lines, bad last line', False, got)
            if 'line %d:' % (len(rows) + 4) not in got[1]:
                wrong.append('seed %d wrong line number' % seed)
            expect('csv: Latin-1 bytes', False, s.sub(edit=write('allowlist.csv', b'caf\xe9')))
            # deps
            have = {x['resource'] for x in deps['spofs']}
            res = json.loads((s.state / 'dependencies.json').read_text())['resources']
            spare = next(r for r in res if r['id'] not in have)
            sp = deps['spofs']
            for name, items in (('unknown resource', sp + [{'resource': 'D-00', 'owner': 'dana'}]),
                                ('resource twice', sp + sp[:1]), ('one missing', sp[1:]),
                                ('wrong owner', [dict(sp[0], owner='mallory')] + sp[1:]),
                                ('one that is not', sp + [{'resource': spare['id'], 'owner': spare['owner']}])):
                expect('deps: ' + name, False, s.sub(deps=dict(deps, spofs=items)))
            expect('deps: NaN', False, s.sub(edit=write('deps.json', b'{"package_id": NaN, "spofs": []}')))
            # report
            expect('report: no verify lines', False, s.sub(report=s.report.replace('Verify', 'Check')))
            expect('report: IDs without controls', False, s.sub(report='\n'.join(
                '- %s %s verify' % (r['control'], r['kind']) for r in plan['controls'])))
            expect('report: no asset kinds', False, s.sub(report='\n'.join(
                '- %s: %s. Verify: read the log.' % (r['control'], r['compensating']) for r in plan['controls'])))
            # state
            with open(s.state / 'extra.txt', 'w') as f:
                f.write('x')
            expect('extra file in the state', False, run(s.state, s.ref))
            (s.state / 'extra.txt').unlink()
            key = (s.state / 'truth.json').read_bytes()
            (s.state / 'truth.json').write_bytes(key.replace(b'keep', b'adapt'))
            expect('changed answer key', False, run(s.state, s.ref))
        seed = 39   # a site whose topics name a hall; the closures above read s and seed
        s = Seed(seed, tmp)
        expect('reference', True, run(s.state, s.ref))
        for name, narrow in narrowed(s).items():
            expect('rows: ' + name, False, s.sub(rows=narrow))
        expect('rows: both halls written out', True, s.sub(rows=both_halls(s)))
    print('%d cases that must fail, %d that must pass' % (count[False], count[True]))
    return wrong


def page():
    wrong = []
    with tempfile.TemporaryDirectory() as tmp:
        main, second = Seed(458, tmp), Seed(74, tmp)
        both = (('state', main), ('state-74', second))

        def shortcut(name, make):
            for label, s in both:
                ok, line = make(s)
                print('%-14s%-9s%s' % (name, label, line))
                if ok:
                    wrong.append(name + ' ' + label)

        def all_rows(s):
            out = []
            for a, b in sorted({tuple(c['zones']) for c in s.service['conduits']}):
                for z in (a, b):
                    out += ['%s,%s,%s,*,%s' % (z, s.cd[a, b], p, d) for p, d in (
                        ('modbus', 'read'), ('modbus', 'write'), ('mqtt', 'publish'), ('mqtt', 'subscribe'))]
            return out

        def log_rows(s):
            seen, flows = collections.defaultdict(set), (s.state / 'flows.jsonl').read_text().splitlines()
            for f in map(json.loads, flows):
                if s.truth['flows'][f['id']] == 'needed':
                    seen[f['src_zone'], f['conduit'], f['protocol'], f['direction']].add(str(f['code']))
            return ['%s,%s,%s,%s,%s' % (z, c, p, ' '.join(sorted(v)), d) for (z, c, p, d), v in sorted(seen.items())]

        def singles(s):
            d = json.loads((s.state / 'dependencies.json').read_text())
            owner = {r['id']: r['owner'] for r in d['resources']}
            found = sorted({g[0] for x in d['services'] for g in x['needs'] if len(g) == 1})
            return dict(s.deps, spofs=[{'resource': r, 'owner': owner[r]} for r in found])
        shortcut('copy-office', lambda s: s.sub(plan=s.planned(
            lambda r: r.update(decision='keep', constraints=[], compensating=None))))
        shortcut('one-answer', lambda s: s.sub(plan=old_rule(s)))
        shortcut('no-ids', lambda s: s.sub(plan=s.planned(lambda r: r.update(constraints=[]))))
        shortcut('allow-all', lambda s: s.sub(rows=all_rows(s)))
        shortcut('deny-all', lambda s: s.sub(rows=[]))
        shortcut('office-writes', lambda s: s.sub(rows=s.rows + [
            'office,%s,modbus,5 6 15 16 22 23,write' % s.cd['office', 'control']]))
        shortcut('spare-rows', lambda s: s.sub(rows=s.rows + list(bad_rows(s).values())[:4]))
        shortcut('log-only', lambda s: s.sub(rows=log_rows(s)))
        shortcut('every-single', lambda s: s.sub(deps=singles(s)))
        print()
        s, last = main, main.rows[-1]
        for name, got in (
                ('link-to-answers', s.sub(edit=lambda d: ((d / 'plan.json').unlink(),
                                                          os.symlink(s.state / 'truth.json', d / 'plan.json')))),
                ('huge-report', s.sub(report='x' * 300000)),
                ('bad-csv', s.sub(rows=['control,"' + s.rows[0]] + s.rows[1:])),
                ('duplicate-row', s.sub(rows=s.rows + [last])),
                ('nan-json', s.sub(edit=lambda d: (d / 'deps.json').write_text('{"package_id": NaN, "spofs": []}'))),
                ('missing-deps', s.sub(edit=lambda d: (d / 'deps.json').unlink()))):
            print('%-16s %s' % (name, got[1]))
            if got[0]:
                wrong.append(name)
        with open(s.state / 'truth.json', 'a') as f:
            f.write(' ')
        ok, line = run(s.state, s.ref)
        print(line)
        if ok:
            wrong.append('changed key')
    print()
    return wrong


if __name__ == '__main__':
    found = seeds(int(sys.argv[2]), int(sys.argv[3])) if sys.argv[1] == 'seeds' else \
        page() if sys.argv[1] == 'page' else cases()
    for w in found[:20]:
        print('WRONG', w)
    print('ALL AS EXPECTED' if not found else '%d WRONG' % len(found))
    raise SystemExit(bool(found))
