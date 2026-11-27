#!/usr/bin/env python3
"""Tests for setup-mission-C.py. Builds FAKE hand-ins under a temp folder and checks every pair passes when
complete and fails for each kind of gap. Run: python3 test-mission-C.py (from this folder)."""
import importlib.util, os, shutil, sys, tempfile
from pathlib import Path
spec = importlib.util.spec_from_file_location('missionC', Path(__file__).with_name('setup-mission-C.py'))
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)

def build(root, pair, recorded=False):
    s = M.PAIRS[pair]; d = Path(root) / pair.replace('.', ''); d.mkdir(parents=True)
    run = (lambda r: 'recorded') if recorded else (lambda r: r)
    rows = ['time,event_id,user,integrity,detail,source,run']
    for i, ev in enumerate(s['events']):
        rows.append('10:0%d:00,%s,LAB\\user,Medium,"detail, with a comma",Security or Sysmon,%s' % (i, ev, run('attack')))
    rows += ['10:20:00,%s,LAB\\user,Medium,blocked try,Security,%s' % (s['events'][0], run('blocked')),
             '10:30:00,%s,LAB\\user,Medium,other procedure,Security,%s' % (s['events'][0], run('task6'))]
    (d / 'evidence.csv').write_text('\n'.join(rows) + '\n')
    body = ('# Report (FAKE test data)\n\nTechnique %s. ' % ' and '.join(s['techniques']) +
            ('This report is written from the recorded run, November 26, 2026, not my own. ' if recorded else '') +
            'The attack did what the lesson showed (attack-1.txt). The trail is in evidence.csv. The detection fired once. '
            'The control was tested first, then the same attack failed (blocked-1.txt). Task 6: another procedure was tried '
            '(task6-1.txt) and the control held. What the control does not cover is listed. The VM was restored to its snapshot. ')
    (d / 'report.md').write_text(body + 'filler ' * 260)
    (d / s['detection'][0]).write_text('# detection (FAKE)\n')
    if not recorded:
        for stem in ('attack', 'blocked', 'task6'):
            (d / (stem + '-1.txt')).write_text('output\n')
        for pat in s['extra']:
            (d / pat.replace('*', 'policy')).write_text('<x/>\n')
    return d

fails = []
def expect(name, d, pair, want_ok, needle=''):
    out, bad = M.check(pair, d)
    good = (not bad) if want_ok else (bad and any(needle in b for b in bad))
    print(('pass ' if good else 'FAIL ') + name)
    if not good:
        fails.append(name); print('   ', bad)

root = tempfile.mkdtemp(prefix='missionC-test-', dir=os.path.expanduser('~'))
try:
    for pair in M.PAIRS:
        expect('%s complete hand-in passes' % pair, build(root + '/a', pair), pair, True)
        expect('%s recorded-evidence hand-in passes' % pair, build(root + '/b', pair, recorded=True), pair, True)
    d = build(root + '/c', 'C.7'); (d / 'report.md').unlink()
    expect('missing report fails', d, 'C.7', False, 'report.md is missing')
    d = build(root + '/d', 'C.7'); (d / 'lateral.py').unlink()
    expect('missing detection fails', d, 'C.7', False, 'no detection file')
    d = build(root + '/e', 'C.7'); t = (d / 'evidence.csv').read_text().replace(',5140,', ',9999,'); (d / 'evidence.csv').write_text(t)
    expect('missing expected event fails', d, 'C.7', False, 'event 5140')
    (d / 'report.md').write_text((d / 'report.md').read_text() + '\nEvent 5140 was missing because File Share auditing was off.\n')
    expect('missing event explained passes', d, 'C.7', True)
    d = build(root + '/f', 'C.7'); t = (d / 'evidence.csv').read_text().replace(',blocked\n', ',attack\n'); (d / 'evidence.csv').write_text(t)
    expect('no blocked run fails', d, 'C.7', False, 'run "blocked"')
    d = build(root + '/g', 'C.7'); (d / 'report.md').write_text((d / 'report.md').read_text().replace('T1021.006', 'WinRM'))
    expect('technique not named fails', d, 'C.7', False, 'never names T1021.006')
    d = build(root + '/h', 'C.7'); (d / 'report.md').write_text((d / 'report.md').read_text().replace('restored to its snapshot', 'left as it was'))
    expect('no revert fails', d, 'C.7', False, 'does not cover')
    d = build(root + '/i', 'C.7'); (d / 'evidence.csv').write_text((d / 'evidence.csv').read_text() + '10:40:00,1,LAB\\user,Medium,net use \\\\SRV\\C$ Hunter2xyz /u:LAB\\admin,Sysmon,attack\n')
    expect('password on a command line fails', d, 'C.7', False, 'may hold a password')
    d = build(root + '/j', 'C.7'); (d / 'evidence.csv').write_text((d / 'evidence.csv').read_text() + '10:40:00,1,LAB\\user,Medium,net use \\\\SRV\\C$ <password> /u:LAB\\admin,Sysmon,attack\n')
    expect('redacted password passes', d, 'C.7', True)
    d = build(root + '/k', 'C.7'); (d / 'attack-1.txt').unlink()
    expect('no saved attack output fails', d, 'C.7', False, 'starts with "attack"')
    d = build(root + '/l', 'C.1'); (d / 'policy.xml').unlink()
    expect('C.1 without its policy file fails', d, 'C.1', False, '*.xml')
    d = build(root + '/m', 'C.7'); (d / 'report.md').unlink(); os.symlink('/etc/hostname', d / 'report.md')
    expect('a linked report is refused', d, 'C.7', False, 'is a link')
    d = build(root + '/n', 'C.7'); (d / 'evidence.csv').write_text('when,what\n1,2\n')
    expect('wrong header fails', d, 'C.7', False, 'header line')
    d = build(root + '/o', 'C.7'); (d / 'report.md').write_text('T1021.002 T1021.006 short')
    expect('too-short report fails', d, 'C.7', False, 'words')
    d = build(root + '/p', 'C.7', recorded=True); (d / 'report.md').write_text((d / 'report.md').read_text().replace('recorded run', 'earlier run'))
    expect('recorded evidence not declared fails', d, 'C.7', False, 'recorded run')
    d = build(root + '/q', 'C.8'); t = (d / 'evidence.csv').read_text().replace(',REFRESH_TOKEN_ERROR,', ',LOGOUT,'); (d / 'evidence.csv').write_text(t)
    expect('C.8 missing identity provider event fails', d, 'C.8', False, 'event REFRESH_TOKEN_ERROR')
    (d / 'report.md').write_text((d / 'report.md').read_text() + '\nREFRESH_TOKEN_ERROR was not recorded: that event type was not among the saved types.\n')
    expect('C.8 missing event explained passes', d, 'C.8', True)
    d = build(root + '/r', 'C.8'); (d / 'report.md').write_text((d / 'report.md').read_text().replace('T1557', 'AiTM'))
    expect('C.8 technique not named fails', d, 'C.8', False, 'never names T1557')
    d = build(root + '/t', 'C.8'); (d / 'report.md').write_text((d / 'report.md').read_text().replace('T1550.004', 'cookie replay'))
    expect('C.8 replay technique not named fails', d, 'C.8', False, 'never names T1550.004')
    d = build(root + '/s', 'C.8'); (d / 'replay.py').unlink()
    expect('C.8 missing detection fails', d, 'C.8', False, 'no detection file')
finally:
    shutil.rmtree(root)
print('ALL PASS' if not fails else 'FAILED: %d' % len(fails)); sys.exit(1 if fails else 0)
