"""Mission 14, the four answers in after.json (test_own_work.py runs this). Every escalated alert but the web traffic one is a case.

Seed 8 has the two cases that every seed has. 10 adds the admin right, 22 the printer, 3 both. All three sources that can
go silent are among them, so one more question is needed in some cases and not in others."""
import json
import os
import subprocess
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = '/usr/bin/python3.12' if os.path.exists('/usr/bin/python3.12') else sys.executable
SEEDS = [8, 10, 3, 22]


def prepare(work, seed):
    script = os.path.join(work, 'mission14.py')
    with open(os.path.join(LAB, 'setup-mission-14.py')) as f, open(script, 'w') as g:
        g.write(f.read())
    ref = os.path.join(LAB, 'mission14-reference')
    def out(*cmd):
        return subprocess.run([PY] + list(cmd), cwd=work, check=True, stdout=subprocess.PIPE).stdout
    out(script, 'make', '--seed', str(seed), '--out', 'state')
    for name, cmd in (('answer.json', ('shift.py', 'state')), ('after.json', ('after.py', 'state', 'answer.json'))):
        text = out(os.path.join(ref, cmd[0]), *cmd[1:])
        with open(os.path.join(work, name), 'wb') as f:
            f.write(text)
    return [PY, 'mission14.py', 'check', 'state', 'answer.json'], work, os.path.join(work, 'after.json')


def cases(a, code):
    """The cases whose actions hold this code."""
    return [c for c in a.values() if code in c['replace']]


def swap(code, other):
    def change(a):
        for c in cases(a, code):
            r = c['replace']
            if other in r:
                i, j = r.index(code), r.index(other)
                r[i], r[j] = r[j], r[i]
    return change


def without(code):
    def change(a):
        for c in cases(a, code):
            c['replace'].remove(code)
    return change


def used(was, now):
    def change(a):
        for c in a.values():
            if c['used']['answer'] == was:
                c['used']['answer'] = now
    return change


def invented(a):
    for c in a.values():
        if 'domain' not in c['exposed']:
            c['exposed'].append('domain')


def targets(a):
    for c in a.values():
        if c['used']['answer'] == 'no':
            c['exposed'].append('targets')


def one_line(a):
    for c in a.values():
        if c['used']['answer'] == 'yes':
            c['used']['shown_by'] = c['used']['shown_by'][-1:]


def lazy_no(now):
    def change(a):
        for c in a.values():
            if c['used']['answer'] == 'no':
                c['used']['shown_by'] = now(c['used']['shown_by'])
    return change


def no_gap(a):
    for c in a.values():
        c['not_known'] = [q for q in c['not_known'] if q['ask'] != 'silent-source']


def have_it(a):
    next(iter(a.values()))['not_known'].append({'question': 'Did the address come back later?', 'ask': 'fw01'})


def switch_off(a):
    for c in cases(a, 'isolate'):
        c['replace'][0] = 'switch-off'


def shortcut(a):
    next(iter(a.values()))['replace'] = ['reset-account']


def extra_case(a):
    a['A-499'] = next(iter(a.values()))


WRONG = {
    'sessions ended before the password is reset': swap('reset-account', 'end-sessions'),
    'copies made before the computer is isolated': swap('isolate', 'copy-device'),
    'the lines saved last': swap('save-lines', 'search-logs'),
    'a used case called unused': used('yes', 'no'),
    'nothing seen, so no': used('not-known', 'no'),
    'refused connections called a use': used('no', 'yes'),
    'the whole domain named in every case': invented,
    'the computers that the refused scan aimed at': targets,
    'the sessions forgotten': without('end-sessions'),
    'what was added is not looked for': without('check-additions'),
    'the admin right left in place': without('remove-membership'),
    'the computer switched off': switch_off,
    'only the password reset': shortcut,
    'only the last line cited': one_line,
    'no, from one refused connection': lazy_no(lambda s: s[:1]),
    'no, with one connection left out': lazy_no(lambda s: s[:-1]),
    'no, with only the name of the source': lazy_no(lambda s: ['fw01']),
    'the silent source not mentioned': no_gap,
    'a source they already have': have_it,
    'an alert that is no case': extra_case,
}
