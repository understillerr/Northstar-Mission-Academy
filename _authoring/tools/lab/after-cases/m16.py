"""Mission 16, the block "After you close it" (MF-10). test_own_work.py reads SEEDS, prepare(work, seed) and WRONG.

The right after.json is worked out here from the CSV files alone. The cases differ: both taken accounts were used (the second
also signed in while the portal's log was silent), and whether the server's task ever ran is in none of the five logs."""
import csv
import json
import os
import subprocess
import sys

LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
SCRIPT = os.path.abspath(os.path.join(LAB, 'setup-mission-16.py'))
SOLVER = os.path.abspath(os.path.join(LAB, 'mission16-reference', 'solve.py'))
SEEDS = [3, 8, 21, 40]   # four different pairs of accounts and datasets
ACCOUNT = ['copy-logs', 'reset-password', 'end-sessions', 'check-factors', 'search-past-use']


def solve(state):
    def load(name):
        with open(os.path.join(state, name + '.csv'), newline='', encoding='utf-8') as f:
            return list(csv.DictReader(f))
    auth, portal, edr = load('auth'), load('portal'), load('edr')
    outside = [r for r in auth if not r['src_ip'].startswith('10.') and r['result'] == 'success']
    gap = [r['time'] for r in edr if 'log rotated' in r['detail'] or 'logging resumed' in r['detail']]
    out = {}
    for user in dict.fromkeys(r['user'] for r in outside):
        mine = [r for r in outside if r['user'] == user]
        sent = [r for r in portal if r['user'] == user and r['action'] == 'export' and not r['src_ip'].startswith('10.')]
        unseen = any(gap[0] < r['time'] < gap[1] for r in mine)   # signed in while the portal wrote no log
        out[user] = {'used': {'answer': 'yes', 'shown_by': [r['id'] for r in mine + sent]},
                     'exposed': ['password'] + sorted({r['detail'].split()[0] for r in sent}), 'replace': list(ACCOUNT),
                     'not_known': [{'question': 'Did the attacker open this mailbox?', 'ask': 'mail-log'}] + (
                         [{'question': 'What did the portal hand out while its log was silent?', 'ask': 'database-log'}] if unseen else [])}
    out['portal01'] = {'used': {'answer': 'not-known', 'shown_by': ['portal01-logs']}, 'exposed': ['server-secrets'],
                       'replace': ['isolate-server', 'copy-server', 'replace-secrets', 'rebuild-server', 'search-past-use'],
                       'not_known': [{'question': 'Who made the task, and did its program run?', 'ask': 'portal01-logs'}]}
    return out


def prepare(work, seed):
    state, after = os.path.join(work, 'state'), os.path.join(work, 'after.json')
    subprocess.run([sys.executable, SCRIPT, 'make', '--seed', str(seed), '--out', state], check=True, stdout=subprocess.DEVNULL)
    with open(os.path.join(work, 'answer.json'), 'w', encoding='utf-8') as f:
        subprocess.run([sys.executable, SOLVER, state], check=True, stdout=f)
    with open(after, 'w', encoding='utf-8') as f:
        json.dump(solve(state), f, indent=1)
    return [sys.executable, SCRIPT, 'check', 'state', 'answer.json'], work, after


def first(a):
    return a[list(a)[0]]


def second(a):
    return a[list(a)[1]]


WRONG = {
    'sessions ended before the password is reset': lambda a: first(a).update(replace=['copy-logs', 'end-sessions', 'reset-password', 'check-factors', 'search-past-use']),
    'the server copied before it is isolated': lambda a: a['portal01'].update(replace=['copy-server', 'isolate-server', 'replace-secrets', 'rebuild-server', 'search-past-use']),
    'no line for the task, so it never ran': lambda a: a['portal01'].update(used={'answer': 'no', 'shown_by': ['edr-log']}),
    'the task was made, so it ran': lambda a: a['portal01'].update(used={'answer': 'yes', 'shown_by': ['portal01-logs']}),
    'the sign-in in the silent period left out': lambda a: second(a)['used']['shown_by'].pop(1),
    'the export left out': lambda a: first(a)['used']['shown_by'].pop(),
    "the other account's dataset": lambda a: first(a).update(exposed=first(a)['exposed'] + second(a)['exposed'][1:]),
    'secrets of the server under an account': lambda a: first(a)['exposed'].append('server-secrets'),
    'the password forgotten': lambda a: second(a)['replace'].remove('reset-password'),
    'the secrets on the server forgotten': lambda a: a['portal01']['replace'].remove('replace-secrets'),
    'the server switched off': lambda a: a['portal01']['replace'].insert(1, 'switch-off'),
    'a log you already have': lambda a: second(a)['not_known'][0].update(ask='signin-log'),
    'the silent period of the portal not asked about': lambda a: second(a)['not_known'].pop(),
    'an empty list for what cannot be known': lambda a: first(a).update(not_known=[]),
    'lists that hold lists': lambda a: first(a).update(exposed=[['password']], replace=[{}]),
}
