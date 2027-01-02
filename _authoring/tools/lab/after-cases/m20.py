"""Mission 20, the closing block. Contract: see test_own_work.py.
prepare makes a case with the Mission's own script and solves it with mission20-reference/solve.py, which reads the case files
only. Seeds: 8 token not known, build pulled by two hosts; 2 staging tested the wrong build; 1, 11 and 13 have an active export-v1
token. Together they show yes, no and not-known for the token and for the build."""
import os
import subprocess
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEEDS = [8, 2, 1, 11, 13]


def prepare(work, seed):
    script = os.path.join(LAB, 'setup-mission-20.py')
    subprocess.run([sys.executable, script, 'make', '--seed', str(seed), '--out', 'state'], cwd=work, check=True, capture_output=True)
    subprocess.run([sys.executable, os.path.join(LAB, 'mission20-reference', 'solve.py'), 'state', 'submission'], cwd=work,
                   check=True, capture_output=True)
    return [sys.executable, script, 'check', 'state', 'submission'], work, os.path.join(work, 'submission', 'after.json')


def swap_first_two(a):
    r = a['leaked-token']['replace']
    r[0], r[1] = r[1], r[0]


def search_first(a):
    r = a['wrong-build']['replace']
    r.insert(0, r.pop())


def links_before_token(a):
    for case in a.values():
        r = case['replace']
        if 'cancel-links' in r:
            r.remove('cancel-links')
            r.insert(1, 'cancel-links')


def token_used_flipped(a):
    u = a['leaked-token']['used']
    u['answer'] = {'yes': 'no', 'no': 'not-known', 'not-known': 'no'}[u['answer']]


def build_log_for_entries(a):
    if a['wrong-build']['used']['answer'] == 'yes':
        a['wrong-build']['used']['shown_by'] = ['registry-pulls']


def invented_event(a):
    a['leaked-token']['used']['shown_by'] = ['API-99']


def without(case, step):
    def change(a):
        if case in a and step in a[case]['replace']:
            a[case]['replace'].remove(step)
    return change


def with_code(case, key, code):
    def change(a):
        if case in a and code not in a[case][key]:
            a[case][key].append(code)
    return change


def ask_the_statement(a):
    a['wrong-build']['not_known'][0]['ask'] = 'provenance'


def lost_day_not_asked(a):
    rows = a['leaked-token']['not_known']
    a['leaked-token']['not_known'] = [r for r in rows if r['ask'] != 'export-api-admin']


def spare_case(a):
    a.setdefault('v1-token', a['leaked-token'])


WRONG = {
    'the token revoked before the log is saved': swap_first_two,
    'past use searched first': search_first,
    'links cancelled while the token still works': links_before_token,
    'the token called unused, or the lost day overlooked': token_used_flipped,
    'the log named instead of the pulls in it': build_log_for_entries,
    'an entry that does not exist': invented_event,
    'production exposed without a pull': with_code('wrong-build', 'exposed', 'production'),
    'the build system called compromised': with_code('wrong-build', 'exposed', 'build-system'),
    'the history rewritten as well as an answer': with_code('leaked-token', 'replace', 'rewrite-history'),
    'the leaked token not revoked': without('leaked-token', 'revoke-leaked-token'),
    'the tag left on the wrong build': without('wrong-build', 'move-tag'),
    'the wrong build left on the hosts': without('wrong-build', 'redeploy'),
    'the job of the retired service left running': without('v1-token', 'stop-job'),
    'the statement asked about itself': ask_the_statement,
    'the lost day not mentioned': lost_day_not_asked,
    'answers for a token that is already revoked': spare_case,
}
