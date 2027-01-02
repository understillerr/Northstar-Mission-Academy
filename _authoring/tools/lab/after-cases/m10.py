"""Mission 10, the four answers in after.json (test_own_work.py runs this). Four kinds of access, no log at all: nobody may
write yes or no. What was exposed follows the roles that the seed gives to Mei and to svc-backup."""
import json
import os
import subprocess
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = '/usr/bin/python3.12' if os.path.exists('/usr/bin/python3.12') else sys.executable
SEEDS = [7788, 1, 2, 3]
ROLES = ('admin', 'analyst', 'contractor', 'deploy', 'vpn')


def prepare(work, seed):
    script = os.path.join(work, 'mission10.py')
    with open(os.path.join(LAB, 'setup-mission-10.py')) as f, open(script, 'w') as g:
        g.write(f.read())
    subprocess.run([PY, script, 'make', '--seed', str(seed), '--out', 'state'], cwd=work, check=True, stdout=subprocess.DEVNULL)
    for name, ref in (('state-after.json', 'offboard.py'), ('after.json', 'after.py')):
        text = subprocess.run([PY, os.path.join(LAB, 'mission10-reference', ref), 'state/identity.json', 'mchen'], cwd=work,
                              check=True, stdout=subprocess.PIPE).stdout
        with open(os.path.join(work, 'state', name), 'wb') as f:
            f.write(text)
    return [PY, 'mission10.py', 'check', 'state', 'state/state-after.json'], work, os.path.join(work, 'state', 'after.json')


def nobody(a):
    for c in a.values():
        c['used']['answer'] = 'no'


def sessions_first(a):
    a['account']['replace'] = ['save-evidence', 'end-sessions', 'end-tokens', 'disable-account', 'check-additions', 'search-logs']


def save_last(a):
    r = a['partner-portal']['replace']
    r.append(r.pop(0))


def more_roles(a):
    a['account']['exposed'] = list(ROLES)


def no_roles(a):
    a['account']['exposed'] = ['contractor']


def service_roles(a):
    a['service-account']['exposed'] = ['backups']


def never_knew(a):
    a['shared-secrets']['exposed'].append('db-root-pw')
    a['shared-secrets']['replace'][1] = 'rotate-all'


def drop(case, code):
    return lambda a: a[case]['replace'].remove(code)


def one_secret(a):
    a['shared-secrets']['used']['shown_by'] = ['wifi-log']


def file_again(a):
    a['account']['not_known'][0]['ask'] = 'identity-file'


def no_case(a):
    del a['partner-portal']


def delete_service(a):
    a['service-account']['replace'][1] = 'delete-service-account'


WRONG = {
    'no, because nothing was found': nobody,
    'sessions ended before the account is disabled': sessions_first,
    'evidence saved last': save_last,
    'every role named, held or not': more_roles,
    'only the contractor role named': no_roles,
    'the roles of the service account forgotten': service_roles,
    'the secret Mei never knew': never_knew,
    'tokens forgotten': drop('account', 'end-tokens'),
    'what was added is not looked for': drop('account', 'check-additions'),
    'the old service password kept': drop('service-account', 'new-service-password'),
    'one log for two secrets': one_secret,
    'the state file asked for a past use': file_again,
    'the partner portal forgotten': no_case,
    'the backup account deleted': delete_service,
}
