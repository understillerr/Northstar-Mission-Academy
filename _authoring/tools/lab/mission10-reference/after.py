#!/usr/bin/env python3
"""Reference for the four answers of Mission 10, task 7 (authoring only): after.py identity.json LEAVER > after.json
It works from the environment before the offboarding, as a learner does, and never from the checker."""
import json, sys

env, leaver = json.load(open(sys.argv[1])), sys.argv[2]
LOG_OF = {'wifi-psk': 'wifi-log', 'deploy-key': 'deploy-log'}
knew = [k for k, v in env['shared_secrets'].items() if leaver in v['known_by']]
service = next(s for s, members in env['service_account_members'].items() if leaver in members)

def case(logs, exposed, actions, question):
    return {'used': {'answer': 'not-known', 'shown_by': logs}, 'exposed': exposed,
            'replace': ['save-evidence'] + actions + ['search-logs'],
            'not_known': [{'question': question % log, 'ask': log} for log in logs]}

json.dump({
    'account': case(['sign-in-log'], env['directory'][leaver]['roles'],
                    ['disable-account', 'end-sessions', 'end-tokens', 'check-additions'],
                    'Did anybody sign in as Mei after the last day? See the %s'),
    'shared-secrets': case([LOG_OF[k] for k in knew], knew, ['new-secrets'],
                           'Was the secret used in those two weeks? See the %s'),
    'service-account': case(['backup-log'], ['backups'] + env['directory'][service]['roles'],
                            ['remove-member', 'new-service-password'],
                            'Did anything but the nightly job use the account? See the %s'),
    'partner-portal': case(['partner-log'], ['partner-data'], ['revoke-grant', 'partner-sessions'],
                           'What was opened in the portal since then? See the %s')}, sys.stdout, indent=1)
