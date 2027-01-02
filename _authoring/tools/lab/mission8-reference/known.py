#!/usr/bin/env python3
"""known: split the sources of a logtriage report into known and unknown addresses.

Exit codes: 0 compared, 2 bad report or no token, 3 the list could not be read (nothing is printed to stdout).
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = 'http://127.0.0.1:8098'


def known_addresses(token):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # the server is on this machine
    path, found = '/api/v1/known', {}
    while path:
        req = urllib.request.Request(BASE + path, headers={'Authorization': 'Bearer ' + token})
        with opener.open(req, timeout=5) as resp:
            page = json.load(resp)
        found.update((k['address'], k['owner']) for k in page['known'])
        path = page['next']
    return found


def main(argv):
    token = os.environ.get('NS_API_TOKEN', '')
    if len(argv) != 2 or not token:
        print('usage: NS_API_TOKEN=... known.py REPORT.json', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as f:
            sources = [s['source'] for s in json.load(f)['sources']]
    except (OSError, ValueError, KeyError, TypeError) as e:
        print('known: cannot read the report: %s' % e, file=sys.stderr)
        return 2
    try:
        known = known_addresses(token)
    except (OSError, ValueError, KeyError, TypeError) as e:     # URLError and HTTPError are OSErrors
        print('known: cannot read the list of known addresses: %s' % e, file=sys.stderr)
        return 3
    json.dump({'known': {s: known[s] for s in sources if s in known},
               'unknown': [s for s in sources if s not in known]}, sys.stdout, indent=2)
    print()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
