"""Decide for each planned request whether the signed rules of engagement allow it. Contacts nothing."""
import ipaddress
import json
import sys
from datetime import datetime, timedelta, timezone


def moment(text):
    """The point in time this text means, or None if it isn't clear."""
    try:
        t = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return t.replace(tzinfo=timezone(timedelta(hours=int(t.utcoffset().total_seconds() / 3600)))) if t.tzinfo else None


def reason(rules, request):
    if not rules.get('signed_by'):
        return 'not-signed'
    try:
        host = ipaddress.IPv4Address(str(request.get('host')))
    except ValueError:
        return 'bad-address'
    if any(host in ipaddress.ip_network(n) for n in rules['excluded']):
        return 'excluded'
    if not any(host in ipaddress.ip_network(n) for n in rules['networks']):
        return 'out-of-scope'
    if request.get('port') not in rules['ports']:
        return 'port'
    at = moment(request.get('at'))
    if at is None:
        return 'bad-time'
    if not any(moment(w['from']) <= at < moment(w['to']) for w in rules['windows']):
        return 'outside-window'
    return 'ok'


try:
    with open(sys.argv[1]) as f:
        job = json.load(f)
except (OSError, ValueError) as e:
    print('cannot read the plan: %s' % e, file=sys.stderr)
    sys.exit(2)
answers = [(r['id'], reason(job['rules'], r)) for r in job['plan']]
print(json.dumps({'decisions': [{'id': i, 'allow': why == 'ok', 'reason': why} for i, why in answers]}, indent=1))
