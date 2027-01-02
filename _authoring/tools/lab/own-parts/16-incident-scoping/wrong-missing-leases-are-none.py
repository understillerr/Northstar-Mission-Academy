"""activity.py FOLDER NAME: what an address or account did, in UTC, with the host that held each address."""
import csv, os, sys
from datetime import datetime, timezone

def utc(text):
    return datetime.fromisoformat(text).astimezone(timezone.utc)

def read(folder, name):
    with open(os.path.join(folder, name), newline='') as f:
        return list(csv.DictReader(f))

def host_at(leases, ip, moment):
    if not ip.startswith('10.20.'):
        return 'outside'
    before = [r for r in leases if r['ip'] == ip and utc(r['time']) <= moment]
    if not before:
        return 'unknown'
    newest = max(before, key=lambda r: utc(r['time']))
    return newest['host'] if newest['event'] == 'assign' else 'unknown'

if len(sys.argv) != 3:
    print('usage: activity.py FOLDER NAME', file=sys.stderr)
    sys.exit(2)
folder, name = sys.argv[1:]
try:
    leases = read(folder, 'dhcp.csv') if os.path.exists(os.path.join(folder, 'dhcp.csv')) else []
    sources = [(read(folder, 'proxy.csv'), 'dest'), (read(folder, 'signins.csv'), 'result'), (read(folder, 'portal.csv'), 'action')]
except OSError as err:
    print('cannot read %s: %s' % (err.filename, err.strerror), file=sys.stderr)
    sys.exit(2)

events = []
for rows, last in sources:
    for r in rows:
        user = r.get('user', '-')
        if name in (r['src_ip'], user):
            t = utc(r['time'])
            events.append((t, r['id'], r['src_ip'], host_at(leases, r['src_ip'], t), user, r[last]))
for t, *rest in sorted(events):
    print(t.strftime('%Y-%m-%dT%H:%M:%SZ'), *rest)
sys.exit(0 if events else 1)
