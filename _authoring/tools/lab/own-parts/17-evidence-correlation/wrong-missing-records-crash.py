"""place.py FOLDER: one corrected UTC timeline, and the records that have no place in it."""
import json, os, sys
from datetime import datetime, timedelta, timezone

def why_not(record, clocks):
    """The reason a record can't be placed, or None."""
    try:
        moment = datetime.fromisoformat(record['time'])
    except ValueError:
        return 'bad time'
    if moment.utcoffset() is None:
        return 'no offset'
    if not clocks.get(record['source'], {}).get('basis'):
        return 'no measured clock'

if len(sys.argv) != 2:
    print('usage: place.py FOLDER', file=sys.stderr)
    sys.exit(2)
open(os.path.join(sys.argv[1], 'records.jsonl'))
try:
    with open(os.path.join(sys.argv[1], 'clocks.json')) as f:
        clocks = json.load(f)
    with open(os.path.join(sys.argv[1], 'records.jsonl')) as f:
        records = [json.loads(line) for line in f]
except (OSError, ValueError) as err:
    print('cannot read the case: %s' % err, file=sys.stderr)
    sys.exit(2)

placed, lost = [], []
for r in records:
    label, reason = '%s:%s' % (r['source'], r['ref']), why_not(r, clocks)
    if reason:
        lost.append('NOT PLACED %s %s' % (label, reason))
        continue
    clock = clocks[r['source']]
    true = datetime.fromisoformat(r['time']).astimezone(timezone.utc) - timedelta(seconds=clock['fast_seconds'])
    placed.append((true, label, r['source'], clock['uncertainty_seconds'], r['detail']))

before = None
for row in sorted(placed):
    true, label, source, plus_minus, detail = row
    word = 'sure' if before else 'first'
    gap = (true - before[0]).total_seconds() if before else None
    if before and (gap == 0 or source != before[2] and gap <= plus_minus + before[3]):
        word = 'open'
    print('%s +/-%d %s %s %s' % (true.strftime('%Y-%m-%dT%H:%M:%SZ'), plus_minus, label, word, detail))
    before = row
for line in sorted(lost):
    print(line)
sys.exit(1 if lost else 0)
