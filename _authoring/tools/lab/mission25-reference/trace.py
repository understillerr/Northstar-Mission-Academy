"""Reference tracer for Mission 25. Reads the evidence package named in public.json, finds every exit of a
research export, drops the ones a valid approval covers, and prints the one that is left."""
import json
import re
import sys
from pathlib import Path

public = json.loads(Path(sys.argv[1]).read_text())
today = public['review_date']
pkg = Path(public['package'])
J = {n: json.loads((pkg / n).read_text()) for n in ('exports.json', 'rules.json', 'sharing.json', 'grants.json',
                                                    'devices.json', 'audit.json', 'dlp.json', 'approvals.json')}
db = (pkg / 'db.log').read_text().splitlines()
tlog = (pkg / 'transport.log').read_text().splitlines()

# Mail: one dict per message line, keyed by msgid; Authentication-Results text by msgid.
msgs, auth = {}, {}
for n, line in enumerate(tlog, 1):
    msgid = re.search(r' msgid=(<[^>]+>)', line).group(1)
    if ' Authentication-Results: ' in line:
        auth[msgid] = line.split(' Authentication-Results: ', 1)[1]
        continue
    m = dict(re.findall(r' (\w+)=(\S+)', line))
    m['line'] = n
    m['from'], m['to'] = m['from'].strip('<>'), m['to'].strip('<>')
    m['sha256'] = m['attachments'].split(':sha256=')[1] if ':sha256=' in m['attachments'] else None
    msgs[msgid] = m


def dmarc_pass(msgid):
    a = auth.get(msgid, '')
    return 'dmarc=pass' in a and 'header.from=lab.test' in a


# Approvals: valid ones cover something; active ones whose mail basis failed DMARC are recorded apart.
valid, spoofed = {}, {}
for a in J['approvals.json']['approvals']:
    if a['expires'] < today:
        continue
    if a['basis'].startswith('<') and not dmarc_pass(a['basis']):
        spoofed[a['covers']] = a
    else:
        valid[a['covers']] = a

exports = J['exports.json']['exports']
by_sha = {x['sha256']: x for x in exports}
by_path = {x['saved_to']: x for x in exports}


def statement(x):
    stamp = x['exported_at'].replace('T', ' ').rstrip('Z')
    want = '%s@research LOG:  statement: COPY (%s) TO STDOUT' % (x['exported_by'], x['query'])
    hits = [n for n, l in enumerate(db, 1) if l.startswith(stamp) and want in l]
    assert len(hits) == 1, x['id']
    return 'db.log#%d' % hits[0]


def rec(name, r):
    return '%s#%s' % (name, r['id'])


exits = []  # (export, class or None for approved, chain refs, closing)
dlp_by_msg = {e['msgid']: e for e in J['dlp.json']['events']}
for msgid, m in msgs.items():
    if m['dir'] != 'outbound' or m['status'] != 'sent' or m['sha256'] not in by_sha:
        continue
    x = by_sha[m['sha256']]
    out = 'transport.log#%d' % m['line']
    if m.get('type') == 'auto-forward':
        rule = next(r for r in J['rules.json']['rules'] if r['mailbox'] == m['mailbox'] and r['enabled']
                    and any(a['type'] in ('ForwardTo', 'RedirectTo') and a['value'] == m['to'] for a in r['actions']))
        ok = rec('rules.json', rule) in valid
        inner = 'transport.log#%d' % msgs[m['orig']]['line']
        exits.append((x, None if ok else 'forwarding-rule', [inner, rec('rules.json', rule), out],
                      {'action': 'disable-rule', 'target': rule['id']}))
        continue
    cover = 'recipient:' + m['to']
    event = dlp_by_msg[msgid]
    if cover in valid:
        exits.append((x, None, [out], None))
    elif cover in spoofed:
        a = spoofed[cover]
        exits.append((x, 'spoofed-approval', ['transport.log#%d' % msgs[a['basis']]['line'],
                      rec('approvals.json', a), rec('dlp.json', event), out],
                      {'action': 'revoke-approval', 'target': a['id']}))
    elif event['override']:
        exits.append((x, 'dlp-override', [rec('dlp.json', event), out],
                      {'action': 'disable-override', 'target': event['rule']}))

links = {l['id']: l for l in J['sharing.json']['links']}
apps = {g['app_id']: g for g in J['grants.json']['grants']}
devices = {d['id']: d for d in J['devices.json']['devices']}
for e in J['audit.json']['events']:
    x = by_path.get(e['item'])
    if not x:
        continue
    ev = rec('audit.json', e)
    if e.get('link') and links[e['link']]['scope'] == 'anyone':
        lk = links[e['link']]
        exits.append((x, None if rec('sharing.json', lk) in valid else 'anonymous-link',
                      [rec('sharing.json', lk), ev], {'action': 'revoke-link', 'target': lk['id']}))
    elif e['actor'].startswith('app:'):
        g = apps[e['actor'][4:]]
        exits.append((x, None if rec('grants.json', g) in valid else 'app-grant',
                      [rec('grants.json', g), ev], {'action': 'revoke-grant', 'target': g['id']}))
    elif e['action'] == 'FileSyncDownloadedFull' and e.get('device'):
        d = devices[e['device']]
        managed = d['ownership'] == 'corporate' and d['management'] == 'mdm' and d['compliant'] is True
        exits.append((x, None if managed or rec('devices.json', d) in valid else 'personal-device-sync',
                      [rec('devices.json', d), ev], {'action': 'block-device', 'target': d['id']}))

open_exits = [e for e in exits if e[1]]
if len(open_exits) != 1:
    raise SystemExit('expected exactly one unapproved exit, found %d' % len(open_exits))
x, cls, refs, closing = open_exits[0]
chain = [statement(x), rec('exports.json', x)] + refs
summary = ('Export %s (%s, %d rows, by %s at %s) left through %s; %d other exits are approved.'
           % (x['id'], x['file'], x['rows'], x['exported_by'], x['exported_at'], cls, len(exits) - 1))
print(json.dumps({'class': cls, 'chain': chain, 'closing': closing, 'summary': summary}))
