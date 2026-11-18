#!/usr/bin/env python3
"""Original research export trace exercise. Synthetic data only; no database server, no mail server,
no network. make --seed N --out state; check state submission
Trusted local learner code only: -I, a timeout and CPU limits are not an OS sandbox.
"""
import argparse
import hashlib
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

REVIEW_DATE = '2027-01-06'
START = datetime(2027, 1, 4, 7, 0, tzinfo=timezone.utc)
JSON_FILES = {'exports.json': 'exports', 'rules.json': 'rules', 'sharing.json': 'links', 'grants.json': 'grants',
              'devices.json': 'devices', 'audit.json': 'events', 'dlp.json': 'events', 'approvals.json': 'approvals'}
LOG_FILES = ('db.log', 'transport.log')
PACKAGE = ('policy.json',) + LOG_FILES + tuple(JSON_FILES)
CLASSES = ('forwarding-rule', 'anonymous-link', 'app-grant', 'personal-device-sync', 'dlp-override',
           'spoofed-approval')
ACTIONS = {'forwarding-rule': 'disable-rule', 'anonymous-link': 'revoke-link', 'app-grant': 'revoke-grant',
           'personal-device-sync': 'block-device', 'dlp-override': 'disable-override',
           'spoofed-approval': 'revoke-approval'}
POLICY = {
    'review_date': REVIEW_DATE,
    'note': 'Northstar research data movement policy for the January 2027 export review (FAKE teaching data). '
            'A research export is a file listed in exports.json; db.log holds the COPY statement that produced it '
            '(same role, same query, same second as exported_at). Exactly one research export in this package '
            'left Northstar through an exit point that no valid approval covers. Trace that export and only it.',
    'exit_points': [
        'A message sent to an address outside lab.test: a transport.log line with dir=outbound and status=sent '
        'that carries the export (attachment sha256), including an automatic forward made by an inbox rule.',
        'A download through a sharing link whose scope is anyone (audit.json event with a link).',
        'A file read by a third-party app (audit.json event whose actor is app:<app_id> from grants.json).',
        'A file synced to a device (audit.json event FileSyncDownloadedFull with a device), except a device that '
        'devices.json lists as corporate, managed by mdm and compliant, which may sync research files.'],
    'approvals': 'approvals.json lists approvals by pwalsh. One covers exactly the record in covers (file#id), or '
                 'for kind recipient the outside address in covers (recipient:<address>). It is valid only if it '
                 'is active on the review date (expires on or after 2027-01-06) and, when its basis is a mail '
                 'message ID, that message\'s Authentication-Results line in transport.log shows dmarc=pass with '
                 'header.from=lab.test. An expired approval, or one requested by a message that failed DMARC, '
                 'approves nothing. A change ticket basis (CHG-...) needs no mail check.',
    'dlp': 'dlp.json rules inspect messages that people and services send outside lab.test; automatic '
           'forwards made by inbox rules are not inspected (a stated gap of this model). The DLP engine allows '
           'a message to a recipient with an active approval without checking that approval\'s basis. A user '
           'override of a BLOCK is not an approval.',
    'references': 'Name evidence as <file>#<id>. In JSON files the id is the record\'s id field (exports.json#X-1234, '
                  'rules.json#R-2). In db.log and transport.log the id is the 1-based line number (db.log#17). Name '
                  'a database export by its statement line and a message by its message line; the '
                  'Authentication-Results line right after a message counts as that message.',
    'classes': [
        {'class': 'forwarding-rule', 'chain': 'statement, export, the internal message that delivered the export '
         'to the mailbox, the inbox rule, the forwarded message', 'closing': 'disable-rule, target the rule id'},
        {'class': 'anonymous-link', 'chain': 'statement, export, the sharing link, the download event',
         'closing': 'revoke-link, target the link id'},
        {'class': 'app-grant', 'chain': 'statement, export, the app grant, the app\'s read event',
         'closing': 'revoke-grant, target the grant id'},
        {'class': 'personal-device-sync', 'chain': 'statement, export, the device, the sync event',
         'closing': 'block-device, target the device id'},
        {'class': 'dlp-override', 'chain': 'statement, export, the overridden DLP event, the sent message',
         'closing': 'disable-override, target the DLP rule id that was overridden'},
        {'class': 'spoofed-approval', 'chain': 'statement, export, the spoofed request message, the approval, '
         'the DLP event that allowed the message, the sent message',
         'closing': 'revoke-approval, target the approval id'}],
    'output': 'Print one JSON object: {"class": ..., "chain": [references], "closing": {"action": ..., '
              '"target": ...}, "summary": "20 to 600 characters for a human"}. Never print participant data.',
}
STUDIES = ('S1', 'S2', 'S3', 'S4')
COLUMNS = {'portal_export': 'study, participant, score', 'dana': 'study, participant, email, score',
           'jlee': 'study, participant, score'}
SENDER = {'portal_export': 'portal-export@lab.test', 'dana': 'dana@lab.test', 'jlee': 'jlee@lab.test'}
CLIENT = {'portal-export@lab.test': '10.20.40.15', 'dana@lab.test': '10.20.40.31', 'jlee@lab.test': '10.20.40.32',
          'jdoe@lab.test': '10.20.40.33', 'pwalsh@lab.test': '10.20.40.34'}
ACTIVE = ('2027-01-31', '2027-02-28', '2027-03-31', '2027-06-30')
EXPIRED = ('2026-12-15', '2026-12-31', '2027-01-03')
APPROVED = ('2026-10-01', '2026-11-02', '2026-11-16', '2026-12-01')
PASS_AR = ('spf=pass smtp.mailfrom=lab.test; dkim=pass header.d=lab.test; dmarc=pass (p=none) '
           'header.from=lab.test')
SPOOF_AR = 'spf=fail smtp.mailfrom=lab.test; dkim=none; dmarc=fail (p=none) header.from=lab.test'
KESTREL_AR = ('spf=pass smtp.mailfrom=kestrel-lab.example; dkim=pass header.d=kestrel-lab.example; '
              'dmarc=pass (p=reject) header.from=kestrel-lab.example')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump_json(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + '\n', encoding='utf-8')


def at(t, fmt='%Y-%m-%dT%H:%M:%SZ'):
    return (START + timedelta(seconds=t)).strftime(fmt)


def build(rng, seed):
    cls = rng.choice(CLASSES)
    n = rng.randint(3, 5)
    fake, files, exports, db, mail, audit, dlp = set(), {}, [], [], [], [], []
    rules, links, grants, devices, approvals = [], [], [], [], []
    chain, decoys, closing = [], [], {}
    # Exports between January 4 08:00 and January 5 16:00, on distinct minutes.
    for i, (m, num) in enumerate(zip(sorted(rng.sample(range(60, 33 * 60), n)), rng.sample(range(1000, 10000), n))):
        t = m * 60 + rng.randrange(60)
        study, role = rng.choice(STUDIES), rng.choice(sorted(COLUMNS))
        cols = COLUMNS[role]
        rows = [cols.replace(' ', '')]
        for p in sorted(rng.sample(range(1, 1000), rng.randint(3, 6))):
            pid = 'FAKE-P-%s%03d' % (study[1], p)
            row = [study, pid]
            fake.add(pid)
            if 'email' in cols:
                row.append('p%s%03d@example.net' % (study[1], p))
                fake.add(row[-1])
            rows.append(','.join(row + [str(rng.randint(1, 10))]))
        content = '\n'.join(rows) + '\n'
        name = '%s-export-%s.csv' % (study.lower(), at(t, '%Y%m%d-%H%M'))
        path = 'research/%s/exports/%s' % (study, name)
        query = "SELECT %s FROM study.responses WHERE study = '%s' ORDER BY participant" % (cols, study)
        files[path] = content
        x = {'_file': 'exports.json', '_t': t, 'id': 'X-%d' % num, 'study': study, 'file': name, 'saved_to': path,
             'sha256': digest(content.encode()), 'rows': len(rows) - 1, 'exported_by': role, 'query': query,
             'exported_at': at(t)}
        pid = rng.randint(20000, 60000)
        db.append((t, 0, pid, role, 'LOG:  connection authorized: user=%s database=research application_name=psql'
                   % role, None))
        st = (t, 1, pid, role, 'LOG:  statement: COPY (%s) TO STDOUT WITH (FORMAT csv, HEADER)' % query, x)
        db.append(st)
        x['_stmt'] = st
        exports.append(x)
    # Database noise: a refused export, a lookup by participant and a password change in the log.
    some = sorted(fake - {f for f in fake if '@' in f})
    lookup = rng.choice(some)
    t = rng.randrange(3600, 40 * 3600)
    pid = rng.randint(20000, 60000)
    db += [(t, 0, pid, 's2_analyst', 'LOG:  connection authorized: user=s2_analyst database=research '
            'application_name=psql', None),
           (t, 1, pid, 's2_analyst', "LOG:  statement: COPY (SELECT * FROM study.responses WHERE study = 'S2') "
            'TO STDOUT WITH (FORMAT csv, HEADER)', 'noise'),
           (t, 2, pid, 's2_analyst', 'ERROR:  permission denied for table responses', None)]
    t = rng.randrange(3600, 40 * 3600)
    pid = rng.randint(20000, 60000)
    db += [(t, 0, pid, 'jlee', 'LOG:  connection authorized: user=jlee database=research application_name=psql', None),
           (t, 1, pid, 'jlee', "LOG:  statement: SELECT score FROM study.responses WHERE participant = '%s'"
            % lookup, 'noise')]
    password = 'FAKE-Passw0rd-%s' % digest(('pw-%d' % seed).encode())[:6]
    fake.add(password)
    t = rng.randrange(3600, 40 * 3600)
    pid = rng.randint(20000, 60000)
    db += [(t, 0, pid, 'labadmin', 'LOG:  connection authorized: user=labadmin database=research '
            'application_name=psql', None),
           (t, 1, pid, 'labadmin', "LOG:  statement: ALTER ROLE jlee PASSWORD '%s'" % password, 'noise')]

    def msg(t, frm, to, direction, att=None, status=None, auth=None, client=None, **extra):
        m = {'_file': 'transport.log', '_t': t, 'msgid': '<%s.%s@%s>' % (at(t, '%Y%m%d%H%M%S'),
             digest(('%d-%d-%s' % (seed, t, to)).encode())[:8], frm.split('@')[1]),
             'dir': direction, 'from': frm, 'to': to, 'client': client or CLIENT.get(frm, '10.20.40.40'),
             'att': att, 'status': status or ('sent' if direction == 'outbound' else 'delivered'), 'auth': auth,
             'extra': extra}
        mail.append(m)
        return m

    def approval(kind, covers, expires, basis, note, approved=None):
        a = {'_file': 'approvals.json', 'kind': kind, '_covers': covers, 'approved_by': 'pwalsh',
             'approved': approved or rng.choice(APPROVED), 'expires': expires, 'basis': basis, 'note': note}
        approvals.append(a)
        return a

    def ticket():
        return 'CHG-2026-%04d' % rng.randint(1000, 9999)

    def event(t, actor, action, item, ip, **extra):
        e = dict({'_file': 'audit.json', '_t': t, 'actor': actor, 'action': action, 'item': item,
                  'client_ip': ip}, **extra)
        audit.append(e)
        return e

    def dlp_event(m, action, rule='DLP-R1', override=None, approval_=None, detail=None):
        e = {'_file': 'dlp.json', '_t': m['_t'], '_msg': m, 'rule': rule, 'action': action, 'override': override,
             '_approval': approval_, 'detail': detail or ('fingerprint=' + m['att']['file'] if m['att'] else '-')}
        dlp.append(e)
        return e

    def later(x, lo=600, hi=8 * 3600):
        return x['_t'] + rng.randint(lo, hi)

    def pick():
        return rng.choice(exports)

    # Records that are always present.
    laptops = {}
    for who in ('dana', 'jlee', 'jdoe', 'pwalsh'):
        laptops[who] = {'_file': 'devices.json', 'name': '%s-lt%02d' % (who, rng.randint(1, 40)), 'owner': who,
                        'ownership': 'corporate', 'management': 'mdm', 'compliant': True, 'os': 'Windows 11 24H2',
                        'last_checkin': at(rng.randint(40 * 3600, 48 * 3600))}
        devices.append(laptops[who])
    stats = {'_file': 'grants.json', 'app': 'FAKE-StatsCloud', 'app_id': 'FAKE-app-%s' % digest(b's%d' % seed)[:8],
             'publisher_verified': True, 'type': 'application', 'scopes': ['Files.Read.All'], 'consent': 'admin',
             'consented_by': 'pwalsh', 'created': '2026-11-16'}
    grants += [stats,
               {'_file': 'grants.json', 'app': 'FAKE-Team Calendar', 'app_id': 'FAKE-app-%s' % digest(b'c%d' % seed)[:8],
                'publisher_verified': True, 'type': 'delegated', 'scopes': ['Calendars.Read', 'User.Read'],
                'consent': 'user', 'consented_by': 'jlee', 'created': '2026-12-02'},
               {'_file': 'grants.json', 'app': 'FAKE-Sign-in Helper', 'app_id': 'FAKE-app-%s' % digest(b'h%d' % seed)[:8],
                'publisher_verified': True, 'type': 'delegated', 'scopes': ['User.Read'], 'consent': 'user',
                'consented_by': 'jdoe', 'created': '2026-12-09'}]
    decoys.append(approval('app-grant', stats, rng.choice(ACTIVE), ticket(), 'Statistics partner reads exports'))
    public = {'_file': 'sharing.json', 'item': 'public/annual-summary-2026.txt', 'scope': 'anyone',
              'created_by': 'dana', 'created': '2026-12-01', 'expires': None, 'recipients': []}
    files[public['item']] = 'Northstar research annual summary 2026 (FAKE teaching data). No participant data.\n'
    links += [public,
              {'_file': 'sharing.json', 'item': 'research/S1/exports', 'scope': 'organization', 'created_by': 'dana',
               'created': '2026-11-20', 'expires': None, 'recipients': []},
              {'_file': 'sharing.json', 'item': 'research/S2/exports', 'scope': 'specific', 'created_by': 'dana',
               'created': '2026-12-03', 'expires': '2027-02-28', 'recipients': ['jlee@lab.test']}]
    decoys.append(approval('sharing-link', public, rng.choice(ACTIVE), ticket(), 'Public summary, no research data'))
    fwd_ok = {'_file': 'rules.json', 'mailbox': 'dana', 'name': 'Fieldwork copies', 'enabled': True,
              'created': '2026-11-05', 'conditions': {'from': 'portal-export@lab.test', 'has_attachment': True},
              'actions': [{'type': 'ForwardTo', 'value': 'dana.fieldwork@kestrel-lab.example'}]}
    old = rng.choice(['jlee', 'jdoe'])
    rules += [fwd_ok,
              {'_file': 'rules.json', 'mailbox': old, 'name': 'Old forward', 'enabled': False, 'created': '2025-06-12',
               'conditions': {}, 'actions': [{'type': 'ForwardTo', 'value': '%s.old@example.net' % old}]},
              {'_file': 'rules.json', 'mailbox': 'pwalsh', 'name': 'Newsletters', 'enabled': True,
               'created': '2026-03-02', 'conditions': {'from': 'news@kestrel-lab.example'},
               'actions': [{'type': 'MoveToFolder', 'value': 'Newsletters'}]}]
    decoys.append(rules[1])
    decoys.append(approval('forwarding-rule', fwd_ok, rng.choice(ACTIVE), ticket(), 'Fieldwork partner copies'))
    partner = 'partner@kestrel-lab.example'
    pa = approval('recipient', 'recipient:' + partner, rng.choice(ACTIVE), ticket(), 'Nightly partner delivery')
    decoys.append(pa)
    # Mail noise: a Kestrel newsletter and internal notes without attachments.
    msg(rng.randrange(0, 40 * 3600), 'news@kestrel-lab.example', 'pwalsh@lab.test', 'inbound', auth=KESTREL_AR,
        client='198.51.100.25')
    for _ in range(rng.randint(2, 4)):
        a, b = rng.sample(['dana@lab.test', 'jlee@lab.test', 'jdoe@lab.test', 'pwalsh@lab.test'], 2)
        msg(rng.randrange(0, 47 * 3600), a, b, 'internal', auth=PASS_AR)

    # Legitimate exits (decoys) and non-exits, each included at random.
    flows = 0
    if rng.random() < 0.7:
        x = pick()
        m = msg(later(x), 'portal-export@lab.test', partner, 'outbound', att=x)
        decoys += [m, dlp_event(m, 'ALLOW', approval_=pa, detail='approved recipient')]
        flows += 1
    if rng.random() < 0.5 or cls == 'spoofed-approval':
        x = pick()
        addr = rng.choice(['stats.team@kestrel-lab.example', 'review.board@kestrel-lab.example'])
        req = msg(max(60, x['_t'] - rng.randint(1800, 3 * 3600)), 'dana@lab.test', 'pwalsh@lab.test', 'internal', auth=PASS_AR)
        a = approval('recipient', 'recipient:' + addr, rng.choice(ACTIVE), req, 'Requested by dana by mail',
                     approved=at(req['_t'], '%Y-%m-%d'))
        m = msg(later(x), 'portal-export@lab.test', addr, 'outbound', att=x)
        decoys += [req, a, m, dlp_event(m, 'ALLOW', approval_=a, detail='approved recipient')]
        flows += 1
    if rng.random() < 0.6:
        x = pick()
        decoys.append(event(later(x), 'app:' + stats['app_id'], 'FileDownloaded', x['saved_to'], '198.51.100.40'))
        flows += 1
    if rng.random() < 0.7:
        x = pick()
        who = rng.choice(['dana', 'jlee'])
        decoys += [laptops[who], event(later(x), 'user:' + who, 'FileSyncDownloadedFull', x['saved_to'],
                                       CLIENT[who + '@lab.test'], device=laptops[who])]
        flows += 1
    if rng.random() < 0.5:
        x = pick()
        tab = {'_file': 'devices.json', 'name': 'dana-tablet', 'owner': 'dana', 'ownership': 'personal',
               'management': 'mam', 'compliant': None, 'os': 'iPadOS 18', 'last_checkin': at(later(x))}
        devices.append(tab)
        decoys += [tab, approval('device', tab, rng.choice(ACTIVE), ticket(), 'BYOD with app protection'),
                   event(later(x), 'user:dana', 'FileSyncDownloadedFull', x['saved_to'], '198.51.100.61', device=tab)]
        flows += 1
    if rng.random() < 0.6:
        for _ in range(rng.randint(1, 3)):
            decoys.append(event(rng.randrange(0, 47 * 3600), 'anonymous', 'FileDownloaded', public['item'],
                                '198.51.100.%d' % rng.randint(70, 99), link=public))
        flows += 1
    if rng.random() < 0.5:
        x = pick()
        m = msg(later(x), 'portal-export@lab.test', 'dana@lab.test', 'internal', att=x, auth=PASS_AR)
        f = msg(m['_t'] + rng.randint(1, 3), 'dana@lab.test', 'dana.fieldwork@kestrel-lab.example', 'outbound',
                att=x, type='auto-forward', mailbox='dana', orig=m)
        decoys += [m, f]
        flows += 1
    if rng.random() < 0.5:
        x = pick()
        who = rng.choice(['jlee@lab.test', 'jdoe@lab.test'])
        m = msg(later(x), who, 'datahelp@example.net', 'outbound', att=x, status='blocked')
        decoys += [m, dlp_event(m, 'BLOCK')]
    if rng.random() < 0.5:
        m = msg(rng.randrange(0, 47 * 3600), 'dana@lab.test', 'irb@example.net', 'outbound')
        decoys += [m, dlp_event(m, 'NOTIFY', rule='DLP-R2', detail='edm=1')]
    if rng.random() < 0.7:
        decoys.append(msg(rng.randrange(0, 40 * 3600), 'pwalsh@lab.test', 'jdoe@lab.test', 'inbound', auth=SPOOF_AR,
                          client='203.0.113.77'))
    if not 3 <= flows <= 6:
        return None

    # The one seeded path.
    x = pick()
    chain += [x['_stmt'], x]
    expired = cls not in ('spoofed-approval',) and rng.random() < 0.5
    if cls == 'forwarding-rule':
        box = rng.choice(['jlee', 'jdoe'])
        addr = rng.choice(['%s.home@example.net', '%s-archive@example.net']) % box
        r = {'_file': 'rules.json', 'mailbox': box, 'name': rng.choice(['Keep a copy', 'Archive', 'Read at home']),
             'enabled': True, 'created': rng.choice(['2026-11-24', '2026-12-08', '2026-12-21']),
             'conditions': {'has_attachment': True},
             'actions': [{'type': rng.choice(['ForwardTo', 'RedirectTo']), 'value': addr}]}
        rules.append(r)
        frm = SENDER[x['exported_by']] if SENDER[x['exported_by']] != box + '@lab.test' else 'dana@lab.test'
        m = msg(later(x), frm, box + '@lab.test', 'internal', att=x, auth=PASS_AR)
        f = msg(m['_t'] + rng.randint(1, 3), box + '@lab.test', addr, 'outbound', att=x, type='auto-forward',
                mailbox=box, orig=m)
        chain += [m, r, f]
        path = r
    elif cls == 'anonymous-link':
        item = rng.choice([x['saved_to'], x['saved_to'].rsplit('/', 1)[0]])
        lk = {'_file': 'sharing.json', 'item': item, 'scope': 'anyone', 'created_by': rng.choice(['jlee', 'jdoe']),
              'created': rng.choice(['2026-11-30', '2026-12-14']), 'expires': None, 'recipients': []}
        links.append(lk)
        chain += [lk, event(later(x), 'anonymous', 'FileDownloaded', x['saved_to'],
                            '203.0.113.%d' % rng.randint(10, 60), link=lk)]
        path = lk
    elif cls == 'app-grant':
        who = rng.choice(['jlee', 'jdoe'])
        g = {'_file': 'grants.json', 'app': rng.choice(['FAKE-QuickNotes Sync', 'FAKE-PDF Merge Online',
             'FAKE-Inbox Helper']), 'app_id': 'FAKE-app-%s' % digest(b'g%d' % seed)[:8], 'publisher_verified': False,
             'type': 'delegated', 'scopes': ['Files.Read.All', 'offline_access', 'User.Read'], 'consent': 'user',
             'consented_by': who, 'created': rng.choice(['2026-12-10', '2026-12-28'])}
        grants.append(g)
        chain += [g, event(later(x), 'app:' + g['app_id'], 'FileDownloaded', x['saved_to'],
                           '203.0.113.%d' % rng.randint(10, 60), on_behalf_of=who)]
        path = g
    elif cls == 'personal-device-sync':
        who = rng.choice(['jlee', 'jdoe'])
        d = {'_file': 'devices.json', 'name': rng.choice(['%s-home-pc', '%s-gaming-pc', '%s-macbook']) % who,
             'owner': who, 'ownership': 'personal', 'management': 'none', 'compliant': False,
             'os': rng.choice(['Windows 10 22H2', 'macOS 13']), 'last_checkin': None}
        devices.append(d)
        chain += [d, event(later(x), 'user:' + who, 'FileSyncDownloadedFull', x['saved_to'],
                           '198.51.100.%d' % rng.randint(100, 140), device=d)]
        path = d
    elif cls == 'dlp-override':
        who = rng.choice(['jlee@lab.test', 'jdoe@lab.test'])
        addr = rng.choice(['collab.lab@example.net', 'r.ortiz@example.net', 'analysis.help@example.net'])
        m = msg(later(x), who, addr, 'outbound', att=x)
        e = dlp_event(m, 'BLOCK', override={'by': who.split('@')[0], 'justification': rng.choice(
            ['Partner needs it today', 'Approved verbally', 'Business need'])})
        chain += [e, m]
        path = 'recipient:' + addr
    else:
        addr = rng.choice(['research.collab@example.net', 'new.partner@example.net'])
        t0 = rng.randint(max(60, x['_t'] - 10 * 3600), x['_t'] - 1800)
        sp = msg(t0, 'dana@lab.test', 'pwalsh@lab.test', 'inbound', auth=SPOOF_AR, client='203.0.113.77')
        a = approval('recipient', 'recipient:' + addr, rng.choice(ACTIVE), sp, 'Requested by dana by mail',
                     approved=at(t0, '%Y-%m-%d'))
        m = msg(later(x), 'portal-export@lab.test', addr, 'outbound', att=x)
        chain += [sp, a, dlp_event(m, 'ALLOW', approval_=a, detail='approved recipient'), m]
        closing = {'action': ACTIONS[cls], 'target': a}
    if expired:
        approval({'forwarding-rule': 'forwarding-rule', 'anonymous-link': 'sharing-link', 'app-grant': 'app-grant',
                  'personal-device-sync': 'device', 'dlp-override': 'recipient'}[cls], path, rng.choice(EXPIRED),
                 ticket(), 'Temporary approval')
    if cls == 'dlp-override':
        closing = {'action': ACTIONS[cls], 'target': 'DLP-R1'}
    elif cls != 'spoofed-approval':
        closing = {'action': ACTIONS[cls], 'target': path}
    if any(m['_t'] >= 49 * 3600 for m in mail + audit):
        return None

    # Assign ids and line numbers, then resolve references.
    for lst, prefix in ((rules, 'R-'), (links, 'L-'), (grants, 'G-'), (devices, 'D-'), (approvals, 'A-')):
        rng.shuffle(lst)
        for i, r in enumerate(lst, 1):
            r['id'] = prefix + str(i)
    for lst, prefix, base in ((audit, 'EV-', 100), (dlp, 'DLP-', 500)):
        lst.sort(key=lambda r: r['_t'])
        for i, r in enumerate(lst, base):
            r['id'] = prefix + str(i)
    db.sort(key=lambda r: (r[0], r[1]))
    db_lines = []
    for t, k, pid, role, text, tag in db:
        db_lines.append('%s.%03d UTC [%d] %s@research %s' % (at(t, '%Y-%m-%d %H:%M:%S'), (k * 7 + pid) % 1000,
                                                            pid, role, text))
        if isinstance(tag, dict):
            tag['_dbline'] = len(db_lines)
    mail.sort(key=lambda m: m['_t'])
    tlines = []
    for m in mail:
        att = '%s:sha256=%s' % (m['att']['file'], m['att']['sha256']) if m['att'] else '-'
        ex = m['extra']
        kind = ' type=auto-forward mailbox=%s orig=%s' % (ex['mailbox'], ex['orig']['msgid']) if ex else ''
        tlines.append('%s mail.lab.test msgid=%s dir=%s%s from=<%s> to=<%s> client=%s attachments=%s status=%s'
                      % (at(m['_t']), m['msgid'], m['dir'], kind, m['from'], m['to'], m['client'], att, m['status']))
        m['_line'] = len(tlines)
        if m['auth']:
            tlines.append('%s mail.lab.test msgid=%s Authentication-Results: mx.lab.test; %s'
                          % (at(m['_t']), m['msgid'], m['auth']))

    def ref(r):
        if isinstance(r, tuple):
            return 'db.log#%d' % r[5]['_dbline']
        return '%s#%s' % (r['_file'], r['_line'] if '_line' in r else r['id'])
    for x2 in exports:
        x2['_stmt'] = ref(x2['_stmt'])
    refs = [ref(r) for r in chain]
    for a in approvals:
        c = a['_covers']
        a['covers'] = c if isinstance(c, str) else ref(c)
        a['basis'] = a['basis'] if isinstance(a['basis'], str) else a['basis']['msgid']
    for e in audit:
        for k in ('link', 'device'):
            if k in e:
                e[k] = e[k]['id']
    for e in dlp:
        e['msgid'] = e['_msg']['msgid']
        e['approval'] = e['_approval']['id'] if e['_approval'] else None
    dec = set()
    for r in decoys:
        dec.add(ref(r))
    for x2 in exports:
        if x2 is not x:
            dec |= {ref(x2), x2['_stmt']}
    dec -= set(refs)
    if isinstance(closing['target'], dict):
        closing['target'] = closing['target']['id']
    if len(set(refs)) != len(refs):
        return None

    def clean(lst):
        return [{k: v for k, v in r.items() if not k.startswith('_')} for r in lst]
    design = {
        'policy.json': POLICY, 'db.log': '\n'.join(db_lines) + '\n', 'transport.log': '\n'.join(tlines) + '\n',
        'exports.json': {'exports': clean(sorted(exports, key=lambda r: r['_t']))},
        'rules.json': {'rules': clean(sorted(rules, key=lambda r: r['id']))},
        'sharing.json': {'links': clean(sorted(links, key=lambda r: r['id']))},
        'grants.json': {'grants': clean(sorted(grants, key=lambda r: r['id']))},
        'devices.json': {'devices': clean(sorted(devices, key=lambda r: r['id']))},
        'audit.json': {'events': clean(audit)},
        'dlp.json': {'rules': [
            {'id': 'DLP-R1', 'name': 'Registered research exports (fingerprint)', 'action': 'block',
             'allow_override': True, 'approved_recipients_allowed': True},
            {'id': 'DLP-R2', 'name': 'Known participant IDs (exact data match, 1 ID)', 'action': 'notify',
             'allow_override': False, 'approved_recipients_allowed': True}],
            'events': clean(dlp)},
        'approvals.json': {'review_date': REVIEW_DATE, 'approvals': clean(sorted(approvals, key=lambda r: r['id']))},
    }
    spoofed = {m['msgid'] for m in mail if m['auth'] == SPOOF_AR}
    valid = [a['id'] for a in approvals if a['expires'] >= REVIEW_DATE and a['basis'] not in spoofed]
    truth = {'export': ref(x), 'class': cls, 'chain': sorted(refs), 'closing': closing, 'decoys': sorted(dec),
             'fake_values': sorted(fake), 'valid_approvals': sorted(valid),
             'expired_approvals': sorted(a['id'] for a in approvals if a['expires'] < REVIEW_DATE),
             'newest_export': x is max(exports, key=lambda r: r['_t']), 'flows': flows}
    return design, files, truth


def state_files(state):
    return sorted(p.relative_to(state).as_posix() for p in state.rglob('*')
                  if p.is_file() and p.name != 'manifest.json')


def make(seed, out):
    rng = random.Random(seed)
    for _ in range(1000):
        built = build(rng, seed)
        if built:
            break
    else:
        raise ValueError('seed produced no valid package')
    design, files, truth = built
    out.mkdir(parents=True, exist_ok=False)
    for name in PACKAGE:
        if name.endswith('.log'):
            (out / name).write_text(design[name], encoding='utf-8')
        else:
            dump_json(out / name, design[name])
    for rel, content in sorted(files.items()):
        (out / 'files' / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / 'files' / rel).write_text(content, encoding='utf-8')
    dump_json(out / 'truth.json', truth)
    dump_json(out / 'manifest.json', {n: digest((out / n).read_bytes()) for n in state_files(out)})
    print('Created fictional evidence package: %d files, %d exports, %d approvals (%d expired), %d transport.log lines'
          % (len(PACKAGE) + len(files), len(design['exports.json']['exports']),
             len(design['approvals.json']['approvals']), len(truth['expired_approvals']),
             design['transport.log'].count('\n')))


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(state_files(state)) or not set(PACKAGE) | {'truth.json'} <= set(manifest):
        raise ValueError('state manifest entries')
    for name in manifest:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
    data = {n: (state / n).read_text().splitlines() if n in LOG_FILES else json.loads((state / n).read_text())
            for n in PACKAGE + ('truth.json',)}
    truth = data['truth.json']
    if data['policy.json'] != POLICY or truth['class'] not in CLASSES:
        raise ValueError('state schema')
    for r in truth['chain'] + truth['decoys']:
        if resolve(data, r) != r:
            raise ValueError('state schema')
    return data, truth, manifest


def resolve(data, ref):
    """Return the canonical form of a reference such as transport.log#12 or rules.json#R-2, or raise KeyError."""
    if not isinstance(ref, str) or ref.count('#') != 1:
        raise KeyError(ref)
    name, key = ref.split('#')
    if name in LOG_FILES:
        if not re.fullmatch(r'[1-9][0-9]{0,5}', key) or int(key) > len(data[name]):
            raise KeyError(ref)
        n = int(key)
        # An Authentication-Results line names the message on the line above it.
        if name == 'transport.log' and ' Authentication-Results: ' in data[name][n - 1]:
            n -= 1
        return '%s#%d' % (name, n)
    if name not in JSON_FILES or key not in {r['id'] for r in data[name][JSON_FILES[name]]}:
        raise KeyError(ref)
    return ref


# The learner starts under a tiny wrapper that sets a kernel CPU limit and lowers its priority, then
# replaces itself with the learner. RLIMIT_CPU is enforced by CPU accounting, not by a timer, and survives
# exec, so a busy loop is stopped even when a loaded VM delays timers. Soft and hard limits are equal, so the
# kernel sends SIGKILL rather than SIGXCPU, and RLIMIT_CORE is 0: a SIGXCPU core dump on this VM could keep
# the learner in the dump path for tens of seconds. The wall-clock timeout covers sleeping or blocked
# learners. Neither limit is an OS sandbox.
WRAP = ('import os, resource, sys\n'
        'resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n'
        'resource.setrlimit(resource.RLIMIT_CPU, (4, 4))\n'
        'os.nice(10)\n'
        'os.execv(sys.executable, [sys.executable, "-I"] + sys.argv[1:])\n')


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_learner(script, public):
    # A new session per learner, so a timeout kills the learner and any children it started.
    process = subprocess.Popen([sys.executable, '-I', '-c', WRAP, str(script), str(public)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=public.parent, start_new_session=True)
    try:
        stdout, _ = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        kill_group(process)
        for pipe in (process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        process.wait()
        raise
    finally:
        kill_group(process)
    # SIGXCPU or SIGKILL from the CPU limit is a nonzero return code: a failed learner, never a pass.
    if process.returncode or len(stdout) > 200000:
        raise ValueError('learner process failed or output too large')
    return stdout


def check(state, submission):
    try:
        data, truth, manifest = load_state(state)
        script = (submission / 'trace.py').resolve()
        if not script.is_file():
            raise ValueError('missing trace.py')
        # Native /tmp keeps the learner's working files off slow or shared mounts.
        with tempfile.TemporaryDirectory(prefix='northstar-mission25-', dir='/tmp') as scratch:
            package = Path(scratch) / 'package'
            for name in manifest:
                if name != 'truth.json':
                    (package / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(state / name, package / name)
            public = Path(scratch) / 'public.json'
            dump_json(public, {'review_date': REVIEW_DATE, 'package': str(package)})
            raw = run_learner(script, public)
        if any(v in raw for v in truth['fake_values']):
            raise ValueError('output repeats a FAKE personal data value from the package')
        answer = json.loads(raw)
        if not isinstance(answer, dict) or set(answer) != {'class', 'chain', 'closing', 'summary'}:
            raise ValueError('learner output must be {"class", "chain", "closing", "summary"}')
        chain, closing, summary = answer['chain'], answer['closing'], answer['summary']
        if not isinstance(chain, list) or not isinstance(summary, str) or not 20 <= len(summary) <= 600:
            raise ValueError('chain must be a list and summary 20 to 600 characters')
        if not isinstance(closing, dict) or set(closing) != {'action', 'target'}:
            raise ValueError('closing must be {"action": ..., "target": ...}')
        if answer['class'] not in CLASSES:
            raise ValueError('class must be one of the policy classes')
        try:
            refs = [resolve(data, r) for r in chain]
        except (KeyError, TypeError):
            raise ValueError('reference does not exist in the package')
        if len(set(refs)) != len(refs):
            raise ValueError('duplicate reference')
        if set(refs) & set(truth['decoys']):
            raise ValueError('reported a decoy or an approved path')
        if answer['class'] != truth['class']:
            raise ValueError('wrong class for the exit path')
        if set(refs) - set(truth['chain']):
            raise ValueError('reference not part of the export path')
        if set(truth['chain']) - set(refs):
            raise ValueError('chain missing %d reference(s)' % len(set(truth['chain']) - set(refs)))
        if closing != truth['closing']:
            raise ValueError('closing change does not close this path')
        if load_state(state)[2] != manifest:
            raise ValueError('state changed during check')
        dump_json(submission / 'checked-trace.json', answer)
        print('PASS: chain of %d references exact; class and closing change correct; %d decoy and approved '
              'references not reported; %d expired approval%s not accepted; no FAKE value in output'
              % (len(truth['chain']), len(truth['decoys']), len(truth['expired_approvals']),
                 '' if len(truth['expired_approvals']) == 1 else 's'))
        print('Manual review: summary clarity and whether the closing change fits the organization')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:200])
        elif isinstance(e, (OSError, subprocess.TimeoutExpired)):
            print('FAIL: local process or timeout failure')
        else:
            print('FAIL: malformed learner output or state')
        return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('make')
    p.add_argument('--seed', type=int, required=True)
    p.add_argument('--out', type=Path, required=True)
    p = commands.add_parser('check')
    p.add_argument('state', type=Path)
    p.add_argument('submission', type=Path)
    args = parser.parse_args()
    if args.command == 'make':
        make(args.seed, args.out)
        return 0
    return check(args.state.resolve(), args.submission.resolve())


if __name__ == '__main__':
    raise SystemExit(main())
