# Mission 25: Trace a research export and close an unintended sharing path

Module 25: Data, email and endpoint security

## Briefing

It is January 6, 2027 (UTC). Over the last two days Dana (`dana`), Jordan Lee (`jlee`) and the portal-export service ran several research exports from the research database, and some of them left Northstar: to a statistics partner, to a fieldwork partner, to an approved app, to managed laptops. Pat Walsh (`pwalsh`) has been told that one export left through a path nobody approved and wants it traced before anyone guesses. Jordan leads the review, Joe Doe (`jdoe`) operates the mail, file and database services, Dana owns the research data, and Pat owns approvals and their expiry dates. These people, addresses, files, messages and approvals are teaching data, not real systems or records.

Each exercise seed generates a static evidence package, the kind of export an investigator gets from several admin consoles: `db.log`, a PostgreSQL statement and connection log in the format of [Database access and data loss prevention](25-02_database-and-dlp.md) (Lesson 25.2), with a timestamp in front; `exports.json`, the export manifests with SHA-256 digests from the same lesson; `dlp.json`, the DLP rules and their events; `transport.log`, the mail transport log, with an Authentication-Results line after every message the lab.test mail server accepted, as in [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3); `rules.json` (inbox rules), `sharing.json` (sharing links), `grants.json` (app grants) and `audit.json` (file access events) from [Mailbox and collaboration risks](25-04_mailbox-risks.md) (Lesson 25.4); `devices.json`, a device inventory from [Endpoint management and remote work](25-05_endpoint-management.md) (Lesson 25.5); `approvals.json`, Pat's approvals; the export files themselves under `files/`; and `policy.json`, which states the rules of the review. The export files hold FAKE participant IDs and email addresses, the data that [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1) classified as restricted.

Each seed sends one export out through one path from six classes: an inbox rule that forwards to an outside address, an anonymous ("anyone") sharing link, a third-party app with a broad file scope, a personal device syncing research files, a DLP block that a user overrode, or an approval that Pat granted on the strength of a spoofed message that failed DMARC. Everything else is a decoy: partner deliveries, forwards, app reads and device syncs that an approval covers, corporate managed laptops that policy allows, a disabled forwarding rule, a DLP block that held, a spoofed message nobody acted on.

An approval counts only if it is active on the review date and, when it was requested by mail, that message passed DMARC as lab.test. An expired approval approves nothing. lab.test still published p=none from January 4 to 5; the move to an enforcing policy planned in [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3) had not happened yet.

The package's field names follow the admin consoles it came from, not the lesson models: an anyone link is the lessons' anonymous link, `grants.json` holds app grants (Northstar's tenant still lets users consent to apps), and `audit.json` holds file events such as FileSyncDownloadedFull, a file synced to a device. Northstar's approval process can allow what a lesson's default rule blocks; `policy.json` says how.

Your program reads the package and prints the export's evidence chain, from the database statement to the exit point, the class of the path and the one change that closes it. The checker grades the chain exactly, reference by reference. Missing a link fails, and so does naming a decoy or an approved path, naming the wrong class or the wrong closing change, or printing any FAKE personal data value from the package. This is a review of files. No database or mail server runs, no account is changed and no network call is made. Plan for two to three hours.

## Before you start

You write Python in this Mission. [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) and [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) teach what it needs.

Complete the whole module, especially the export manifest and DLP work in [Database access and data loss prevention](25-02_database-and-dlp.md) (Lesson 25.2), the Authentication-Results lines in [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3) and the rule, link and grant reviews in [Mailbox and collaboration risks](25-04_mailbox-risks.md) (Lesson 25.4). You need Python 3; the mission uses the standard library only and installs nothing. Its outputs were confirmed on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1) with Python 3.12.3 on November 13, 2026; other systems were not tested.

Get the lab kit first, [mission25-lab-kit.zip](../../Lab_Toolkit/Module25/mission25-lab-kit.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module25`. The block extracts it into `~/m25mission`: `python3 -m zipfile -e` does that with the standard library, so nothing is installed. Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/mission25-lab-kit.zip`. A `FileNotFoundError` means the path is wrong: copy it again. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. Extracting again overwrites only the kit's own files (`mission25.py`, `README.txt`, `reference/` and `sample-seed299/`); your `submission` and `state` folders are left alone.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find mission25-lab-kit.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\mission25-lab-kit.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the lab folder ~/m25mission if it is not there yet
mkdir -p ~/m25mission
# Work in the lab folder
cd ~/m25mission
# Unpack the lab kit into ~/m25mission with Python's zipfile module (-e = extract)
python3 -m zipfile -e "$KIT" ~/m25mission
# List the mission folder and its reference folder
ls . reference
)
```

```text
.:
README.txt
mission25.py
reference
sample-seed299

reference:
trace.py
```

Look for `mission25.py` in the first listing and `trace.py` in the second.

Without the kit, save this script as `~/m25mission/mission25.py`; you then have no `reference/trace.py` or `sample-seed299`, so in Check your work step 1 you check your own `submission` instead of `reference`. `make` writes an evidence package and a manifest of SHA-256 digests. `check` verifies the manifest, runs your `trace.py` once and grades its output. The expected answers live in the package's `truth.json`, which your program is not given and which the checker never prints; reading it yourself would defeat the exercise.

```python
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
```

The checker copies the package without `truth.json` into a temporary folder in `/tmp` and starts your program as `python3 -I trace.py public.json` there, under a 4-second CPU limit with no core dump, a lowered priority and a 5-second wall timeout, in its own process group, and kills the group when it finishes. These limits stop a runaway loop; they are not an operating-system sandbox, so run only code you wrote or read.

On a busy machine a runaway program can take longer than 5 seconds to be stopped, and on a virtual machine that runs on top of Windows Hyper-V it can take much longer: in tests on a VirtualBox VM, more than two minutes. In WSL2 tests, the CPU limit stopped a busy loop after about 4 seconds and the timeout stopped a sleeping program after about 5.

If `check` does not return, press Ctrl+C, then run `pgrep -af trace.py`, which lists each matching process with its process ID first, and stop any copy of your program that is still running with `kill` and that number. A program that starts a child process and leaves it holding its output fails with a timeout, because the checker waits for the output to close.

## Your tasks

1. Make a package: `cd ~/m25mission && python3 mission25.py make --seed 299 --out state`. Read `state/policy.json` first: it defines the exit points, when an approval is valid, how to name evidence and what each class's chain and closing change are. Then read `approvals.json` and mark each approval active or expired, and for each one requested by mail, find its message in `transport.log` and note the DMARC result.
2. Write `~/m25mission/submission/trace.py`. It receives one argument, the path of a JSON file with `review_date` and `package` (the folder holding a copy of the evidence files). It must print exactly one JSON object with four keys: `class`, `chain`, `closing` and `summary`. Keep all your code in `trace.py`: the checker runs it with `python3 -I`, which does not add the script's folder to the import path, so a helper module beside it won't import.
3. Tie each export to its statement: the `db.log` line where the same role ran a COPY of the same query in the same second as the manifest's `exported_at`. Then follow each export by its SHA-256 (mail attachments) and its `saved_to` path (audit events) to every place it left.
4. Drop every exit that a valid approval covers, and every sync to a corporate device managed by MDM and marked compliant. Exactly one exit is left. Do not trust a DLP ALLOW on its own: the DLP engine accepts any active approval without checking how it was requested.
5. Write `chain` as a list of references in the form `file#id`: the record's `id` in JSON files (`exports.json#X-1234`) and the 1-based line number in the two logs (`db.log#17`). Include exactly the records that `policy.json` lists for the class, from the statement line to the exit event, and nothing else.
6. Write `closing` as `{"action": ..., "target": ...}` with the action `policy.json` gives for the class and the id of the record it acts on. Write `summary` (20 to 600 characters) for Pat in plain words.
7. Never print participant data. The checker fails if your output contains any FAKE participant ID or participant email address from the export files or the FAKE password in `db.log`, anywhere, including the summary.
8. Run `python3 mission25.py check state submission`. When it passes, repeat with fresh packages from other seeds, such as 1, 2 and 6, without changing your code for those seeds. Make each seed in its own folder (`python3 mission25.py make --seed 1 --out state-1`, then `python3 mission25.py check state-1 submission`): `make` refuses a folder that already exists. Each PASS overwrites `submission/checked-trace.json`, so check seed 299 again last before you hand it in.

When `check` says only `FAIL: learner process failed or output too large`, your program crashed, ran past the CPU limit, exited with a non-zero status or printed more than 200,000 characters. The checker throws away what your program writes to standard error, so you don't see the traceback. A FAIL that quotes Python's JSON parser, such as `Expecting value: line 1 column 1 (char 0)` or `Extra data`, means your output was empty or was not exactly one JSON object (often an extra print). To see your own errors, run your program directly on a small public file that points at your package, as the checker does. This block does it with the reference tracer; put `submission` in place of `reference` to run yours. Unlike the checker it hands your program the `state` folder itself, `truth.json` included, so make sure your code never opens that file. It rewrites `public-test.json` each time, so it is safe to repeat.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m25mission
# Write public-test.json: the review date and the full path of the state package, the input the tracer reads
printf '{"review_date": "2027-01-06", "package": "%s"}\n' "$HOME/m25mission/state" > public-test.json
# Run the reference tracer on it (-I isolates Python from environment variables and user packages); it prints one JSON line
python3 -I reference/trace.py public-test.json
)
```

```text
{"class": "spoofed-approval", "chain": ["db.log#5", "exports.json#X-5420", "transport.log#3", "approvals.json#A-7", "dlp.json#DLP-500", "transport.log#5"], "closing": {"action": "revoke-approval", "target": "A-7"}, "summary": "Export X-5420 (s2-export-20270104-2001.csv, 5 rows, by jlee at 2027-01-04T20:01:41Z) left through spoofed-approval; 4 other exits are approved."}
```

That single line is the reference tracer's answer for seed 299. Your own program should print exactly one JSON line of the same shape.

## What to hand in

- `submission/trace.py`, your tracer.
- `submission/checked-trace.json`, written by the checker after a PASS.
- A short note for Pat and Dana: the closing change you would make first, one second change that would stop the same class of path from opening again, and one thing this evidence cannot tell them (for example, what the recipient did with the file).

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-25` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-25` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

The worked example below uses seed 299. Its path is a spoofed approval, the class with the longest chain: six references across five evidence files (`db.log`, `exports.json`, `transport.log`, `approvals.json` and `dlp.json`). The package also holds these decoys:

- five legitimate exits
- a DLP block that held
- a DLP notification
- a disabled forwarding rule
- a second spoofed message that nobody acted on

The five legitimate exits are two approved partner deliveries, an approved inbox-rule forward, a sync to Dana's approved personal tablet and downloads of the public summary through its approved anyone link; only the first four carry an export, which is why the reference summary in step 2 counts 4 other exits. The leaked export is the oldest of four, not the newest.

No seed can show every class, because each seed has exactly one path. The reference tracer is `reference/trace.py` in the lab kit; try your own first.

1. Make the package and check the reference tracer.

    **Linux**

    ```bash
    # Make sure ~/m25mission/reference exists and work in ~/m25mission
    mkdir -p ~/m25mission/reference && cd ~/m25mission
    # Make the seed 299 package in the folder state
    python3 mission25.py make --seed 299 --out state
    # Check the reference tracer against it
    python3 mission25.py check state reference
    ```

    ```text
    Created fictional evidence package: 16 files, 4 exports, 7 approvals (0 expired), 22 transport.log lines
    PASS: chain of 6 references exact; class and closing change correct; 30 decoy and approved references not reported; 0 expired approvals not accepted; no FAKE value in output
    Manual review: summary clarity and whether the closing change fits the organization
    ```

    The 16 files are the eleven evidence files, the four export files and a public summary that has its own sharing link. All seven approvals are active, so on this seed the trap is not an expiry date. The 30 decoy and approved references are the records of the other exports, of every legitimate path and of the other traps (the held DLP block, the notification, the disabled rule and the spoof to Joe); naming any of them fails.

    If it differs: if you already made `state` in task 1, `make` stops with a `FileExistsError` traceback, because it never writes into an existing folder; the `check` line still runs on your package, which is identical for the same seed. To start clean, run `rm -rf ~/m25mission/state` and repeat the block. `FAIL: local process or timeout failure` straight away means the checker could not open a file, most often because the state folder or its `manifest.json` is missing; `FAIL: state manifest entries` means a file was added to or removed from `state`; `FAIL: missing trace.py` means `reference/trace.py` is not there, so extract the kit again. The last line is a reminder that the checker grades references, class and closing change, not whether your summary is clear.

2. Look at the approvals and the reference chain. The listings in steps 2 and 3 come from scripts that are not in the kit; you can check each result by reading `state/approvals.json`, `state/transport.log` and `reference/checked-trace.json`.

    ```text
    A-1  active  recipient:review.board@kestrel-lab.example   basis: mail, dmarc=pass
    A-2  active  sharing.json#L-3                             basis: change ticket
    A-3  active  rules.json#R-2                               basis: change ticket
    A-4  active  recipient:partner@kestrel-lab.example        basis: change ticket
    A-5  active  grants.json#G-1                              basis: change ticket
    A-6  active  devices.json#D-3                             basis: change ticket
    A-7  active  recipient:new.partner@example.net            basis: mail, dmarc=fail
    class spoofed-approval, closing revoke-approval A-7
    db.log#5 2027-01-04 20:01:41 jlee@research LOG:  statement: COPY (SELECT study, participant, score FR...
    exports.json#X-5420 file=s2-export-20270104-2001.csv exported_by=jlee exported_at=2027-01-04T20:01:41Z
    transport.log#3 2027-01-04T11:23:40Z dir=inbound from=<dana@lab.test> to=<pwalsh@lab.test> client=203.0.113.77 -
    approvals.json#A-7 covers=recipient:new.partner@example.net basis=<20270104112340.0f4dca42@lab.test>
    dlp.json#DLP-500 action=ALLOW rule=DLP-R1 approval=A-7 msgid=<20270104203326.e01cce72@lab.test>
    transport.log#5 2027-01-04T20:33:26Z dir=outbound from=<portal-export@lab.test> to=<new.partner@example.net> client=10.20.40.15 s2-export-20270104-2001.csv
    Export X-5420 (s2-export-20270104-2001.csv, 5 rows, by jlee at 2027-01-04T20:01:41Z) left through spoofed-approval; 4 other exits are approved.
    ```

    A-1 and A-7 were both requested by mail in Dana's name. A-1's request passed DMARC as lab.test; A-7's failed. The chain reads in order: Jordan ran the S2 export at 20:01:41 (line 5 of `db.log`), and the manifest X-5420 records the same role, query and second. At 11:23 that morning a message claiming to be from Dana reached Pat from 203.0.113.77, the address the spoofed message in [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3) came from; its Authentication-Results line says `dmarc=fail (p=none)`, and because lab.test still published `p=none` that day the server delivered it. Pat approved the new recipient the same day, as A-7. At 20:33 portal-export sent the export to that address, and DLP-500 allowed it because A-7 was active, which is all the DLP engine checks. Revoking A-7 closes the path. Moving lab.test's DMARC policy to `quarantine` and then `reject`, as that lesson showed, is the change that stops the next spoof from being delivered; it is not the closing change, because the approval already exists. The other spoofed message in this package, to Joe, led to no approval and no export, so it is not in the chain.

3. Try the shortcuts a rushed investigator takes. Each one is the reference tracer with one change, checked against seed 299 (`state`) and seed 1 (`state-1`), whose path is an anonymous link.

    ```text
    every-path         state    FAIL: reported a decoy or an approved path
    every-path         state-1  FAIL: reported a decoy or an approved path
    newest-export      state    FAIL: reported a decoy or an approved path
    newest-export      state-1  FAIL: reported a decoy or an approved path
    ignore-expiry      state    PASS: chain of 6 references exact; class and closing change corr
    ignore-expiry      state-1  FAIL: learner process failed or output too large
    trust-any-approval state    FAIL: learner process failed or output too large
    trust-any-approval state-1  PASS: chain of 4 references exact; class and closing change corr
    copy-row           state    FAIL: output repeats a FAKE personal data value from the package
    copy-row           state-1  FAIL: output repeats a FAKE personal data value from the package
    ```

    Reporting every exit names the approved partner deliveries. Blaming the newest export names an export whose records are all decoys. Ignoring expiry dates passes seed 299, which has no expired approval, and fails seed 1: there the anonymous link's approval expired on January 3, so the shortcut finds no unapproved exit at all and stops with an error. Trusting every active approval does the reverse: it passes seed 1 and, on seed 299, finds no unapproved exit and stops with the same error, because the only thing wrong with A-7 is the DMARC result of the message behind it. A shortcut that passes one seed proves nothing, which is why task 8 asks for several. Pasting the first data row of the export into the summary fails on both seeds before anything else is graded.

4. Change the answer key and check again. This block copies the package to `state-tamper`, adds one space to the end of the copy's `truth.json` (the JSON means the same, but its SHA-256 changes) and runs the checker on the copy, so your real `state` stays intact. `|| true` keeps the expected FAIL from stopping the block. It removes and remakes `state-tamper` each time, so it is safe to repeat. Compare what it prints with the authoring run below it.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the lab folder
    cd ~/m25mission
    # Remove any earlier tampered copy
    rm -rf state-tamper
    # Copy the package to state-tamper (-r copies the folder and everything in it)
    cp -r state state-tamper
    # Add one space to the end of the copy's answer key: same JSON, different SHA-256
    printf ' ' >> state-tamper/truth.json
    # Check the tampered copy; expect "state integrity mismatch" (|| true keeps the FAIL from stopping the block)
    python3 mission25.py check state-tamper reference || true
    )
    ```

    ```text
    FAIL: state integrity mismatch
    ```

    The manifest no longer matches, so the checker refuses to grade. This protects the expected answers from accidental edits; it does not prove who made the package.

The checker was also tested against nineteen more edge cases: a busy loop and a sleeping program are stopped and fail; a crash, invalid JSON, a list instead of an object, an extra key, a missing reference, a duplicate reference, a valid approval in the chain, an approved exit in the chain, the `db.log` password line in the chain, a wrong class, an unknown class, a line number that does not exist, the wrong closing target, a too-short summary and the FAKE password pasted into the summary all fail; a chain that names the spoofed message by its Authentication-Results line instead of its message line passes, as `policy.json` allows; and a program that leaves a child process holding its output fails with a timeout. In those runs no learner process was left running after any case.

Limits of this mission: `truth.json` sits in your state folder because `check` reads it, and nothing stops you or your `trace.py` opening it by its full path, so a pass counts only if neither did (an honor rule, not a control); the six classes are a fixed set and each seed has exactly one path; names, addresses and apps come from small pools, so a tracer could memorize them, which is why task 8 asks for fresh seeds; `policy.json` is a stated subset of how real mail, sharing, consent and DLP systems behave, and this mission never connects to a real tenant, mail server or DLP product, and real admin exports have other formats and more fields; the checker grades references, class and closing change exactly but only checks that the summary exists; and logs show what a system recorded, not what a recipient did with a file afterward.

## If your computer can't run a VM

The mission needs only Python, but if you cannot run it, use the `sample-seed299` folder in the lab kit. It holds the evidence package of seed 299 in `package/` without `truth.json` and `manifest.json`, and the reference tracer's `checked-trace.json` from the run above.

Trace by hand: list the exports in `exports.json` and find each one's statement line in `db.log`; search `transport.log` for each export's SHA-256 and `audit.json` for each `saved_to` path; for every exit you find, look up the approval that covers it in `approvals.json`, check that it expires on or after January 6, 2027 and, if its basis is a message ID, that the message's Authentication-Results line shows `dmarc=pass` with `header.from=lab.test`. A sync to a corporate laptop managed by MDM and marked compliant needs no approval, and a user override of a DLP block is not an approval. Write the one remaining chain as `file#id` references, with its class and closing change, then compare with `checked-trace.json`.

Without the checker you cannot prove an exact match, so note any difference and explain it in your hand-in. Hand in your written chain, class and closing change with the note for Pat and Dana, in place of `trace.py` and `checked-trace.json`.

---

[Module 25 overview](00_Module_overview.md)
