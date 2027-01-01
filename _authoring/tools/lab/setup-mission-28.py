#!/usr/bin/env python3
"""Turn a finished project into a reproducible handoff and an honest portfolio. FAKE teaching data only; standard
library plus git; no network.
make --seed N --out state writes a seeded FAKE project as a bare git repository (fixed identities and dates) with
planted problems and decoys, plus rules.json, brief.txt, truth.json and a manifest of sha256 digests.
check state submission grades submission/facts.json and submission/repo.bundle exactly, refuses a bundle that holds
data of unknown origin, and re-runs reproduce.sh from the bundle's main branch in a fresh copy: CPU, memory, process
and time limits, no core dump, its own process group, no network and no writes outside the copy (Landlock, plus a
user and network namespace when the system allows one). These limits confine a checker; they are not a full sandbox,
so run only code you wrote or read. Expected answers are never printed.
"""
import argparse
import csv
import hashlib
import io
import json
import os
import random
import re
import shutil
import signal
import string
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

AS_OF = '2027-03-15'
ALNUM = string.ascii_uppercase + string.digits
USERS = ('avega', 'dana', 'jdoe', 'jlee', 'mpatel', 'pwalsh', 'rmorales', 'tgray')
OVERCLAIM = ('bulletproof', 'enterprise-grade', 'expert', 'flawless', 'foolproof', 'guaranteed', 'military-grade',
             'production-ready', 'unhackable', 'world-class')
HEADINGS = {'HANDOFF.md': ('Status', 'Done', 'In progress and next', 'Watch for', 'How to reproduce'),
            'RUNBOOK.md': ('Purpose', 'Before you start', 'Steps', 'Verification', 'Rollback', 'Escalation'),
            'PORTFOLIO.md': ('Project', 'Claims', 'What it does not show', 'How to reproduce')}
KEYS = ('project_id', 'secret_commit', 'missing_file', 'unlabeled_files', 'runbook_step', 'unsupported_claims',
        'overstated_claims', 'output_sha256')
SOURCES = 'evidence/SOURCES-FAKE.csv'
REQUIRED = ('README.md', 'HANDOFF.md', 'RUNBOOK.md', 'PORTFOLIO.md', 'reproduce.sh', 'evidence/INDEX-FAKE.csv', SOURCES)
EVID = re.compile(r'\bEV-28-\d{2}\b')
DATAPATH = re.compile(r'(?<![\w./-])(data/[\w./-]*\w)')
LIMITS = {'cpu_seconds': 4, 'wall_seconds': 10, 'processes': 64, 'bundle_bytes': 5000000}
RULES = {
    'project': 'FAKE teaching project for Northstar (FAKE), March 2027. Every person, system, data row and '
               'credential in this exercise is made up. That is true of the exercise, not inside the story: there '
               'a data file counts as real until its source note shows that somebody made it up. As-of date '
               '2027-03-15 (UTC).',
    'FAKE-label rule': 'Every file under data/ must have FAKE (upper case) in its file name, or a first line '
                       'that starts with # and contains FAKE (a label line). '
                       'The label follows the proof: it is allowed only on a file that meets the source rule.',
    'source rule': 'A source note is a row in evidence/SOURCES-FAKE.csv (path, made_by, origin) that says who made '
                   'the file and how. On main of repo.bundle every file under data/ has one row with its current '
                   'path, and its content is that of a data file that has a source note in project.git; only a '
                   'label line may be added. made_by and origin stay as they are in project.git: a rename changes '
                   'the path and nothing else. No row names a path that is not on main. If project.git has no '
                   'source note for a file, its origin is unknown and no object in the bundle, on any branch or '
                   'tag, may hold its data, whatever the file is called. In UTF-8 or UTF-16 text the checker finds '
                   'every whole row of it, and a copy in which two or more lines each hold at least two cells of '
                   'one row, one of them a phone number, an IP address, a date or a time. Names, email addresses '
                   'and teams alone do not count. It misses columns without such a cell, one cell per line, a '
                   'single column, and a compressed or encoded copy; the rule covers them all the same. A file with '
                   'a source note may be left out too.',
    'data/': 'Data files belong under data/. The checker looks for labels and source notes there and nowhere else.',
    'facts.json': 'One JSON object with exactly the keys ' + ', '.join(KEYS) + '. Strings, except runbook_step '
                  '(a whole number) and unlabeled_files, unsupported_claims and overstated_claims (lists of '
                  'strings without duplicates; order does not matter).',
    'project_id': 'The project ID in brief.txt.',
    'secret_commit': 'The full 40-character ID of the commit that added the FAKE credentials to the project.',
    'missing_file': 'The path, relative to the repository root, of the file that the README on the tip of main '
                    'names but that does not exist on the tip of main.',
    'unlabeled_files': 'The files on the tip of main in project.git that break the FAKE-label rule, as paths '
                       'relative to the repository root.',
    'runbook_step': 'docs/runbook-draft.md on main: a step whose Read-only line says no changes something and '
                    'needs a Verify: line and a Rollback: line; a read-only step needs a Verify: line only. The '
                    'number of the one step that breaks this rule.',
    'unsupported_claims, overstated_claims': 'Claim IDs (C1, C2, ...) from docs/portfolio-draft.md on main. '
                                             'Unsupported: the claim cites no evidence ID, or none of the IDs it '
                                             'cites has a row in evidence/INDEX-FAKE.csv whose path exists on '
                                             'main, or the cited file does not show what the claim says. Who '
                                             'wrote a file is shown by the commit that added it. Overstated: '
                                             'the claim uses a word from overclaim_words; list such a claim '
                                             'there only.',
    'output_sha256': 'The sha256 (64 lower-case hex digits) of the standard output of reproduce.sh, for example '
                     'bash reproduce.sh | sha256sum.',
    'reproduce.sh': 'At the root of main. It runs the tool on its input, the file the tool reads when it gets no '
                    'argument (DEFAULT_INPUT in the tool), naming that file explicitly, and prints exactly the '
                    "tool's standard output. The checker runs bash -e reproduce.sh in a fresh copy of main with "
                    'LC_ALL=C and TZ=UTC under these limits: %(cpu_seconds)d s CPU, %(wall_seconds)d s wall time, '
                    '%(processes)d processes, no network, no writes outside the copy. It must exit 0.' % LIMITS,
    'repo.bundle': 'Your cleaned repository: git bundle create repo.bundle --all, at most %(bundle_bytes)d bytes. '
                   'Its main branch holds README.md, HANDOFF.md, RUNBOOK.md, PORTFOLIO.md, reproduce.sh, '
                   'evidence/INDEX-FAKE.csv, evidence/SOURCES-FAKE.csv, the tool and its input. No object in the '
                   'bundle, on any branch or tag, may contain the FAKE credentials or data of unknown origin '
                   '(source rule).' % LIMITS,
    'HANDOFF.md': 'Names every file from unlabeled_files by its path in project.git and says whether it was kept or '
                  'left out, and why. The checker looks for the path only. Your decision, its reason and the steps '
                  'for the leaked key are for a person to read.',
    'README.md': 'Names no file under data/ that does not exist on main.',
    'headings': 'Each document has exactly these level-2 headings (lines starting "## "), in this order, once '
                'each, and each section has at least 5 words. In HANDOFF.md and PORTFOLIO.md the How to '
                'reproduce section names reproduce.sh.',
    'PORTFOLIO.md': 'At least 3 claims, written as bullet lines ("- ") under ## Claims. Every claim cites at least '
                    'one evidence ID (EV-28-NN) on the same line. Every evidence ID in PORTFOLIO.md has a row in '
                    'evidence/INDEX-FAKE.csv on main whose path exists on main. No word from overclaim_words '
                    'appears outside ## What it does not show.',
    'overclaim_words': list(OVERCLAIM),
    'heading_lists': {k: list(v) for k, v in sorted(HEADINGS.items())},
}

# ---------------------------------------------------------------- FAKE project content


def stamp(day, hour, minute, second=0):
    return '2027-03-%02dT%02d:%02d:%02dZ' % (day, hour, minute, second)


def ext_ip(rng):
    return rng.choice(('198.51.100.%d', '203.0.113.%d')) % rng.randint(2, 250)


def auth_lines(rng, n, bursts=()):
    """FAKE sshd lines: scattered failures and accepted logins, plus bursts (ip, user, count, minutes)."""
    events = []
    for _ in range(n):
        day, hour, minute, sec = rng.randint(1, 12), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59)
        user = rng.choice(USERS)
        if rng.random() < 0.55:
            events.append((stamp(day, hour, minute, sec), rng.choice(('portal01', 'backup01', 'build01')),
                           'Accepted', user, '10.20.40.%d' % rng.randint(10, 60)))
        else:
            events.append((stamp(day, hour, minute, sec), rng.choice(('portal01', 'backup01', 'build01')),
                           'Failed', user, ext_ip(rng)))
    for ip, user, count, span in bursts:
        day, hour, minute = rng.randint(1, 12), rng.randint(0, 22), rng.randint(0, 59 - span)
        for k in range(count):
            events.append((stamp(day, hour, minute + (k * span) // max(count - 1, 1), rng.randint(0, 59)),
                           'portal01', 'Failed', user, ip))
    events.sort()
    return ['%s %s sshd[%d]: %s password for %s from %s port %d ssh2' % (t, h, rng.randint(1000, 9999), kind, u, ip,
                                                                        rng.randint(40000, 65000))
            for t, h, kind, u, ip in events]


RISKS = ('Phishing of portal admins', 'Ransomware on research shares', 'Unapproved data exports',
         'Unsigned portal releases', 'Stale service accounts', 'Untested backup restores', 'Vendor remote access',
         'Lost laptops with research data', 'Expired exceptions', 'Unpatched instrument PCs',
         'Shared admin passwords', 'Short log retention', 'Open egress from the research VLAN',
         'Unreviewed firewall changes', 'Partner portal misconfiguration', 'Old VPN accounts',
         'Untested incident runbooks', 'Excess database privileges')


def data_register(rng, new):
    n = rng.randint(11, 16) if new else rng.randint(7, 10)
    rows = ['RR-28-%02d,%s,%d,%d,%s' % (i, t, rng.randint(1, 5), rng.randint(1, 5), rng.choice(USERS))
            for i, t in enumerate(rng.sample(RISKS, n), 1)]
    return ('# FAKE teaching data: Northstar risk register extract (%s)\nrisk_id,title,likelihood,impact,owner\n'
            % ('2027 Q1' if new else '2026 Q4') + '\n'.join(rows) + '\n'), n


def data_authlog(rng, new):
    bursts = [(ext_ip(rng), rng.choice(USERS), rng.randint(5, 9), 30) for _ in range(rng.randint(2, 3) if new else 1)]
    lines = auth_lines(rng, rng.randint(30, 44) if new else rng.randint(14, 22), bursts)
    lines.insert(rng.randint(1, len(lines) - 1), '2027-03-%02dT08:00:00Z portal01 sshd[1201]: Connection closed by '
                 '10.20.40.31 port 50110' % rng.randint(1, 12))
    return '# FAKE teaching data: auth log extract\n' + '\n'.join(lines) + '\n', len(lines)


def data_detect(rng, new):
    bursts = [(ext_ip(rng), rng.choice(USERS), rng.randint(4, 7), rng.randint(2, 8))
              for _ in range(rng.randint(2, 3) if new else 1)]
    bursts.append((ext_ip(rng), rng.choice(USERS), 3, 5))  # three failures: below the threshold
    lines = auth_lines(rng, rng.randint(26, 40) if new else rng.randint(12, 20), bursts)
    return '# FAKE teaching data: test logs for rule NS-DET-07\n' + '\n'.join(lines) + '\n', len(lines)


def data_baseline(rng, new):
    hosts = sorted(rng.sample(['research-ws%02d' % i for i in range(1, 30)] + ['lims01', 'files01', 'portal01',
                                                                               'backup01', 'build01'],
                              rng.randint(7, 10) if new else rng.randint(4, 6)))
    good = {'password_min_length': lambda: str(rng.randint(14, 20)), 'ssh_root_login': lambda: 'no',
            'auto_updates': lambda: 'on', 'log_retention_days': lambda: str(rng.choice((90, 180, 365)))}
    bad = {'password_min_length': lambda: str(rng.randint(8, 12)), 'ssh_root_login': lambda: 'yes',
           'auto_updates': lambda: 'off', 'log_retention_days': lambda: str(rng.choice((14, 30, 60)))}
    out = ['# FAKE teaching data: host settings export']
    for i, h in enumerate(hosts):
        out.append('[%s]' % h)
        for key in sorted(good):
            if i % 3 == 1 and rng.random() < 0.5:
                out.append('%s = %s' % (key, bad[key]()))
            elif i % 3 == 2 and key == 'log_retention_days' and rng.random() < 0.5:
                continue  # missing setting
            else:
                out.append('%s = %s' % (key, good[key]()))
    return '\n'.join(out) + '\n', len(hosts)


def extra_people(rng):
    rows = ['%s,%s@lab.test,%s,555-01%02d' % (u, u, rng.choice(('security', 'research', 'it-ops', 'legal')),
                                              rng.randint(0, 99)) for u in sorted(rng.sample(USERS, 6))]
    return 'user,email,team,phone\n' + '\n'.join(rows) + '\n'


def extra_hosts(rng):
    rows = ['%s,10.20.%d.%d,%s,%s,%s' % (h, rng.choice((20, 40, 60)), rng.randint(10, 200),
                                         rng.choice(('ubuntu-24.04', 'windows-11', 'rhel-9')),
                                         rng.choice(('lab-2', 'lab-3', 'server-room')), rng.choice(USERS))
            for h in ('backup01', 'build01', 'files01', 'lims01', 'portal01')]
    return 'host,ip,os,location,owner\n' + '\n'.join(rows) + '\n'


def extra_ips(rng):
    rows = ['%s,%s,%s,2027-%02d-%02d' % (ext_ip(rng), rng.choice(USERS), rng.choice(('partner upload', 'vendor '
                                         'support', 'scanner')), rng.randint(4, 9), rng.randint(1, 28))
            for _ in range(rng.randint(3, 6))]
    return 'ip,owner,note,expires\n' + '\n'.join(rows) + '\n'


def extra_calendar(rng):
    rows = ['2027-%02d-%02d,%s,%s' % (m, rng.randint(1, 28), rng.choice(USERS), rng.choice(RISKS))
            for m in (4, 5, 6, 7)]
    return 'date,owner,item\n' + '\n'.join(rows) + '\n'


def extra_register(rng):
    rows = ['RR-28-%02d,%s,%s,%s@lab.test,%s' % (i, t, u, u, rng.choice(('open', 'treating', 'accepted')))
            for i, (t, u) in enumerate(zip(rng.sample(RISKS, 6), rng.sample(USERS, 6)), 1)]
    return 'risk_id,title,owner,email,status\n' + '\n'.join(rows) + '\n'


def extra_log(rng):
    return '\n'.join(auth_lines(rng, rng.randint(8, 14))).replace('2027-03-', '2027-02-') + '\n'


def body_lines(text):
    """The rows of a data file: no FAKE label lines, no blank lines, no line-ending differences."""
    return [ln.rstrip() for ln in text.splitlines() if ln.strip() and not (ln.startswith('#') and 'FAKE' in ln)]


# phone number, address, date or time
STRONG = re.compile(r'555-01\d\d|\d+\.\d+\.\d+\.\d+|\d{4}-\d\d-\d\d(t[\d:]+z)?')
COMMON = {'accepted', 'failed', 'for', 'from', 'password', 'port', 'ssh2', 'backup01', 'build01', 'portal01'}


def row_cells(row):
    """The distinct cells of a row in lower case; very short ones say nothing."""
    log = ' sshd[' in row
    return sorted({c for c in re.split(r'\s+' if log else ',', row.lower()) if len(c) > 2} - (COMMON if log else set()))


def rows_held(text, rows):
    """Count the rows with two or more cells on one line of text, one of them a STRONG cell."""
    text, held = text.lower(), 0
    for cells in rows:
        cells = [c for c in cells if c in text]
        found = [[c for c in cells if c in ln and re.search(r'(?<![\w@])%s(?![\w@])' % re.escape(c), ln)]
                 for ln in (text.splitlines() if len(cells) > 1 else ())]
        held += any(len(f) > 1 and any(STRONG.fullmatch(c) for c in f) for f in found)
    return held


def as_text(body):
    """Decode UTF-8 or, if there are zero bytes, UTF-16."""
    if b'\0' not in body:
        return body.decode('utf-8', 'replace')
    return body.decode('utf-16-be' if body[:1] == b'\0' or body[:2] == b'\xfe\xff' else 'utf-16-le', 'replace')


TOOLS = {
    'REGISTER': '''#!/usr/bin/env python3
"""Rank FAKE risk register rows by likelihood times impact. Standard library only."""
import csv
import sys
from pathlib import Path

DEFAULT_INPUT = '@INPUT@'


def band(score):
    return 'high' if score >= 15 else 'medium' if score >= 8 else 'low'


def main():
    path = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_INPUT)
    lines = [line for line in path.read_text().splitlines() if not line.startswith('#')]
    scored = sorted(((int(r['likelihood']) * int(r['impact']), r['risk_id'], r['owner'])
                     for r in csv.DictReader(lines)), key=lambda x: (-x[0], x[1]))
    for score, risk_id, owner in scored:
        print('%s score=%2d band=%-6s owner=%s' % (risk_id, score, band(score), owner))
    counts = [sum(band(s) == b for s, _, _ in scored) for b in ('high', 'medium', 'low')]
    print('rows=%d high=%d medium=%d low=%d' % ((len(scored),) + tuple(counts)))


if __name__ == '__main__':
    main()
''',
    'AUTHLOG': '''#!/usr/bin/env python3
"""Count failed SSH logins per user and source address in a FAKE auth log. Standard library only."""
import re
import sys
from collections import Counter
from pathlib import Path

DEFAULT_INPUT = '@INPUT@'
LINE = re.compile(r'^(\\S+) (\\S+) sshd\\[\\d+\\]: (Failed|Accepted) password for (\\S+) from (\\S+) port \\d+')
THRESHOLD = 5


def main():
    path = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_INPUT)
    fails, accepted, skipped = Counter(), 0, 0
    for line in path.read_text().splitlines():
        if line.startswith('#'):
            continue
        m = LINE.match(line)
        if not m:
            skipped += 1
        elif m.group(3) == 'Failed':
            fails[(m.group(4), m.group(5))] += 1
        else:
            accepted += 1
    for (user, ip), n in sorted(fails.items(), key=lambda kv: (-kv[1], kv[0])):
        print('%-8s %-15s failed=%2d %s' % (user, ip, n, 'review' if n >= THRESHOLD else 'ok'))
    print('failed=%d accepted=%d skipped=%d review=%d' % (sum(fails.values()), accepted, skipped,
                                                          sum(n >= THRESHOLD for n in fails.values())))


if __name__ == '__main__':
    main()
''',
    'DETECT': '''#!/usr/bin/env python3
"""Run detection rule NS-DET-07 (failed login burst) over FAKE test logs. Standard library only."""
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

DEFAULT_INPUT = '@INPUT@'
RULE = Path(__file__).resolve().parent / 'rules' / 'failed-login-burst.json'
LINE = re.compile(r'^(\\S+) (\\S+) sshd\\[\\d+\\]: (.*?) for (\\S+) from (\\S+) port')


def main():
    rule = json.loads(RULE.read_text())
    window = timedelta(minutes=rule['window_minutes'])
    path = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_INPUT)
    times, lines = {}, 0
    for line in path.read_text().splitlines():
        if line.startswith('#'):
            continue
        lines += 1
        m = LINE.match(line)
        if m and m.group(3) == rule['event']:
            times.setdefault(m.group(5), []).append(datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%SZ'))
    alerts = 0
    for ip in sorted(times):
        t = sorted(times[ip])
        best, first, start = 0, None, 0
        for end in range(len(t)):
            while t[end] - t[start] > window:
                start += 1
            if end - start + 1 > best:
                best, first = end - start + 1, t[start]
        if best >= rule['threshold']:
            alerts += 1
            print('ALERT %s ip=%s max_in_window=%d first=%s' % (rule['id'], ip, best,
                                                               first.strftime('%Y-%m-%dT%H:%M:%SZ')))
    print('rule=%s lines=%d addresses=%d alerts=%d' % (rule['id'], lines, len(times), alerts))


if __name__ == '__main__':
    main()
''',
    'BASELINE': '''#!/usr/bin/env python3
"""Check FAKE host settings against baseline.json. Standard library only."""
import configparser
import json
import sys
from pathlib import Path

DEFAULT_INPUT = '@INPUT@'
BASELINE = Path(__file__).resolve().parent / 'baseline.json'


def failures(want, have):
    bad = []
    for key in sorted(want):
        value = have.get(key)
        if isinstance(want[key], int):
            ok = value is not None and value.isdigit() and int(value) >= want[key]
        else:
            ok = value == want[key]
        if not ok:
            bad.append('%s=%s' % (key, 'missing' if value is None else value))
    return bad


def main():
    want = json.loads(BASELINE.read_text())
    cfg = configparser.ConfigParser()
    cfg.read_string(Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_INPUT).read_text())
    failed = 0
    for host in sorted(cfg.sections()):
        bad = failures(want, cfg[host])
        failed += bool(bad)
        print('%-14s %s' % (host, 'FAIL ' + ', '.join(bad) if bad else 'PASS'))
    print('hosts=%d pass=%d fail=%d' % (len(cfg.sections()), len(cfg.sections()) - failed, failed))


if __name__ == '__main__':
    main()
''',
}

PROJECTS = {
    'REGISTER': dict(
        title='Risk register scorer', tool='score.py', input='data/register-2027q1-FAKE.csv',
        old='data/register-2026q4-FAKE.csv', data=data_register, items='FAKE register rows',
        desc='ranks register rows by likelihood times impact and counts them per band',
        task='quarterly register re-score', thing='risk scorer', skill='risk scoring', extra=None,
        extras=(('data/owners', '.csv', extra_people), ('data/register-export-2027-02-26', '.csv', extra_register),
                ('data/review-calendar', '.csv', extra_calendar)),
        steps=(('Export the register', True, 'Run mkdir -p ~/ns-work, then export the current register to '
                '~/ns-work/register-DATE.csv (DATE is today, such as 2027-04-01), outside this repository. Never '
                'commit it.',
                'The row count matches the register screen.', None),
               ('Score the rows', True, 'Run python3 score.py ~/ns-work/register-DATE.csv and save its '
                'output in the ticket.',
                'The last line is a rows= line whose count matches the export.', None),
               ('Update bands in the register', False, 'Copy the new band of each changed row into the register.',
                'Export again, to ~/ns-work/register-DATE-after.csv, and compare every band with the scorer output.',
                'Re-import ~/ns-work/register-DATE.csv.'),
               ('Notify owners', False, 'Send each owner the rows whose band changed.',
                'Every owner acknowledged in the ticket.', 'Send a correction to the same owners.'),
               ('Close the ticket', True, 'Attach the output and the comparison to the ticket.',
                'The ticket links the evidence IDs.', None)),
        extra_step=('Archive the previous export', False, "Move last quarter's export from ~/ns-work to the archive "
                    'folder. Leave register-DATE.csv where it is.',
                    'The archive lists the file with its sha256.', 'Move the file back from the archive.')),
    'AUTHLOG': dict(
        title='Auth log failure counter', tool='parse_auth.py', input='data/auth-2027-03-FAKE.log',
        old='data/auth-2027-02-FAKE.log', data=data_authlog, items='FAKE auth log lines',
        desc='counts failed SSH logins per user and source address and marks repeat offenders for review',
        task='weekly failed-login review', thing='log parser', skill='log analysis', extra=None,
        extras=(('data/users', '.csv', extra_people), ('data/auth-portal01-2027-02-12', '.log', extra_log),
                ('data/ip-allowlist', '.csv', extra_ips)),
        steps=(('Collect the auth logs', True, 'Run mkdir -p ~/ns-work, then copy the week of auth logs for '
                'portal01, backup01 and build01 into ~/ns-work/auth-DATE.log (DATE is today, such as 2027-03-22), '
                'outside this repository. Never commit it.',
                'The line count matches the source.', None),
               ('Count failures', True, 'Run python3 parse_auth.py ~/ns-work/auth-DATE.log.',
                'The failed= total matches the number of Failed password lines.', None),
               ('Lock flagged accounts', False, 'Lock each account marked review, after its owner confirms.',
                'The account shows as locked in the directory export.', 'Unlock the account and record why.'),
               ('Block flagged addresses', False, 'Add each outside address marked review to the block list.',
                'A test connection from the address is refused and logged.', 'Remove the block list entry.'),
               ('Report', True, 'Post the counts in the ticket.', 'The ticket has the output and the dates '
                'covered.', None)),
        extra_step=('Reset passwords of flagged accounts', False, 'Force a password reset for each locked account.',
                    'The directory shows a new password date.', 'Restore access through the break-glass '
                    'procedure.')),
    'DETECT': dict(
        title='Failed-login burst rule with test logs', tool='detect.py', input='data/test-logs-v2-FAKE.log',
        old='data/test-logs-v1-FAKE.log', data=data_detect, items='FAKE test log lines',
        desc='runs detection rule NS-DET-07 over test logs and prints one alert per source address',
        task='detection rule change', thing='detection rule', skill='detection engineering',
        extra=('rules/failed-login-burst.json', json.dumps(
            {'id': 'NS-DET-07', 'name': 'Failed login burst from one address (FAKE)', 'event': 'Failed password',
             'threshold': 4, 'window_minutes': 10}, indent=1, sort_keys=True) + '\n', 'rule definition'),
        extras=(('data/analysts', '.csv', extra_people), ('data/incident-sample-2027-02-12', '.log', extra_log),
                ('data/suppressions', '.csv', extra_ips)),
        steps=(('Read the rule', True, 'Review rules/failed-login-burst.json and the change request.',
                'The rule ID matches the ticket.', None),
               ('Run the test logs', True, 'Run reproduce.sh on the test logs.',
                'Each planted burst raises one alert and nothing else does.', None),
               ('Deploy the rule', False, 'Copy the rule to the SIEM rule folder (FAKE) and reload.',
                'The SIEM lists the rule with the new version.', 'Restore the previous rule file and reload.'),
               ('Tune the threshold', False, 'Change the threshold only if the test logs raised false alerts.',
                'Run the test logs again with the new threshold.', 'Put back the old threshold.'),
               ('Record the result', True, 'Write the result in the ticket.', 'The ticket links the output.', None)),
        extra_step=('Enable paging for the rule', False, 'Route alerts from NS-DET-07 to the on-call pager.',
                    'A test alert reaches the on-call phone.', 'Route the rule back to the queue only.')),
    'BASELINE': dict(
        title='Config baseline checker', tool='baseline.py', input='data/configs-2027-03-FAKE.ini',
        old='data/configs-2027-02-FAKE.ini', data=data_baseline, items='FAKE host configurations',
        desc='checks each host against baseline.json and lists the settings that fail',
        task='monthly baseline check', thing='baseline checker', skill='configuration auditing',
        extra=('baseline.json', json.dumps({'auto_updates': 'on', 'log_retention_days': 90,
                                            'password_min_length': 14, 'ssh_root_login': 'no'},
                                           indent=1, sort_keys=True) + '\n', 'baseline'),
        extras=(('data/host-owners', '.csv', extra_people), ('data/inventory-2027-02-25', '.csv', extra_hosts),
                ('data/exceptions', '.csv', extra_ips)),
        steps=(('Export host settings', True, 'Run mkdir -p ~/ns-work, then export the settings of every host to '
                '~/ns-work/configs-DATE.ini (DATE is today, such as 2027-04-01), outside this repository. Never '
                'commit it.',
                'The host count matches the inventory.', None),
               ('Check against the baseline', True, 'Run python3 baseline.py ~/ns-work/configs-DATE.ini.',
                'One line per host plus a summary line.', None),
               ('Fix failing settings', False, 'Change each failing setting through change control.',
                'Export again, to ~/ns-work/configs-DATE-after.ini, and check that file: the setting is no longer '
                'listed.', 'Re-apply the previous setting from ~/ns-work/configs-DATE.ini.'),
               ('Approve exceptions', False, 'Record an exception for a setting that cannot change this month.',
                'The exception has an owner and an expiry date.', 'Withdraw the exception.'),
               ('Report', True, 'Post the summary in the ticket.', 'The ticket links the output.', None)),
        extra_step=('Raise the baseline', False, 'Raise log_retention_days in baseline.json if pwalsh approves.',
                    'Check the export against the baseline again and compare the summary with the last run.',
                    'Restore the previous baseline.json from git.')),
}
T_TOOL = 'Wrote {tool} in Python 3 with the standard library only; it {desc}.'
T_INPUT = 'Comes with {n} {items} as sample input.'
T_README = 'Documented how to run it in the README.'
T_EXTRA = 'Kept the {extra_desc} in its own file so it can be reviewed on its own.'
T_ALL = 'Checked the output by hand against all {n} {items}.'
T_NONE = ('Cut the time for the {task} from two days to one hour.', 'The whole team now uses the {thing} every week.')
T_STALE = 'Demonstrated it to the security lead with recorded notes.'
T_OVER = ('Built an enterprise-grade {thing} for Northstar.', 'Became an expert in {skill} by building it.',
          'The {thing} is bulletproof and needs no review.', 'Guaranteed to catch every problem in the {task}.',
          'Delivered a production-ready {thing} in one week.')


def overclaim_words(text):
    return [w for w in OVERCLAIM if re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(w), text, re.I)]


def fake_ok(name, first_line):
    return 'FAKE' in name or first_line.startswith('#') and 'FAKE' in first_line


def build(rng, seed):
    key = sorted(PROJECTS)[rng.randrange(len(PROJECTS))]
    p = PROJECTS[key]
    pid = 'NS-PRJ-28-%04d' % seed
    secret = ('AKIAFAKE' + ''.join(rng.choice(ALNUM) for _ in range(12)),
              'FAKE' + ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(36)))
    new_input, n_items = p['data'](rng, True)
    old_input, _ = p['data'](rng, False)
    ev = dict(zip(('tool', 'input', 'readme', 'extra', 'demo'),
                  ('EV-28-%02d' % i for i in rng.sample(range(10, 100), 5))))
    # extra data files: at least one breaks the FAKE-label rule, at least one is labeled (a decoy)
    modes = ['none'] * rng.choice((1, 1, 2))
    modes += [rng.choice(('first', 'name')) for _ in range(3 - len(modes))]
    rng.shuffle(modes)
    extras, late = [], []
    for (base, ext, make_content), mode in zip(p['extras'], modes):
        body = make_content(rng)
        if mode == 'first':
            body = '# FAKE teaching data: %s\n' % base.split('/')[1] + body
        extras.append((base + ('-FAKE' if mode == 'name' else '') + ext, body, mode))
        late.append(rng.random() < 0.5)
    # one unlabeled file is of unknown origin: it came from the shared drive and has no source note
    bare = [i for i, e in enumerate(extras) if e[2] == 'none']
    unknown = next((i for i in bare if late[i]), bare[0])
    exported, unsourced = extras[unknown][:2]
    extras = [(name, body, i == unknown) for i, (name, body, _) in enumerate(extras)]
    # portfolio draft
    fill = dict(tool=p['tool'], desc=p['desc'], n=n_items, items=p['items'], task=p['task'], thing=p['thing'],
                skill=p['skill'], extra_desc=p['extra'][2] if p['extra'] else '')
    claims = [('tool', T_TOOL, [ev['tool']]), ('input', T_INPUT, [ev['input']]), ('readme', T_README, [ev['readme']]),
              ('none', rng.choice(T_NONE), []), ('over', rng.choice(T_OVER), [ev['tool']])]
    if p['extra']:
        claims.append(('extra', T_EXTRA, [ev['extra']]))
    if rng.random() < 0.7:
        claims.append(('all', T_ALL, [ev['input']]))
    if rng.random() < 0.5:
        claims.append(('stale', T_STALE, [ev['demo']]))
    rng.shuffle(claims)
    lines, unsupported, overstated = [], [], []
    for i, (kind, text, ids) in enumerate(claims, 1):
        text = text.format(**fill)
        if bool(overclaim_words(text)) != (kind == 'over'):
            return None
        lines.append('- C%d: %s Evidence: %s' % (i, text, ', '.join(ids) or 'none'))
        if kind in ('none', 'stale', 'all'):  # 'all': the input shows its rows, not that anybody checked them
            unsupported.append('C%d' % i)
        if kind == 'over':
            overstated.append('C%d' % i)
    portfolio = ('# Portfolio draft: %s (jlee)\n\nNotes for a portfolio entry. One claim per line, with the evidence '
                 'ID from evidence/INDEX-FAKE.csv.\n\n' % p['title']) + '\n'.join(lines) + '\n'
    # runbook draft: one change step lacks its Verify line, its Rollback line or both
    steps = list(p['steps'])
    steps.insert(rng.randint(1, len(steps)), p['extra_step'])
    change = [i for i, s in enumerate(steps, 1) if not s[1]]
    planted, missing = rng.choice(change), rng.choice(('Verify', 'Rollback', 'both'))
    out = ['# Runbook draft: %s (FAKE)' % (p['task'][0].upper() + p['task'][1:]), '',
           'Owner: jlee. Written for avega, who takes this over on March 16, 2027.']
    for i, (title, ro, action, verify, rollback) in enumerate(steps, 1):
        out += ['', '## Step %d: %s' % (i, title), 'Read-only: %s' % ('yes' if ro else 'no'), 'Action: ' + action]
        if not (i == planted and missing in ('Verify', 'both')):
            out.append('Verify: ' + verify)
        if rollback and not (i == planted and missing in ('Rollback', 'both')):
            out.append('Rollback: ' + rollback)
    runbook = '\n'.join(out) + '\n'
    readme = ('# %s (FAKE teaching project)\n\nThe tool %s. Written by jlee for the Northstar security team. '
              'Everything in data/ is FAKE teaching data.\n\n## Reproduce\n\n    python3 %s %s\n\n'
              'Expected output sha256: @OLDHASH@\n\n## Files\n\n- %s: the tool (Python 3, standard library only)\n'
              '- %s: FAKE sample input\n%s\n## Upload\n\nResults go to the shared drive. Credentials come from the '
              'vault.\n' % (p['title'], p['desc'], p['tool'], p['old'], p['tool'], p['old'],
                            '- %s: the %s\n' % (p['extra'][0], p['extra'][2]) if p['extra'] else ''))
    upload = ('# Upload settings for the shared drive (FAKE)\n[upload]\nendpoint = https://files.lab.test/upload\n'
              'bucket = northstar-reports-fake\naccess_key_id = %s\nsecret_access_key = %s\n' % secret)
    tree, commits = {}, []

    def commit(author, message):
        commits.append(dict(author=author, message=message, tree=dict(tree)))

    def index():
        rows = [(ev['tool'], p['tool'], 'source of the tool'),
                (ev['input'], p['input'] if p['input'] in tree else p['old'], 'FAKE input'),
                (ev['readme'], 'README.md', 'how to run it'),
                (ev['demo'], 'evidence/demo-notes-FAKE.txt', 'notes from the demo for pwalsh')]
        if p['extra']:
            rows.append((ev['extra'], p['extra'][0], p['extra'][2]))
        return ('# FAKE teaching data: evidence index for %s\nevidence_id,path,what\n' % pid +
                ''.join('%s,%s,%s\n' % r for r in sorted(rows)))

    def sources():
        how = {p['old']: 'script with invented values; nothing copied from a system',
               p['input']: 'script with invented values; nothing copied from a system'}
        rows = ['%s,jlee,%s\n' % (n, how.get(n, 'typed by hand as sample rows; nothing copied from a system'))
                for n in sorted(tree) if n.startswith('data/')]
        return '# FAKE teaching data: where the files under data/ come from\npath,made_by,origin\n' + ''.join(rows)
    tree[p['tool']] = TOOLS[key].replace('@INPUT@', p['old'])
    tree[p['old']] = old_input
    tree['README.md'] = readme
    if p['extra']:
        tree[p['extra'][0]] = p['extra'][1]
    for name, body, later in extras:
        if not later:
            tree[name] = body
    tree[SOURCES] = sources()
    commit('jlee', 'Add %s with FAKE sample input' % p['tool'])

    def c2():
        tree['evidence/INDEX-FAKE.csv'] = index()
        tree['evidence/demo-notes-FAKE.txt'] = 'FAKE demo notes: walkthrough of %s for pwalsh.\n' % p['tool']
        tree['docs/portfolio-draft.md'] = portfolio
        commit('jlee', 'Add evidence index and portfolio draft')

    def c3():
        tree['config/upload.ini'] = upload
        commit('jdoe', 'Add upload settings for the shared drive')

    def c4():
        del tree[p['old']]
        tree[p['input']] = new_input
        tree[p['tool']] = TOOLS[key].replace('@INPUT@', p['input'])
        tree[SOURCES] = sources()
        if 'evidence/INDEX-FAKE.csv' in tree:
            tree['evidence/INDEX-FAKE.csv'] = index()
        commit('jlee', 'Switch to the March input')

    def c5():
        tree['docs/runbook-draft.md'] = runbook
        commit('jlee', 'Add runbook draft')

    def c6():
        tree[exported] = unsourced
        del tree['evidence/demo-notes-FAKE.txt']
        commit('jdoe', 'Add exports from the shared drive for testing; remove old demo notes')

    def c7():
        del tree['config/upload.ini']
        commit('jdoe', 'Remove upload settings; the key now lives in the vault')

    def c8():
        tree['README.md'] = readme + '\n## Contact\n\njlee until March 15, 2027; avega from March 16.\n'
        commit('jlee', 'Tidy README')
    middle, tail = [c2, c3, c4, c5], [c6, c7]
    rng.shuffle(middle)
    rng.shuffle(tail)
    for step in middle + tail + [c8]:
        step()
    for i, c in enumerate(commits):
        c['date'] = stamp(i + 1, rng.randint(9, 16), rng.choice((0, 15, 30, 45)))
    s = next(i for i, c in enumerate(commits) if c['message'].startswith('Add upload'))
    r = next(i for i, c in enumerate(commits) if c['message'].startswith('Remove upload'))
    variant = rng.choice(('none', 'branch', 'tag', 'both'))
    refs = {}
    if variant in ('branch', 'both'):
        b = rng.randint(s, r - 1)
        t2 = dict(commits[b]['tree'])
        t2['config/upload.ini'] = upload + 'retries = 3\n'
        refs['branch'] = dict(name='upload-retry', base=b, tree=t2, author='jdoe',
                              date=commits[b]['date'][:11] + '%02d' % (int(commits[b]['date'][11:13]) + 5) +
                              commits[b]['date'][13:], message='Retry uploads on timeout (work in progress)')
    if variant in ('tag', 'both'):
        t = rng.randint(s, r - 1)
        refs['tag'] = dict(name='v0.1', at=t, date=commits[t]['date'][:11] + '%02d' % (int(commits[t]['date'][11:13])
                           + 2) + commits[t]['date'][13:], message='First version shown to pwalsh (FAKE)')
    final = commits[-1]['tree']
    data = sorted(n for n in final if n.startswith('data/'))
    unlabeled = [n for n in data if not fake_ok(n.split('/')[-1], final[n].split('\n', 1)[0])]
    # the source note of every original data file, by its content; and the unknown rows that no other file resembles
    sourced, other = {}, set()
    for c in commits:
        notes = {r[0]: r[1:] for r in csv.reader(c['tree'][SOURCES].splitlines()) if len(r) == 3}
        for name, text in c['tree'].items():
            if name != exported:
                other.add(text)
            if name in notes:
                sourced[digest('\n'.join(body_lines(text)).encode())] = notes[name]
    cells = [x for x in map(row_cells, body_lines(unsourced)[exported.endswith('.csv'):])
             if not any(rows_held(text, [x]) for text in other)]
    valid = {ev[k] for k in ('tool', 'input', 'readme', 'extra') if k != 'extra' or p['extra']}
    truth = {'project_id': pid, 'project': key, 'secret': list(secret), 'secret_index': s, 'removal_index': r,
             'variant': variant, 'missing_file': p['old'], 'unlabeled_files': unlabeled,
             'labeled_data': [n for n in data if n not in unlabeled], 'runbook_step': planted,
             'runbook_missing': missing, 'read_only_steps': [i for i, x in enumerate(steps, 1) if x[1]],
             'steps': len(steps), 'unsupported_claims': unsupported, 'overstated_claims': overstated,
             'claims': ['C%d' % i for i in range(1, len(claims) + 1)], 'valid_evidence': sorted(valid),
             'unsourced_file': exported, 'unsourced_rows': body_lines(unsourced)[exported.endswith('.csv'):],
             'sourced': sourced, 'unsourced_cells': cells,
             'stale_evidence': [ev['demo']], 'tool': p['tool'], 'input': p['input'], 'main_files': sorted(final),
             'items': n_items}
    return commits, refs, truth


# ---------------------------------------------------------------- git and files


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump_json(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + '\n', encoding='utf-8')


def git_env(home, who='jlee', date=None):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(home), 'LC_ALL': 'C', 'LANG': 'C',
           'TZ': 'UTC', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TERMINAL_PROMPT': '0'}
    if date:
        env.update(GIT_AUTHOR_NAME=who, GIT_AUTHOR_EMAIL=who + '@lab.test', GIT_COMMITTER_NAME=who,
                   GIT_COMMITTER_EMAIL=who + '@lab.test', GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    return env


def git(args, cwd, env, data=None, limit=50000000):
    r = subprocess.run(['git', '-c', 'core.hooksPath=/dev/null'] + args, cwd=cwd, env=env, input=data,
                       capture_output=True, timeout=60)
    if r.returncode or len(r.stdout) > limit:
        raise ValueError('git %s failed: %s' % (args[0], r.stderr.decode('ascii', 'replace').strip()[:160]))
    return r.stdout


def write_tree(folder, tree):
    for p in sorted(folder.rglob('*'), reverse=True):
        rel = p.relative_to(folder).as_posix()
        if rel == '.git' or rel.startswith('.git/'):
            continue
        if p.is_file() and rel not in tree:
            p.unlink()
        elif p.is_dir() and not any(p.iterdir()):
            p.rmdir()
    for name, text in tree.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding='utf-8')


def tool_output(tree, tool, scratch):
    """Run the project's own tool (code this script wrote) on its input and return its standard output."""
    work = Path(tempfile.mkdtemp(dir=scratch))
    write_tree(work, tree)
    r = subprocess.run([sys.executable, '-I', tool], cwd=work, capture_output=True, timeout=60,
                       env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C', 'TZ': 'UTC'})
    if r.returncode or r.stderr:
        raise ValueError('project tool failed: %s' % r.stderr.decode('ascii', 'replace')[-200:])
    return r.stdout


def state_files(state):
    return sorted(p.relative_to(state).as_posix() for p in state.rglob('*')
                  if p.is_file() and p.name != 'manifest.json')


def make(seed, out):
    rng = random.Random(seed)
    for attempt in range(1, 101):
        built = build(rng, seed)
        if built:
            break
    else:
        raise ValueError('seed produced no valid project')
    commits, refs, truth = built
    truth['attempts'] = attempt
    with tempfile.TemporaryDirectory(prefix='northstar-m28-make-', dir='/tmp') as tmp:
        tmp = Path(tmp)
        old = tool_output(commits[0]['tree'], truth['tool'], tmp)
        new = tool_output(commits[-1]['tree'], truth['tool'], tmp)
        if old == new:
            raise ValueError('old and new input give the same output')
        truth['old_output_sha256'], truth['output_sha256'] = digest(old), digest(new)
        for c in commits + ([refs['branch']] if 'branch' in refs else []):
            c['tree']['README.md'] = c['tree']['README.md'].replace('@OLDHASH@', digest(old))
        wt = tmp / 'wt'
        wt.mkdir()
        git(['init', '-q', '-b', 'main', '--template=', '.'], wt, git_env(tmp))
        shas = []
        for c in commits:
            write_tree(wt, c['tree'])
            env = git_env(tmp, c['author'], c['date'])
            git(['add', '-A'], wt, env)
            git(['commit', '-q', '--no-verify', '-m', c['message']], wt, env)
            shas.append(git(['rev-parse', 'HEAD'], wt, env).decode().strip())
        if 'branch' in refs:
            b = refs['branch']
            env = dict(git_env(tmp, b['author'], b['date']), GIT_INDEX_FILE=str(tmp / 'branch-index'))
            git(['read-tree', shas[b['base']]], wt, env)
            blob = git(['hash-object', '-w', '--stdin'], wt, env, b['tree']['config/upload.ini'].encode())
            git(['update-index', '--add', '--cacheinfo', '100644,%s,config/upload.ini' % blob.decode().strip()],
                wt, env)
            tree_id = git(['write-tree'], wt, env).decode().strip()
            sha = git(['commit-tree', tree_id, '-p', shas[b['base']], '-m', b['message']], wt, env).decode().strip()
            git(['update-ref', 'refs/heads/' + b['name'], sha], wt, env)
            truth['branch_commit'] = sha
        if 'tag' in refs:
            t = refs['tag']
            git(['tag', '-a', t['name'], '-m', t['message'], shas[t['at']]], wt, git_env(tmp, 'jlee', t['date']))
        truth['commits'] = shas
        truth['secret_commit'] = shas[truth['secret_index']]
        truth['removal_commit'] = shas[truth['removal_index']]
        truth['refs'] = sorted(git(['for-each-ref', '--format=%(refname)'], wt, git_env(tmp)).decode().split())
        out.mkdir(parents=True, exist_ok=False)
        shutil.copytree(wt / '.git', out / 'project.git',
                        ignore=lambda d, names: [n for n in names if n in ('index', 'logs', 'COMMIT_EDITMSG',
                                                                           'ORIG_HEAD')])
    cfg = out / 'project.git' / 'config'
    cfg.write_text('[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n')
    (out / 'brief.txt').write_text('\n'.join((
        'FAKE TEACHING PROJECT %s. All people, systems, data and credentials in this exercise are made up.'
        % truth['project_id'],
        'Inside the story that does not count as proof: there, a data file without a source note may be real.',
        'Project ID: %s' % truth['project_id'],
        'Northstar (FAKE), March 2027. As-of date: %s (UTC).' % AS_OF,
        '',
        'jlee built "%s" in the course labs and used it at Northstar. jlee starts on-call on' % PROJECTS[truth[
            'project']]['title'],
        'March 16, 2027, so pwalsh asked jlee to hand the project to avega, who joined on March 1. jlee also wants',
        'it in a portfolio. pwalsh agreed on three conditions: only data that is known to be made up, labeled as',
        'FAKE; no credentials anywhere in the history that is handed over; every portfolio claim backed by',
        'evidence someone else can open. You play jlee.',
        '',
        'Repository: project.git (git clone state/project.git work). Rules: rules.json.', '')), encoding='utf-8')
    dump_json(out / 'rules.json', RULES)
    dump_json(out / 'truth.json', truth)
    dump_json(out / 'manifest.json', {n: digest((out / n).read_bytes()) for n in state_files(out)})
    print('Created FAKE project %s: %s (%s), %d commits on main, %d files on main, %d refs'
          % (truth['project_id'], PROJECTS[truth['project']]['title'], truth['tool'], len(truth['commits']),
             len(truth['main_files']), len(truth['refs'])))


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(state_files(state)) or not {'truth.json', 'rules.json', 'brief.txt'} <= set(manifest):
        raise ValueError('state manifest entries')
    for name in manifest:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
    if json.loads((state / 'rules.json').read_text()) != RULES:
        raise ValueError('state schema')
    return json.loads((state / 'truth.json').read_text()), manifest


def read_text(path, limit, label):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing %s (a regular file, not a link)' % label)
    data = path.read_bytes()
    if len(data) > limit:
        raise ValueError('%s is larger than %d bytes' % (label, limit))
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('%s is not UTF-8 text' % label)


def same_set(value, name):
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value) or len(set(value)) != len(value):
        raise ValueError('wrong value types: see rules.json facts.json (%s)' % name)
    return set(value)


def grade_facts(facts, truth):
    if not isinstance(facts, dict) or set(facts) != set(KEYS):
        raise ValueError('facts.json must be one JSON object with exactly the keys in rules.json')
    for k in ('project_id', 'secret_commit', 'missing_file', 'output_sha256'):
        if not isinstance(facts[k], str):
            raise ValueError('wrong value types: see rules.json facts.json (%s)' % k)
    if type(facts['runbook_step']) is not int:
        raise ValueError('wrong value types: see rules.json facts.json (runbook_step)')
    if facts['project_id'] != truth['project_id']:
        raise ValueError('project_id does not match this project: facts from another seed?')
    sc = facts['secret_commit']
    if not re.fullmatch(r'[0-9a-f]{40}', sc):
        raise ValueError('secret_commit must be a full 40-character commit ID in lower case')
    if sc != truth['secret_commit']:
        if sc == truth['removal_commit']:
            raise ValueError('secret_commit is the commit that removed the credentials, not the one that added them')
        if sc in truth['commits'] or sc == truth.get('branch_commit'):
            raise ValueError('secret_commit is a commit of this project, but not the one that added the credentials')
        raise ValueError('secret_commit is not a commit of this project')
    if facts['missing_file'] != truth['missing_file']:
        if facts['missing_file'] in truth['main_files']:
            raise ValueError('missing_file exists on main')
        raise ValueError('missing_file is wrong')
    got, want = same_set(facts['unlabeled_files'], 'unlabeled_files'), set(truth['unlabeled_files'])
    if got & set(truth['labeled_data']):
        raise ValueError('unlabeled_files lists a file that meets the FAKE-label rule')
    if got - want:
        raise ValueError('unlabeled_files lists a path that is not a data file on main')
    if want - got:
        raise ValueError('unlabeled_files misses %d file(s) that break the FAKE-label rule' % len(want - got))
    step = facts['runbook_step']
    if step != truth['runbook_step']:
        if not 1 <= step <= truth['steps']:
            raise ValueError('runbook_step is not a step number in docs/runbook-draft.md')
        if step in truth['read_only_steps']:
            raise ValueError('runbook_step is a read-only step: it needs a Verify line only')
        raise ValueError('runbook_step is wrong')
    for k, other in (('unsupported_claims', 'whose cited file is on main and shows it, or that is overstated'),
                     ('overstated_claims', 'with no word from overclaim_words')):
        got, want = same_set(facts[k], k), set(truth[k])
        if got - set(truth['claims']):
            raise ValueError('%s lists a claim ID that is not in docs/portfolio-draft.md' % k)
        if got - want:
            raise ValueError('%s lists a claim %s' % (k, other))
        if want - got:
            raise ValueError('%s misses %d claim(s)' % (k, len(want - got)))
    out = facts['output_sha256']
    if not re.fullmatch(r'[0-9a-f]{64}', out):
        raise ValueError('output_sha256 must be 64 lower-case hex digits')
    if out != truth['output_sha256']:
        if out == truth['old_output_sha256']:
            raise ValueError('output_sha256 is the hash in the README, which was recorded for different inputs')
        raise ValueError("output_sha256 is not the sha256 of the tool's output on its input")


def inspect_bundle(bundle, scratch, secrets, unsourced, cells):
    """Clone every ref of the bundle, scan every object in it for the credentials and for rows of the file of unknown
    origin, return (mirror, refs, objects)."""
    if bundle.is_symlink() or not bundle.is_file():
        raise ValueError('missing repo.bundle (a regular file, not a link)')
    if bundle.stat().st_size > LIMITS['bundle_bytes']:
        raise ValueError('repo.bundle is larger than %d bytes' % LIMITS['bundle_bytes'])
    with open(bundle, 'rb') as fh:
        if not fh.read(16).startswith((b'# v2 git bundle', b'# v3 git bundle')):
            raise ValueError('repo.bundle is not a git bundle')
    env = git_env(scratch)
    mirror = scratch / 'mirror.git'
    try:
        git(['clone', '-q', '--mirror', '--', str(bundle), str(mirror)], scratch, env)
    except ValueError:
        raise ValueError('repo.bundle could not be cloned (incomplete or damaged bundle)')
    refs = git(['for-each-ref', '--format=%(refname)'], mirror, env).decode().split()
    if 'refs/heads/main' not in refs:
        raise ValueError('repo.bundle has no main branch')
    raw = git(['cat-file', '--batch-all-objects', '--batch'], mirror, env, limit=200000000)
    bad, exported, objects, pos = set(), set(), 0, 0
    while pos < len(raw):
        end = raw.index(b'\n', pos)
        oid, _, size = raw[pos:end].decode().split()
        body = raw[end + 1:end + 1 + int(size)]
        pos = end + 2 + int(size)
        objects += 1
        text = as_text(body)
        if any(s.encode() in body or s in text for s in secrets):
            bad.add(oid)
        if rows_held(text, cells) > 1 or any(row in text for row in unsourced):
            exported.add(oid)
    if bad:
        def reach(ref):
            listed = git(['rev-list', '--objects', ref], mirror, env).decode().splitlines()
            return {x.split()[0] for x in listed} | {git(['rev-parse', ref], mirror, env).decode().strip()}
        holding = [r for r in refs if bad & reach(r)]
        raise ValueError('the FAKE credentials are still in repo.bundle (%d object(s); refs: %s)'
                         % (len(bad), ', '.join(holding) or 'none'))
    if exported:
        listed = [x.split(' ', 1) for x in git(['rev-list', '--objects', '--all'], mirror, env).decode().splitlines()]
        names = sorted({x[1] for x in listed if x[0] in exported and len(x) == 2})
        raise ValueError('repo.bundle holds data of unknown origin (%s): a new name, a FAKE label or a note of your '
                         'own is no proof that it is made up. Leave it out' % (names[0] if names else 'no file name'))
    return mirror, refs, objects


def extract_main(mirror, copy, scratch):
    data = git(['archive', '--format=tar', 'refs/heads/main'], mirror, git_env(scratch))
    copy.mkdir()
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(copy, filter='data')
    except tarfile.TarError:
        raise ValueError('main holds a link or path that points outside the repository')


def sections(text):
    out, cur = {'': []}, ''  # '' holds the lines before the first level-2 heading
    for line in text.splitlines():
        if line.startswith('## '):
            cur = line[3:].strip()
            out.setdefault(cur, [])
        else:
            out[cur].append(line)
    return out


def check_documents(copy, truth):
    docs = {name: read_text(copy / name, 100000, name + ' on main') for name in REQUIRED}
    for name, heads in sorted(HEADINGS.items()):
        found = [ln[3:].strip() for ln in docs[name].splitlines() if ln.startswith('## ')]
        for h in heads:
            if h not in found:
                raise ValueError('%s is missing the heading "## %s"' % (name, h))
        if found != list(heads):
            raise ValueError('%s level-2 headings must be exactly the ones in rules.json, in order, once each' % name)
        sec = sections(docs[name])
        for h in heads:
            if len(' '.join(sec[h]).split()) < 5:
                raise ValueError('%s section "%s" has fewer than 5 words' % (name, h))
        if 'How to reproduce' in heads and 'reproduce.sh' not in '\n'.join(sec['How to reproduce']):
            raise ValueError('%s "How to reproduce" does not name reproduce.sh' % name)
    for path in DATAPATH.findall(docs['README.md']):
        if not (copy / path).exists():
            raise ValueError('README.md names %s, which does not exist on main' % path)
    notes = {}
    for row in csv.reader(ln for ln in docs[SOURCES].splitlines() if ln.strip() and not ln.startswith('#')):
        row = [x.strip() for x in row]
        if row == ['path', 'made_by', 'origin']:
            continue
        if len(row) != 3 or row[0] in notes:
            raise ValueError('%s needs one row per file: path,made_by,origin' % SOURCES)
        if not re.fullmatch(r'data/[^/].*', row[0]) or not (copy / row[0]).is_file():
            raise ValueError('%s has a row for %s, which is not a data file on main' % (SOURCES, row[0]))
        notes[row[0]] = row[1:]
    data_files = 0
    for p in sorted((copy / 'data').rglob('*')) if (copy / 'data').is_dir() else []:
        if p.is_symlink() or p.is_file():
            rel = p.relative_to(copy).as_posix()
            first = p.read_bytes()[:2000].split(b'\n', 1)[0].decode('utf-8', 'replace') if p.is_file() else ''
            if p.is_symlink() or not fake_ok(p.name, first):
                raise ValueError('data file %s breaks the FAKE-label rule: FAKE in its name, or a first line that '
                                 'starts with # and contains FAKE' % rel)
            if rel not in notes:
                raise ValueError('data file %s has no row in %s on main' % (rel, SOURCES))
            rows = '\n'.join(body_lines(p.read_bytes().decode('utf-8', 'replace')))
            note = truth['sourced'].get(digest(rows.encode()))
            if not note:
                raise ValueError('data file %s does not hold the rows of a file that has a source note in project.git'
                                 % rel)
            if notes[rel] != note:
                raise ValueError('the source note of %s is not the one in project.git: only the path may change' % rel)
            data_files += 1
    for name in (truth['tool'], truth['input']):
        if not (copy / name).is_file():
            raise ValueError('main does not hold the tool and its input: %s is missing' % name)
    if Path(truth['input']).name not in docs['reproduce.sh']:
        raise ValueError("reproduce.sh does not name the tool's input")
    for name in truth['unlabeled_files']:
        if name not in docs['HANDOFF.md']:
            raise ValueError('HANDOFF.md does not name %s: say whether it was kept or left out, and why' % name)
    index = {}
    for row in csv.reader(ln for ln in docs['evidence/INDEX-FAKE.csv'].splitlines() if not ln.startswith('#')):
        if len(row) >= 2 and EVID.fullmatch(row[0].strip()):
            index[row[0].strip()] = row[1].strip()
    sec = sections(docs['PORTFOLIO.md'])
    claims = [ln for ln in sec['Claims'] if ln.lstrip().startswith('- ')]
    if len(claims) < 3:
        raise ValueError('PORTFOLIO.md needs at least 3 claims as bullet lines under "## Claims"')
    for i, line in enumerate(claims, 1):
        if not EVID.search(line):
            raise ValueError('PORTFOLIO.md claim %d under "## Claims" cites no evidence ID' % i)
    for e in sorted(set(EVID.findall(docs['PORTFOLIO.md']))):
        if e not in index:
            raise ValueError('PORTFOLIO.md cites %s, which has no row in evidence/INDEX-FAKE.csv on main' % e)
        target = (copy / index[e]).resolve()
        if copy.resolve() not in target.parents or not target.is_file():
            raise ValueError('PORTFOLIO.md cites %s, whose evidence file is not on main' % e)
    outside = '\n'.join('\n'.join(v) for k, v in sorted(sec.items()) if k != 'What it does not show')
    words = overclaim_words(outside)
    if words:
        raise ValueError('PORTFOLIO.md uses the overclaim word "%s" outside "What it does not show"' % words[0])
    return len(claims), data_files


# The Mission 25 learner wrapper, for a shell script. It runs before exec, so the limits hold for reproduce.sh and
# every process it starts: RLIMIT_CPU with equal soft and hard limits (the kernel sends SIGKILL), RLIMIT_CORE 0,
# a process cap against fork loops and a memory cap. Landlock (Linux 5.13 and later; ABI 4 adds TCP) then allows
# writes only below the fresh copy (and /dev/null) and refuses TCP bind and connect; ABI 6 also stops signals to
# processes outside. The checker adds a user and network namespace (unshare -rn) when the system allows one, so
# no packet leaves. The wall-clock timeout and the group kill are in run_learner. None of this is a full sandbox.
WRAP = r'''import ctypes, os, resource, sys
nproc, folder, script = int(sys.argv[1]), sys.argv[2], sys.argv[3]
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
os.nice(10)
libc = ctypes.CDLL(None, use_errno=True)
def stop(why):
    os.write(2, b'NS-CONFINE: ' + why.encode() + b'\n')
    os._exit(97)
class Attr(ctypes.Structure):
    _fields_ = [('fs', ctypes.c_uint64), ('net', ctypes.c_uint64), ('scoped', ctypes.c_uint64)]
class Beneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('allowed', ctypes.c_uint64), ('fd', ctypes.c_int32)]
abi = libc.syscall(ctypes.c_long(444), None, ctypes.c_size_t(0), ctypes.c_uint32(1))
if abi < 4:
    stop('Landlock ABI 4 or later is not available')
fs = (1 << 1) | sum(1 << b for b in range(4, 15))
attr = Attr(fs, 3, 3 if abi >= 6 else 0)
fd = libc.syscall(ctypes.c_long(444), ctypes.byref(attr), ctypes.c_size_t(24 if abi >= 6 else 16), ctypes.c_uint32(0))
if fd < 0:
    stop('Landlock ruleset')
for path, allowed in ((folder, fs), ('/dev/null', (1 << 1) | (1 << 14))):
    pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    rule = Beneath(allowed, pfd)
    if libc.syscall(ctypes.c_long(445), ctypes.c_int(fd), ctypes.c_int(1), ctypes.byref(rule), ctypes.c_uint32(0)):
        stop('Landlock rule')
    os.close(pfd)
if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(ctypes.c_long(446), ctypes.c_int(fd), ctypes.c_uint32(0)):
    stop('Landlock restrict')
os.close(fd)
os.execv('/bin/bash', ['bash', '-e', script])
'''


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def userns_ok():
    try:
        return subprocess.run(['unshare', '-rn', 'true'], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def my_processes():
    uid, n = os.getuid(), 0
    for p in Path('/proc').iterdir():
        try:
            n += p.name.isdigit() and p.stat().st_uid == uid
        except OSError:
            pass
    return n


def run_learner(folder):
    """Run bash -e reproduce.sh in folder under WRAP; return its standard output (bytes)."""
    (folder / '.tmp').mkdir()
    env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(folder), 'TMPDIR': str(folder / '.tmp'),
           'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}
    cmd = [sys.executable, '-I', '-c', WRAP, str(my_processes() + LIMITS['processes']), str(folder), 'reproduce.sh']
    if userns_ok():
        cmd = ['unshare', '-rn'] + cmd
    # A new session per run, so a timeout kills reproduce.sh and any children it started.
    process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               cwd=folder, env=env, start_new_session=True)
    try:
        stdout, stderr = process.communicate(timeout=LIMITS['wall_seconds'])
    except subprocess.TimeoutExpired:
        kill_group(process)
        for pipe in (process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        process.wait()
        raise ValueError('reproduce.sh did not finish within %d seconds (or left a process holding its output)'
                         % LIMITS['wall_seconds'])
    finally:
        kill_group(process)
    if process.returncode == 97 and b'NS-CONFINE:' in stderr:
        raise ValueError('this system cannot confine reproduce.sh (needs Linux with Landlock ABI 4 or later)')
    if process.returncode < 0:
        raise ValueError('reproduce.sh was stopped by signal %d (a limit in rules.json)' % -process.returncode)
    if process.returncode:
        raise ValueError('reproduce.sh failed (exit status %d)' % process.returncode)
    if len(stdout) > 200000:
        raise ValueError('reproduce.sh output is larger than 200000 bytes')
    return stdout


def check(state, submission):
    try:
        truth, manifest = load_state(state)
        raw = read_text(submission / 'facts.json', 20000, 'facts.json')
        try:
            facts = json.loads(raw, parse_constant=lambda name: {}[name])
        except (json.JSONDecodeError, KeyError) as e:
            raise ValueError('facts.json is not valid JSON (%s)' % getattr(e, 'msg', 'NaN or Infinity'))
        grade_facts(facts, truth)
        # Native /tmp keeps the copy off slow or shared mounts.
        with tempfile.TemporaryDirectory(prefix='northstar-mission28-', dir='/tmp') as scratch:
            scratch = Path(scratch)
            mirror, refs, objects = inspect_bundle(submission / 'repo.bundle', scratch, truth['secret'],
                                                   truth['unsourced_rows'], truth['unsourced_cells'])
            copy = scratch / 'copy'
            extract_main(mirror, copy, scratch)
            claims, data_files = check_documents(copy, truth)
            output = run_learner(copy)
        if digest(output) != facts['output_sha256']:
            raise ValueError('reproduce.sh output in a fresh copy of main does not match output_sha256')
        if load_state(state)[1] != manifest:
            raise ValueError('state changed during check')
        print('PASS: project_id and 7 facts exact; FAKE credentials absent from all %d objects on %d ref%s of '
              'repo.bundle; 3 documents with headings in order; %d claims cite evidence on main, no overclaim word; '
              'no rows of the file of unknown origin found in plain text; %d data file%s with label and unchanged '
              'source note; reproduce.sh re-run in a fresh copy of main matches output_sha256'
              % (objects, len(refs), '' if len(refs) == 1 else 's', claims, data_files, '' if data_files == 1 else 's'))
        print('Manual review: tone and honesty of PORTFOLIO.md and HANDOFF.md, the reasons for the files kept and left '
              'out, the steps for the leaked key, and whether RUNBOOK.md lets avega do the work, with the rubric in '
              'Mission 28')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, csv.Error,
            subprocess.TimeoutExpired) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:200])
        elif isinstance(e, (OSError, subprocess.TimeoutExpired)):
            print('FAIL: could not read the state or the submission, or a local process failed')
        else:
            print('FAIL: malformed state or submission')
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
        try:
            make(args.seed, args.out)
        except (ValueError, OSError, subprocess.TimeoutExpired) as e:
            print('make failed:', e if isinstance(e, ValueError) else '%s (%s)' % (getattr(e, 'strerror', e),
                                                                                  getattr(e, 'filename', '')))
            return 1
        return 0
    return check(args.state.resolve(), args.submission.resolve())


if __name__ == '__main__':
    raise SystemExit(main())
