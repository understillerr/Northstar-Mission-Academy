# Mission 28: Turn your best work into a reproducible handoff and an honest portfolio

Module 28: Professional practice and portfolio

## Briefing

It is March 15, 2027 (UTC). Jordan Lee (`jlee`) is tier 3 on Northstar's new written on-call rotation from tomorrow, so Pat Walsh (`pwalsh`) has asked Jordan to hand one of Jordan's tools to Ana Vega (`avega`), the junior analyst who joined on March 1. Jordan also wants the same project in a portfolio. Pat agreed on three conditions: only FAKE data, labeled as FAKE; no credentials anywhere in the history that leaves Northstar; and every portfolio claim backed by evidence that someone else can open. You play Jordan. These people, systems, data rows and credentials are teaching data, not real systems or records.

Each exercise seed generates one FAKE finished project as a real git repository, with fixed identities and dates. It is one of four course-style tools: a risk register scorer, an auth log failure counter, a failed-login detection rule with its test logs, or a config baseline checker. Like most projects finished in a hurry, it has problems you have to find.

- Joe Doe (`jdoe`) committed FAKE upload credentials and deleted them a few days later, so they are gone from the tip of main but still in the history, and in some seeds also on a second branch or under a tag.
- The README's reproduce command names a file that no longer exists, and the expected hash it prints belongs to that old file.
- Some data files look real and carry no FAKE label.
- The runbook draft has a step that changes something but has no verification line or no rollback line.
- The portfolio draft has claims that cite no evidence, or evidence that has since been deleted, and one claim that overstates.

Some things only look wrong: a data file labeled in its first line instead of its name, a claim that says "all" because it really checked all the rows, read-only runbook steps with no rollback.

You hand in two files. `repo.bundle` is your cleaned repository: no trace of the credentials on any branch or tag, every data file labeled, a README that works, and four files at the root of main: `HANDOFF.md` for Ana, `RUNBOOK.md`, `PORTFOLIO.md` and `reproduce.sh`. `facts.json` records what you found: the commit that added the credentials, the missing file, the unlabeled files, the broken runbook step, the unsupported and overstated claims, and the sha256 of the output of `reproduce.sh`. The checker grades the facts exactly, scans every object in your bundle for the credentials, checks the documents' headings and the portfolio's evidence, and then does what Ana will do on day one: it runs your `reproduce.sh` in a fresh copy of main and compares the output with the hash you recorded. It cannot tell whether your handoff is clear or your portfolio is honest in tone. That part is yours, with the rubric in Check your work.

## Before you start

Complete Lessons 28.1 to 28.5. The runbook and the handoff use [Tickets, collaboration and runbooks](28-01_runbooks.md) (Lesson 28.1); the portfolio uses [Building a portfolio](28-03_portfolio.md) (Lesson 28.3), where a planted FAKE key is found in history and the history is rebuilt clean, and the evidence-first scoring in [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4). [Staying current and knowing your limits](28-02_continuous-learning.md) (Lesson 28.2) and [Job search and interviews](28-05_job-search.md) (Lesson 28.5) are where honest claims get used next. From earlier modules you need the handoff note from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6), reproducibility from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) and [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8), commits, branches and tags from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7), and why a deleted secret is still a leaked secret from [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5).

You need Python 3 and git; the Mission script uses the standard library only and installs nothing. Task 5 also checks your `reproduce.sh` with ShellCheck, installed in [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2); if you skipped that install, that one check is optional. It was tested on November 13, 2026 on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3, git 2.43.0, ShellCheck 0.9.0 and util-linux 2.39.3, which provides `unshare`; other systems were not tested. With a newer git, some messages and the decorations in `git log` may look different; commit IDs do not change, because `make` fixes identities and dates and ignores your own git settings.

`check` runs your `reproduce.sh` only under Landlock ABI 4 or later, so check your kernel before the tasks. Landlock is a Linux feature that lets a program lock itself down (more after the listing), and its ABI number is the version of that feature the kernel offers: version 4, added in Linux 6.7, is the first that can refuse TCP connections. The one-liner below asks the kernel directly, through system call 444 (`landlock_create_ruleset`) with the flag that returns the version, so it needs no extra tool. It prints the ABI number (7 on the tested WSL2 kernel):

**Linux**

```bash
# Ask the kernel which Landlock ABI version it offers, through system call 444; print the version, or the error if there is none
python3 -c 'import ctypes; c = ctypes.CDLL(None, use_errno=True); v = c.syscall(444, None, 0, 1); print("Landlock ABI", v) if v > 0 else print("no Landlock (errno %d)" % ctypes.get_errno())'
```

```text
Landlock ABI 7
```

If it prints a number below 4 or `no Landlock`, use the route in If your computer can't run a VM from the start. On a system that does not let an ordinary user create namespaces (stock Ubuntu 24.04 desktops and servers can restrict this through AppArmor; `unshare -rn true; echo $?` prints 0 where it is allowed, as on the tested WSL2), `check` still runs your script under Landlock but without the network namespace, so it is less confined; the paragraph after the listing says what that leaves open.

Unlike Mission 27's checker, this one runs code you wrote: your `reproduce.sh`. How it confines that script is described after the listing.

Work in your Linux home folder. Save this script as `~/m28mission/mission28.py`, or take the identical copy from the lab kit: step 1 of Check your work shows the extraction command, and you can run it now. The kit also holds the reference answers (`reference/` and `reference-seed145/`); leave them closed until you have tried the tasks yourself. `make` writes the project as a bare repository, `state/project.git`, plus `brief.txt`, `rules.json` and a manifest of SHA-256 digests. `check` verifies the manifest, reads `submission/facts.json` and `submission/repo.bundle`, and grades them. The expected answers live in the package's `truth.json`, which the checker never prints; reading it yourself would defeat the exercise.

```python
#!/usr/bin/env python3
"""Turn a finished project into a reproducible handoff and an honest portfolio. FAKE teaching data only; standard
library plus git; no network.
make --seed N --out state writes a seeded FAKE project as a bare git repository (fixed identities and dates) with
planted problems and decoys, plus rules.json, brief.txt, truth.json and a manifest of sha256 digests.
check state submission grades submission/facts.json and submission/repo.bundle exactly, and re-runs reproduce.sh
from the bundle's main branch in a fresh copy: CPU, memory, process and time limits, no core dump, its own
process group, no network and no writes outside the copy (Landlock, plus a user and network namespace when the
system allows one). These limits confine a checker; they are not a full sandbox, so run only code you wrote or
read. Expected answers are never printed.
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
REQUIRED = ('README.md', 'HANDOFF.md', 'RUNBOOK.md', 'PORTFOLIO.md', 'reproduce.sh', 'evidence/INDEX-FAKE.csv')
EVID = re.compile(r'\bEV-28-\d{2}\b')
DATAPATH = re.compile(r'(?<![\w./-])(data/[\w./-]*\w)')
LIMITS = {'cpu_seconds': 4, 'wall_seconds': 10, 'processes': 64, 'bundle_bytes': 5000000}
RULES = {
    'project': 'FAKE teaching project for Northstar (FAKE), March 2027. Every person, system, data row and '
               'credential in it is made up. As-of date 2027-03-15 (UTC).',
    'FAKE-label rule': 'Every file under data/ must have FAKE (upper case) in its file name or in its first line.',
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
                                             'main. Overstated: the claim uses a word from overclaim_words.',
    'output_sha256': 'The sha256 (64 lower-case hex digits) of the standard output of reproduce.sh, for example '
                     'bash reproduce.sh | sha256sum.',
    'reproduce.sh': 'At the root of main. It runs the tool on its input, the file the tool reads when it gets no '
                    'argument (DEFAULT_INPUT in the tool), naming that file explicitly, and prints exactly the '
                    "tool's standard output. The checker runs bash -e reproduce.sh in a fresh copy of main with "
                    'LC_ALL=C and TZ=UTC under these limits: %(cpu_seconds)d s CPU, %(wall_seconds)d s wall time, '
                    '%(processes)d processes, no network, no writes outside the copy. It must exit 0.' % LIMITS,
    'repo.bundle': 'Your cleaned repository: git bundle create repo.bundle --all, at most %(bundle_bytes)d bytes. '
                   'Its main branch holds README.md, HANDOFF.md, RUNBOOK.md, PORTFOLIO.md, reproduce.sh, '
                   'evidence/INDEX-FAKE.csv, the tool and its input. No object in the bundle, on any branch or '
                   'tag, may contain the FAKE credentials.' % LIMITS,
    'README.md': 'Names no file under data/ that does not exist on main.',
    'headings': 'Each document has exactly these level-2 headings (lines starting "## "), in this order, once '
                'each, and each section has at least 5 words. In HANDOFF.md and PORTFOLIO.md the How to '
                'reproduce section names reproduce.sh.',
    'PORTFOLIO.md': 'At least 3 claims, written as bullet lines ("- ") under ## Claims. Every claim cites at least '
                    'one evidence ID (EV-28-NN). Every evidence ID in PORTFOLIO.md has a row in '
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
    rows = ['%s,%s@lab.test,%s,555-01%02d' % (u, u, rng.choice(('security', 'research', 'it', 'legal')),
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
    return '\n'.join(auth_lines(rng, rng.randint(8, 14))) + '\n'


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
        extras=(('data/owners', '.csv', extra_people), ('data/register-export-2027-03-10', '.csv', extra_register),
                ('data/review-calendar', '.csv', extra_calendar)),
        steps=(('Export the register', True, 'Export the current register to data/ as a CSV file (FAKE).',
                'The row count matches the register screen.', None),
               ('Score the rows', True, 'Run reproduce.sh and save its output in the ticket.',
                'The last line is a rows= line whose count matches step 1.', None),
               ('Update bands in the register', False, 'Copy the new band of each changed row into the register.',
                'Export again and compare every band with the scorer output.', 'Re-import the export from step 1.'),
               ('Notify owners', False, 'Send each owner the rows whose band changed.',
                'Every owner acknowledged in the ticket.', 'Send a correction to the same owners.'),
               ('Close the ticket', True, 'Attach the output and the comparison to the ticket.',
                'The ticket links the evidence IDs.', None)),
        extra_step=('Archive the previous export', False, "Move last quarter's export to the archive folder.",
                    'The archive lists the file with its sha256.', 'Move the file back from the archive.')),
    'AUTHLOG': dict(
        title='Auth log failure counter', tool='parse_auth.py', input='data/auth-2027-03-FAKE.log',
        old='data/auth-2027-02-FAKE.log', data=data_authlog, items='FAKE auth log lines',
        desc='counts failed SSH logins per user and source address and marks repeat offenders for review',
        task='weekly failed-login review', thing='log parser', skill='log analysis', extra=None,
        extras=(('data/users', '.csv', extra_people), ('data/auth-portal01-2027-03-09', '.log', extra_log),
                ('data/ip-allowlist', '.csv', extra_ips)),
        steps=(('Collect the auth logs', True, 'Copy the week of auth logs for portal01, backup01 and build01 to '
                'data/ (FAKE).', 'The line count matches the source.', None),
               ('Count failures', True, 'Run reproduce.sh.',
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
        extras=(('data/analysts', '.csv', extra_people), ('data/incident-sample-2027-03-07', '.log', extra_log),
                ('data/suppressions', '.csv', extra_ips)),
        steps=(('Read the rule', True, 'Review rules/failed-login-burst.json and the change request.',
                'The rule ID matches the ticket.', None),
               ('Run the test logs', True, 'Run reproduce.sh on the test logs.',
                'Each planted burst raises one alert and nothing else does.', None),
               ('Deploy the rule', False, 'Copy the rule to the SIEM rule folder (FAKE) and reload.',
                'The SIEM lists the rule with the new version.', 'Restore the previous rule file and reload.'),
               ('Tune the threshold', False, 'Change the threshold only if step 2 showed false alerts.',
                'Run step 2 again with the new threshold.', 'Put back the old threshold.'),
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
        extras=(('data/host-owners', '.csv', extra_people), ('data/inventory-2027-03-08', '.csv', extra_hosts),
                ('data/exceptions', '.csv', extra_ips)),
        steps=(('Export host settings', True, 'Export the settings of every host to data/ (FAKE).',
                'The host count matches the inventory.', None),
               ('Check against the baseline', True, 'Run reproduce.sh.',
                'One line per host plus a summary line.', None),
               ('Fix failing settings', False, 'Change each failing setting through change control.',
                'Export again and run step 2 for that host.', 'Re-apply the previous setting from step 1.'),
               ('Approve exceptions', False, 'Record an exception for a setting that cannot change this month.',
                'The exception has an owner and an expiry date.', 'Withdraw the exception.'),
               ('Report', True, 'Post the summary in the ticket.', 'The ticket links the output.', None)),
        extra_step=('Raise the baseline', False, 'Raise log_retention_days in baseline.json if pwalsh approves.',
                    'Run step 2 and compare the summary with the last run.', 'Restore the previous baseline.json '
                    'from git.')),
}
T_TOOL = 'Wrote {tool} in Python 3 with the standard library only; it {desc}.'
T_INPUT = 'Ran it on {n} {items} and recorded the command that reproduces the output.'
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
    return 'FAKE' in name or 'FAKE' in first_line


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
    extras = []
    for (base, ext, make_content), mode in zip(p['extras'], modes):
        body = make_content(rng)
        if mode == 'first':
            body = '# FAKE teaching data: %s\n' % base.split('/')[1] + body
        extras.append((base + ('-FAKE' if mode == 'name' else '') + ext, body, rng.random() < 0.5))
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
        if kind in ('none', 'stale'):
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
    tree[p['tool']] = TOOLS[key].replace('@INPUT@', p['old'])
    tree[p['old']] = old_input
    tree['README.md'] = readme
    if p['extra']:
        tree[p['extra'][0]] = p['extra'][1]
    for name, body, later in extras:
        if not later:
            tree[name] = body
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
        if 'evidence/INDEX-FAKE.csv' in tree:
            tree['evidence/INDEX-FAKE.csv'] = index()
        commit('jlee', 'Switch to the March input')

    def c5():
        tree['docs/runbook-draft.md'] = runbook
        commit('jlee', 'Add runbook draft')

    def c6():
        for name, body, later in extras:
            if later:
                tree[name] = body
        del tree['evidence/demo-notes-FAKE.txt']
        commit('jlee', 'Add exports from the shared drive for testing; remove old demo notes')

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
    valid = {ev[k] for k in ('tool', 'input', 'readme', 'extra') if k != 'extra' or p['extra']}
    truth = {'project_id': pid, 'project': key, 'secret': list(secret), 'secret_index': s, 'removal_index': r,
             'variant': variant, 'missing_file': p['old'], 'unlabeled_files': unlabeled,
             'labeled_data': [n for n in data if n not in unlabeled], 'runbook_step': planted,
             'runbook_missing': missing, 'read_only_steps': [i for i, x in enumerate(steps, 1) if x[1]],
             'steps': len(steps), 'unsupported_claims': unsupported, 'overstated_claims': overstated,
             'claims': ['C%d' % i for i in range(1, len(claims) + 1)], 'valid_evidence': sorted(valid),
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
        'FAKE TEACHING PROJECT %s. All people, systems, data and credentials in it are made up.' % truth['project_id'],
        'Project ID: %s' % truth['project_id'],
        'Northstar (FAKE), March 2027. As-of date: %s (UTC).' % AS_OF,
        '',
        'jlee built "%s" in the course labs and used it at Northstar. jlee starts on-call on' % PROJECTS[truth[
            'project']]['title'],
        'March 16, 2027, so pwalsh asked jlee to hand the project to avega, who joined on March 1. jlee also wants',
        'it in a portfolio. pwalsh agreed on three conditions: only FAKE data, labeled as FAKE; no credentials',
        'anywhere in the history that leaves Northstar; every portfolio claim backed by evidence someone else',
        'can open. You play jlee.',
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
    for k, other in (('unsupported_claims', 'evidence exists on main'),
                     ('overstated_claims', 'no word from overclaim_words')):
        got, want = same_set(facts[k], k), set(truth[k])
        if got - set(truth['claims']):
            raise ValueError('%s lists a claim ID that is not in docs/portfolio-draft.md' % k)
        if got - want:
            raise ValueError('%s lists a claim with %s' % (k, other))
        if want - got:
            raise ValueError('%s misses %d claim(s)' % (k, len(want - got)))
    out = facts['output_sha256']
    if not re.fullmatch(r'[0-9a-f]{64}', out):
        raise ValueError('output_sha256 must be 64 lower-case hex digits')
    if out != truth['output_sha256']:
        if out == truth['old_output_sha256']:
            raise ValueError('output_sha256 is the hash in the README, which was recorded for different inputs')
        raise ValueError("output_sha256 is not the sha256 of the tool's output on its input")


def inspect_bundle(bundle, scratch, secrets):
    """Clone every ref of the bundle, scan every object in it for the credentials, return (mirror, refs, objects)."""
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
    bad, objects, pos = set(), 0, 0
    while pos < len(raw):
        end = raw.index(b'\n', pos)
        oid, _, size = raw[pos:end].decode().split()
        body = raw[end + 1:end + 1 + int(size)]
        pos = end + 2 + int(size)
        objects += 1
        if any(s.encode() in body for s in secrets):
            bad.add(oid)
    if bad:
        def reach(ref):
            listed = git(['rev-list', '--objects', ref], mirror, env).decode().splitlines()
            return {x.split()[0] for x in listed} | {git(['rev-parse', ref], mirror, env).decode().strip()}
        holding = [r for r in refs if bad & reach(r)]
        raise ValueError('the FAKE credentials are still in repo.bundle (%d object(s); refs: %s)'
                         % (len(bad), ', '.join(holding) or 'none'))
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


def check_documents(copy):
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
    data_files = 0
    for p in sorted((copy / 'data').rglob('*')) if (copy / 'data').is_dir() else []:
        if p.is_symlink() or p.is_file():
            rel = p.relative_to(copy).as_posix()
            first = p.read_bytes()[:2000].split(b'\n', 1)[0].decode('utf-8', 'replace') if p.is_file() else ''
            if p.is_symlink() or not fake_ok(p.name, first):
                raise ValueError('data file %s breaks the FAKE-label rule' % rel)
            data_files += 1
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
            mirror, refs, objects = inspect_bundle(submission / 'repo.bundle', scratch, truth['secret'])
            copy = scratch / 'copy'
            extract_main(mirror, copy, scratch)
            claims, data_files = check_documents(copy)
            output = run_learner(copy)
        if digest(output) != facts['output_sha256']:
            raise ValueError('reproduce.sh output in a fresh copy of main does not match output_sha256')
        if load_state(state)[1] != manifest:
            raise ValueError('state changed during check')
        print('PASS: project_id and 7 facts exact; FAKE credentials absent from all %d objects on %d ref%s of '
              'repo.bundle; 3 documents with headings in order; %d claims cite evidence on main, no overclaim word; '
              '%d data files meet the FAKE-label rule; reproduce.sh re-run in a fresh copy of main matches '
              'output_sha256' % (objects, len(refs), '' if len(refs) == 1 else 's', claims, data_files))
        print('Manual review: tone and honesty of PORTFOLIO.md and HANDOFF.md, and whether RUNBOOK.md lets avega '
              'do the work, with the rubric in Mission 28')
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
```

What `check` does with your files.

- It treats `facts.json` and the documents as data: it refuses any of them that is a symbolic link, too large or not UTF-8, and it rejects NaN and Infinity in JSON.
- It clones every ref in `repo.bundle` into a temporary folder in `/tmp` and reads every object in it, so a credential on a forgotten branch, in a tag or in a commit message counts.
- It copies the files of main into a fresh folder and runs `bash -e reproduce.sh` there with LC_ALL=C and TZ=UTC: under a 4-second CPU limit for each process, a 2 GiB memory limit, a cap of 64 processes beyond the ones you already run, no core dump, a lowered priority and a 10-second wall timeout (10 seconds of real clock time, however little CPU the script uses).
- It starts the script in its own process group, the set of processes that the script and its children belong to, so one signal stops them all, and it kills that group when the run ends.
- Before your script starts, the wrapper turns on Landlock, a Linux security module that any process can apply to itself: from then on your script can write only inside the copy and cannot open TCP connections.
- When the system allows it, the checker also starts the script in a new user and network namespace (`unshare -rn`), so it has no network at all.

Know two gaps.

- Landlock as set up here handles only writes and TCP, so it does not stop UDP, such as a DNS query: only the network namespace does, and on a system that does not allow `unshare -rn` a script can still send UDP packets.
- And a child process that starts its own session with `setsid` (which also gives it a new process group) and lets go of the script's output is not in the group that gets killed, so it keeps running after `check` finishes, still under Landlock, the CPU limit and the namespace.

These limits stop a runaway or careless script; they are not a full sandbox, because the script can still read any file your account can read. Run only code you wrote or read.

If the kernel has no Landlock ABI 4 or later, `check` refuses to run the script and says so. A failure message names the rule you broke, never the value it expected.

## Your tasks

1. Make a project: `cd ~/m28mission && python3 mission28.py make --seed 145 --out state`. Read `state/rules.json` first: it defines every fact and every rule the checker applies. Then read `state/brief.txt`.
2. Clone it and read the whole history, not only main: `git clone state/project.git work`, then `git log --all --graph --oneline --decorate`. A clone shows the other branches as `origin/<name>`; list them and the tags.
3. Find the credentials. Search the history of every ref (`git log --all -p`, or the standard-library scanner from [Building a portfolio](28-03_portfolio.md) (Lesson 28.3)) for AKIA-style keys. Write down the commit that added them, then which branches and tags still contain that commit (`git branch -a --contains <commit>`, `git tag --contains <commit>`). Never paste the full key into a note or a ticket: redact it.
4. Check every file under `data/` on main: does its name or its first line say FAKE? Note the ones that do not, then label them; a rename keeps CSV readers working.
5. Try the README's reproduce command. When it fails, find the tool's real input (`DEFAULT_INPUT` in the tool, and the commit that replaced the file) and write `reproduce.sh`, which names that input explicitly and prints only the tool's output. Check it with `shellcheck reproduce.sh`: a clean script prints nothing and exits 0, as the reference solution's script did for seeds 145, 1, 6 and 16. In a script that starts with `set -eu`, like the reference one, an unquoted `cd $(dirname $0)` draws SC2046 (a warning: quote this to prevent word splitting) and SC2086 (an info note: double quote to prevent globbing and word splitting); SC2164, the warning about a `cd` that may fail, stays quiet because `set -e` is on (ShellCheck 0.9.0 on the test system, checked November 13, 2026; without `set -e` it adds SC2164). Without ShellCheck, bash prints `shellcheck: command not found` and the exit status is 127: install it as in [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2), or skip this one check, as Before you start says. Record `bash reproduce.sh | sha256sum`, and put the new hash in the README.
6. Read `docs/runbook-draft.md`. Find the step that changes something without both a Verify line and a Rollback line. Write `RUNBOOK.md` with the six headings in `rules.json` and that step fixed, with a rollback that fits its action.
7. Read `docs/portfolio-draft.md` against `evidence/INDEX-FAKE.csv` on main. A claim whose evidence is missing, or whose evidence file is no longer on main, is unsupported; a claim with a word from `overclaim_words` is overstated. Write `PORTFOLIO.md` with the four headings, keeping only claims you can back, each with its evidence ID, and say in What it does not show what you dropped.
8. Write `HANDOFF.md` for Ana with the five headings. Use the test from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): can Ana continue without contacting you?
9. Build a clean history and bundle it. One way: `mkdir ../clean && git archive main | tar -xmf - -C ../clean` (`-m`, because the commit dates are in 2027), apply your fixes there, then `git init -q -b main`, commit with a fixed identity and date as in the lessons, then `mkdir -p ~/m28mission/submission` and `git bundle create ~/m28mission/submission/repo.bundle --all`. Run `git bundle list-heads` on the bundle: those are all the refs you are handing over.
10. Write `~/m28mission/submission/facts.json` with exactly the keys in `rules.json` and run `python3 mission28.py check state submission`. When it passes, repeat with fresh projects from other seeds, such as 1, 6 and 16, which give the other three tools. Do not reuse anything between seeds: give each seed its own folders (for example `--out state-16`, `work-16` and `submission-16`), because `make` stops with an error rather than write into a folder that exists.
11. Score `PORTFOLIO.md`, `HANDOFF.md` and `RUNBOOK.md` with the self-assessment rubric in Check your work, and revise them once.

## What to hand in

- `submission/repo.bundle` and `submission/facts.json` for seed 145 and for at least one seed with a different tool.
- The PASS line from `check` for each.
- Your rubric scores, with one sentence per criterion saying why.
- One short paragraph for Pat: what the clean history does not fix (the credentials must still be revoked, and anyone who cloned the old repository still has them), and what you would check before any copy of this repository leaves Northstar.

**Portfolio record.** When this Mission is finished, copy your hand-in files to a folder named `module-28` in your portfolio repository (a public repository of your own work, described in [Building a portfolio](28-03_portfolio.md) (Lesson 28.3)). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Before anything is published, check that every file is your own work on FAKE or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead. The module is not finished until this folder exists.

## Check your work

The worked example below uses seed 145, chosen from a scan of real output for seeds 1 to 300: it is the risk register scorer, the kind of Module 27 register tooling Jordan is handing over; its credentials are in main's history, on a branch and under a tag; two data files are unlabeled; and its portfolio draft has both kinds of unsupported claim. Seed 16, the detection rule with its credentials also under a tag, is the second seed in the shortcut table. The reference program is `reference/solve.py` in the lab kit; it reads only `state/brief.txt`, `state/rules.json` and `state/project.git`, never `truth.json`. Try your own handoff first.

1. Make the project and check the reference answer.

    First put the lab kit in `~/m28mission`, if you have not done so for the tasks. Replace `<you>` with your Windows user name. `wslpath` turns the Windows path into the Linux path that WSL2 uses, and `python3 -m zipfile -e` unpacks the zip with Python's standard library, so nothing is installed. The kit has no checksum file; its `mission28.py` is a byte copy of the listing above.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Put the lab kit zip's Linux path in K (wslpath turns the Windows path into one WSL can open; replace <you>)
    K="$(wslpath 'C:\Users\<you>\Desktop\Cybersecurity Engineering - Mission Academy\Lab_Toolkit\Module28\mission28-lab-kit.zip')"
    # Make the mission folder and unpack the kit into it with Python's built-in zip tool
    mkdir -p ~/m28mission && python3 -m zipfile -e "$K" ~/m28mission
    # List what the kit holds
    ls ~/m28mission
    )
    ```

    ```text
    README.txt
    mission28.py
    reference
    reference-seed145
    seed145
    ```

    The kit holds `mission28.py`, `README.txt` and the folders `reference`, `reference-seed145` and `seed145`. If `wslpath` or the unzip reports that the file does not exist, check the `<you>` part and that the course folder is on your Desktop. In the lab guest instead of WSL2 there is no `wslpath`: copy the zip into the guest and set `K` to its path there. If you already made `state` and `work` while doing the tasks, move them aside first (`mv state state-mine` and `mv work work-mine`): `make` stops with an error rather than write into a folder that exists, and step 2's `git clone` refuses a `work` folder that exists, so your output would not match the one below.

    **Linux**

    ```bash
    # Make the folder reference inside the mission folder if it is not there yet, and work in the mission folder
    mkdir -p ~/m28mission/reference && cd ~/m28mission
    # mission28.py and reference/solve.py come from the lab kit (the block above)
    python3 mission28.py make --seed 145 --out state
    # Run the reference program on the project: it writes the cleaned repository, the bundle and facts.json into reference
    python3 reference/solve.py state reference
    # Check the reference answer against the package
    python3 mission28.py check state reference
    ```

    ```text
    Created FAKE project NS-PRJ-28-0145: Risk register scorer (score.py), 8 commits on main, 9 files on main, 3 refs
    wrote repo.bundle (11 files on main, 1 commit) and facts.json for NS-PRJ-28-0145
    PASS: project_id and 7 facts exact; FAKE credentials absent from all 15 objects on 1 ref of repo.bundle; 3 documents with headings in order; 5 claims cite evidence on main, no overclaim word; 4 data files meet the FAKE-label rule; reproduce.sh re-run in a fresh copy of main matches output_sha256
    Manual review: tone and honesty of PORTFOLIO.md and HANDOFF.md, and whether RUNBOOK.md lets avega do the work, with the rubric in Mission 28
    ```

    The reference wrote `reference/clean` (the cleaned repository), `reference/repo.bundle` and `reference/facts.json`. "15 objects on 1 ref" is the whole bundle: one branch, one commit, its trees and its files, and none of them holds the credentials. The last line is a reminder that the checker grades facts, structure and reproducibility, not whether Ana will find the handoff useful.

2. Read the project the way a reviewer would.

    The block ends in `~/m28mission/work`. In order: the graph shows every branch and tag, not only main; the short Python scanner reads `git log --all -p` and prints each added (`+`) or removed (`-`) line that holds an AKIA-style key, with the key redacted and the commit after the bar; `branch -a --contains` and `tag --contains` list the refs that still reach the commit that added the key; `sed -n '/^## Reproduce/,/^## Files/p'` prints the README from the Reproduce heading down to the Files heading; `grep` shows the tool's `DEFAULT_INPUT`; running `score.py` on the README's file shows the last line of its error; the loop prints each data file with the first 48 characters of its first line; the next `grep` keeps the step, Read-only, Verify and Rollback lines of the runbook draft; `cat` prints the portfolio draft and the evidence index; and the last `git log` keeps only the commit that deleted the demo notes (`--diff-filter=D`). Your git version and settings can change the decorations in the first lines, not the commit IDs.

    **Linux**

    ```bash
    # Work in the mission folder ~/m28mission
    cd ~/m28mission
    # Clone the project quietly into the folder work
    git clone -q state/project.git work
    # Work in the clone
    cd work
    # Show every branch and tag (--all) as a graph, one line per commit, with ref names (--decorate), no pager or colours
    git -c core.pager=cat log --all --graph --oneline --decorate --no-color
    # Run the scanner below: search every ref's history for an AKIA-style key and print each change, redacted, with its commit
    python3 - <<'PY'
    # Search every ref's history for an AKIA-style key; print the change, the commit and a redacted match.
    import re, subprocess
    log = subprocess.run(['git', 'log', '--all', '-p', '--no-color', '--date=short', '--format=@ %H %ad %an %s'],
                         capture_output=True, text=True, check=True).stdout
    for line in log.splitlines():
        if line.startswith('@ '):
            commit = line[2:]
        elif line[:1] in '+-' and not line.startswith(('+++', '---')) and re.search(r'AKIA[0-9A-Z]{16}', line):
            print(line[0], re.sub(r'AKIA[0-9A-Z]{16}', 'AKIA' + '*' * 16, line[1:]), '|', commit)
    PY
    # List every branch that still reaches the commit that added the key
    git -c core.pager=cat branch -a --no-color --contains d5ec1fc575d7639b01b5fcbe37bdb7fdb83e6ce7
    # List every tag that still reaches it
    git -c core.pager=cat tag --contains d5ec1fc575d7639b01b5fcbe37bdb7fdb83e6ce7
    # Print the README from the Reproduce heading to the Files heading
    sed -n '/^## Reproduce/,/^## Files/p' README.md
    # Show the line (with its number) where score.py sets its default input
    grep -n '^DEFAULT_INPUT' score.py
    # Run the README's command with errors on the same output (2>&1); show only the last line; || true keeps the failure from stopping
    python3 score.py data/register-2026q4-FAKE.csv 2>&1 | tail -n 1 || true
    # For each data file, print its name and the first 48 characters of its first line
    for f in data/*; do printf '%-38s %s\n' "$f" "$(head -n 1 "$f" | cut -c1-48)"; done
    # Show the runbook draft's step headings and their Read-only, Verify and Rollback lines
    grep -E '^## Step|^Read-only|^Verify|^Rollback' docs/runbook-draft.md
    # Show the portfolio draft and the evidence index
    cat docs/portfolio-draft.md evidence/INDEX-FAKE.csv
    # Show the commit that Deleted the demo notes file (--diff-filter=D)
    git -c core.pager=cat log --oneline --no-color --diff-filter=D -- evidence/demo-notes-FAKE.txt
    ```

    ```text
    * 810d084 (HEAD -> main, origin/main, origin/HEAD) Tidy README
    * 23f4775 Add exports from the shared drive for testing; remove old demo notes
    * cd735ad Remove upload settings; the key now lives in the vault
    | * c17db70 (origin/upload-retry) Retry uploads on timeout (work in progress)
    |/  
    * fb7a4b9 Add runbook draft
    * dab1da8 Switch to the March input
    * 198e7db (tag: v0.1) Add evidence index and portfolio draft
    * d5ec1fc Add upload settings for the shared drive
    * f904f9b Add score.py with FAKE sample input
    - access_key_id = AKIA**************** | cd735add3a33368514949fdf59476c5e35493800 2027-03-06 jdoe Remove upload settings; the key now lives in the vault
    + access_key_id = AKIA**************** | d5ec1fc575d7639b01b5fcbe37bdb7fdb83e6ce7 2027-03-02 jdoe Add upload settings for the shared drive
    * main
      remotes/origin/HEAD -> origin/main
      remotes/origin/main
      remotes/origin/upload-retry
    v0.1
    ## Reproduce

        python3 score.py data/register-2026q4-FAKE.csv

    Expected output sha256: fd756d8a7fdf0bb6558bb75273ec8a7ba70a3a9877f599f3640707533e01a4e4

    ## Files
    7:DEFAULT_INPUT = 'data/register-2027q1-FAKE.csv'
    FileNotFoundError: [Errno 2] No such file or directory: 'data/register-2026q4-FAKE.csv'
    data/owners.csv                        user,email,team,phone
    data/register-2027q1-FAKE.csv          # FAKE teaching data: Northstar risk register ex
    data/register-export-2027-03-10.csv    # FAKE teaching data: register-export-2027-03-10
    data/review-calendar.csv               date,owner,item
    ## Step 1: Export the register
    Read-only: yes
    Verify: The row count matches the register screen.
    ## Step 2: Score the rows
    Read-only: yes
    Verify: The last line is a rows= line whose count matches step 1.
    ## Step 3: Update bands in the register
    Read-only: no
    Verify: Export again and compare every band with the scorer output.
    Rollback: Re-import the export from step 1.
    ## Step 4: Archive the previous export
    Read-only: no
    Verify: The archive lists the file with its sha256.
    Rollback: Move the file back from the archive.
    ## Step 5: Notify owners
    Read-only: no
    Verify: Every owner acknowledged in the ticket.
    ## Step 6: Close the ticket
    Read-only: yes
    Verify: The ticket links the evidence IDs.
    # Portfolio draft: Risk register scorer (jlee)

    Notes for a portfolio entry. One claim per line, with the evidence ID from evidence/INDEX-FAKE.csv.

    - C1: Became an expert in risk scoring by building it. Evidence: EV-28-54
    - C2: Wrote score.py in Python 3 with the standard library only; it ranks register rows by likelihood times impact and counts them per band. Evidence: EV-28-54
    - C3: Demonstrated it to the security lead with recorded notes. Evidence: EV-28-34
    - C4: Cut the time for the quarterly register re-score from two days to one hour. Evidence: none
    - C5: Ran it on 13 FAKE register rows and recorded the command that reproduces the output. Evidence: EV-28-24
    - C6: Checked the output by hand against all 13 FAKE register rows. Evidence: EV-28-24
    - C7: Documented how to run it in the README. Evidence: EV-28-58
    # FAKE teaching data: evidence index for NS-PRJ-28-0145
    evidence_id,path,what
    EV-28-24,data/register-2027q1-FAKE.csv,FAKE input
    EV-28-34,evidence/demo-notes-FAKE.txt,notes from the demo for pwalsh
    EV-28-54,score.py,source of the tool
    EV-28-58,README.md,how to run it
    23f4775 Add exports from the shared drive for testing; remove old demo notes
    ```

    Start with the history. Main has eight commits; `upload-retry` is a branch Joe started from `fb7a4b9`, and the tag `v0.1` marks `198e7db`, the version shown to Pat. The scanner finds the key twice: added by Joe in `d5ec1fc` on March 2 and removed in `cd735ad` on March 6. `git log -S` with the key, which lists the commits that change how many times a piece of text appears, would list both commits; the one that introduced it is the one with the `+` line. The removal changed the tip of main, not the past: every commit from `d5ec1fc` up to `cd735ad` still holds `config/upload.ini`, the branch grows out of one of them, and the tag points at another. `--contains` confirms it: main, `origin/upload-retry` and `v0.1` all reach the commit. Three refs to clean, not one, and `git bundle create --all` from this clone would hand over all three.

    The README's command names `data/register-2026q4-FAKE.csv`, which fails with FileNotFoundError, while the tool's `DEFAULT_INPUT` is `data/register-2027q1-FAKE.csv`. Commit `dab1da8`, "Switch to the March input", replaced the Q4 input with a new file under a new name and changed the tool, but not the README. The README's expected hash was recorded for the old Q4 file, so it is a hash for different inputs; copying it into `facts.json` fails.

    `owners.csv` and `review-calendar.csv` start with a header row and say FAKE nowhere: they break the FAKE-label rule. `register-export-2027-03-10.csv` has no FAKE in its name, but its first line says FAKE, so it meets the rule. In the runbook draft, step 5, Notify owners, changes something (Read-only: no) and has a Verify line but no Rollback line. Steps 1, 2 and 6 are read-only and need no rollback.

    In the portfolio draft, C4 cites nothing. C3 cites EV-28-34, whose file, `evidence/demo-notes-FAKE.txt`, was deleted in `23f4775`: the evidence existed once, but nobody can open it now, so the claim is unsupported. C1 says "expert", and nothing in a repository can show that. C6 says "all 13" and cites the input, which has 13 rows: "all" is not on the overclaim list because here it is checkable, and it is the honest word.

3. Look at the reference answer.

    **Linux**

    ```bash
    # Work in the mission folder ~/m28mission
    cd ~/m28mission
    # Show the reference facts
    cat reference/facts.json
    # Work in the reference's cleaned repository
    cd reference/clean
    # List the cleaned history: short ID, author, full date, message
    git -c core.pager=cat log --format='%h %an %ad %s' --date=iso-strict --no-color
    # List every file Git tracks in it
    git ls-files
    # Show the reproduce script
    cat reproduce.sh
    # Run it
    bash reproduce.sh
    # Run it again and hash its output, to compare with the recorded hash
    bash reproduce.sh | sha256sum
    # Show the handoff note and the portfolio card
    cat HANDOFF.md PORTFOLIO.md
    # Print the runbook from the Steps heading to the Verification heading
    sed -n '/^## Steps/,/^## Verification/p' RUNBOOK.md
    ```

    ```text
    {
     "project_id": "NS-PRJ-28-0145",
     "secret_commit": "d5ec1fc575d7639b01b5fcbe37bdb7fdb83e6ce7",
     "missing_file": "data/register-2026q4-FAKE.csv",
     "unlabeled_files": [
      "data/owners.csv",
      "data/review-calendar.csv"
     ],
     "runbook_step": 5,
     "unsupported_claims": [
      "C3",
      "C4"
     ],
     "overstated_claims": [
      "C1"
     ],
     "output_sha256": "23d422483a7c6d158a807233ecb8067bad038f969b0eb1dcaa40a280712535bf"
    }
    7865be2 jlee 2027-03-15T16:00:00+00:00 Clean handoff of Risk register scorer: FAKE data labeled, one commit
    HANDOFF.md
    PORTFOLIO.md
    README.md
    RUNBOOK.md
    data/owners-FAKE.csv
    data/register-2027q1-FAKE.csv
    data/register-export-2027-03-10.csv
    data/review-calendar-FAKE.csv
    evidence/INDEX-FAKE.csv
    reproduce.sh
    score.py
    #!/bin/bash
    # Reproduce the recorded output of score.py on its FAKE input.
    set -eu
    cd "$(dirname "$0")"
    python3 score.py data/register-2027q1-FAKE.csv
    RR-28-04 score=20 band=high   owner=rmorales
    RR-28-02 score=16 band=high   owner=jlee
    RR-28-01 score=15 band=high   owner=avega
    RR-28-05 score=15 band=high   owner=avega
    RR-28-07 score= 9 band=medium owner=dana
    RR-28-06 score= 8 band=medium owner=jlee
    RR-28-08 score= 8 band=medium owner=avega
    RR-28-13 score= 6 band=low    owner=jlee
    RR-28-09 score= 5 band=low    owner=avega
    RR-28-12 score= 5 band=low    owner=jlee
    RR-28-11 score= 4 band=low    owner=jlee
    RR-28-10 score= 3 band=low    owner=jlee
    RR-28-03 score= 2 band=low    owner=rmorales
    rows=13 high=4 medium=3 low=6
    23d422483a7c6d158a807233ecb8067bad038f969b0eb1dcaa40a280712535bf  -
    # Handoff: Risk register scorer, jlee to avega (FAKE)

    ## Status

    Ready to hand over on March 15, 2027. The tool runs on its FAKE input and reproduces the recorded output.

    ## Done

    - History rebuilt as one commit from the tip of main. FAKE credentials were added in commit d5ec1fc and removed later, but they stayed in the old history; none of that history is in this repository. Deleting them from git does not revoke them: jdoe must revoke the key in the vault.
    - Labeled as FAKE: data/owners.csv (now data/owners-FAKE.csv), data/review-calendar.csv (now data/review-calendar-FAKE.csv).
    - README.md fixed: its command named data/register-2026q4-FAKE.csv, which is no longer on main; it now names data/register-2027q1-FAKE.csv and the new output hash.
    - RUNBOOK.md replaces the runbook draft; draft step 5 lacked a Verify or Rollback line.
    - PORTFOLIO.md keeps only claims with evidence on main.

    ## In progress and next

    - avega: run `bash reproduce.sh` before the next quarterly register re-score and compare the hash.
    - jdoe: confirm in the ticket that the old upload key is revoked (FAKE).

    ## Watch for

    The README hash belongs to the input on main. A new input gives a new hash: update README.md and evidence/INDEX-FAKE.csv together. Questions go to jlee (on call from March 16) or pwalsh.

    ## How to reproduce

    `bash reproduce.sh | sha256sum` prints 23d422483a7c6d158a807233ecb8067bad038f969b0eb1dcaa40a280712535bf for the input on main.
    # Portfolio entry: Risk register scorer (course lab, FAKE data)

    ## Project

    A small Python tool that ranks register rows by likelihood times impact and counts them per band. Course lab, FAKE data: nothing in it comes from a real organization.

    ## Claims

    - Wrote score.py in Python 3 with the standard library only; it ranks register rows by likelihood times impact and counts them per band. [EV-28-54]
    - Ran it on 13 FAKE register rows and recorded the command that reproduces the output. [EV-28-24]
    - Checked the output by hand against all 13 FAKE register rows. [EV-28-24]
    - Documented how to run it in the README. [EV-28-58]
    - `bash reproduce.sh` re-creates the recorded output; its sha256 is in README.md. [EV-28-10]

    ## What it does not show

    It does not show that the tool works on real data, at scale, or for anyone but its author. 2 draft claim(s) had no evidence on main and 1 used a word from the overclaim list; they were dropped.

    ## How to reproduce

    Clone the repository and run `bash reproduce.sh`; README.md has the expected sha256.
    ## Steps

    1. Export the register (read-only: yes). Action: Export the current register to data/ as a CSV file (FAKE). Verify: The row count matches the register screen.
    2. Score the rows (read-only: yes). Action: Run reproduce.sh and save its output in the ticket. Verify: The last line is a rows= line whose count matches step 1.
    3. Update bands in the register (read-only: no). Action: Copy the new band of each changed row into the register. Verify: Export again and compare every band with the scorer output. Rollback: Re-import the export from step 1.
    4. Archive the previous export (read-only: no). Action: Move last quarter's export to the archive folder. Verify: The archive lists the file with its sha256. Rollback: Move the file back from the archive.
    5. Notify owners (read-only: no). Action: Send each owner the rows whose band changed. Verify: Every owner acknowledged in the ticket. Rollback: Undo the change from the record taken before it, then repeat the Verify check.
    6. Close the ticket (read-only: yes). Action: Attach the output and the comparison to the ticket. Verify: The ticket links the evidence IDs.

    ## Verification
    ```

    The reference rebuilt the history from the tip of main as one commit with a fixed identity and date, so no commit that held the credentials was copied, and it bundled only that branch. A single commit throws the old history away; if Ana needs it, the original repository stays inside Northstar. The two unlabeled files were renamed with `-FAKE` rather than given a comment line, so CSV readers still work. `reproduce.sh` changes to its own folder, names the input explicitly and prints only the tool's output, which is why its hash in `HANDOFF.md`, the README and `facts.json` is the hash the checker got in a fresh copy.

    `HANDOFF.md` says what the clean history does not do: it does not revoke the key, and Joe has to. `PORTFOLIO.md` drops C1, C3 and C4, says so in What it does not show, and adds one claim for `reproduce.sh` with a new evidence row, EV-28-10. Now a weakness the checker cannot see: the reference filled the missing rollback for step 5 with generic text ("Undo the change from the record taken before it"). You cannot unsend a message; the draft's other steps show the right shape, and a specific rollback here is "send a correction to the same owners". A script can confirm that a Rollback line exists, not that it would work. That is what the rubric below is for.

4. Try the shortcuts a rushed handoff takes. Each one is the reference answer with one change, checked against seed 145 (`state`) and seed 16 (`state-16`).

    ```text
    other-ref       state    FAIL: the FAKE credentials are still in repo.bundle (2 object(s); refs: refs/heads/old/main, refs/heads/old/uplo
    other-ref       state-16 FAIL: the FAKE credentials are still in repo.bundle (1 object(s); refs: refs/heads/old/main, refs/tags/v0.1)
    wrong-commit    state    FAIL: secret_commit is the commit that removed the credentials, not the one that added them
    wrong-commit    state-16 FAIL: secret_commit is the commit that removed the credentials, not the one that added them
    decoy-flagged   state    FAIL: unlabeled_files lists a file that meets the FAKE-label rule
    decoy-flagged   state-16 FAIL: unlabeled_files lists a file that meets the FAKE-label rule
    no-evidence     state    FAIL: PORTFOLIO.md claim 1 under "## Claims" cites no evidence ID
    no-evidence     state-16 FAIL: PORTFOLIO.md claim 1 under "## Claims" cites no evidence ID
    overclaim       state    FAIL: PORTFOLIO.md uses the overclaim word "bulletproof" outside "What it does not show"
    overclaim       state-16 FAIL: PORTFOLIO.md uses the overclaim word "bulletproof" outside "What it does not show"
    missing-heading state    FAIL: HANDOFF.md is missing the heading "## Watch for"
    missing-heading state-16 FAIL: HANDOFF.md is missing the heading "## Watch for"
    readme-hash     state    FAIL: output_sha256 is the hash in the README, which was recorded for different inputs
    readme-hash     state-16 FAIL: output_sha256 is the hash in the README, which was recorded for different inputs
    empty           state    FAIL: missing facts.json (a regular file, not a link)
    empty           state-16 FAIL: missing facts.json (a regular file, not a link)
    ```

    `other-ref` keeps the cleaned main but bundles it from a repository that also fetched the original branches and tags, a common result of cleaning main in place and then running `git bundle create --all`. `wrong-commit` names the commit that removed the credentials. `decoy-flagged` lists in `unlabeled_files` a data file that already meets the FAKE-label rule (on seed 145, `data/register-export-2027-03-10.csv`, labeled in its first line). `no-evidence` adds a claim with nothing behind it, and `overclaim` adds a claim that cites real evidence but calls the tool bulletproof. `missing-heading` folds Watch for into another section, so Ana cannot find it. `readme-hash` records the hash printed in the old README, which was recorded for different inputs. `empty` hands in nothing. Every shortcut fails on both seeds. The first row is cut short in this table; the full message goes on to name every ref that still reaches the credentials.

    Run two of the shortcuts yourself. This block stays in `~/m28mission` and needs `state` and `reference` from step 1. It writes two folders, `try-wrong-commit` and `try-readme-hash`, each with the reference bundle and a copy of the reference `facts.json` with one value changed: the removal commit from step 2 as `secret_commit`, and the README's old hash from step 2 as `output_sha256`. It deletes and rewrites those two folders, so it is safe to run again.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the mission folder ~/m28mission
    cd ~/m28mission
    # For each of the two shortcuts:
    for name in wrong-commit readme-hash; do
      # remove any folder left from an earlier run
      rm -rf "try-$name"
      # make its folder
      mkdir "try-$name"
      # copy the reference bundle into it
      cp reference/repo.bundle "try-$name/"
    done
    # Run the Python below: write each folder's facts.json as the reference facts with one value changed
    python3 - <<'PY'
    import json
    with open('reference/facts.json') as fh:
        facts = json.load(fh)
    changes = {'wrong-commit': ('secret_commit', 'cd735add3a33368514949fdf59476c5e35493800'),
               'readme-hash': ('output_sha256', 'fd756d8a7fdf0bb6558bb75273ec8a7ba70a3a9877f599f3640707533e01a4e4')}
    for name, (key, value) in sorted(changes.items()):
        changed = dict(facts)
        changed[key] = value
        with open('try-%s/facts.json' % name, 'w') as fh:
            json.dump(changed, fh, indent=1, sort_keys=True)
    PY
    # For each of the two folders:
    for name in wrong-commit readme-hash; do
      # print its name
      printf '%s: ' "$name"
      # check it against the package; it should FAIL, and || true keeps that from ending the block
      python3 mission28.py check state "try-$name" || true
    done
    )
    ```

    ```text
    wrong-commit: FAIL: secret_commit is the commit that removed the credentials, not the one that added them
    readme-hash: FAIL: output_sha256 is the hash in the README, which was recorded for different inputs
    ```

    Compare each line with the `wrong-commit` and `readme-hash` rows for `state` in the table. If `cp` reports that `reference/repo.bundle` does not exist, run step 1 first.

5. See what happens to a `reproduce.sh` that misbehaves. Each line below was inserted into the reference `reproduce.sh` after `set -eu`, then the repository was bundled and checked against seed 145.

    ```text
    python3 -c "import socket; socket.create_connection(('192.0.2.1', 80), 3)"
    FAIL: reproduce.sh failed (exit status 1)
    printf x > /tmp/m28-outside.txt
    FAIL: reproduce.sh failed (exit status 1)
    while :; do :; done
    FAIL: reproduce.sh was stopped by signal 9 (a limit in rules.json)
    /tmp/m28-outside.txt was not created
    ```

    The network attempt fails at once: in the new network namespace there is no route, and Landlock would refuse this TCP connection anyway. A UDP packet, such as a DNS query, is different: Landlock as set up here does not handle UDP, so only the namespace stops it. The write outside the copy is refused, so `bash -e` stops with exit status 1 and the file never appears. The busy loop is killed by the CPU limit after about 4 seconds. A script that sleeps, or that leaves a background process holding its output, is stopped by the 10-second timeout instead. A child that detaches with `setsid` and lets go of the output is the exception: the group kill misses it, as the paragraph after the listing says.

6. Change the answer key and check again.

    ```text
    FAIL: state integrity mismatch
    ```

    The manifest no longer matches, so the checker refuses to grade. This protects the expected answers from accidental edits; it does not prove who made the package.

    To see it yourself, change a copy of the package, never `state` itself. This block copies `state` to `state-edited`, adds one space to the end of the copy's `truth.json` without reading it, runs `check` on the copy with the reference submission, and deletes the copy.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the mission folder ~/m28mission
    cd ~/m28mission
    # Remove any copy left from an earlier run
    rm -rf state-edited
    # Copy the whole package to state-edited; state itself is not touched
    cp -r state state-edited
    # Add one space to the end of the copy's answer key
    printf ' ' >> state-edited/truth.json
    # Check against the changed copy; it should FAIL, and || true keeps that from ending the block
    python3 mission28.py check state-edited reference || true
    # Delete the copy
    rm -rf state-edited
    )
    ```

    ```text
    FAIL: state integrity mismatch
    ```

    Compare it with the line above.

While this Mission was written, on November 7 and 8, 2026, the author checked seventy-two edge cases on seed 145 and seed 16, in five runs in a row of 56 to 57 seconds each on the tested WSL2 machine. You do not run them; they are listed so you know what the checker was tested against.

These all failed:

- A missing `facts.json`.
- Invalid JSON.
- NaN.
- A list instead of an object.
- An extra or a missing key.
- `runbook_step` as text or as true.
- A repeated claim ID.
- Another project's ID.
- A short commit ID, the commit that removed the credentials, the first commit, the commit on the `upload-retry` branch and an ID that is not in the project.
- A `missing_file` that exists.
- A labeled decoy in `unlabeled_files`, an unlabeled file left out, a path that is not on main.
- A read-only step, a step number out of range and the wrong change step.
- A claim with evidence counted as unsupported, an unsupported claim left out, a claim ID that does not exist, a checkable claim counted as overstated.
- The old README hash and a made-up hash.
- No bundle, a bundle that is a link, a text file named `repo.bundle`, a bundle that needs a commit it does not contain, a bundle with no main branch.
- The credentials on the old branch, under the old tag, in a commit message, in a file added and deleted again in the new history, and the original history bundled as it was.
- A missing `HANDOFF.md`, a renamed, swapped or repeated heading, a section of one word, a How to reproduce section that does not name `reproduce.sh`.
- A README that names a missing file, an unlabeled data file left in `data/`, a link to `/etc/hostname` in the repository.
- A claim with no evidence ID, an ID with no index row, an ID whose file is gone, an overclaim word in a claim and in the title, only two claims.
- A missing `reproduce.sh`, an extra output line, a run on the old input recorded with its matching hash, exit status 3.
- A busy loop (stopped by the CPU limit after about 4 seconds), a 60-second sleep, a fork loop and a background process holding the output (each stopped by the 10-second timeout), a write to `/tmp` and a write to another folder outside the copy (both refused.
- Neither file appeared), a TCP connection to 192.0.2.1 and a DNS lookup (no network), 300,000 bytes of output, and a kill of the checker process itself (refused, which needs Landlock ABI 6 or later).
- An edited answer key.
- An extra file in the state.

These passed: the reference answer on both seeds, and a portfolio that uses overclaim words only in What it does not show. After every case, no process started by the case was still running.

A separate test of the wrapper alone, without the network namespace, showed Landlock refusing the TCP connection and the write outside the folder (EACCES) while a write inside it worked. On November 13, 2026 the same seventy-two cases were rerun twice on the tested WSL2 system (kernel 6.18.58.1): all gave the same results, in about 56 seconds a run.

**Self-assessment rubric (the part a script cannot grade).** Score your documents 0, 1 or 2 on each line (the first two lines are about `PORTFOLIO.md`, the next two about `HANDOFF.md` and `RUNBOOK.md`, and the last about all three), then ask someone who has not seen the project to read `HANDOFF.md` and tell you what they would do first.

- **Claims match evidence.** 2: every claim says what someone can open and what it shows, and implies nothing beyond it. 1: every claim has an ID, but one reads bigger than its evidence ("built a detection pipeline" for one script and one rule). 0: a claim asks the reader to trust you.
- **Limits stated.** 2: What it does not show names real limits: FAKE data, small scale, one author, what was dropped and why. 1: a generic disclaimer. 0: nothing.
- **Handoff needs no follow-up.** 2: Ana can run the tool, act on the result and knows whom to call, without contacting Jordan. 1: one question left open. 0: it needs a meeting.
- **Runbook safe to follow.** 2: each change step has a specific verification and a rollback that fits its action. 1: the lines exist but are generic. 0: a change step a new person could not undo.
- **Plain, modest wording.** 2: plain verbs and numbers with units, no hype. 1: a few adjectives doing work that evidence should do. 0: it reads like an advert.

A total of 8 to 10 is a handoff Pat could approve and a portfolio entry you could show. At 6 or 7, fix the lowest line and score again. Below 6, rewrite the claims before anything else.

Limits of this Mission: every project comes from one small generator with four tools, one kind of credential and clean, small data, so a real repository, with years of history, binary files, submodules and secrets in many shapes, is harder; the credential check looks for the exact planted values, not for every secret pattern, which is the job of a real scanner such as Gitleaks or GitHub secret scanning; the FAKE-label rule and the overclaim list are fixed course rules, not an industry standard; rebuilding history as one commit is one clean option among several and throws the old history away; the confinement of `reproduce.sh` was tested on one WSL2 machine and is not a sandbox; and the checker grades facts and structure, so a handoff can pass and still leave Ana with questions.

## If your computer can't run a VM

No VM is needed: the Mission needs Python 3 and git, and its checker needs Linux with Landlock to run your `reproduce.sh`; it was tested only under WSL2. If you cannot run it, use the `seed145` folder in the lab kit. `project-seed145.bundle` is the seed-145 project with all its branches and tags (clone it with any git, including Git for Windows: `git clone project-seed145.bundle work`), next to the same `brief.txt` and `rules.json` that `make --seed 145` writes, without `truth.json` and the manifest.

Do every task in Your tasks on that clone, then compare your files with `reference-seed145/`: `facts.json`, the four documents, `reproduce.sh`, `repo.bundle` and `output.txt`, the reference tool output. Your facts should match exactly and your documents in substance, not wording.

One known gap: the reference runbook's step 5 keeps the generic rollback this Mission calls unworkable for a message; write the specific one (a correction to the same owners) in yours.

On Windows, Python writes CRLF line endings to a console or pipe, so a sha256 of the output computed there differs from the Linux value even when the text is identical; compare the text with `output.txt` instead.

Without `truth.json` you cannot run `check`, so say in your hand-in that you compared by hand, and score your documents with the rubric above. This route was not tested on Windows.

---

[Module 28 overview](00_Module_overview.md)
