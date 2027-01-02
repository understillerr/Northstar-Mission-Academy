#!/usr/bin/env python3
"""Mission C checker: is a purple-team hand-in complete and consistent? Standard library only; no network.
It reads the files in a hand-in folder as data and runs none of them. It checks that the pieces the Mission
asks for are present and agree with each other. It cannot check that what you wrote is true: only you, your
evidence and a reviewer can do that, with the rubric in Check your work.
  missionC.py pairs              list the pairs and what each one's hand-in must hold
  missionC.py check PAIR FOLDER  check the hand-in in FOLDER for PAIR (C.1 to C.17)
  missionC.py check PAIR FOLDER --without-task-8   for a hand-in finished before task 8 was added in January 2027
"""
import argparse
import csv
import io
import re
import sys
from pathlib import Path

# One row per pair. To add a pair, add one row: techniques (ATT&CK IDs the report must name), events (event IDs,
# or for C.8 the identity provider's event types and for C.17 the model's operations, that the lesson's run recorded: each must be in evidence.csv or its absence explained in the report), detection
# (file names accepted for the detection), extra (other files the hand-in needs, as glob patterns).
PAIRS = {
    'C.1': {'title': 'Persistence with scheduled tasks', 'techniques': ['T1053.005'], 'events': ['1', '11', '4698', '8004'],
            'detection': ['detect.ps1', 'detect.jq', 'detect.py'], 'extra': ['*.xml']},
    'C.2': {'title': 'Ransomware precursors: inhibiting recovery', 'techniques': ['T1490'], 'events': ['1'],
            'detection': ['detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.3': {'title': 'Credential dumping from LSASS', 'techniques': ['T1003.001'], 'events': ['10'],
            'detection': ['detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.4': {'title': 'Kerberoasting end to end', 'techniques': ['T1558.003'], 'events': ['4769'],
            'detection': ['detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.5': {'title': 'Data staging and exfiltration', 'techniques': ['T1074.001', 'T1030'], 'events': ['1', '3'],
            'detection': ['outbound.py', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.6': {'title': 'Command and control beaconing over DNS', 'techniques': ['T1071.004'], 'events': ['22'],
            'detection': ['beacon.py', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.7': {'title': 'Lateral movement with remote services', 'techniques': ['T1021.002', 'T1021.006'],
            'events': ['4624', '4648', '5140'], 'detection': ['lateral.py', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.8': {'title': 'Session replay past MFA', 'techniques': ['T1557', 'T1539', 'T1550.004'],
            'events': ['LOGIN', 'CODE_TO_TOKEN', 'REFRESH_TOKEN_ERROR'], 'detection': ['replay.py', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.9': {'title': 'Closing name fallback and NTLM relay', 'techniques': ['T1557.001'], 'events': ['5312'],
            'detection': ['fallback.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.10': {'title': 'LAPS and administrative tiers', 'techniques': ['T1550.002'], 'events': ['4624', '4625', '10018'],
             'detection': ['logontest.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.11': {'title': 'Attack paths in directory ACLs', 'techniques': ['T1098', 'T1098.007'], 'events': ['5136'],
             'detection': ['aclsweep.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.12': {'title': 'Replication rights and the krbtgt key', 'techniques': ['T1003.006', 'T1558.001'],
             'events': ['5136', '4724', '4768', '4769'], 'detection': ['replsweep.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.13': {'title': 'Certificate templates and ESC1', 'techniques': ['T1649'],
             'events': ['4886', '4887', '5136'], 'detection': ['escsweep.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.14': {'title': 'Group Policy rights and managed passwords', 'techniques': ['T1484.001'],
             'events': ['4662'], 'detection': ['gposweep.ps1', 'msasweep.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.15': {'title': 'Delegation settings and the tickets they leave', 'techniques': ['T1558', 'T1550.003'],
             'events': ['4742', '4738', '4624'], 'detection': ['delegsweep.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.16': {'title': 'DSRM and LSA packages on a domain controller', 'techniques': ['T1547.005', 'T1556.001'],
             'events': ['4657', '4622', '4794'], 'detection': ['lsasweep.ps1', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
    'C.17': {'title': 'Microsoft 365 mailbox takeover from the logs', 'techniques': ['T1564.008', 'T1114.003', 'T1528'],
             'events': ['New-InboxRule', 'MailItemsAccessed', 'Consent to application'],
             'detection': ['takeover.py', 'detect.ps1', 'detect.jq', 'detect.py'], 'extra': []},
}
COLUMNS = ['time', 'event_id', 'user', 'integrity', 'detail', 'source', 'run']
RUNS = {'attack', 'blocked', 'task6', 'quiet', 'recorded'}
LIMITS = {'report.md': 60000, 'evidence.csv': 200000}
DETECTION_LIMIT = 20000
# What the report must cover (Mission tasks 2 to 7; after_close checks task 8), each as words any one of which will do
TOPICS = [('the attack and its effect', ['attack']),
          ('the trail', ['trail', 'event']),
          ('the detection', ['detection', 'detect']),
          ('the control', ['control']),
          ('task 6, a procedure the lesson did not run', ['task 6', 'second procedure', 'another procedure']),
          ('what the control does not cover', ["doesn't cover", 'does not cover', 'not cover', 'limit', 'gap']),
          ('the cleanup and revert', ['revert', 'restored', 'snapshot'])]
# Task 8: the answers under the heading 'After you close it', each starting with its word and a colon
AFTER = [('Used', 'what the intruder did with it, and which log shows it'), ('Exposed', 'everything the intruder could reach or may still hold'),
         ('Replace', 'what is replaced or ended, in order'), ('Tell', 'who is told'), ('Unknown', 'what you cannot know, and why')]
AFTER_WORDS = 8   # fewer different words than this say nothing a reader could check
REPORT_WORDS = (250, 1900)
ABSENT = ['missing', 'absent', 'not logged', 'no event', 'not recorded', 'none', 'was off', 'no auditing']
PLACEHOLDER = re.compile(r'^[<\[(*{]|redacted|password|example|\*\*\*', re.I)
SECRET = [re.compile(r'net\s+use\s+\S+\s+(\S+)\s+/u(?:ser)?:', re.I),
          re.compile(r'(?:password|passwd|pwd)\s*[=:]\s*["\']?([^\s"\',;]+)', re.I)]


class Problem(Exception):
    pass


def read(folder, name, limit):
    """Read one hand-in file as text: a regular file directly in the folder, within its size limit, UTF-8."""
    p = folder / name
    if p.is_symlink():
        raise Problem('%s is a link; hand in the file itself' % name)
    if not p.is_file():
        raise Problem('%s is missing' % name)
    if p.stat().st_size > limit:
        raise Problem('%s is over %d bytes' % (name, limit))
    try:
        return p.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        raise Problem('%s is not UTF-8 text' % name)


def after_close(report):
    """Task 8: the problems with the part 'After you close it', or an empty list when all five answers are there."""
    text = re.sub(r'<!--.*?-->', '', report, flags=re.S)
    labels = '|'.join(label for label, _what in AFTER)
    head = re.search(r'^[#*\s]*after you close it[*:.\s]*$', text, re.I | re.M)
    if not head:
        return ['report.md has no part headed "After you close it" (task 8)']
    level = head.group().strip().count('#')             # a heading of this level or above ends the part
    answers, now = {}, None
    for line in text[head.end():].splitlines():
        m = re.match(r'[\s>*#\-\d.]*(%s)[*\s]*:[*\s]*(.*)' % labels, line, re.I) or \
            re.match(r'\s*#+[\s\d.*]*(%s)[*\s]*()$' % labels, line, re.I)
        if m:
            now = m.group(1).capitalize()
            answers[now] = answers.get(now, '') + ' ' + m.group(2)
        elif re.match(r'\s*#{1,%d}\s' % (level or 6), line):
            break
        elif now:
            answers[now] += ' ' + line
    bad, seen = [], {}
    for label, what in AFTER:
        if label not in answers:
            bad.append('"After you close it" has no answer that starts "%s:" (%s)' % (label, what))
            continue
        words = tuple(re.findall(r"[^\W_][\w'.$-]*", answers[label].lower()))
        if len(set(words)) < AFTER_WORDS:
            bad.append('"After you close it", %s: too short to check; say %s' % (label, what))
        elif words in seen:
            bad.append('"After you close it", %s repeats %s word for word' % (label, seen[words]))
        seen.setdefault(words, label)
    return bad


def check(pair, folder, task8=True):
    spec, out, bad = PAIRS[pair], [], []

    def ok(msg):
        out.append('ok    ' + msg)

    def fail(msg):
        out.append('FAIL  ' + msg)
        bad.append(msg)

    texts = {}
    # 1. The two files every hand-in has
    for name in ('report.md', 'evidence.csv'):
        try:
            texts[name] = read(folder, name, LIMITS[name])
            ok('%s is present (%d bytes)' % (name, len(texts[name].encode('utf-8'))))
        except Problem as e:
            fail(str(e))
    # 2. The detection, as a file that is read, never run
    found = [n for n in spec['detection'] if (folder / n).exists()]
    if not found:
        fail('no detection file; expected one of: ' + ', '.join(spec['detection']))
    for name in found:
        try:
            texts[name] = read(folder, name, DETECTION_LIMIT)
            if texts[name].strip():
                ok('detection %s is present (read, not run)' % name)
            else:
                fail('detection %s is empty' % name)
        except Problem as e:
            fail(str(e))
    report = texts.get('report.md', '')
    low = report.lower()
    # 3. evidence.csv: the columns, the runs, and whether this is a recorded-evidence hand-in
    rows, recorded = [], False
    if 'evidence.csv' in texts:
        reader = csv.reader(io.StringIO(texts['evidence.csv']))
        table = [r for r in reader if any(c.strip() for c in r)]
        header = [c.strip().lower() for c in table[0]] if table else []
        if header != COLUMNS:
            fail('evidence.csv must start with the header line: ' + ','.join(COLUMNS))
        else:
            for n, r in enumerate(table[1:], 2):
                if len(r) != len(COLUMNS):
                    fail('evidence.csv line %d has %d columns, not %d' % (n, len(r), len(COLUMNS)))
                    continue
                row = dict(zip(COLUMNS, [c.strip() for c in r]))
                if row['run'] not in RUNS:
                    fail('evidence.csv line %d: run is %r; use one of %s' % (n, row['run'], ', '.join(sorted(RUNS))))
                if not row['time'] or not row['event_id'] or not row['source']:
                    fail('evidence.csv line %d: time, event_id and source may not be empty' % n)
                rows.append(row)
            runs = {r['run'] for r in rows}
            recorded = 'recorded' in runs
            if not rows:
                fail('evidence.csv has no rows')
            elif recorded and runs != {'recorded'}:
                fail('evidence.csv mixes recorded rows with your own; a hand-in is one or the other')
            elif recorded:
                ok('evidence.csv: %d rows, all marked recorded' % len(rows))
                if 'recorded run' not in low:
                    fail('report.md must say plainly that it is written from a "recorded run", not your own')
            else:
                ok('evidence.csv: %d rows from runs: %s' % (len(rows), ', '.join(sorted(runs))))
                for need, why in (('attack', 'task 2'), ('blocked', 'task 5'), ('task6', 'task 6')):
                    if need not in runs:
                        fail('no evidence row with run "%s" (%s)' % (need, why))
    # 4. report.md: length, technique, the seven things it must cover, and task 8
    if report:
        words = len(report.split())
        if REPORT_WORDS[0] <= words <= REPORT_WORDS[1]:
            ok('report.md is %d words' % words)
        else:
            fail('report.md is %d words; two to three pages is about %d to %d' % ((words,) + REPORT_WORDS))
        for t in spec['techniques']:
            if t.lower() not in low:
                fail('report.md never names %s' % t)
        missing = [label for label, words_ in TOPICS if not any(w in low for w in words_)]
        if missing:
            fail('report.md does not cover: ' + '; '.join(missing))
        else:
            ok('report.md names %s and covers the seven parts of tasks 2 to 7' % ' and '.join(spec['techniques']))
        if task8:
            problems = after_close(report)
            for msg in problems:
                fail(msg)
            if not problems:
                ok('"After you close it" answers %s (task 8)' % ', '.join(label for label, _what in AFTER))
        # 5. Every expected event is in the evidence, or the report says why it is not
        have = {r['event_id'] for r in rows}
        for ev in spec['events']:
            if ev in have:
                ok('event %s is in evidence.csv' % ev)
                continue
            explained = any(re.search(r'\b%s\b' % re.escape(ev.lower()), line) and any(a in line for a in ABSENT)
                            for line in low.splitlines())
            if explained:
                ok('event %s is not in evidence.csv and the report explains its absence' % ev)
            else:
                fail('event %s is neither in evidence.csv nor explained as missing in report.md (task 3)' % ev)
        # 6. Claims point at evidence: the report names at least one saved output per run
        if not recorded:
            for stem in ('attack', 'blocked', 'task6'):
                files = sorted(p.name for p in folder.glob(stem + '*') if p.is_file())
                if not files:
                    fail('no saved output or screenshot whose name starts with "%s"' % stem)
                elif not any(f.lower() in low for f in files):
                    fail('report.md never refers to %s' % ' or '.join(files))
                else:
                    ok('report.md refers to a saved "%s" output' % stem)
    # 7. Pair-specific files
    if not recorded:
        for pattern in spec['extra']:
            if not any(p.is_file() for p in folder.glob(pattern)):
                fail('this pair also needs a file matching %s' % pattern)
            else:
                ok('a file matching %s is present' % pattern)
    # 8. Nothing that looks like a real password
    for name, text in texts.items():
        for rx in SECRET:
            for m in rx.finditer(text):
                if not PLACEHOLDER.search(m.group(1)):
                    fail('%s may hold a password near "%s": replace it with <password>' % (name, m.group(0)[:30].split('\n')[0]))
    return out, bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('pairs')
    c = sub.add_parser('check')
    c.add_argument('pair')
    c.add_argument('folder')
    c.add_argument('--without-task-8', action='store_true', help='for a hand-in finished before January 2027')
    a = ap.parse_args()
    if a.cmd == 'pairs':
        for k, s in PAIRS.items():
            print('%s %s: report names %s; events %s; detection %s%s' % (
                k, s['title'], ' and '.join(s['techniques']), ', '.join(s['events']), ' or '.join(s['detection']),
                '; also ' + ', '.join(s['extra']) if s['extra'] else ''))
        return
    if a.pair not in PAIRS:
        sys.exit('unknown pair %r: use one of %s' % (a.pair, ', '.join(PAIRS)))
    folder = Path(a.folder)
    if not folder.is_dir():
        sys.exit('%s is not a folder' % a.folder)
    out, bad = check(a.pair, folder, not a.without_task_8)
    print('Mission C check, pair %s (%s)' % (a.pair, PAIRS[a.pair]['title']))
    print('\n'.join(out))
    if bad:
        print('NOT YET: %d thing(s) to fix. Nothing of yours was run.' % len(bad))
        sys.exit(1)
    if a.without_task_8:
        print('note  task 8 (After you close it) was not checked; a new hand-in needs it')
    print('PASS: the hand-in is complete and consistent. This does not say it is true: now score the rubric.')


if __name__ == '__main__':
    main()
