# Mission C: Run a technique in the lab, catch it in the logs, block it, and prove the block holds

Elective C: Attack and defense pairs

## Briefing

Northstar's SOC lead wants evidence, not opinions. For one ATT&CK technique, she wants to see the attack work in a lab, the log lines it left, a detection that fires on those lines, a control that makes the same attack fail, and proof that the detection still sees the attempt once the control is on. She also wants to know what the control doesn't cover. Last, she asks what the intruder would still hold after the hole is closed: a control stops the next attempt, not the use of what was already taken.

You pick one pair from this elective. Unless its line says otherwise, a pair needs the Windows 11 lab VM and nothing more.

**Pairs that run an attack**

- [Persistence with scheduled tasks](C-01_persistence-with-scheduled-tasks.md) (Lesson C.1) (C.1): scheduled-task persistence, T1053.005.
- [Ransomware precursors: inhibiting recovery](C-02_ransomware-precursors-inhibiting-recovery.md) (Lesson C.2) (C.2): recovery deletion, T1490.
- [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) (C.3): T1003.001.
- [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) (C.4): T1558.003. Needs the lab domain from Mission 11.
- [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5) (C.5): T1074.001 and T1030. Needs a second lab VM as the receiver.
- [Command and control beaconing over DNS](C-06_command-and-control-beaconing-over-dns.md) (Lesson C.6) (C.6): T1071.004. Needs the lab domain and a second lab VM.
- [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (C.7): T1021.002 and T1021.006. Needs the lab domain and a second Windows machine joined to it.
- [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8) (C.8): T1557, T1539 and T1550.004. Needs a lab identity provider in a Linux VM and a second Linux machine, and no lab domain.

**Pairs that run no attack tool**

Here the "attack" run is a planted weakness or a measurement, taken before the control.

- [Closing name fallback and NTLM relay](C-09_closing-name-fallback-and-ntlm-relay.md) (Lesson C.9) (C.9): T1557.001. Needs the lab domain and the member server from C.7. The "attack" run measures the exposure before the control.
- [LAPS and administrative tiers](C-10_laps-and-administrative-tiers.md) (Lesson C.10) (C.10): pass-the-hash, T1550.002. Needs the lab domain and the member server. The "attack" run is a Tier 0 account's logons on the workstation, tested type by type.
- [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11) (C.11): a help desk group's path to Tier 0 through access list entries, T1098 and T1098.007. Needs the lab domain and the Windows 11 VM. The "attack" run is three misconfigurations planted inside a snapshot and read from an ordinary user's seat.
- [Replication rights and the krbtgt key](C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12) (C.12): DCSync and golden tickets as a defender sees them, T1003.006 and T1558.001. Needs the lab domain and the Windows 11 VM. The "attack" run is two grants planted inside a snapshot, and a real TGT from before a krbtgt reset still getting a service ticket.
- [Certificate templates and ESC1](C-13_certificate-templates-and-esc1.md) (Lesson C.13) (C.13): AD CS ESC1 as a defender sees it, T1649. Needs the lab domain, the member server and the Windows 11 VM. The "attack" run is one bad template planted inside a snapshot, and one request in the help desk user's own name.
- [Group Policy rights and managed passwords](C-14_group-policy-rights-and-managed-passwords.md) (Lesson C.14) (C.14): GPO edit and link rights and gMSA password readers as a defender sees them, T1484.001. Needs the lab domain and the Windows 11 VM. The "attack" run is four grants planted inside a snapshot, and one read of a managed password by the help desk user.
- [Delegation settings and the tickets they leave](C-15_delegation-settings-and-the-tickets-they-leave.md) (Lesson C.15) (C.15): unconstrained, constrained and resource-based delegation as a defender sees them, T1558 and T1550.003. Needs the lab domain, the member server and the Windows 11 VM. The "attack" run is three delegation settings planted inside snapshots, and one share listed by an administrator.
- [DSRM and LSA packages on a domain controller](C-16_dsrm-and-lsa-packages-on-a-domain-controller.md) (Lesson C.16) (C.16): the DSRM logon setting and the LSA's package lists as a defender sees them, T1547.005 and T1556.001. Needs only the domain controller. The "attack" run is two inert settings planted inside a snapshot, and nothing touches LSASS's memory.
- [Microsoft 365 mailbox takeover from the logs](C-17_microsoft-365-mailbox-takeover-from-the-logs.md) (Lesson C.17) (C.17): hiding and forwarding rules and an app consent, T1564.008, T1114.003 and T1528. Needs no VM and no tenant: its tenant is an offline Python model in WSL that writes made-up records shaped like Microsoft's logs, and its "attack" run is the model's takeover.

You run your pair end to end in your own isolated lab, the way the lessons did, and hand in a short purple-team report with the evidence behind every claim. Then you test one procedure for the same technique that the lesson didn't run, and report honestly whether your control and your detection hold against it. Last, on paper, you write what has to happen after the hole is closed.

A checker script, `missionC.py`, tells you whether your hand-in is complete and consistent: every file present, every expected event in your evidence or its absence explained, every part of the report there, task 8's five answers included, no password left in a file. It reads your files as data and runs none of them. It cannot tell whether what you wrote is true. The Check your work section gives the questions a reviewer asks for that, and the lessons' recorded outputs to compare with.

## Before you start

Complete the lesson for the pair you choose: [Persistence with scheduled tasks](C-01_persistence-with-scheduled-tasks.md) (Lesson C.1), [Ransomware precursors: inhibiting recovery](C-02_ransomware-precursors-inhibiting-recovery.md) (Lesson C.2), [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3), [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4), [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5), [Command and control beaconing over DNS](C-06_command-and-control-beaconing-over-dns.md) (Lesson C.6), [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) or [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8). The safe-run rules (isolated VM, snapshot first, read every test, revert afterward) come from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5), and Sysmon and `auditpol` from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).

You need a Windows 11 lab VM with Sysmon, an ordinary user account and an administrator account, and Invoke-AtomicRedTeam installed as [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) shows. Take a snapshot after the install and disconnect the VM's network before you run anything.

- For C.5 and C.6 you also need a Linux VM on the same host-only network, and Zeek in WSL from *Intrusion detection and prevention* for the network view.
- For C.4, C.6 and C.7 you also need the Mission 11 domain controller, with every VM snapshotted while powered off, and for C.7 a second Windows machine joined to the domain with an account that administers only that machine; an unactivated Windows Server evaluation shuts itself down after an hour once its first 10 days have passed, so plan the domain controller's part to fit in an hour.
- C.8 is the exception to the first sentence: it needs no Sysmon and no Atomic Red Team, only a browser on the Windows VM, the identity provider [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8) builds in a Linux VM with saved events switched on, a second Linux machine to replay from, and an authenticator app.
- C.9 also needs no Sysmon and no Atomic Red Team: the domain controller, the Windows VM and the member server from C.7, and `pktmon`, which Windows includes.
- C.10 needs the same three machines and nothing to install: the LAPS PowerShell module and the `LogonUser` function its `logontest.ps1` calls are part of Windows.
- C.11 needs the domain controller and the Windows 11 VM and nothing to install: `dsacls`, the Active Directory module and ADSI are part of Windows.
- C.12 needs the same two machines and nothing to install (`repadmin`, `klist` and `auditpol` are part of Windows), and resets the lab domain's krbtgt password twice, so run it only inside a snapshot.
- C.13 needs the domain controller, the member server and the Windows 11 VM, and adds the AD CS certification authority role to the member server in a setup block, so run it only inside snapshots of all three.
- C.14 needs the domain controller and the Windows 11 VM and nothing to install, and adds a KDS root key to the lab domain, so run it only inside snapshots of both.
- C.15 needs the domain controller, the member server and the Windows 11 VM and nothing to install, so run it only inside snapshots of all three.
- C.16 needs only the domain controller and nothing to install, and restarts it twice, so run it only inside a snapshot of it.
- C.17 needs only WSL and Python 3: no VM, no Sysmon, no Atomic Red Team and no Microsoft account; its "snapshot" is `m365sim.py reset`.

Plan about three and a half hours.

If you can't run a Windows VM, see the last section.

Save the checker below as `missionC.py` in a folder of its own in your Linux home, such as `~/missionC`, and read it before you run it. `python3 missionC.py pairs` lists what each pair's hand-in must hold.

**Linux**

```python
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
```

## Your tasks

1. Choose your pair and read its atomic tests again: the commands, whether they need administrator rights, the prerequisites and the cleanup. Write down, before running anything, what you expect each test to do as your ordinary user and as an administrator.
2. Take a snapshot. Run the attack the way the lesson did and confirm its effect yourself. Don't trust the framework's exit code. What to look for in each pair (C.9 to C.17 run no attack tool):

    - **C.1:** `schtasks /query` or `Get-ScheduledTask`.
    - **C.2:** `vssadmin list shadows` and `bcdedit /enum`.
    - **C.3:** `Test-Path` on the dump file, deleting it at once if it exists.
    - **C.4:** `klist`.
    - **C.5:** The rebuilt file's hash on the receiver.
    - **C.6:** The listener's output on the receiver.
    - **C.7:** `whoami` and `hostname` printed from the other machine and the file you copied there.
    - **C.8:** The user's account read from the other machine with no password or code sent.
    - **C.9:** The fallback packets `fallback.ps1` counts for one mistyped name and `Signed False` from `Get-SmbConnection` for a client that doesn't require signing.
    - **C.10:** LAPS event 10024 and the shared or never-rotated local administrator passwords before LAPS, and `logontest.ps1`'s 4624 for the Tier 0 account's interactive logon on the workstation.
    - **C.11:** `aclsweep.ps1`'s rows for the three planted entries and the help desk's writable attributes on `DC01` from the workstation.
    - **C.12:** `replsweep.ps1`'s rows for the two planted grants, and a service ticket issued with a TGT older than the first krbtgt reset.
    - **C.13:** `escsweep.ps1`'s `FINDING` row for the planted template and the CA's 4887 for the help desk user's own request.
    - **C.14:** `gposweep.ps1`'s `edit`, `files` and `link` rows and `msasweep.ps1`'s `reader` and `can-grant` rows for the planted grants, and the help desk user's one read of the managed password.
    - **C.15:** `delegsweep.ps1`'s `unconstrained`, `constrained` and `can-set-rbcd` rows for the planted settings, and the forwarded TGT `klist` shows on the member server after an administrator lists one of its shares.
    - **C.16:** `lsasweep.ps1`'s findings for the planted DSRM value and package entry, and the 4657 event for each.
    - **C.17:** `trail.py`'s timeline for the attack day and the rules and grants `m365sim.py status` shows.
3. Find the trail. Record every relevant event in a table: time, event ID, user, integrity level, command line or task name, and which program wrote it. If an event you expected is missing, find out why (an audit policy, a log that's off, a Sysmon configuration that doesn't collect it) and say so.
4. Write the detection and show it firing on your run. Keep its allowlist or filter as narrow as you can, and run it once more over a period with no attack to see what it says when nothing happened.
5. Apply the control, then run the same attack again and record the failure and the evidence the control left. Test the control before enforcing it where you can. What to check first for each pair:

    - **C.1:** `Test-AppLockerPolicy`.
    - **C.2:** `whoami /groups` for the account.
    - **C.3:** Read `RunAsPPL` and WinInit event 12 first, because the control may already be on.
    - **C.4:** The inventory of user accounts with SPNs.
    - **C.5:** A list of what the VM legitimately sends, so the allow list keeps it.
    - **C.6:** A check that no legitimate client uses the domain you block.
    - **C.7:** The list of hosts that really administer the server, the network profile in force and every firewall rule for the port.
    - **C.8:** What a shorter session maximum costs every user, tried on a test realm or a test user first, and after the revocation a second replay once any lifetime setting you changed has been put back.
    - **C.9:** The GPO applied to one test workstation by security filtering before any other machine, and a new mistyped name for every test.
    - **C.10:** The schema update inside a snapshot, the LAPS-managed local administrator enabled and its password read before any deny right is applied, and SceCli event 1704 on the workstation before you test.
    - **C.11:** The plants made inside a snapshot, and Audit Directory Service Changes with a SACL on the Tier 0 objects turned on first if you want event 5136, which is not configured by default.
    - **C.12:** The plants and both krbtgt resets made inside a snapshot, with Directory Service Changes and Kerberos failure auditing turned on first.
    - **C.13:** The CA role, the template and the request made inside snapshots, with Certification Services auditing, the CA audit filter and an audit entry on the templates container turned on first.
    - **C.14:** The grants, the KDS root key and the gMSA made inside snapshots, with Directory Service Access auditing and the SACL entry on the password attribute turned on first.
    - **C.15:** The settings made inside snapshots of all three VMs, with Computer and User Account Management auditing on first.
    - **C.16:** The two settings made inside a snapshot of the domain controller, with Audit Registry, Audit Security System Extension and the key's audit entry on first.
    - **C.17:** The money step first (written down, because the model can't run it), then the response in the lesson's order (the account disabled first, a new password before it opens again) and the two tenant settings, with `takeover.py` run over the ordinary week first so you know it is quiet.
6. Run one procedure for the same technique that the lesson didn't: another atomic test in the same file, or another built-in way to do the same thing, read first and run only in the VM. Record whether the control stopped it and whether the detection saw it.
7. Clean up with the tests' cleanup commands, then revert the VM to the snapshot you took in task 2, and note that you did.
8. Write what comes after, as if the run had been a real attack. This task is on paper: change nothing in the lab. End the report with a part headed **After you close it**. For C.9 to C.16, suppose somebody had used the weakness you planted or measured. Write five answers, each starting with its word and a colon:

    - **Used:** what the intruder did with what they took, and which log shows it. If you find no sign of use, name the log you searched and up to what time.
    - **Exposed:** every password, hash, ticket, session, certificate, file and machine the intruder could reach. Ask what they could have taken, not only what you saw them use.
    - **Replace:** what you do about each, in this order: save the evidence (don't let a slow copy hold up the next step); disable the account or give it a new password; end its sessions and tokens; close other ways in, such as a task, a rule, a grant or an account they added; then search for past use. Name who does each step and the check that proves it worked.
    - **Tell:** who has to know: the owner of the account, the machine or the data, and for C.17 finance and the bank before anything else.
    - **Unknown:** what no log can tell you, and why.

    For example, after C.4 the control stops the next ticket request, but the tickets already taken can still be guessed offline until each account has a new password or is disabled. A report that ends with the control leaves the intruder in.

## What to hand in

Put these in `My_Work/C_Attack_and_defense_pairs`:

- `report.md`, two to three pages: the technique and procedures you ran, what the attack did, the trail, the detection, the control, task 6's result, what the control doesn't cover, the revert, and the part **After you close it** with its five answers.
- `evidence.csv`: the table from task 3, one row per event. Its first line is exactly `time,event_id,user,integrity,detail,source,run`. `detail` is the command line, task name or share; `source` is the log that wrote the event; `run` is `attack`, `blocked`, `task6` or `quiet`. Put quotes around a field that holds a comma. For C.8 the events are the identity provider's: `event_id` holds the event type (`LOGIN`, `CODE_TO_TOKEN`, `REFRESH_TOKEN_ERROR`), `detail` the source address and session ID, `source` the identity provider's saved events or its server log, `integrity` a hyphen, and `user` the account the session belongs to. For C.17 the events are the model's records: `event_id` holds the operation or activity (`New-InboxRule`, `MailItemsAccessed`, `Consent to application`), `detail` the address and session ID or the rule's parameters, `source` the log file (`ual.jsonl`, `audit.jsonl`, `signins.jsonl`), `integrity` a hyphen, and `user` the account.
- Your detection as a file (`detect.ps1`, `detect.jq` or `detect.py`, or `outbound.py`, `beacon.py`, `lateral.py`, `replay.py`, `fallback.ps1`, `logontest.ps1`, `aclsweep.ps1`, `replsweep.ps1`, `escsweep.ps1`, `gposweep.ps1`, `msasweep.ps1`, `delegsweep.ps1`, `lsasweep.ps1` or `takeover.py` for C.5, C.6, C.7, C.8, C.9, C.10, C.11, C.12, C.13, C.14, C.15, C.16 and C.17), and for C.1 the AppLocker policy file you applied, as an `.xml` file.
- Screenshots or saved console output for the attack, the blocked attack and task 6, with names that start `attack`, `blocked` and `task6` (for example `attack-1.png`), and the report naming at least one of each.

Every value must come from your own VM. Where you couldn't observe something, the report says so instead of filling it in. Replace any password that appears in a command line with `<password>` before you save it: [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) shows how one ends up in a log. For C.8, never save a cookie or a token in the hand-in: record its length and its decoded claims, and delete the copies when you finish.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report, the evidence table and your detection instead, never the atomic test files.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-C` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies `report.md`, `evidence.csv`, your detection and your screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-C` in your portfolio repository (a repository of your own work, private at first, described in [Building a portfolio](../28_Professional_practice_and_portfolio/28-03_portfolio.md) (Lesson 28.3)). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

1. Run the checker on your hand-in folder, with your pair's number, from the folder that holds `missionC.py`. From WSL, your Windows `My_Work` folder is under `/mnt/c/`; put its path in quotes if it holds spaces:

    **Linux**

    ```bash
    # Check the hand-in for pair C.7 in the folder named hand-in (use your own pair and path)
    python3 missionC.py check C.7 hand-in
    ```

    It prints one line per check and ends with `PASS` or `NOT YET` and the number of things to fix. A `FAIL` line says what is missing, never what the answer should be. For an event your run did not produce, either find it or say in `report.md` why it is missing, on a line that names the event ID. `PASS` means complete and consistent, not correct: the next steps are still yours.

    Task 8 was added in January 2027. If you finished this Mission before that, your hand-in still counts: add `--without-task-8` to the command to check it by the rules it was written for. Adding the part to your old report is worth the time.
2. Compare your run with the lesson's recorded outputs. The shape should match. Times, IDs and counts will differ.

    - **C.1:** The task created as an ordinary user, Sysmon Event ID 1 and 11, a 4698 only after the audit policy is on, then "This program is blocked by group policy" and 8004 events after the policy.
    - **C.2:** The shadow copy gone and recovery off as administrator, then permission errors as the ordinary user, with RULE3 matching both.
    - **C.3:** Refusals from AMSI, Defender and LSA protection, no Event ID 10 for a refused attempt, and the SAM hives saved with LSA protection on.
    - **C.4:** One RC4 ticket among AES ones, one alert for the sweep, a failed request after the control, and no alert for a single AES request.
    - **C.5:** A rebuilt file with the staged file's hash, no Event ID 11 for the zip, one `outbound.py` line, then one firewall drop per chunk after the policy.
    - **C.6:** Every query reaching the receiver from the domain controller's address, Event ID 22 with status 9002 and then 9005 after the policy, and one `BEACON` line.
    - **C.7:** Refusals as the ordinary user, elevated type 3 logons from the workstation's address, no 5140 until auditing is on and the connection is new, a timeout with `DROP` lines after the firewall scope, error 67 after the administrative shares are removed, and success from the admin host.
    - **C.8:** The sign-in page without the cookie and a login code with it, `LOGIN` and `CODE_TO_TOKEN` events for one session ID from two addresses, a session list that shows one address, a refusal past the session maximum, a refusal after the revocation with `REFRESH_TOKEN_ERROR` saved only if that type is among the saved types, and a token that still passes a signature-and-expiry check.
    - **C.9:** Fallback packets on LLMNR, mDNS and NBT-NS before the GPO and none (or a stray NetBIOS broadcast in the first seconds) after, event 5312 naming the GPO, `Signed False` then `True` for the same client, and a UDP 137 listener until the card setting removes it.
    - **C.10:** Event 10018 on both machines and two different encrypted passwords, type 2 allowed and then refused with `0xc000015b`, NTLM refused with `0xc000006e` after Protected Users, and batch logons allowed until all five deny rights are set.
    - **C.11:** Plants A and B in the first sweep and C only in the second, traced to the Domain Controllers OU, the help desk's writable attributes on `DC01` going to 0, and SDProp setting `adminCount` and removing a re-planted entry. If you didn't turn on directory change auditing, say in the report that event 5136 wasn't recorded and why.
    - **C.12:** A in the first sweep and B only in the second, 5136 for each change, a service ticket from a TGT older than reset 1, and after reset 2 a 4769 failure `0x1f` with no account name followed by a new 4768.
    - **C.13:** The planted template the only `FINDING`, 4886, 4898 and 4887 for the own-name request, the sweep clean after the fixes, and the certificate still valid until the CA database search revokes it (4870).
    - **C.14:** The help desk's GPO rights as `edit`, `files` and `link` rows and its writable attributes going to 0, the reader and can-grant rows, one 4662 naming `msDS-ManagedPassword` for the help desk user's read, nothing returned after the fixes, and the old gMSA replaced because its password stayed good.
    - **C.15:** The three settings in the sweep, the help desk user able to write only the resource-based attribute, a forwarded TGT on the member server with a 4624 at the Delegation level, no forwardable TGT after the sensitive flag but the older session's ticket kept until the restart, and nothing left after the fixes.
    - **C.16:** Both plants and LSA protection off in the sweep, a 4657 for every change, ten 4622 loads with nothing naming the planted package, and after the fixes and a second restart a clean sweep and WinInit event 12.
    - **C.17:** One alert per step on the attack day and none on the ordinary week, the replay refused after the revocation, the forward bounced with 5.7.520 and the consent refused after the two settings while the hiding rule and the reading still happened, and with a passkey only a 50074 sign-in.
3. Compare your **After you close it** with what the lessons left open:

    - **C.1 and C.2:** Somebody could already run programs on the machine, in C.2 as an administrator. Blocking the task or the deletion doesn't remove them.
    - **C.3:** If a dump or the saved hives had left the machine, every account whose password or hash is in them needs a new password.
    - **C.4:** Service tickets were taken for two accounts, `svc-web` too. Each gets a new long random password or is disabled.
    - **C.5:** The file is gone and can't be called back. Its owner has to know what was in it. The account and the machine that sent it may still be the intruder's: disable the account and isolate the machine.
    - **C.6:** The machine that sent the beacon may still be under control. Isolate it. Blocking one domain isn't enough.
    - **C.7:** `srvadmin`'s password, and every password an administrator on the server could have taken there.
    - **C.8:** The password typed into the fake page, all sessions, tokens until they expire, and any sign-in method that was added.
    - **C.9 to C.11:** The accounts and machines that could have been reached through the weakness, and how long it was open. In C.9 that includes every password whose network sign-in was caught, because it can be guessed offline. In C.10 it's the shared local password on every machine that has it.
    - **C.12:** Every password hash in the domain, not only krbtgt's.
    - **C.13:** The certificate. Fixing the template doesn't end it; it is good until it expires or every machine that accepts it has read the list that revokes it.
    - **C.14:** The managed password that was read. It stays good after the right to read it is removed, so replace the account, as the lesson did.
    - **C.15:** The administrator's forwarded ticket. Ending the session removes it from the server, but a copy works until it expires and can be renewed. Restart the server, treat it as taken over, and treat the administrator's account as used by somebody else.
    - **C.16:** The DSRM password, and every password typed at a sign-in on that domain controller while a planted package was loaded. Whoever could plant it was an administrator of the domain, so go on as for C.12.
    - **C.17:** The payment first. Then the account, the app's access, the mail that was read, and other accounts hit by the same attacker.
4. Read your report as the SOC lead would. Every claim about what happened points to a row in `evidence.csv` or a screenshot; every "blocked" has the blocked output beside it; task 6 says plainly whether the control held.
5. Run your detection over a quiet period and write down how many alerts it raised. If it alerts on routine administration, narrow it and say how.
6. Self-assessment rubric. Score each line 0, 1 or 2, then ask someone who hasn't seen your run to read the report and tell you what they'd question first ([nobody to ask?](../../Reference_Library/10_When_you_are_stuck.md)):
   - The attack's effect was confirmed directly, not from the framework's summary.
   - Every expected event is present, or its absence is explained.
   - The detection names who, what and when, and its allowlist is justified.
   - The control was tested before it was enforced, and the attack's failure is shown.
   - Task 6 reports what the control and the detection did against a procedure the lesson didn't run.
   - The VM was cleaned up and reverted, and the report says so.
   - "After you close it" leaves the intruder nothing. 2: everything they took or could have taken is named, each with a step, an owner and a check, in the right order (the account or its password before the sessions). 1: the steps are there, but something taken is missing, or nobody is named. 0: something that was taken still works at the end, such as C.4's ticket, C.7's password or C.17's payment.

## If your computer can't run a VM

Work from the recorded evidence instead. C.17 needs no VM, so it has no recorded-run version: run its model in WSL. For any other pair:

1. **Evidence:** use the lesson's worked-example outputs and its Try it data files. They're in `~/mClab`, in the folder for your pair: `tasks` (C.1), `recovery` (C.2), `lsass` (C.3), `roast` (C.4), `exfil` (C.5), `beacon` (C.6), `lateral` (C.7), `replay` (C.8), `fallback` (C.9), `tiers` (C.10), `aclpaths` (C.11), `replkey` (C.12), `esc1` (C.13), `gpomsa` (C.14), `delegation` (C.15) or `lsa` (C.16).
2. **Files:** write `report.md` and `evidence.csv` from them, with `recorded` in every row's `run` column. The checker then stops asking for screenshots and for C.1's policy file.
3. **Label:** put the words "recorded run" and the lesson's run date in the report: November 26, 2026 for C.1 to C.7, November 27 for C.8, December 7 for C.9 to C.12, December 8 for C.13, or December 10 for C.14 to C.16.
4. **Task 4:** show the lesson's detection and its output on the data files. For most pairs that is its `jq` filter. These use something else:
    - C.3 Part 1, C.5, C.6, C.7 and C.8: the lesson's Python script.
    - C.9: Part 1's `awk` lines.
    - C.10: `tiercheck.py` and `lapscheck.py`.
    - C.11: `acecheck.py` and `paths.py`.
    - C.12: `repcheck.py` and `tgtgap.py`.
    - C.13: `esc1check.py` and `namecheck.py`.
    - C.14 and C.15: `rowcheck.py` and `paths.py`.
    - C.16: `allowcheck.py` and `dcwatch.py`.
5. **Task 6:** use Try it Part 2 of the lesson you chose, which tests procedures the lab didn't run, and say what you would need to confirm in a VM.
6. **Task 8:** the same as for everyone. It is on paper, so you need no VM for it.

A reviewer should be able to tell at a glance that nothing in the report was observed by you.

---

[Elective C overview](00_Module_overview.md)
