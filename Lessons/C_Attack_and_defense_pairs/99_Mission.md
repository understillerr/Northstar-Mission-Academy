# Mission C: Run a technique in the lab, catch it in the logs, block it, and prove the block holds

Elective C: Attack and defense pairs

## Briefing

Northstar's SOC lead wants evidence, not opinions. For one ATT&CK technique, she wants to see the attack work in a lab, the log lines it left, a detection that fires on those lines, a control that makes the same attack fail, and proof that the detection still sees the attempt once the control is on. She also wants to know what the control doesn't cover.

You pick one pair from this elective: scheduled-task persistence (T1053.005, [Persistence with scheduled tasks](C-01_persistence-with-scheduled-tasks.md) (Lesson C.1)), recovery deletion (T1490, [Ransomware precursors: inhibiting recovery](C-02_ransomware-precursors-inhibiting-recovery.md) (Lesson C.2)), credential dumping from LSASS (T1003.001, [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)), Kerberoasting (T1558.003, [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4), which needs the lab domain from Mission 11), data staging and exfiltration (T1074.001 and T1030, [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5), which needs a second lab VM as the receiver) command and control beaconing over DNS (T1071.004, [Command and control beaconing over DNS](C-06_command-and-control-beaconing-over-dns.md) (Lesson C.6), which needs the lab domain and a second lab VM), lateral movement with remote services (T1021.002 and T1021.006, [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7), which needs the lab domain and a second Windows machine joined to it) session replay past MFA (T1557, T1539 and T1550.004, [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8), which needs a lab identity provider in a Linux VM and a second Linux machine, and no lab domain) or closing name fallback and NTLM relay (T1557.001, [Closing name fallback and NTLM relay](C-09_closing-name-fallback-and-ntlm-relay.md) (Lesson C.9), which needs the lab domain and the member server from [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7), and runs no attack tool: its "attack" run is the measurement of the exposure before the control), or LAPS and administrative tiers (T1550.002, pass-the-hash, [LAPS and administrative tiers](C-10_laps-and-administrative-tiers.md) (Lesson C.10), which needs the lab domain and the member server, and also runs no attack tool: its "attack" run is a Tier 0 account's logons on the workstation, tested type by type before the control), or attack paths in directory ACLs (T1098 and T1098.007, a help desk group's path to Tier 0 through access list entries, [Attack paths in directory ACLs](C-11_attack-paths-in-directory-acls.md) (Lesson C.11), which needs the lab domain and the Windows 11 VM and also runs no attack tool: its "attack" run is three misconfigurations planted inside a snapshot and read from an ordinary user's seat before the fixes), or replication rights and the krbtgt key (T1003.006 and T1558.001, DCSync and golden tickets as a defender sees them, [Replication rights and the krbtgt key](C-12_replication-rights-and-the-krbtgt-key.md) (Lesson C.12), which needs the lab domain and the Windows 11 VM and also runs no attack tool: its "attack" run is two grants planted inside a snapshot, and a real TGT from before a krbtgt reset still getting a service ticket), or certificate templates and ESC1 (T1649, AD CS ESC1 as a defender sees it, [Certificate templates and ESC1](C-13_certificate-templates-and-esc1.md) (Lesson C.13), which needs the lab domain, the member server and the Windows 11 VM and also runs no attack tool: its "attack" run is one bad template planted inside a snapshot, and one request in the help desk user's own name), or Group Policy rights and managed passwords (T1484.001, GPO edit and link rights and gMSA password readers as a defender sees them, [Group Policy rights and managed passwords](C-14_group-policy-rights-and-managed-passwords.md) (Lesson C.14), which needs the lab domain and the Windows 11 VM and also runs no attack tool: its "attack" run is four grants planted inside a snapshot, and one read of a managed password by the help desk user), or Delegation settings and the tickets they leave (T1558 and T1550.003, unconstrained, constrained and resource-based delegation as a defender sees them, [Delegation settings and the tickets they leave](C-15_delegation-settings-and-the-tickets-they-leave.md) (Lesson C.15), which needs the lab domain, the member server and the Windows 11 VM and also runs no attack tool: its "attack" run is three delegation settings planted inside snapshots, and one share listed by an administrator), or DSRM and LSA packages on a domain controller (T1547.005 and T1556.001, the DSRM logon setting and the LSA's package lists as a defender sees them, [DSRM and LSA packages on a domain controller](C-16_dsrm-and-lsa-packages-on-a-domain-controller.md) (Lesson C.16), which needs only the domain controller and also runs no attack tool: its "attack" run is two inert settings planted inside a snapshot, and nothing touches LSASS's memory), or a Microsoft 365 mailbox takeover from the logs (T1564.008, T1114.003 and T1528, hiding and forwarding rules and an app consent, [Microsoft 365 mailbox takeover from the logs](C-17_microsoft-365-mailbox-takeover-from-the-logs.md) (Lesson C.17), which needs no VM and no tenant: its tenant is an offline Python model in WSL that writes made-up records shaped like Microsoft's logs, and its "attack" run is the model's takeover). You run it end to end in your own isolated lab, the way the lessons did, and hand in a short purple-team report with the evidence behind every claim. Then you test one procedure for the same technique that the lesson didn't run, and report honestly whether your control and your detection hold against it.

A checker script, `missionC.py`, tells you whether your hand-in is complete and consistent: every file present, every expected event in your evidence or its absence explained, every part of the report there, no password left in a file. It reads your files as data and runs none of them. It cannot tell whether what you wrote is true. Check your work gives the questions a reviewer asks for that, and the lessons' recorded outputs to compare with.

## Before you start

Complete the lesson for the pair you choose: [Persistence with scheduled tasks](C-01_persistence-with-scheduled-tasks.md) (Lesson C.1), [Ransomware precursors: inhibiting recovery](C-02_ransomware-precursors-inhibiting-recovery.md) (Lesson C.2), [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3), [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4), [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5), [Command and control beaconing over DNS](C-06_command-and-control-beaconing-over-dns.md) (Lesson C.6), [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) or [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8). The safe-run rules (isolated VM, snapshot first, read every test, revert afterward) come from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5), and Sysmon and `auditpol` from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).

You need a Windows 11 lab VM with Sysmon, an ordinary user account and an administrator account, and Invoke-AtomicRedTeam installed as [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) shows. Take a snapshot after the install and disconnect the VM's network before you run anything. For C.5 and C.6 you also need a Linux VM on the same host-only network, and Zeek in WSL from *Intrusion detection and prevention* for the network view. For C.4, C.6 and C.7 you also need the Mission 11 domain controller, with every VM snapshotted while powered off, and for C.7 a second Windows machine joined to the domain with an account that administers only that machine; an unactivated Windows Server evaluation shuts itself down after an hour once its first 10 days have passed, so plan the domain controller's part to fit in an hour. C.8 is the exception to the first sentence: it needs no Sysmon and no Atomic Red Team, only a browser on the Windows VM, the identity provider [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8) builds in a Linux VM with saved events switched on, a second Linux machine to replay from, and an authenticator app. C.9 also needs no Sysmon and no Atomic Red Team: the domain controller, the Windows VM and the member server from C.7, and `pktmon`, which Windows includes. C.10 needs the same three machines and nothing to install: the LAPS PowerShell module and the `LogonUser` function its `logontest.ps1` calls are part of Windows. C.11 needs the domain controller and the Windows 11 VM and nothing to install: `dsacls`, the Active Directory module and ADSI are part of Windows. C.12 needs the same two machines and nothing to install (`repadmin`, `klist` and `auditpol` are part of Windows), and resets the lab domain's krbtgt password twice, so run it only inside a snapshot. C.13 needs the domain controller, the member server and the Windows 11 VM, and adds the AD CS certification authority role to the member server in a setup block, so run it only inside snapshots of all three. C.14 needs the domain controller and the Windows 11 VM and nothing to install, and adds a KDS root key to the lab domain, so run it only inside snapshots of both. C.15 needs the domain controller, the member server and the Windows 11 VM and nothing to install, so run it only inside snapshots of all three. C.16 needs only the domain controller and nothing to install, and restarts it twice, so run it only inside a snapshot of it. C.17 needs only WSL and Python 3: no VM, no Sysmon, no Atomic Red Team and no Microsoft account; its "snapshot" is `m365sim.py reset`. Plan about three hours. If you can't run a Windows VM, see the last section.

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
# What the report must cover (Mission tasks 2 to 7), each as words any one of which will do
TOPICS = [('the attack and its effect', ['attack']),
          ('the trail', ['trail', 'event']),
          ('the detection', ['detection', 'detect']),
          ('the control', ['control']),
          ('task 6, a procedure the lesson did not run', ['task 6', 'second procedure', 'another procedure']),
          ('what the control does not cover', ["doesn't cover", 'does not cover', 'not cover', 'limit', 'gap']),
          ('the cleanup and revert', ['revert', 'restored', 'snapshot'])]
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


def check(pair, folder):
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
    # 4. report.md: length, technique, the seven things it must cover
    if report:
        words = len(report.split())
        if 250 <= words <= 1500:
            ok('report.md is %d words' % words)
        else:
            fail('report.md is %d words; one to two pages is about 250 to 1500' % words)
        for t in spec['techniques']:
            if t.lower() not in low:
                fail('report.md never names %s' % t)
        missing = [label for label, words_ in TOPICS if not any(w in low for w in words_)]
        if missing:
            fail('report.md does not cover: ' + '; '.join(missing))
        else:
            ok('report.md names %s and covers all seven parts' % ' and '.join(spec['techniques']))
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
    out, bad = check(a.pair, folder)
    print('Mission C check, pair %s (%s)' % (a.pair, PAIRS[a.pair]['title']))
    print('\n'.join(out))
    if bad:
        print('NOT YET: %d thing(s) to fix. Nothing of yours was run.' % len(bad))
        sys.exit(1)
    print('PASS: the hand-in is complete and consistent. This does not say it is true: now score the rubric.')


if __name__ == '__main__':
    main()
```

## Your tasks

1. Choose your pair and read its atomic tests again: the commands, whether they need administrator rights, the prerequisites and the cleanup. Write down, before running anything, what you expect each test to do as your ordinary user and as an administrator.
2. Take a snapshot. Run the attack the way the lesson did and confirm its effect yourself (`schtasks /query` or `Get-ScheduledTask` for C.1; `vssadmin list shadows` and `bcdedit /enum` for C.2; `Test-Path` on the dump file for C.3, deleting it at once if it exists; `klist` for C.4; the rebuilt file's hash on the receiver for C.5; the listener's output on the receiver for C.6; `whoami` and `hostname` printed from the other machine and the file you copied there for C.7; the user's account read from the other machine with no password or code sent for C.8; for C.9, which runs no attack tool, the fallback packets `fallback.ps1` counts for one mistyped name and `Signed False` from `Get-SmbConnection` for a client that doesn't require signing; for C.10, which runs no attack tool either, LAPS event 10024 and the shared or never-rotated local administrator passwords before LAPS, and `logontest.ps1`'s 4624 for the Tier 0 account's interactive logon on the workstation; for C.11, `aclsweep.ps1`'s rows for the three planted entries and the help desk's writable attributes on `DC01` from the workstation; for C.12, `replsweep.ps1`'s rows for the two planted grants, and a service ticket issued with a TGT older than the first krbtgt reset; for C.13, `escsweep.ps1`'s `FINDING` row for the planted template and the CA's 4887 for the help desk user's own request; for C.14, `gposweep.ps1`'s `edit`, `files` and `link` rows and `msasweep.ps1`'s `reader` and `can-grant` rows for the planted grants, and the help desk user's one read of the managed password; for C.15, `delegsweep.ps1`'s `unconstrained`, `constrained` and `can-set-rbcd` rows for the planted settings, and the forwarded TGT `klist` shows on the member server after an administrator lists one of its shares; for C.16, `lsasweep.ps1`'s findings for the planted DSRM value and package entry, and the 4657 event for each; for C.17, `trail.py`'s timeline for the attack day and the rules and grants `m365sim.py status` shows). Don't trust the framework's exit code.
3. Find the trail. Record every relevant event in a table: time, event ID, user, integrity level, command line or task name, and which program wrote it. If an event you expected is missing, find out why (an audit policy, a log that's off, a Sysmon configuration that doesn't collect it) and say so.
4. Write the detection and show it firing on your run. Keep its allowlist or filter as narrow as you can, and run it once more over a period with no attack to see what it says when nothing happened.
5. Apply the control. Test it before enforcing it where you can (`Test-AppLockerPolicy` for C.1; `whoami /groups` for the account in C.2; for C.3 read `RunAsPPL` and WinInit event 12 first, because the control may already be on; for C.4 the inventory of user accounts with SPNs; for C.5 a list of what the VM legitimately sends, so the allow list keeps it; for C.6 a check that no legitimate client uses the domain you block; for C.7 the list of hosts that really administer the server, the network profile in force and every firewall rule for the port; for C.8 what a shorter session maximum costs every user, tried on a test realm or a test user first, and after the revocation a second replay once any lifetime setting you changed has been put back; for C.9 the GPO applied to one test workstation by security filtering before any other machine, and a new mistyped name for every test; for C.10 the schema update inside a snapshot, the LAPS-managed local administrator enabled and its password read before any deny right is applied, and SceCli event 1704 on the workstation before you test; for C.11 the plants made inside a snapshot, and Audit Directory Service Changes with a SACL on the Tier 0 objects turned on first if you want event 5136, which is not configured by default; for C.12 the plants and both krbtgt resets made inside a snapshot, with Directory Service Changes and Kerberos failure auditing turned on first; for C.13 the CA role, the template and the request made inside snapshots, with Certification Services auditing, the CA audit filter and an audit entry on the templates container turned on first; for C.14 the grants, the KDS root key and the gMSA made inside snapshots, with Directory Service Access auditing and the SACL entry on the password attribute turned on first; for C.15 the settings made inside snapshots of all three VMs, with Computer and User Account Management auditing on first; for C.16 the two settings made inside a snapshot of the domain controller, with Audit Registry, Audit Security System Extension and the key's audit entry on first; for C.17 the response in Microsoft's order and the two tenant settings, with `takeover.py` run over the ordinary week first so you know it is quiet), then run the same attack again and record the failure and the evidence the control left.
6. Run one procedure for the same technique that the lesson didn't: another atomic test in the same file, or another built-in way to do the same thing, read first and run only in the VM. Record whether the control stopped it and whether the detection saw it.
7. Clean up with the tests' cleanup commands, then revert the VM to the snapshot you took in task 2, and note that you did.

## What to hand in

Put these in `My_Work/C_Attack_and_defense_pairs`:

- `report.md`, one to two pages: the technique and procedures you ran, what the attack did, the trail, the detection, the control, task 6's result, what the control doesn't cover, and the revert.
- `evidence.csv`: the table from task 3, one row per event. Its first line is exactly `time,event_id,user,integrity,detail,source,run`. `detail` is the command line, task name or share; `source` is the log that wrote the event; `run` is `attack`, `blocked`, `task6` or `quiet`. Put quotes around a field that holds a comma. For C.8 the events are the identity provider's: `event_id` holds the event type (`LOGIN`, `CODE_TO_TOKEN`, `REFRESH_TOKEN_ERROR`), `detail` the source address and session ID, `source` the identity provider's saved events or its server log, and `integrity` a hyphen, and `user` the account the session belongs to. For C.17 the events are the model's records: `event_id` holds the operation or activity (`New-InboxRule`, `MailItemsAccessed`, `Consent to application`), `detail` the address and session ID or the rule's parameters, `source` the log file (`ual.jsonl`, `audit.jsonl`, `signins.jsonl`), `integrity` a hyphen, and `user` the account.
- Your detection as a file (`detect.ps1`, `detect.jq` or `detect.py`, or `outbound.py`, `beacon.py`, `lateral.py`, `replay.py`, `fallback.ps1`, `logontest.ps1`, `aclsweep.ps1`, `replsweep.ps1`, `escsweep.ps1`, `gposweep.ps1`, `msasweep.ps1`, `delegsweep.ps1`, `lsasweep.ps1` or `takeover.py` for C.5, C.6, C.7, C.8, C.9, C.10, C.11, C.12, C.13, C.14, C.15, C.16 and C.17), and for C.1 the AppLocker policy file you applied, as an `.xml` file.
- Screenshots or saved console output for the attack, the blocked attack and task 6, with names that start `attack`, `blocked` and `task6` (for example `attack-1.png`), and the report naming at least one of each.

Every value must come from your own VM. Where you couldn't observe something, the report says so instead of filling it in. Replace any password that appears in a command line with `<password>` before you save it: [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) shows how one ends up in a log. For C.8, never save a cookie or a token in the hand-in: record its length and its decoded claims, and delete the copies when you finish.

**Portfolio record.** When this Mission is finished, copy `report.md`, `evidence.csv` and your detection to a folder named `module-C` in your portfolio repository ([Building a portfolio](../28_Professional_practice_and_portfolio/28-03_portfolio.md) (Lesson 28.3)), with a `README.md` saying what it is, how to reproduce it in a lab VM, and what it doesn't show. Publish the report and the detection, not the atomic test files or anything that could work as attack tooling, and check that no real name, password or key appears anywhere.

## Check your work

1. Run the checker on your hand-in folder, with your pair's number, from the folder that holds `missionC.py`. From WSL, your Windows `My_Work` folder is under `/mnt/c/`; put its path in quotes if it holds spaces:

    **Linux**

    ```bash
    # Check the hand-in for pair C.7 in the folder named hand-in (use your own pair and path)
    python3 missionC.py check C.7 hand-in
    ```

    It prints one line per check and ends with `PASS` or `NOT YET` and the number of things to fix. A `FAIL` line says what is missing, never what the answer should be. For an event your run did not produce, either find it or say in `report.md` why it is missing, on a line that names the event ID. `PASS` means complete and consistent, not correct: the next steps are still yours.
2. Compare your run with the lesson's recorded outputs. The shape should match: for C.1, the task created as an ordinary user, Sysmon Event ID 1 and 11, a 4698 only after the audit policy is on, then "This program is blocked by group policy" and 8004 events after the policy; for C.2, the shadow copy gone and recovery off as administrator, then permission errors as the ordinary user, with RULE3 matching both; for C.3, refusals from AMSI, Defender and LSA protection, no Event ID 10 for a refused attempt, and the SAM hives saved with LSA protection on; for C.4, one RC4 ticket among AES ones, one alert for the sweep, a failed request after the control, and no alert for a single AES request; for C.5, a rebuilt file with the staged file's hash, no Event ID 11 for the zip, one `outbound.py` line, then one firewall drop per chunk after the policy; for C.6, every query reaching the receiver from the domain controller's address, Event ID 22 with status 9002 and then 9005 after the policy, and one `BEACON` line; for C.7, refusals as the ordinary user, elevated type 3 logons from the workstation's address, no 5140 until auditing is on and the connection is new, a timeout with `DROP` lines after the firewall scope, error 67 after the administrative shares are removed, and success from the admin host; for C.8, the sign-in page without the cookie and a login code with it, `LOGIN` and `CODE_TO_TOKEN` events for one session ID from two addresses, a session list that shows one address, a refusal past the session maximum, a refusal after the revocation with `REFRESH_TOKEN_ERROR` saved only if that type is among the saved types, and a token that still passes a signature-and-expiry check; for C.9, fallback packets on LLMNR, mDNS and NBT-NS before the GPO and none (or a stray NetBIOS broadcast in the first seconds) after, event 5312 naming the GPO, `Signed False` then `True` for the same client, and a UDP 137 listener until the card setting removes it; for C.10, event 10018 on both machines and two different encrypted passwords, type 2 allowed and then refused with `0xc000015b`, NTLM refused with `0xc000006e` after Protected Users, and batch logons allowed until all five deny rights are set; for C.11, plants A and B in the first sweep and C only in the second, traced to the Domain Controllers OU, the help desk's writable attributes on `DC01` going to 0, and SDProp setting `adminCount` and removing a re-planted entry. If you didn't turn on directory change auditing, say in the report that event 5136 wasn't recorded and why. For C.12, A in the first sweep and B only in the second, 5136 for each change, a service ticket from a TGT older than reset 1, and after reset 2 a 4769 failure `0x1f` with no account name followed by a new 4768. For C.13, the planted template the only `FINDING`, 4886, 4898 and 4887 for the own-name request, the sweep clean after the fixes, and the certificate still valid until the CA database search revokes it (4870). For C.14, the help desk's GPO rights as `edit`, `files` and `link` rows and its writable attributes going to 0, the reader and can-grant rows, one 4662 naming `msDS-ManagedPassword` for the help desk user's read, nothing returned after the fixes, and the old gMSA replaced because its password stayed good. For C.15, the three settings in the sweep, the help desk user able to write only the resource-based attribute, a forwarded TGT on the member server with a 4624 at the Delegation level, no forwardable TGT after the sensitive flag but the older session's ticket kept until the restart, and nothing left after the fixes. For C.16, both plants and LSA protection off in the sweep, a 4657 for every change, ten 4622 loads with nothing naming the planted package, and after the fixes and a second restart a clean sweep and WinInit event 12. For C.17, one alert per step on the attack day and none on the ordinary week, the replay refused after the revocation, the forward bounced with 5.7.520 and the consent refused after the two settings while the hiding rule and the reading still happened, and with a passkey only a 50074 sign-in. Times, IDs and counts will differ.
3. Read your report as the SOC lead would. Every claim about what happened points to a row in `evidence.csv` or a screenshot; every "blocked" has the blocked output beside it; task 6 says plainly whether the control held.
4. Run your detection over a quiet period and write down how many alerts it raised. If it alerts on routine administration, narrow it and say how.
5. Self-assessment rubric. Score each line 0, 1 or 2, then ask someone who hasn't seen your run to read the report and tell you what they'd question first:
   - The attack's effect was confirmed directly, not from the framework's summary.
   - Every expected event is present, or its absence is explained.
   - The detection names who, what and when, and its allowlist is justified.
   - The control was tested before it was enforced, and the attack's failure is shown.
   - Task 6 reports what the control and the detection did against a procedure the lesson didn't run.
   - The VM was cleaned up and reverted, and the report says so.

## If your computer can't run a VM

Work from the recorded evidence instead. Use the lessons' worked-example outputs and the Try it data files (`~/mClab/tasks`, `~/mClab/recovery`, `~/mClab/lsass`, `~/mClab/roast`, `~/mClab/exfil`, `~/mClab/beacon`, `~/mClab/lateral`, `~/mClab/replay`, `~/mClab/fallback`, `~/mClab/tiers`, `~/mClab/aclpaths`, `~/mClab/replkey`, `~/mClab/esc1`, `~/mClab/gpomsa`, `~/mClab/delegation` or `~/mClab/lsa`) as your evidence, and write `report.md` and `evidence.csv` from them, with `recorded` in every row's `run` column and the words "recorded run" with the lesson's run date in the report (November 26, 2026, or November 27, 2026 for C.8, or December 7, 2026 for C.9, C.10, C.11, C.12 and C.13, or December 10, 2026 for C.14, C.15 and C.16). The checker then stops asking for screenshots and for C.1's policy file. For task 4, write the detection as the lesson's `jq` filter (or, for C.3 Part 1, C.5, C.6, C.7 and C.8, its Python script, or for C.9 Part 1's `awk` lines, or for C.10 its `tiercheck.py` and `lapscheck.py`, or for C.11 its `acecheck.py` and `paths.py`, or for C.12 its `repcheck.py` and `tgtgap.py`, or for C.13 its `esc1check.py` and `namecheck.py`, or for C.14 and C.15 its `rowcheck.py` and `paths.py`, or for C.16 its `allowcheck.py` and `dcwatch.py`) and show its output on the data files. For task 6, use Try it Part 2 of the lesson you chose, which tests procedures the lab didn't run, and say what you would need to confirm in a VM. A reviewer should be able to tell at a glance that nothing in the report was observed by you. C.17 needs no VM, so it has no recorded-run version: run its model in WSL.

---

[Elective C overview](00_Module_overview.md)
