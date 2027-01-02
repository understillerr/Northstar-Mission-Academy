# Mission 27: Explain a technical control in business terms

Module 27: Governance, risk and compliance

## Briefing

It is February 15, 2027 (UTC). Northstar's audit committee (FAKE) asked for a post-incident risk review, and the committee members are not engineers. They will decide whether to keep paying for one technical control next year, and most of them will read one paragraph of your memo before they decide. Pat Walsh (`pwalsh`) runs the risk register and has to put a recommendation in front of them; Joe Doe (`jdoe`) operates the control; Jordan Lee (`jlee`) tested it on a sample this month. Your job is the memo: what is being asked, what the risk costs in money, what the control does in plain words, whether the evidence says it works, what it costs and what risk remains, and who owns that risk. These people, systems, figures and records are teaching data, not real systems or records.

Each exercise seed generates one FAKE case pack for one of four technical controls: phishing-resistant multi-factor authentication for portal admin accounts, immutable backups of research data, deny-by-default egress filtering for the research network, and signed and verified portal release packages. The first one is about the separate accounts that administer portal01: the portal's own sign-in page has asked every user for a security key since it reopened on November 6, 2026. Each pack is a made-up case of its own, so its counts and dates don't continue the register of [Risk registers and treatment](27-01_risk-management.md) (Lesson 27.1). The pack holds a brief from the committee, a risk register entry, evidence records in the format you met in this module (each with an ID such as EV-27M-32), the configuration export behind them, Jordan's test sample, the exception register, a loss history in ranges, cost quotes, and an extract of the pinned NIST SP 800-53 Release 5.2.0 subset with the controls that might apply.

You hand in two files.

`facts.json` holds the numbers the memo rests on. The checker grades the annual loss range, coverage, the sample failure rate, open and expired exceptions, cost and the risk owner exactly. For the evidence IDs and 800-53 controls you cite, it checks that each one is valid for this case and that you cite at least the two records behind coverage and the sample and at least one control; it does not check that your list is complete.

`memo.md` must have six fixed headings in order, an executive summary that fits the word limit, and every listed acronym spelled out at its first use.

The checker also fails a memo that falls for the traps a rushed analyst falls for: a dashboard number from last August, an export from a test tenant, an exception still marked "active" after it expired, a superseded quote, losses from the wrong years or the wrong risk, and an 800-53 control that sounds close but is not this control.

It cannot tell whether your memo would convince anyone. That part is yours, with the rubric in Check your work. Plan for two to four hours.

## Before you start

Complete Lessons 27.1 to 27.6. The memo uses risk owners, ranged loss estimates, treatment and exceptions from [Risk registers and treatment](27-01_risk-management.md) (Lesson 27.1), the evidence record and the difference between a control that is designed and one that operates from [Policies and controls](27-02_policies.md) (Lesson 27.2), the SP 800-53 catalog and its control enhancements from [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4), and population, sample and evidence checks from [Audits and metrics](27-06_audits.md) (Lesson 27.6). You need Python 3; the Mission script uses the standard library only and installs nothing. You may compute the facts by hand, in a spreadsheet or with your own script: the checker never runs your code, it only reads the two files you hand in. It was tested on November 13, 2026 on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; other systems were not tested.

Work in your Linux home folder. The lab kit is [mission27-lab-kit.zip](../../Lab_Toolkit/Module27/mission27-lab-kit.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module27`. It holds this script as `mission27.py`, the pinned subset `sp800-53-r5.2.0-subset.json`, the reference program `reference/solve.py`, the script that built the subset from NIST's OSCAL files, `build-800-53-subset.py` (you do not need it; it needs the OSCAL files, which the kit does not include), the seed 47 files for readers who cannot run Python (`case-seed47/` and `reference-seed47/`), a `README.txt` and a checksum file, `SHA256SUMS`. The block extracts it into `~/m27mission` and checks it, and takes the zip's path the same way as the block in [Network forensics](../17_Digital_forensics/17-06_network-forensics.md) (Lesson 17.6). Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/mission27-lab-kit.zip`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find mission27-lab-kit.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\mission27-lab-kit.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the mission folder ~/m27mission if it is not there yet
mkdir -p ~/m27mission
# Extract the lab kit into ~/m27mission with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/m27mission
# Work in the mission folder
cd ~/m27mission
# Check every extracted file against the checksums in SHA256SUMS (each should say OK)
sha256sum -c SHA256SUMS
)
```

```text
sp800-53-r5.2.0-subset.json: OK
```

`wslpath` turns the Windows path into the path Linux sees under `/mnt/c`. `python3 -m zipfile -e` extracts the zip with Python's standard library, so nothing is installed. `sha256sum -c` hashes each file listed in `SHA256SUMS` and prints `OK` after its name if it matches. Expected: an `OK` line for every file listed and no `FAILED`. If it differs: `No such file` means the path in `KIT_WIN` is wrong, so copy it again; a `FAILED` line means the copy is damaged or changed, so copy the kit again before you go on. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. Running the block twice is safe: it writes the same files over the old ones and does not touch `state` or `submission`.

The script below is the kit's `mission27.py`, printed so you can read it before you run it. `make` checks the subset's SHA-256 against the value pinned in the script before it reads it, then writes the case pack and a manifest of SHA-256 digests. `check` verifies the manifest and the subset, reads `submission/facts.json` and `submission/memo.md`, and grades them. The expected answers live in the package's `truth.json`, which the checker never prints; reading it yourself would defeat the exercise.

```python
#!/usr/bin/env python3
"""Explain a technical control in business terms. FAKE teaching data only; standard library; no network.
make --seed N --out state writes a seeded case pack for one technical control: evidence records, a test
population and sample, loss history as ranges, cost quotes, dated exceptions, decoys and an extract of the pinned
NIST SP 800-53 subset (its sha256 is checked first). check state submission grades submission/facts.json and
submission/memo.md exactly. It only reads those two files: it never runs learner code and never prints answers.
"""
import argparse
import csv
import hashlib
import io
import json
import random
import re
from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

SUBSET = 'sp800-53-r5.2.0-subset.json'
SUBSET_SHA256 = '0ed633a963481322586250bcc02a8b8048c74b8898e01bd8ce83c1d1d4eadb9b'
AS_OF = date(2027, 2, 15)
WINDOW = (date(2027, 2, 1), date(2027, 2, 26))
OTHER_SYSTEM = 'lab-test01'
HEADINGS = ('Decision asked', 'Risk in business terms', 'What the control does', 'Evidence it works',
            'Cost and residual risk', 'Recommendation and owner')
SUMMARY_WORDS = (25, 120)
ACRONYMS = {'MFA': 'multi-factor authentication', 'NIST': 'National Institute of Standards and Technology',
            'RPO': 'recovery point objective', 'RTO': 'recovery time objective', 'SLA': 'service level agreement',
            'KRI': 'key risk indicator'}
KEYS = ('case_id', 'annual_loss_low', 'annual_loss_high', 'coverage_pct', 'sample_failure_pct',
        'expired_exceptions', 'open_exceptions', 'first_year_cost', 'annual_cost', 'evidence_ids',
        'controls_800_53', 'owner')
LABEL = re.compile(r'\b(?:AC|AT|AU|CA|CM|CP|IA|IR|PL|PM|PS|PT|RA|SA|SC|SI|SR)-\d+(?:\(\d+\))?')
EVID = re.compile(r'\bEV-27M-\d{2}\b')
RULES = {
    'case': 'FAKE teaching case for the Northstar audit committee review, Q1 2027. Every person, system, figure '
            'and record in this pack is made up. As-of date 2027-02-15; review window 2027-02-01 to 2027-02-26 UTC.',
    'scope': 'In scope: rows of population.csv whose system is the system named in brief.txt and whose status is '
             'active. A setting is compliant only if brief.txt lists it as compliant.',
    'coverage_pct': 'Compliant in-scope rows as a percent of all in-scope rows, rounded half up to one decimal.',
    'sample_failure_pct': 'Rows of sample.csv whose result is fail, as a percent of all rows of sample.csv, '
                          'rounded half up to one decimal.',
    'annual_loss_low, annual_loss_high': 'Rows of loss-history.csv whose risk_tag is the risk_tag in '
                                         'register-entry.json and whose date is 2024-01-01 to 2026-12-31: sum the '
                                         'low_usd column and the high_usd column, divide each sum by 3 (years) and '
                                         'round half up to whole US dollars.',
    'expired_exceptions, open_exceptions': 'Count the rows of exceptions.csv by their expires date against the '
                                           'as-of date: expired if the date is before 2027-02-15, open otherwise.',
    'first_year_cost, annual_cost': 'Rows of cost.csv whose status is current. first_year_cost: one-time plus '
                                    'annual rows. annual_cost: annual rows only. Whole US dollars.',
    'evidence_ids': 'The evidence records (case/evidence/EV-27M-NN.json) you rely on, as a list. Each must exist, '
                    'cover the system named in brief.txt and be collected inside the review window. Include at '
                    'least the records behind coverage_pct and sample_failure_pct. Every ID listed must appear in '
                    'memo.md, and every EV-27M ID in memo.md must meet the same rules.',
    'controls_800_53': 'Labels such as AC-2(1), at least one, from case/800-53-extract.json, of the controls this '
                       'technical control implements. The extract also lists controls that do not fit. Every '
                       'label listed must appear in memo.md, and every 800-53 label in memo.md must fit.',
    'owner': 'The risk owner from register-entry.json (user name). Name the owner in the Recommendation and owner '
             'section too.',
    'facts.json': 'One JSON object with exactly the keys ' + ', '.join(KEYS) + '. case_id and owner are strings; '
                  'money and counts are whole numbers; percents are numbers; evidence_ids and controls_800_53 are '
                  'lists of strings.',
    'memo.md': 'Markdown. Its level-2 headings (lines starting with "## ") are exactly, in this order: ' +
               '; '.join(HEADINGS) + '. The Decision asked section is the executive summary: %d to %d words. '
               % SUMMARY_WORDS + 'Each of these acronyms, if used, is expanded at its first use as "expansion '
               '(ACRONYM)": ' + '; '.join('%s = %s' % kv for kv in sorted(ACRONYMS.items())) + '.',
}
CONTROLS = {
    'MFA': dict(
        name='phishing-resistant multi-factor authentication for portal admin accounts', system='portal01',
        item='admin account', prefix='adm', good=('fido2-security-key',),
        bad=('totp-app', 'sms-code', 'password-only'), tag='credential-phishing', owner='pwalsh',
        risk='Phishing of privileged portal accounts leads to unauthorized admin access and data exports.',
        allowed=('ia-2', 'ia-2.1', 'ia-2.6', 'ia-2.8', 'ia-5'), distract=('ac-7', 'ia-5.1', 'sc-8'),
        test='a login through a FAKE lookalike page in the test tenant; pass means the login could not be '
             'completed without the registered security key',
        tool=('portal admin console export (FAKE)', '4.2', 'export-accounts --role admin --format csv'),
        cost=(('security keys, two per admin', 'one-time', (4, 12)),
              ('identity provider phishing-resistant tier', 'annual', (9, 30)),
              ('enrollment and help desk time', 'one-time', (3, 9))),
        why=('admin account not yet enrolled; security key on order', 'shared break-glass account kept in the '
             'safe', 'vendor support account; vendor has no key support yet'),
        comp=('sign-in allowed only from the admin jump host', 'login alerts reviewed daily by jlee',
              'account disabled except during approved support windows')),
    'BACKUP': dict(
        name='immutable backups of research data (arctic-seq and lims-samples)', system='backup01',
        item='backup set', prefix='bkset', good=('immutable-30d',), bad=('mutable', 'lock-expired'),
        tag='destructive-data-loss', owner='dana',
        risk='Ransomware or an admin mistake destroys research data and its backups at the same time.',
        allowed=('cp-9', 'cp-9.1', 'cp-9.3', 'cp-9.8', 'cp-10'), distract=('si-3', 'au-6', 'sc-8'),
        test='a restore of the sampled backup set into an isolated test volume plus an attempt to delete a locked '
             'copy; pass means the restore matched its checksums and the delete was refused',
        tool=('backup console job export (FAKE)', '11.0', 'export-jobs --system backup01 --format csv'),
        cost=(('object-lock storage tier', 'annual', (12, 40)), ('second copy in a separate account', 'annual',
              (6, 20)), ('migration of existing backup sets', 'one-time', (5, 15))),
        why=('legacy share pending migration to the locked tier', 'instrument export too large for the current '
             'quota', 'test data set; owner asked for short retention'),
        comp=('weekly offline copy kept by jdoe', 'snapshot on the storage array, admin access limited to two '
              'people', 'data can be regenerated from the instrument within 5 days')),
    'EGRESS': dict(
        name='deny-by-default egress filtering for the research network', system='research-net',
        item='research host', prefix='host', good=('deny-default',), bad=('allow-all', 'allow-https-any'),
        tag='data-exfiltration', owner='dana',
        risk='Research data leaves the network to an unapproved destination without anyone stopping it.',
        allowed=('sc-7', 'sc-7.5', 'sc-7.10'), distract=('si-3', 'ia-5.1', 'cp-9'),
        test='a connection from the sampled host to a FAKE unapproved address (203.0.113.10, port 443); pass '
             'means the firewall blocked and logged it',
        tool=('firewall policy export (FAKE)', '7.1', 'export-policy --zone research --format csv'),
        cost=(('firewall subscription upgrade', 'annual', (8, 25)), ('egress allow-list build-out', 'one-time',
              (6, 18)), ('proxy logging and review time', 'annual', (4, 12))),
        why=('instrument uploads to a partner portal; destination list not final', 'sequencer vendor remote '
             'support', 'host being rebuilt this month'),
        comp=('proxy logs reviewed weekly for new destinations', 'outbound traffic limited to the partner range',
              'host isolated on a separate VLAN until rebuilt')),
    'SIGNED': dict(
        name='signed and verified portal release packages', system='build01', item='release package',
        prefix='pkg', good=('signed-verified',), bad=('unsigned', 'signed-unverified'),
        tag='tampered-software', owner='pwalsh',
        risk='A tampered portal update is built or deployed without anyone noticing.',
        allowed=('si-7', 'si-7.1', 'si-7.15', 'cm-14'), distract=('si-3', 'sc-8', 'ac-7'),
        test='a deploy of a deliberately altered copy of the sampled package to staging; pass means the deploy '
             'refused it because the signature did not verify',
        tool=('build pipeline artifact export (FAKE)', '3.9', 'export-artifacts --pipeline portal --format csv'),
        cost=(('code-signing certificate and hardware key', 'annual', (2, 8)), ('pipeline signing and '
              'verification work', 'one-time', (8, 24)), ('deploy verification maintenance', 'annual', (3, 10))),
        why=('hotfix built outside the pipeline during the incident', 'third-party plugin shipped unsigned by its '
             'vendor', 'legacy package scheduled for removal'),
        comp=('hash compared by hand against the build log before deploy', 'plugin isolated and reviewed by '
              'jlee', 'package blocked from production deploys')),
}
LOSS_EVENTS = {
    'credential-phishing': ('November 2026 portal incident response and recovery', 'lookalike login page, '
                            'password resets and account review', 'compromised admin session investigated'),
    'destructive-data-loss': ('failed restore of an instrument share', 'accidental deletion of a project share',
                              'ransomware scare on a lab workstation, rebuild and restore'),
    'data-exfiltration': ('unapproved cloud upload investigated', 'partner data sent to the wrong destination',
                          'bulk export reviewed with the data owner'),
    'tampered-software': ('unsigned hotfix rolled back', 'plugin update pulled after an integrity alert',
                          'build server cleanup after an unknown change'),
}


def dump_json(path, obj, sort=True):
    path.write_text(json.dumps(obj, indent=1, sort_keys=sort) + '\n', encoding='utf-8')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pct(part, whole):
    return (Decimal(part * 100) / Decimal(whole)).quantize(Decimal('0.1'), rounding=ROUND_HALF_UP)


def per_year(total):
    return int((Decimal(total) / 3).quantize(Decimal('1'), rounding=ROUND_HALF_UP))


def table(header, rows):
    out = io.StringIO()
    w = csv.writer(out, lineterminator='\n')
    w.writerow(header)
    w.writerows(rows)
    return out.getvalue()


def stamp(rng, first, last):
    d = first + timedelta(days=rng.randint(0, (last - first).days))
    return '%sT%02d:%02d:00Z' % (d.isoformat(), rng.randint(14, 23), rng.choice((0, 15, 30, 45)))


def load_subset(path):
    data = path.read_bytes()
    if digest(data) != SUBSET_SHA256:
        raise ValueError('%s does not match its pinned sha256; copy it again from the lab kit' % SUBSET)
    return {c['id']: c for c in json.loads(data)['controls']}


def build(rng, seed, subset):
    key = sorted(CONTROLS)[rng.randrange(len(CONTROLS))]
    c = CONTROLS[key]
    case_id = 'NS-RR-27-%04d' % seed
    n, k_other, k_old = rng.randint(24, 48), rng.randint(2, 5), rng.randint(2, 5)
    roles = ['in'] * n + ['other'] * k_other + ['old'] * k_old
    rng.shuffle(roles)
    numbers = sorted(rng.sample(range(100, 1000), len(roles)))
    p_good = rng.uniform(0.6, 0.95)
    pop = []
    for num, role in zip(numbers, roles):
        good = rng.random() < {'in': p_good, 'other': 0.95, 'old': 0.2}[role]
        pop.append(('%s-%03d' % (c['prefix'], num), OTHER_SYSTEM if role == 'other' else c['system'],
                    'retired' if role == 'old' else 'active', rng.choice(c['good'] if good else c['bad'])))
    ok = lambda r: r[3] in c['good']
    inscope = [r for r in pop if r[1] == c['system'] and r[2] == 'active']
    bad_items = [r[0] for r in inscope if not ok(r)]
    if len(bad_items) < 2:
        return None
    coverage = pct(sum(map(ok, inscope)), len(inscope))
    variants = {pct(sum(map(ok, rows)), len(rows)) for rows in (
        pop, [r for r in pop if r[1] == c['system']], [r for r in pop if r[2] == 'active'])}
    stale = min(Decimal('100.0'), coverage + Decimal(rng.randint(30, 150)) / 10)
    if coverage in variants or stale == coverage or stale in variants:
        return None
    # jlee's operating test: a seeded sample from the sorted in-scope list
    sample_ids = sorted(rng.sample(sorted(r[0] for r in inscope), rng.randint(10, 16)))
    q = rng.uniform(0.0, 0.25)
    unsafe = set(bad_items)  # a sampled item without the compliant setting cannot pass the test
    sample = [(i, stamp(rng, date(2027, 2, 3), date(2027, 2, 12)),
               'fail' if rng.random() < q or i in unsafe else 'pass', 'jlee') for i in sample_ids]
    failure = pct(sum(s[2] == 'fail' for s in sample), len(sample))
    # exceptions: exactly one expired row still marked active (the decoy)
    exc = []
    chosen = rng.sample(bad_items, min(len(bad_items), rng.randint(2, 4)))
    for j, item in enumerate(chosen):
        if j == 0:
            expires, status = AS_OF - timedelta(days=rng.randint(1, 40)), 'active'
        elif rng.random() < 0.3:
            expires, status = AS_OF - timedelta(days=rng.randint(1, 60)), 'expired'
        else:
            expires, status = AS_OF + timedelta(days=rng.randint(0, 120)), 'active'
        k = rng.randrange(len(c['why']))
        exc.append([None, item, c['why'][k], c['comp'][k], expires.isoformat(), status])
    for row, num in zip(exc, sorted(rng.sample(range(1, 90), len(exc)))):
        row[0] = 'EXC-27-%03d' % num
    exc.sort()
    expired = sum(date.fromisoformat(r[4]) < AS_OF for r in exc)
    by_status = (sum(r[5] == 'expired' for r in exc), sum(r[5] == 'active' for r in exc))
    # loss history (FAKE ranges): in-window events for this risk, older ones, and other risks
    events = []
    others = [t for t in sorted(LOSS_EVENTS) if t != c['tag']]
    plan = ([(c['tag'], rng.choice((2024, 2025, 2026))) for _ in range(rng.randint(2, 4))] +
            [(c['tag'], rng.choice((2022, 2023))) for _ in range(rng.randint(1, 2))] +
            [(rng.choice(others), rng.choice((2024, 2025, 2026))) for _ in range(rng.randint(1, 3))])
    for tag, year in plan:
        low = rng.randint(5, 120) * 1000
        when = date(year, 1, 1) + timedelta(days=rng.randrange(365))
        if tag == 'credential-phishing' and year == 2026 and not any('November 2026' in e[3] for e in events):
            what, when = LOSS_EVENTS[tag][0], date(2026, 11, 4)
        else:
            what = rng.choice(LOSS_EVENTS[tag][1:])
        events.append([None, when.isoformat(), tag, what + ' (FAKE estimate)', low, low * rng.choice((2, 3, 4, 5))])
    events.sort(key=lambda e: (e[1], e[3]))
    for i, e in enumerate(events, 1):
        e[0] = 'LOSS-%02d' % i
    inwin = [e for e in events if e[2] == c['tag'] and '2024-01-01' <= e[1] <= '2026-12-31']
    loss = (per_year(sum(e[4] for e in inwin)), per_year(sum(e[5] for e in inwin)))
    span = lambda es: (per_year(sum(e[4] for e in es)), per_year(sum(e[5] for e in es)))
    loss_variants = {
        span([e for e in events if e[2] == c['tag']]): 'included loss events dated outside 2024 to 2026',
        span([e for e in events if e[1] >= '2024']): 'included loss events tagged with a different risk',
        (sum(e[4] for e in inwin), sum(e[5] for e in inwin)): 'the range must be per year: divide the totals by 3'}
    if loss in loss_variants or len(loss_variants) < 3:
        return None
    # cost quotes: three current rows and one superseded quote
    cost = [[item, kind, rng.randint(lo, hi) * 1000 + rng.choice((0, 250, 500, 750)), 'current']
            for item, kind, (lo, hi) in c['cost']]
    old = list(rng.choice(cost))
    old[2], old[3] = old[2] + rng.randint(1, 9) * 1000, 'superseded'
    cost.append(old)
    cur = [r for r in cost if r[3] == 'current']
    first_year, annual = sum(r[2] for r in cur), sum(r[2] for r in cur if r[1] == 'annual')
    cost_variants = (sum(r[2] for r in cost), sum(r[2] for r in cost if r[1] == 'annual'))
    # evidence records, numbered at random so their order means nothing
    ev = dict(zip(('config', 'test', 'exceptions', 'loss', 'cost', 'other', 'stale'),
                  ('EV-27M-%02d' % i for i in rng.sample(range(10, 100), 7))))
    other_rows = [('%s-%03d' % (c['prefix'], i), OTHER_SYSTEM, 'active', c['good'][0])
                  for i in sorted(rng.sample(range(100, 1000), rng.randint(4, 8)))]
    files = {
        'case/population.csv': table(('item_id', 'system', 'status', 'setting'), pop),
        'case/sample.csv': table(('item_id', 'tested_utc', 'result', 'tested_by'), sample),
        'case/exceptions.csv': table(('exception_id', 'item_id', 'justification', 'compensating_control',
                                      'expires', 'status'), exc),
        'case/loss-history.csv': table(('event_id', 'date', 'risk_tag', 'description', 'low_usd', 'high_usd'),
                                       events),
        'case/cost.csv': table(('item', 'kind', 'amount_usd', 'status'), cost),
        'case/metrics.csv': table(('metric', 'value', 'as_of', 'evidence_id'), [
            ('%s coverage (dashboard)' % c['item'], str(stale), '2026-08-31', ev['stale']),
            ('open exceptions (dashboard)', str(rng.randint(0, 2)), '2026-08-31', ev['stale'])]),
        'case/other-system-export.csv': table(('item_id', 'system', 'status', 'setting'), other_rows),
    }
    ctl = 'NS-CTL-%s %s' % (key, c['name'])
    window = '2027-02-01 to 2027-02-26'

    def record(eid, objective, system, population, period, when, by, tool, command, outputs, result, excs,
               limits, reviewer, decision, signed):
        return {'evidence_id': eid, 'control': ctl, 'objective': objective,
                'scope': {'system': system, 'population': population, 'period': period},
                'collected_utc': when, 'collected_by': by, 'tool': {'name': tool[0], 'version': tool[1]},
                'command': command, 'outputs': [{'file': f, 'sha256': digest(files[f].encode())} for f in outputs],
                'result': result, 'exceptions': excs, 'limits': limits,
                'reviewer': {'name': reviewer, 'decision': decision, 'signed_utc': signed}}
    t = lambda: stamp(rng, date(2027, 2, 2), date(2027, 2, 13))
    recs = [
        record(ev['config'], 'Record the %s setting of every %s' % (key, c['item']), c['system'],
               'every %s in the shared directory export' % c['item'], 'state on the collection date', t(), 'jdoe',
               c['tool'][:2], c['tool'][2], ['case/population.csv'], {'rows': len(pop)}, [],
               ['the export lists every %s in the shared directory, not only %s' % (c['item'], c['system'])],
               'pwalsh', 'accepted', t()),
        record(ev['test'], 'Test that the control operates on a random sample', c['system'],
               'active %ss on %s' % (c['item'], c['system']), window, t(), 'jlee', ('python3 test script (FAKE)',
               '1.0'), 'python3 sample_test.py --seed 20270215 --n %d' % len(sample), ['case/sample.csv'],
               {'tested': len(sample)}, [], ['test: ' + c['test'], 'a sample estimates the population; it does '
               'not prove every item'], 'pwalsh', 'accepted', t()),
        record(ev['exceptions'], 'List exceptions to the control', c['system'], 'exception register entries',
               window, t(), 'pwalsh', ('risk register export (FAKE)', '2.3'), 'export-exceptions --control '
               'NS-CTL-%s' % key, ['case/exceptions.csv'], {'rows': len(exc)},
               [{'id': r[0], 'item': r[1], 'justification': r[2], 'compensating_control': r[3],
                 'expires': r[4]} for r in exc], ['status column is typed by hand'], 'jlee', 'accepted', t()),
        record(ev['loss'], 'Loss history for the risk, as ranges', c['system'], 'loss events 2022 to 2026',
               '2022-01-01 to 2026-12-31', t(), 'pwalsh', ('finance loss register export (FAKE)', '1.4'),
               'export-losses --from 2022-01-01', ['case/loss-history.csv'], {'events': len(events)}, [],
               ['figures are FAKE estimates with low and high bounds, not audited amounts'], 'jlee', 'accepted', t()),
        record(ev['cost'], 'Cost of the control for its first year', c['system'], 'vendor quotes and staff time',
               window, t(), 'jdoe', ('quote summary (FAKE)', '1.0'), 'none (quotes typed from vendor PDFs)',
               ['case/cost.csv'], {'rows': len(cost)}, [], ['quotes valid 60 days; superseded rows kept for '
               'history'], 'pwalsh', 'accepted', t()),
        record(ev['other'], 'Record the %s setting of every %s' % (key, c['item']), OTHER_SYSTEM,
               'every %s on %s' % (c['item'], OTHER_SYSTEM), 'state on the collection date', t(), 'jdoe',
               c['tool'][:2], c['tool'][2].replace('--format', '--tenant test --format'),
               ['case/other-system-export.csv'], {'rows': len(other_rows)}, [], [], 'pwalsh', 'accepted', t()),
        record(ev['stale'], 'Dashboard snapshot of control metrics', c['system'], 'dashboard tiles',
               'state on the collection date', '2026-08-31T16:00:00Z', 'pwalsh', ('risk dashboard (FAKE)', '5.0'),
               'dashboard export --tiles all', ['case/metrics.csv'], {'tiles': 2}, [],
               ['dashboard values are refreshed by hand'], 'jlee', 'accepted', '2026-09-01T15:00:00Z'),
    ]
    for r in recs:
        files['case/evidence/%s.json' % r['evidence_id']] = json.dumps(r, indent=1) + '\n'
    labels = sorted(c['allowed'] + tuple(rng.sample(c['distract'], 2)), key=list(subset).index)
    files['case/800-53-extract.json'] = json.dumps({
        'note': 'Extract of the pinned NIST SP 800-53 Rel. 5.2.0 subset for case %s. Not every control listed fits '
                'this case.' % case_id, 'source': SUBSET, 'source_sha256': SUBSET_SHA256,
        'controls': [{k: subset[i][k] for k in ('label', 'title', 'statement', 'baselines', 'related')}
                     for i in labels]}, indent=1) + '\n'
    files['case/register-entry.json'] = json.dumps({
        'risk_id': 'RR-27-%02d' % (sorted(CONTROLS).index(key) + 1), 'risk': c['risk'], 'risk_tag': c['tag'],
        'risk_owner': c['owner'], 'control_owner': 'jdoe', 'inherent_rating': 'high', 'review_due': '2027-03-31',
        'note': 'FAKE register entry'}, indent=1) + '\n'
    files['case/brief.txt'] = '\n'.join((
        'FAKE TEACHING CASE %s. All people, systems, figures and records are made up.' % case_id,
        'Northstar audit committee (FAKE): post-incident risk review, Q1 2027.',
        'As-of date: 2027-02-15. Review window: 2027-02-01 to 2027-02-26 UTC.',
        '',
        'Decision asked: should Northstar fund NS-CTL-%s, %s, for the next year,' % (key, c['name']),
        'and who owns the risk that remains? The committee reads the executive summary first and may read',
        'nothing else.',
        '',
        'Control: NS-CTL-%s, %s' % (key, c['name']),
        'System in scope: %s (items: %ss)' % (c['system'], c['item']),
        'Compliant setting values (column setting in population.csv): %s' % ', '.join(c['good']),
        'Operating test by jlee: %s.' % c['test'],
        'People: pwalsh runs the risk register, jdoe operates the control, jlee tests it.',
        'Register entry: register-entry.json. Evidence records: evidence/. Rules: rules.json.', ''))
    truth = {'case_id': case_id, 'control': key, 'annual_loss_low': loss[0], 'annual_loss_high': loss[1],
             'coverage_pct': str(coverage), 'sample_failure_pct': str(failure), 'expired_exceptions': expired,
             'open_exceptions': len(exc) - expired, 'first_year_cost': first_year, 'annual_cost': annual,
             'owner': c['owner'], 'allowed': [subset[i]['label'] for i in c['allowed']],
             'extract': [subset[i]['label'] for i in labels], 'evidence': sorted(ev.values()),
             'required_evidence': [ev['config'], ev['test']],
             'decoys': {'other_system': ev['other'], 'stale': ev['stale'], 'stale_value': str(stale),
                        'coverage_variants': sorted(map(str, variants)), 'by_status': list(by_status),
                        'cost_with_superseded': list(cost_variants),
                        'loss_variants': [[a, b, why] for (a, b), why in sorted(loss_variants.items())]}}
    return files, truth


def state_files(state):
    return sorted(p.relative_to(state).as_posix() for p in state.rglob('*')
                  if p.is_file() and p.name != 'manifest.json')


def make(seed, out, subset_path):
    subset = load_subset(subset_path)
    rng = random.Random(seed)
    for attempt in range(1, 201):
        built = build(rng, seed, subset)
        if built:
            break
    else:
        raise ValueError('seed produced no valid case')
    files, truth = built
    truth['attempts'] = attempt
    out.mkdir(parents=True, exist_ok=False)
    for name, text in files.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_text(text, encoding='utf-8')
    dump_json(out / 'case/rules.json', RULES)
    dump_json(out / 'truth.json', truth)
    dump_json(out / 'manifest.json', {n: digest((out / n).read_bytes()) for n in state_files(out)})
    print('Created FAKE case pack %s: control NS-CTL-%s on %s, %d evidence records, %d population rows, '
          'sample of %d' % (truth['case_id'], truth['control'], CONTROLS[truth['control']]['system'],
                            len(truth['evidence']), files['case/population.csv'].count('\n') - 1,
                            files['case/sample.csv'].count('\n') - 1))


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(state_files(state)) or 'truth.json' not in manifest:
        raise ValueError('state manifest entries')
    for name in manifest:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
    if json.loads((state / 'case/rules.json').read_text()) != RULES:
        raise ValueError('state schema')
    return json.loads((state / 'truth.json').read_text()), manifest


def read_text(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing %s (a regular file, not a link)' % path.name)
    data = path.read_bytes()
    if len(data) > limit:
        raise ValueError('%s is larger than %d bytes' % (path.name, limit))
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('%s is not UTF-8 text' % path.name)


def letters(s):
    return re.sub('[^a-z]', '', s.lower())


def number(value, name):
    if type(value) not in (int, float):
        raise ValueError('wrong value types: see rules.json facts.json (%s)' % name)
    return Decimal(repr(value))


def grade(facts, memo, truth, labels):
    if not isinstance(facts, dict) or set(facts) != set(KEYS):
        raise ValueError('facts.json must be one JSON object with exactly the keys in rules.json')
    ints = ('annual_loss_low', 'annual_loss_high', 'expired_exceptions', 'open_exceptions', 'first_year_cost',
            'annual_cost')
    if (any(type(facts[k]) is not int for k in ints) or not isinstance(facts['case_id'], str)
            or not isinstance(facts['owner'], str)
            or not all(isinstance(facts[k], list) and facts[k] and all(isinstance(x, str) for x in facts[k])
                       and len(set(facts[k])) == len(facts[k]) for k in ('evidence_ids', 'controls_800_53'))):
        raise ValueError('wrong value types: see rules.json facts.json (whole numbers, non-empty lists without '
                         'duplicates)')
    if facts['case_id'] != truth['case_id']:
        raise ValueError('case_id does not match this case pack: facts from another case?')
    d = truth['decoys']
    for k, decoys in (('coverage_pct', [d['stale_value']] + d['coverage_variants']), ('sample_failure_pct', [])):
        v, want = number(facts[k], k), Decimal(truth[k])
        if v == want:
            continue
        if k == 'coverage_pct' and v == Decimal(d['stale_value']):
            raise ValueError('coverage_pct is the stale dashboard metric, not the configuration evidence')
        if v in map(Decimal, decoys):
            raise ValueError('coverage_pct counts rows outside the scope in rules.json (other system or status)')
        if v.quantize(Decimal('0.1'), rounding=ROUND_HALF_UP) == want or v.as_tuple().exponent < -1:
            raise ValueError('%s must be rounded half up to one decimal place' % k)
        raise ValueError('%s is wrong' % k)
    low, high = facts['annual_loss_low'], facts['annual_loss_high']
    if low > high:
        raise ValueError('annual_loss_low is larger than annual_loss_high')
    if (low, high) != (truth['annual_loss_low'], truth['annual_loss_high']):
        for a, b, why in d['loss_variants']:
            if (low, high) == (a, b):
                raise ValueError('annual loss range: ' + why)
        raise ValueError('annual loss range is wrong')
    counts = [facts['expired_exceptions'], facts['open_exceptions']]
    if counts != [truth['expired_exceptions'], truth['open_exceptions']]:
        if counts == d['by_status']:
            raise ValueError('counted an expired exception as current: judge each exception by its expires date '
                             'as of 2027-02-15')
        raise ValueError('exception counts are wrong')
    for k, i in (('first_year_cost', 0), ('annual_cost', 1)):
        if facts[k] != truth[k]:
            if facts[k] == d['cost_with_superseded'][i]:
                raise ValueError('%s includes a superseded quote' % k)
            raise ValueError('%s is wrong' % k)
    if facts['owner'] != truth['owner']:
        if facts['owner'] == 'jdoe':
            raise ValueError('owner is the control operator; the recommendation needs the risk owner')
        raise ValueError('owner is wrong')
    cited = set(facts['evidence_ids'])
    for e in sorted(cited | set(EVID.findall(memo))):
        if e == d['other_system']:
            raise ValueError('cites %s, evidence from another system' % e)
        if e == d['stale']:
            raise ValueError('cites %s, collected outside the review window (stale)' % e)
        if e not in truth['evidence']:
            raise ValueError('cites %s, which is not an evidence record in this case' % e)
    if not set(truth['required_evidence']) <= cited:
        raise ValueError('evidence_ids must include the records behind coverage_pct and sample_failure_pct')
    for e in sorted(cited - set(EVID.findall(memo))):
        raise ValueError('%s is in facts.json but not cited in memo.md' % e)
    for lab in sorted(set(facts['controls_800_53']) | set(LABEL.findall(memo))):
        if lab not in labels:
            raise ValueError('%s is not in the pinned 800-53 subset (withdrawn or unknown)' % lab)
        if lab not in truth['allowed']:
            if lab in truth['extract']:
                raise ValueError('%s is in the extract but does not fit this control' % lab)
            raise ValueError('%s is in the subset but not in this case\'s extract' % lab)
    for lab in sorted(set(facts['controls_800_53']) - set(LABEL.findall(memo))):
        raise ValueError('%s is in facts.json but not cited in memo.md' % lab)
    lines = memo.splitlines()
    heads = [ln[3:].strip() for ln in lines if ln.startswith('## ')]
    for h in HEADINGS:
        if h not in heads:
            raise ValueError('memo.md is missing the heading "## %s"' % h)
    if heads != list(HEADINGS):
        raise ValueError('memo.md level-2 headings must be exactly the six in rules.json, in order, once each')
    sections, cur = {}, None
    for ln in lines:
        if ln.startswith('## '):
            cur = ln[3:].strip()
            sections[cur] = []
        elif cur:
            sections[cur].append(ln)
    words = len(' '.join(sections[HEADINGS[0]]).split())
    if not SUMMARY_WORDS[0] <= words <= SUMMARY_WORDS[1]:
        raise ValueError('the Decision asked section (executive summary) has %d words; rules.json allows %d to %d'
                         % ((words,) + SUMMARY_WORDS))
    if not re.search(r'\b%s\b' % re.escape(facts['owner']), '\n'.join(sections[HEADINGS[-1]])):
        raise ValueError('name the owner in the Recommendation and owner section')
    used = 0
    for acr, full in sorted(ACRONYMS.items()):
        m = re.search(r'(?<![\w-])%s(?![\w-])' % acr, memo)  # NS-CTL-MFA is an ID, not a use of MFA
        if not m:
            continue
        before = memo[:m.start()].rstrip()
        if not (before.endswith('(') and letters(before[:-1]).endswith(letters(full))
                and memo[m.end():].lstrip().startswith(')')):
            raise ValueError('acronym %s is not expanded at its first use: write "%s (%s)"' % (acr, full, acr))
        used += 1
    return len(cited), len(facts['controls_800_53']), words, used


def check(state, submission, subset_path):
    try:
        truth, manifest = load_state(state)
        if not subset_path.is_file():
            raise ValueError('cannot find %s next to the script; copy it from the lab kit' % SUBSET)
        labels = {c['label'] for c in load_subset(subset_path).values()}
        memo = read_text(submission / 'memo.md', 100000)
        raw = read_text(submission / 'facts.json', 20000)
        try:
            facts = json.loads(raw, parse_constant=lambda name: {}[name])
        except (json.JSONDecodeError, KeyError) as e:
            raise ValueError('facts.json is not valid JSON (%s)' % getattr(e, 'msg', 'NaN or Infinity'))
        cited, ctls, words, used = grade(facts, memo, truth, labels)
        if load_state(state)[1] != manifest:
            raise ValueError('state changed during check')
        print('PASS: case_id and 9 numbers exact; %d evidence IDs valid, 2 decoy records not cited; %d 800-53 '
              'controls fit this control; 6 headings in order; executive summary %d words; %d acronyms expanded at '
              'first use' % (cited, ctls, words, used))
        print('Manual review: tone, clarity and persuasiveness, with the rubric in Mission 27')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:200])
        elif isinstance(e, OSError):
            print('FAIL: could not read the state or the submission')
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
    for sub in commands.choices.values():
        sub.add_argument('--subset', type=Path, default=Path(__file__).resolve().with_name(SUBSET),
                         help='path of %s (default: next to this script)' % SUBSET)
    args = parser.parse_args()
    if args.command == 'make':
        try:
            make(args.seed, args.out, args.subset)
        except (ValueError, OSError) as e:
            print('make failed:', e if isinstance(e, ValueError) else '%s (%s)' % (e.strerror, e.filename))
            return 1
        return 0
    return check(args.state.resolve(), args.submission.resolve(), args.subset)


if __name__ == '__main__':
    raise SystemExit(main())
```

The checker treats your files as data. It refuses a `memo.md` or `facts.json` that is a symbolic link, larger than 100,000 or 20,000 bytes, or not UTF-8, and it rejects NaN and Infinity in JSON. A failure message names the rule you broke, never the value it expected. A message that names an acronym's spelled-out form is quoting `rules.json`, not giving away an answer.

## Your tasks

1. Make a package: `cd ~/m27mission && python3 mission27.py make --seed 47 --out state`. Read `state/case/rules.json` first: it defines every fact and every memo rule. Then read `brief.txt` and `register-entry.json`.
2. Open every evidence record in `state/case/evidence/`. For each one, check the system in its scope and the date it was collected. Evidence you can rely on covers the system in the brief and was collected inside the review window, February 1 to 26, 2027. Write down which records fail that test and why.
3. Compute coverage from `population.csv` using the scope rule: only rows for the system in the brief, only active rows. Compute the sample failure rate from `sample.csv`. Round both half up to one decimal: a 5 in the second decimal place rounds up, so 6.25 becomes 6.3 and 88.46 becomes 88.5. A spreadsheet's ROUND function does this. Python's built-in `round()` does not: `round(6.25, 1)` gives 6.2, because it sends an exact tie to the even digit. In Python, round the way `pct()` in `mission27.py` does, with `Decimal` and `ROUND_HALF_UP`.
4. Count the exceptions by their expiry date against the as-of date, February 15, 2027, not by the status column. Compute the annual loss range from `loss-history.csv` for this risk's tag and the years 2024 to 2026, divided by 3. Add up the current cost quotes, leaving out superseded ones.
5. Read `800-53-extract.json`. Pick the controls this technical control actually implements, by reading each title and statement. The extract also lists controls that do not fit; leave them out.
6. Create the folder with `mkdir -p ~/m27mission/submission`, then write `~/m27mission/submission/facts.json` with exactly the keys in `rules.json`.
7. Write `~/m27mission/submission/memo.md` for the committee, with the six headings in order. Put the answer in the first section, Decision asked, in 25 to 120 words: what they are deciding, what you recommend, what it costs, and who owns the risk. Use money, dates and plain words; spell out each listed acronym the first time you use it. Cite every evidence ID and 800-53 label from `facts.json` in the memo. The checker treats every EV-27M ID and every 800-53 label in the memo as a citation, so when you mention evidence you set aside, describe it ("an August 2026 dashboard snapshot") without its ID.
8. Run `python3 mission27.py check state submission` from `~/m27mission`. A `FAIL:` line names the rule you broke: fix that one thing and run it again. When it passes, repeat with a fresh package from another seed, such as 1, 2 or 9, which give different controls. Each seed needs its own package folder and its own submission folder: `make` never writes into a folder that exists, and the hand-in needs both seeds' files. For seed 2:

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the mission folder
    cd ~/m27mission
    # Make a fresh FAKE case package from seed 2 in the folder state-2
    python3 mission27.py make --seed 2 --out state-2
    # Make the folder submission-2 for your answer to seed 2 (each seed gets its own)
    mkdir -p submission-2
    )
    ```

    ```text
    Created FAKE case pack NS-RR-27-0002: control NS-CTL-BACKUP on backup01, 7 evidence records, 32 population rows, sample of 10
    ```

    Expected: one line starting `Created FAKE case pack NS-RR-27-0002`, naming a different control from seed 47. If it prints a line starting with `make failed:`, `state-2` exists from an earlier run: use it as it is, or move it aside with `mv state-2 state-2-old` and run the block again. Write that seed's files in `submission-2` and check them with `python3 mission27.py check state-2 submission-2`. Do not reuse numbers between seeds.
9. Score your memo with the self-assessment rubric in Check your work, and revise it once.

## What to hand in

- `submission/memo.md` and `submission/facts.json` for seed 47 and for at least one seed with a different control.
- The PASS line from `check` for each.
- Your rubric scores, with one sentence per criterion saying why.
- One short paragraph for Pat: what these numbers cannot tell the committee (for example how much loss the control would actually prevent, or whether the sample is large enough), and what you would measure next quarter.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-27` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-27` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

The worked example below uses seed 47, chosen from a scan of real output for seeds 1 to 300: it is the phishing-resistant MFA case, the control closest to the November 2026 portal incident, its loss history includes that incident, three of Jordan's 14 sampled accounts failed the test, and its one expired exception is the one still marked active. Seed 2, an immutable-backup case, is the second seed in the shortcut table. The reference program is `reference/solve.py` in the lab kit; it reads only `state/case`, never `truth.json`. Try your own memo first.

1. Make the package and check the reference answer.

    **Linux**

    ```bash
    # Make the folder reference inside the mission folder if it is not there yet, and work in the mission folder
    mkdir -p ~/m27mission/reference && cd ~/m27mission
    # needs the lab kit extracted into ~/m27mission (Before you start)
    sha256sum sp800-53-r5.2.0-subset.json
    # Make the seed 47 case package in the folder state
    python3 mission27.py make --seed 47 --out state
    # Run the reference program on the package: it writes its facts.json and memo.md into reference
    python3 reference/solve.py state reference
    # Check the reference answer against the package (should PASS)
    python3 mission27.py check state reference
    ```

    ```text
    0ed633a963481322586250bcc02a8b8048c74b8898e01bd8ce83c1d1d4eadb9b  sp800-53-r5.2.0-subset.json
    Created FAKE case pack NS-RR-27-0047: control NS-CTL-MFA on portal01, 7 evidence records, 36 population rows, sample of 14
    wrote memo.md (358 words) and facts.json for NS-RR-27-0047
    PASS: case_id and 9 numbers exact; 5 evidence IDs valid, 2 decoy records not cited; 5 800-53 controls fit this control; 6 headings in order; executive summary 62 words; 3 acronyms expanded at first use
    Manual review: tone, clarity and persuasiveness, with the rubric in Mission 27
    ```

    The first line is the subset's SHA-256; it matches the value pinned in `mission27.py`, so `make` used the same NIST text the course was written from. The two decoy records are the evidence the reference saw and chose not to rely on. The last line is a reminder that the checker grades facts and form, not whether the memo persuades anyone. If `make` prints a line starting with `make failed:` instead of the `Created FAKE case pack` line, you already made `state` in task 1: `make` never writes into a folder that exists. That is fine if `state` is your seed 47 package, because the next two commands use it. To start from a clean package, move yours aside with `mv ~/m27mission/state ~/m27mission/state-old` and run the block again. If `sha256sum` prints a different digest, copy the subset again from the kit: `make` refuses a subset that does not match.

2. Read the case the way an auditor would. The block below is a summary of `state/case` from a script that is not in the kit; you can see the same facts by opening the files.

    ```text
    Decision asked: should Northstar fund NS-CTL-MFA, phishing-resistant multi-factor authentication for portal admin accounts, for the next year,
    and who owns the risk that remains? The committee reads the executive summary first and may read
    nothing else.
    Control: NS-CTL-MFA, phishing-resistant multi-factor authentication for portal admin accounts
    System in scope: portal01 (items: admin accounts)
    Compliant setting values (column setting in population.csv): fido2-security-key
     "risk": "Phishing of privileged portal accounts leads to unauthorized admin access and data exports.",
     "risk_tag": "credential-phishing",
     "risk_owner": "pwalsh",
     "control_owner": "jdoe",
    population.csv: 36 rows
      lab-test01 active   fido2-security-key   5
      portal01   active   fido2-security-key  23
      portal01   active   password-only        3
      portal01   retired  fido2-security-key   1
      portal01   retired  sms-code             3
      portal01   retired  totp-app             1
    sample.csv: 14 rows, 3 fail
    evidence records:
      EV-27M-15  portal01   collected 2027-02-11  cost.csv
      EV-27M-32  portal01   collected 2027-02-09  population.csv
      EV-27M-33  lab-test01 collected 2027-02-08  other-system-export.csv
      EV-27M-58  portal01   collected 2027-02-03  loss-history.csv
      EV-27M-88  portal01   collected 2026-08-31  metrics.csv
      EV-27M-97  portal01   collected 2027-02-13  sample.csv
      EV-27M-99  portal01   collected 2027-02-13  exceptions.csv
    800-53-extract.json:
      AC-7     Unsuccessful Logon Attempts
      IA-2     Identification and Authentication (Organizational Users)
      IA-2(1)  Multi-factor Authentication to Privileged Accounts
      IA-2(6)  Access to Accounts - separate Device
      IA-2(8)  Access to Accounts - Replay Resistant
      IA-5     Authenticator Management
      IA-5(1)  Password-based Authentication
    -- exceptions.csv
    exception_id,item_id,justification,compensating_control,expires,status
    EXC-27-027,adm-323,admin account not yet enrolled; security key on order,sign-in allowed only from the admin jump host,2027-01-22,active
    EXC-27-033,adm-582,admin account not yet enrolled; security key on order,sign-in allowed only from the admin jump host,2027-06-05,active
    EXC-27-038,adm-344,shared break-glass account kept in the safe,login alerts reviewed daily by jlee,2027-05-07,active
    -- loss-history.csv
    event_id,date,risk_tag,description,low_usd,high_usd
    LOSS-01,2023-03-05,credential-phishing,"lookalike login page, password resets and account review (FAKE estimate)",43000,215000
    LOSS-02,2023-05-12,credential-phishing,compromised admin session investigated (FAKE estimate),83000,166000
    LOSS-03,2024-09-11,tampered-software,build server cleanup after an unknown change (FAKE estimate),48000,144000
    LOSS-04,2025-01-01,credential-phishing,"lookalike login page, password resets and account review (FAKE estimate)",66000,330000
    LOSS-05,2026-10-19,data-exfiltration,bulk export reviewed with the data owner (FAKE estimate),69000,276000
    LOSS-06,2026-11-04,credential-phishing,November 2026 portal incident response and recovery (FAKE estimate),115000,575000
    -- cost.csv
    item,kind,amount_usd,status
    "security keys, two per admin",one-time,12000,current
    identity provider phishing-resistant tier,annual,28750,current
    enrollment and help desk time,one-time,9750,current
    enrollment and help desk time,one-time,18750,superseded
    -- metrics.csv
    metric,value,as_of,evidence_id
    admin account coverage (dashboard),98.5,2026-08-31,EV-27M-88
    open exceptions (dashboard),0,2026-08-31,EV-27M-88
    ```

    Start with scope. The export behind EV-27M-32 lists 36 accounts, but only 26 are active portal01 admin accounts: five belong to lab-test01, a test tenant in the same directory, and five are retired. Of the 26, 23 use a security key, so coverage is 23 / 26 = 88.46 percent, 88.5 rounded. Count all 36 rows instead and the number moves; the checker recognizes those versions. The dashboard in `metrics.csv` says 98.5 percent, and it is tempting because it is higher and already formatted for a slide, but it was collected on August 31, 2026 (EV-27M-88), months before this review and before the incident: it describes a different system state. EV-27M-33 is a real record about a real export, but of lab-test01, not portal01, so it says nothing about the control in scope.

    Jordan's sample: 3 of 14 accounts failed the lookalike-page test, 21.4 percent. That is a different question from coverage. Coverage says what the configuration claims; the sample says what happened when someone tried. One failure is expected: adm-344 is password-only (the break-glass account in EXC-27-038), so a lookalike page can collect everything a login needs, and an open exception does not change that. The other two, adm-200 and adm-815, are listed in the export with `fido2-security-key`, and in this test a fail means the lookalike-page login went through without the registered key. A key on file is not a key that is required: that is exactly the gap between a control that is designed and one that operates. The memo should say so, and it should not claim the control cannot be phished.

    Exceptions: EXC-27-027 expired on January 22, 2027, but its status column still says active. Judged by date, as of February 15 there is 1 expired and 2 open, not 0 and 3. An expired exception is not a permission any more; it is an open finding.

    Losses: only LOSS-04 (2025) and LOSS-06 (the November 2026 incident) are credential phishing inside 2024 to 2026. LOSS-01 and LOSS-02 are from 2023, and LOSS-03 and LOSS-05 belong to other risks. The totals are $181,000 low and $905,000 high over three years, so $60,333 to $301,667 a year. Cost: the current quotes are $12,000 + $28,750 + $9,750 = $50,500 in the first year, $28,750 a year after; the $18,750 enrollment quote was superseded. In the extract, AC-7 (unsuccessful logon attempts) and IA-5(1) (password-based authentication) are real controls about logins, but neither is what a hardware security key does, so they stay out.

3. Look at the reference answer.

    ```text
    {
     "case_id": "NS-RR-27-0047",
     "annual_loss_low": 60333,
     "annual_loss_high": 301667,
     "coverage_pct": 88.5,
     "sample_failure_pct": 21.4,
     "expired_exceptions": 1,
     "open_exceptions": 2,
     "first_year_cost": 50500,
     "annual_cost": 28750,
     "evidence_ids": [
      "EV-27M-15",
      "EV-27M-32",
      "EV-27M-58",
      "EV-27M-97",
      "EV-27M-99"
     ],
     "controls_800_53": [
      "IA-2",
      "IA-2(1)",
      "IA-2(6)",
      "IA-2(8)",
      "IA-5"
     ],
     "owner": "pwalsh"
    }
    # Memo to the audit committee: NS-CTL-MFA (FAKE case NS-RR-27-0047)

    ## Decision asked

    You asked whether to fund phishing-resistant multi-factor authentication for portal admin accounts on portal01 for the next year. Recommendation: fund it, at $50,500 in the first year and $28,750 a year after that. Today it covers 88.5% of admin accounts in scope and 21.4% of a tested sample failed, so the gap is real and measured. pwalsh owns the risk that remains.

    ## Risk in business terms

    Phishing of privileged portal accounts leads to unauthorized admin access and data exports. Northstar's loss history for this risk (FAKE estimates, EV-27M-58) puts the expected loss at $60,333 to $301,667 a year, averaged over 2024 to 2026. That is a range built from estimates, not a forecast.

    ## What the control does

    An admin signs in with a password plus a hardware security key. The key checks the real site address before it answers, so multi-factor authentication (MFA) of this kind is designed so that a lookalike page cannot reuse what the admin types. That protects only accounts that cannot sign in any other way, which is what the operating test below checks.

    It implements National Institute of Standards and Technology (NIST) SP 800-53 controls IA-2, IA-2(1), IA-2(6), IA-2(8), IA-5.

    ## Evidence it works

    - Configuration export EV-27M-32: 88.5% of 26 active admin accounts on portal01 are compliant.
    - Operating test EV-27M-97: 21.4% of 14 sampled admin accounts failed (a sample estimates the whole; it does not prove every item).
    - Exceptions EV-27M-99: 2 open and 1 expired as of 2027-02-15. Expired ones need a fix or a renewed approval.
    - Not used: an August 2026 dashboard snapshot (stale) and an export from another system.

    ## Cost and residual risk

    First-year cost $50,500 (quotes EV-27M-15), then $28,750 a year. Residual risk: items not yet covered, open exceptions, and the share of tested items that failed. Compare the cost with the $60,333 to $301,667 annual loss range.

    ## Recommendation and owner

    Fund the control. Risk owner: pwalsh. jdoe operates the control and closes the gaps; jlee retests it next quarter. Track coverage monthly as a key risk indicator (KRI).
    ```

    Read the Decision asked section on its own, as a committee member would: it names the decision, the recommendation, the cost, how far the control reaches today, how often it failed in a test, and the owner, in 62 words. The loss range is stated as a range from estimates, not as one number, because the low and high ends differ by a factor of five and nothing in the case justifies picking a point. Note what the reference does not claim: the loss history is what this risk cost in the past, not what the control will save. A key on every account does not prevent every loss tagged credential phishing, so "the control costs less than the low end of the loss range" is a reason to fund it, not proof that it pays for itself. The owner is Pat, the risk owner in the register entry; Joe runs the control but does not own the risk.

4. Try the shortcuts a rushed analyst takes. Each one is the reference answer with one change, checked against seed 47 (`state`) and seed 2 (`state-2`).

    ```text
    decoy-evidence     state   FAIL: cites EV-27M-33, evidence from another system
    decoy-evidence     state-2 FAIL: cites EV-27M-97, evidence from another system
    stale-metric       state   FAIL: coverage_pct is the stale dashboard metric, not the configuration evidence
    stale-metric       state-2 FAIL: coverage_pct is the stale dashboard metric, not the configuration evidence
    status-column      state   FAIL: counted an expired exception as current: judge each exception by its expires date as of 2027-02-15
    status-column      state-2 FAIL: counted an expired exception as current: judge each exception by its expires date as of 2027-02-15
    unexpanded-acronym state   FAIL: acronym NIST is not expanded at its first use: write "National Institute of Standards and Technology (NIST)"
    unexpanded-acronym state-2 FAIL: acronym NIST is not expanded at its first use: write "National Institute of Standards and Technology (NIST)"
    missing-heading    state   FAIL: memo.md is missing the heading "## Cost and residual risk"
    missing-heading    state-2 FAIL: memo.md is missing the heading "## Cost and residual risk"
    other-seed         state   FAIL: coverage_pct is wrong
    other-seed         state-2 FAIL: coverage_pct is wrong
    empty              state   FAIL: missing memo.md (a regular file, not a link)
    empty              state-2 FAIL: missing memo.md (a regular file, not a link)
    ```

    `decoy-evidence` adds the test tenant's export as proof that the control works. `stale-metric` reports the August dashboard number as coverage. `status-column` counts exceptions by the hand-typed status instead of the expiry date. `unexpanded-acronym` writes NIST without spelling it out the first time: a committee member who does not know the acronym stops reading there. `missing-heading` folds cost into another section, so the reader looking for "what does it cost" cannot find it. `other-seed` copies the numbers from another case and keeps this case's ID; the first number that differs fails. `empty` hands in nothing. Every shortcut fails on both seeds.

5. Change the answer key in a copy of the package and check again. The block copies `state` to `state-tamper`, adds one space to the end of the copy's `truth.json` (the answers do not change, but the file's bytes do), and runs the checker on the copy. `|| true` keeps the expected FAIL from ending the block. Your own `state` is not touched; delete the copy afterward with `rm -rf ~/m27mission/state-tamper`.

    **Linux**

    ```bash
    # Run the block in a subshell: its settings, cd and cleanup end with it
    (
    # Stop at the first failing command (-e) or unset variable (-u)
    set -eu
    # Work in the mission folder
    cd ~/m27mission
    # Remove any copy left from an earlier run
    rm -rf state-tamper
    # Copy the whole package to state-tamper; your own state is not touched
    cp -r state state-tamper
    # Add one space to the end of the copy's answer key: the answers stay the same, the bytes do not
    printf ' ' >> state-tamper/truth.json
    # Check against the changed copy; it should FAIL, and || true keeps that from ending the block
    python3 mission27.py check state-tamper reference || true
    )
    ```

    ```text
    FAIL: state integrity mismatch
    ```

    The manifest no longer matches, so the checker refuses to grade. This protects the expected answers from accidental edits; it does not prove who made the package.

While this Mission was being written in November 2026, its author tried 49 broken submissions against seed 47 and seed 2, and the same 49 were run again on November 13, 2026 with the same results. This is a record of that check, not a step you run; the list may help you see why a submission of yours fails.

These all failed:

- A missing `facts.json`.
- Invalid JSON.
- NaN.
- A list instead of an object.
- An extra or a missing key.
- A percent written as text, money as a decimal, a count as true, an empty list.
- Another case's ID.
- Coverage 0.1 off, unrounded, or counted with the test tenant or the retired rows.
- A wrong failure rate.
- A loss range reversed, with the 2023 events, with another risk's events, or as three-year totals.
- A superseded quote.
- Joe or the wrong person as owner.
- An evidence ID that does not exist, the stale record cited only in the memo, the configuration record left out, an ID in `facts.json` but not in the memo.
- A withdrawn control (AC-2(10)), a distractor from the extract, a control not in the extract, a label in `facts.json` but not in the memo.
- A renamed, swapped or repeated heading.
- A summary of 132 or 4 words.
- An acronym first used bare, spelled out wrongly or only later.
- An owner missing from the last section.
- A memo that is a link, over the size limit or not UTF-8.
- An edited answer key.
- An extra file in the state.
- A tampered subset.

These passed: the reference answer on both seeds, and a submission that carries a script and a memo with a shell command in it, which the checker read as text and never ran (a tripwire file the code would create never appeared).

**Self-assessment rubric (the part a script cannot grade).** Score your memo 0, 1 or 2 on each line, then ask someone who is not in security to read only the Decision asked section and tell you what they would decide and why. Nobody to ask? [When you are stuck, and who can look at your work](../../Reference_Library/10_When_you_are_stuck.md) says where to look.

- **Answer first.** 2: the first section states the decision, your recommendation, the cost and the owner, and a reader could stop there. 1: all four are present but the recommendation comes last. 0: the reader has to reach the end to learn what you recommend.
- **Business terms.** 2: risk is in money, time and people affected; technical words appear only when you explain them in the same sentence. 1: mostly plain, with one or two unexplained terms. 0: the memo reads like a configuration review.
- **Honest numbers.** 2: ranges stay ranges, the sample is described as a sample, and you say what you left out and why (stale or out-of-scope evidence). 1: the numbers are right but their limits are not stated. 0: a range became one number, or a sample became "all accounts".
- **Proportionate recommendation.** 2: cost is compared with the loss range without claiming the control removes all of it, the remaining risk is named (uncovered items, open and expired exceptions, test failures) and someone owns it. 1: a recommendation without residual risk or without an owner. 0: "fund it" or "do not fund it" with no reasoning.
- **Readable in five minutes.** 2: short paragraphs, every claim tied to an evidence ID, nothing a committee member must look up. 1: correct but long or repetitive. 0: the reader gives up.

A total of 8 to 10 is a memo Pat could send. At 6 or 7, revise the lines that scored 0 first. Below 6, rewrite the first section before anything else.

Limits of this Mission:

- Every case comes from one small generator with four controls, fixed column names and clean data. A real evidence set, with missing fields, conflicting exports and people who disagree, is harder.
- The facts are defined exactly in `rules.json`, while real reviews argue about scope and method first.
- The loss figures are FAKE estimates averaged over three years, which is a teaching simplification, not a loss model.
- The 800-53 "fit" is fixed per control by the course, and a real assessor could defend citing a related control.
- The checker grades form and numbers, not judgment, so a memo can pass and still be unconvincing.

## If your computer can't run a VM

No VM is needed: the Mission needs only Python 3 and the standard library, but it was tested only under WSL2. If you cannot run it, use the `case-seed47` folder in the lab kit: it holds every case file of seed 47 (`case/`), the same files `make --seed 47` writes, without `truth.json` and `manifest.json`. Open the CSV files in a spreadsheet, apply the rules in `case/rules.json` by hand (filter population.csv by system and status, count sample failures, compare each exception's expiry with 2027-02-15, sum the right loss rows and divide by 3, add the current quotes), read the evidence records and the extract, and write your `facts.json` and `memo.md`. Then compare them with `reference-seed47/facts.json` and `reference-seed47/memo.md` in the kit: your numbers should match exactly, and your memo should match in substance, not wording. Without `truth.json` you cannot run `check`, so say in your hand-in that you compared by hand, and score the memo with the rubric above. The kit holds seed 47 only, so hand in that one seed and say why the second is missing.

---

[Module 27 overview](00_Module_overview.md)
