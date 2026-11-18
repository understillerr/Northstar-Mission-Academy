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
