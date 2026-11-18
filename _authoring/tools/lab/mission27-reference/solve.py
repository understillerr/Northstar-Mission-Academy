#!/usr/bin/env python3
"""Mission 27 reference: read a case pack (state/case only, never truth.json) and write memo.md and facts.json.
Usage: python3 solve.py STATE SUBMISSION. FAKE teaching data; standard library only."""
import csv
import json
import re
import sys
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

AS_OF, FIRST, LAST = '2027-02-15', '2027-02-01', '2027-02-26'
# The model answer's judgment: which 800-53 controls each technical control implements.
FIT = {'MFA': {'IA-2', 'IA-2(1)', 'IA-2(6)', 'IA-2(8)', 'IA-5'},
       'BACKUP': {'CP-9', 'CP-9(1)', 'CP-9(3)', 'CP-9(8)', 'CP-10'},
       'EGRESS': {'SC-7', 'SC-7(5)', 'SC-7(10)'},
       'SIGNED': {'SI-7', 'SI-7(1)', 'SI-7(15)', 'CM-14'}}
DOES = {
    'MFA': 'An admin signs in with a password plus a hardware security key. The key checks the real site address '
           'before it answers, so multi-factor authentication (MFA) of this kind is designed so that a lookalike '
           'page cannot reuse what the admin types. That protects only accounts that cannot sign in any other '
           'way, which is what the operating test below checks.',
    'BACKUP': 'Each backup set is written to storage that refuses changes or deletion for 30 days, even from an '
              'admin account. If ransomware or a mistake wipes the live research data, a clean copy survives and '
              'can be restored. The recovery point objective (RPO) is the age of that copy.',
    'EGRESS': 'Research hosts may connect out only to destinations on an approved list; everything else is '
              'blocked and logged. Data cannot quietly leave for an unknown address, and an attempt shows up in '
              'the logs.',
    'SIGNED': 'Every portal release package is signed by the build pipeline, and the deploy step refuses a '
              'package whose signature does not verify. A changed or swapped package stops before it reaches the '
              'portal.'}


def rows(state, name):
    with open(state / 'case' / name, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


def pct(part, whole):
    return (Decimal(part * 100) / Decimal(whole)).quantize(Decimal('0.1'), rounding=ROUND_HALF_UP)


def per_year(total):
    return int((Decimal(total) / 3).quantize(Decimal('1'), rounding=ROUND_HALF_UP))


def usd(n):
    return '$' + format(n, ',')


def main(state, sub):
    brief = (state / 'case/brief.txt').read_text()
    case_id = re.search(r'CASE (NS-RR-27-\d+)', brief).group(1)
    key, name = re.search(r'^Control: NS-CTL-(\w+), (.*)$', brief, re.M).groups()
    system, item = re.search(r'^System in scope: (\S+) \(items: (.*)s\)$', brief, re.M).groups()
    good = set(re.search(r'^Compliant setting values .*: (.*)$', brief, re.M).group(1).split(', '))
    reg = json.loads((state / 'case/register-entry.json').read_text())
    inscope = [r for r in rows(state, 'population.csv') if r['system'] == system and r['status'] == 'active']
    coverage = pct(sum(r['setting'] in good for r in inscope), len(inscope))
    sample = rows(state, 'sample.csv')
    failure = pct(sum(r['result'] == 'fail' for r in sample), len(sample))
    exc = rows(state, 'exceptions.csv')
    expired = sum(r['expires'] < AS_OF for r in exc)
    loss = [r for r in rows(state, 'loss-history.csv')
            if r['risk_tag'] == reg['risk_tag'] and '2024-01-01' <= r['date'] <= '2026-12-31']
    low, high = (per_year(sum(int(r[k]) for r in loss)) for k in ('low_usd', 'high_usd'))
    cost = [r for r in rows(state, 'cost.csv') if r['status'] == 'current']
    first = sum(int(r['amount_usd']) for r in cost)
    annual = sum(int(r['amount_usd']) for r in cost if r['kind'] == 'annual')
    ev, role = [], {}
    for p in sorted((state / 'case/evidence').glob('EV-27M-*.json')):
        r = json.loads(p.read_text())
        if r['scope']['system'] == system and FIRST <= r['collected_utc'][:10] <= LAST:
            ev.append(r['evidence_id'])
            for o in r['outputs']:
                role[Path(o['file']).stem] = r['evidence_id']
    extract = json.loads((state / 'case/800-53-extract.json').read_text())
    labels = [c['label'] for c in extract['controls'] if c['label'] in FIT[key]]
    owner = reg['risk_owner']
    facts = {'case_id': case_id, 'annual_loss_low': low, 'annual_loss_high': high,
             'coverage_pct': float(coverage), 'sample_failure_pct': float(failure),
             'expired_exceptions': expired, 'open_exceptions': len(exc) - expired, 'first_year_cost': first,
             'annual_cost': annual, 'evidence_ids': ev, 'controls_800_53': labels, 'owner': owner}
    memo = '\n'.join((
        '# Memo to the audit committee: NS-CTL-%s (FAKE case %s)' % (key, case_id), '',
        '## Decision asked', '',
        'You asked whether to fund %s on %s for the next year. Recommendation: fund it, at %s in the first year '
        'and %s a year after that. Today it covers %s%% of %ss in scope and %s%% of a tested sample failed, so the '
        'gap is real and measured. %s owns the risk that remains.' % (name, system, usd(first), usd(annual),
                                                                     coverage, item, failure, owner), '',
        '## Risk in business terms', '',
        '%s Northstar\'s loss history for this risk (FAKE estimates, %s) puts the expected loss at %s to %s a '
        'year, averaged over 2024 to 2026. That is a range built from estimates, not a forecast.'
        % (reg['risk'], role['loss-history'], usd(low), usd(high)), '',
        '## What the control does', '',
        DOES[key], '',
        'It implements National Institute of Standards and Technology (NIST) SP 800-53 controls %s.'
        % ', '.join(labels), '',
        '## Evidence it works', '',
        '- Configuration export %s: %s%% of %d active %ss on %s are compliant.' % (role['population'], coverage,
                                                                               len(inscope), item, system),
        '- Operating test %s: %s%% of %d sampled %ss failed (a sample estimates the whole; it does not prove '
        'every item).' % (role['sample'], failure, len(sample), item),
        '- Exceptions %s: %d open and %d expired as of %s. Expired ones need a fix or a renewed approval.'
        % (role['exceptions'], len(exc) - expired, expired, AS_OF),
        '- Not used: an August 2026 dashboard snapshot (stale) and an export from another system.', '',
        '## Cost and residual risk', '',
        'First-year cost %s (quotes %s), then %s a year. Residual risk: items not yet covered, open exceptions, '
        'and the share of tested items that failed. Compare the cost with the %s to %s annual loss range.'
        % (usd(first), role['cost'], usd(annual), usd(low), usd(high)), '',
        '## Recommendation and owner', '',
        'Fund the control. Risk owner: %s. jdoe operates the control and closes the gaps; jlee retests it next '
        'quarter. Track coverage monthly as a key risk indicator (KRI).' % owner, ''))
    sub.mkdir(parents=True, exist_ok=True)
    (sub / 'memo.md').write_text(memo, encoding='utf-8')
    (sub / 'facts.json').write_text(json.dumps(facts, indent=1) + '\n', encoding='utf-8')
    print('wrote memo.md (%d words) and facts.json for %s' % (len(memo.split()), case_id))


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]))
