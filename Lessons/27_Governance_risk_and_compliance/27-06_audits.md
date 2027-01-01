# Lesson 27.6: Audits and metrics

Module 27: Governance, risk and compliance · about 125 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

In February 2023 the Department of Homeland Security's Office of Inspector General published report OIG-23-16, "FEMA Should Improve Controls to Restrict Unauthorized Access to Its Systems and Information." The auditors did not ask FEMA whether its account controls worked. They took the 4,205 people who left FEMA between October 1, 2020 and March 30, 2022, drew a statistical sample of 352, and checked each one. In 263 cases in the sample (75 percent), the person still had access to FEMA systems and information after their last workday; 36 kept network access for 30 days or longer. The report also found that FEMA had not performed the required semiannual reviews of its 973 privileged accounts or of any of its 2,302 service accounts. It put the cause down to insufficient internal controls and day-to-day oversight. FEMA concurred with all 10 recommendations.

FEMA had a procedure for removing access. What the auditors added was evidence: a defined population, a sample, a test of each item against a written rule, and numbers anyone could check. That is the difference between "we review access" and "we can show it."

Northstar's board audit committee (FAKE) asked two questions for its Q1 2027 review: did the Q4 2026 quarterly access review actually operate, and is the security program getting better? Jordan Lee (`jlee`) tests the first. Pat Walsh (`pwalsh`) answers the second with a page of metrics. Both answers have to survive someone checking them.

## Before you start

- Evidence, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5): information that makes a hypothesis more or less likely. Separation of duties, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Access review, from [Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8); Control testing, from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9); Metric and Control validation, from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- Finding, from [Proving impact and reporting](../22_Authorized_security_testing/22-05_pentest-reporting.md) (Lesson 22.5); Closure evidence, from [Exceptions, retesting and closure](../18_Vulnerability_management/18-05_remediation-closure.md) (Lesson 18.5); design effectiveness, operating effectiveness and the evidence record format, from [Policies and controls](27-02_policies.md) (Lesson 27.2). This lesson tests operating effectiveness: whether the control worked, line by line, through the quarter.
- A Linux shell as an ordinary user with Python 3 (standard library only). No root, no network, no installs. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; every output in this lesson was confirmed there on November 13, 2026.

Every account, person, ticket, record and number at Northstar in this lesson is made up and labeled FAKE in file names. The scripts are teaching models. They show the reasoning behind audit sampling and security metrics; they are not an audit methodology.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Check that an audit population is complete, draw a reproducible random sample from it, and test each item against written criteria.
- State what a sample result supports, including its sampling risk, and write an audit finding with a management response.
- Grade an evidence record for who ran it, tool version, file integrity and expired exceptions.
- Classify metrics as KPIs or KRIs and as leading or lagging, and report them against a target and a trend.
- Spot a metric that looks good because it measures the wrong thing.

## Audit evidence and sampling

### The problem

Northstar's FAKE access control standard, ACS-3, says every enabled account on portal, lims, research-share and vpn is reviewed each quarter; the system owner approves each review line; nobody approves their own request; and the approval is recorded inside the quarter. On February 15, 2027 ACS-3 is a draft, written after the design review in [Policies and controls](27-02_policies.md) (Lesson 27.2) found gaps in STD-IAM-03; STD-IAM-03 stays in force until ACS-3 is approved. That lesson tested the privileged access review of portal01 and the LIMS. This one tests the wider review of all users on four systems, which ACS-3 would join with it.

The audit committee asked for Q4 2026 to be measured against the draft in advance. That is a gap test: a January approval below is a gap against ACS-3, not a breach of a rule in force when it was made. Joe Doe (`jdoe`) runs the review. Jordan has to tell the audit committee whether it worked in Q4 2026, without re-doing it.

### What counts as audit evidence

**Audit evidence** is the information an auditor uses to reach a conclusion about whether something meets stated criteria, including information that contradicts that conclusion. It is the same idea as evidence in [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5), pointed at a written rule instead of an open question.

An audit is an independent check, based on evidence, of whether something meets stated criteria. Internal auditors work for the organization but report to the board's audit committee, the board members who oversee audits, so they stay independent of the people whose work they test. Northstar has no internal auditor. Jordan doesn't run this review but works in the security program it belongs to, so this is an internal review, not an independent audit. The honest way to handle that is to say so in the finding and the evidence record, and to have someone outside the program sign: here a FAKE reviewer the audit committee named. External auditors are outside firms, such as the ones that issue the SOC 2 reports in [Vendors and contracts](27-03_vendor-risk.md) (Lesson 27.3).

Several bodies write audit rules: the Institute of Internal Auditors' Global Internal Audit Standards (issued January 9, 2024, effective January 9, 2025) for internal audit, ISACA's IT Audit Framework (ITAF, 5th edition, 2026) for IT audit, ISO 19011:2026 for guidance on auditing management systems such as ISO/IEC 27001, the AICPA's auditing standards (AU-C 530 covers sampling) for audits of companies that are not publicly traded, and the Public Company Accounting Oversight Board's (PCAOB) for audits of public companies.

This lesson quotes the PCAOB because its standards are free to read and state the ideas plainly. The ideas themselves, evidence, populations, samples and findings, are shared across all of them.

The PCAOB's audit evidence standard, AS 1105, asks for evidence that is sufficient and appropriate. Sufficient is quantity. Appropriate is quality: relevant to the question and reliable. More of a weak kind does not make up for quality. The standard also ranks reliability: evidence from a knowledgeable independent source beats evidence from inside the organization alone, and evidence the auditor obtains directly beats evidence obtained indirectly. When the evidence is a report the organization produced, such as Joe's review export, the auditor has to test that it is accurate and complete, or test the controls that produce it, before relying on it.

NIST SP 800-53A, recapped in [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9), names three assessment methods: examine (review documents, records and settings), interview (talk to the people who run the control) and test (exercise the control and compare actual with expected behavior). Jordan will examine the export, interview Joe, and plan a test. Financial auditors name similar methods: inspection, observation, inquiry (asking) and reperformance (redoing the control yourself), and AS 1105 adds a rule worth remembering: inquiry by itself does not give sufficient evidence that a control is effective. Joe saying "every line was approved in the quarter" is where testing starts, not where it ends.

### Population and completeness

The **population** is the complete set of items an audit conclusion is about, defined before testing by what the items are, where they come from and what period they cover. Here it is every line of the Q4 2026 review export. If the population is incomplete, every later number is about the wrong thing, so the first check compares it with an independent source: the identity and access management (IAM) system's own list of enabled accounts.

### Worked example: is the population complete?

`makedata.py` writes the FAKE review export (480 lines) and the IAM export of December 31, 2026. `completeness.py` checks row counts, duplicate IDs and the review cycle, then compares account-system pairs.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/audit if it is not there yet and work in it
mkdir -p ~/m27lab/audit && cd ~/m27lab/audit
# Write makedata.py: writes the FAKE Q4 2026 access review export (the population) and the IAM export it should cover
cat > makedata.py <<'EOF'
"""FAKE data for Lesson 27.6: Northstar's Q4 2026 quarterly access review export (the population)
and the IAM account export it should cover. Every account, person and ID is made up."""
import csv, random
from datetime import date, timedelta

SYSTEMS = [('portal', 'jdoe'), ('lims', 'dana'), ('research-share', 'dana'), ('vpn', 'jdoe')]
MANAGERS = ['mgr-ames', 'mgr-baker', 'mgr-chen', 'mgr-diaz', 'mgr-evans', 'mgr-ford']
ENT = {'portal': ['user', 'user', 'user', 'admin'], 'lims': ['analyst'],
       'research-share': ['read', 'write'], 'vpn': ['remote']}
rng = random.Random(2026)
rows, iam, n = [], [], 0
for a in range(1, 121):
    acct, mgr = 'u%04d' % a, MANAGERS[a % len(MANAGERS)]
    for system, owner in SYSTEMS:
        n += 1
        day = date(2026, 12, 1) + timedelta(days=rng.randrange(20))
        rows.append({'item_id': 'AR-26Q4-%04d' % n, 'cycle': '2026Q4', 'system': system, 'account': acct,
                     'entitlement': rng.choice(ENT[system]), 'requester': mgr, 'approver': owner,
                     'approval_ref': 'APR-%05d' % (40000 + n), 'approved_utc': day.isoformat()})
        iam.append({'system': system, 'account': acct, 'status': 'enabled'})
# Plant 30 deviations: 14 with no approval, 9 approved by the requester, 7 approved after the quarter.
by = {r['item_id']: r for r in rows}
for i, item in enumerate(rng.sample(sorted(by), 30)):
    r = by[item]
    if i < 14:
        r['approver'] = r['approval_ref'] = r['approved_utc'] = ''
    elif i < 23:
        r['approver'] = r['requester']
    else:
        r['approved_utc'] = (date(2027, 1, 4) + timedelta(days=rng.randrange(14))).isoformat()
iam += [{'system': 'portal', 'account': 'svc-backup2', 'status': 'enabled'},
        {'system': 'portal', 'account': 'bg-admin', 'status': 'enabled'},
        {'system': 'lims', 'account': 'svc-labelprint', 'status': 'enabled'}]
for name, data in [('FAKE-q4-2026-access-review.csv', rows),
                   ('FAKE-iam-accounts-2026-12-31.csv', sorted(iam, key=lambda r: (r['system'], r['account'])))]:
    with open(name, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(data[0]), lineterminator='\n')
        w.writeheader(); w.writerows(data)
EOF
# Write completeness.py: checks the population is complete before sampling, against the IAM export
cat > completeness.py <<'EOF'
"""Before sampling: is the population complete? Compare the review export with the IAM export it should cover."""
import csv, json
POP, IAM = 'FAKE-q4-2026-access-review.csv', 'FAKE-iam-accounts-2026-12-31.csv'
EXCLUDED = {('portal', 'bg-admin'): 'excluded by EXC-2026-031 (break-glass account, reviewed monthly)'}
pop = list(csv.DictReader(open(POP)))
iam = list(csv.DictReader(open(IAM)))
ids = [r['item_id'] for r in pop]
print('population rows: %d | unique item ids: %d | cycles: %s' % (len(pop), len(set(ids)), sorted({r['cycle'] for r in pop})))
covered = {(r['system'], r['account']) for r in pop}
want = {(r['system'], r['account']) for r in iam if r['status'] == 'enabled'}
print('IAM enabled account-system pairs: %d | covered by the review: %d' % (len(want), len(want & covered)))
missing = sorted(want - covered)
for system, account in missing:
    print('NOT IN POPULATION: %s on %s: %s' % (account, system, EXCLUDED.get((system, account), 'no documented exclusion')))
print('in the review but not in IAM: %d' % len(covered - want))
json.dump({'iam_pairs': len(want), 'population': len(pop),
           'unexplained': ['%s on %s' % (a, s) for s, a in missing if (s, a) not in EXCLUDED]},
          open('completeness.json', 'w'), indent=1)
EOF
# Write the two FAKE exports
python3 makedata.py
# Show the header and first two lines of the review export
head -3 FAKE-q4-2026-access-review.csv
# Check row counts, duplicate IDs and the review cycle, then compare account-system pairs
python3 completeness.py
)
```
```text
item_id,cycle,system,account,entitlement,requester,approver,approval_ref,approved_utc
AR-26Q4-0001,2026Q4,portal,u0001,user,mgr-baker,jdoe,APR-40001,2026-12-04
AR-26Q4-0002,2026Q4,lims,u0001,analyst,mgr-baker,dana,APR-40002,2026-12-17
population rows: 480 | unique item ids: 480 | cycles: ['2026Q4']
IAM enabled account-system pairs: 483 | covered by the review: 480
NOT IN POPULATION: svc-labelprint on lims: no documented exclusion
NOT IN POPULATION: bg-admin on portal: excluded by EXC-2026-031 (break-glass account, reviewed monthly)
NOT IN POPULATION: svc-backup2 on portal: no documented exclusion
in the review but not in IAM: 0
```

The export has 480 unique lines, all from cycle 2026Q4, but IAM lists 483 enabled pairs. Three accounts were never in the review. bg-admin is the break-glass account, left out under a documented exception, EXC-2026-031. The accounts `svc-backup2` and `svc-labelprint` have no documented reason. That is already a result, before a single item is sampled: the review cannot cover what never entered it.

### Stop: one of these names belongs to the intruder

The two accounts look alike in the output, and they are not alike. `svc-labelprint` runs the label printer in the lab: an account of Northstar's own that nobody reviewed, an ordinary audit gap. `svc-backup2` is the name of the account the intruder made in November ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)). The rebuild removed it from the server portal01, and the baseline comparison in that lesson covered only the server's own accounts. This export shows an account of the same name enabled for signing in to the portal on December 31, eight weeks later.

So Jordan stops testing and does this on the same day, February 15:

1. Calls Pat Walsh (`pwalsh`), the incident lead of NS-2026-014. A live account of the intruder's is an incident, whatever test found it.
2. Saves the evidence first: the IAM export with its hash, the account's record (who created it, when, with which rights) and its sign-in log.
3. Has Joe disable the account in IAM and end its sessions. Disabled, not deleted, because the account is evidence. Nobody rotates its password, looks for an owner or adds it to the next review: all of those would keep it.
4. Hands the rest to the incident team, which traces its use since November 3, 2026, on every system it could reach and asks how it survived: was it made in IAM as well as on the server, or made again after the cleanup? That question stays open until the logs answer it.

Then Jordan goes on with the review. The finding still counts both accounts, because the review missed both, and it says which one is an incident.

### Samples and sampling risk

An **audit sample** is a set of items selected from the population and tested so that the results can be expected to represent the whole population. Representation is the point, so the selection has to be random, not "the first page" or "the ones that look clean." Here `sample.py` sorts the 480 IDs and draws 40 with a fixed seed. Sorting first matters: a set has no reliable order, and the same seed over a different order gives a different sample. Recording the seed lets anyone redraw exactly the same 40.

**Sampling risk** is the chance that a conclusion drawn from a sample differs from the conclusion you would reach by testing every item in the population. The PCAOB's audit sampling standard (AS 2315) splits it for control tests: the risk of judging a control better than it is, and the risk of judging it worse. The first is the dangerous one. Risks that have nothing to do with sampling, such as an incomplete population or a badly designed test, are nonsampling risks, and no sample size fixes them.

Two numbers are fixed before testing. The tolerable rate is the highest deviation rate at which the control would still be judged effective; Northstar's FAKE audit plan says 5 percent. The confidence level is 95 percent. After testing, `test.py` computes an upper limit: the highest deviation rate still consistent with what the sample found, at that confidence.

Here is what that means in plain words. Suppose a sample of 40 finds 1 deviation. If the true rate in the population were 11.3 percent, a random sample of 40 would show 1 deviation or none only about 5 times in 100. At any higher true rate, a result that clean is rarer still. So you say: at 95 percent confidence, the true rate is no higher than 11.3 percent.

The confidence level describes the method, not this one sample: used again and again, it gives a limit at or above the true rate at least 95 times in 100.

To get those chances, `test.py` uses the binomial distribution, the standard formula for how many "yes" results to expect in a number of independent draws (`math.comb` counts the ways to choose which draws are the deviations). It tries rates between 0 and 1, halving the gap 60 times, until it finds the rate at which seeing this few deviations has a 5 percent chance. Statisticians call this the exact one-sided (Clopper-Pearson) upper limit.

It treats the 40 draws as independent, as if a line could be drawn twice; the lab draws 40 different lines out of 480, so the true limit is a little lower and the script's figure is slightly conservative. If the upper limit is above the tolerable rate, the sample cannot support "effective."

### Worked example: sample and test

`test.py` checks each sampled line: approval recorded, approver is not the requester, approval date inside October 1 to December 31, 2026.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the audit lab folder ~/m27lab/audit
cd ~/m27lab/audit
# Write sample.py: draws a seeded random sample from the population (IDs sorted first, so a seed always gives the same sample)
cat > sample.py <<'EOF'
"""Draw a seeded random sample from the population. Sort the IDs first, so the same seed gives the same sample anywhere."""
import csv, hashlib, random, sys
seed = int(sys.argv[1]) if len(sys.argv) > 1 else 20270215
size = 40
ids = sorted(r['item_id'] for r in csv.DictReader(open('FAKE-q4-2026-access-review.csv')))
pick = sorted(random.Random(seed).sample(ids, size))
with open('sample.csv', 'w') as f:
    f.write('item_id,seed\n' + ''.join('%s,%d\n' % (i, seed) for i in pick))
print('seed %d: %d of %d items | first five: %s' % (seed, size, len(ids), ' '.join(pick[:5])))
print('sample list sha256: %s...' % hashlib.sha256('\n'.join(pick).encode()).hexdigest()[:16])
EOF
# Write test.py: tests each sampled item against the FAKE standard ACS-3 and states what the sample supports
cat > test.py <<'EOF'
"""Test each sampled item against FAKE Northstar standard ACS-3: approval recorded, approver is not the
requester, approved inside the review period. Then state what the sample supports, with its limits."""
import csv, json
from decimal import Decimal, ROUND_HALF_UP
from math import comb
START, END = '2026-10-01', '2026-12-31'
TOLERABLE = Decimal('5.0')   # percent, set in the FAKE audit plan before any item was tested
CONF = Decimal('0.95')

def check(r):
    why = []
    if not (r['approver'] and r['approval_ref'] and r['approved_utc']):
        why.append('no approval recorded')
    elif r['approver'] == r['requester']:
        why.append('approver is the requester (%s)' % r['requester'])
    if r['approved_utc'] and not START <= r['approved_utc'] <= END:
        why.append('approved outside the period (%s)' % r['approved_utc'])
    return why

def pct(x):
    return (Decimal(x) * 100).quantize(Decimal('0.1'), ROUND_HALF_UP)

def upper_limit(k, n):
    """One-sided upper limit on the deviation rate (exact binomial), found by bisection."""
    alpha, lo, hi = 1 - float(CONF), 0.0, 1.0
    for _ in range(60):
        p = (lo + hi) / 2
        if sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1)) > alpha:
            lo = p
        else:
            hi = p
    return pct(hi)

pop = {r['item_id']: r for r in csv.DictReader(open('FAKE-q4-2026-access-review.csv'))}
sample = list(csv.DictReader(open('sample.csv')))
seed, n = sample[0]['seed'], len(sample)
dev = 0
with open('results.csv', 'w') as f:
    f.write('item_id,deviation,reasons\n')
    for s in sample:
        r = pop[s['item_id']]
        why = check(r)
        dev += bool(why)
        f.write('%s,%s,%s\n' % (r['item_id'], 'yes' if why else 'no', '; '.join(why)))
        if why:
            print('DEVIATION %s %-14s %s: %s' % (r['item_id'], r['system'], r['account'], '; '.join(why)))
rate, ul = pct(Decimal(dev) / n), upper_limit(dev, n)
print('items tested: %d | deviations: %d' % (n, dev))
CL = (CONF * 100).normalize()
print('sample deviation rate: %s%% | %s%% upper limit: %s%% | tolerable rate: %s%%' % (rate, CL, ul, TOLERABLE))
est = (Decimal(dev) / n * len(pop)).quantize(Decimal('1'), ROUND_HALF_UP)
print('point estimate for the population: about %s of %d items (an estimate, not a count)' % (est, len(pop)))
ok = ul <= TOLERABLE
print('conclusion:', 'supports operating effectiveness at the stated confidence' if ok else
      'cannot conclude the control operated effectively; report a finding')
need = 1
while (1 - TOLERABLE / 100) ** need > 1 - CONF:
    need += 1
print('sample needed to support <= %s%% with zero deviations at %s%% confidence: %d items' % (TOLERABLE, CL, need))
allwhy = [check(r)[0].split(' (')[0] for r in pop.values() if check(r)]
kinds = ', '.join('%d %s' % (allwhy.count(k), k) for k in sorted(set(allwhy)))
print('LAB ONLY (an auditor never has this): all %d items checked: %d deviations (%s%%): %s'
      % (len(pop), len(allwhy), pct(Decimal(len(allwhy)) / len(pop)), kinds))
json.dump({'seed': int(seed), 'population': len(pop), 'sample': n, 'deviations': dev,
           'reasons': sorted(sum([check(pop[s['item_id']]) for s in sample], [])),
           'sample_rate_pct': str(rate), 'upper_limit_pct': str(ul), 'confidence_pct': str(CL),
           'tolerable_pct': str(TOLERABLE), 'conclusion': 'effective' if ok else 'finding'},
          open('test-summary.json', 'w'), indent=1)
EOF
# Draw the sample with seed 20270215
python3 sample.py 20270215
# Test every sampled line and print the conclusion with its limits
python3 test.py
)
```
```text
seed 20270215: 40 of 480 items | first five: AR-26Q4-0019 AR-26Q4-0066 AR-26Q4-0081 AR-26Q4-0099 AR-26Q4-0111
sample list sha256: dd56353ce3112859...
DEVIATION AR-26Q4-0229 portal         u0058: approved outside the period (2027-01-17)
DEVIATION AR-26Q4-0319 research-share u0080: approved outside the period (2027-01-05)
DEVIATION AR-26Q4-0379 research-share u0095: approved outside the period (2027-01-06)
DEVIATION AR-26Q4-0441 portal         u0111: approved outside the period (2027-01-04)
items tested: 40 | deviations: 4
sample deviation rate: 10.0% | 95% upper limit: 21.4% | tolerable rate: 5.0%
point estimate for the population: about 48 of 480 items (an estimate, not a count)
conclusion: cannot conclude the control operated effectively; report a finding
sample needed to support <= 5.0% with zero deviations at 95% confidence: 59 items
LAB ONLY (an auditor never has this): all 480 items checked: 30 deviations (6.3%): 7 approved outside the period, 9 approver is the requester, 14 no approval recorded
```

Four of 40 lines were approved in January 2027, after the quarter closed. The sample rate is 10.0 percent, and the upper limit is 21.4 percent, far above 5. The point estimate of about 48 deviations is an estimate, not a count. The script also prints a line that no real auditor gets: because the data is FAKE, it can test all 480 lines. The true rate is 6.3 percent, with 30 deviations of three kinds. The sample overstated the rate and saw only one kind. That is sampling risk you can see. Finally, the planning number: to support "5 percent or less" at 95 percent confidence with zero deviations, you need 59 items. Forty items could never have supported it, even with no deviations at all.

Some of the code is new. `random.Random(seed)` makes a random number generator that starts from the seed, a fixed starting number, so the same seed always gives the same draws, and `.sample(ids, 40)` picks 40 different IDs from the sorted list. `dev += bool(why)` adds 1 when the list of reasons is not empty. `test.py` keeps rates as `Decimal` numbers and rounds them with `quantize(Decimal('0.1'), ROUND_HALF_UP)`, which rounds a 5 upward the way you would by hand, so 6.25 becomes 6.3. The last loop raises the sample size until `(1 - 0.05) ** need`, the chance of drawing no deviations at all in that many items if the true rate were exactly 5 percent, falls below 5 percent; that first happens at 59.

The picture follows the worked example from the IAM export to the finding: what stayed outside the population, what the sample found, and why it cannot support a conclusion of effective.

![The audit evidence path of the worked example. The IAM export lists 483 enabled account-system pairs; the Q4 2026 review covers 480. Three pairs are outside it: bg-admin under exception EXC-2026-031, svc-labelprint with no documented exclusion, and svc-backup2, the intruder's account, which goes to the incident lead the same day. From the 480 review lines a random sample of 40 is drawn with seed 20270215 and tested against the written rule. Four deviate, all approved outside the period, in January 2027. Sample rate 10.0 percent, 95 percent upper limit 21.4 percent, tolerable rate 5.0 percent; the limit is above the tolerable rate, so the conclusion is that the auditor cannot conclude the control operated effectively, and the result becomes finding AF-2027-03 with criteria, condition, cause and effect](assets/27-06-evidence.svg)

### Findings and management responses

An **audit finding** is a documented result of an audit that compares what was found with what was required, in four parts: criteria (the rule), condition (what the evidence shows), cause (why the gap exists) and effect (what can happen because of it), usually with a recommendation. The four parts are the U.S. Government Accountability Office's terms from its auditing standards. It is the audit cousin of the penetration test Finding from [Proving impact and reporting](../22_Authorized_security_testing/22-05_pentest-reporting.md) (Lesson 22.5).

A **management response** is the accountable manager's written reply to a finding: whether they agree, what they will do, who owns it and by when. FEMA's concurrence with all 10 recommendations was its management response. A response is a promise, not a fix. Closing the finding later takes closure evidence: a retest by the original method.

### Worked example: write the finding and the evidence record

`finding.py` builds the finding from the test results and from a small extract of NIST SP 800-53 Release 5.2.0, made from the course's pinned copy and embedded in the block. `evrecord.py` writes evidence record EV-276-01 in the Module 27 format. The file holds the real collection time; the printed view replaces it with `<set at run time>` and shortens the hashes.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the audit lab folder ~/m27lab/audit
cd ~/m27lab/audit
# Write the small extract of NIST SP 800-53 Release 5.2.0 the finding cites
cat > nist-extract.json <<'JSON'
{
 "note": "Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "5.2.0",
 "items": [
  {
   "id": "ac-2",
   "label": "AC-2",
   "family": "ac",
   "title": "Account Management",
   "enhancement_of": null,
   "statement": [
    "a. Define and document the types of accounts allowed and specifically prohibited for use within the system;",
    "b. Assign account managers;",
    "c. Require [Assignment: organization-defined prerequisites and criteria] for group and role membership;",
    "d. Specify:",
    "  1. Authorized users of the system;",
    "  2. Group and role membership; and",
    "  3. Access authorizations (i.e., privileges) and [Assignment: organization-defined attributes (as required)] for each account;",
    "e. Require approvals by [Assignment: organization-defined personnel or roles] for requests to create accounts;",
    "f. Create, enable, modify, disable, and remove accounts in accordance with [Assignment: organization-defined policy, procedures, prerequisites, and criteria];",
    "g. Monitor the use of accounts;",
    "h. Notify account managers and [Assignment: organization-defined personnel or roles] within:",
    "  1. [Assignment: organization-defined time period] when accounts are no longer required;",
    "  2. [Assignment: organization-defined time period] when users are terminated or transferred; and",
    "  3. [Assignment: organization-defined time period] when system usage or need-to-know changes for an individual;",
    "i. Authorize access to the system based on:",
    "  1. A valid access authorization;",
    "  2. Intended system usage; and",
    "  3. [Assignment: organization-defined attributes (as required)];",
    "j. Review accounts for compliance with account management requirements [Assignment: organization-defined frequency];",
    "k. Establish and implement a process for changing shared or group account authenticators (if deployed) when individuals are removed from the group; and",
    "l. Align account management processes with personnel termination and transfer processes."
   ],
   "assessment_methods": [
    "EXAMINE",
    "INTERVIEW",
    "TEST"
   ]
  },
  {
   "id": "ac-5",
   "label": "AC-5",
   "family": "ac",
   "title": "Separation of Duties",
   "enhancement_of": null,
   "statement": [
    "a. Identify and document [Assignment: organization-defined duties of individuals] ; and",
    "b. Define system access authorizations to support separation of duties."
   ],
   "assessment_methods": [
    "EXAMINE",
    "INTERVIEW",
    "TEST"
   ]
  }
 ]
}
JSON
# Write finding.py: writes audit finding AF-2027-03 from the real test results
cat > finding.py <<'EOF'
"""Write audit finding AF-2027-03 (FAKE) from the real test results: criteria, condition, cause, effect,
incident, recommendation, management response and limits."""
import json, textwrap
s = json.load(open('test-summary.json'))
c = json.load(open('completeness.json'))
nist = {i['label']: i for i in json.load(open('nist-extract.json'))['items']}
ac2j = next(line for line in nist['AC-2']['statement'] if line.startswith('j.'))
kinds = {}
for r in s['reasons']:
    k = r.split(' (')[0]
    kinds[k] = kinds.get(k, 0) + 1
parts = [
 ('Criteria', 'FAKE Northstar standard ACS-3 (draft, not in force in Q4 2026; gap test): every enabled account on portal, lims, research-share and vpn is '
  'reviewed each quarter; the system owner approves each line; nobody approves their own request; the approval is '
  'recorded inside the quarter. NIST SP 800-53 AC-2 %s %s (%s); separation of duties: AC-5, %s.'
  % (ac2j.split(' ', 1)[0], ac2j.split(' ', 1)[1], nist['AC-2']['title'], nist['AC-5']['title'])),
 ('Condition', '%d of %d enabled account-system pairs were not in the review and had no documented exclusion (%s). '
  'In a random sample of %d of %d review lines (seed %d), %d deviated: %s. Sample rate %s%%, %s%% upper limit %s%%, '
  'tolerable rate %s%%.' % (len(c['unexplained']), c['iam_pairs'], ', '.join(c['unexplained']), s['sample'],
  s['population'], s['seed'], s['deviations'], ', '.join('%d %s' % (v, k) for k, v in sorted(kinds.items())),
  s['sample_rate_pct'], s['confidence_pct'], s['upper_limit_pct'], s['tolerable_pct'])),
 ('Cause', 'Interview with jdoe on 2027-02-17 (FAKE): lines still open on December 31 were approved in January '
  'and the tool does not flag them as late; accounts that are not in the HR feed never enter the review, whoever '
  'made them. jdoe also said the tool accepts an approval from the line\'s own requester. The sample '
  'showed no such case, so that is a design gap to test, not a deviation found.'),
 ('Effect', 'Between the end of the quarter and a late approval, access stayed in place with no approval. '
  'svc-labelprint, a service account of Northstar\'s own, was never reviewed. svc-backup2 is worse than a gap: the '
  'intruder of November 2026 made an account of that name, and this one was still enabled on December 31.'),
 ('Incident', 'svc-backup2 was reported to pwalsh, incident lead of NS-2026-014, on 2027-02-15 and is not left to '
  'this finding. Records saved, account disabled and sessions ended the same day. Its use since 2026-11-03 and how it '
  'survived eradication are being traced.'),
 ('Recommendation', 'Compare every enabled IAM account with the review population, service accounts included, and '
  'each unexplained name with the incident record; close the review on the quarter\'s last day and report late lines '
  'as deviations; test in the tool\'s test instance whether a requester can approve their own line.'),
 ('Management response', 'FAKE, pwalsh (accountable manager), 2027-02-19: Agree. Northstar\'s own service accounts '
  'imported, starting with svc-labelprint, and a hard close on the last day before the Q1 2027 review; action owner '
  'jdoe; target 2027-04-30. jlee retests the Q1 2027 review. svc-backup2 has no target date here: it was closed off '
  'on 2027-02-15 and stays with the incident.'),
 ('Limits', 'ACS-3 was not in force in Q4 2026, so this is a gap test, not a breach. This is an internal review, not '
  'an independent audit: jlee works in the security program under test. A reviewer named by the audit committee signs.'),
]
print('AUDIT FINDING AF-2027-03 (FAKE): quarterly access review, Q4 2026')
for head, text in parts:
    print(textwrap.fill('%s: %s' % (head, text), 100, subsequent_indent='  '))
print('Assessment methods (SP 800-53A) for AC-2 in the extract:', ', '.join(nist['AC-2']['assessment_methods']))
EOF
# Write evrecord.py: writes evidence record EV-276-01 and prints a stable view of it
cat > evrecord.py <<'EOF'
"""Write evidence record EV-276-01 in the Module 27 format. The file holds the real collection time; the printed
view replaces it with <set at run time> so the lesson output stays stable."""
import hashlib, json, os, platform
from datetime import datetime, timezone
s = json.load(open('test-summary.json'))
c = json.load(open('completeness.json'))
files = ['FAKE-q4-2026-access-review.csv', 'FAKE-iam-accounts-2026-12-31.csv', 'sample.csv', 'results.csv']
rec = {
 'evidence_id': 'EV-276-01',
 'control': 'AC-2 Account Management: quarterly access review (FAKE standard ACS-3, draft)',
 'objective': 'Each enabled account was reviewed in Q4 2026, approved by the system owner, not by its requester, inside the quarter '
              '(ACS-3 was not in force in Q4 2026; gap test)',
 'scope': {'system': 'portal, lims, research-share, vpn', 'population': '%d review lines; %d IAM pairs' % (c['population'], c['iam_pairs']),
           'period': '2026-10-01 to 2026-12-31'},
 'collected_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
 'collected_by': 'jlee',
 'tool': {'name': 'completeness.py, sample.py, test.py (Lesson 27.6 lab scripts)', 'version': '1.0',
          'content': 'Python ' + platform.python_version()},
 'command': 'python3 completeness.py && python3 sample.py %d && python3 test.py' % s['seed'],
 'outputs': [{'file': f, 'sha256': hashlib.sha256(open(f, 'rb').read()).hexdigest()} for f in files],
 'result': {'iam_pairs': c['iam_pairs'], 'not_in_population_unexplained': len(c['unexplained']), 'sample': s['sample'],
            'deviations': s['deviations'], 'sample_rate_pct': s['sample_rate_pct'], 'upper_limit_pct': s['upper_limit_pct'],
            'tolerable_pct': s['tolerable_pct'], 'conclusion': s['conclusion'],
            'handed_to_incident_lead': 'svc-backup2 on portal, 2027-02-15, NS-2026-014'},
 'exceptions': [{'id': 'EXC-2026-031', 'item': 'bg-admin on portal left out of the quarterly review',
                 'justification': 'break-glass account with a sealed credential',
                 'compensating_control': 'monthly review by pwalsh and an alert on every bg-admin logon',
                 'expires': '2027-06-30'}],
 'limits': ['sample of %d from %d: the rate is an estimate with the stated upper limit' % (s['sample'], s['population']),
            'completeness checked against the IAM export of 2026-12-31 only; local accounts are not in it',
            'approvals read from the review tool export, not confirmed with approvers',
            'internal review, not an independent audit: jlee works in the security program under test',
            'FAKE data; teaching scripts'],
 'reviewer': {'name': 'committee reviewer (FAKE, outside the security program)', 'decision': 'accepted; finding AF-2027-03 raised', 'signed_utc': '2027-02-19T15:00:00Z'},
}
os.makedirs('evidence', exist_ok=True)
json.dump(rec, open('evidence/EV-276-01.json', 'w'), indent=1)
view = dict(rec, collected_utc='<set at run time>',
            outputs=[{'file': o['file'], 'sha256': o['sha256'][:16] + '...'} for o in rec['outputs']])
print(json.dumps(view, indent=1))
EOF
# Write and print the finding: criteria, condition, cause, effect, incident, recommendation, management response, limits
python3 finding.py
# Write the evidence record and print it (collection time shown as <set at run time>)
python3 evrecord.py
)
```
```text
AUDIT FINDING AF-2027-03 (FAKE): quarterly access review, Q4 2026
Criteria: FAKE Northstar standard ACS-3 (draft, not in force in Q4 2026; gap test): every enabled
  account on portal, lims, research-share and vpn is reviewed each quarter; the system owner
  approves each line; nobody approves their own request; the approval is recorded inside the
  quarter. NIST SP 800-53 AC-2 j. Review accounts for compliance with account management
  requirements [Assignment: organization-defined frequency]; (Account Management); separation of
  duties: AC-5, Separation of Duties.
Condition: 2 of 483 enabled account-system pairs were not in the review and had no documented
  exclusion (svc-labelprint on lims, svc-backup2 on portal). In a random sample of 40 of 480 review
  lines (seed 20270215), 4 deviated: 4 approved outside the period. Sample rate 10.0%, 95% upper
  limit 21.4%, tolerable rate 5.0%.
Cause: Interview with jdoe on 2027-02-17 (FAKE): lines still open on December 31 were approved in
  January and the tool does not flag them as late; accounts that are not in the HR feed never enter
  the review, whoever made them. jdoe also said the tool accepts an approval from the line's own
  requester. The sample showed no such case, so that is a design gap to test, not a deviation found.
Effect: Between the end of the quarter and a late approval, access stayed in place with no approval.
  svc-labelprint, a service account of Northstar's own, was never reviewed. svc-backup2 is worse
  than a gap: the intruder of November 2026 made an account of that name, and this one was still
  enabled on December 31.
Incident: svc-backup2 was reported to pwalsh, incident lead of NS-2026-014, on 2027-02-15 and is not
  left to this finding. Records saved, account disabled and sessions ended the same day. Its use
  since 2026-11-03 and how it survived eradication are being traced.
Recommendation: Compare every enabled IAM account with the review population, service accounts
  included, and each unexplained name with the incident record; close the review on the quarter's
  last day and report late lines as deviations; test in the tool's test instance whether a requester
  can approve their own line.
Management response: FAKE, pwalsh (accountable manager), 2027-02-19: Agree. Northstar's own service
  accounts imported, starting with svc-labelprint, and a hard close on the last day before the Q1
  2027 review; action owner jdoe; target 2027-04-30. jlee retests the Q1 2027 review. svc-backup2
  has no target date here: it was closed off on 2027-02-15 and stays with the incident.
Limits: ACS-3 was not in force in Q4 2026, so this is a gap test, not a breach. This is an internal
  review, not an independent audit: jlee works in the security program under test. A reviewer named
  by the audit committee signs.
Assessment methods (SP 800-53A) for AC-2 in the extract: EXAMINE, INTERVIEW, TEST
{
 "evidence_id": "EV-276-01",
 "control": "AC-2 Account Management: quarterly access review (FAKE standard ACS-3, draft)",
 "objective": "Each enabled account was reviewed in Q4 2026, approved by the system owner, not by its requester, inside the quarter (ACS-3 was not in force in Q4 2026; gap test)",
 "scope": {
  "system": "portal, lims, research-share, vpn",
  "population": "480 review lines; 483 IAM pairs",
  "period": "2026-10-01 to 2026-12-31"
 },
 "collected_utc": "<set at run time>",
 "collected_by": "jlee",
 "tool": {
  "name": "completeness.py, sample.py, test.py (Lesson 27.6 lab scripts)",
  "version": "1.0",
  "content": "Python 3.12.3"
 },
 "command": "python3 completeness.py && python3 sample.py 20270215 && python3 test.py",
 "outputs": [
  {
   "file": "FAKE-q4-2026-access-review.csv",
   "sha256": "d26fe1964d81cf3a..."
  },
  {
   "file": "FAKE-iam-accounts-2026-12-31.csv",
   "sha256": "bde0e176067ea4af..."
  },
  {
   "file": "sample.csv",
   "sha256": "f261b407a8ab049d..."
  },
  {
   "file": "results.csv",
   "sha256": "39964a37111800f4..."
  }
 ],
 "result": {
  "iam_pairs": 483,
  "not_in_population_unexplained": 2,
  "sample": 40,
  "deviations": 4,
  "sample_rate_pct": "10.0",
  "upper_limit_pct": "21.4",
  "tolerable_pct": "5.0",
  "conclusion": "finding",
  "handed_to_incident_lead": "svc-backup2 on portal, 2027-02-15, NS-2026-014"
 },
 "exceptions": [
  {
   "id": "EXC-2026-031",
   "item": "bg-admin on portal left out of the quarterly review",
   "justification": "break-glass account with a sealed credential",
   "compensating_control": "monthly review by pwalsh and an alert on every bg-admin logon",
   "expires": "2027-06-30"
  }
 ],
 "limits": [
  "sample of 40 from 480: the rate is an estimate with the stated upper limit",
  "completeness checked against the IAM export of 2026-12-31 only; local accounts are not in it",
  "approvals read from the review tool export, not confirmed with approvers",
  "internal review, not an independent audit: jlee works in the security program under test",
  "FAKE data; teaching scripts"
 ],
 "reviewer": {
  "name": "committee reviewer (FAKE, outside the security program)",
  "decision": "accepted; finding AF-2027-03 raised",
  "signed_utc": "2027-02-19T15:00:00Z"
 }
}
```

The condition carries only what the evidence showed: two accounts missing from the population, and four late approvals. The incident part keeps the two accounts apart: svc-labelprint gets a target date, and svc-backup2 was disabled four days before the response was written, because an intruder's account can't wait for one. Joe's interview raised something the sample did not show: the tool accepts an approval from the line's own requester. The finding records it as a design gap to test, not as a deviation found, because a sample with no self-approvals does not prove there are none. The evidence record names the collector (`jlee`), tool and version, exact command, a sha256 per output, the one documented exception, the limits, and a reviewer who is neither the collector nor part of the program under test; its signed time is FAKE scenario time. Pat, who runs that program, gives the management response instead of signing the review. In `finding.py`, `next(...)` returns the first AC-2 statement line that starts with `j.`, and `textwrap.fill` wraps each part at 100 characters, indenting the lines after the first.

### Worked example: grade evidence records

Control operators submit evidence too. `gradeev.py` checks each record against the Module 27 format as of February 15, 2027: keys in order, complete scope, collector, tool name and version, each output file's current hash against the recorded one, complete and unexpired exceptions, stated limits, and a reviewer who is not the collector.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the audit lab folder ~/m27lab/audit
cd ~/m27lab/audit
# Write makeev.py: writes four FAKE evidence records from control operators, with their output files
cat > makeev.py <<'EOF'
"""Four FAKE evidence records submitted by control operators, in the Module 27 format, with their output files."""
import hashlib, json, os
os.makedirs('evidence/files', exist_ok=True)

def put(name, text):
    with open('evidence/files/' + name, 'w') as f:
        f.write(text)

def record(eid, control, objective, scope, when, by, tool, command, files, result, exceptions, limits, reviewer):
    outs = [{'file': 'evidence/files/' + f, 'sha256': hashlib.sha256(open('evidence/files/' + f, 'rb').read()).hexdigest()} for f in files]
    rec = dict(evidence_id=eid, control=control, objective=objective, scope=scope, collected_utc=when, collected_by=by,
               tool=tool, command=command, outputs=outs, result=result, exceptions=exceptions, limits=limits, reviewer=reviewer)
    json.dump(rec, open('evidence/%s.json' % eid, 'w'), indent=1)

put('mfa-admins.csv', 'account,role,mfa\n' + ''.join('adm%02d,admin,enrolled\n' % i for i in range(1, 13)))
record('EV-276-02', 'IA-2(1) multi-factor authentication for privileged accounts', 'Every portal admin account has MFA enrolled',
       {'system': 'portal', 'population': '12 admin accounts', 'period': 'as of 2027-02-10'}, '2027-02-10T14:05:00Z', '',
       {'name': 'portal admin console export (FAKE)', 'version': '4.2'}, 'Admin > Users > Export, filter role=admin',
       ['mfa-admins.csv'], {'admins': 12, 'mfa_enrolled': 12}, [], ['console export only; no login attempt made'],
       {'name': 'pwalsh', 'decision': 'accepted', 'signed_utc': '2027-02-11T10:00:00Z'})
put('restore-2027-02-08.log', 'restore of research-share snapshot 2027-02-07 to scratch volume: 18,204 files, 0 errors\n')
record('EV-276-03', 'CP-9 System Backup: quarterly restore test', 'A research-share backup restores completely',
       {'system': 'research-share', 'population': 'snapshot of 2027-02-07', 'period': 'Q1 2027'}, '2027-02-08T09:30:00Z', 'jdoe',
       {'name': 'restore-check.sh (FAKE internal script)', 'version': ''}, 'restore-check.sh --snapshot 2027-02-07 --target scratch',
       ['restore-2027-02-08.log'], {'files_restored': 18204, 'errors': 0}, [], ['restored to scratch, not to production'],
       {'name': 'pwalsh', 'decision': 'accepted', 'signed_utc': '2027-02-09T11:00:00Z'})
put('patch-report.csv', 'host,critical_missing\nportal01,2\nlims01,0\nfiles01,1\n')
record('EV-276-04', 'SI-2 Flaw Remediation: critical patch status', 'No server is missing a critical patch past its due date',
       {'system': 'servers', 'population': '3 servers', 'period': 'as of 2027-02-12'}, '2027-02-12T16:20:00Z', 'jdoe',
       {'name': 'patch-report.py (FAKE internal script)', 'version': '2.1'}, 'patch-report.py --severity critical',
       ['patch-report.csv'], {'servers': 3, 'critical_missing': 3}, [], ['agent-based; servers without the agent not listed'],
       {'name': 'pwalsh', 'decision': 'accepted', 'signed_utc': '2027-02-13T09:00:00Z'})
put('patch-report.csv', 'host,critical_missing\nportal01,0\nlims01,0\nfiles01,0\n')   # edited after collection
put('fw-rules.txt', 'rule 12 allow 10.20.40.15 -> 10.20.50.0/24 tcp/443\nrule 44 allow any -> any (LIMS vendor VPN)\n')
record('EV-276-05', 'SC-7 Boundary Protection: firewall rule review', 'Every allow rule has an owner and a reason',
       {'system': 'edge firewall', 'population': '2 allow rules', 'period': 'as of 2027-02-14'}, '2027-02-14T13:00:00Z', 'jdoe',
       {'name': 'firewall config export (FAKE)', 'version': '9.1'}, 'show running-config rules',
       ['fw-rules.txt'], {'rules': 2, 'without_reason': 0},
       [{'id': 'EXC-2026-019', 'item': 'rule 44 any-any for the LIMS vendor VPN', 'justification': 'vendor migration',
         'compensating_control': 'vendor tunnel accepts only 198.51.100.0/24', 'expires': '2027-01-31'}],
       ['config export; traffic not tested'], {'name': 'pwalsh', 'decision': 'accepted', 'signed_utc': '2027-02-15T08:00:00Z'})
EOF
# Write gradeev.py: grades evidence records against the Module 27 evidence-record format
cat > gradeev.py <<'EOF'
"""Grade evidence records against the Module 27 evidence-record format (a teaching subset of checks)."""
import hashlib, json, re, sys
from datetime import date, datetime
from pathlib import Path
KEYS = ['evidence_id', 'control', 'objective', 'scope', 'collected_utc', 'collected_by', 'tool', 'command',
        'outputs', 'result', 'exceptions', 'limits', 'reviewer']
AS_OF = date(2027, 2, 15)

def grade(rec):
    bad = []
    if list(rec) != KEYS:
        bad.append('keys missing or out of order: %s' % [k for k in KEYS if k not in rec])
    if not re.fullmatch(r'EV-27\d-\d\d', rec.get('evidence_id', '')):
        bad.append('evidence_id not in EV-27N-xx form')
    for k in ('control', 'objective', 'command', 'result'):
        if not rec.get(k):
            bad.append(k + ' empty')
    if any(not (rec.get('scope') or {}).get(k) for k in ('system', 'population', 'period')):
        bad.append('scope needs system, population and period')
    try:
        datetime.strptime(rec.get('collected_utc', ''), '%Y-%m-%dT%H:%M:%SZ')
    except ValueError:
        bad.append('collected_utc is not a UTC timestamp')
    if not rec.get('collected_by'):
        bad.append('collected_by missing: who ran it, with what rights?')
    tool = rec.get('tool') or {}
    if not tool.get('name') or not tool.get('version'):
        bad.append('tool version missing: %r' % tool.get('name'))
    if not rec.get('outputs'):
        bad.append('no output files listed')
    for o in rec.get('outputs', []):
        p = Path(o['file'])
        if not p.exists():
            bad.append('output file missing: ' + o['file'])
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual != o['sha256']:
            bad.append('hash mismatch: %s recorded %s... now %s...' % (o['file'], o['sha256'][:12], actual[:12]))
    for e in rec.get('exceptions', []):
        if any(not e.get(k) for k in ('id', 'item', 'justification', 'compensating_control', 'expires')):
            bad.append('exception %s incomplete' % e.get('id'))
        elif date.fromisoformat(e['expires']) < AS_OF:
            bad.append('exception %s expired %s (as of %s)' % (e['id'], e['expires'], AS_OF))
    if not rec.get('limits'):
        bad.append('no limits stated')
    rv = rec.get('reviewer') or {}
    if not rv.get('name') or not rv.get('decision'):
        bad.append('no reviewer decision')
    elif rv['name'] == rec.get('collected_by'):
        bad.append('reviewer is the collector')
    return bad

paths = sorted(Path(sys.argv[1] if len(sys.argv) > 1 else 'evidence').glob('EV-*.json'))
fails = 0
for p in paths:
    bad = grade(json.loads(p.read_text()))
    fails += bool(bad)
    print('%s %s' % (p.stem, 'FAIL' if bad else 'PASS'))
    for b in bad:
        print('   - ' + b)
print('graded %d records: %d pass, %d fail (as of %s)' % (len(paths), len(paths) - fails, fails, AS_OF))
EOF
# Write the four records into the evidence folder
python3 makeev.py
# Grade every record in the evidence folder
python3 gradeev.py evidence
)
```
```text
EV-276-01 PASS
EV-276-02 FAIL
   - collected_by missing: who ran it, with what rights?
EV-276-03 FAIL
   - tool version missing: 'restore-check.sh (FAKE internal script)'
EV-276-04 FAIL
   - hash mismatch: evidence/files/patch-report.csv recorded 97f9377e22e4... now f5aa09f2d071...
EV-276-05 FAIL
   - exception EXC-2026-019 expired 2027-01-31 (as of 2027-02-15)
graded 5 records: 1 pass, 4 fail (as of 2027-02-15)
```

Jordan's EV-276-01 passes. EV-276-02 does not say who exported the multi-factor authentication (MFA) list, so nobody can ask them how or with what rights. EV-276-03 names an internal script with no version, so the restore test cannot be rerun the same way. EV-276-04's patch report was edited after its hash was recorded: the file now says zero missing patches, and its hash no longer matches. EV-276-05 relies on an exception that expired on January 31. Nobody grades their own work: the committee's reviewer runs the check on EV-276-01, and Jordan on the four records from the operators. None of these failures says the control failed. They say the evidence cannot show whether it worked. The grader does not check time order either: a reviewer signature dated before the collection would pass, so a person still reads the dates. It also assumes every file is valid JSON with dates written as YYYY-MM-DD: one malformed record stops the whole run with a traceback instead of failing that record, which a real grading tool would catch and report.

### Check your understanding

1. The completeness check found three enabled IAM pairs outside the review. Why check completeness before sampling, and why do bg-admin, svc-labelprint and svc-backup2 each need a different next step?
2. The sample found four late approvals and no self-approvals, yet Joe said the tool accepts self-approval. What can Jordan conclude about self-approval from this sample, and what would settle it?
3. EV-276-04's file now shows zero missing patches with a different hash, and a colleague says the numbers are right. Explain why the record still fails.

## Metrics and reporting

### The problem

The audit committee does not want 480 review lines. It wants to know, on one page, whether the program is improving and where it is exposed. Pat has ticket data from September 2026 to January 2027. Every number on that page will be read as a claim about security, so each one has to measure what its name says.

### KPIs, KRIs, leading and lagging

A metric, from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6), is a numeric measurement recorded at regular intervals. NIST SP 800-55 Volume 1 (December 2024) names two kinds that management reports use:

A **key performance indicator (KPI)** is a measure of progress toward an intended result, such as the share of critical patches closed by their due date.

A **key risk indicator (KRI)** is a metric used to measure risk, such as the number of critical patches overdue and still open today. A KPI says how well the program is doing its work; a KRI says how exposed the organization is right now.

A **leading indicator** tracks events or behaviors that come before incidents, so it can warn in time to act. Phishing simulation results are leading: more people reporting a lure suggests faster detection of the next real one.

A **lagging indicator** tracks outcomes after the fact. Time to revoke a leaver's access is lagging: it describes what already happened, after the exposure window has passed. A good page has both: lagging indicators show results, leading ones show where results are heading.

Every metric on the page needs a target set in advance, a trend, and a definition someone could recompute. Whether a metric is a KPI or a KRI, and leading or lagging, is a decision written into its definition. `metrics.json` records those decisions; the script only reads them.

### Worked example: the audit committee page

`makemetrics.py` writes five months of FAKE data: HR leavers, revocation tickets, account status, phishing simulation totals and critical patch tickets. `metrics.py` computes six metrics per month and writes `report.txt`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/metrics if it is not there yet and work in it
mkdir -p ~/m27lab/metrics && cd ~/m27lab/metrics
# Write makemetrics.py: writes five months of FAKE operational data (leavers, tickets, accounts, phishing, patches)
cat > makemetrics.py <<'EOF'
"""FAKE operational data for Lesson 27.6, September 2026 to January 2027: HR leavers, access-revocation
tickets, account status, phishing simulation results and critical patch tickets. All made up."""
import csv, random
from datetime import date, timedelta
rng = random.Random(27)
MONTHS = [(2026, 9), (2026, 10), (2026, 11), (2026, 12), (2027, 1)]

def write(name, rows):
    with open(name, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
        w.writeheader(); w.writerows(rows)

leavers, tickets, status, n = [], [], [], 0
# per month: leavers, max days HR takes to tell IT, leaver numbers with no ticket at all
plan = {(2026, 9): (9, 4, []), (2026, 10): (11, 4, [3]), (2026, 11): (10, 2, [6]), (2026, 12): (12, 1, [2, 9]), (2027, 1): (8, 1, [])}
for y, m in MONTHS:
    count, lag, missing = plan[(y, m)]
    for j in range(count):
        n += 1
        last = date(y, m, 1) + timedelta(days=rng.randrange(26))
        acct = 'u%04d' % (200 + n)
        leavers.append({'leaver_id': 'FAKE-L-%03d' % n, 'account': acct, 'last_day': last.isoformat()})
        if j in missing:
            status.append({'account': acct, 'status': 'enabled'})
            continue
        opened = last + timedelta(days=rng.randrange(lag + 1))
        revoked = opened + timedelta(days=rng.choice([0, 0, 0, 1]))
        tickets.append({'ticket': 'REQ-%05d' % (7000 + n), 'leaver_id': 'FAKE-L-%03d' % n, 'account': acct,
                        'last_day': last.isoformat(), 'opened': opened.isoformat(), 'revoked': revoked.isoformat()})
        status.append({'account': acct, 'status': 'disabled'})
write('FAKE-hr-leavers.csv', leavers)
write('FAKE-revoke-tickets.csv', tickets)
write('FAKE-iam-status-2027-02-15.csv', status)
write('FAKE-phishing.csv', [{'month': '%d-%02d' % k, 'sent': s, 'reported': r, 'clicked': c} for k, (s, r, c) in
      zip(MONTHS, [(140, 18, 15), (140, 21, 13), (142, 39, 9), (141, 44, 8), (143, 52, 6)])])
patches, n = [], 0
for (y, m), ontime in zip(MONTHS, [0.75, 0.8, 0.6, 0.85, 0.92]):
    for _ in range(14):
        n += 1
        due = date(y, m, 1) + timedelta(days=rng.randrange(28))
        closed = due - timedelta(days=rng.randrange(10)) if rng.random() < ontime else due + timedelta(days=rng.randrange(3, 40))
        patches.append({'ticket': 'CHG-%05d' % (3000 + n), 'severity': 'critical', 'due': due.isoformat(),
                        'closed': closed.isoformat() if closed <= date(2027, 2, 15) else ''})
write('FAKE-patch-tickets.csv', patches)
EOF
# Write the metric definitions with their FAKE targets
cat > metrics.json <<'EOF'
{"note": "FAKE metric definitions for Northstar's audit committee report. Kind and timing are decisions written down here, not computed.",
 "metrics": [
  {"id": "revoke_median_days", "name": "Median days to revoke a leaver's access", "kind": "KPI", "timing": "lagging", "target": "1", "better": "lower"},
  {"id": "revoke_1d_pct", "name": "Leaver access revoked within 1 day (%)", "kind": "KPI", "timing": "lagging", "target": "95", "better": "higher"},
  {"id": "phish_report_pct", "name": "Phishing simulation report rate (%)", "kind": "KPI", "timing": "leading", "target": "40", "better": "higher"},
  {"id": "phish_click_pct", "name": "Phishing simulation click rate (%)", "kind": "KRI", "timing": "leading", "target": "5", "better": "lower"},
  {"id": "patch_sla_pct", "name": "Critical patches closed by due date (%)", "kind": "KPI", "timing": "lagging", "target": "90", "better": "higher"},
  {"id": "patch_overdue_open", "name": "Critical patches overdue and open at month end", "kind": "KRI", "timing": "leading", "target": "2", "better": "lower"}
 ]}
EOF
# Write metrics.py: computes the monthly metrics and writes a one-page report with targets and trend
cat > metrics.py <<'EOF'
"""Compute the FAKE monthly metrics and write a one-page report with targets and trend."""
import calendar, csv, json, statistics
from datetime import date
from decimal import Decimal, ROUND_HALF_UP
MONTHS = ['2026-09', '2026-10', '2026-11', '2026-12', '2027-01']
D = lambda s: date.fromisoformat(s)
q = lambda x: Decimal(x).quantize(Decimal('0.1'), ROUND_HALF_UP)
tickets = list(csv.DictReader(open('FAKE-revoke-tickets.csv')))
phish = {r['month']: r for r in csv.DictReader(open('FAKE-phishing.csv'))}
patches = list(csv.DictReader(open('FAKE-patch-tickets.csv')))
val = {}
for mo in MONTHS:
    y, m = int(mo[:4]), int(mo[5:])
    end = date(y, m, calendar.monthrange(y, m)[1])
    days = [(D(t['revoked']) - D(t['last_day'])).days for t in tickets if t['last_day'].startswith(mo)]
    val[('revoke_median_days', mo)] = q(Decimal(str(statistics.median(days))))
    val[('revoke_1d_pct', mo)] = q(Decimal(sum(d <= 1 for d in days)) * 100 / len(days))
    p = phish[mo]
    val[('phish_report_pct', mo)] = q(Decimal(p['reported']) * 100 / Decimal(p['sent']))
    val[('phish_click_pct', mo)] = q(Decimal(p['clicked']) * 100 / Decimal(p['sent']))
    due = [t for t in patches if t['due'].startswith(mo)]
    val[('patch_sla_pct', mo)] = q(Decimal(sum(bool(t['closed']) and t['closed'] <= t['due'] for t in due)) * 100 / len(due))
    val[('patch_overdue_open', mo)] = Decimal(sum(D(t['due']) < end and (not t['closed'] or D(t['closed']) > end) for t in patches))
defs = json.load(open('metrics.json'))['metrics']
lines = ['NORTHSTAR SECURITY METRICS (FAKE) for the audit committee, data to 2027-01-31, prepared 2027-02-15',
         '%-48s %-4s %-8s %s  %-6s %-6s %s' % ('metric', 'kind', 'timing', ' '.join('%6s' % m[2:] for m in MONTHS), 'target', 'trend', 'status')]
for d in defs:
    v = [val[(d['id'], mo)] for mo in MONTHS]
    t, hib = Decimal(d['target']), d['better'] == 'higher'
    trend = 'flat' if v[-1] == v[-2] else ('better' if (v[-1] > v[-2]) == hib else 'worse')
    met = v[-1] >= t if hib else v[-1] <= t
    lines.append('%-48s %-4s %-8s %s  %-6s %-6s %s' % (d['name'], d['kind'], d['timing'], ' '.join('%6s' % x for x in v),
                 ('>=' if hib else '<=') + d['target'], trend, 'meets' if met else 'MISSES'))
lines.append('trend compares January with December; status is January against target')
open('report.txt', 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
EOF
# Write the five months of FAKE data files
python3 makemetrics.py
# Count the lines in each data file; sed removes the spaces wc puts in front
wc -l FAKE-*.csv | sed 's/^ *//'
# Compute the six metrics per month, print them and write report.txt
python3 metrics.py
)
```
```text
51 FAKE-hr-leavers.csv
51 FAKE-iam-status-2027-02-15.csv
71 FAKE-patch-tickets.csv
6 FAKE-phishing.csv
47 FAKE-revoke-tickets.csv
226 total
NORTHSTAR SECURITY METRICS (FAKE) for the audit committee, data to 2027-01-31, prepared 2027-02-15
metric                                           kind timing    26-09  26-10  26-11  26-12  27-01  target trend  status
Median days to revoke a leaver's access          KPI  lagging     1.0    2.0    1.0    0.5    1.0  <=1    worse  meets
Leaver access revoked within 1 day (%)           KPI  lagging    55.6   50.0   88.9   80.0   87.5  >=95   better MISSES
Phishing simulation report rate (%)              KPI  leading    12.9   15.0   27.5   31.2   36.4  >=40   better MISSES
Phishing simulation click rate (%)               KRI  leading    10.7    9.3    6.3    5.7    4.2  <=5    better meets
Critical patches closed by due date (%)          KPI  lagging    78.6   92.9   64.3  100.0   92.9  >=90   worse  meets
Critical patches overdue and open at month end   KRI  leading       1      1      2      0      1  <=2    worse  meets
trend compares January with December; status is January against target
```

Phishing report rate climbed from 12.9 to 36.4 percent after the November incident and still misses its 40 percent target; click rate fell to 4.2 percent and meets its KRI threshold. Leaver access revoked within a day improved to 87.5 percent but misses 95. Patch service level agreement (SLA) attainment, the share of critical patches closed by their due date, met its target in January while getting worse than December. A trend and a target answer different questions, so the page shows both. The median days to revoke meets its target of one day, yet only 87.5 percent of revocations were within a day: a median hides the slow tail, and the slow tail is the risk.

In `metrics.py`, `D` and `q` are lambdas, one-line functions without a name: `D` turns a date string into a date, and `q` rounds to one decimal place. `calendar.monthrange(y, m)` returns the month's first weekday and its number of days, so its second item is the last day of the month. `statistics.median` returns the middle value, or the average of the two middle values when the count is even, which is how December's median is 0.5 days. `sum(...)` over a list of True and False values counts the Trues.

### Metrics that measure the wrong thing

NIST SP 800-55 warns that poorly selected metrics can undermine reporting, and that a measure should directly show how a valid control performs. Its own example: a poorly designed phishing test can show a better success rate while telling you less. Two traps are common. The clock starts at the wrong event, so the metric measures the help desk's speed instead of the exposure. The denominator, the number you divide by (the "out of how many"), comes from the tickets that exist instead of the population that should exist, so the cases nobody ticketed vanish. The FEMA auditors avoided both: they started from everyone who separated and measured from each person's last workday.

### Worked example: one metric, three answers

`coverage.py` measures leaver revocation three ways over the same five months: the help desk dashboard (ticket opened to ticket closed), tickets measured from the leaver's last day, and every HR leaver, ticketed or not.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the metrics lab folder ~/m27lab/metrics
cd ~/m27lab/metrics
# Write coverage.py: measures leaver revocation three ways over the same data
cat > coverage.py <<'EOF'
"""One revocation metric measured three ways: the help desk dashboard (ticket opened to closed), tickets from the
leaver's last day, and every HR leaver, with or without a ticket. Same data, different questions."""
import csv, sys
from datetime import date
hr_file, tk_file, iam_file = sys.argv[1:4]
D = lambda s: date.fromisoformat(s)
hr = list(csv.DictReader(open(hr_file)))
tk = {t['leaver_id']: t for t in csv.DictReader(open(tk_file))}
iam = {r['account']: r['status'] for r in csv.DictReader(open(iam_file))}

def show(label, ok, total):
    print('%-58s %3d of %3d  %5.1f%%' % (label, ok, total, 100.0 * ok / total))

show('dashboard: tickets closed within 1 day of opening', sum((D(t['revoked']) - D(t['opened'])).days <= 1 for t in tk.values()), len(tk))
show('tickets: revoked within 1 day of the last day', sum((D(t['revoked']) - D(t['last_day'])).days <= 1 for t in tk.values()), len(tk))
show('all HR leavers: revoked within 1 day of the last day', sum(l['leaver_id'] in tk and (D(tk[l['leaver_id']]['revoked']) - D(l['last_day'])).days <= 1 for l in hr), len(hr))
for l in hr:
    if l['leaver_id'] not in tk:
        print('NO TICKET %s %s last day %s, account status now: %s' % (l['leaver_id'], l['account'], l['last_day'], iam.get(l['account'], 'not in IAM export')))
EOF
# Measure revocation three ways: dashboard, from the last day, and every HR leaver
python3 coverage.py FAKE-hr-leavers.csv FAKE-revoke-tickets.csv FAKE-iam-status-2027-02-15.csv
)
```
```text
dashboard: tickets closed within 1 day of opening           46 of  46  100.0%
tickets: revoked within 1 day of the last day               33 of  46   71.7%
all HR leavers: revoked within 1 day of the last day        33 of  50   66.0%
NO TICKET FAKE-L-013 u0213 last day 2026-10-24, account status now: enabled
NO TICKET FAKE-L-027 u0227 last day 2026-11-11, account status now: enabled
NO TICKET FAKE-L-033 u0233 last day 2026-12-10, account status now: enabled
NO TICKET FAKE-L-040 u0240 last day 2026-12-06, account status now: enabled
```

The dashboard says 100.0 percent, and it is not lying: every ticket was closed within a day of being opened. Measured from the last day, tickets drop to 71.7 percent, because HR told IT late. Measured against all 50 leavers, the rate is 66.0 percent, and four leavers never got a ticket. All four accounts were still enabled on February 15. The dashboard measured the help desk. The audit committee's question is about the leavers.

The committee page above has the same flaw. `metrics.py` computes both revocation rows from tickets only, so its December 80.0 percent is 8 of 10 ticketed leavers, not of the 12 HR listed. Every January leaver had a ticket, so January's 87.5 percent is the same either way. Before the page goes to the committee, the revocation rows need HR leavers as the denominator, with a leaver who has no ticket counted as not revoked.

### Check your understanding

4. The metric definitions mark phishing report rate as leading and patch SLA attainment as lagging. Explain the difference using these two metrics.
5. In January, median days to revoke meets its target while revocation within one day misses its target. How can both be true, and which should Pat lead with?
6. A manager trusts the perfect dashboard figure over the much lower HR-based one. Explain the two ways the dashboard counts differently.

## Common mistakes

**Sampling before checking the population.** A perfect sample of an incomplete population tells you nothing about the missing items. Reconcile against an independent source first, and compare each unexplained name with the incident record.

**Choosing the sample by hand.** Hand-picked items are rarely representative. Draw randomly from a sorted list with a recorded seed so anyone can redraw it.

**Reporting a sample rate as a count or a certainty.** Four deviations in 40 is an estimate with an upper limit, not "48 bad lines" and not proof there are no other kinds.

**Accepting evidence nobody can rerun.** No collector, no tool version, or a hash that no longer matches means the evidence cannot be relied on, whatever it says.

**Measuring what the ticket system counts.** Start the clock at the risk event and take the denominator from the population that should exist, not from the tickets that do.

## Try it

This exercise takes about 50 minutes. Do it after all the worked examples. Parts 1 and 2 run in `~/m27lab/audit`, Part 3 in `~/m27lab/metrics`; Parts 4 and 5 are short written answers with no command. Each part uses files the worked examples made. If a command reports `No such file or directory`, rerun the worked examples' blocks in order, starting with "Worked example: is the population complete?" for `audit` or "Worked example: the audit committee page" for `metrics`; every block rewrites its files with the same content, so rerunning is safe. Nothing here needs sudo, an install or the network, and every script sets its own time zone. Answers are under Check your answers.

**Part 1: Redraw the sample with other seeds**

Purpose: see sampling risk at work. Different random samples of the same population give different rates and limits; check whether any of them supports "effective."

Do: run the same test with three other seeds, 7, 31 and 2027. The last line quietly restores the lesson's sample, seed 20270215, so the hashes in EV-276-01 still match afterward.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the audit lab folder ~/m27lab/audit
cd ~/m27lab/audit
# For each of seeds 7, 31 and 2027: draw a sample, print its first line, test it and keep only the items, deviation and conclusion lines
for seed in 7 31 2027; do python3 sample.py $seed | head -1; python3 test.py | grep -E '^(items|sample dev|conclusion)'; done
# Quietly restore the lesson's sample (seed 20270215), so the hashes in EV-276-01 still match
python3 sample.py 20270215 > /dev/null && python3 test.py > /dev/null
)
```
```text
seed 7: 40 of 480 items | first five: AR-26Q4-0020 AR-26Q4-0024 AR-26Q4-0025 AR-26Q4-0026 AR-26Q4-0030
items tested: 40 | deviations: 1
sample deviation rate: 2.5% | 95% upper limit: 11.3% | tolerable rate: 5.0%
conclusion: cannot conclude the control operated effectively; report a finding
seed 31: 40 of 480 items | first five: AR-26Q4-0007 AR-26Q4-0011 AR-26Q4-0017 AR-26Q4-0023 AR-26Q4-0032
items tested: 40 | deviations: 1
sample deviation rate: 2.5% | 95% upper limit: 11.3% | tolerable rate: 5.0%
conclusion: cannot conclude the control operated effectively; report a finding
seed 2027: 40 of 480 items | first five: AR-26Q4-0007 AR-26Q4-0035 AR-26Q4-0040 AR-26Q4-0041 AR-26Q4-0056
items tested: 40 | deviations: 3
sample deviation rate: 7.5% | 95% upper limit: 18.3% | tolerable rate: 5.0%
conclusion: cannot conclude the control operated effectively; report a finding
```

Expected: the output above: 1, 1 and 3 deviations, upper limits of 11.3, 11.3 and 18.3 percent, and `cannot conclude the control operated effectively` all three times. Then answer: what changes between seeds, and does any of them let Jordan conclude the control worked?

If it differs: if the first five IDs for a seed are different, `makedata.py` or `sample.py` is not the lesson's copy; rerun the worked examples' blocks in order. If you stopped the block before its last line, `sample.csv` and `results.csv` still hold another seed's sample, and EV-276-01 will fail with a hash mismatch the next time you grade all records; rerun the block of "Worked example: sample and test" to restore them.

**Part 2: Repair one evidence record and grade again**

Purpose: tell which evidence failures the person who knows the fact can repair, and which need the evidence collected again.

Do: Joe supplies the missing tool version, 1.4, for EV-276-03. The block writes it into the record with a short Python script, so nobody edits JSON by hand, then grades again and shows EV-276-03 and the records after it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the audit lab folder ~/m27lab/audit
cd ~/m27lab/audit
# Run the Python below: write the tool version 1.4 into EV-276-03's record, so nobody edits the JSON by hand
python3 - <<'EOF'
import json
p = 'evidence/EV-276-03.json'
rec = json.load(open(p))
rec['tool']['version'] = '1.4'
json.dump(rec, open(p, 'w'), indent=1)
EOF
# Grade again; grep -A3 shows the EV-276-03 and EV-276-04 lines and the 3 lines after each
python3 gradeev.py evidence | grep -A3 -E '^EV-276-0[34]'
)
```
```text
EV-276-03 PASS
EV-276-04 FAIL
   - hash mismatch: evidence/files/patch-report.csv recorded 97f9377e22e4... now f5aa09f2d071...
EV-276-05 FAIL
   - exception EXC-2026-019 expired 2027-01-31 (as of 2027-02-15)
```

Expected: the output above: `EV-276-03 PASS`, while EV-276-04 still fails on its hash and EV-276-05 on the expired EXC-2026-019. Then answer: why can one failure be fixed by filling in a field while the other two cannot?

If it differs: if EV-276-03 still shows `tool version missing`, the Python part did not run; check that you are in `~/m27lab/audit`. Running the block twice is harmless: it sets the same value. To undo the change and get the original four records back, rerun the block of "Worked example: grade evidence records", which rewrites them.

**Part 3: Measure February three ways**

Purpose: apply the three measures to new data and see which ones notice a missing ticket and a late one.

Do: HR and the help desk send the first two weeks of February 2027 as new FAKE files. The block writes them with heredocs and runs `coverage.py` on them.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the metrics lab folder ~/m27lab/metrics
cd ~/m27lab/metrics
# Write HR's FAKE leavers for the first two weeks of February 2027
cat > FAKE-hr-leavers-2027-02.csv <<'EOF'
leaver_id,account,last_day
FAKE-L-051,u0251,2027-02-01
FAKE-L-052,u0252,2027-02-03
FAKE-L-053,u0253,2027-02-05
FAKE-L-054,u0254,2027-02-09
FAKE-L-055,u0255,2027-02-11
EOF
# Write the help desk's FAKE revocation tickets for the same two weeks
cat > FAKE-revoke-tickets-2027-02.csv <<'EOF'
ticket,leaver_id,account,last_day,opened,revoked
REQ-07051,FAKE-L-051,u0251,2027-02-01,2027-02-01,2027-02-01
REQ-07052,FAKE-L-052,u0252,2027-02-03,2027-02-08,2027-02-08
REQ-07054,FAKE-L-054,u0254,2027-02-09,2027-02-09,2027-02-10
REQ-07055,FAKE-L-055,u0255,2027-02-11,2027-02-11,2027-02-11
EOF
# Write the FAKE account status export of 2027-02-15 for those leavers
cat > FAKE-iam-status-2027-02-15b.csv <<'EOF'
account,status
u0251,disabled
u0252,disabled
u0253,enabled
u0254,disabled
u0255,disabled
EOF
# Measure revocation three ways on the February data
python3 coverage.py FAKE-hr-leavers-2027-02.csv FAKE-revoke-tickets-2027-02.csv FAKE-iam-status-2027-02-15b.csv
)
```
```text
dashboard: tickets closed within 1 day of opening            4 of   4  100.0%
tickets: revoked within 1 day of the last day                3 of   4   75.0%
all HR leavers: revoked within 1 day of the last day         3 of   5   60.0%
NO TICKET FAKE-L-053 u0253 last day 2027-02-05, account status now: enabled
```
Expected: the output above: 4 of 4 (100.0%) on the dashboard, 3 of 4 (75.0%) from the last day, 3 of 5 (60.0%) for all HR leavers, and one `NO TICKET` line for FAKE-L-053. Then answer: what does each measure say about February, and which late case does only the last-day measure show?

If it differs: the heredocs rewrite the three February files every time, so repeating the block is safe. If Python says `coverage.py` is missing, rerun the block of "Worked example: one metric, three answers" first.

**Part 4: Write the finding for February's leavers**

Purpose: practice the auditor's writing: a finding in four parts and a management response, built only from evidence you have.

Do: no command. Using Part 3's output, write five short lines: criteria, condition, cause, effect, and what the management response must contain. For criteria, use AC-2 item h.2 in `nist-extract.json` (notify account managers within an organization-defined time when users are terminated or transferred) and the FAKE target in `metrics.json`: leaver access revoked within 1 day of the last day.

Expected: a condition with counts ("3 of 5"), the leaver IDs and dates from the output, and a cause you either have evidence for or mark as not yet established. Compare with answer 4 of the Try it answers.

If it differs: if your condition says "the process is broken" or your cause is a guess, cut it back to what the output shows; the finding in "Worked example: write the finding and the evidence record" is the model.

**Part 5: Choose one revocation number for the committee**

Purpose: practice choosing a metric for the audit committee, with its denominator, its kind and its limit.

Do: no command. Write two or three sentences for Pat's February update: which of Part 3's three measures you report, its value with its denominator, whether it is a KPI or a KRI and leading or lagging (use `metrics.json`), and one thing the number cannot show.

Expected: one measure, quoted as a count and a rate, with its target and one stated limit. Compare with answer 5 of the Try it answers.

If it differs: if you chose the 100.0 percent, reread "Metrics that measure the wrong thing" and check where that measure's clock starts and what it divides by.

## Summary

- Audit evidence must be sufficient and appropriate; reports the organization produces are tested for accuracy and completeness before anyone relies on them.
- Define the population and reconcile it with an independent source before sampling.
- Draw the audit sample randomly from a sorted list with a recorded seed, and set the tolerable rate and confidence before testing.
- Sampling risk means a sample can mislead; report the sample rate with its upper limit, never as a count.
- An audit finding states criteria, condition, cause and effect; a management response commits an owner and a date; closure needs a retest.
- An evidence record that does not say who ran it, with what tool version, or whose hashes no longer match cannot support a conclusion.
- KPIs show progress, KRIs show exposure; leading indicators warn, lagging indicators confirm. Report each against a target and a trend.
- Check every metric's clock and denominator against the risk it claims to measure.

### Key terms

- **Audit evidence:** the information an auditor uses to reach a conclusion about whether something meets stated criteria, including information that contradicts it.
- **Population:** the complete set of items an audit conclusion is about, defined before testing by what the items are, where they come from and what period they cover.
- **Audit sample:** a set of items selected from a population and tested so that the results can be expected to represent the whole population.
- **Sampling risk:** the chance that a conclusion drawn from a sample differs from the conclusion that testing every item in the population would give.
- **Audit finding:** a documented audit result that compares what was found with what was required, stated as criteria, condition, cause and effect.
- **Management response:** the accountable manager's written reply to a finding: agreement or disagreement, the action, the owner and the date.
- **Key performance indicator (KPI):** a measure of progress toward an intended result.
- **Key risk indicator (KRI):** a metric used to measure risk.
- **Leading indicator:** a metric that tracks events or behaviors that come before incidents.
- **Lagging indicator:** a metric that tracks outcomes after the fact.

## Check your answers

1. **The conclusion is only about what is in the population.** Sampling 40 of 480 lines says nothing about accounts that never entered the review, so Jordan reconciles with the IAM export first. bg-admin is out under a documented, unexpired exception with a compensating control (monthly review and a logon alert); svc-labelprint is Northstar's own and has no documented reason, so it is part of the finding and joins the next review. svc-backup2 bears the name of the intruder's account: Jordan calls the incident lead the same day, the records are saved, the account is disabled and its use is traced.
2. **Absence in a sample is not absence in the population.** Forty lines with no self-approval do not show the rate is zero; the lab-only line shows that the population held deviations of kinds the sample missed. Settle it with the test method: try to approve your own line in the tool's test instance, then sample or query the export for lines where approver equals requester.
3. **The hash ties the record to what was collected.** A mismatch means the file changed after collection, so the record no longer shows what the tool produced, whatever the new numbers say. The fix is to collect again and write a new record, not to edit the hash.
4. **Before versus after.** Report rate measures behavior that comes before an incident (how many people flag a lure), so a rise warns in time to act. Patch SLA attainment describes work already finished in the month, after the exposure window has passed.
5. **A median ignores the tail.** In January the median leaver was revoked in 1.0 day, but 12.5 percent of ticketed leavers took longer. Lead with the 87.5 percent and its 95 percent target; the slow cases are where the exposure is.
6. **The clock and the denominator.** The dashboard starts the clock when the ticket is opened, not on the leaver's last day, and it counts only leavers who got a ticket, not everyone HR lists as leaving.

**Try it answers.**

1. The runs printed 1, 1 and 3 deviations: rates of 2.5, 2.5 and 7.5 percent, with upper limits of 11.3, 11.3 and 18.3 percent, and `cannot conclude the control operated effectively` each time. **Different random samples give different rates; none gets the upper limit under 5 percent.** With 40 items, even zero deviations could not, since 59 are needed. The true rate, 6.3 percent, is below every one of those upper limits, and above the tolerable 5.
2. The run printed `EV-276-03 PASS`, while EV-276-04 still shows `hash mismatch` and EV-276-05 still shows the expired `EXC-2026-019`. **A missing field can be completed by the person who knows it; a changed file cannot be repaired by editing the record.** EV-276-04 needs a new collection, and EV-276-05 needs a renewed exception or the rule fixed. Because EV-276-03 changed after Pat accepted it, Pat reviews it again before anyone relies on it.
3. The run printed `4 of 4 100.0%` for the dashboard, `3 of 4 75.0%` from the last day, and `3 of 5 60.0%` for all leavers, plus `NO TICKET FAKE-L-053 u0253 last day 2027-02-05, account status now: enabled`. **The dashboard still says 100 percent while one leaver's account is still enabled.** FAKE-L-052's ticket was opened five days after the last day, which only the last-day measure shows.
4. **A cause you have not evidenced is a question, not part of the finding.** Criteria: AC-2 h.2 and the FAKE target of revocation within 1 day of the last day. Condition: of 5 leavers HR listed with last days from February 1 to 11, 2027, 3 (60.0 percent) were revoked within a day; FAKE-L-053 (u0253, last day February 5) has no ticket, and the account was still enabled in the February 15 status export; FAKE-L-052's ticket was opened five days after the last day. Cause: not established by this data; ask HR and the help desk why FAKE-L-053 never got a ticket and why FAKE-L-052's came late. Effect: a former worker's account stayed usable for at least 10 days after the last day. Management response: the accountable manager says whether they agree, what they will do (for example, disable u0253 and fix the handoff from HR), who owns it and by when; the finding closes only after a retest.
5. **Report the measure whose denominator is the population.** For example: "Of 5 people who left between February 1 and 11, 3 (60.0 percent) lost access within a day of their last day, against a 95 percent target; one account, u0253, was still enabled on February 15." It measures what the page's "Leaver access revoked within 1 day" KPI is meant to measure, which `metrics.json` marks lagging, because it describes revocations already done. Its limit: five people over less than two weeks, so each person moves the rate by 20 points; it is not yet a trend.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 27 review; first checked November 13, 2026). Northstar's standard, review data, tickets, evidence records and metrics are made-up teaching data, and the scripts are teaching models.

- U.S. Department of Homeland Security, Office of Inspector General, [FEMA Should Improve Controls to Restrict Unauthorized Access to Its Systems and Information, OIG-23-16](https://oig.dhs.gov/sites/default/files/assets/2023-02/OIG-23-16-Feb23.pdf) (February 15, 2023): the 4,205 separated individuals, the statistical sample of 352, the 263 (75 percent) with access after their last workday, the 36 with network access for 30 days or longer, the 973 privileged and 2,302 service accounts not reviewed semiannually, the stated cause, the 10 recommendations and FEMA's concurrence.
- PCAOB, [AS 1105: Audit Evidence](https://pcaobus.org/oversight/standards/auditing-standards/details/AS1105): the definition of audit evidence, sufficiency and appropriateness, the reliability rankings, and testing the accuracy and completeness of information the company produces.
- PCAOB, [AS 2315: Audit Sampling](https://pcaobus.org/oversight/standards/auditing-standards/details/AS2315): audit sampling, sampling and nonsampling risk, the two aspects of sampling risk in tests of controls, and selecting a sample expected to be representative. The page notes an amendment to paragraph .11 effective December 15, 2026.
- U.S. Government Accountability Office, [Government Auditing Standards, 2024 revision](https://guides.gaoinnovations.gov/yellowbook/2024/) (GAO-24-106786) and its [Findings section](https://guides.gaoinnovations.gov/yellowbook/2024/evidence.html#findings-2) (February 2024, effective for audits beginning on or after December 15, 2025): finding, criteria, condition, cause and effect.
- The Institute of Internal Auditors, [Condensed Global Internal Audit Standards](https://www.theiia.org/en/content/standards/condensed-global-internal-audit-standards/) (issued January 9, 2024, effective January 9, 2025): the standards for internal audit.
- ISACA, [ISACA Launches Future-Ready IT Audit Framework Update to Strengthen Digital Trust in an AI-Driven Environment](https://www.businesswire.com/news/home/20260226517353/en/) (Business Wire, February 2026): the 5th edition of ITAF, replacing the 2020 edition.
- ISO, [ISO 19011:2018 Guidelines for auditing management systems](https://www.iso.org/standard/70017.html) (marked withdrawn) and its successor, [ISO 19011:2026 Guidelines for auditing management systems](https://www.iso.org/standard/88984.html) (Edition 4, published May 2026).
- AICPA & CIMA, [Audit Sampling: Audit Guide](https://www.aicpa-cima.com/cpe-learning/publication/audit-sampling-audit-guide-OPL): the AICPA's guide to sampling under its auditing standards.
- NIST, [SP 800-53A Rev. 5, Assessing Security and Privacy Controls in Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) (January 2022; Release 5.2.0 August 27, 2025): the examine, interview and test methods and the depth and coverage attributes (section 2.4.2 of the PDF).
- NIST, [SP 800-55 Vol. 1, Measurement Guide for Information Security: Identifying and Selecting Measures](https://csrc.nist.gov/pubs/sp/800/55/v1/final) (December 2024): definitions of KPI, KRI, leading and lagging indicators, and the cautions about poorly selected metrics and phishing tests.
- usnistgov/oscal-content, [OSCAL Content 1.6.0 Release](https://github.com/usnistgov/oscal-content/releases/tag/v1.6.0) (October 22, 2026): the SP 800-53 Release 5.2.0 catalog from which the course's AC-2 and AC-5 extract was made.

---

Previous: [Privacy and regulations](27-05_regulations.md) (Lesson 27.5)

[Module 27 overview](00_Module_overview.md)

Next: [Defense contracts: CUI, CMMC and STIGs](27-07_defense-compliance.md) (Lesson 27.7)
