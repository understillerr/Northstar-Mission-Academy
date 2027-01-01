# Lesson 27.3: Vendors and contracts

Module 27: Governance, risk and compliance · about 75 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On July 2, 2021, ransomware reached organizations that were never attacked directly. According to court documents described by the U.S. Justice Department, the attacker caused malicious REvil code to be deployed through a Kaseya product, so that Kaseya's own production functionality pushed ransomware to endpoints on its customers' networks, and data was encrypted at organizations around the world. Those were charges, which are allegations. Two days later CISA and the FBI published guidance for the managed service providers (MSPs) that used Kaseya VSA, a remote monitoring and management tool, and for the MSPs' customers. The customers were told to keep backups current and isolated from the network, fall back to manual patching, and put MFA and least privilege on admin accounts.

Many of the affected organizations were customers of an MSP, not of Kaseya. Their exposure came through their vendor's vendor. In 2022, CISA, the NSA, the FBI and the cybersecurity agencies of the UK, Australia, Canada and New Zealand advised MSP customers to write security measures, incident notice and the split of responsibilities into the contract itself.

Northstar has outside companies in the same position. After the November 2026 portal incident, the board's audit committee (FAKE) wants to know which vendors could hurt Northstar and what has actually been checked. This lesson is Jordan Lee's (`jlee`) vendor review, as of February 15, 2027.

## Before you start

- Vendor accounts such as kestrel-support come from [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4); standing connections to outside services from [Third-party integrations](../13_Security_architecture_and_resilience/13-03_third-party-integrations.md) (Lesson 13.3).
- The Restricted, Confidential and Internal labels come from [The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1); what a provider does and does not cover from [The shared responsibility model](../23_Cloud_security/23-01_shared-responsibility.md) (Lesson 23.1); knowing the components inside software from [Dependencies and SBOMs](../20_Secure_development_and_supply_chain/20-04_sbom.md) (Lesson 20.4).
- The risk register comes from [Risk registers and treatment](27-01_risk-management.md) (Lesson 27.1), and the evidence record format from [Policies and controls](27-02_policies.md) (Lesson 27.2).
- Work in a Linux shell as an ordinary user with Python 3 (standard library only). Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; every output below was confirmed there on November 13, 2026.

Every vendor, report, answer, contract and number here is made up and labeled FAKE. The scripts are teaching models of a FAKE Northstar standard, not a product and not legal review.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Tier vendors by data, access and dependence, and say what each tier must provide.
- Score a security questionnaire and separate claims from evidence.
- Read a SOC 2 report summary for scope, period, carve-outs, exceptions and the controls left to you.
- Check a contract for the security clauses that matter and record the review as evidence.

## Vendors and contracts

### The problem

Northstar's research portal runs on servers and network operated by Larkspur Hosting (FAKE). Dana (`dana`) wants to move lims-samples into a hosted LIMS (laboratory information management system), Quillfield LIMS Cloud (FAKE). Kestrel still maintains the instruments, a survey vendor holds participant contacts, and an office-supply company sells toner. Last year's vendor list said who they were. It did not say which of them could expose research data, when anyone last checked, or what the contracts promise when something goes wrong.

### Third-party risk management

**Third-party risk management (TPRM)** is the ongoing process of identifying, assessing, contracting for and monitoring the risks that come from outside organizations, from before the contract is signed until after the relationship ends. NIST CSF 2.0 places it under Govern, in the category Cybersecurity Supply Chain Risk Management (GV.SC): know your suppliers and rank them by criticality, do due diligence before you sign, write requirements into contracts, monitor during the relationship, and plan for what happens after it ends. NIST SP 800-161 Rev. 1 is the long-form guide to the same work.

The risk does not stop at your vendor. A **subprocessor** is an outside organization a vendor engages to process your data as part of its service. A **fourth party** is your vendor's vendor: it affects your risk, but you have no contract with it, so you reach it only through your vendor. For the MSP customers in 2021, Kaseya was a fourth party.

### Tiering

You cannot review a toner supplier the way you review the company that holds your research data. **Vendor tiering** is sorting vendors into levels by the data they handle, the access they have and how much you depend on them, so that the depth of review matches the risk. Northstar's FAKE standard has three tiers. Tier 1 (Restricted data, admin access, or a critical service with Confidential data) needs evidence-backed answers, an independent report and full contract clauses every year. Tier 2 (Confidential data, any other access to Northstar systems, or a critical service) answers a self-attested questionnaire and gets the contract clauses every two years. Tier 3 gets standard contract terms.

### Worked example: tier the vendors

`tier.py` applies those rules to `vendors.csv`, prints why each vendor lands where it does, flags reviews overdue as of February 15, 2027, and lists fourth parties.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/vendors if it is not there yet and work in it
mkdir -p ~/m27lab/vendors && cd ~/m27lab/vendors
# Write the FAKE vendor list: data each vendor holds, access it has, how critical it is, review dates
cat > vendors.csv <<'EOF'
id,name,service,data,access,critical,last_review,subprocessors
V-01,Larkspur Hosting (FAKE),runs the servers and network under the research portal,Restricted,admin,yes,2025-11-20,not disclosed
V-02,Quillfield LIMS Cloud (FAKE),hosted LIMS that would hold lims-samples (not signed yet),Restricted,integration,yes,never,Tallgrass Cloud (FAKE)
V-03,Kestrel Lab Services (FAKE),instrument maintenance; kestrel-support account,Internal,admin,no,2025-06-10,-
V-04,survey.example (FAKE),participant surveys; OAuth app in our tenant,Confidential,integration,no,2025-09-01,-
V-05,Paperwing Office Supply (FAKE),paper and toner,none,none,no,never,-
EOF
# Write tier.py: puts each vendor in a tier by the FAKE vendor standard's rules and flags overdue reviews
cat > tier.py <<'EOF'
"""Vendor tiering, a teaching model of Northstar's FAKE vendor standard.
Tier 1: Restricted data, or admin access to Northstar systems, or a critical service with Confidential data.
Tier 2: Confidential data, any other access to Northstar systems, or a critical service.
Tier 3: everything else. Usage: tier.py VENDORS.csv AS-OF-DATE [OUT.csv, default tiers.csv]"""
import csv, datetime as dt, sys
NEEDS = {1: 'questionnaire with evidence, independent report, full contract clauses; every 12 months',
         2: 'questionnaire (self-attested), contract clauses; every 24 months',
         3: 'standard contract terms; at renewal'}
YEARS = {1: 1, 2: 2, 3: None}

def tier(v):
    why = []
    if v['data'] == 'Restricted': why.append('Restricted data')
    if v['access'] == 'admin': why.append('admin access to Northstar systems')
    if v['critical'] == 'yes' and v['data'] == 'Confidential': why.append('critical service with Confidential data')
    if why: return 1, why
    if v['data'] == 'Confidential': why.append('Confidential data')
    if v['access'] != 'none': why.append(v['access'] + ' access')
    if v['critical'] == 'yes': why.append('critical service')
    if why: return 2, why
    return 3, ['no Northstar data, no access, not critical']

as_of = dt.date.fromisoformat(sys.argv[2])
rows = sorted(csv.DictReader(open(sys.argv[1])), key=lambda r: r['id'])
print('as of', as_of)
out = []
for v in rows:
    t, why = tier(v)
    if YEARS[t] is None:
        due, flag = 'at renewal', ''
    elif v['last_review'] == 'never':
        due, flag = 'before signing', 'NO REVIEW YET'
    else:
        last = dt.date.fromisoformat(v['last_review'])
        d = last.replace(year=last.year + YEARS[t])
        due, flag = d.isoformat(), ('OVERDUE' if d < as_of else '')
    print('%s %-31s Tier %d: %s' % (v['id'], v['name'], t, '; '.join(why)))
    print('     needs: %s' % NEEDS[t])
    print(('     review due: %s %s' % (due, flag)).rstrip())
    out.append({'id': v['id'], 'name': v['name'], 'tier': t, 'review_due': due, 'flag': flag})
print('fourth parties (no contract with Northstar):')
for v in rows:
    if v['subprocessors'] != '-':
        print('     via %s: %s' % (v['id'], v['subprocessors']))
with open(sys.argv[3] if len(sys.argv) > 3 else 'tiers.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(out[0]), lineterminator='\n'); w.writeheader(); w.writerows(out)
EOF
# Tier every vendor as of 2027-02-15, print why, list fourth parties and save the tiers in tiers.csv
python3 tier.py vendors.csv 2027-02-15
)
```
```text
as of 2027-02-15
V-01 Larkspur Hosting (FAKE)         Tier 1: Restricted data; admin access to Northstar systems
     needs: questionnaire with evidence, independent report, full contract clauses; every 12 months
     review due: 2026-11-20 OVERDUE
V-02 Quillfield LIMS Cloud (FAKE)    Tier 1: Restricted data
     needs: questionnaire with evidence, independent report, full contract clauses; every 12 months
     review due: before signing NO REVIEW YET
V-03 Kestrel Lab Services (FAKE)     Tier 1: admin access to Northstar systems
     needs: questionnaire with evidence, independent report, full contract clauses; every 12 months
     review due: 2026-06-10 OVERDUE
V-04 survey.example (FAKE)           Tier 2: Confidential data; integration access
     needs: questionnaire (self-attested), contract clauses; every 24 months
     review due: 2027-09-01
V-05 Paperwing Office Supply (FAKE)  Tier 3: no Northstar data, no access, not critical
     needs: standard contract terms; at renewal
     review due: at renewal
fourth parties (no contract with Northstar):
     via V-01: not disclosed
     via V-02: Tallgrass Cloud (FAKE)
```

Three vendors are Tier 1, and Kestrel is there for its access, not its data: kestrel-support still has admin rights, so a compromise at Kestrel is a compromise at Northstar. Larkspur's and Kestrel's yearly reviews are overdue. Quillfield has never been reviewed, and now is the right moment, because nothing is signed yet. Quillfield runs on Tallgrass Cloud (FAKE), a fourth party, and Larkspur has not disclosed whom it uses.

The due date is the same calendar day one or two years after the last review: `last.replace(year=last.year + YEARS[t])` changes only the year. That shortcut has a hole the model does not handle: a review dated February 29 has no matching day in the target year, and the script stops with a `ValueError`. A real tool needs a written rule for that case, such as moving the date to February 28.

The picture follows the tier rule from the worked example and places each FAKE vendor where tier.py put it.

![How Northstar's FAKE standard tiers a vendor, from tier.py in the worked example. The first question is data and access: Restricted data, or admin access to Northstar systems, or a critical service with Confidential data, makes Tier 1. Otherwise Confidential data, any other access to Northstar systems, or a critical service makes Tier 2. Everything else is Tier 3. The worked example's vendors as of 2027-02-15: V-01 Larkspur Hosting, Tier 1 for Restricted data and admin access; V-02 Quillfield LIMS Cloud, Tier 1 for Restricted data; V-03 Kestrel Lab Services, Tier 1 for admin access although its data is only Internal; V-04 survey.example, Tier 2 for Confidential data and integration access, with a self-attested questionnaire and contract clauses every 24 months; V-05 Paperwing Office Supply, Tier 3, no data, no access and not critical. Access counts as much as data](assets/27-03-tiers.svg)

### Questionnaires and evidence

A **security questionnaire** is a standard set of security questions a vendor answers about its controls. Large organizations use long shared question sets, such as Shared Assessments' SIG (Standardized Information Gathering questionnaire) and the Cloud Security Alliance's CAIQ (Consensus Assessments Initiative Questionnaire) for cloud providers, which a provider can publish in CSA's STAR Registry; Northstar's FAKE set has eight questions, written for this lesson. Every answer is a claim. For Tier 1, Northstar counts a "yes" only when the vendor attached evidence, such as a settings export, a policy or a test report.

### Worked example: score the questionnaires

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the vendors lab folder ~/m27lab/vendors
cd ~/m27lab/vendors
# Write the security questionnaire's questions
cat > questions.json <<'EOF'
{"Q1": "MFA on all admin access to systems that hold our data",
 "Q2": "our data encrypted at rest",
 "Q3": "you notify us of security incidents affecting our data within a stated time",
 "Q4": "current list of subprocessors that handle our data",
 "Q5": "backups restored in a test in the last 12 months",
 "Q6": "critical vulnerabilities patched within a stated time",
 "Q7": "independent audit report covering the last 12 months",
 "Q8": "our data returned and deleted at contract end, with confirmation"}
EOF
# Write the vendors' FAKE answers, with the evidence ID for each where one was sent
cat > answers.csv <<'EOF'
vendor,q,answer,evidence,note
V-01,Q1,yes,EV-L-01 admin MFA policy export,
V-01,Q2,yes,,
V-01,Q3,yes,EV-L-02 contract section 7.2,48 hours
V-01,Q4,yes,,list available on request
V-01,Q5,yes,,
V-01,Q6,partial,EV-L-03 patch policy,critical within 30 days
V-01,Q7,yes,,SOC 2 in progress
V-01,Q8,yes,EV-L-04 deletion procedure,
V-02,Q1,yes,EV-Q-01 SSO and MFA settings,
V-02,Q2,yes,EV-Q-02 encryption statement in SOC 2 section 3,
V-02,Q3,partial,EV-Q-03 draft contract 9.1,5 days
V-02,Q4,yes,EV-Q-04 subprocessor list dated 2027-01-10,
V-02,Q5,yes,EV-Q-05 restore test report 2026-10,
V-02,Q6,yes,EV-Q-06 patch SLA page,
V-02,Q7,yes,EV-Q-07 SOC 2 Type 2 report,
V-02,Q8,partial,EV-Q-08 draft contract 14.3,export for 30 days; deletion on request
V-03,Q1,no,,shared kestrel-support login
V-03,Q2,yes,,
V-03,Q3,yes,,
V-03,Q4,yes,,
V-03,Q5,yes,,
V-03,Q6,yes,,
V-03,Q7,no,,
V-03,Q8,yes,,
V-04,Q1,yes,,
V-04,Q2,yes,,
V-04,Q3,partial,,best effort
V-04,Q4,yes,,
V-04,Q5,yes,,
V-04,Q6,yes,,
V-04,Q7,yes,,
V-04,Q8,yes,,
EOF
# Write score.py: scores the answers (yes 2, partial 1, no 0); a Tier 1 answer without evidence scores 0
cat > score.py <<'EOF'
"""Score security questionnaire answers (teaching model). yes=2, partial=1, no or missing=0.
For Tier 1 vendors an answer without evidence scores 0 and is listed: a claim is not evidence.
Usage: score.py QUESTIONS.json TIERS.csv ANSWERS.csv"""
import csv, json, sys
from decimal import Decimal, ROUND_HALF_UP
qs = json.load(open(sys.argv[1]))
tiers = {r['id']: r for r in csv.DictReader(open(sys.argv[2]))}
answers = {(a['vendor'], a['q']): a for a in csv.DictReader(open(sys.argv[3]))}
POINTS = {'yes': 2, 'partial': 1, 'no': 0}
out = []
for vid in sorted({v for v, q in answers}):
    t = int(tiers[vid]['tier'])
    got, unverified, gaps = 0, [], []
    for q in sorted(qs):
        a = answers.get((vid, q))
        if a is None:
            gaps.append('%s no answer' % q); continue
        p = POINTS[a['answer']]
        if a['answer'] != 'yes':
            gaps.append('%s %s%s' % (q, a['answer'], (': ' + a['note']) if a['note'] else ''))
        if t == 1 and p and not a['evidence']:
            unverified.append(q); p = 0
        got += p
    most = 2 * len(qs)
    pct = (Decimal(got) * 100 / most).quantize(Decimal('1'), rounding=ROUND_HALF_UP)
    basis = 'evidence required' if t == 1 else 'self-attested'
    print('%s %s Tier %d: %d/%d points (%s%%, %s)' % (vid, tiers[vid]['name'], t, got, most, pct, basis))
    if unverified:
        print('     claimed, no evidence: ' + ', '.join(unverified))
    for g in gaps:
        print('     gap: ' + g)
    out.append({'vendor': vid, 'tier': t, 'points': got, 'max': most, 'pct': str(pct),
                'unverified': ' '.join(unverified), 'gaps': len(gaps)})
with open('scores.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(out[0]), lineterminator='\n'); w.writeheader(); w.writerows(out)
EOF
# Score each vendor's answers using the tiers tier.py wrote
python3 score.py questions.json tiers.csv answers.csv
)
```
```text
V-01 Larkspur Hosting (FAKE) Tier 1: 7/16 points (44%, evidence required)
     claimed, no evidence: Q2, Q4, Q5, Q7
     gap: Q6 partial: critical within 30 days
V-02 Quillfield LIMS Cloud (FAKE) Tier 1: 14/16 points (88%, evidence required)
     gap: Q3 partial: 5 days
     gap: Q8 partial: export for 30 days; deletion on request
V-03 Kestrel Lab Services (FAKE) Tier 1: 0/16 points (0%, evidence required)
     claimed, no evidence: Q2, Q3, Q4, Q5, Q6, Q8
     gap: Q1 no: shared kestrel-support login
     gap: Q7 no
V-04 survey.example (FAKE) Tier 2: 15/16 points (94%, self-attested)
     gap: Q3 partial: best effort
```

Larkspur answered "yes" seven times and scored 7 of 16 points, because four of its claims came without evidence, including the independent report (Q7, "SOC 2 in progress"). Quillfield scored 14 with evidence for every answer, and its two partial answers are real gaps: incident notice in 5 days, and deletion only on request. Kestrel scored 0: its two "no" answers are the shared login (Q1) and the missing independent report (Q7), and none of its six "yes" answers came with evidence. survey.example's 94% is self-attested, which Tier 2 allows; it measures what the vendor says, not what is true.

Two details of `score.py` matter when you change its inputs. It keeps the answers in a dictionary keyed by the pair (vendor, question), so a question a vendor skipped is found missing and listed as `no answer`. And it computes the percentage with `Decimal` and `quantize` using `ROUND_HALF_UP`, which rounds an exact half up, so 87.5% always prints as 88%. An answer word other than `yes`, `partial` or `no`, such as `Yes`, stops the script with a `KeyError`; a real tool would reject or normalize such an answer instead of crashing.

### Reading a SOC 2 report

Here SOC stands for System and Organization Controls, not the security operations center from Module 1.

A **SOC 2 report** is a report by a CPA firm (licensed certified public accountants) on a service organization's description of its system and its controls, relevant to one or more of five categories: security, availability, processing integrity, confidentiality and privacy. The criteria come from the AICPA, the American Institute of Certified Public Accountants. Reports issued today use the 2017 Trust Services Criteria with points of focus revised in 2022; the AICPA published proposed 2027 criteria in late October 2026 and a matching draft for system descriptions in November, with comments open until January 15, 2027. They stay proposals until they are made final.

A Type 1 report covers the design of controls at one date. A Type 2 report also tests whether they operated over a period and lists the exceptions the auditor found.

The auditor's opinion is unmodified (often called clean) when nothing found was serious enough to change it; a qualified opinion means a material problem that is not pervasive, an adverse opinion means problems that are both material and pervasive, and a disclaimer means the auditor could not get enough evidence to give an opinion. Who did the audit matters too: the AICPA's SOC pages carried, as of November 2026, a notice that it is looking into anonymously published allegations about the business practices of a compliance vendor that offers SOC services.

Read past the opinion paragraph, and check:

- **Scope:** which systems and categories.
- **Period:** when it ended.
- **Subservice organizations:** the vendor's own providers that help deliver the service. Under the carve-out method their controls are left out of the description and the testing, and the report lists the complementary subservice organization controls (CSOCs) that the vendor assumes they operate. Under the inclusive method they are described and tested too.
- **Exceptions:** every one.
- **Your own part:** each complementary user entity control.

A **complementary user entity control (CUEC)** is a control the service organization assumes its customer operates, without which the controls in the report may not achieve their objectives. A CUEC with no owner on your side is a control nobody runs.

### Worked example: read the report summary

Jordan wrote a FAKE summary of Quillfield's report; `needs-quillfield.json` says what Northstar will actually use.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the vendors lab folder ~/m27lab/vendors
cd ~/m27lab/vendors
# Write the FAKE summary of Quillfield's SOC 2 report
cat > soc2-quillfield.json <<'EOF'
{"_note": "FAKE summary written by jlee from a FAKE report; no real report or AICPA text is reproduced",
 "service_org": "Quillfield LIMS Cloud (FAKE)", "report": "SOC 2 Type 2",
 "period_start": "2026-01-01", "period_end": "2026-09-30", "auditor": "Lindqvist and Ames LLP (FAKE CPA firm)",
 "opinion": "unmodified",
 "categories": ["Security", "Availability"],
 "in_scope": ["SampleTrack web application", "SampleTrack database tier"],
 "subservice": [{"name": "Tallgrass Cloud (FAKE)", "service": "data center and virtual servers", "method": "carve-out"}],
 "exceptions": [
  {"id": "T-12", "control": "access removed within 1 business day of termination", "found": "2 of 25 sampled leavers removed after 3 to 6 days"},
  {"id": "T-31", "control": "production changes approved before deployment", "found": "1 of 40 sampled changes had no recorded approval"}],
 "cuecs": [
  {"id": "C-1", "text": "customer configures SSO and MFA for its own users"},
  {"id": "C-2", "text": "customer reviews its users' access at least quarterly"},
  {"id": "C-3", "text": "customer protects API keys issued to it and rotates them"},
  {"id": "C-4", "text": "customer tells the vendor promptly when its users leave"}]}
EOF
# Write what Northstar actually uses Quillfield for
cat > needs-quillfield.json <<'EOF'
{"_note": "Northstar's FAKE needs for the Quillfield service",
 "services_used": ["SampleTrack web application", "SampleTrack export API"],
 "categories_needed": ["Security", "Availability", "Confidentiality"],
 "cuec_owners": {"C-1": "jdoe", "C-2": "pwalsh", "C-4": "dana"}}
EOF
# Write soc2.py: reads a SOC 2 summary against those needs and prints an ISSUE line for each gap
cat > soc2.py <<'EOF'
"""Read a SOC 2 report summary against what Northstar actually uses (teaching model).
Prints ISSUE lines for: report type, age, scope gaps, carved-out subservice organizations,
testing exceptions and complementary user entity controls with no Northstar owner.
Usage: soc2.py SUMMARY.json NEEDS.json AS-OF-DATE"""
import datetime as dt, json, sys
r, n = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
as_of = dt.date.fromisoformat(sys.argv[3])
end = dt.date.fromisoformat(r['period_end'])
type1 = r['report'].endswith('Type 1')
when = ('as of ' + r['period_end']) if type1 else ('%s to %s' % (r['period_start'], r['period_end']))
print('%s: %s, %s, opinion %s' % (r['service_org'], r['report'], when, r['opinion']))
if type1:
    print('ISSUE type: Type 1 describes design at one date; it does not test whether controls operated over a period')
gap = (as_of - end).days
print('%s age: report %s %d days before %s' % ('ISSUE' if gap > 90 else 'ok   ', 'date' if type1 else 'period ended', gap, as_of))
for s in n['services_used']:
    if s not in r['in_scope']:
        print('ISSUE scope: %s is not in the report' % s)
for c in n['categories_needed']:
    if c not in r['categories']:
        print('ISSUE scope: category %s not covered' % c)
for s in r['subservice']:
    if s['method'] == 'carve-out':
        print('ISSUE carve-out: %s (%s) not tested; get its own report' % (s['name'], s['service']))
for e in r['exceptions']:
    print('ISSUE exception %s: %s; %s' % (e['id'], e['control'], e['found']))
for c in r['cuecs']:
    owner = n['cuec_owners'].get(c['id'])
    print('%s CUEC %s owner %-6s %s' % ('ISSUE' if owner is None else 'ok   ', c['id'], owner or 'NONE', c['text']))
EOF
# Review Quillfield's report as of 2027-02-15; tee shows the output and also saves it in soc2-review.txt
python3 soc2.py soc2-quillfield.json needs-quillfield.json 2027-02-15 | tee soc2-review.txt
)
```
```text
Quillfield LIMS Cloud (FAKE): SOC 2 Type 2, 2026-01-01 to 2026-09-30, opinion unmodified
ISSUE age: report period ended 138 days before 2027-02-15
ISSUE scope: SampleTrack export API is not in the report
ISSUE scope: category Confidentiality not covered
ISSUE carve-out: Tallgrass Cloud (FAKE) (data center and virtual servers) not tested; get its own report
ISSUE exception T-12: access removed within 1 business day of termination; 2 of 25 sampled leavers removed after 3 to 6 days
ISSUE exception T-31: production changes approved before deployment; 1 of 40 sampled changes had no recorded approval
ok    CUEC C-1 owner jdoe   customer configures SSO and MFA for its own users
ok    CUEC C-2 owner pwalsh customer reviews its users' access at least quarterly
ISSUE CUEC C-3 owner NONE   customer protects API keys issued to it and rotates them
ok    CUEC C-4 owner dana   customer tells the vendor promptly when its users leave
```

The opinion is unmodified, and there are still seven issues. The period ended 138 days before the review, so the report says nothing about October onward: ask for a bridge letter (the vendor's own, unaudited statement about the gap) and the next report date. The export API Northstar plans to use is outside the scope, and so is Confidentiality, the category that matters most for research data. The data center belongs to Tallgrass and was carved out. Exception T-12 is the failure that hurt Northstar in November: leavers' access removed days late. And nobody at Northstar owns C-3, protecting the API keys Quillfield issues.

Three rules in `soc2.py` are teaching shortcuts of the FAKE standard, not AICPA rules. It calls a report old when its period ended more than 90 days before the review date. It decides the type by whether the `report` field ends in `Type 1`, so a summary written as `SOC 2 Type I` would be treated as a Type 2 and get no type ISSUE line; write the field exactly as in the examples. And it prints the opinion without judging it: a qualified, adverse or disclaimed opinion raises no ISSUE line, so read the opinion yourself before anything else.

### Contract clauses

The contract is where expectations become duties. Five topics matter most for a Tier 1 vendor: how fast the vendor must report an incident to you; a **right to audit**, a clause that lets the customer, or an auditor it appoints, examine the vendor's controls and records for the service; notice of subprocessor changes with a right to object; return and deletion of data at the end, with proof; and insurance. Contract wording is counsel's job (`rmorales`). Security's job is to state the requirements and check that each one is there.

### Worked example: check the clauses and record the review

`contracts.py` checks the draft terms against Northstar's FAKE Tier 1 standard and prints the NIST basis for each clause from a pinned extract of SP 800-53 Release 5.2.0 and CSF 2.0. Northstar's FAKE Tier 1 standard, in the script's docstring, asks for incident notice within 72 hours, a full right to audit (or reports only plus a current independent report), 30 days' notice of subprocessor changes with a right to object, data returned within 30 days with written confirmation of deletion, and cyber insurance of at least 5,000,000 USD. Each clause prints OK, BELOW (present but short of the standard), MISSING, or CONDITIONAL (reports-only audit rights, acceptable only with a current report). The function `check` is a generator: each `yield` hands one (clause, status, detail) result to the loop that prints it. `record.py` writes the evidence record. The file holds the real collection time and user and each output's full SHA-256 (64 hex characters); the printed view shows `<set at run time>` for both and only the first 16 characters of each hash, to keep the output short.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the vendors lab folder ~/m27lab/vendors
cd ~/m27lab/vendors
# Write the pinned extract of NIST SP 800-53 Release 5.2.0 the contract check cites
cat > nist-800-53.json <<'EOF'
{
 "note": "Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "5.2.0",
 "items": [
  {
   "id": "sa-9",
   "label": "SA-9",
   "family": "sa",
   "title": "External System Services",
   "enhancement_of": null,
   "statement": [
    "a. Require that providers of external system services comply with organizational security and privacy requirements and employ the following controls: [Assignment: organization-defined controls];",
    "b. Define and document organizational oversight and user roles and responsibilities with regard to external system services; and",
    "c. Employ the following processes, methods, and techniques to monitor control compliance by external service providers on an ongoing basis: [Assignment: organization-defined processes, methods, and techniques]."
   ]
  },
  {
   "id": "sr-6",
   "label": "SR-6",
   "family": "sr",
   "title": "Supplier Assessments and Reviews",
   "enhancement_of": null,
   "statement": [
    "Assess and review the supply chain-related risks associated with suppliers or contractors and the system, system component, or system service they provide [Assignment: organization-defined frequency]."
   ]
  },
  {
   "id": "sr-8",
   "label": "SR-8",
   "family": "sr",
   "title": "Notification Agreements",
   "enhancement_of": null,
   "statement": [
    "Establish agreements and procedures with entities involved in the supply chain for the system, system component, or system service for the [Selection (one or more): notification of supply chain compromises; [Assignment: organization-defined results of assessments or audits] ]."
   ]
  }
 ]
}
EOF
# Write the pinned extract of NIST CSF 2.0 the contract check cites
cat > nist-csf.json <<'EOF'
{
 "note": "Extract from csf-2.0-subset.json (sha256 25aab57a6925e850), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "1.2.1",
 "items": [
  {
   "id": "GV.SC-04",
   "function": "GV",
   "category": "GV.SC",
   "statement": "Suppliers are known and prioritized by criticality"
  },
  {
   "id": "GV.SC-05",
   "function": "GV",
   "category": "GV.SC",
   "statement": "Requirements to address cybersecurity risks in supply chains are established, prioritized, and integrated into contracts and other types of agreements with suppliers and other relevant third parties"
  },
  {
   "id": "GV.SC-06",
   "function": "GV",
   "category": "GV.SC",
   "statement": "Planning and due diligence are performed to reduce risks before entering into formal supplier or other third-party relationships"
  },
  {
   "id": "GV.SC-07",
   "function": "GV",
   "category": "GV.SC",
   "statement": "The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship"
  },
  {
   "id": "GV.SC-10",
   "function": "GV",
   "category": "GV.SC",
   "statement": "Cybersecurity supply chain risk management plans include provisions for activities that occur after the conclusion of a partnership or service agreement"
  }
 ]
}
EOF
# Write the FAKE draft contract terms for each Tier 1 vendor
cat > contracts.json <<'EOF'
{"_note": "FAKE draft contract terms; rmorales owns the wording, this checklist only checks topics and numbers",
 "V-01": {"notice_hours": 48, "audit": "none", "sub_notice_days": null, "sub_objection": false,
          "return_days": 90, "deletion_certificate": true, "insurance_usd": "2000000"},
 "V-02": {"notice_hours": 120, "audit": "reports-only", "sub_notice_days": 30, "sub_objection": true,
          "return_days": 30, "deletion_certificate": false, "insurance_usd": "5000000"}}
EOF
# Write contracts.py: checks the draft terms against the FAKE Tier 1 clause standard, with the NIST basis
cat > contracts.py <<'EOF'
"""Check draft contract terms against Northstar's FAKE Tier 1 clause standard (teaching model, not legal review).
Standard: incident notice within 72 hours; right to audit (full), or reports-only plus a current independent
report; subprocessor changes notified 30+ days ahead with a right to object; data returned within 30 days and
deletion confirmed in writing; cyber insurance of at least 5,000,000 USD. Usage: contracts.py CONTRACTS.json"""
import csv, json, sys
from decimal import Decimal
c = json.load(open(sys.argv[1]))
csf = {i['id']: i for i in json.load(open('nist-csf.json'))['items']}
sp = {i['label']: i for i in json.load(open('nist-800-53.json'))['items']}
YN = {True: 'yes', False: 'no'}
BASIS = {'notice': 'SR-8', 'audit': 'SA-9', 'subprocessors': 'GV.SC-05', 'exit': 'GV.SC-10', 'insurance': 'GV.SC-05'}

def check(t):
    yield 'notice', ('OK' if t['notice_hours'] <= 72 else 'BELOW'), '%d hours' % t['notice_hours']
    a = t['audit']
    yield 'audit', {'full': 'OK', 'reports-only': 'CONDITIONAL', 'none': 'MISSING'}[a], a
    if t['sub_notice_days'] is None:
        yield 'subprocessors', 'MISSING', 'no notice of changes'
    else:
        ok = t['sub_notice_days'] >= 30 and t['sub_objection']
        yield 'subprocessors', ('OK' if ok else 'BELOW'), '%d days notice, objection %s' % (t['sub_notice_days'], YN[t['sub_objection']])
    ok = t['return_days'] <= 30 and t['deletion_certificate']
    yield 'exit', ('OK' if ok else 'BELOW'), 'return %d days, deletion proof %s' % (t['return_days'], YN[t['deletion_certificate']])
    usd = Decimal(t['insurance_usd'])
    yield 'insurance', ('OK' if usd >= Decimal('5000000') else 'BELOW'), '{:,} USD'.format(usd)

rows = []
for vid in sorted(k for k in c if not k.startswith('_')):
    for clause, status, detail in check(c[vid]):
        print('%s %-13s %-11s %-34s basis %s' % (vid, clause, status, detail, BASIS[clause]))
        rows.append({'vendor': vid, 'clause': clause, 'status': status, 'detail': detail, 'basis': BASIS[clause]})
with open('clauses.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n'); w.writeheader(); w.writerows(rows)
print('basis texts (NIST extracts):')
print('  SR-8 %s: %s' % (sp['SR-8']['title'], sp['SR-8']['statement'][0]))
print('  SA-9 c. %s' % sp['SA-9']['statement'][2][3:])
for k in ('GV.SC-05', 'GV.SC-10'):
    print('  %s: %s' % (k, csf[k]['statement']))
EOF
# Check every draft contract and print each gap and its NIST basis
python3 contracts.py contracts.json
# Write record.py: writes the evidence record for the vendor review and prints a stable view
cat > record.py <<'EOF'
"""Write the evidence record for the vendor review (Module 27 format) and print a stable view.
The file holds the real collection time and OS user; the printed view shows <set at run time> for both."""
import collections, csv, datetime as dt, getpass, hashlib, json, platform
rec = collections.OrderedDict()
tiers = list(csv.DictReader(open('tiers.csv')))
scores = {r['vendor']: r for r in csv.DictReader(open('scores.csv'))}
clauses = list(csv.DictReader(open('clauses.csv')))
issues = sum(1 for line in open('soc2-review.txt') if line.startswith('ISSUE'))
files = ['vendors.csv', 'tiers.csv', 'questions.json', 'answers.csv', 'scores.csv', 'soc2-quillfield.json',
         'needs-quillfield.json', 'soc2-review.txt', 'contracts.json', 'clauses.csv']
rec['evidence_id'] = 'EV-273-01 (FAKE)'
rec['control'] = 'SR-6 Supplier Assessments and Reviews; SA-9 External System Services'
rec['objective'] = 'Tier 1 vendors V-01 and V-02 are assessed before renewal or signing: tier, questionnaire with evidence, independent report, contract clauses'
rec['scope'] = {'system': 'research portal hosting (V-01) and hosted LIMS (V-02)',
                'population': '%d vendors in vendors.csv (FAKE); full review of V-01 and V-02' % len(tiers),
                'period': 'as of 2027-02-15'}
rec['collected_utc'] = dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
rec['collected_by'] = 'jlee (FAKE role); OS user ' + getpass.getuser()
rec['tool'] = {'name': 'Python', 'version': platform.python_version(),
               'content': 'tier.py, score.py, soc2.py, contracts.py (Lesson 27.3 teaching models)',
               'profile': "Northstar's FAKE vendor standard (tiers and Tier 1 clauses)"}
rec['command'] = ('python3 tier.py vendors.csv 2027-02-15; python3 score.py questions.json tiers.csv answers.csv; '
                  'python3 soc2.py soc2-quillfield.json needs-quillfield.json 2027-02-15; python3 contracts.py contracts.json')
rec['outputs'] = [{'file': f, 'sha256': hashlib.sha256(open(f, 'rb').read()).hexdigest()} for f in files]
rec['result'] = {'tier_counts': {t: sum(1 for r in tiers if r['tier'] == t) for t in ('1', '2', '3')},
                 'questionnaire_pct': {v: int(scores[v]['pct']) for v in ('V-01', 'V-02')},
                 'soc2_issues_V-02': issues,
                 'clauses_not_ok': {v: sum(1 for r in clauses if r['vendor'] == v and r['status'] != 'OK') for v in ('V-01', 'V-02')}}
rec['exceptions'] = [{'id': 'EX-273-01', 'item': 'V-02 right to audit limited to reports',
                      'justification': 'multi-tenant service; on-site audits not offered to any customer',
                      'compensating_control': 'current SOC 2 Type 2 each year, bridge letter for gaps, CUEC owners reviewed quarterly',
                      'expires': '2027-12-31'}]
rec['limits'] = ['answers and report summary are as supplied by the vendors and read by jlee; nothing was tested at the vendor',
                 'the SOC 2 summary covers Security and Availability only and carves out Tallgrass Cloud (FAKE)',
                 'contract wording is reviewed by rmorales; this record checks topics and numbers only']
rec['reviewer'] = {'name': 'pwalsh', 'decision': 'V-01 renew only after notice, audit and subprocessor clauses are added; '
                   'V-02 not approved until scope, C-3 owner and deletion confirmation are closed',
                   'signed_utc': '2027-02-16T17:00:00Z (FAKE scenario time)'}
json.dump(rec, open('evidence-EV-273-01.json', 'w'), indent=1)
view = json.loads(json.dumps(rec), object_pairs_hook=collections.OrderedDict)
view['collected_utc'] = view['collected_by'] = '<set at run time>'
view['outputs'] = ['%s %s' % (o['sha256'][:16], o['file']) for o in rec['outputs']]
print(json.dumps(view, indent=1))
EOF
# Write the evidence record and print it (run-time values shown as <set at run time>)
python3 record.py
)
```
```text
V-01 notice        OK          48 hours                           basis SR-8
V-01 audit         MISSING     none                               basis SA-9
V-01 subprocessors MISSING     no notice of changes               basis GV.SC-05
V-01 exit          BELOW       return 90 days, deletion proof yes basis GV.SC-10
V-01 insurance     BELOW       2,000,000 USD                      basis GV.SC-05
V-02 notice        BELOW       120 hours                          basis SR-8
V-02 audit         CONDITIONAL reports-only                       basis SA-9
V-02 subprocessors OK          30 days notice, objection yes      basis GV.SC-05
V-02 exit          BELOW       return 30 days, deletion proof no  basis GV.SC-10
V-02 insurance     OK          5,000,000 USD                      basis GV.SC-05
basis texts (NIST extracts):
  SR-8 Notification Agreements: Establish agreements and procedures with entities involved in the supply chain for the system, system component, or system service for the [Selection (one or more): notification of supply chain compromises; [Assignment: organization-defined results of assessments or audits] ].
  SA-9 c. Employ the following processes, methods, and techniques to monitor control compliance by external service providers on an ongoing basis: [Assignment: organization-defined processes, methods, and techniques].
  GV.SC-05: Requirements to address cybersecurity risks in supply chains are established, prioritized, and integrated into contracts and other types of agreements with suppliers and other relevant third parties
  GV.SC-10: Cybersecurity supply chain risk management plans include provisions for activities that occur after the conclusion of a partnership or service agreement
{
 "evidence_id": "EV-273-01 (FAKE)",
 "control": "SR-6 Supplier Assessments and Reviews; SA-9 External System Services",
 "objective": "Tier 1 vendors V-01 and V-02 are assessed before renewal or signing: tier, questionnaire with evidence, independent report, contract clauses",
 "scope": {
  "system": "research portal hosting (V-01) and hosted LIMS (V-02)",
  "population": "5 vendors in vendors.csv (FAKE); full review of V-01 and V-02",
  "period": "as of 2027-02-15"
 },
 "collected_utc": "<set at run time>",
 "collected_by": "<set at run time>",
 "tool": {
  "name": "Python",
  "version": "3.12.3",
  "content": "tier.py, score.py, soc2.py, contracts.py (Lesson 27.3 teaching models)",
  "profile": "Northstar's FAKE vendor standard (tiers and Tier 1 clauses)"
 },
 "command": "python3 tier.py vendors.csv 2027-02-15; python3 score.py questions.json tiers.csv answers.csv; python3 soc2.py soc2-quillfield.json needs-quillfield.json 2027-02-15; python3 contracts.py contracts.json",
 "outputs": [
  "e0634eacae13f2d4 vendors.csv",
  "6904333c2d11d0b2 tiers.csv",
  "f139b5b13bfd45b6 questions.json",
  "89bf152eb76a1ba0 answers.csv",
  "fa1096e8df66bfaf scores.csv",
  "e796355962b0116c soc2-quillfield.json",
  "3c112a7217a4c0dd needs-quillfield.json",
  "86472bde3a6bec55 soc2-review.txt",
  "9be9bfddf4050146 contracts.json",
  "24b394c969dd28aa clauses.csv"
 ],
 "result": {
  "tier_counts": {
   "1": 3,
   "2": 1,
   "3": 1
  },
  "questionnaire_pct": {
   "V-01": 44,
   "V-02": 88
  },
  "soc2_issues_V-02": 7,
  "clauses_not_ok": {
   "V-01": 4,
   "V-02": 3
  }
 },
 "exceptions": [
  {
   "id": "EX-273-01",
   "item": "V-02 right to audit limited to reports",
   "justification": "multi-tenant service; on-site audits not offered to any customer",
   "compensating_control": "current SOC 2 Type 2 each year, bridge letter for gaps, CUEC owners reviewed quarterly",
   "expires": "2027-12-31"
  }
 ],
 "limits": [
  "answers and report summary are as supplied by the vendors and read by jlee; nothing was tested at the vendor",
  "the SOC 2 summary covers Security and Availability only and carves out Tallgrass Cloud (FAKE)",
  "contract wording is reviewed by rmorales; this record checks topics and numbers only"
 ],
 "reviewer": {
  "name": "pwalsh",
  "decision": "V-01 renew only after notice, audit and subprocessor clauses are added; V-02 not approved until scope, C-3 owner and deletion confirmation are closed",
  "signed_utc": "2027-02-16T17:00:00Z (FAKE scenario time)"
 }
}
```

Larkspur's renewal draft has no audit clause, says nothing about subprocessor changes, returns data in 90 days instead of 30, and carries 2,000,000 USD of insurance against Northstar's 5,000,000. Quillfield allows reports only; Pat Walsh (`pwalsh`) accepts that as a dated exception (EX-273-01) with a compensating control. Its notice in 120 hours and its missing proof of deletion fall short. In the basis texts, SP 800-53 is NIST's catalog of security and privacy controls, and the bracketed `[Assignment: ...]` and `[Selection ...]` parts are blanks each organization fills in for itself; [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4) covers both. The record ties the review together: three Tier 1 vendors, questionnaire scores of 44% and 88%, seven report issues, four and three clauses not OK, what was not checked, and Pat's decision.

### Check your understanding

1. Kestrel's data is only Internal. Why is it Tier 1, and what single change would move it down?
2. Larkspur answered "yes" to seven of eight questions and scored 44%. Explain why, and why survey.example's 94% means less than Quillfield's 88%.
3. A manager reads Quillfield's unmodified SOC 2 opinion as proof lims-samples would be safe there. Explain three reasons it doesn't show that.

## Common mistakes

**Reviewing every vendor the same way.** Equal effort means too little on the vendors that matter. Tier first, then spend review time where the data and access are.

**Treating answers as evidence.** A questionnaire collects claims. For high tiers, ask for the setting, report or test result behind each one.

**Reading only the opinion.** A clean opinion covers only the systems, categories and period in scope. Check what was carved out, what failed in testing and which controls the report leaves to you.

**Forgetting the vendor's vendors.** Subprocessors and fourth parties hold your data without a contract with you. Require the list, notice of changes and a right to object.

**Signing without an exit.** Without return and deletion terms, your data can outlive the relationship. Write the exit in before you need it.

## Try it

This exercise takes about 25 minutes. Run every part in `~/m27lab/vendors`, after all four worked-example blocks above have run there in order: the parts read `vendors.csv`, `answers.csv`, `questions.json`, `tiers.csv`, `tier.py`, `score.py` and `soc2.py` from that folder. If any of those files is missing, or you are not sure you still have the originals, rerun the four worked-example blocks in order; they rewrite every file from scratch. Each part writes only new files with `-v2` or `larkspur` in their names, except Part 2, noted there, so you can repeat any part. The dates are passed in on the command line and each block sets `TZ=UTC`, so your time zone and today's date do not change the output.

**Part 1: Tier Kestrel again after an access change**

Purpose: see that access alone can set a vendor's tier, and how the review date follows the tier.

Do: Joe Doe (`jdoe`) replaces kestrel-support with named, just-in-time accounts. The block uses `sed` to copy `vendors.csv` to `vendors-v2.csv` with Kestrel's access changed from `admin` to `jit` (the `\(.*\)` part captures the rest of the line and `\1` puts it back unchanged), prints the changed line with `grep`, then tiers the copy into `tiers-v2.csv` and shows only Kestrel's lines (`grep -A2` prints each matching line and the two after it). `vendors.csv` and `tiers.csv` are not touched. What tier is Kestrel now, and when is its next review due?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the vendors lab folder ~/m27lab/vendors
cd ~/m27lab/vendors
# Copy vendors.csv to vendors-v2.csv with Kestrel's (V-03) access changed from admin to jit; \1 keeps the rest of the line
sed 's/^V-03,\(.*\),Internal,admin,/V-03,\1,Internal,jit,/' vendors.csv > vendors-v2.csv
# Show the changed line
grep '^V-03' vendors-v2.csv
# Tier the copy into tiers-v2.csv; grep -A2 shows only Kestrel's line and the 2 lines after it
python3 tier.py vendors-v2.csv 2027-02-15 tiers-v2.csv | grep -A2 '^V-03'
)
```
```text
V-03,Kestrel Lab Services (FAKE),instrument maintenance; kestrel-support account,Internal,jit,no,2025-06-10,-
V-03 Kestrel Lab Services (FAKE)     Tier 2: jit access
     needs: questionnaire (self-attested), contract clauses; every 24 months
     review due: 2027-06-10
```

Expected: the first line is Kestrel's row with `jit` where `admin` was, and the tier line reads Tier 2, with a review due on 2027-06-10 and no OVERDUE flag.

If it differs: if the first line still shows `admin`, or nothing at all, your `vendors.csv` is not the worked example's version; rerun the first worked-example block and try again. `No such file or directory` means you are not in `~/m27lab/vendors` or the worked examples have not run there.

**Part 2: Rescore Larkspur with new evidence**

Purpose: watch claims turn into points once evidence is attached, and see what stays unverified.

Do: Larkspur sends evidence for Q2 and Q5. The block copies `answers.csv` to `answers-v2.csv` with an evidence ID filled in on those two lines, shows the difference with `diff` (which exits with status 1 when files differ, so `|| true` keeps `set -e` from stopping there), and scores the copy. The `awk` filter prints only Larkspur's lines: each line that starts with `V-0` sets `keep` to whether it is V-01, and every line is printed while `keep` is true. `score.py` always writes `scores.csv`, so this part replaces the worked example's `scores.csv` with the Part 2 scores; rerun the second worked-example block afterward if you want the original back, for example before you run `record.py` again. What changed, and what is still unverified?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the vendors lab folder ~/m27lab/vendors
cd ~/m27lab/vendors
# Copy answers.csv to answers-v2.csv with evidence IDs filled in on Larkspur's (V-01) Q2 and Q5 lines
sed -e 's/^V-01,Q2,yes,,$/V-01,Q2,yes,EV-L-05 storage encryption settings,/' \
    -e 's/^V-01,Q5,yes,,$/V-01,Q5,yes,EV-L-06 restore test 2026-12,/' answers.csv > answers-v2.csv
# Show the difference; diff exits 1 when files differ, so || true keeps set -e from stopping
diff answers.csv answers-v2.csv || true
# Score the copy; awk prints only Larkspur's (V-01) lines
python3 score.py questions.json tiers.csv answers-v2.csv | awk '/^V-0/ {keep = /^V-01/} keep'
)
```
```text
3c3
< V-01,Q2,yes,,
---
> V-01,Q2,yes,EV-L-05 storage encryption settings,
6c6
< V-01,Q5,yes,,
---
> V-01,Q5,yes,EV-L-06 restore test 2026-12,
V-01 Larkspur Hosting (FAKE) Tier 1: 11/16 points (69%, evidence required)
     claimed, no evidence: Q4, Q7
     gap: Q6 partial: critical within 30 days
```

Expected: `diff` shows exactly two changed lines (3 and 6), and Larkspur's score rises from 7/16 (44%) to 11/16 (69%), with Q4 and Q7 still claimed without evidence.

If it differs: if `diff` prints nothing, the two `sed` patterns matched no line, usually because `answers.csv` was changed or saved with Windows line endings; rerun the second worked-example block and try again. A `KeyError` naming an answer word means a line has something other than `yes`, `partial` or `no` in the answer column.

**Part 3: Read Larkspur's new SOC 2 summary**

Purpose: tell a Type 1 report from a Type 2, and decide whether it answers questionnaire item Q7.

Do: Larkspur's SOC 2 report arrives and Jordan summarizes it. The block writes the FAKE summary and Northstar's needs for Larkspur as two new JSON files and reads them with the same `soc2.py`. Nothing is written to `soc2-review.txt`, so the worked example's review stays as it was. Does it close Q7?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the vendors lab folder ~/m27lab/vendors
cd ~/m27lab/vendors
# Write the FAKE summary of Larkspur's SOC 2 report
cat > soc2-larkspur.json <<'EOF'
{"_note": "FAKE summary written by jlee from a FAKE report",
 "service_org": "Larkspur Hosting (FAKE)", "report": "SOC 2 Type 1",
 "period_start": "2027-01-31", "period_end": "2027-01-31", "auditor": "Okafor Assurance LLP (FAKE CPA firm)",
 "opinion": "unmodified",
 "categories": ["Security", "Availability", "Confidentiality"],
 "in_scope": ["managed hosting platform"],
 "subservice": [],
 "exceptions": [],
 "cuecs": [{"id": "L-1", "text": "customer restricts who may open support tickets that request access changes"}]}
EOF
# Write what Northstar actually uses Larkspur for
cat > needs-larkspur.json <<'EOF'
{"services_used": ["managed hosting platform"],
 "categories_needed": ["Security", "Availability", "Confidentiality"],
 "cuec_owners": {"L-1": "jdoe"}}
EOF
# Review Larkspur's report as of 2027-02-15 (nothing written to soc2-review.txt)
python3 soc2.py soc2-larkspur.json needs-larkspur.json 2027-02-15
)
```
```text
Larkspur Hosting (FAKE): SOC 2 Type 1, as of 2027-01-31, opinion unmodified
ISSUE type: Type 1 describes design at one date; it does not test whether controls operated over a period
ok    age: report date 15 days before 2027-02-15
ok    CUEC L-1 owner jdoe   customer restricts who may open support tickets that request access changes
```

Expected: four lines: the header with `SOC 2 Type 1, as of 2027-01-31`, an ISSUE line for the report type, an `ok` age line of 15 days, and an `ok` line for CUEC L-1. There are no scope, carve-out or exception lines, because the summary lists none.

If it differs: if the type ISSUE line is missing, check that the `report` field reads exactly `SOC 2 Type 1`; the script only recognizes a type that ends in `Type 1`. A `JSONDecodeError` means one of the two heredocs was pasted incompletely; paste the whole block again.

**Part 4: Write the decision for Quillfield**

Purpose: practice the part of the review the scripts cannot do: turn their outputs into a decision someone can act on.

Do: no command. Using only the outputs of the worked examples, write three to five sentences for Pat on whether Quillfield (V-02) can be signed. Name each contract clause that must change before signing and what the standard asks for, the one limit you would accept as a dated exception with its compensating control and expiry date, and the single piece of evidence you would ask Quillfield for next, and why.

Expected: a short note that a colleague could act on without rerunning anything. Compare it with the model answer under Check your answers.

If it differs: if your note only repeats scores and counts, add the decision and the dates; if it decides without naming the clauses, add them from the contract check output.

## Summary

- TPRM covers a vendor from before signing until after the exit; CSF 2.0 places it under Govern (GV.SC).
- Tier by data, access and dependence. Access alone can make a vendor Tier 1.
- Questionnaire answers are claims. For high tiers, score only what evidence supports.
- Read a SOC 2 report for type, scope, period, carve-outs, exceptions and CUECs, not just the opinion. Every CUEC needs an owner on your side.
- Subprocessors and fourth parties are part of your risk: get the list and notice of changes.
- The contract carries incident notice, right to audit, subprocessor terms, exit and insurance. Counsel writes it; security states and checks the requirements.
- Record the review as evidence, with its limits: you tested nothing at the vendor.

### Key terms

- **Third-party risk management (TPRM):** the ongoing process of identifying, assessing, contracting for and monitoring the risks that come from outside organizations, from before signing until after the relationship ends.
- **Subprocessor:** an outside organization a vendor engages to process its customer's data as part of the service.
- **Fourth party:** a vendor's own vendor, which affects your risk although you have no contract with it.
- **Vendor tiering:** sorting vendors into levels by the data they handle, the access they have and how much you depend on them, so that review depth matches risk.
- **Security questionnaire:** a standard set of security questions a vendor answers about its controls; the answers are claims until evidence supports them.
- **SOC 2 report:** a CPA firm's report on a service organization's description of its system and its controls relevant to security, availability, processing integrity, confidentiality or privacy.
- **Complementary user entity control (CUEC):** a control a service organization assumes its customer operates, without which the controls in its report may not achieve their objectives.
- **Right to audit:** a contract clause that lets the customer, or an auditor it appoints, examine the vendor's controls and records for the service.

## Check your answers

1. **Access, not data.** kestrel-support has admin rights to Northstar systems, and Tier 1 includes any vendor with admin access, whatever data it holds. Replacing that access with named just-in-time accounts moves Kestrel to Tier 2, as Try it Part 1 shows.
2. **Claims without evidence score zero.** Four of Larkspur's "yes" answers (Q2, Q4, Q5, Q7) had no evidence, so for a Tier 1 vendor they scored 0, and Q6 was partial. survey.example's 94% is self-attested, which measures what the vendor says; Quillfield's 88% has evidence behind every answer.
3. **Scope, period and what was left out.** Any three of: the export API and the Confidentiality category are outside the scope; the period ended 138 days before the review; Tallgrass's data center was carved out; testing found two exceptions, one on removing leavers' access; C-3 has no owner at Northstar.

**Try it answers.**

1. The run printed `V-03 Kestrel Lab Services (FAKE)     Tier 2: jit access` and `review due: 2027-06-10`. **Removing admin access moved Kestrel to Tier 2, on a two-year cycle from its last review.** The data did not change; the access did.
2. The run printed `11/16 points (69%, evidence required)` and `claimed, no evidence: Q4, Q7`. **Evidence turned two claims into points.** The subprocessor list and the independent report are still claims, and patching (Q6) is still partial.
3. The run printed `ISSUE type: Type 1 describes design at one date; it does not test whether controls operated over a period`. **No: Q7 asks for a report covering the last 12 months, and a Type 1 report covers one date.** It is better than nothing for design. Ask when Larkspur's first Type 2 period ends, and keep L-1 on Joe's list like any CUEC.
4. **Not yet: sign only after two clauses change.** One way to write it: "Quillfield's draft gives incident notice in 120 hours against our 72, and returns data in 30 days but gives no written proof of deletion; both must change before signing. We accept reports-only audit rights as exception EX-273-01, expiring 2027-12-31, because Quillfield offers on-site audits to no customer; the compensating control is a current SOC 2 Type 2 each year, a bridge letter for any gap and a quarterly review of CUEC owners. Before signing, ask for a bridge letter from October 1, 2026 to today, because the report period ended 138 days before this review." Asking instead for Tallgrass Cloud's own report, or for the export API to be added to the scope, is also a good answer, as long as you say why.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 27 review; first checked November 7, 2026). The vendors, answers, report summaries, contracts, people and numbers are made-up teaching data, and the scripts are teaching models.

- CISA, [CISA-FBI Guidance for MSPs and their Customers Affected by the Kaseya VSA Supply-Chain Ransomware Attack](https://www.cisa.gov/news-events/alerts/2021/07/04/cisa-fbi-guidance-msps-and-their-customers-affected-kaseya-vsa-supply-chain-ransomware-attack) (July 4, 2021, last revised July 6, 2021): the attack on MSPs and their customers through a Kaseya VSA vulnerability, RMM, and the recommendations for customers.
- U.S. Department of Justice, [Ukrainian Arrested and Charged with Ransomware Attack on Kaseya](https://www.justice.gov/archives/opa/pr/ukrainian-arrested-and-charged-ransomware-attack-kaseya) (November 8, 2021): the July 2 attack, REvil code deployed through a Kaseya product to endpoints on customer networks, and that charges are allegations.
- CISA and partner agencies, [Protecting Against Cyber Threats to Managed Service Providers and their Customers](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-131a) (AA22-131A, May 11, 2022): the co-authoring agencies and the advice to put security measures, incident notice and responsibilities in MSP contracts.
- NIST, [The NIST Cybersecurity Framework (CSF) 2.0](https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final) (CSWP 29, February 26, 2024): the GV.SC category; subcategory text in the lab comes from the pinned OSCAL extract.
- NIST, [SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (Release 5.2.0, August 27, 2025): SA-9, SR-6 and SR-8, quoted in the lab from the pinned OSCAL extract.
- NIST, [SP 800-161 Rev. 1, Cybersecurity Supply Chain Risk Management Practices for Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/161/r1/upd1/final) (May 2022, updated November 1, 2024): the long-form guide to supply chain risk management.
- AICPA and CIMA, [SOC 2 Reporting on an Examination of Controls at a Service Organization Relevant to Security, Availability, Processing Integrity, Confidentiality, or Privacy](https://www.aicpa-cima.com/cpe-learning/publication/soc-2-reporting-on-an-examination-of-controls-at-a-service-organization-relevant-to-security-availability-processing-integrity-confidentiality-or-privacy) (guide, October 2022 edition): what a SOC 2 examination covers and the five categories.
- AICPA and CIMA, [SOC 2 Report Walkthrough](https://www.aicpa-cima.com/cpe-learning/webcast/soc-2-report-walkthrough) (webcast page): report sections, CUECs, complementary subservice organization controls, inclusive versus carve-out methods, exceptions and bridge letters.
- AICPA and CIMA, [2017 Trust Services Criteria (With Revised Points of Focus - 2022)](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) (Assurance Services Executive Committee): the criteria SOC 2 reports use today and the five categories.
- Linford and Co, [What Is an Unqualified Opinion Versus Other Report Opinions?](https://linfordco.com/blog/unqualified-audit-opinion/) (CPA firm article, a secondary source quoting SSAE No. 21): unmodified, qualified, adverse and disclaimer opinions in SOC reports.
- Shared Assessments, [Coming Soon: 2026 SIG Workbook: Key Updates and Enhancements](https://sharedassessments.org/blog/2026-sig-workbook-updates) (July 18, 2025): the Standardized Information Gathering (SIG) questionnaire.
- Cloud Security Alliance, [Cloud Controls Matrix and CAIQ v4.0](https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4) (released June 7, 2021): the CAIQ and the version submitted to the STAR Registry.
- AICPA and CIMA, [System and Organization Controls: SOC Suite of Services](https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2) (topic page, no date shown): the notice about allegations concerning a compliance vendor that offers SOC services, and the advice that SOC services should be thoroughly evaluated.
- AICPA and CIMA, [Proposed 2027 SOC 2 Trust Services Criteria and Description Criteria](https://www.aicpa-cima.com/resources/download/aicpa-exposure-drafts-proposed-2027-soc-2-trust-services-criteria-and-description-criteria) (exposure drafts; the download page was dated November 16, 2026 when read on November 19, 2026; comments through January 15, 2027): proposed revisions to the criteria used in SOC 2 examinations.

---

Previous: [Policies and controls](27-02_policies.md) (Lesson 27.2)

[Module 27 overview](00_Module_overview.md)

Next: [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4)
