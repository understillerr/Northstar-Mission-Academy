# Lesson 27.2: Policies and controls

Module 27: Governance, risk and compliance · about 90 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On August 30, 2021, the U.S. Securities and Exchange Commission sanctioned eight firms registered as broker-dealers, investment advisers or both, in three actions under Regulation S-P's Safeguards Rule. In each case attackers had taken over staff cloud email accounts. At the Cetera firms, more than 60 accounts were taken over between November 2017 and June 2020, exposing personal information of at least 4,388 customers and clients, and none of those accounts were protected in a manner consistent with the firms' own policies. KMS Financial Services did not adopt written policies requiring more security until May 2020, and did not fully implement them until August 2020. The penalties were $300,000, $250,000 and $200,000; the firms settled without admitting or denying the findings.

The chief of the SEC Enforcement Division's Cyber Unit summed it up: "It is not enough to write a policy requiring enhanced security measures if those requirements are not implemented or are only partially implemented, especially in the face of known attacks."

Northstar has an access control policy too. After the November 2026 portal incident, the board's audit committee (FAKE) wants to know whether the controls under it were designed to work and actually worked. This lesson traces Northstar's documents, tests two controls, scans a Linux system against a published baseline, and measures the awareness program.

## Before you start

- Recall directive and compensating controls from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3); Security baseline and CIS Benchmarks from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7); Control effectiveness and Control testing from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9); Control validation from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- Dated exceptions come from [Exceptions, retesting and closure](../18_Vulnerability_management/18-05_remediation-closure.md) (Lesson 18.5) and [Risk registers and treatment](27-01_risk-management.md) (Lesson 27.1); handling a reported phish from [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5).
- Work in WSL2 Ubuntu 24.04 (or the lab guest running Ubuntu 24.04) as an ordinary user: no lesson block needs root. You also need OpenSCAP and the ComplianceAsCode content; installing them needs sudo once (box below). Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2): every output was confirmed there on November 13, 2026, with Python 3.12.3, openscap-scanner 1.3.9+dfsg-1.1ubuntu2 (oscap 1.3.9) and ComplianceAsCode content v0.1.82.

Every person, document, ticket, exception, campaign and staff ID is made up and labeled FAKE. Only the NIST text, the scanner, its content and your scan are real. The scripts are teaching models.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Tell policies, standards, guidelines and SOPs apart, and check that each traces to the next.
- Test a control for design and for operation, and explain why passing one does not prove the other.
- Run a read-only OpenSCAP scan and sort every failure into a finding, an exception or a documented reason.
- Write an evidence record a reviewer can check.
- Measure an awareness program by behavior, not completion.

## Policies, standards and procedures

### The problem

Northstar's Access Control Policy says privileged access must be "appropriate and reviewed." Joe Doe (`jdoe`) can explain the quarterly access review from memory, but not which document sets its scope or who approved it. A control that lives in someone's head cannot be tested or handed over.

### Four kinds of document

No single document is both stable enough for leadership and detailed enough for an administrator, so requirements come in levels, as NIST SP 800-12 Rev. 1 describes.

A **policy** is a short statement, approved by senior management, of what the organization requires and why, and who is responsible. It changes rarely. Northstar's POL-AC says privileged access is limited, approved and reviewed.

A **standard** is a mandatory, specific and checkable requirement that puts a policy into practice. NIST notes that standards are normally compulsory. "MFA for every portal administrator" is a standard: either every administrator has MFA or one does not.

A **guideline** is recommended practice that helps people meet a policy or standard. It allows more than one way to do the job and is not enforced. "Keep shared admin secrets in the approved password manager" is a guideline at Northstar.

A **standard operating procedure (SOP)** is step-by-step instructions for carrying out a standard: who does what, when, and what record it leaves. SP 800-12 calls these procedures and describes them as the most detailed level. (This course already uses "procedure" in its ATT&CK sense from Module 12, so here we say SOP.)

The policy says the organization meant it, the standard says what "done" looks like, and the SOP says how it gets done and where the proof is. NIST SP 800-53 builds this into the first control of most families (AC-1, AT-1, CM-1 and so on). AC-1, Policy and Procedures, asks for a documented access control policy and procedures to implement it (part a), an official who manages them (part b) and reviews at a set frequency and after set events (part c). The worked example below prints parts b and c from the pinned 800-53 Release 5.2.0 extract this lesson uses.

The picture lays out Northstar's documents from the worked example's trace, from each policy through its standards to the procedures that carry them out.

![Northstar's FAKE document tree from the worked example's trace, top to bottom. Three policies: POL-AC, Access Control Policy; POL-AT, Security Awareness Policy; POL-CM, Configuration Management Policy. Under POL-AC the standards STD-IAM-01 MFA for every portal administrator, carried out by SOP-05; STD-IAM-02 service accounts have a named owner and no interactive login; STD-IAM-03 privileged access is reviewed every quarter, carried out by SOP-07; and the guideline GDL-01, keep shared admin secrets in the approved password manager, which is advice and not mandatory. Under POL-AT, STD-AT-01 awareness training and quarterly phishing simulations, carried out by SOP-11. Under POL-CM, STD-LNX-01 Linux servers meet CIS Level 1 Server with documented exceptions, carried out by SOP-09. Policies say what and why, standards make it mandatory and checkable, procedures say how](assets/27-02-documents.svg)

### Traceability

Documents fail as a set. The common failures:

- An orphan: an SOP that implements a standard nobody wrote or that was retired. Nothing above it says why.
- A standard with no SOP: a requirement only on paper. Nobody does it, so nobody can prove it.
- No owner or approver: nobody updates it, and nobody can say it was authorized.
- An overdue review: AC-1 part c expects reviews at a set frequency and after set events. A policy last reviewed before a major incident probably no longer describes reality.

This is the same idea as requirements traceability from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1): follow each item up to what it serves and down to what carries it out.

### Worked example: trace the documents

`docs-FAKE.csv` lists Northstar's 14 documents with their type, owner, approver, last review date and the document each one implements. `trace.py` prints the tree from each policy down, then the findings as of February 15, 2027. `nist.py` prints parts of a control from the extract.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/policies if it is not there yet and work in it
mkdir -p ~/m27lab/policies && cd ~/m27lab/policies
# Write the lesson's extract of NIST SP 800-53 controls (labels, titles, baselines, statement parts)
cat > nist-extract.json <<'EOF'
{
 "note": "Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "5.2.0",
 "items": [
  {
   "id": "ac-1",
   "label": "AC-1",
   "family": "ac",
   "title": "Policy and Procedures",
   "enhancement_of": null,
   "statement": [
    "a. Develop, document, and disseminate to [Assignment: organization-defined personnel or roles]:",
    "  1. [Selection (one or more): organization-level; mission/business process-level; system-level] access control policy that:",
    "    (a) Addresses purpose, scope, roles, responsibilities, management commitment, coordination among organizational entities, and compliance; and",
    "    (b) Is consistent with applicable laws, executive orders, directives, regulations, policies, standards, and guidelines; and",
    "  2. Procedures to facilitate the implementation of the access control policy and the associated access controls;",
    "b. Designate an [Assignment: organization-defined official] to manage the development, documentation, and dissemination of the access control policy and procedures; and",
    "c. Review and update the current access control:",
    "  1. Policy [Assignment: organization-defined frequency] and following [Assignment: organization-defined events] ; and",
    "  2. Procedures [Assignment: organization-defined frequency] and following [Assignment: organization-defined events]."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH",
    "PRIVACY"
   ]
  },
  {
   "id": "at-2",
   "label": "AT-2",
   "family": "at",
   "title": "Literacy Training and Awareness",
   "enhancement_of": null,
   "statement": [
    "a. Provide security and privacy literacy training to system users (including managers, senior executives, and contractors):",
    "  1. As part of initial training for new users and [Assignment: organization-defined frequency] thereafter; and",
    "  2. When required by system changes or following [Assignment: organization-defined events];",
    "b. Employ the following techniques to increase the security and privacy awareness of system users [Assignment: organization-defined awareness techniques];",
    "c. Update literacy training and awareness content [Assignment: organization-defined frequency] and following [Assignment: organization-defined events] ; and",
    "d. Incorporate lessons learned from internal or external security incidents or breaches into literacy training and awareness techniques."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH",
    "PRIVACY"
   ]
  },
  {
   "id": "at-2.1",
   "label": "AT-2(1)",
   "family": "at",
   "title": "Practical Exercises",
   "enhancement_of": "at-2",
   "statement": [
    "Provide practical exercises in literacy training that simulate events and incidents."
   ],
   "baselines": []
  },
  {
   "id": "at-2.3",
   "label": "AT-2(3)",
   "family": "at",
   "title": "Social Engineering and Mining",
   "enhancement_of": "at-2",
   "statement": [
    "Provide literacy training on recognizing and reporting potential and actual instances of social engineering and social mining."
   ],
   "baselines": [
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "cm-6",
   "label": "CM-6",
   "family": "cm",
   "title": "Configuration Settings",
   "enhancement_of": null,
   "statement": [
    "a. Establish and document configuration settings for components employed within the system that reflect the most restrictive mode consistent with operational requirements using [Assignment: organization-defined common secure configurations];",
    "b. Implement the configuration settings;",
    "c. Identify, document, and approve any deviations from established configuration settings for [Assignment: organization-defined system components] based on [Assignment: organization-defined operational requirements] ; and",
    "d. Monitor and control changes to the configuration settings in accordance with organizational policies and procedures."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "ca-2",
   "label": "CA-2",
   "family": "ca",
   "title": "Control Assessments",
   "enhancement_of": null,
   "statement": [
    "a. Select the appropriate assessor or assessment team for the type of assessment to be conducted;",
    "b. Develop a control assessment plan that describes the scope of the assessment including:",
    "  1. Controls and control enhancements under assessment;",
    "  2. Assessment procedures to be used to determine control effectiveness; and",
    "  3. Assessment environment, assessment team, and assessment roles and responsibilities;",
    "c. Ensure the control assessment plan is reviewed and approved by the authorizing official or designated representative prior to conducting the assessment;",
    "d. Assess the controls in the system and its environment of operation [Assignment: organization-defined assessment frequency] to determine the extent to which the controls are implemented correctly, operating as intended, and producing the desired outcome with respect to meeting established security and privacy requirements;",
    "e. Produce a control assessment report that document the results of the assessment; and",
    "f. Provide the results of the control assessment to [Assignment: organization-defined individuals or roles]."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH",
    "PRIVACY"
   ]
  }
 ]
}
EOF
# Write nist.py: prints one control from the extract with the statement parts you ask for
cat > nist.py <<'EOF'
"""Print one control from the lesson's NIST SP 800-53 extract: label, title, baselines and the statement parts asked for."""
import json, sys
c = next(x for x in json.load(open('nist-extract.json'))['items'] if x['id'] == sys.argv[1])
parts = sys.argv[2:]
print('%s %s (baselines: %s)' % (c['label'], c['title'], ', '.join(c['baselines']) or 'none'))
show = False
for line in c['statement']:
    if not line.startswith(' '):
        show = not parts or line.split('.')[0] in parts
    if show:
        print('  ' + line)
EOF
# Write the FAKE document list: each policy, standard and SOP with its parent, owner, approver and review dates
cat > docs-FAKE.csv <<'EOF'
id,type,title,owner,approved_by,last_review,review_months,implements
POL-AC,policy,Access Control Policy,pwalsh,audit committee (FAKE),2025-01-20,12,
POL-AT,policy,Security Awareness Policy,pwalsh,audit committee (FAKE),2026-12-01,12,
POL-CM,policy,Configuration Management Policy,pwalsh,audit committee (FAKE),2026-06-02,12,
GDL-01,guideline,Keep shared admin secrets in the approved password manager,jdoe,pwalsh,2026-03-01,24,POL-AC
STD-AT-01,standard,Awareness training at hire and yearly; phishing simulation each quarter,pwalsh,pwalsh,2026-12-01,12,POL-AT
STD-IAM-01,standard,MFA for every portal administrator,jdoe,pwalsh,2026-11-20,12,POL-AC
STD-IAM-02,standard,Service accounts have a named owner and no interactive login,jdoe,pwalsh,2026-11-20,12,POL-AC
STD-IAM-03,standard,Privileged access is reviewed every quarter,pwalsh,pwalsh,2026-11-20,12,POL-AC
STD-LNX-01,standard,Linux servers meet CIS Level 1 Server with documented exceptions,jdoe,pwalsh,2026-12-10,12,POL-CM
SOP-05,sop,Enroll and check MFA for portal administrators,jdoe,pwalsh,2026-11-22,12,STD-IAM-01
SOP-07,sop,Quarterly access review steps,jdoe,pwalsh,2026-11-25,12,STD-IAM-03
SOP-09,sop,Linux hardening scan and exception log,jdoe,pwalsh,2026-12-12,12,STD-LNX-01
SOP-11,sop,Handle reported phishing,jlee,pwalsh,2026-12-05,12,STD-AT-01
SOP-12,sop,Portal export cleanup,jdoe,,2025-08-14,12,STD-DATA-04
EOF
# Write trace.py: reports missing parents, standards with no SOP, missing owners or approvers and overdue reviews
cat > trace.py <<'EOF'
"""Policy, standard and SOP traceability check (teaching model). Reads docs-FAKE.csv and reports, as of a date:
documents whose parent is missing, standards with no SOP, missing owner or approver, and overdue reviews.
Usage: trace.py [YYYY-MM-DD]   (default 2027-02-15)"""
import csv, datetime, sys
AS_OF = datetime.date.fromisoformat(sys.argv[1] if len(sys.argv) > 1 else '2027-02-15')
PARENT = {'standard': 'policy', 'guideline': 'policy', 'sop': 'standard'}
docs = sorted(csv.DictReader(open('docs-FAKE.csv')), key=lambda d: d['id'])
by = {d['id']: d for d in docs}

def review_due(d):
    y, m, day = map(int, d['last_review'].split('-'))
    m += int(d['review_months'])
    return datetime.date(y + (m - 1) // 12, (m - 1) % 12 + 1, day)

def tree(parent, depth):
    for d in docs:
        if d['implements'] == parent:
            print('%s%-11s %-9s %s' % ('  ' * depth, d['id'], d['type'], d['title']))
            tree(d['id'], depth + 1)

tree('', 0)
findings = []
for d in docs:
    want = PARENT.get(d['type'])
    if want and d['implements'] not in by:
        findings.append(('ORPHAN', d['id'], 'implements %s, which does not exist' % d['implements']))
    elif want and by[d['implements']]['type'] != want:
        findings.append(('WRONG-PARENT', d['id'], 'a %s must implement a %s' % (d['type'], want)))
    if d['type'] == 'standard' and not any(x['implements'] == d['id'] and x['type'] == 'sop' for x in docs):
        findings.append(('NO-SOP', d['id'], 'mandatory standard with no procedure that carries it out'))
    for field, code in (('owner', 'NO-OWNER'), ('approved_by', 'NO-APPROVER')):
        if not d[field]:
            findings.append((code, d['id'], 'no %s recorded' % code[3:].lower()))
    if review_due(d) < AS_OF:
        findings.append(('REVIEW-OVERDUE', d['id'], 'review was due %s' % review_due(d)))
print('findings as of %s:' % AS_OF)
for f in findings:
    print('  %-14s %-11s %s' % f)
print('%d documents checked, %d findings' % (len(docs), len(findings)))
EOF
# Print control AC-1 with statement parts b and c
python3 nist.py ac-1 b c
# Run the traceability check on docs-FAKE.csv as of the default date, 2027-02-15
python3 trace.py
)
```
```text
AC-1 Policy and Procedures (baselines: LOW, MODERATE, HIGH, PRIVACY)
  b. Designate an [Assignment: organization-defined official] to manage the development, documentation, and dissemination of the access control policy and procedures; and
  c. Review and update the current access control:
    1. Policy [Assignment: organization-defined frequency] and following [Assignment: organization-defined events] ; and
    2. Procedures [Assignment: organization-defined frequency] and following [Assignment: organization-defined events].
POL-AC      policy    Access Control Policy
  GDL-01      guideline Keep shared admin secrets in the approved password manager
  STD-IAM-01  standard  MFA for every portal administrator
    SOP-05      sop       Enroll and check MFA for portal administrators
  STD-IAM-02  standard  Service accounts have a named owner and no interactive login
  STD-IAM-03  standard  Privileged access is reviewed every quarter
    SOP-07      sop       Quarterly access review steps
POL-AT      policy    Security Awareness Policy
  STD-AT-01   standard  Awareness training at hire and yearly; phishing simulation each quarter
    SOP-11      sop       Handle reported phishing
POL-CM      policy    Configuration Management Policy
  STD-LNX-01  standard  Linux servers meet CIS Level 1 Server with documented exceptions
    SOP-09      sop       Linux hardening scan and exception log
findings as of 2027-02-15:
  REVIEW-OVERDUE POL-AC      review was due 2026-01-20
  ORPHAN         SOP-12      implements STD-DATA-04, which does not exist
  NO-APPROVER    SOP-12      no approver recorded
  REVIEW-OVERDUE SOP-12      review was due 2026-08-14
  NO-SOP         STD-IAM-02  mandatory standard with no procedure that carries it out
14 documents checked, 5 findings
```

The tree looks complete until you read the findings. POL-AC, the policy behind every access control, was due for review on January 20, 2026, more than nine months before the incident. STD-IAM-02, the service account standard, has no SOP: nobody is assigned to check that service accounts such as svc-backup1, the backup job's account, have an owner and are still used. Jordan opens ticket OPS-2710 for Joe to confirm both for svc-backup1 by February 26. SOP-12 is an orphan with no approver: it implements STD-DATA-04, which does not exist, so Joe may be deleting exports under a rule nobody approved. GDL-01 has no SOP either, and correctly is not flagged, because a guideline is not mandatory. One limit of the teaching script: `review_due` adds the months by hand and keeps the day, so a last review on the 31st followed by a shorter month would stop with a ValueError; the FAKE dates avoid that, a real tool must not.

### Check your understanding

1. A colleague asks why the script flagged STD-IAM-02 for having no SOP but not GDL-01. Explain the difference.
2. SOP-12 has an owner and Joe follows it, yet the check flagged it. Explain the two problems and why an auditor cares.

## Control design and operation

### The problem

A complete document chain proves nothing about whether a control works. Jordan Lee (`jlee`) has to test STD-IAM-03, the quarterly review of privileged access, and STD-LNX-01, "Linux servers meet CIS Level 1 Server with documented exceptions." For each, the audit committee asks two questions: would it work as written, and did it actually run?

### Objectives, owners and two kinds of effectiveness

Start with the **control objective**: the result a control must achieve, stated so it can be tested. For STD-IAM-03: "only privileged access that is still needed and approved remains on portal01 and the LIMS." Every test traces back to that sentence. Then name the **control owner**: the person accountable for the control being designed, operated and fixed when it fails. Pat Walsh (`pwalsh`) owns STD-IAM-03; Joe operates it through SOP-07, and owner and operator should be different people.

Control effectiveness, from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9), splits into two tests that auditors keep separate. The Public Company Accounting Oversight Board's standard AS 2201 describes them for financial controls; the split works for security too:

- **Design effectiveness** is whether the control, as designed, would meet its objective if operated as described by people with the authority and competence to do it. Test it by reading the documents, asking the people involved, and walking one example through.
- **Operating effectiveness** is whether the control actually ran as designed, by people with the authority and competence to run it. Test it by inspecting records of each instance in the period, observing, or re-performing it.

Perfect operation cannot rescue a bad design, and a good design that ran in one quarter of four protected the organization for one quarter. NIST's CA-2 (Control Assessments) asks for the same thing in its own words: assess whether controls are "implemented correctly, operating as intended, and producing the desired outcome."

### Evidence records

Evidence that cannot be checked is an opinion. In this module, every lab that produces evidence ends with an **evidence record**: a file written at collection time that states the control and objective, the scope (system, population, period), when and by whom, the tool and version, the exact command, each output file with its sha256 hash, the result in numbers, exceptions with compensating controls and expiry, known limits, and the reviewer's decision. [Audits and metrics](27-06_audits.md) (Lesson 27.6) grades records like these.

The scripts write the record as JSON. The printed view shows `<set at run time>` for values that change every run (real time, account, hashes of files that embed a timestamp), and shortens the other hashes to their first 16 hex characters; the file holds them in full. Sign-off times are FAKE.

### Worked example: design review, then operating test

`design.py` checks each requirement of STD-IAM-03 against what SOP-07 says. `optest.py` tests every expected 2026 instance (two systems, four quarters) against the filed evidence. `record-access.py` writes EV-272-01.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Write the FAKE standard STD-IAM-03 and its requirements
cat > std-iam-03-FAKE.json <<'EOF'
{"id": "STD-IAM-03", "title": "Privileged access is reviewed every quarter", "owner": "pwalsh",
 "objective": "Only privileged access that is still needed and approved remains on portal01 and the LIMS",
 "requirements": [
  {"id": "R1", "check": "scope", "text": "covers every privileged account on portal01 and the LIMS, service accounts included"},
  {"id": "R2", "check": "deadline", "text": "runs every quarter with a deadline"},
  {"id": "R3", "check": "independence", "text": "nobody reviews access they hold themselves"},
  {"id": "R4", "check": "removal", "text": "access no longer needed is removed within 10 days"},
  {"id": "R5", "check": "retention", "text": "review evidence is kept for 3 years"}]}
EOF
# Write the FAKE procedure SOP-07, the quarterly access review that should carry out STD-IAM-03
cat > sop-07-FAKE.json <<'EOF'
{"id": "SOP-07", "implements": "STD-IAM-03", "owner": "jdoe",
 "scope": ["portal01 administrator accounts held by people", "LIMS administrator accounts held by people"],
 "due_days_after_quarter": 15,
 "self_review_allowed": false,
 "self_review_rule": "an account held by the system owner is reviewed by pwalsh",
 "removal_days": 10,
 "evidence": "signed review sheet and closed removal tickets in the GRC share",
 "retention_years": null}
EOF
# Write the FAKE evidence of each 2026 quarterly access review
cat > access-review-evidence-FAKE.csv <<'EOF'
quarter,system,reviewed_on,reviewer,reviewer_holds_access,removals_approved,removals_done,last_removal_on
2026-Q1,portal01,2026-04-08,pwalsh,n,1,1,2026-04-10
2026-Q1,lims,2026-04-09,dana,n,0,0,
2026-Q2,portal01,2026-07-06,pwalsh,n,0,0,
2026-Q3,portal01,2026-10-12,jdoe,y,0,0,
2026-Q3,lims,2026-10-30,dana,n,1,1,2026-11-02
2026-Q4,portal01,2027-01-09,pwalsh,n,2,1,2027-01-12
2026-Q4,lims,2027-01-12,dana,n,0,0,
EOF
# Write design.py: checks whether SOP-07, as written, meets each requirement of STD-IAM-03 (documents only)
cat > design.py <<'EOF'
"""Design review (teaching model): does SOP-07, as written, meet each requirement of STD-IAM-03?
Reads only the documents. It says nothing about whether the reviews actually happened."""
import json
std = json.load(open('std-iam-03-FAKE.json'))
sop = json.load(open('sop-07-FAKE.json'))
checks = {
    'scope': (any('service' in s for s in sop['scope']), 'scope: ' + '; '.join(sop['scope'])),
    'deadline': (sop['due_days_after_quarter'] is not None, 'done within %s days after each quarter' % sop['due_days_after_quarter']),
    'independence': (sop['self_review_allowed'] is False, sop['self_review_rule']),
    'removal': (sop['removal_days'] is not None and sop['removal_days'] <= 10, 'removals within %s days' % sop['removal_days']),
    'retention': ((sop['retention_years'] or 0) >= 3, 'keeps: %s; retention: %s' % (sop['evidence'], sop['retention_years'] or 'not stated')),
}
out = ['design review: %s against %s' % (sop['id'], std['id']), 'control objective: ' + std['objective']]
met = []
for r in std['requirements']:
    ok, says = checks[r['check']]
    met += [r['id']] if ok else []
    out.append('  %s %-5s %s' % (r['id'], 'MEETS' if ok else 'GAP', r['text']))
    out.append('           SOP says: %s' % says)
gaps = [r['id'] for r in std['requirements'] if r['id'] not in met]
out.append('design: %d of %d requirements met; gaps: %s' % (len(met), len(std['requirements']), ', '.join(gaps) or 'none'))
open('design-result.txt', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
EOF
# Write optest.py: tests whether each 2026 quarterly review really happened as SOP-07 says
cat > optest.py <<'EOF'
"""Operating test (teaching model): did each quarterly review in 2026 happen as SOP-07 says?
Population: 4 quarters x 2 systems. Tests: evidence exists, done by the deadline, reviewer did not hold
the access reviewed, every approved removal done within 10 days."""
import csv, datetime, json
sop = json.load(open('sop-07-FAKE.json'))
D = datetime.date.fromisoformat
QEND = {'2026-Q1': D('2026-03-31'), '2026-Q2': D('2026-06-30'), '2026-Q3': D('2026-09-30'), '2026-Q4': D('2026-12-31')}
rows = {(r['quarter'], r['system']): r for r in csv.DictReader(open('access-review-evidence-FAKE.csv'))}
out, passed, failed = ['operating test of SOP-07 for 2026 (as filed in the GRC share, FAKE)'], 0, 0
for q in sorted(QEND):
    for system in ('lims', 'portal01'):
        r, problems = rows.get((q, system)), []
        if r is None:
            problems.append('no evidence filed')
        else:
            due, done = QEND[q] + datetime.timedelta(days=sop['due_days_after_quarter']), D(r['reviewed_on'])
            if done > due:
                problems.append('late: done %s, due %s' % (done, due))
            if r['reviewer_holds_access'] == 'y':
                problems.append('self-review: %s reviewed access they hold' % r['reviewer'])
            if int(r['removals_done']) < int(r['removals_approved']):
                problems.append('removal open: %s of %s approved removals done' % (r['removals_done'], r['removals_approved']))
            elif r['last_removal_on'] and D(r['last_removal_on']) > done + datetime.timedelta(days=sop['removal_days']):
                problems.append('removal late')
        passed, failed = passed + (not problems), failed + bool(problems)
        out.append('  %s %-8s %s' % (q, system, 'PASS' if not problems else 'FAIL ' + '; '.join(problems)))
out.append('operating: %d instances expected, %d with evidence, %d passed every test, %d failed'
           % (passed + failed, len(rows), passed, failed))
open('optest-result.txt', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
EOF
# Write evrecord.py: shared code that writes an evidence record as JSON and prints a stable view of it
cat > evrecord.py <<'EOF'
"""Write an evidence record (Module 27 format) as JSON and print a stable view of it.
Values that change on every run are written to the file but printed as <set at run time>:
the real collection time, who ran it, and the sha256 of outputs that embed a timestamp."""
import datetime, hashlib, json, os, pwd
RUN = '<set at run time>'
ORDER = ['evidence_id', 'control', 'objective', 'scope', 'collected_utc', 'collected_by', 'tool', 'command',
         'outputs', 'result', 'exceptions', 'limits', 'reviewer']

def sha256(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()

def write(path, rec, outputs, volatile=()):
    rec = dict(rec)
    rec['collected_utc'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    rec['collected_by'] = '%s (uid %d)' % (pwd.getpwuid(os.geteuid()).pw_name, os.geteuid())
    rec['outputs'] = [{'file': f, 'sha256': sha256(f)} for f in outputs]
    rec = {k: rec[k] for k in ORDER}
    with open(path, 'w') as f:
        json.dump(rec, f, indent=1)
        f.write('\n')
    print('evidence record %s (printed view; %s marks values that change on every run)' % (path, RUN))
    for k, v in rec.items():
        if k in ('collected_utc', 'collected_by'):
            v = RUN
        elif k == 'scope':
            v = ['%s: %s' % kv for kv in v.items()]
        elif k == 'outputs':
            v = ['%s sha256 %s' % (o['file'], RUN if o['file'] in volatile else o['sha256'][:16]) for o in v]
        elif k == 'result':
            v = ', '.join('%s %s' % kv for kv in v.items())
        elif k == 'exceptions':
            v = [x for e in v for x in ('%s %s, expires %s' % (e['id'], e['item'], e['expires']),
                                        '  compensating control: ' + e['compensating_control'])] or 'none'
        elif k == 'reviewer':
            v = '%s: %s (signed %s)' % (v['name'], v['decision'], v['signed_utc'])
        for i, line in enumerate(v if isinstance(v, list) else [v]):
            print('  %-13s %s' % (k if i == 0 else '', line))
EOF
# Write record-access.py: evidence record EV-272-01 for the design review and operating test
cat > record-access.py <<'EOF'
"""Evidence record EV-272-01 (FAKE) for the design review and operating test of STD-IAM-03."""
import sys
import evrecord
d = open('design-result.txt').read().splitlines()[-1].split(': ', 1)[1].split(';')[0]
o = open('optest-result.txt').read().splitlines()[-1].split()
evrecord.write('ev-272-01.json', {
    'evidence_id': 'EV-272-01 (FAKE)',
    'control': 'STD-IAM-03 quarterly review of privileged access, carried out by SOP-07',
    'objective': 'Only privileged access that is still needed and approved remains on portal01 and the LIMS',
    'scope': {'system': 'portal01 and LIMS privileged roles', 'population': '8 quarterly reviews (4 quarters x 2 systems)',
              'period': '2026-01-01 to 2026-12-31'},
    'tool': 'design.py and optest.py (lesson scripts), Python %d.%d.%d' % sys.version_info[:3],
    'command': 'python3 design.py; python3 optest.py',
    'result': {'design': d, 'operating': '%s of %s instances passed' % (o[7], o[1])},
    'exceptions': [],
    'limits': ['evidence is what was filed in the GRC share; removals were not re-checked in the systems',
               'service accounts were outside the review scope, so this test says nothing about them'],
    'reviewer': {'name': 'pwalsh', 'decision': 'accepted; control not effective in 2026, gaps go to the risk register',
                 'signed_utc': '2027-02-16T17:00:00Z (FAKE)'},
}, ['std-iam-03-FAKE.json', 'sop-07-FAKE.json', 'access-review-evidence-FAKE.csv', 'design-result.txt', 'optest-result.txt'])
EOF
# Run the design review
python3 design.py
# Run the operating test over the 8 reviews (4 quarters x 2 systems)
python3 optest.py
# Write evidence record EV-272-01 and print its stable view
python3 record-access.py
)
```
```text
design review: SOP-07 against STD-IAM-03
control objective: Only privileged access that is still needed and approved remains on portal01 and the LIMS
  R1 GAP   covers every privileged account on portal01 and the LIMS, service accounts included
           SOP says: scope: portal01 administrator accounts held by people; LIMS administrator accounts held by people
  R2 MEETS runs every quarter with a deadline
           SOP says: done within 15 days after each quarter
  R3 MEETS nobody reviews access they hold themselves
           SOP says: an account held by the system owner is reviewed by pwalsh
  R4 MEETS access no longer needed is removed within 10 days
           SOP says: removals within 10 days
  R5 GAP   review evidence is kept for 3 years
           SOP says: keeps: signed review sheet and closed removal tickets in the GRC share; retention: not stated
design: 3 of 5 requirements met; gaps: R1, R5
operating test of SOP-07 for 2026 (as filed in the GRC share, FAKE)
  2026-Q1 lims     PASS
  2026-Q1 portal01 PASS
  2026-Q2 lims     FAIL no evidence filed
  2026-Q2 portal01 PASS
  2026-Q3 lims     FAIL late: done 2026-10-30, due 2026-10-15
  2026-Q3 portal01 FAIL self-review: jdoe reviewed access they hold
  2026-Q4 lims     PASS
  2026-Q4 portal01 FAIL removal open: 1 of 2 approved removals done
operating: 8 instances expected, 7 with evidence, 4 passed every test, 4 failed
evidence record ev-272-01.json (printed view; <set at run time> marks values that change on every run)
  evidence_id   EV-272-01 (FAKE)
  control       STD-IAM-03 quarterly review of privileged access, carried out by SOP-07
  objective     Only privileged access that is still needed and approved remains on portal01 and the LIMS
  scope         system: portal01 and LIMS privileged roles
                population: 8 quarterly reviews (4 quarters x 2 systems)
                period: 2026-01-01 to 2026-12-31
  collected_utc <set at run time>
  collected_by  <set at run time>
  tool          design.py and optest.py (lesson scripts), Python 3.12.3
  command       python3 design.py; python3 optest.py
  outputs       std-iam-03-FAKE.json sha256 f509f11d9a06d59a
                sop-07-FAKE.json sha256 b778bf96516f1f2a
                access-review-evidence-FAKE.csv sha256 135257dfe82634c9
                design-result.txt sha256 7b7a5eeb7f06290f
                optest-result.txt sha256 43e2632fd5395ea2
  result        design 3 of 5 requirements met, operating 4 of 8 instances passed
  exceptions    none
  limits        evidence is what was filed in the GRC share; removals were not re-checked in the systems
                service accounts were outside the review scope, so this test says nothing about them
  reviewer      pwalsh: accepted; control not effective in 2026, gaps go to the risk register (signed 2027-02-16T17:00:00Z (FAKE))
```

The design review found two gaps. SOP-07 covers only accounts held by people, so a privileged service account is never reviewed, though the standard puts service accounts in scope. And it sets no retention period, so the proof may be gone before an auditor asks. Perfect execution of SOP-07 would still miss both. One teaching shortcut: design.py counts R1 as met if any scope line contains the word "service", so a line such as "no service accounts" would wrongly pass. A real design review reads what the SOP says, not a keyword.

The operating test failed four of eight instances. The Q2 LIMS review left no evidence, so for an auditor it did not happen. The Q3 LIMS review was 15 days late. In Q3, Joe reviewed the portal administrator group he belongs to, which the SOP forbids. In Q4, one of two approved removals is still open. The record states its limit: the test read what was filed, not the systems.

That last line is more than a failed instance. Someone decided on January 9 that an account should lose its administrator right on portal01, and five weeks later no record says it did. Pat follows it up on the day of the test:

1. Look in the review's list and in the portal01 administrator group: whose access is it, and does it still work? Before anything changes, save the group's member list, the account's open sessions and its sign-in log.
2. If it does, have Joe take the right away today and end the account's open sessions. Then look at the group again.
3. Check what the account did on portal01 since the right was last needed, and at least since January 9.
4. If anything in that use has no explanation, stop treating it as a late ticket. It goes to the incident lead, with the records from step 1.

### Automated configuration checks: SCAP and OpenSCAP

STD-LNX-01 points at a security baseline, and checking hundreds of settings by hand does not scale. The **Security Content Automation Protocol (SCAP)** is NIST's suite of specifications that standardize the format and names used to communicate software flaw and security configuration information, both to machines and to people. SP 800-126 Rev. 3 (February 2018) defines SCAP 1.3, the version of the data stream this lesson scans (`oscap info` reports `Version: 1.3`); NIST published SCAP 1.4 in SP 800-126 Rev. 4 on June 8, 2026, and its SCAP page now calls 1.4 the current final release. A SCAP data stream bundles the checklist (Extensible Configuration Checklist Description Format, XCCDF: rules, profiles, results), the machine checks behind each rule (Open Vulnerability and Assessment Language, OVAL), and references such as CIS recommendation numbers and 800-53 controls.

CIS is the Center for Internet Security, a nonprofit that publishes CIS Benchmarks, consensus configuration guides for one product each. A benchmark groups its settings into profiles. In CIS's words, Level 1 is "a base recommendation that can be implemented fairly promptly" without an extensive performance impact; Level 2 is defense in depth for environments where security is paramount, and can hurt the organization if not implemented appropriately. Each comes in a Server and a Workstation version. In a SCAP data stream a profile is the named selection of rules a scan checks; rules of the benchmark outside it are reported as `notselected`.

OpenSCAP's `oscap` is a free SCAP scanner. The content comes from the ComplianceAsCode project, formerly SCAP Security Guide (SSG). Two honest notes. SSG 0.1.82's Ubuntu 24.04 profile is aligned to CIS benchmark v1.0.0, while CIS now lists v2.0.0, and it is a community implementation, not CIS's own CIS-CAT tool. And `oscap xccdf eval --remediate` runs fix scripts for failed rules; its manual says to use it only with trusted content and at your own risk. This lesson never uses it: the scan only reads.

> Box: installing the scanner and content. You do this once, with sudo; no lesson block installs anything.

Ubuntu 24.04 ships the scanner as openscap-scanner 1.3.9+dfsg-1.1ubuntu2 in the universe component. The second line installs `unzip`, which the content step needs; skip it if `unzip` is already there.

The next block changes the system: it needs internet and your sudo password, and is for WSL2 or the lab guest only. On the test system everything was already installed.

**Linux**
```
# Install the OpenSCAP scanner
sudo apt install openscap-scanner
# Install unzip
sudo apt install unzip
```

Ubuntu's own `ssg-*` packages for noble are 0.1.71, and in the authoring check their content stopped at Ubuntu 22.04, so take the content from the ComplianceAsCode v0.1.82 release on GitHub (September 1, 2026, still the newest release on November 13, 2026). The ZIP is about 183 MB and unpacks to about 2.2 GB. The `.sha512` file holds one line: the hash, two spaces and the file name. That is the format `sha512sum -c` reads: it prints `scap-security-guide-0.1.82.zip: OK` when the download matches and `FAILED` when it does not, and the `&&` runs the unzip only after an OK. The block downloads into a new folder, ~/ssg-download.

The next block changes the system: it needs internet and your sudo password, and is for WSL2 or the lab guest only. On the test system everything was already installed.

**Linux**
```
# Make a folder for the download and go there
mkdir -p ~/ssg-download && cd ~/ssg-download
# Download the SCAP Security Guide
curl -fLO https://github.com/ComplianceAsCode/content/releases/download/v0.1.82/scap-security-guide-0.1.82.zip
# Download its published checksum
curl -fLO https://github.com/ComplianceAsCode/content/releases/download/v0.1.82/scap-security-guide-0.1.82.zip.sha512
# Check the zip, and unpack it into /opt only if it matches
sha512sum -c scap-security-guide-0.1.82.zip.sha512 && sudo unzip -q scap-security-guide-0.1.82.zip -d /opt
```

To keep only the file this lesson uses (about 13 MB), run this line in ~/ssg-download instead of the block's last line. It changes the system and needs your sudo password, but no internet, because the zip is already downloaded. It is for WSL2 or the lab guest only.

**Linux**
```
# Check the zip, and unpack only the Ubuntu 24.04 file into /opt if it matches
sha512sum -c scap-security-guide-0.1.82.zip.sha512 && sudo unzip -q scap-security-guide-0.1.82.zip 'scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml' -d /opt
```

`oscap info /opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml` then lists five profiles: four CIS Ubuntu Linux 24.04 LTS Benchmark profiles (Level 1 and Level 2, each for Server and Workstation) and 'Canonical Ubuntu 24.04 LTS Security Technical Implementation Guide (STIG) V1R5'. Without sudo or network access you cannot install them: read the scan worked example and its output, skip Try it part 2, and do everything else.

### Worked example: scan against the standard

The block scans your own distro with the CIS Level 1 Server profile as an ordinary user (about 15 seconds), `classify.py` matches every failed rule against Jordan's triage file, `fail-decisions-FAKE.csv`, and `record-scan.py` writes EV-272-02. If `oscap` is missing, the block prints `oscap not found: install openscap-scanner first (see the box above)` and stops. If the data stream is not at that path (Ubuntu's ssg-* 0.1.71 packages do not put it there), it prints `data stream not found: /opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml (see the box above)` and stops. Either way it stops before it writes the triage file, the exception, classify.py and record-scan.py, so Try it part 2 has no classify.py and no results to read. The awareness example further down does not need them.

The triage file was written for WSL2. On a stock Ubuntu 24.04 VM or desktop, such as the lab guest, your fail list will differ, and classify.py cannot tell: it prints the class from the file, not whether the reason is true on your system. Read each line yourself:

- A failed rule with no line in the file prints as `UNCLASSIFIED`. Treat it as a finding until you have written your own reason in your notes. A system with a kernel package also evaluates sysctl, kernel module and SSH server rules, so expect more of these.
- An `ENVIRONMENT` or `RESCAN` line whose reason is not true on your system is a finding too. For example, with a GRUB bootloader `grub2_enable_apparmor` is a real check: if it fails, it is a gap, not WSL.
- A rule that has a line in the file but did not fail prints after the list as `decision on file but rule now pass: RULE` (or `now notapplicable`). With AppArmor enabled, for example, the AppArmor rules may pass. That line means the decision is stale and should be closed, not kept.
- record-scan.py writes WSL2 facts into the record's scope and limits. On another system those lines are wrong; say so in your own notes when you read the record.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Path of the SCAP data stream (the benchmark content) for Ubuntu 24.04
DS=/opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml
# The profile inside it to scan against: CIS Level 1 Server
PROFILE=xccdf_org.ssgproject.content_profile_cis_level1_server
# Stop with a message if the oscap scanner is not installed
command -v oscap > /dev/null || { echo "oscap not found: install openscap-scanner first (see the box above)"; exit 1; }
# Stop with a message if the data stream file is missing or unreadable
[ -r "$DS" ] || { echo "data stream not found: $DS (see the box above)"; exit 1; }
# Print the first line of oscap's version output
echo "$(oscap --version | head -1)"
# Start the saved exit code at 0
rc=0
# Scan this system with the profile, save results.xml and the screen output in two files; keep oscap's exit code in rc
oscap xccdf eval --profile "$PROFILE" --results results.xml "$DS" > scan-stdout.txt 2> scan-stderr.txt || rc=$?
# Print oscap's exit code
echo "oscap exit code: $rc"
# Exit code 0 (all passed) or 2 (some rules failed) means the scan ran; anything else means it failed, so stop
[ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || { echo "the scan itself failed; read scan-stderr.txt"; exit 1; }
# Write jlee's FAKE triage file: a decision and reason for each rule expected to fail
cat > fail-decisions-FAKE.csv <<'EOF'
rule,class,ref,expires,note
accounts_root_path_dirs_no_write,RESCAN,PATH,,the rule reads the scanner's own PATH; WSL adds Windows folders to it
accounts_umask_etc_bashrc,FINDING,FND-27-01,,default umask in /etc/bash.bashrc
accounts_umask_etc_profile,FINDING,FND-27-01,,default umask in /etc/profile
all_apparmor_profiles_in_enforce_complain_mode,ENVIRONMENT,WSL,,AppArmor is off in the WSL kernel
file_permission_user_init_files,FINDING,FND-27-02,,user start-up files more permissive than 0740
firewall_single_service_active,EXCEPTION,EXC-27-004,2027-05-31,no host firewall in the distro; see the exception
grub2_enable_apparmor,ENVIRONMENT,WSL,,no GRUB: Windows starts the WSL kernel
mount_option_dev_shm_nodev,ENVIRONMENT,WSL,,rule also needs a /dev/shm line in /etc/fstab; WSL mounts /dev/shm itself
mount_option_dev_shm_noexec,ENVIRONMENT,WSL,,rule also needs a /dev/shm line in /etc/fstab; WSL mounts /dev/shm itself
mount_option_dev_shm_nosuid,ENVIRONMENT,WSL,,rule also needs a /dev/shm line in /etc/fstab; WSL mounts /dev/shm itself
nftables_ensure_default_deny_policy,EXCEPTION,EXC-27-004,2027-05-31,nftables installed for the network labs; no ruleset loaded on the distro; see the exception
nftables_rules_permanent,EXCEPTION,EXC-27-004,2027-05-31,nftables installed for the network labs; no ruleset loaded on the distro; see the exception
no_dirs_unowned_by_root,RESCAN,PATH,,the rule reads the scanner's own PATH; WSL adds Windows folders to it
no_invalid_shell_accounts_unlocked,RESCAN,root,,needs /etc/shadow, which only root can read
package_apparmor-utils_installed,FINDING,FND-27-03,,package missing
package_pam_pwquality_installed,FINDING,FND-27-04,,package missing: no password quality checks
package_rsync_removed,FINDING,FND-27-05,,rsync installed but not needed
partition_for_tmp,ENVIRONMENT,WSL,,WSL has no separate /tmp partition
permissions_local_var_log,FINDING,FND-27-06,,/var/log permissions
root_path_all_dirs,RESCAN,PATH,,the rule reads the scanner's own PATH; WSL adds folders that may not exist
service_apport_disabled,FINDING,FND-27-07,,apport crash reporter enabled
set_nftables_base_chain,EXCEPTION,EXC-27-004,2027-05-31,nftables installed for the network labs; no ruleset loaded on the distro; see the exception
set_nftables_loopback_traffic,EXCEPTION,EXC-27-004,2027-05-31,nftables installed for the network labs; no ruleset loaded on the distro; see the exception
set_nftables_table,EXCEPTION,EXC-27-004,2027-05-31,nftables installed for the network labs; no ruleset loaded on the distro; see the exception
use_pam_wheel_group_for_su,FINDING,FND-27-08,,su not limited to a group
EOF
# Write the FAKE approved exceptions, with their expiry dates
cat > exceptions-FAKE.json <<'EOF'
[{"id": "EXC-27-004", "item": "firewall_single_service_active and the nftables rules on the lab host (this WSL distro)",
  "justification": "packet filtering for this host is done by the Windows host firewall and the WSL network in front of it",
  "compensating_control": "Windows host firewall inbound rules reviewed monthly; no listening services in the distro",
  "approved_by": "pwalsh", "expires": "2027-05-31"}]
EOF
# Write classify.py: summarizes results.xml and matches every failed rule to a triage decision
cat > classify.py <<'EOF'
"""Summarize an OpenSCAP XCCDF results file and match every failed rule to a triage decision (teaching model).
Usage: classify.py RESULTS.xml [--as-of YYYY-MM-DD]. Nothing is dropped: a failed rule with no decision prints
as UNCLASSIFIED, an exception past its expiry prints as EXPIRED, and decisions for rules that did not fail are listed."""
import collections, csv, datetime, json, re, sys
import xml.etree.ElementTree as ET
X = '{http://checklists.nist.gov/xccdf/1.2}'
args = sys.argv[1:]
as_of = datetime.date(2027, 2, 15)
if '--as-of' in args:
    i = args.index('--as-of'); as_of = datetime.date.fromisoformat(args[i + 1]); del args[i:i + 2]
root = ET.parse(args[0]).getroot()
tr = root if root.tag == X + 'TestResult' else root.find('.//' + X + 'TestResult')
prof = tr.find(X + 'profile').get('idref')
res = {r.get('idref').replace('xccdf_org.ssgproject.content_rule_', ''): r.find(X + 'result').text
       for r in tr.findall(X + 'rule-result')}
n = collections.Counter(res.values())
desc = ''.join(next((p.find(X + 'description').itertext() for p in root.iter(X + 'Profile') if p.get('id') == prof), []))
cis = re.search(r'(v\d+\.\d+\.\d+), released (\d{4}-\d{2}-\d{2})', desc)
print('profile   %s' % prof.replace('xccdf_org.ssgproject.content_profile_', ''))
print('content   SCAP Security Guide %s; CIS Ubuntu Linux 24.04 LTS Benchmark %s'
      % (tr.get('version'), '%s, released %s' % cis.groups() if cis else '(version not found)'))
print('identity  privileged=%s (as recorded in the results file)' % tr.find(X + 'identity').get('privileged'))
print('rules     %d in the benchmark, %d selected by the profile' % (len(res), len(res) - n['notselected']))
print('results   ' + '  '.join('%s %d' % (k, n[k]) for k in ('pass', 'fail', 'notapplicable', 'error', 'unknown', 'notchecked')))
dec = {d['rule']: d for d in csv.DictReader(open('fail-decisions-FAKE.csv'))}
by = collections.Counter()
print('fail list (sorted) with triage as of %s:' % as_of)
for rule in sorted(k for k, v in res.items() if v == 'fail'):
    d = dec.get(rule, {'class': 'UNCLASSIFIED', 'ref': '-', 'expires': ''})
    cls, extra = d['class'], ''
    if d['expires']:
        exp = datetime.date.fromisoformat(d['expires'])
        cls, extra = ('EXPIRED', 'expired %s' % exp) if exp < as_of else (cls, 'until %s' % exp)
    by[cls] += 1
    print(('  %-12s %-10s %-46s %s' % (cls, d['ref'], rule, extra)).rstrip())
for rule in sorted(r for r in dec if res.get(r) != 'fail'):
    print('  decision on file but rule now %s: %s' % (res.get(rule, 'absent'), rule))
print('by class: ' + ', '.join('%s %d' % kv for kv in sorted(by.items())))
json.dump({'profile': prof, 'privileged': tr.find(X + 'identity').get('privileged'), 'counts': dict(sorted(n.items())),
           'selected': len(res) - n['notselected'], 'by_class': dict(sorted(by.items()))},
          open(args[0] + '.summary.json', 'w'), indent=1)
EOF
# Write record-scan.py: evidence record EV-272-02 for the CIS scan against STD-LNX-01
cat > record-scan.py <<'EOF'
"""Evidence record EV-272-02 (FAKE) for the CIS Level 1 Server scan against STD-LNX-01."""
import json, subprocess
import evrecord
s = json.load(open('results.xml.summary.json'))
ver = subprocess.run(['oscap', '--version'], capture_output=True, text=True).stdout.split('\n')[0].split()[-1]
limits = ['WSL2 is not a server: no GRUB, AppArmor off in the kernel, /tmp and /dev/shm mounted by WSL',
          'no kernel package is installed, so sysctl, kernel module and SSH server rules were notapplicable',
          'rules that read PATH saw the scanner\'s own PATH, which WSL extends with Windows folders',
          'counts describe this distro on the day of the scan, not a Northstar server score']
if s['privileged'] != 'true':
    limits.insert(1, 'run without root: rules that read root-only files such as /etc/shadow can report fail, not error')
c = s['counts']
evrecord.write('ev-272-02.json', {
    'evidence_id': 'EV-272-02 (FAKE)',
    'control': 'STD-LNX-01 Linux servers meet CIS Level 1 Server with documented exceptions (SOP-09)',
    'objective': 'Every selected CIS Level 1 Server rule passes or has a recorded finding, exception or reason',
    'scope': {'system': 'this WSL2 Ubuntu 24.04 distro, standing in for a Northstar Linux server',
              'population': '%d rules selected by the profile' % s['selected'], 'period': 'one scan (point in time)'},
    'tool': 'oscap %s; SCAP Security Guide 0.1.82 ssg-ubuntu2404-ds.xml; profile %s' % (ver, s['profile']),
    'command': 'oscap xccdf eval --profile %s --results results.xml /opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml'
               % s['profile'],
    'result': dict([('selected', s['selected'])] + [(k, c.get(k, 0)) for k in ('pass', 'fail', 'notapplicable', 'error')]
                   + list(s['by_class'].items())),
    'exceptions': json.load(open('exceptions-FAKE.json')),
    'limits': limits,
    'reviewer': {'name': 'pwalsh', 'decision': 'accepted with the triage; rescan the 4 RESCAN rules as root with a clean PATH',
                 'signed_utc': '2027-02-16T17:30:00Z (FAKE)'},
}, ['results.xml', 'scan-stdout.txt', 'fail-decisions-FAKE.csv', 'exceptions-FAKE.json'], volatile=('results.xml', 'scan-stdout.txt'))
EOF
# Summarize the scan and print each failed rule with its decision, or UNCLASSIFIED if it has none
python3 classify.py results.xml
# Write evidence record EV-272-02 and print its stable view
python3 record-scan.py
)
```
```text
OpenSCAP command line tool (oscap) 1.3.9
oscap exit code: 2
profile   cis_level1_server
content   SCAP Security Guide 0.1.82; CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, released 2024-08-26
identity  privileged=false (as recorded in the results file)
rules     648 in the benchmark, 408 selected by the profile
results   pass 131  fail 25  notapplicable 252  error 0  unknown 0  notchecked 0
fail list (sorted) with triage as of 2027-02-15:
  RESCAN       PATH       accounts_root_path_dirs_no_write
  FINDING      FND-27-01  accounts_umask_etc_bashrc
  FINDING      FND-27-01  accounts_umask_etc_profile
  ENVIRONMENT  WSL        all_apparmor_profiles_in_enforce_complain_mode
  FINDING      FND-27-02  file_permission_user_init_files
  EXCEPTION    EXC-27-004 firewall_single_service_active                 until 2027-05-31
  ENVIRONMENT  WSL        grub2_enable_apparmor
  ENVIRONMENT  WSL        mount_option_dev_shm_nodev
  ENVIRONMENT  WSL        mount_option_dev_shm_noexec
  ENVIRONMENT  WSL        mount_option_dev_shm_nosuid
  EXCEPTION    EXC-27-004 nftables_ensure_default_deny_policy            until 2027-05-31
  EXCEPTION    EXC-27-004 nftables_rules_permanent                       until 2027-05-31
  RESCAN       PATH       no_dirs_unowned_by_root
  RESCAN       root       no_invalid_shell_accounts_unlocked
  FINDING      FND-27-03  package_apparmor-utils_installed
  FINDING      FND-27-04  package_pam_pwquality_installed
  FINDING      FND-27-05  package_rsync_removed
  ENVIRONMENT  WSL        partition_for_tmp
  FINDING      FND-27-06  permissions_local_var_log
  RESCAN       PATH       root_path_all_dirs
  FINDING      FND-27-07  service_apport_disabled
  EXCEPTION    EXC-27-004 set_nftables_base_chain                        until 2027-05-31
  EXCEPTION    EXC-27-004 set_nftables_loopback_traffic                  until 2027-05-31
  EXCEPTION    EXC-27-004 set_nftables_table                             until 2027-05-31
  FINDING      FND-27-08  use_pam_wheel_group_for_su
by class: ENVIRONMENT 6, EXCEPTION 6, FINDING 9, RESCAN 4
evidence record ev-272-02.json (printed view; <set at run time> marks values that change on every run)
  evidence_id   EV-272-02 (FAKE)
  control       STD-LNX-01 Linux servers meet CIS Level 1 Server with documented exceptions (SOP-09)
  objective     Every selected CIS Level 1 Server rule passes or has a recorded finding, exception or reason
  scope         system: this WSL2 Ubuntu 24.04 distro, standing in for a Northstar Linux server
                population: 408 rules selected by the profile
                period: one scan (point in time)
  collected_utc <set at run time>
  collected_by  <set at run time>
  tool          oscap 1.3.9; SCAP Security Guide 0.1.82 ssg-ubuntu2404-ds.xml; profile xccdf_org.ssgproject.content_profile_cis_level1_server
  command       oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_level1_server --results results.xml /opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml
  outputs       results.xml sha256 <set at run time>
                scan-stdout.txt sha256 <set at run time>
                fail-decisions-FAKE.csv sha256 89af718f51b2264c
                exceptions-FAKE.json sha256 8075b6a2be95aabc
  result        selected 408, pass 131, fail 25, notapplicable 252, error 0, ENVIRONMENT 6, EXCEPTION 6, FINDING 9, RESCAN 4
  exceptions    EXC-27-004 firewall_single_service_active and the nftables rules on the lab host (this WSL distro), expires 2027-05-31
                  compensating control: Windows host firewall inbound rules reviewed monthly; no listening services in the distro
  limits        WSL2 is not a server: no GRUB, AppArmor off in the kernel, /tmp and /dev/shm mounted by WSL
                run without root: rules that read root-only files such as /etc/shadow can report fail, not error
                no kernel package is installed, so sysctl, kernel module and SSH server rules were notapplicable
                rules that read PATH saw the scanner's own PATH, which WSL extends with Windows folders
                counts describe this distro on the day of the scan, not a Northstar server score
  reviewer      pwalsh: accepted with the triage; rescan the 4 RESCAN rules as root with a clean PATH (signed 2027-02-16T17:30:00Z (FAKE))
```

Exit code 2 means the scan worked and the system did not comply; 1 means the scan itself failed. Of 408 selected rules, 131 pass, 25 fail and 252 are not applicable. That describes this distro today, not a server, so no score is printed. The run had nftables installed, as the network labs in Modules 4 and 6 asked; without it, the five nftables rules are not applicable instead of failing, so fail drops by five and not applicable rises by five. The run also had no `ldap-utils` package. If you installed it in [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5) or Mission 11 Part 2, one more rule fails, `package_openldap-clients_removed` ("Ensure LDAP client is not installed", CIS recommendation 2.2.5), and prints as `UNCLASSIFIED`: you see pass 130 and fail 26, and in Try it part 2 pass 133 and fail 23. Treat it as a finding until you have written your own reason, as the list above says.

Every fail lands in one of four classes, and none is dropped:

- `FINDING` (9): real gaps on this system, such as no password-quality module or `su` not limited to a group. Each gets an owner, a ticket and a due date, in the worked example below.
- `EXCEPTION` (6): no firewall runs inside the distro; filtering happens in front of it, in the Windows host firewall. The nftables tool is installed for the network labs, but no ruleset is loaded on the distro itself, so its five rules fall under the same exception. Pat approved a dated exception with that compensating control, expiring May 31, 2027. It is not a pass.
- `ENVIRONMENT` (6): WSL is not a server. Windows starts the WSL kernel, so there is no GRUB; AppArmor is off in that kernel; /tmp is not a separate partition. The /dev/shm rules also require a /dev/shm line in /etc/fstab, and WSL has none because it mounts /dev/shm itself. On a real server each would be a finding.
- `RESCAN` (4): caused by how the scan ran. Three root-PATH rules read the scanning process's own PATH, and WSL appends Windows folders to it. `no_invalid_shell_accounts_unlocked` needs /etc/shadow, which an ordinary user cannot read, yet oscap reported fail, not error. In a separate run as root, the scan gave one more pass and one fewer fail; that rule was the only difference. The results file and the evidence record both show the scan was unprivileged, which is why "who ran it, with what rights" is a required field.

The not-applicable rules need a note too: sysctl, kernel module and SSH server rules sit under SSG's "system with kernel" platform check, and WSL has no kernel package, so they were never evaluated. To change deliberately which rules apply, oscap accepts a tailoring file (`--tailoring-file`): a documented decision, unlike quietly deleting a failing rule.

How the block and classify.py work. `command -v oscap` succeeds only if the command exists, and `[ -r "$DS" ]` only if the file can be read. Because `set -e` would end the block when oscap returns 2, `|| rc=$?` saves the exit code in `rc` instead, and the next test lets only 0 or 2 through. The oscap(8) manual says 0 means the operation finished successfully, 1 that it failed, and 2 that the evaluation worked but the system is not compliant.

classify.py reads results.xml with `xml.etree.ElementTree`, Python's built-in XML reader. Every XCCDF tag name carries its namespace, the `{http://checklists.nist.gov/xccdf/1.2}` prefix kept in `X`, so the code adds it to each tag it looks up. It collects one result per rule and counts them with `collections.Counter`. Then it looks up each failed rule in the triage file by its exact name (a dictionary key, not a partial match); an `expires` date before the as-of date turns the class into `EXPIRED`. It saves the counts in results.xml.summary.json, which record-scan.py reads; record-scan.py runs `oscap --version` with `subprocess.run` to record the version.

### Worked example: from finding to closed ticket

A finding that stops at a reference number has fixed nothing. It needs a person, a ticket and a date. `findings-FAKE.csv` gives those to the eight `FND` references, and to two gaps found earlier in this lesson: the open portal01 removal and the service account standard that nobody checks. `register-additions-FAKE.csv` holds two new rows for the risk register, whose format [Risk management](27-01_risk-management.md) (Lesson 27.1) explains. `followup.py` fails if a row lacks an owner, a ticket or a valid date, or if a `FINDING` in the triage file has no row. The block needs no `oscap`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C keeps messages in English, as in the captured output
export LC_ALL=C
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Write one follow-up row per finding: reference, action, owner, ticket, due date
cat > findings-FAKE.csv <<'EOF'
ref,action,owner,ticket,due
FND-27-01,set the default umask in /etc/bash.bashrc and /etc/profile,jdoe,OPS-2701,2027-03-15
FND-27-02,restrict user start-up files to 0740,jdoe,OPS-2702,2027-03-15
FND-27-03,install apparmor-utils,jdoe,OPS-2703,2027-03-31
FND-27-04,install pam_pwquality and set the password rules,jdoe,OPS-2704,2027-03-01
FND-27-05,remove rsync,jdoe,OPS-2705,2027-03-31
FND-27-06,correct the permissions of /var/log,jdoe,OPS-2706,2027-03-15
FND-27-07,disable apport,jdoe,OPS-2707,2027-03-31
FND-27-08,limit su to one group,jdoe,OPS-2708,2027-03-01
EV-272-01,portal01: remove the open administrator right and check its use,pwalsh,OPS-2709,2027-02-15
STD-IAM-02,confirm the owner and the last use of svc-backup1,jdoe,OPS-2710,2027-02-26
EOF
# Write the two new rows for the risk register
cat > register-additions-FAKE.csv <<'EOF'
risk_id,description,source,owner,response,review_date
R-13,Privileged access review not effective: access that should be gone stays,EV-272-01,pwalsh,revise SOP-07 and test it again,2027-04-30
R-14,No firewall inside the Linux distro,EXC-27-004,jdoe,Windows host firewall in front; exception expires 2027-05-31,2027-05-15
EOF
# Write followup.py: every row needs an owner, a ticket and a date
cat > followup.py <<'EOF'
"""Check that every finding and register row leads to a person and a date (FAKE data)."""
import csv, datetime, os, sys
def rows(name):
    with open(name) as f:
        return list(csv.DictReader(f))
def valid(day):
    try:
        return bool(datetime.date.fromisoformat(day))
    except ValueError:
        return False
problems = []
findings, risks = rows('findings-FAKE.csv'), rows('register-additions-FAKE.csv')
for r in findings:
    if not (r['owner'] and r['ticket'] and valid(r['due'])):
        problems.append(r['ref'] + ': owner, ticket or due date missing')
for r in risks:
    if not (r['owner'] and valid(r['review_date'])):
        problems.append(r['risk_id'] + ': owner or review date missing')
for r in sorted(findings, key=lambda r: (r['due'], r['ref'])):
    print('%s  %-10s  %-6s  %s  %s' % (r['due'], r['ref'], r['owner'], r['ticket'], r['action']))
for r in risks:
    print('%s  %-10s  %-6s  register  %s' % (r['review_date'], r['risk_id'], r['owner'], r['description']))
if os.path.exists('fail-decisions-FAKE.csv'):
    need = {r['ref'] for r in rows('fail-decisions-FAKE.csv') if r['class'] == 'FINDING'}
    for ref in sorted(need - {r['ref'] for r in findings}):
        problems.append(ref + ': in the triage file, no follow-up row')
else:
    print('no triage file here: references not compared')
print('%d findings, %d register rows, %d problems' % (len(findings), len(risks), len(problems)))
for p in problems:
    print('PROBLEM ' + p)
sys.exit(1 if problems else 0)
EOF
# Print the follow-up list in order of date
python3 followup.py
)
```

```text
2027-02-15  EV-272-01   pwalsh  OPS-2709  portal01: remove the open administrator right and check its use
2027-02-26  STD-IAM-02  jdoe    OPS-2710  confirm the owner and the last use of svc-backup1
2027-03-01  FND-27-04   jdoe    OPS-2704  install pam_pwquality and set the password rules
2027-03-01  FND-27-08   jdoe    OPS-2708  limit su to one group
2027-03-15  FND-27-01   jdoe    OPS-2701  set the default umask in /etc/bash.bashrc and /etc/profile
2027-03-15  FND-27-02   jdoe    OPS-2702  restrict user start-up files to 0740
2027-03-15  FND-27-06   jdoe    OPS-2706  correct the permissions of /var/log
2027-03-31  FND-27-03   jdoe    OPS-2703  install apparmor-utils
2027-03-31  FND-27-05   jdoe    OPS-2705  remove rsync
2027-03-31  FND-27-07   jdoe    OPS-2707  disable apport
2027-04-30  R-13        pwalsh  register  Privileged access review not effective: access that should be gone stays
2027-05-15  R-14        jdoe    register  No firewall inside the Linux distro
10 findings, 2 register rows, 0 problems
```

The order is by date, so the open administrator right comes first. Its date is the day it was found, not the end of a quarter: anyone holding it can use it today. A password rule that is missing can wait two weeks; an administrator right that should have been gone since January cannot. "Zero problems" says only that each gap has a person and a date. Whether the work was done takes a new scan or a new look at the group, and that result closes the ticket. If you skipped the scan, your run may have one more line, `no triage file here: references not compared`.

### Security awareness programs

The incident started with a lookalike phishing email to Maya Patel (`mpatel`) and Theo Gray (`tgray`). A **security awareness program** is the ongoing set of activities that teaches staff to recognize and report threats like that one, and measures whether their behavior changes. SP 800-53 asks for literacy training in AT-2, with enhancements for practical exercises that simulate events (AT-2(1)) and for recognizing and reporting social engineering (AT-2(3)). NIST SP 800-50 Rev. 1 (September 2024) says the program should encourage behavior change and that measurement must go beyond simply achieving compliance.

A **phishing simulation** is a harmless, authorized fake phishing email sent to staff to measure and practice how they respond. SP 800-50 Rev. 1 says such exercises should not be punitive and no employee should be called out, so Northstar reports them only in aggregate. Completion shows the program ran; click rate shows who fell for one lure. Report rate and time to first report show whether staff act as sensors: one fast report lets the SOC (SOP-11) pull the email from every other mailbox.

### Worked example: measure the awareness program

`makecampaign.py` writes FAKE results for 40 FAKE staff. `metrics.py` computes rates against emails delivered; `record-awareness.py` writes EV-272-03. makecampaign.py builds one outcome per person from the counts and shuffles the staff IDs with `random.Random(seed)`: the same seed always gives the same order, so your files match the ones shown. metrics.py rounds with `Decimal` and `ROUND_HALF_UP`, so a rate of 12.25 always becomes 12.3, as a person would round it. Its median is `statistics.median_low`, which for an even number of values takes the lower middle value instead of averaging the two. It adds a WARNING when fewer than three quarters of the emails were delivered.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Write makecampaign.py: writes FAKE phishing simulation results for 40 FAKE staff from fixed outcome counts
cat > makecampaign.py <<'EOF'
"""Write a FAKE phishing simulation result file for 40 FAKE staff, from fixed outcome counts.
Usage: makecampaign.py OUT SEED COUNTS-JSON MINUTES...  Outcomes: not_delivered, none, clicked, submitted
(clicked and entered a password), clicked_reported, reported. MINUTES are report times, one per reporter."""
import csv, json, random, sys
out, seed, counts, minutes = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]), [int(m) for m in sys.argv[4:]]
staff = ['FAKE-U%02d' % i for i in range(1, 41)]
outcomes = [k for k in ('not_delivered', 'none', 'clicked', 'submitted', 'clicked_reported', 'reported') for _ in range(counts.get(k, 0))]
assert len(outcomes) == len(staff) and len(minutes) == counts.get('clicked_reported', 0) + counts.get('reported', 0)
order = sorted(staff)
random.Random(seed).shuffle(order)
rows = sorted(zip(order, outcomes))
with open(out, 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['user', 'delivered', 'clicked', 'submitted', 'reported', 'minutes_to_report'])
    for user, o in rows:
        rep = o in ('reported', 'clicked_reported')
        w.writerow([user, 'n' if o == 'not_delivered' else 'y', 'y' if o in ('clicked', 'submitted', 'clicked_reported') else 'n',
                    'y' if o == 'submitted' else 'n', 'y' if rep else 'n', minutes.pop(0) if rep else ''])
print('wrote %s: %d FAKE staff' % (out, len(rows)))
EOF
# Write metrics.py: computes the awareness rates against emails delivered, plus training completion
cat > metrics.py <<'EOF'
"""Awareness metrics for one FAKE phishing simulation, plus training completion (teaching model).
Rates use the emails actually delivered as the denominator; Decimal, rounded half up to 0.1."""
import csv, statistics, sys
from decimal import Decimal, ROUND_HALF_UP

def pct(n, d):
    return str((Decimal(100) * n / d).quantize(Decimal('0.1'), ROUND_HALF_UP)) if d else 'n/a'

train = list(csv.DictReader(open('training-FAKE.csv')))
done = sum(1 for r in train if r['completed_on'])
rows = list(csv.DictReader(open(sys.argv[1])))
got = [r for r in rows if r['delivered'] == 'y']
k = lambda f: sum(1 for r in got if r[f] == 'y')
mins = sorted(int(r['minutes_to_report']) for r in got if r['reported'] == 'y')
out = [sys.argv[1],
       '  training completed  %2d of %d staff      %5s%%' % (done, len(train), pct(done, len(train))),
       '  delivered           %2d of %d' % (len(got), len(rows)),
       '  clicked the link    %2d of %d delivered  %5s%%' % (k('clicked'), len(got), pct(k('clicked'), len(got))),
       '  entered a password  %2d of %d delivered  %5s%%' % (k('submitted'), len(got), pct(k('submitted'), len(got))),
       '  reported it         %2d of %d delivered  %5s%%' % (k('reported'), len(got), pct(k('reported'), len(got))),
       '  reported after clicking: %d' % sum(1 for r in got if r['clicked'] == 'y' and r['reported'] == 'y'),
       '  first report after %s min; median report time %s min' % ((mins[0], statistics.median_low(mins)) if mins else ('-', '-'))]
if len(got) < len(rows) * 3 / 4:
    out.append('  WARNING: only %d of %d delivered; these rates describe the delivered group, not the staff' % (len(got), len(rows)))
open(sys.argv[1].replace('.csv', '.metrics.txt'), 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
EOF
# Run the Python below: write training-FAKE.csv, with 2 of the 40 staff (picked by a fixed seed) missing a completion date
python3 - <<'EOF'
import csv, random
staff = ['FAKE-U%02d' % i for i in range(1, 41)]
missing = set(random.Random(20261201).sample(sorted(staff), 2))
with open('training-FAKE.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['user', 'completed_on'])
    for u in staff:
        w.writerow([u, '' if u in missing else '2026-12-05'])
EOF
# Write the December campaign: file, seed, outcome counts, then one report time in minutes per reporter
python3 makecampaign.py campaign-2026-12-08-FAKE.csv 20261208 '{"none": 26, "clicked": 6, "submitted": 3, "clicked_reported": 1, "reported": 4}' 140 52 260 75 110
# Write the February campaign the same way: file, seed, outcome counts, report times
python3 makecampaign.py campaign-2027-02-09-FAKE.csv 20270209 '{"none": 22, "clicked": 2, "submitted": 1, "clicked_reported": 2, "reported": 13}' 9 4 44 12 31 6 90 18 22 11 58 25 15 40 75
# Print the December campaign's metrics
python3 metrics.py campaign-2026-12-08-FAKE.csv
# Print the February campaign's metrics
python3 metrics.py campaign-2027-02-09-FAKE.csv
# Write record-awareness.py: evidence record EV-272-03 for the two phishing simulations
cat > record-awareness.py <<'EOF'
"""Evidence record EV-272-03 (FAKE) for the awareness program's two phishing simulations."""
import sys
import evrecord
evrecord.write('ev-272-03.json', {
    'evidence_id': 'EV-272-03 (FAKE)',
    'control': 'STD-AT-01 awareness training and quarterly phishing simulation (SOP-11 for reports)',
    'objective': 'Staff recognize and report phishing quickly, not just finish the course',
    'scope': {'system': 'Northstar staff mailboxes (FAKE)', 'population': '40 FAKE staff, 2 simulations',
              'period': '2026-12-01 to 2027-02-15'},
    'tool': 'metrics.py (lesson script), Python %d.%d.%d' % sys.version_info[:3],
    'command': 'python3 metrics.py campaign-2026-12-08-FAKE.csv; python3 metrics.py campaign-2027-02-09-FAKE.csv',
    'result': {'completion': '95.0%', 'report rate': '12.5% then 37.5%', 'click rate': '25.0% then 12.5%'},
    'exceptions': [],
    'limits': ['two simulations of 40 people: one person moves a rate by 2.5 points',
               'each simulation measures the response to one lure, not to every attack'],
    'reviewer': {'name': 'pwalsh', 'decision': 'accepted; report rate becomes the program measure',
                 'signed_utc': '2027-02-16T18:00:00Z (FAKE)'},
}, ['training-FAKE.csv', 'campaign-2026-12-08-FAKE.csv', 'campaign-2027-02-09-FAKE.csv',
    'campaign-2026-12-08-FAKE.metrics.txt', 'campaign-2027-02-09-FAKE.metrics.txt'])
EOF
# Write evidence record EV-272-03 and print its stable view
python3 record-awareness.py
)
```
```text
wrote campaign-2026-12-08-FAKE.csv: 40 FAKE staff
wrote campaign-2027-02-09-FAKE.csv: 40 FAKE staff
campaign-2026-12-08-FAKE.csv
  training completed  38 of 40 staff       95.0%
  delivered           40 of 40
  clicked the link    10 of 40 delivered   25.0%
  entered a password   3 of 40 delivered    7.5%
  reported it          5 of 40 delivered   12.5%
  reported after clicking: 1
  first report after 52 min; median report time 110 min
campaign-2027-02-09-FAKE.csv
  training completed  38 of 40 staff       95.0%
  delivered           40 of 40
  clicked the link     5 of 40 delivered   12.5%
  entered a password   1 of 40 delivered    2.5%
  reported it         15 of 40 delivered   37.5%
  reported after clicking: 2
  first report after 4 min; median report time 22 min
evidence record ev-272-03.json (printed view; <set at run time> marks values that change on every run)
  evidence_id   EV-272-03 (FAKE)
  control       STD-AT-01 awareness training and quarterly phishing simulation (SOP-11 for reports)
  objective     Staff recognize and report phishing quickly, not just finish the course
  scope         system: Northstar staff mailboxes (FAKE)
                population: 40 FAKE staff, 2 simulations
                period: 2026-12-01 to 2027-02-15
  collected_utc <set at run time>
  collected_by  <set at run time>
  tool          metrics.py (lesson script), Python 3.12.3
  command       python3 metrics.py campaign-2026-12-08-FAKE.csv; python3 metrics.py campaign-2027-02-09-FAKE.csv
  outputs       training-FAKE.csv sha256 93e971bb4b1f10c6
                campaign-2026-12-08-FAKE.csv sha256 60b2007f57d79bf4
                campaign-2027-02-09-FAKE.csv sha256 0946432c9927a5a2
                campaign-2026-12-08-FAKE.metrics.txt sha256 f921c9bceb196e31
                campaign-2027-02-09-FAKE.metrics.txt sha256 85c4a18dc645965f
  result        completion 95.0%, report rate 12.5% then 37.5%, click rate 25.0% then 12.5%
  exceptions    none
  limits        two simulations of 40 people: one person moves a rate by 2.5 points
                each simulation measures the response to one lure, not to every attack
  reviewer      pwalsh: accepted; report rate becomes the program measure (signed 2027-02-16T18:00:00Z (FAKE))
```

Training completion was 95.0% both times: by that number, nothing changed. Behavior did. Clicks fell from 25.0% to 12.5%, reports rose from 12.5% to 37.5%, and the first report came after 4 minutes instead of 52. Two people reported after clicking, which is what you want: a click reported in minutes can be contained, a hidden one cannot. The record states the limit: with 40 people, one person moves a rate by 2.5 points.

### Check your understanding

3. A manager says the clean Q1 operating record for SOP-07 should end the discussion. Explain the difference between a control operating as written and a control designed to reach its goal, using SOP-07.
4. The scan flagged `no_invalid_shell_accounts_unlocked` as fail. Why is it filed as RESCAN rather than FINDING, and what in the evidence record lets a reviewer catch it?
5. Training completion stayed at 95.0% while the phishing report rate tripled. Explain to a manager which number to show the audit committee, and why.

## Common mistakes

**Writing policy and calling it done.** A policy states intent. Without a standard and an SOP, and evidence that the SOP ran, nobody can show it was implemented.

**Testing design and reporting it as operation.** Reading an SOP and finding it sound says nothing about whether it ran in every quarter. Test each instance in the period.

**Dropping scan failures that "don't apply."** Every fail needs a finding, a dated exception or a written reason. An unexplained gap in the results looks the same to an auditor as a hidden one.

**Trusting an unprivileged scan.** A scanner that cannot read a file may report fail or pass without saying so. Record who ran the scan and with what rights, and rescan as root before you decide.

**Measuring awareness by completion.** Completion shows attendance. Report rate and time to report show behavior.

## Try it

This exercise takes about 25 minutes. Every part runs in `~/m27lab/policies`, the folder the worked examples filled. If a file is missing (`No such file or directory` or `can't open file`), rerun the worked examples' blocks in order, then come back. Parts 1 to 3 use commands; part 4 is written.

**Part 1: close a traceability gap**

Purpose: see that adding one document fixes only the gap it fills.

Do: Joe writes SOP-14 for the service account standard, STD-IAM-02. The block appends it to docs-FAKE.csv as one line with `>>` and reruns trace.py; `sed -n '/^findings/,$p'` prints only from the line that starts with `findings` to the end. Which finding disappears, and which remain?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Append (>>) SOP-14 to docs-FAKE.csv as one new line (running the block twice adds it twice)
echo 'SOP-14,sop,Review service accounts and their owners,jdoe,pwalsh,2027-02-12,12,STD-IAM-02' >> docs-FAKE.csv
# Rerun the check; sed -n prints only from the line starting with findings to the end
python3 trace.py | sed -n '/^findings/,$p'
)
```
```text
findings as of 2027-02-15:
  REVIEW-OVERDUE POL-AC      review was due 2026-01-20
  ORPHAN         SOP-12      implements STD-DATA-04, which does not exist
  NO-APPROVER    SOP-12      no approver recorded
  REVIEW-OVERDUE SOP-12      review was due 2026-08-14
15 documents checked, 4 findings
```

Expected: four findings and `15 documents checked, 4 findings`; the NO-SOP line for STD-IAM-02 is gone.

If it differs: `16 documents checked` means you ran the block twice, so SOP-14 is in the file twice, because `>>` appends every time. To start again, and to undo this part, rerun the first worked example's block, which rewrites docs-FAKE.csv from scratch, then run this block once.

**Part 2: rescan with a clean PATH**

Purpose: test the RESCAN reason for the three PATH rules instead of trusting it.

Do: `env PATH=... oscap ...` runs oscap with only the standard Linux folders on its PATH, for that one command, without the Windows folders WSL adds; your shell's own PATH is unchanged. The block writes results-cleanpath.xml and classifies it. It needs oscap and the data stream from the box above and takes about 15 seconds. What changed, and what does the classifier say about the triage file?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Start the saved exit code at 0
rc=0
# Rescan with only the standard Linux folders on PATH (for this one command), save results-cleanpath.xml, keep the exit code
env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_cis_level1_server --results results-cleanpath.xml \
  /opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml > /dev/null 2>&1 || rc=$?
# Print oscap's exit code
echo "oscap exit code: $rc"
# Classify the clean-PATH scan against the same triage file
python3 classify.py results-cleanpath.xml
)
```
```text
oscap exit code: 2
profile   cis_level1_server
content   SCAP Security Guide 0.1.82; CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, released 2024-08-26
identity  privileged=false (as recorded in the results file)
rules     648 in the benchmark, 408 selected by the profile
results   pass 134  fail 22  notapplicable 252  error 0  unknown 0  notchecked 0
fail list (sorted) with triage as of 2027-02-15:
  FINDING      FND-27-01  accounts_umask_etc_bashrc
  FINDING      FND-27-01  accounts_umask_etc_profile
  ENVIRONMENT  WSL        all_apparmor_profiles_in_enforce_complain_mode
  FINDING      FND-27-02  file_permission_user_init_files
  EXCEPTION    EXC-27-004 firewall_single_service_active                 until 2027-05-31
  ENVIRONMENT  WSL        grub2_enable_apparmor
  ENVIRONMENT  WSL        mount_option_dev_shm_nodev
  ENVIRONMENT  WSL        mount_option_dev_shm_noexec
  ENVIRONMENT  WSL        mount_option_dev_shm_nosuid
  EXCEPTION    EXC-27-004 nftables_ensure_default_deny_policy            until 2027-05-31
  EXCEPTION    EXC-27-004 nftables_rules_permanent                       until 2027-05-31
  RESCAN       root       no_invalid_shell_accounts_unlocked
  FINDING      FND-27-03  package_apparmor-utils_installed
  FINDING      FND-27-04  package_pam_pwquality_installed
  FINDING      FND-27-05  package_rsync_removed
  ENVIRONMENT  WSL        partition_for_tmp
  FINDING      FND-27-06  permissions_local_var_log
  FINDING      FND-27-07  service_apport_disabled
  EXCEPTION    EXC-27-004 set_nftables_base_chain                        until 2027-05-31
  EXCEPTION    EXC-27-004 set_nftables_loopback_traffic                  until 2027-05-31
  EXCEPTION    EXC-27-004 set_nftables_table                             until 2027-05-31
  FINDING      FND-27-08  use_pam_wheel_group_for_su
  decision on file but rule now pass: accounts_root_path_dirs_no_write
  decision on file but rule now pass: no_dirs_unowned_by_root
  decision on file but rule now pass: root_path_all_dirs
by class: ENVIRONMENT 6, EXCEPTION 6, FINDING 9, RESCAN 1
```

Expected: exit code 2; the same profile and rule counts; pass up by three and fail down by three compared with the worked example; the three PATH rules gone from the fail list and listed as `decision on file but rule now pass:`; and `RESCAN 1`.

If it differs: without oscap, env cannot find the command, so the block prints `oscap exit code: 127` and classify.py then stops with a `FileNotFoundError` traceback, because results-cleanpath.xml does not exist. If the scan worked example stopped early, there is no classify.py either. Install from the box above, or read the output here and go on to part 3. On a stock Ubuntu 24.04 VM the PATH rules may already have passed in the worked scan, so nothing changes here; read your own lists as the scan worked example explains.

**Part 3: a rate with the wrong denominator**

Purpose: see why a rate means nothing without its denominator.

Do: a third simulation went out on February 23, but the mail filter quarantined most of it. The block generates its results and runs the metrics. Why is the 0.0% click rate not good news?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the policies lab folder ~/m27lab/policies
cd ~/m27lab/policies
# Write the third campaign: 30 emails not delivered, 9 with no action, 1 reported (at 35 minutes)
python3 makecampaign.py campaign-2027-02-23-FAKE.csv 20270223 '{"not_delivered": 30, "none": 9, "reported": 1}' 35
# Print its metrics: note what the rates are divided by
python3 metrics.py campaign-2027-02-23-FAKE.csv
)
```
```text
wrote campaign-2027-02-23-FAKE.csv: 40 FAKE staff
campaign-2027-02-23-FAKE.csv
  training completed  38 of 40 staff       95.0%
  delivered           10 of 40
  clicked the link     0 of 10 delivered    0.0%
  entered a password   0 of 10 delivered    0.0%
  reported it          1 of 10 delivered   10.0%
  reported after clicking: 0
  first report after 35 min; median report time 35 min
  WARNING: only 10 of 40 delivered; these rates describe the delivered group, not the staff
```

Expected: `delivered 10 of 40`, every rate over 10 people, and the WARNING line.

If it differs: an error about training-FAKE.csv or makecampaign.py means the awareness worked example has not run in this folder; rerun it. Running this part twice is safe: it rewrites the same file with the same content.

**Part 4: write the reviewer's decisions**

Purpose: practice the decisions and the writing that the tools only support.

Do: answer in your notes.

- a. A Northstar Linux server boots with GRUB and fails `grub2_enable_apparmor`. Write its triage line in the file's format, `rule,class,ref,expires,note`, with the new reference FND-27-09.
- b. After part 2, what should Jordan do with the three PATH lines and with the `no_invalid_shell_accounts_unlocked` line?
- c. Write two sentences for the audit committee on STD-IAM-03: what the design review and the operating test found, and what happens next.

Expected: three short answers in your own words; compare them with the answers below.

If it differs: if your answer to (a) says ENVIRONMENT, check the reason: the WSL line said there is no GRUB, which is not true on that server.

## Summary

- A policy states intent, a standard makes it mandatory and checkable, a guideline recommends, and an SOP says who does what, when, and what record it leaves.
- Trace every document up to what it serves and down to what carries it out; orphans, standards without SOPs, missing approvers and overdue reviews are findings.
- Test design and operation separately: design asks whether the control would meet its objective, operation asks whether it ran every time in the period.
- SCAP lets a tool such as oscap check hundreds of settings against a named profile, read-only when run without `--remediate`.
- Every scan fail becomes a finding, a dated exception with a compensating control, or a written environment or rescan reason.
- An unprivileged scan can be wrong without saying so; the evidence record states who ran it and with what rights.
- Measure awareness by report rate and time to report, in aggregate, never by naming people.

### Key terms

- **Policy:** a short statement, approved by senior management, of what the organization requires and why, and who is responsible.
- **Standard:** a mandatory, specific and checkable requirement that puts a policy into practice.
- **Guideline:** recommended practice that helps people meet a policy or standard, allowing more than one approach.
- **Standard operating procedure (SOP):** step-by-step instructions for carrying out a standard: who does what, when, and what record it leaves.
- **Control objective:** the result a control must achieve, stated so that it can be tested.
- **Control owner:** the person accountable for a control being designed, operated and fixed when it fails.
- **Design effectiveness:** whether a control, as designed, would meet its objective if operated as described by competent people.
- **Operating effectiveness:** whether a control actually ran as designed, by competent people, throughout the period tested.
- **Evidence record:** a file written at collection time stating what was checked, scope, when, who, tool, command, outputs with hashes, result, exceptions, limits and the reviewer's decision.
- **Security Content Automation Protocol (SCAP):** NIST's suite of specifications that standardize the format and names used to communicate software flaw and security configuration information, both to machines and to people.
- **Security awareness program:** the ongoing set of activities that teaches staff to recognize and report threats and measures whether their behavior changes.
- **Phishing simulation:** a harmless, authorized fake phishing email sent to staff to measure and practice how they respond.

## Check your answers

1. **A guideline is not mandatory.** GDL-01 recommends a practice and allows other ways to meet the policy, so nothing has to carry it out. STD-IAM-02 is a mandatory standard: with no SOP, nobody is assigned to do it and nothing can show it was done.
2. **Orphan and no approver.** SOP-12 implements STD-DATA-04, which does not exist, so nothing above it says why the work is done or what it must achieve; and nobody approved it, so nobody can show it was authorized. Its review is also overdue since August 14, 2026. An auditor cannot test it against any requirement.
3. **Design limits what operation can prove.** SOP-07's scope covers only accounts held by people, so privileged service accounts are never reviewed, and it sets no retention period for its evidence. Running it perfectly still leaves those accounts unchecked and the proof at risk.
4. **The scan could not see the data.** The rule needs /etc/shadow, which an ordinary user cannot read, and oscap reported fail instead of error. The evidence record shows `run without root` in its limits, and the results file records `privileged=false`; in the authoring run as root the rule passed.
5. **The report rate, with time to first report.** Completion was 95.0% both times and so says nothing about change. The report rate went from 12.5% to 37.5% and the first report from 52 to 4 minutes, which is the behavior that limits the damage of a real phish. Present it in aggregate, with the small-number limit.

**Try it answers.**

1. The run printed four findings and `15 documents checked, 4 findings`. **The NO-SOP finding for STD-IAM-02 is gone.** The overdue POL-AC review and SOP-12's three problems (orphan, no approver, overdue review) remain, because adding a document fixes only the gap it fills.
2. The run printed `pass 134  fail 22` and three lines `decision on file but rule now pass:` for `accounts_root_path_dirs_no_write`, `no_dirs_unowned_by_root` and `root_path_all_dirs`. **The three PATH rules failed only because of the scanner's own PATH.** The classifier lists the stale decisions instead of hiding them, so Jordan closes them in the triage file. `no_invalid_shell_accounts_unlocked` still needs a root scan.
3. The run printed `delivered           10 of 40`, `clicked the link     0 of 10 delivered    0.0%` and the warning `only 10 of 40 delivered`. **The rates describe 10 people, not the staff.** Thirty never saw the email, so the simulation tested the mail filter, not the people. Report it as a filter result and rerun the simulation.
4. **A real server makes the WSL reasons false.** (a) `grub2_enable_apparmor,FINDING,FND-27-09,,AppArmor not enabled on the GRUB kernel command line`: with GRUB present the rule is a real check, so the gap gets a ticket and a due date, and a finding has no expiry. (b) Close the three PATH lines in the triage file, noting that the clean-PATH rescan passed them, and keep `no_invalid_shell_accounts_unlocked` as RESCAN until a scan as root settles it. (c) For example: "STD-IAM-03 was not effective in 2026: SOP-07 leaves out service accounts and evidence retention, and 4 of 8 quarterly reviews failed (one missing, one late, one self-review, one removal still open). Pat has the open removal done the same day and its use since January 9 checked, will have SOP-07 revised to cover both gaps, and owns the failures as risk R-13 with a review date of April 30, 2027."

## Sources and further reading

Sources checked as of November 19, 2026 (Module 27 review; first checked November 7, 2026). Northstar's documents, reviews, triage, exceptions and campaigns are made-up teaching data; the scan results are real for the authoring system.

- U.S. Securities and Exchange Commission, [SEC Announces Three Actions Charging Deficient Cybersecurity Procedures](https://www.sec.gov/newsroom/press-releases/2021-169) (press release 2021-169, August 30, 2021): the eight firms, the account takeovers and dates, the customers affected, Regulation S-P's Safeguards Rule, the penalties, settlement without admitting or denying, and the Cyber Unit chief's quote.
- NIST, [SP 800-12 Rev. 1, An Introduction to Information Security](https://csrc.nist.gov/pubs/sp/800/12/r1/final) (June 2017), Chapter 5: policy types, and how standards, guidelines and procedures relate to policy.
- NIST, [SP 800-53 Rev. 5 (Release 5.2.0)](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), via the pinned OSCAL content in [usnistgov/oscal-content release v1.6.0](https://github.com/usnistgov/oscal-content/releases/tag/v1.6.0): AC-1, AT-2, AT-2(1), AT-2(3), CM-6 and CA-2 text in the lesson's extract.
- Public Company Accounting Oversight Board, [AS 2201: An Audit of Internal Control Over Financial Reporting That Is Integrated with An Audit of Financial Statements](https://pcaobus.org/oversight/standards/auditing-standards/details/AS2201), paragraphs .42 to .45: testing design effectiveness and operating effectiveness, and the procedures for each.
- NIST, [Security Content Automation Protocol (SCAP)](https://csrc.nist.gov/projects/security-content-automation-protocol): what SCAP is and its versions.
- OpenSCAP, [OpenSCAP User Manual](https://static.open-scap.org/openscap-1.3/oscap_user_manual.html): `oscap xccdf eval`, `--profile`, `--results`, `--remediate`, tailoring, and result values; and the [oscap(8) manual page](https://github.com/OpenSCAP/openscap/blob/maint-1.3/utils/oscap.8): exit status 0, 1 and 2, the `--remediate` warning and `--tailoring-file`.
- ComplianceAsCode, [content repository](https://github.com/ComplianceAsCode/content) (formerly SCAP Security Guide) and [release v0.1.82](https://github.com/ComplianceAsCode/content/releases/tag/v0.1.82) (September 1, 2026): release assets including the ZIP and its `.sha512` file.
- Ubuntu, [openscap-scanner in noble](https://packages.ubuntu.com/noble/openscap-scanner) (1.3.9+dfsg-1.1ubuntu2, universe) and [ssg-debderived in noble](https://packages.ubuntu.com/noble/ssg-debderived) (0.1.71-1).
- NIST, [SP 800-126 Rev. 3, The Technical Specification for the Security Content Automation Protocol (SCAP): SCAP Version 1.3](https://csrc.nist.gov/pubs/sp/800/126/r3/final) (February 2018): the definition of SCAP 1.3; and [SP 800-126 Rev. 4](https://csrc.nist.gov/pubs/sp/800/126/r4/final) (final June 8, 2026) with NIST's [SCAP 1.4 page](https://csrc.nist.gov/Projects/security-content-automation-protocol/scap-releases/scap-1-4): SCAP 1.4 as the current final release.
- Center for Internet Security, [CIS Benchmarks FAQ](https://www.cisecurity.org/cis-benchmarks/cis-benchmarks-faq): what the Level 1 and Level 2 profiles are for.
- Center for Internet Security, [CIS Ubuntu Linux Benchmarks](https://www.cisecurity.org/benchmark/ubuntu_linux): Ubuntu Linux 24.04 LTS benchmark listed at version 2.0.0 (the SSG 0.1.82 profile names v1.0.0). The rule title "Ensure LDAP client is not installed" and its CIS reference 2.2.5 are read from the SSG 0.1.82 Ubuntu 24.04 data stream.
- NIST, [SP 800-50 Rev. 1, Building a Cybersecurity and Privacy Learning Program](https://csrc.nist.gov/pubs/sp/800/50/r1/final) (September 2024): behavior change, measurement beyond compliance, and phishing exercises that are not punitive.

---

Previous: [Risk registers and treatment](27-01_risk-management.md) (Lesson 27.1)

[Module 27 overview](00_Module_overview.md)

Next: [Vendors and contracts](27-03_vendor-risk.md) (Lesson 27.3)
