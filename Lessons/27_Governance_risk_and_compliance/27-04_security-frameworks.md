# Lesson 27.4: Security frameworks

Module 27: Governance, risk and compliance · about 135 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

On June 6, 2025, Executive Order 14306 gave NIST a deadline: by September 2, 2025, update SP 800-53, the federal catalog of security and privacy controls, "to provide guidance on how to securely and reliably deploy patches and updates." NIST published SP 800-53 Release 5.2.0 on August 27, 2025. NIST's announcement says the release focuses on the security and reliability of software updates and patches, and its publication page lists what is new: SA-15(13), SA-24 and SI-02(07). The assessment guide, SP 800-53A, changed with it. The baselines in SP 800-53B did not change, but got a new release number to stay in step.

Nothing was breached to cause that change. A framework is a living document: it gets new items, revised wording and new release numbers. An organization that says "we follow NIST" has to say which document, which release, and which items, or it cannot show anyone what it actually does.

Northstar's board audit committee (FAKE) has asked exactly that as part of its Q1 2027 post-incident review: which frameworks does Northstar follow, how do its controls line up with them, and what proof does it have, including proof from the vendors that host its systems? This lesson builds that answer.

## Before you start

- Recall security controls and NIST SP 800-53 from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), and CSF 2.0's six functions from [Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1). This lesson uses CSF 2.0; it does not re-teach it.
- Security baseline and CIS Benchmarks come from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7); Risk acceptance from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1).
- From this module: risk owners in [Risk registers and treatment](27-01_risk-management.md) (Lesson 27.1), operating effectiveness and the evidence record in [Policies and controls](27-02_policies.md) (Lesson 27.2), and SOC 2 reports in [Vendors and contracts](27-03_vendor-risk.md) (Lesson 27.3).
- Work in a Linux shell as an ordinary user, no root: Python 3, standard library only. Tested on Ubuntu 24.04.5 under WSL2 with Python 3.12.3 and no extra packages; every output below was confirmed there on November 13, 2026 (kernel 6.18.58.1-microsoft-standard-WSL2), except the evidence record, which was run again on January 1, 2027 in a Linux container with the same Python version.

Every Northstar control, mapping, vendor, certificate and report in this lesson is made up and labeled FAKE. The NIST text is real: it comes from NIST's own machine-readable catalog. CIS Controls and ISO/IEC 27001 items are cited by number only, because their text is licensed.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Look up an SP 800-53 control, its enhancements, baselines and parameters, and place it under a CSF 2.0 outcome.
- Map your own controls to NIST, CIS and ISO items, and say where a mapping is partial.
- Tell what an ISO certificate, a SOC 2 report, an organization's own check and a government authorization each prove, and what they do not.
- Record the review as evidence someone else can check.

## NIST frameworks and catalogs

### The problem

Pat Walsh's (`pwalsh`) honest first answer to the committee is "a bit of everything". The incident response plan uses CSF 2.0 language, the IT team cites SP 800-53 control IDs, a research partner asked about ISO 27001, and nobody has written down how those fit together. Before mapping anything, you need the vocabulary.

### Frameworks, catalogs and baselines

A **security framework** is a published structure of outcomes, controls or requirements that an organization uses to organize its security program, measure it and explain it to others. Frameworks differ in how specific they are, and that difference matters.

CSF 2.0 sits at the outcome level. Its six functions (Govern, Identify, Protect, Detect, Respond, Recover) break down into categories and subcategories such as PR.AA-03, "Users, services, and hardware are authenticated." NIST says plainly that "The CSF does not prescribe how outcomes should be achieved." An organization describes where it stands in an **Organizational Profile**: a description of its current and/or target cybersecurity posture in terms of CSF outcomes. A Current Profile lists the outcomes it achieves now; a Target Profile lists the ones it has selected and prioritized.

A **control catalog** is a published list of specific controls, each with an identifier, a statement of what to do and supporting guidance. SP 800-53 Revision 5 is the best-known one: NIST calls it "a catalog of security and privacy controls," organized in 20 families from Access Control to Supply Chain Risk Management.

Two features of the catalog matter for reading it. A **control enhancement** is a numbered addition to a base control that adds functionality or specificity, or increases strength; IA-2(1) is enhancement 1 of IA-2. Selecting an enhancement always means also implementing the base control. An **organization-defined parameter** is a blank in a control statement, written "[Assignment: organization-defined ...]", that the organization fills with its own value, such as a time period or a frequency. Until you fill it, the control does not say how fast or how often.

Nobody implements all of SP 800-53. A **control baseline** is a predefined starting set of controls for a given impact level, which the organization then tailors. The impact level says how bad it would be if the system's information lost confidentiality, integrity or availability: NIST's FIPS 199 calls a limited adverse effect low, a serious one moderate and a severe or catastrophic one high.

Tailoring means adjusting the starting set to the system: dropping controls that do not apply, adding ones its risk calls for and filling in the parameters, with the reasons written down. SP 800-53B holds three security baselines, one each for low, moderate and high impact systems, plus a privacy baseline applied regardless of impact level.

In the pinned NIST data this course uses (OSCAL content release v1.6.0), the baseline profiles list 149 control and enhancement IDs for LOW, 287 for MODERATE, 370 for HIGH and 96 for PRIVACY. Most of the catalog is in no baseline at all: of the 915 controls and enhancements in the 17 families this module's data covers, 540 are in none. Those exist for organizations whose risk calls for them.

NIST publishes the catalog, the baselines and CSF 2.0 in OSCAL (Open Security Controls Assessment Language), a machine-readable format for control catalogs and assessment data. Each extract's `source_version` is the version of NIST's file: 5.2.0 for SP 800-53, and 1.2.1 for the OSCAL edition of CSF 2.0, not a CSF version.

### Worked example: look up controls

The block writes a small extract of the pinned catalog, made by the course's extract tool and pasted unchanged, then looks up five controls.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/frameworks if it is not there yet and work in it
mkdir -p ~/m27lab/frameworks && cd ~/m27lab/frameworks
# Write the small extract of the pinned SP 800-53 catalog, pasted unchanged from the course's extract tool
cat > nist-extract.json <<'EOF'
{
 "note": "Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "5.2.0",
 "items": [
  {
   "id": "ia-2",
   "label": "IA-2",
   "family": "ia",
   "title": "Identification and Authentication (Organizational Users)",
   "enhancement_of": null,
   "statement": [
    "Uniquely identify and authenticate organizational users and associate that unique identification with processes acting on behalf of those users."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "ia-2.1",
   "label": "IA-2(1)",
   "family": "ia",
   "title": "Multi-factor Authentication to Privileged Accounts",
   "enhancement_of": "ia-2",
   "statement": [
    "Implement multi-factor authentication for access to privileged accounts."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "ia-2.2",
   "label": "IA-2(2)",
   "family": "ia",
   "title": "Multi-factor Authentication to Non-privileged Accounts",
   "enhancement_of": "ia-2",
   "statement": [
    "Implement multi-factor authentication for access to non-privileged accounts."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "ac-2.3",
   "label": "AC-2(3)",
   "family": "ac",
   "title": "Disable Accounts",
   "enhancement_of": "ac-2",
   "statement": [
    "Disable accounts within [Assignment: organization-defined time period] when the accounts:",
    "  (a) Have expired;",
    "  (b) Are no longer associated with a user or individual;",
    "  (c) Are in violation of organizational policy; or",
    "  (d) Have been inactive for [Assignment: organization-defined time period]."
   ],
   "baselines": [
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "cp-9",
   "label": "CP-9",
   "family": "cp",
   "title": "System Backup",
   "enhancement_of": null,
   "statement": [
    "a. Conduct backups of user-level information contained in [Assignment: organization-defined system components] [Assignment: organization-defined frequency];",
    "b. Conduct backups of system-level information contained in the system [Assignment: organization-defined frequency];",
    "c. Conduct backups of system documentation, including security- and privacy-related documentation [Assignment: organization-defined frequency] ; and",
    "d. Protect the confidentiality, integrity, and availability of backup information."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "au-6",
   "label": "AU-6",
   "family": "au",
   "title": "Audit Record Review, Analysis, and Reporting",
   "enhancement_of": null,
   "statement": [
    "a. Review and analyze system audit records [Assignment: organization-defined frequency] for indications of [Assignment: organization-defined inappropriate or unusual activity] and the potential impact of the inappropriate or unusual activity;",
    "b. Report findings to [Assignment: organization-defined personnel or roles] ; and",
    "c. Adjust the level of audit record review, analysis, and reporting within the system when there is a change in risk based on law enforcement information, intelligence information, or other credible sources of information."
   ],
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH"
   ]
  },
  {
   "id": "si-2.7",
   "label": "SI-2(7)",
   "family": "si",
   "title": "Root Cause Analysis",
   "enhancement_of": "si-2",
   "statement": [
    "a. Conduct root cause analysis to identify underlying causes of issues or failures.",
    "b. Develop actions to address the root cause of the issue or failure.",
    "c. Implement the actions and monitor the implementation for effectiveness."
   ],
   "baselines": []
  },
  {
   "id": "sa-15.13",
   "label": "SA-15(13)",
   "family": "sa",
   "title": "Logging Syntax",
   "enhancement_of": "sa-15",
   "statement": [
    "Require the developer of the system, system component, or system service to use [Assignment: organization-defined secure logging format(s)] to log [Assignment: organization-defined events types to log] at [Assignment: organization-defined level of detail to log]."
   ],
   "baselines": []
  }
 ]
}
EOF
# Write the titles of the related controls the lookup prints
cat > nist-related.json <<'EOF'
{
 "note": "Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "5.2.0",
 "items": [
  {
   "id": "ia-2.1",
   "label": "IA-2(1)",
   "family": "ia",
   "title": "Multi-factor Authentication to Privileged Accounts",
   "enhancement_of": "ia-2",
   "related": [
    "ac-5",
    "ac-6"
   ]
  },
  {
   "id": "cp-9",
   "label": "CP-9",
   "family": "cp",
   "title": "System Backup",
   "enhancement_of": null,
   "related": [
    "cp-2",
    "cp-6",
    "cp-10",
    "mp-4",
    "mp-5",
    "sc-8",
    "sc-12",
    "sc-13",
    "si-4",
    "si-13"
   ]
  }
 ]
}
EOF
# Write lookup.py: prints a control's title, baselines, parameters, statement and related controls
cat > lookup.py <<'EOF'
"""Look up SP 800-53 controls in this lesson's extract: title, base control or enhancement,
baselines, organization-defined parameters, statement and related controls."""
import json, re, sys
ext = json.load(open('nist-extract.json'))
related = {c['id']: c['related'] for c in json.load(open('nist-related.json'))['items']}
by_label = {c['label']: c for c in ext['items']}
print('source:', ext['note'].split(',')[0], '| SP 800-53 release', ext['source_version'])
for label in sys.argv[1:]:
    c = by_label.get(label)
    if c is None:
        print('\n%s: not in this extract' % label)
        continue
    odp = sum(len(re.findall(r'\[Assignment: organization-defined', s)) for s in c['statement'])
    kind = 'enhancement of ' + c['enhancement_of'].upper() if c['enhancement_of'] else 'base control'
    print('\n%s %s (%s)' % (c['label'], c['title'], kind))
    print('  baselines:', ', '.join(c['baselines']) or 'none')
    print('  organization-defined parameters:', odp)
    for line in c['statement']:
        print('  |', line)
    if c['id'] in related:
        print('  related:', ' '.join(r.upper() for r in related[c['id']]))
    enh = [x['label'] for x in ext['items'] if x['enhancement_of'] == c['id']]
    if enh:
        print('  enhancements in this extract:', ', '.join(enh))
EOF
# Look up five controls (quoted so the shell does not read the brackets)
python3 lookup.py IA-2 'IA-2(1)' 'AC-2(3)' CP-9 'SI-2(7)'
)
```
```text
source: Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322) | SP 800-53 release 5.2.0

IA-2 Identification and Authentication (Organizational Users) (base control)
  baselines: LOW, MODERATE, HIGH
  organization-defined parameters: 0
  | Uniquely identify and authenticate organizational users and associate that unique identification with processes acting on behalf of those users.
  enhancements in this extract: IA-2(1), IA-2(2)

IA-2(1) Multi-factor Authentication to Privileged Accounts (enhancement of IA-2)
  baselines: LOW, MODERATE, HIGH
  organization-defined parameters: 0
  | Implement multi-factor authentication for access to privileged accounts.
  related: AC-5 AC-6

AC-2(3) Disable Accounts (enhancement of AC-2)
  baselines: MODERATE, HIGH
  organization-defined parameters: 2
  | Disable accounts within [Assignment: organization-defined time period] when the accounts:
  |   (a) Have expired;
  |   (b) Are no longer associated with a user or individual;
  |   (c) Are in violation of organizational policy; or
  |   (d) Have been inactive for [Assignment: organization-defined time period].

CP-9 System Backup (base control)
  baselines: LOW, MODERATE, HIGH
  organization-defined parameters: 4
  | a. Conduct backups of user-level information contained in [Assignment: organization-defined system components] [Assignment: organization-defined frequency];
  | b. Conduct backups of system-level information contained in the system [Assignment: organization-defined frequency];
  | c. Conduct backups of system documentation, including security- and privacy-related documentation [Assignment: organization-defined frequency] ; and
  | d. Protect the confidentiality, integrity, and availability of backup information.
  related: CP-2 CP-6 CP-10 MP-4 MP-5 SC-8 SC-12 SC-13 SI-4 SI-13

SI-2(7) Root Cause Analysis (enhancement of SI-2)
  baselines: none
  organization-defined parameters: 0
  | a. Conduct root cause analysis to identify underlying causes of issues or failures.
  | b. Develop actions to address the root cause of the issue or failure.
  | c. Implement the actions and monitor the implementation for effectiveness.
```

IA-2 is a base control with two enhancements in this extract. AC-2(3) has two organization-defined parameters and is in the MODERATE and HIGH baselines but not LOW. CP-9 has four parameters and a list of related controls; "related" is NIST pointing you to controls that work together with it, not a requirement to implement them. SI-2(7), one of the Release 5.2.0 additions, is in no baseline: it is there for organizations that choose it. NIST's publication page writes it SI-02(07), with leading zeros; it is the same item as SI-2(7).

How `lookup.py` works: `sys.argv[1:]` is the list of labels you typed after the script name. `by_label` is a dictionary from each label, such as `AC-2(3)`, to its record. For the parameter count, `re.findall` returns every match of the pattern `\[Assignment: organization-defined` in a statement line (the backslash makes the bracket a plain character), and `sum` adds the matches up. Quote a label that has parentheses, as in `'IA-2(1)'`, or the shell reads the parentheses as its own syntax. The pattern finds only Assignment blanks. SP 800-53 also writes some parameters as a Selection, a choice among listed options in the form `[Selection: ...]`, and this counter would miss those. None of the controls in this extract has one, so these counts are right, but count both kinds before you reuse the script on other controls.

### Worked example: fill parameters and place under CSF

Northstar's four FAKE controls, NS-01 to NS-04, each name the SP 800-53 items they implement and the CSF subcategory they support. `place.py` fills Northstar's parameter values into the statements, groups the controls under CSF categories and checks them against the MODERATE baseline, Northstar's FAKE choice for the portal.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Write the extract of CSF 2.0 categories the controls are placed under
cat > csf-extract.json <<'EOF'
{
 "note": "Extract from csf-2.0-subset.json (sha256 25aab57a6925e850), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "1.2.1",
 "items": [
  {
   "id": "PR.AA",
   "function": "PR",
   "title": "Identity Management, Authentication, and Access Control",
   "statement": "Access to physical and logical assets is limited to authorized users, services, and hardware and managed commensurate with the assessed risk of unauthorized access"
  },
  {
   "id": "PR.AA-01",
   "function": "PR",
   "category": "PR.AA",
   "statement": "Identities and credentials for authorized users, services, and hardware are managed by the organization"
  },
  {
   "id": "PR.AA-03",
   "function": "PR",
   "category": "PR.AA",
   "statement": "Users, services, and hardware are authenticated"
  },
  {
   "id": "PR.DS",
   "function": "PR",
   "title": "Data Security",
   "statement": "Data are managed consistent with the organization's risk strategy to protect the confidentiality, integrity, and availability of information"
  },
  {
   "id": "PR.DS-11",
   "function": "PR",
   "category": "PR.DS",
   "statement": "Backups of data are created, protected, maintained, and tested"
  },
  {
   "id": "DE.AE",
   "function": "DE",
   "title": "Adverse Event Analysis",
   "statement": "Anomalies, indicators of compromise, and other potentially adverse events are analyzed to characterize the events and detect cybersecurity incidents"
  },
  {
   "id": "DE.AE-02",
   "function": "DE",
   "category": "DE.AE",
   "statement": "Potentially adverse events are analyzed to better understand associated activities"
  }
 ]
}
EOF
# Write Northstar's FAKE controls
cat > northstar-controls-FAKE.csv <<'EOF'
id,name,owner,nist,csf,parameters
NS-01,MFA for portal admin accounts,jdoe,IA-2 IA-2(1),PR.AA-03,
NS-02,Disable unused service accounts,jdoe,AC-2(3),PR.AA-01,5 business days|45 days
NS-03,Offline backup of research data,jdoe,CP-9,PR.DS-11,portal01 and the research share|daily|weekly|monthly
NS-04,Review of portal export logs,jlee,AU-6,DE.AE-02,weekly|exports over 1000 rows or to unknown addresses|pwalsh
EOF
# Write place.py: fills Northstar's parameters, places its controls under CSF categories, checks them against a baseline
cat > place.py <<'EOF'
"""Fill Northstar's organization-defined parameters, place its FAKE controls under CSF 2.0
categories, and check them against one SP 800-53 baseline (only the controls in this extract)."""
import csv, json, re, sys
baseline = sys.argv[1] if len(sys.argv) > 1 else 'MODERATE'
nist = {c['label']: c for c in json.load(open('nist-extract.json'))['items']}
csf = {c['id']: c for c in json.load(open('csf-extract.json'))['items']}
rows = list(csv.DictReader(open('northstar-controls-FAKE.csv')))
print('== Organization-defined parameters filled in (FAKE values)')
for r in rows:
    vals = [v for v in r['parameters'].split('|') if v]
    for label in r['nist'].split():
        text = '\n'.join(nist[label]['statement'])
        need = len(re.findall(r'\[Assignment: organization-defined[^\]]*\]', text))
        if not need:
            continue
        if len(vals) != need:
            print('%s %s: %d parameters needed, %d given' % (r['id'], label, need, len(vals)))
            continue
        it = iter(vals)
        filled = re.sub(r'\[Assignment: organization-defined[^\]]*\]', lambda m: '<' + next(it) + '>', text)
        print('%s %s:' % (r['id'], label))
        for line in filled.split('\n'):
            print('  ' + line)
print('\n== Placed under CSF 2.0 (Northstar\'s placement)')
for cat in sorted(k for k in csf if '-' not in k):
    print('%s %s: %s' % (csf[cat]['function'], cat, csf[cat]['title']))
    for sub in sorted(k for k in csf if csf[k].get('category') == cat):
        here = ['%s (%s)' % (r['id'], r['nist']) for r in rows if r['csf'] == sub]
        print('  %s %s' % (sub, csf[sub]['statement']))
        print('    -> ' + (', '.join(here) or 'no Northstar control'))
print('\n== %s baseline check (controls in this extract only)' % baseline)
have = {label: r['id'] for r in rows for label in r['nist'].split()}
for label, c in nist.items():
    if baseline in c['baselines']:
        print('  %-10s %-8s %s' % (label, have.get(label, 'MISSING'), c['title']))
none = [label for label, c in nist.items() if not c['baselines']]
print('  in no baseline:', ', '.join(none))
EOF
# Place the controls and check them against the MODERATE baseline
python3 place.py MODERATE
)
```
```text
== Organization-defined parameters filled in (FAKE values)
NS-02 AC-2(3):
  Disable accounts within <5 business days> when the accounts:
    (a) Have expired;
    (b) Are no longer associated with a user or individual;
    (c) Are in violation of organizational policy; or
    (d) Have been inactive for <45 days>.
NS-03 CP-9:
  a. Conduct backups of user-level information contained in <portal01 and the research share> <daily>;
  b. Conduct backups of system-level information contained in the system <weekly>;
  c. Conduct backups of system documentation, including security- and privacy-related documentation <monthly> ; and
  d. Protect the confidentiality, integrity, and availability of backup information.
NS-04 AU-6:
  a. Review and analyze system audit records <weekly> for indications of <exports over 1000 rows or to unknown addresses> and the potential impact of the inappropriate or unusual activity;
  b. Report findings to <pwalsh> ; and
  c. Adjust the level of audit record review, analysis, and reporting within the system when there is a change in risk based on law enforcement information, intelligence information, or other credible sources of information.

== Placed under CSF 2.0 (Northstar's placement)
DE DE.AE: Adverse Event Analysis
  DE.AE-02 Potentially adverse events are analyzed to better understand associated activities
    -> NS-04 (AU-6)
PR PR.AA: Identity Management, Authentication, and Access Control
  PR.AA-01 Identities and credentials for authorized users, services, and hardware are managed by the organization
    -> NS-02 (AC-2(3))
  PR.AA-03 Users, services, and hardware are authenticated
    -> NS-01 (IA-2 IA-2(1))
PR PR.DS: Data Security
  PR.DS-11 Backups of data are created, protected, maintained, and tested
    -> NS-03 (CP-9)

== MODERATE baseline check (controls in this extract only)
  IA-2       NS-01    Identification and Authentication (Organizational Users)
  IA-2(1)    NS-01    Multi-factor Authentication to Privileged Accounts
  IA-2(2)    MISSING  Multi-factor Authentication to Non-privileged Accounts
  AC-2(3)    NS-02    Disable Accounts
  CP-9       NS-03    System Backup
  AU-6       NS-04    Audit Record Review, Analysis, and Reporting
  in no baseline: SI-2(7), SA-15(13)
```

Filled in, AC-2(3) now says something testable: disable a qualifying account within 5 business days, and treat 45 days without use as inactive. The baseline check finds the gap that matters most after November: IA-2(2), multi-factor authentication for non-privileged accounts, has no Northstar control. The people phished in November were ordinary users, and NS-01 covers only admins. The portal's sign-in page has asked every user for a security key since it reopened on November 6 ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)), but no written control says so, and email and VPN sign-ins don't ask for one yet. The CSF placement is Northstar's own judgment; NIST publishes official mappings between CSF 2.0 and SP 800-53 in its Cybersecurity and Privacy Reference Tool (CPRT), and a real program would check its placement against them.

How `place.py` fills the blanks: it splits the `parameters` column on `|` into a list of values, counts the blanks in the control's statement, and prints a 'parameters needed, ... given' line instead if the two numbers differ. In the pattern, `[^\]]*` means any run of characters that are not a closing bracket, so one match is one whole blank. `re.sub` replaces each match with the result of a small function (`lambda m: ...` is a one-line function with no name), and `iter` and `next` hand out the values one at a time: the first value fills the first blank, the second fills the second, and so on. The order of values in the CSV therefore matters. The baseline check compares the exact text you pass, so `MODERATE` works and `moderate` lists nothing.

### Check your understanding

1. A colleague writes "we implement AC-2(3)" because it's in the MODERATE baseline. Explain why that isn't testable until Northstar fills in the parameters.
2. SI-2(7) is in no baseline. Does that mean Northstar should ignore it? Explain using what a baseline is.

## CIS and ISO

### The problem

Dana's (`dana`) research partners ask whether Northstar is "ISO 27001", and the cyber insurer's renewal form asks about CIS Controls. Jordan Lee (`jlee`) does not want three security programs. They want one set of Northstar controls, mapped to each framework that someone asks about.

### CIS Controls

The CIS Critical Security Controls, version 8.1, are a prioritized set of safeguards from the Center for Internet Security: 153 Safeguards grouped under numbered Controls, such as Control 6, Access Control Management, with Safeguard 6.5, Require MFA for Administrative Access. CIS sorts Safeguards into Implementation Groups based on an enterprise's risk profile and resources. There are three, IG1 to IG3. IG1 is what CIS calls essential cyber hygiene, the set every enterprise should apply, IG2 builds on IG1, and IG3 includes all the Safeguards. Version 8.1 realigned its mappings to CSF 2.0 and added the Govern function. Do not confuse them with the CIS Benchmarks from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7): a Benchmark is a configuration guide for one product, while the Controls describe what a security program should do.

### ISO/IEC 27001 and 27002

ISO/IEC 27001:2022 sets requirements for an information security management system (ISMS): how the organization sets scope, assesses risk, chooses controls, runs them and improves them. Its Annex A lists reference controls by number, such as 8.13 for information backup; ISO/IEC 27002:2022 gives guidance on each. Both are paid standards, so this course cites numbers and paraphrases.

The key ISO document for this lesson is the **Statement of Applicability (SoA)**: the document an ISO/IEC 27001 ISMS produces that lists the Annex A controls, says which are needed and whether they are implemented, and justifies each inclusion and exclusion. Excluding a control is allowed. Excluding it without a reason is not.

### Crosswalks

A **crosswalk** is a table that records how items in one framework or control set relate to items in another. NIST IR 8477 (February 2024) separates a plain crosswalk, which only says a relationship exists, from set theory mapping, which says what kind: concept A is equal to B, a subset of B, a superset of B, intersects with B (each has content the other lacks), or has no relationship. The kind matters. "Mapped" is not the same as "covered". A control can be equal to at most one item in a framework: if it were equal to two, those two items would be equal to each other.

### Worked example: crosswalk Northstar's controls

`mappings-FAKE.csv` maps each Northstar control to items in SP 800-53, CIS Controls v8.1 and ISO/IEC 27001:2022 Annex A, with an IR 8477 relationship type. `required-FAKE.csv` lists the items Northstar needs to cover, in three sets: the MODERATE items from the extract (except the base control IA-2, whose enhancements stand for it here), Northstar's CIS target Safeguards, and the Annex A controls Northstar's FAKE SoA marks applicable.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Write the FAKE mappings from Northstar's controls to framework item numbers, with relationship types
cat > mappings-FAKE.csv <<'EOF'
ns,framework,item,relationship
NS-01,800-53,IA-2(1),subset of
NS-01,CIS,6.5,subset of
NS-01,ISO,8.5,subset of
NS-02,800-53,AC-2(3),subset of
NS-02,CIS,5.3,subset of
NS-02,CIS,5.5,intersects with
NS-02,ISO,5.18,intersects with
NS-03,800-53,CP-9,subset of
NS-03,CIS,11.2,subset of
NS-03,CIS,11.4,intersects with
NS-03,ISO,8.13,subset of
NS-04,800-53,AU-6,subset of
NS-04,CIS,8.11,subset of
NS-04,ISO,8.15,intersects with
NS-04,ISO,8.16,intersects with
EOF
# Write the FAKE list of framework items Northstar must cover
cat > required-FAKE.csv <<'EOF'
framework,item,why
800-53,IA-2(1),MODERATE baseline
800-53,IA-2(2),MODERATE baseline
800-53,AC-2(3),MODERATE baseline
800-53,CP-9,MODERATE baseline
800-53,AU-6,MODERATE baseline
CIS,5.3,Northstar target
CIS,5.5,Northstar target
CIS,6.3,Northstar target
CIS,6.5,Northstar target
CIS,8.11,Northstar target
CIS,11.2,Northstar target
CIS,11.4,Northstar target
CIS,11.5,Northstar target
ISO,5.18,applicable in Northstar SoA
ISO,8.5,applicable in Northstar SoA
ISO,8.13,applicable in Northstar SoA
ISO,8.15,applicable in Northstar SoA
ISO,8.16,applicable in Northstar SoA
EOF
# Write crosswalk.py: crosswalks the controls to item numbers and reports coverage
cat > crosswalk.py <<'EOF'
"""Crosswalk FAKE Northstar controls to framework item numbers (numbers only, no framework text).
Relationship types follow NIST IR 8477 set theory mapping: the Northstar control is
'equal', 'subset of', 'superset of' or 'intersects with' the framework item."""
import csv
from collections import defaultdict
maps = list(csv.DictReader(open('mappings-FAKE.csv')))
req = list(csv.DictReader(open('required-FAKE.csv')))
out = ['Crosswalk (FAKE Northstar controls; CIS Controls v8.1 and ISO/IEC 27001:2022 Annex A cited by number only)']
by_ns = defaultdict(list)
for m in maps:
    by_ns[m['ns']].append('%s %s [%s]' % (m['framework'], m['item'], m['relationship']))
for ns in sorted(by_ns):
    out.append('%s  %s' % (ns, ' | '.join(by_ns[ns])))
out.append('')
out.append('Coverage of required items')
for fw in ('800-53', 'CIS', 'ISO'):
    need = [r['item'] for r in req if r['framework'] == fw]
    hit = {m['item'] for m in maps if m['framework'] == fw}
    gaps = [i for i in need if i not in hit]
    full = [i for i in need if any(m['item'] == i and m['framework'] == fw and m['relationship'] == 'equal' for m in maps)]
    out.append('  %-6s %d/%d mapped, %d fully (equal)  gaps: %s' % (fw, len(need) - len(gaps), len(need), len(full), ' '.join(gaps) or '-'))
out.append('')
multi = defaultdict(list)
for m in maps:
    multi[(m['ns'], m['framework'])].append(m['item'])
out.append('One Northstar control, several items in one framework:')
for (ns, fw), items in sorted(multi.items()):
    if len(items) > 1:
        out.append('  %s -> %s %s' % (ns, fw, ', '.join(items)))
shared = defaultdict(list)
for m in maps:
    shared[(m['framework'], m['item'])].append(m['ns'])
many = ['%s %s <- %s' % (fw, i, ', '.join(n)) for (fw, i), n in sorted(shared.items()) if len(n) > 1]
out.append('One item, several Northstar controls: ' + ('; '.join(many) or 'none'))
partial = sum(1 for m in maps if m['relationship'] != 'equal')
out.append('Mapping rows: %d, of which not equal: %d' % (len(maps), partial))
open('crosswalk-report.txt', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
EOF
# Print the crosswalk and the coverage of the required items
python3 crosswalk.py
)
```
```text
Crosswalk (FAKE Northstar controls; CIS Controls v8.1 and ISO/IEC 27001:2022 Annex A cited by number only)
NS-01  800-53 IA-2(1) [subset of] | CIS 6.5 [subset of] | ISO 8.5 [subset of]
NS-02  800-53 AC-2(3) [subset of] | CIS 5.3 [subset of] | CIS 5.5 [intersects with] | ISO 5.18 [intersects with]
NS-03  800-53 CP-9 [subset of] | CIS 11.2 [subset of] | CIS 11.4 [intersects with] | ISO 8.13 [subset of]
NS-04  800-53 AU-6 [subset of] | CIS 8.11 [subset of] | ISO 8.15 [intersects with] | ISO 8.16 [intersects with]

Coverage of required items
  800-53 4/5 mapped, 0 fully (equal)  gaps: IA-2(2)
  CIS    6/8 mapped, 0 fully (equal)  gaps: 6.3 11.5
  ISO    5/5 mapped, 0 fully (equal)  gaps: -

One Northstar control, several items in one framework:
  NS-02 -> CIS 5.3, 5.5
  NS-03 -> CIS 11.2, 11.4
  NS-04 -> ISO 8.15, 8.16
One item, several Northstar controls: none
Mapping rows: 15, of which not equal: 15
```

ISO reads 5 of 5 mapped, and none of the five is an equal match. CIS has none either. NS-03 backs up two systems, so it is a subset of 11.2 (automated backups of all in-scope assets, at least weekly), and it intersects with 11.4 (an isolated instance of recovery data): NS-03 is offline, but only for those two systems, and it adds its own daily, weekly and monthly schedule. NS-01 is a subset of CIS 6.5 because CIS asks for MFA on all administrative access and Northstar's control covers portal admins only. NS-02 touches two CIS Safeguards, and NS-04 two ISO controls: one control, several items, which is normal. The two CIS gaps are real work: 6.3 (MFA for externally exposed applications: the portal asks for a security key, but email is exposed too and doesn't yet) and 11.5 (test data recovery). The second one also shows in CSF: PR.DS-11 says backups are tested, and NS-03 never mentions a test.

How `crosswalk.py` counts: `defaultdict(list)` is a dictionary that starts an empty list the first time it sees a key, so the script can group rows by Northstar control, or by framework item, without checking first. A required item counts as mapped if any row names it, whatever the relationship. It counts as fully covered only when a row says `equal`. That last rule is a shortcut. In IR 8477, concept A is a superset of B when it contains everything B does and more, so a Northstar control that is a superset of an item also covers all of it, and the script would wrongly count that row as not fully covered. No row here uses superset of, so these numbers are right; a real crosswalk counts both equal and superset of as full coverage of the item.

The picture draws the worked example's crosswalk: each Northstar control, the framework items it maps to, and the kind of relationship on each line.

![Northstar's four FAKE controls mapped to required framework items in the worked example, with the set theory relationship on each line. NS-01 MFA for portal admin accounts: subset of 800-53 IA-2(1), CIS 6.5 and ISO 8.5. NS-02 disable unused service accounts: subset of AC-2(3) and CIS 5.3, intersects with CIS 5.5 and ISO 5.18. NS-03 offline backup of research data: subset of CP-9, CIS 11.2 and ISO 8.13, intersects with CIS 11.4. NS-04 review of portal export logs: subset of AU-6 and CIS 8.11, intersects with ISO 8.15 and 8.16. None of the 15 lines is equal. Required items with no Northstar control: 800-53 IA-2(2), CIS 6.3 and CIS 11.5. Coverage: 800-53 4 of 5 mapped, CIS 6 of 8, ISO 5 of 5, none fully](assets/27-04-crosswalk.svg)

### Check your understanding

3. ISO shows 5 of 5 mapped. Why would telling the committee "we fully cover ISO" be wrong, using the relationship types in the output?
4. A manager expects each control in one framework to match exactly one in another. Explain, using NS-02, why mappings rarely work that way.

## Assurance and sector requirements

### The problem

Northstar's portal runs at a hosting provider, and lims-samples lives in a SaaS LIMS (both FAKE). The hosting provider sent an ISO certificate, the LIMS vendor sent a SOC 2 report and a filled-in questionnaire, and Jordan scored Northstar against CIS IG1 themselves. The committee wants to know which of these it can rely on.

### What each kind of proof says

Each kind of assurance answers a different question, so check four things every time: who tested, against what, for which scope, and for which period.

- ISO/IEC 27001 certification: an accredited certification body audits the management system and issues a certificate with a scope and a validity period. ISO itself says it is "not involved in certification" and does not issue certificates. A certificate says the ISMS for that scope conformed when audited. It does not report how any one control performed.
- SOC 2 report: an examination by a CPA of controls at a service organization relevant to security, availability, processing integrity, confidentiality or privacy, as [Vendors and contracts](27-03_vendor-risk.md) (Lesson 27.3) covers. A Type 2 report covers a period and describes the tests and any exceptions found.
- A **self-assessment** is an organization's own evaluation of its controls against a framework, with nobody independent checking it. It is useful for finding gaps, and it is a claim, not proof.
- An **authorization to operate (ATO)** is an official management decision by a senior federal official to let an information system operate and to explicitly accept the risk, based on an agreed set of security and privacy controls. It is one agency's risk acceptance for one system, not a grade.

### Sector requirements

Some markets add their own requirements on top of frameworks. Two US federal examples:

- FedRAMP covers cloud services used by federal agencies. Under its Consolidated Rules for 2026, effective July 4, 2026, FedRAMP renamed "FedRAMP authorization" to "FedRAMP Certification" so that it is not confused with an agency's ATO, which it is not. FedRAMP stops accepting new Rev5 certifications on June 11, 2027 and is moving providers to its 20x process.
- CMMC covers defense contractors under 32 CFR part 170, which defines Level 1 and Level 2 self-assessments and a Level 2 certification assessment. Level 2 is based on the 110 requirements of NIST SP 800-171 Revision 2. The Department of Defense CIO's CMMC page says implementation began on November 10, 2025, that Phase 2 was suspended on July 13, 2026, and that the program is paused in Phase 1, where it may require self-assessments only.

Whether any sector rule binds Northstar depends on its contracts, which is a question for Rosa Morales (`rmorales`), not for a script.

### Worked example: read the assurance documents

`assure.py` reads four FAKE documents and prints, for each, who issued it, whether its scope covers the service Northstar actually uses, its dates as of February 15, 2027, and what it can prove. `evidence.py` then writes the review's evidence record in the Module 27 format.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Write the four FAKE assurance documents (certificates and reports from vendors)
cat > assurance-FAKE.json <<'EOF'
[
 {"id": "A-01", "about": "FAKE PortalHost Inc. (hosts portal01)", "kind": "certification",
  "what": "ISO/IEC 27001:2022 certificate", "issued_by": "FAKE Certification Body Ltd (accredited)",
  "scope": "data center operations at site PHX-2", "start": "2025-04-01", "end": "2028-03-31",
  "covers_service": false, "tested_operation": false, "exceptions": null},
 {"id": "A-02", "about": "FAKE LIMS Cloud Co. (lims-samples SaaS)", "kind": "attestation report",
  "what": "SOC 2 Type 2 report, Security and Availability", "issued_by": "FAKE CPA firm LLP",
  "scope": "LIMS SaaS production platform", "start": "2026-01-01", "end": "2026-09-30",
  "covers_service": true, "tested_operation": true, "exceptions": 2},
 {"id": "A-03", "about": "FAKE LIMS Cloud Co. (lims-samples SaaS)", "kind": "self-assessment",
  "what": "Vendor security questionnaire answered by the vendor", "issued_by": "the vendor itself",
  "scope": "LIMS SaaS production platform", "start": "2026-12-05", "end": "2026-12-05",
  "covers_service": true, "tested_operation": false, "exceptions": null},
 {"id": "A-04", "about": "Northstar (FAKE)", "kind": "self-assessment",
  "what": "CIS Controls v8.1 IG1 self-assessment by jlee", "issued_by": "Northstar security team",
  "scope": "portal01, research share, admin accounts", "start": "2027-02-10", "end": "2027-02-10",
  "covers_service": true, "tested_operation": false, "exceptions": null}
]
EOF
# Write assure.py: says what each assurance document can and cannot prove, as of a fixed date
cat > assure.py <<'EOF'
"""Read FAKE assurance documents and say what each can and cannot prove, as of a fixed date."""
import datetime as dt, json, sys
src = sys.argv[1] if len(sys.argv) > 1 else 'assurance-FAKE.json'
as_of = dt.date(2027, 2, 15)
proves = {
    'certification': 'a third party audited a management system for the stated scope and found it conformed',
    'attestation report': 'an independent CPA tested the described controls for the stated period',
    'self-assessment': 'what the organization says about itself; nobody independent checked it',
}
out = []
for d in json.load(open(src)):
    end = dt.date.fromisoformat(d['end'])
    out.append('%s %s | %s' % (d['id'], d['what'], d['about']))
    out.append('  issued by: %s' % d['issued_by'])
    out.append('  scope: %s; covers the service Northstar uses: %s' % (d['scope'], 'yes' if d['covers_service'] else 'NO'))
    if d['kind'] == 'certification':
        state = 'valid' if end >= as_of else 'EXPIRED'
        out.append('  certificate valid from %s to %s (%s on %s)' % (d['start'], d['end'], state, as_of))
    elif d['start'] == d['end']:
        out.append('  dated %s, %d days before %s' % (d['end'], (as_of - end).days, as_of))
    else:
        out.append('  period %s to %s, ended %d days before %s' % (d['start'], d['end'], (as_of - end).days, as_of))
    out.append('  per-control test results in the document: %s; exceptions reported: %s' % (
        'yes' if d['tested_operation'] else 'no', d['exceptions'] if d['exceptions'] is not None else 'n/a'))
    out.append('  proves: %s' % proves[d['kind']])
    if d['kind'] == 'certification' and end < as_of:
        out.append('  ACTION: certificate expired; ask for the recertification audit result')
    elif not d['covers_service']:
        out.append('  ACTION: ask for evidence that covers the service itself')
    elif d['kind'] == 'self-assessment':
        out.append('  ACTION: treat as a claim; ask for evidence or test it')
    elif (as_of - end).days > 90:
        out.append('  ACTION: ask what changed since the period ended')
open('assurance-report.txt', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
EOF
# Read the four documents: issuer, scope, dates as of 2027-02-15, what each proves
python3 assure.py
# Write evidence.py: writes the evidence record for the framework mapping review
cat > evidence.py <<'EOF'
"""Write the evidence record for the framework mapping review (MODULE 27 record format).
Times and people are FAKE scenario values, so the printed view is the same on every run."""
import csv, hashlib, json
def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()
maps = list(csv.DictReader(open('mappings-FAKE.csv')))
req = list(csv.DictReader(open('required-FAKE.csv')))
mapped = [r for r in req if any(m['framework'] == r['framework'] and m['item'] == r['item'] for m in maps)]
equal = [r for r in req if any(m['framework'] == r['framework'] and m['item'] == r['item']
                               and m['relationship'] == 'equal' for m in maps)]
gaps = ['%s %s' % (r['framework'], r['item']) for r in req if r not in mapped]
rec = {
 'evidence_id': 'EV-274-01 (FAKE)',
 'control': 'NS-01 to NS-04, framework mapping review',
 'objective': 'Show which framework items Northstar controls map to, where coverage is partial, and what outside assurance proves',
 'scope': {'system': 'portal01, research share, admin and service accounts',
           'population': '4 Northstar controls, 18 required framework items, 4 assurance documents',
           'period': '2027-02-01 to 2027-02-15'},
 'collected_utc': '2027-02-16T15:00:00Z',
 'collected_by': 'jlee (FAKE)',
 'tool': {'name': 'crosswalk.py and assure.py (Lesson 27.4 teaching scripts)', 'version': 'lesson 27.4',
          'content': 'SP 800-53 Release 5.2.0 and CSF 2.0 extracts (subsets 0ed633a963481322, 25aab57a6925e850); CIS v8.1 and ISO/IEC 27001:2022 numbers only'},
 'command': 'python3 crosswalk.py && python3 assure.py',
 'outputs': [{'file': f, 'sha256': sha(f)} for f in ('crosswalk-report.txt', 'assurance-report.txt')],
 'result': {'required_items': len(req), 'mapped': len(mapped), 'mapped_equal': len(equal), 'gaps': gaps},
 'exceptions': [{'id': 'EX-274-01', 'item': 'IA-2(2): MFA for non-privileged accounts, email and VPN; CIS 6.3: email',
                 'justification': 'security keys for email and VPN sign-ins scheduled for Q2 2027; the portal asks for one already (FAKE)',
                 'compensating_control': 'lookalike-domain blocking and phishing report button (FAKE)',
                 'expires': '2027-05-31'}],
 'limits': ['Mappings and relationship types are Northstar judgments, not NIST, CIS or ISO mappings',
            'Only the controls in this lesson extract were checked against the baseline',
            'CIS and ISO numbers were not checked against licensed copies by this script'],
 'reviewer': {'name': 'pwalsh (FAKE)', 'decision': 'accepted with exception EX-274-01', 'signed_utc': '2027-02-17T10:00:00Z'},
}
open('EV-274-01.json', 'w').write(json.dumps(rec, indent=1) + '\n')
print(json.dumps(rec, indent=1))
EOF
# Write the evidence record and print it
python3 evidence.py
)
```
```text
A-01 ISO/IEC 27001:2022 certificate | FAKE PortalHost Inc. (hosts portal01)
  issued by: FAKE Certification Body Ltd (accredited)
  scope: data center operations at site PHX-2; covers the service Northstar uses: NO
  certificate valid from 2025-04-01 to 2028-03-31 (valid on 2027-02-15)
  per-control test results in the document: no; exceptions reported: n/a
  proves: a third party audited a management system for the stated scope and found it conformed
  ACTION: ask for evidence that covers the service itself
A-02 SOC 2 Type 2 report, Security and Availability | FAKE LIMS Cloud Co. (lims-samples SaaS)
  issued by: FAKE CPA firm LLP
  scope: LIMS SaaS production platform; covers the service Northstar uses: yes
  period 2026-01-01 to 2026-09-30, ended 138 days before 2027-02-15
  per-control test results in the document: yes; exceptions reported: 2
  proves: an independent CPA tested the described controls for the stated period
  ACTION: ask what changed since the period ended
A-03 Vendor security questionnaire answered by the vendor | FAKE LIMS Cloud Co. (lims-samples SaaS)
  issued by: the vendor itself
  scope: LIMS SaaS production platform; covers the service Northstar uses: yes
  dated 2026-12-05, 72 days before 2027-02-15
  per-control test results in the document: no; exceptions reported: n/a
  proves: what the organization says about itself; nobody independent checked it
  ACTION: treat as a claim; ask for evidence or test it
A-04 CIS Controls v8.1 IG1 self-assessment by jlee | Northstar (FAKE)
  issued by: Northstar security team
  scope: portal01, research share, admin accounts; covers the service Northstar uses: yes
  dated 2027-02-10, 5 days before 2027-02-15
  per-control test results in the document: no; exceptions reported: n/a
  proves: what the organization says about itself; nobody independent checked it
  ACTION: treat as a claim; ask for evidence or test it
{
 "evidence_id": "EV-274-01 (FAKE)",
 "control": "NS-01 to NS-04, framework mapping review",
 "objective": "Show which framework items Northstar controls map to, where coverage is partial, and what outside assurance proves",
 "scope": {
  "system": "portal01, research share, admin and service accounts",
  "population": "4 Northstar controls, 18 required framework items, 4 assurance documents",
  "period": "2027-02-01 to 2027-02-15"
 },
 "collected_utc": "2027-02-16T15:00:00Z",
 "collected_by": "jlee (FAKE)",
 "tool": {
  "name": "crosswalk.py and assure.py (Lesson 27.4 teaching scripts)",
  "version": "lesson 27.4",
  "content": "SP 800-53 Release 5.2.0 and CSF 2.0 extracts (subsets 0ed633a963481322, 25aab57a6925e850); CIS v8.1 and ISO/IEC 27001:2022 numbers only"
 },
 "command": "python3 crosswalk.py && python3 assure.py",
 "outputs": [
  {
   "file": "crosswalk-report.txt",
   "sha256": "c315e08c8966428a7e048c0494dce9885ff531ee59d35954e8b917cd7be7a99c"
  },
  {
   "file": "assurance-report.txt",
   "sha256": "39590f456ad0f76e1206801c2c45b66c7133621b5ade29457b897dcb354a80d3"
  }
 ],
 "result": {
  "required_items": 18,
  "mapped": 15,
  "mapped_equal": 0,
  "gaps": [
   "800-53 IA-2(2)",
   "CIS 6.3",
   "CIS 11.5"
  ]
 },
 "exceptions": [
  {
   "id": "EX-274-01",
   "item": "IA-2(2): MFA for non-privileged accounts, email and VPN; CIS 6.3: email",
   "justification": "security keys for email and VPN sign-ins scheduled for Q2 2027; the portal asks for one already (FAKE)",
   "compensating_control": "lookalike-domain blocking and phishing report button (FAKE)",
   "expires": "2027-05-31"
  }
 ],
 "limits": [
  "Mappings and relationship types are Northstar judgments, not NIST, CIS or ISO mappings",
  "Only the controls in this lesson extract were checked against the baseline",
  "CIS and ISO numbers were not checked against licensed copies by this script"
 ],
 "reviewer": {
  "name": "pwalsh (FAKE)",
  "decision": "accepted with exception EX-274-01",
  "signed_utc": "2027-02-17T10:00:00Z"
 }
}
```

The hosting certificate is valid but covers data center operations at one site, not the managed hosting Northstar buys, so it answers a different question. The SOC 2 report covers the right platform and tested controls, with two exceptions to read, but its period ended 138 days before the review. Both questionnaires are claims. The evidence record uses FAKE scenario times and people, so the printed view is the same on every run; the two output hashes are of the deterministic report files. CIS 11.5 is a gap with no exception, so it goes on Joe Doe's (`jdoe`) work list as a finding.

How `assure.py` decides: `dt.date.fromisoformat` turns a string such as `2026-09-30` into a date, and subtracting two dates gives a `timedelta`, whose `.days` is the number of days between them: from September 30, 2026 to February 15, 2027 is 31 + 30 + 31 + 31 + 15 = 138. A certificate counts as valid when its end date is on or after the as-of date, so one that ends on February 15, 2027 still reads valid that day and EXPIRED the next. Two rules are the script's own choices, not audit rules. It asks what changed only when a period ended more than 90 days before; a real reviewer asks about any gap between the end of the period and the day Northstar relies on the report, usually with a letter from the vendor's management covering that gap. And its 'proves' line for an attestation report assumes a Type 2: a Type 1 report covers the design of controls as of one date and gives no opinion on how they operated over a period, so check the type before you read that line.

Look hard at the exception in the record, too. NIST defines a compensating control as one that gives equivalent or comparable protection. Lookalike-domain blocking and a report button make a phish less likely to work, but they do nothing once an email or VPN password is stolen, so EX-274-01 rests on its short expiry, not on equal protection, and the committee should hear it that way.

### Check your understanding

5. A colleague says the hosting provider's certificate, valid until 2028, settles Northstar's question. Explain why it doesn't.
6. A colleague prefers the LIMS vendor's questionnaire to its SOC 2 report because the questionnaire is newer. Explain the difference between the two.

## Common mistakes

**Saying "we follow NIST" without a document and release.** Name the framework, the release and the items, such as SP 800-53 Release 5.2.0, MODERATE baseline, tailored.

**Leaving parameters blank.** A control with unfilled organization-defined parameters cannot be tested, because nobody has said what "on time" means.

**Counting mapped items as covered.** A subset or intersecting mapping leaves part of the requirement open. Record the relationship type, not just a tick.

**Trusting a certificate without reading its scope.** A real certificate for the wrong scope proves nothing about your service.

**Treating a self-assessment as an audit.** It is the organization grading itself. Use it to find gaps, then get evidence.

## Try it

This exercise takes about 25 minutes. Every part runs in `~/m27lab/frameworks`, the folder the three worked examples filled, and uses their files: `lookup.py`, `nist-extract.json`, `nist-related.json`, `mappings-FAKE.csv`, `required-FAKE.csv`, `crosswalk.py`, `assure.py` and `EV-274-01.json`. If any is missing, or a part stops with `FileNotFoundError` or `No such file or directory`, rerun the worked examples' three blocks in order, then start again at Part 1. The scripts use fixed dates and no network, so your time zone does not change any output.

**Part 1: Read two catalog entries**

Purpose: practice reading an SP 800-53 entry: base control or enhancement, baselines and parameters.

Do: look up AU-6, which NS-04 implements, and SA-15(13), another Release 5.2.0 addition.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Look up AU-6 and SA-15(13)
python3 lookup.py AU-6 'SA-15(13)'
)
```
```text
source: Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322) | SP 800-53 release 5.2.0

AU-6 Audit Record Review, Analysis, and Reporting (base control)
  baselines: LOW, MODERATE, HIGH
  organization-defined parameters: 3
  | a. Review and analyze system audit records [Assignment: organization-defined frequency] for indications of [Assignment: organization-defined inappropriate or unusual activity] and the potential impact of the inappropriate or unusual activity;
  | b. Report findings to [Assignment: organization-defined personnel or roles] ; and
  | c. Adjust the level of audit record review, analysis, and reporting within the system when there is a change in risk based on law enforcement information, intelligence information, or other credible sources of information.

SA-15(13) Logging Syntax (enhancement of SA-15)
  baselines: none
  organization-defined parameters: 3
  | Require the developer of the system, system component, or system service to use [Assignment: organization-defined secure logging format(s)] to log [Assignment: organization-defined events types to log] at [Assignment: organization-defined level of detail to log].
```

Expected: the output above. Read the `baselines:` and `organization-defined parameters:` lines of each entry. How many parameters does each have, and which one is in a baseline?

If it differs: `not in this extract` means the label was typed differently. Labels are case-sensitive, and a label with parentheses needs the quotes, as in `'SA-15(13)'`; if the shell reports a syntax error, the quotes are missing.

**Part 2: Close a gap in the crosswalk**

Purpose: see how adding one control changes coverage, and why mapped still is not covered.

Do: Northstar adds NS-05, MFA for all users on the portal and email, mapped as a subset of IA-2(2), CIS 6.3 and ISO 8.5. The block appends three rows to `mappings-FAKE.csv` with `>>` and reruns the crosswalk; `sed -n '/^Coverage/,$p'` prints from the line that starts with `Coverage` to the end.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Append (>>) three mapping rows for NS-05, MFA for all users on the portal and email
cat >> mappings-FAKE.csv <<'EOF'
NS-05,800-53,IA-2(2),subset of
NS-05,CIS,6.3,subset of
NS-05,ISO,8.5,subset of
EOF
# Rerun the crosswalk; sed -n prints from the line starting with Coverage to the end
python3 crosswalk.py | sed -n '/^Coverage/,$p'
)
```
```text
Coverage of required items
  800-53 5/5 mapped, 0 fully (equal)  gaps: -
  CIS    7/8 mapped, 0 fully (equal)  gaps: 11.5
  ISO    5/5 mapped, 0 fully (equal)  gaps: -

One Northstar control, several items in one framework:
  NS-02 -> CIS 5.3, 5.5
  NS-03 -> CIS 11.2, 11.4
  NS-04 -> ISO 8.15, 8.16
One item, several Northstar controls: ISO 8.5 <- NS-01, NS-05
Mapping rows: 18, of which not equal: 18
```

Expected: the output above. Which gaps close, and what new pattern appears?

If it differs: `>>` adds to the end of the file, so running the block twice adds NS-05 twice: the `Mapping rows:` count goes up again and NS-05 is listed twice against the same items. To start again, rerun the crosswalk worked example's block, which rewrites `mappings-FAKE.csv` from scratch, then run this block once. If `crosswalk.py` stops with an error, the worked example never ran in this folder: rerun the worked examples first.

**Part 3: Read a new certificate**

Purpose: apply the four questions (who tested, against what, which scope, which period) to a new document.

Do: the hosting provider sends a second certificate, this time for its managed portal hosting service. The block writes it to its own file and reads it with `assure.py`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Write the hosting provider's second FAKE certificate to its own file
cat > assurance-new-FAKE.json <<'EOF'
[
 {"id": "A-05", "about": "FAKE PortalHost Inc. (hosts portal01)", "kind": "certification",
  "what": "ISO/IEC 27001:2022 certificate, managed hosting", "issued_by": "FAKE Other Registrar Inc (accredited)",
  "scope": "managed portal hosting service", "start": "2024-02-01", "end": "2027-01-31",
  "covers_service": true, "tested_operation": false, "exceptions": null}
]
EOF
# Read the new certificate with assure.py
python3 assure.py assurance-new-FAKE.json
)
```
```text
A-05 ISO/IEC 27001:2022 certificate, managed hosting | FAKE PortalHost Inc. (hosts portal01)
  issued by: FAKE Other Registrar Inc (accredited)
  scope: managed portal hosting service; covers the service Northstar uses: yes
  certificate valid from 2024-02-01 to 2027-01-31 (EXPIRED on 2027-02-15)
  per-control test results in the document: no; exceptions reported: n/a
  proves: a third party audited a management system for the stated scope and found it conformed
  ACTION: certificate expired; ask for the recertification audit result
```

Expected: the output above. Can Northstar rely on it?

If it differs: `assure.py` always writes `assurance-report.txt`, so this run replaced the worked example's four-document report with this one-certificate report. That is expected, and Part 4 relies on it. To get the worked example's report back later, run `python3 assure.py` with no argument.

**Part 4: Check the evidence record against the files**

Purpose: practice what makes an evidence record checkable. The hashes in `EV-274-01.json` let anyone confirm that the report files in front of them are the ones that were reviewed.

Do: run this after Parts 2 and 3. The block writes `checkhash.py`, which recomputes the SHA-256 of each file the record lists and compares it with the recorded value.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the frameworks lab folder ~/m27lab/frameworks
cd ~/m27lab/frameworks
# Write checkhash.py: recomputes the SHA-256 of each file the evidence record lists and compares it
cat > checkhash.py <<'EOF'
"""Compare the files named in an evidence record with the SHA-256 values it recorded."""
import hashlib, json
rec = json.load(open('EV-274-01.json'))
for o in rec['outputs']:
    now = hashlib.sha256(open(o['file'], 'rb').read()).hexdigest()
    state = 'MATCH' if now == o['sha256'] else 'DIFFERENT'
    print('%-22s recorded %s  now %s  %s' % (o['file'], o['sha256'][:16], now[:16], state))
EOF
# Compare every listed file with its recorded hash
python3 checkhash.py
)
```
```text
crosswalk-report.txt   recorded c315e08c8966428a  now 92c45941815e54c3  DIFFERENT
assurance-report.txt   recorded 39590f456ad0f76e  now d605c526bd9a6fd4  DIFFERENT
```

Expected: one line per file in the record, with the first 16 hex characters of the recorded hash and of the current one, and a last word, MATCH or DIFFERENT. Which files changed since Jordan made the record, and which earlier part changed each one?

If it differs: a `FileNotFoundError` naming `EV-274-01.json` means the third worked example did not run in this folder; rerun the worked examples' blocks in order. If you reran the third worked example after Parts 2 and 3, `evidence.py` wrote a new record from the files as they are now, so both lines read MATCH; run Parts 2 and 3 again, then this part.

**Part 5: Write the committee sentence**

Purpose: practice the reviewer's writing: telling the committee what a vendor's SOC 2 report does and does not show, and what to ask for next.

Do: no command. Using the A-02 lines from the third worked example's output, write two or three sentences for the audit committee about the LIMS vendor's SOC 2 report: what it shows, what it does not show as of February 15, 2027, and the one thing Northstar should ask the vendor for next.

Expected: a short paragraph that names who tested, which scope, which period and the two exceptions, says what the report cannot tell the committee, and ends with one request. Compare it with the model answer under Check your answers.

If it differs: if your paragraph says the report proves the vendor is secure today, read the period line again: the report says nothing about the 138 days after September 30, 2026. If it leaves out the two exceptions, add them: the committee needs to know they exist before anyone has read them.

**Part 6: Start a CSF 2.0 Organizational Profile with NIST's template (optional, online)**

Purpose: this lesson defined an Organizational Profile as a description of current and target posture in CSF terms. NIST publishes a free spreadsheet template for writing one, and a quick-start guide (NIST SP 1301) with the steps. Filling a few rows for Northstar shows what a profile is for: the gap between the two columns is the work plan.

**Before you do it:** both are free downloads from nist.gov with no account. You need a spreadsheet program: LibreOffice Calc, Excel or an online one.

Do:

1. Open `https://www.nist.gov/cyberframework/profiles` and download the CSF 2.0 Organizational Profile Template (XLSX). Skim NIST SP 1301, the Quick-Start Guide for Creating and Using Organizational Profiles, linked from `https://csrc.nist.gov/pubs/sp/1301/final`.
2. Follow SP 1301's steps 3a to 3e for a small slice of Northstar: 3b, include the outcomes that apply (pick five subcategories, including PR.AA-03 from this lesson); 3c, write current practice in the Current Profile columns; 3d, write the goal and plan in the Target Profile columns; 3e, set each goal's Priority.
3. Base the Current Profile on what the course has shown about Northstar, and say "unknown" where it hasn't: unknown is an honest current state.
4. Write two sentences: which row has the biggest gap, and why its priority is what you set.

Expected: a spreadsheet with five filled rows and your two sentences.

If it differs: if the template's columns don't match SP 1301's names exactly, follow the template: SP 1301 says to "customize as desired". If the download link has moved, the same page links the template under Organizational Profiles.

## Summary

- A security framework organizes a security program. CSF 2.0 describes outcomes, and Organizational Profiles state current and target outcomes in its terms; SP 800-53 is a control catalog of specific controls.
- Control enhancements build on base controls; organization-defined parameters must be filled before a control can be tested.
- Control baselines in SP 800-53B are starting points by impact level, then tailored. Most of the catalog is in no baseline.
- Name the release: SP 800-53 changes, as Release 5.2.0 did in August 2025.
- CIS Controls v8.1 are prioritized Safeguards in Implementation Groups; ISO/IEC 27001 is a management system standard with Annex A controls and a Statement of Applicability.
- A crosswalk maps your controls to framework items. Record the relationship type; mapped is not covered.
- Certification, SOC 2 reports, self-assessments and ATOs prove different things. Check who tested, against what, which scope and which period.
- Sector requirements such as FedRAMP and CMMC change; check the official page before relying on one.

### Key terms

- **Security framework:** a published structure of outcomes, controls or requirements an organization uses to organize, measure and explain its security program.
- **Organizational Profile:** in CSF 2.0, a description of an organization's current and/or target cybersecurity posture in terms of CSF outcomes.
- **Control catalog:** a published list of specific controls, each with an identifier, a statement of what to do and supporting guidance.
- **Control enhancement:** a numbered addition to a base control that adds functionality or specificity or increases strength; it requires the base control.
- **Organization-defined parameter:** a blank in a control statement that the organization fills with its own value, such as a period or frequency.
- **Control baseline:** a predefined starting set of controls for an impact level, tailored by the organization.
- **Statement of Applicability (SoA):** the ISO/IEC 27001 document that lists the Annex A controls, which are needed and implemented, and why each is included or excluded.
- **Crosswalk:** a table recording how items in one framework or control set relate to items in another.
- **Self-assessment:** an organization's own evaluation of its controls against a framework, not checked by anyone independent.
- **Authorization to operate (ATO):** an official decision by a senior federal official to let a system operate and explicitly accept its risk, based on an agreed set of controls.

## Check your answers

1. **The blanks decide the test.** The catalog says "Disable accounts within [Assignment: organization-defined time period]". Until Northstar writes 5 business days and 45 days, a tester has nothing to measure an account against, so no result can pass or fail.
2. **No, it means nobody required it by default.** A baseline is a starting set for an impact level. Controls outside it are chosen when an organization's risk calls for them; after an incident with an unexplained web shell, root cause analysis is a reasonable candidate.
3. **None of the five ISO mappings is equal.** Each is a subset or intersects, so part of every ISO control is not addressed by Northstar's control. "Mapped" means related, not covered.
4. **Frameworks cut the work differently.** NS-02 disables unused service accounts. CIS splits that area into disabling dormant accounts (5.3) and keeping a service account inventory (5.5), and NS-02 does only part of each. Each framework draws its lines in different places, so many-to-many is normal.
5. **Wrong scope.** The certificate covers data center operations at site PHX-2, not the managed hosting service Northstar uses. A valid certificate for another scope proves nothing about that service.
6. **Who checked it.** The questionnaire is the vendor describing itself; nobody independent tested anything. The SOC 2 report is a CPA's examination with tests and two reported exceptions. Recent does not beat independent; the right move is to ask what changed since the SOC 2 period ended.

**Try it answers.**

1. The run printed `organization-defined parameters: 3` for both, `baselines: LOW, MODERATE, HIGH` for AU-6 and `baselines: none` for SA-15(13). **AU-6 is in all three security baselines; SA-15(13) is in none.** SA-15(13) applies to developers, so it matters most when Northstar contracts for custom software.
2. The coverage lines now show 800-53 at `5/5 mapped` and CIS at `7/8 mapped` with only 11.5 left as a gap, and the run printed `One item, several Northstar controls: ISO 8.5 <- NS-01, NS-05`. **IA-2(2) and CIS 6.3 close; backup testing is still open.** ISO 8.5 now relates to two Northstar controls, the many-to-one side of the same pattern, and the equal count did not change.
3. The run printed `(EXPIRED on 2027-02-15)` and `ACTION: certificate expired; ask for the recertification audit result`. **No, not yet.** The scope is right this time, but the certificate ended on January 31, 2027. Ask for the result of the recertification audit before relying on it.
4. Read the last word on each line of your run. **A DIFFERENT line means the file changed after the record was made, not that anyone tampered with it.** Part 2 reran `crosswalk.py`, which rewrites `crosswalk-report.txt`, and Part 3 reran `assure.py`, which rewrites `assurance-report.txt`; that is why both lines read DIFFERENT, and it means a reviewer checking EV-274-01 against these files would not be looking at what Pat signed off. Keep reviewed files in a dated folder or read-only, and make a new record whenever you rerun a tool.
5. **Model answer:** "The LIMS vendor's SOC 2 Type 2 report, by an independent CPA firm, covers Security and Availability of the LIMS SaaS production platform Northstar uses, from January 1 to September 30, 2026, and reports two exceptions we have not yet assessed. It says nothing about the 138 days since the period ended, about confidentiality or privacy, which it did not cover, or about the complementary user entity controls (CUECs) Northstar must run itself. We will ask the vendor for a bridge letter, its management's statement covering October 1, 2026 to now." Your words can differ; what matters is who tested, the scope, the period, the exceptions, the limits and one specific request.

**Part 6.** Rows vary. A good row is specific in both columns: "Current: shared admin account on the file server, no MFA" and "Target: named accounts with MFA by Q2, owner IT lead". The biggest gap usually earns high priority when it sits on the path an attacker would use first, such as authentication (PR.AA) on internet-facing systems.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 27 review; first checked November 7, 2026). Northstar, its controls, mappings, vendors and documents are made-up teaching data, and the scripts are teaching models. ISO/IEC 27001:2022 Annex A numbers come from the standard, which is paid; check them against a licensed copy.

- Federal Register, [Executive Order 14306 of June 6, 2025](https://www.govinfo.gov/content/pkg/FR-2025-06-11/html/2025-10804.htm) (published June 11, 2025): Section 2(b), the September 2, 2025 deadline to update SP 800-53 on deploying patches and updates.
- NIST, [NIST Releases Revision to SP 800-53 Controls](https://csrc.nist.gov/News/2025/nist-releases-revision-to-sp-800-53-controls) (August 2025): Release 5.2.0, its focus on software updates and patches, SP 800-53A and 800-53B releases, CPRT formats.
- NIST, [SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (Release 5.2.0, August 27, 2025): catalog description, 20 families, new SA-15(13), SA-24 and SI-02(07); [the PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf), Section 2.2 on control enhancements and organization-defined parameters.
- NIST, [SP 800-53B, Control Baselines for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/b/upd1/final) (Release 5.2.0, no baseline changes): three security baselines, the privacy baseline, tailoring.
- usnistgov, [oscal-content](https://github.com/usnistgov/oscal-content) (release v1.6.0, October 22, 2026): the pinned SP 800-53 5.2.0 and CSF 2.0 OSCAL files the extracts come from, and the baseline profile counts.
- NIST, [CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) (February 26, 2024): Organizational Profiles, Current and Target Profiles, Informative References, outcomes not prescribing methods.
- NIST, [IR 8477, Mapping Relationships Between Documentary Standards, Regulations, Frameworks, and Guidelines](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8477.pdf) (February 2024): concept crosswalks and set theory relationship types.
- Center for Internet Security, [CIS Controls v8.1](https://www.cisecurity.org/controls/v8-1) and [Implementation Groups](https://www.cisecurity.org/controls/implementation-groups): realignment to CSF 2.0, IG1 as essential cyber hygiene; the 153 Safeguards counted from the assessment specification's Controls 1 to 18 pages.
- Center for Internet Security, [CIS Controls Assessment Specification for v8.1, Control 6](https://cas.docs.cisecurity.org/en/latest/source/Controls6/) (also Controls [5](https://cas.docs.cisecurity.org/en/latest/source/Controls5/), [8](https://cas.docs.cisecurity.org/en/latest/source/Controls8/) and [11](https://cas.docs.cisecurity.org/en/latest/source/Controls11/)): Safeguard numbers and titles 5.3, 5.5, 6.3, 6.5, 8.11, 11.2, 11.4 and 11.5.
- ISO, [How can I find a certification body?](https://help.iso.org/en/articles/375998-how-can-i-find-a-certification-body): ISO is not involved in certification and does not issue certificates.
- AICPA and CIMA, [SOC suite of services](https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services): SOC 2 as a CPA examination of controls at a service organization relevant to security, availability, processing integrity, confidentiality or privacy.
- NIST CSRC Glossary, [authorization to operate](https://csrc.nist.gov/glossary/term/authorization_to_operate): the definition from CNSSI 4009 and SP 800-37 Rev. 2.
- NIST, [FIPS 199, Standards for Security Categorization of Federal Information and Information Systems](https://csrc.nist.gov/pubs/fips/199/final) (February 2004): the low, moderate and high impact levels the baselines are built for.
- NIST CSRC Glossary, [compensating controls](https://csrc.nist.gov/glossary/term/compensating_controls): controls used in place of baseline controls that provide equivalent or comparable protection.
- Journal of Accountancy (AICPA), [Explaining the 3 faces of SOC](https://www.journalofaccountancy.com/newsletters/2016/jun/3-face-of-soc.html) (June 13, 2016): a Type 1 report covers design as of a specified date; a Type 2 adds an opinion on operating effectiveness over a period.
- FedRAMP, [Changes in 2026](https://fedramp.gov/2026/providers/updating/changes/): FedRAMP Certification replacing FedRAMP authorization, the Consolidated Rules for 2026 (effective July 4, 2026), and Rev5 dates.
- Electronic Code of Federal Regulations, [32 CFR part 170, CMMC Program](https://www.ecfr.gov/current/title-32/subtitle-A/chapter-I/subchapter-G/part-170) (up to date as of November 18, 2026): Level 1 and Level 2 self-assessment and Level 2 certification assessment sections.
- U.S. Department of Defense CIO, [About CMMC](https://dodcio.defense.gov/CMMC/About/): Level 2 based on SP 800-171 Rev. 2, Phase 1 from November 10, 2025, Phase 2 suspended July 13, 2026.
- NIST, [NIST SP 1301, CSF 2.0 Quick-Start Guide for Creating and Using Organizational Profiles](https://csrc.nist.gov/pubs/sp/1301/final) (February 26, 2024; steps 3a to 3e: download the template, include outcomes, Current Profile, Target Profile, Priority; the template is an Excel spreadsheet) and [CSF 2.0 Profiles](https://www.nist.gov/cyberframework/profiles) (updated December 1, 2026; links the CSF 2.0 Organizational Profile Template, XLSX), read December 14, 2026. Used by Try it Part 6 (optional).

---

Previous: [Vendors and contracts](27-03_vendor-risk.md) (Lesson 27.3)

[Module 27 overview](00_Module_overview.md)

Next: [Privacy and regulations](27-05_regulations.md) (Lesson 27.5)
