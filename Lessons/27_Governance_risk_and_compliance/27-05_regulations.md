# Lesson 27.5: Privacy and regulations

Module 27: Governance, risk and compliance · about 95 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On September 17, 2026, the U.S. Department of Health and Human Services' Office for Civil Rights (OCR) announced that Ambry Genetics, a genetic testing company, had paid $700,000 and agreed to a two-year corrective action plan. In January 2020 Ambry discovered that a phishing attack had compromised an employee's email account, and the health information of 225,370 people was potentially exfiltrated. OCR found potential Security Rule violations: no accurate and thorough risk analysis, no procedures to end a worker's access when employment ends or access is no longer appropriate, and no unique user identification.

Those are ordinary security controls. The law added a duty to have them, to prove it, and to report a breach on a clock.

Northstar holds genetic research data too, and its portal incident began with lookalike phishing. In that incident, rows of two research datasets were exported. The board's audit committee (FAKE) asks which privacy and security rules Northstar answers to, and how fast it would have to notify. Rosa Morales (`rmorales`), legal counsel, answers the first question. The security team brings her the facts and the clocks, and the first clocks to check are those of the real incident.

This lesson is educational, not legal advice. It states what each rule says, from the official text as checked in November 2026, and never whether it covers Northstar or your organization. That is a question for counsel.

## Before you start

- Recall Data inventory and Data classification from [The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1), Pseudonymization from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1), and Security incident from [Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1).
- Work in a Linux shell as an ordinary user with Python 3 (standard library only). Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; every output below was confirmed there on November 13, 2026, except the evidence record and every output that uses clocks.py or the november folder, which were run on January 1, 2027 in a Linux container with the same Python version. Nothing beyond Python itself needs installing.

`clocks.py` reads time zone rules through Python's `zoneinfo` module, which uses the system's time zone database from the tzdata package. Standard Ubuntu 24.04 includes it; a minimal or container image may not, and the script then stops with an error ending in `ZoneInfoNotFoundError: 'No time zone found with key America/New_York'`. Only if you see that, install the package.

Warning: the next command changes the system, needs internet and the sudo password, and is for WSL2 or the lab guest only; on the test system it was already installed.

**Linux**
```
# Install the time zone database
sudo apt install tzdata
```

All lab data is made up and labeled FAKE. The scripts compute dates from rules stated in this lesson; they do not interpret law.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- For GDPR, HIPAA, PCI DSS and SOX, state whom each covers in its own words, its security duties, its breach or incident clock and the evidence asked for.
- Turn a data map into questions for counsel instead of conclusions.
- Compute outer notification deadlines from given trigger times, and name the event that starts each clock.
- Name the security duties that FATF's travel rule, MiCA and New York's virtual currency rules place on crypto-asset businesses.

## Privacy and data responsibilities

### The problem

Joe Doe's (`jdoe`) first answer to the board was "We're not a hospital and we're not in Europe, so none of this applies." That is a legal conclusion built on guesses. Coverage depends on definitions, roles and contracts that counsel reads. Security owns the data map, the controls, the evidence and the incident times. For each regime, ask four questions: whom does it cover, in its own words? What security does it require? What clock starts, on what event? What evidence is asked for?

### GDPR

The EU General Data Protection Regulation (2016/679) covers processing of **personal data** in the context of an EU establishment of a controller or processor, and processing from outside the EU that relates to offering goods or services to, or monitoring, people in the Union (Art. 3). Personal data is any information relating to an identified or identifiable natural person, the data subject, such as by name, ID number or genetic factors (Art. 4(1)). Pseudonymized data that could be linked back to a person with extra information is still personal data (Recital 26). A **data controller** ("controller" in the text) determines the purposes and means of processing (Art. 4(7)); a **data processor** processes on its behalf (Art. 4(8)). Every processing needs a lawful basis from Art. 6(1), such as consent or a contract, and genetic and health data are special categories (Art. 9).

Security: measures appropriate to the risk, including pseudonymization and encryption, confidentiality, integrity, availability and resilience, timely restore, and regular testing (Art. 32); processors only under a contract with set terms (Art. 28); and a **data protection impact assessment (DPIA)**, an assessment of planned processing's impact on the protection of personal data, before processing likely to result in a high risk (Art. 35).

Clock: a personal data breach is a breach of security that leads to accidental or unlawful destruction, loss, alteration, unauthorized disclosure of, or access to, personal data (Art. 4(12)). The controller notifies the supervisory authority, the independent public authority a member state sets up to supervise GDPR (Art. 4(21), 51), of a personal data breach "without undue delay and, where feasible, not later than 72 hours after having become aware of it", unless a risk to people is unlikely; a late notice gives reasons (Art. 33(1)). Processors tell the controller without undue delay, and high-risk breaches also go to the people affected (Art. 33(2), 34).

Evidence: a record of every breach, notified or not (Art. 33(5)), and records of processing (Art. 30).

A Commission proposal of November 19, 2025, the Digital Omnibus (COM(2025) 837), would move the authority notice to 96 hours and require it only for breaches likely to result in a high risk; the Council agreed its negotiating position on October 21, 2026, but as of November 2026 the Parliament has not agreed its own and nothing has been adopted, so the 72-hour text above is the law in force.

### HIPAA

HIPAA's rules (45 CFR Parts 160 and 164; CFR is the Code of Federal Regulations, where U.S. agencies publish their rules) cover a **covered entity**, meaning a health plan, a health care clearinghouse, or a health care provider that transmits health information electronically in a covered transaction, and a **business associate**, a person who, for a covered entity and not as its workforce, creates, receives, maintains or transmits **protected health information (PHI)**: individually identifiable health information in any form, with stated exclusions (160.103). Coverage turns on the role, not on whether data is about health.

Security Rule: protect the confidentiality, integrity and availability of electronic PHI (164.306(a)); an "accurate and thorough" risk analysis, and risk management (164.308(a)(1)); procedures to end access when employment or another arrangement ends (164.308(a)(3)(ii)(C)); identify, respond to and document security incidents (164.308(a)(6)); unique user identification (164.312(a)(2)(i)). Risk analysis, ending access and unique user IDs are the three potential violations in Ambry's settlement.

Clock: unsecured PHI is PHI not rendered unusable, unreadable or indecipherable to unauthorized persons by a method HHS names in guidance, such as qualifying encryption (164.402). A breach of unsecured PHI is discovered on the first day it is known, or would have been known with reasonable diligence (164.404(a)(2)). Individuals: "without unreasonable delay and in no case later than 60 calendar days after discovery" (164.404(b)). Media: when more than 500 residents of a state are involved (164.406). HHS: with the individual notices for 500 or more people, otherwise within 60 days after the calendar year ends (164.408). Business associates tell the covered entity within the same limit (164.410). Evidence: the organization must show that notices were made or that no breach occurred (164.414(b)); documentation is kept six years (164.316(b)(2)(i)).

HHS proposed a stronger Security Rule on January 6, 2025. As of November 19, 2026 the Federal Register shows no final rule, and the latest regulatory agenda entry, in its long-term actions list, gives final action as "07/00/2027", meaning July 2027 with no day set: a projection, not a commitment. The current rule stays in force.

### PCI DSS

PCI DSS is a standard from the PCI Security Standards Council, not a law: "a baseline of technical and operational requirements designed to protect payment account data", for entities that store, process or transmit cardholder data or sensitive authentication data, or could affect the security of the **cardholder data environment (CDE)**. The CDE is the people, processes and system components that handle that data, plus components with unrestricted connectivity to them. Cardholder data is at least the full card number. Version 4.0.1 (June 2024) is current; a request for comments on the next version ran in June and July 2026.

Who must comply, and how it is validated, is decided by the organizations that run compliance programs, such as a payment brand or the acquirer (the merchant's bank): an assessment by a Qualified Security Assessor, or a self-assessment. A payment page hosted by the provider shrinks the CDE; how much scope remains is agreed with the acquirer. Reporting after a card data compromise follows brand rules and the acquirer agreement. Visa, for example, says to notify the acquirer and to complete its incident report within 3 calendar days. The lab prints "per contract".

### SOX

Section 404 of the Sarbanes-Oxley Act (15 U.S.C. 7262, in the United States Code, where federal statutes are published) applies to issuers, broadly companies whose securities are registered with, or that file reports with, the U.S. Securities and Exchange Commission (SEC). It makes a covered issuer's annual report state management's responsibility for **internal control over financial reporting (ICFR)** and assess its effectiveness; for larger issuers, the auditor attests. ICFR is the process that gives reasonable assurance that financial reporting is reliable, including preventing or detecting unauthorized use of assets that could materially affect the statements (17 CFR 240.13a-15(f)).

Security's part is **IT general controls (ITGC)**: controls over access, program changes, operations and data in the systems that automated financial controls depend on. AS 2110, a standard of the Public Company Accounting Oversight Board (PCAOB), which sets the rules for audits of these companies, has auditors understand "the IT general controls that are important to the effective operations of the automated controls" and names risks such as unauthorized access to data, IT staff with more access than their duties need, and unauthorized program changes. Evidence: access reviews, approved change tickets and backup records. SOX has no breach clock; the SEC rule does.

### Box: the SEC cybersecurity disclosure rule

Adopted July 26, 2023. A registrant is a company that files reports with the SEC, and Form 8-K is its current report, filed when listed events happen. Under Form 8-K Item 1.05 a registrant discloses a **material cybersecurity incident**, one there is a substantial likelihood a reasonable shareholder would consider important in making an investment decision, within four business days after determining it is material, a determination made without unreasonable delay. The U.S. Attorney General can delay disclosure for national security or public safety. Regulation S-K, the SEC's rules for the narrative content of company filings, adds in Item 106 a yearly description of cyber risk management and governance. As of November 19, 2026 the Federal Register showed no amendment to either item; in 2026 the SEC sought comment on reforming Regulation S-K, and commenters such as the wireless industry group CTIA asked it to reconsider its approach to cybersecurity disclosures.

### Box: one state breach law, as an example

Arizona's A.R.S. 18-552 covers a person conducting business in Arizona that owns, maintains or licenses unencrypted, unredacted computerized personal information. After a security incident it investigates promptly. Once it determines a breach occurred, the owner or licensee notifies individuals within 45 days, and above 1,000 individuals also the three largest nationwide consumer reporting agencies, the attorney general and the director of the Arizona Department of Homeland Security. A company that only maintains the data tells the owner as soon as practicable. Other states differ; this is one example.

### Box: crypto-asset businesses

Firms that hold or move crypto-assets for customers answer to rules of their own, and security is written into them. Three examples show the pattern.

**FATF.** The Financial Action Task Force updated its Recommendation 15 in 2019 to cover virtual assets. Virtual asset service providers must be licensed or registered, check who their customers are, keep records and report suspicious transactions. The **Travel rule** requires them to collect the originator's and the beneficiary's information securely, and pass it along with each transfer. FATF published its seventh targeted update on how countries are implementing this on July 16, 2026.

**MiCA.** The EU's Markets in Crypto-Assets Regulation (EU) 2023/1114 of May 31, 2023 applies from December 30, 2024, with its rules on asset-referenced and e-money tokens (Titles III and IV) from June 30, 2024. Firms already serving clients under national law could continue until July 1, 2026 at the latest (Art. 143(3)). A **Crypto-asset service provider (CASP)** is a firm that provides crypto-asset services to clients under MiCA, such as holding their crypto-assets in custody. Every CASP must:

- Ensure continuity with resilient and secure ICT systems, as Regulation (EU) 2022/2554 requires, and keep a business continuity policy with ICT response and recovery plans (Art. 68(7)).
- Have systems and procedures that safeguard the availability, authenticity, integrity and confidentiality of data (Art. 68(8)).
- Keep records of its services and transactions for five years, or up to seven if the authority asks (Art. 68(9)).
- For custody, agree with each client in writing, including a description of the client's authentication system and of the CASP's security systems, and keep a custody policy that minimizes the risk of losing clients' crypto-assets "due to fraud, cyber threats or negligence" (Art. 75).

**New York.** The Department of Financial Services' virtual currency rules (23 NYCRR Part 200) require each licensee to keep a cybersecurity program that identifies risks and protects, detects, responds and recovers (200.16). Its written policy is approved by the board at least once a year, a chief information security officer runs it and reports on it yearly, and testing includes penetration testing at least once a year and vulnerability assessments at least quarterly.

As with the other rules in this lesson, whether a business is a provider under any of them is for counsel to decide; security brings the facts, such as which services it runs, where its keys are kept, and where its records are.

### Many clocks, many triggers

A declared security incident is not the trigger for any of these. GDPR starts at awareness, HIPAA at discovery, the SEC at the materiality determination, Arizona at the breach determination. A **breach notification** is a notice of a breach, required by law or contract, to a regulator, the affected people or another party, within a set time after a defined trigger. Record each trigger time when it happens.

### Worked example: questions for counsel

`questions.py` reads a FAKE data map of facts only and turns each fact into questions tagged with the rule they come from. How it works: `csv.DictReader` gives each data-map row as a dictionary keyed by the header row. The categories cell is split on `;` into a set, and `cats & {'genetic', 'health'}` is the intersection of two sets, the words found in both; an empty set counts as false in an `if`. Each question is a tuple of regime, citation and text, and `textwrap.wrap(q, 88, ...)` breaks the text into indented lines of at most 88 characters. The last two questions come from org-FAKE.json, not from the map. The script writes the same lines to questions.txt and prints them.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/privacy if it is not there yet and work in it
mkdir -p ~/m27lab/privacy && cd ~/m27lab/privacy
# Write the FAKE data map: for each dataset, the data categories, where it comes from and who processes it (facts only)
cat > datamap-FAKE.csv <<'EOF'
system,data,categories,people_in_eu,source,processors,card_entry
arctic-seq,genetic sequences; participant codes; consent forms,genetic,yes,EU partner universities (FAKE),portal hosting provider (FAKE),none
lims-samples,sample results; diagnosis codes; participant codes,health,no,Desert Clinic (FAKE health care provider),LIMS SaaS vendor (FAKE),none
donations,donor names; emails; payment confirmations,contact,unknown,donors on the website,PayHost (FAKE payment provider),card numbers typed on the PayHost page
finance-ledger,grants; payroll totals; vendor payments,financial,no,internal,none,none
EOF
# Write the FAKE facts about the organization itself
cat > org-FAKE.json <<'EOF'
{"name": "Northstar (FAKE)", "sec_registrant": "no, per pwalsh (unverified)",
 "resident_states": ["AZ", "CA", "NY"], "counsel": "rmorales"}
EOF
# Write questions.py: turns each data-map fact into questions for counsel, tagged with the rule they come from
cat > questions.py <<'EOF'
"""Turn FAKE data-map facts into questions for counsel, each with the rule it comes from.
Teaching model: it asks questions and never decides whether a law covers the organization."""
import csv, json, sys, textwrap

def questions(row, org):
    cats, out = set(row['categories'].split(';')), []
    if row['people_in_eu'] in ('yes', 'unknown'):
        out.append(('GDPR', 'Art. 3', 'Does GDPR reach this processing (EU establishment, or offering goods or '
                    'services to, or monitoring, people in the Union)? people_in_eu=' + row['people_in_eu']))
        out.append(('GDPR', 'Art. 4(7), 4(8), 6(1)', 'Is Northstar the controller or a processor here, and '
                    'which lawful basis is recorded?'))
        if cats & {'genetic', 'health'}:
            out.append(('GDPR', 'Art. 9, 35', 'Genetic or health data is a special category: '
                        'is a DPIA required before new processing?'))
        if row['processors'] != 'none':
            out.append(('GDPR', 'Art. 28(3)', 'Does the contract with ' + row['processors'] +
                        ' contain the Art. 28(3) terms?'))
    if 'health' in cats:
        out.append(('HIPAA', '45 CFR 160.103', 'Is Northstar a covered entity, or a business associate of '
                    + row['source'] + ', for this data?'))
    if row['card_entry'] != 'none':
        out.append(('PCI DSS', 'PCI SSC glossary: CDE', 'Does any Northstar system store, process or transmit '
                    'cardholder data, or connect without restriction to one that does? (' + row['card_entry'] + ')'))
        out.append(('PCI DSS', 'acquirer agreement', 'What validation and incident reporting does our '
                    'acquirer agreement require?'))
    if cats & {'genetic', 'health', 'contact'}:
        out.append(('State law', 'example: A.R.S. 18-552', 'Which state breach laws cover residents of '
                    + ', '.join(org['resident_states']) + ' for this data?'))
    return out

rows = list(csv.DictReader(open(sys.argv[1])))
org = json.load(open(sys.argv[2]))
lines = ['QUESTIONS FOR COUNSEL (%s): FAKE data map, %d systems' % (org['counsel'], len(rows)),
         'This list asks. It does not decide whether any law covers Northstar.']
n = 0
groups = [(r['system'] + ': ' + r['data'], questions(r, org)) for r in rows]
groups.append(('organization: ' + org['name'], [
    ('SOX', '15 U.S.C. 7262', 'Must Northstar report on ICFR as an issuer? Recorded: ' + org['sec_registrant']),
    ('SEC', '8-K Item 1.05; S-K Item 106', 'Same question for the SEC cybersecurity disclosure rules.')]))
for title, qs in groups:
    lines.append('')
    lines.append('[%s]' % title)
    if not qs:
        lines.append('  (no question from these rules: record why, and re-check when the data changes)')
    for regime, cite, q in qs:
        n += 1
        lines.append('  %2d. %s | %s' % (n, regime, cite))
        lines += textwrap.wrap(q, 88, initial_indent='      ', subsequent_indent='      ')
lines += ['', 'total questions: %d' % n]
open('questions.txt', 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
EOF
# Print the questions for counsel and save them in questions.txt
python3 questions.py datamap-FAKE.csv org-FAKE.json
)
```
```text
QUESTIONS FOR COUNSEL (rmorales): FAKE data map, 4 systems
This list asks. It does not decide whether any law covers Northstar.

[arctic-seq: genetic sequences; participant codes; consent forms]
   1. GDPR | Art. 3
      Does GDPR reach this processing (EU establishment, or offering goods or services
      to, or monitoring, people in the Union)? people_in_eu=yes
   2. GDPR | Art. 4(7), 4(8), 6(1)
      Is Northstar the controller or a processor here, and which lawful basis is
      recorded?
   3. GDPR | Art. 9, 35
      Genetic or health data is a special category: is a DPIA required before new
      processing?
   4. GDPR | Art. 28(3)
      Does the contract with portal hosting provider (FAKE) contain the Art. 28(3)
      terms?
   5. State law | example: A.R.S. 18-552
      Which state breach laws cover residents of AZ, CA, NY for this data?

[lims-samples: sample results; diagnosis codes; participant codes]
   6. HIPAA | 45 CFR 160.103
      Is Northstar a covered entity, or a business associate of Desert Clinic (FAKE
      health care provider), for this data?
   7. State law | example: A.R.S. 18-552
      Which state breach laws cover residents of AZ, CA, NY for this data?

[donations: donor names; emails; payment confirmations]
   8. GDPR | Art. 3
      Does GDPR reach this processing (EU establishment, or offering goods or services
      to, or monitoring, people in the Union)? people_in_eu=unknown
   9. GDPR | Art. 4(7), 4(8), 6(1)
      Is Northstar the controller or a processor here, and which lawful basis is
      recorded?
  10. GDPR | Art. 28(3)
      Does the contract with PayHost (FAKE payment provider) contain the Art. 28(3)
      terms?
  11. PCI DSS | PCI SSC glossary: CDE
      Does any Northstar system store, process or transmit cardholder data, or connect
      without restriction to one that does? (card numbers typed on the PayHost page)
  12. PCI DSS | acquirer agreement
      What validation and incident reporting does our acquirer agreement require?
  13. State law | example: A.R.S. 18-552
      Which state breach laws cover residents of AZ, CA, NY for this data?

[finance-ledger: grants; payroll totals; vendor payments]
  (no question from these rules: record why, and re-check when the data changes)

[organization: Northstar (FAKE)]
  14. SOX | 15 U.S.C. 7262
      Must Northstar report on ICFR as an issuer? Recorded: no, per pwalsh (unverified)
  15. SEC | 8-K Item 1.05; S-K Item 106
      Same question for the SEC cybersecurity disclosure rules.

total questions: 15
```

Fifteen questions, no answers. Question 6 asks the HIPAA role question instead of assuming one. One shortcut to know: the script asks that question only for rows tagged `health`. The rule is wider. Under 45 CFR 160.103, health information means "any information, including genetic information," that a health care provider, health plan or certain others create or receive and that relates to a person's health, health care or payment for it; Ambry, the opening case, is a genetic testing company and a covered entity. So arctic-seq deserves the HIPAA role question too, though the script raised none. Try it Part 6 has you write it. The donation page raises two PCI DSS questions for the acquirer agreement. finance-ledger raised none, and the script says to record why. Write the categories cell as words separated by `;` with no spaces, such as `genetic;health`: the script splits on `;` and compares exact words, so `genetic; health` would leave ` health` with a leading space, and the HIPAA question would be skipped without any warning. Pat Walsh's (`pwalsh`) unverified "not an issuer" note still becomes a question.

### Worked example: the November exports on the clock

Start with what really happened. On November 3, 2026 the intruder exported 48,211 rows of arctic-seq and 9,930 rows of lims-samples ([Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2)). Northstar found the incident on November 4 at 12:10 UTC. That afternoon Pat took the action to ask counsel which notification clocks had started ([Incident communication](../16_Incident_response/16-04_incident-communication.md) (Lesson 16.4)). It's now February 15, 2027, and the review's action list marks telling counsel and the owners of both datasets as done, with November 10 as its due date ([Learning from incidents](../16_Incident_response/16-06_post-incident.md) (Lesson 16.6)). It doesn't say which day it was done. But the incident file Jordan Lee (`jlee`) can see holds no answer from counsel, and no record of a notice to a regulator, a partner or the people affected.

This block runs questions.py on the two exported datasets only, then writes `clocks.py` and runs it on the recorded times. `null` in the scenario means not known. It works in a subfolder, `november`, so the real case and the practice runs never mix.

How clocks.py counts:

- `utc` is a one-line function (a `lambda`) that reads a time such as `2027-02-10T14:30:00Z` as a UTC datetime.
- For GDPR it adds `timedelta(hours=72)`, exactly 72 hours, nights and weekends included.
- For HIPAA and Arizona it adds `timedelta(days=60)` or `timedelta(days=45)` to the trigger's date, so it counts calendar days.
- For the SEC it converts the trigger to New York time with `astimezone(ZoneInfo(...))` and takes that date, then a `while` loop steps forward one day at a time and counts a day only when `weekday() < 5` (Monday is 0, Friday is 4) and the date is not in the scenario's `us_federal_holidays` list, until it has counted four. `%a` prints the short weekday name.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/m27lab/privacy
cd ~/m27lab/privacy
# Write clocks.py: prints each rule's outer notification deadline from the trigger times, with its citation; null in the scenario means not known
cat > clocks.py <<'EOF'
"""Outer notification deadlines from given clock-start times (FAKE data), each with its citation.
Teaching model: it does not decide whether any rule covers the organization; counsel does."""
import csv, json, sys, datetime as dt
from zoneinfo import ZoneInfo

s = json.load(open(sys.argv[1]))
utc = lambda v: dt.datetime.fromisoformat(v.replace('Z', '+00:00'))
day = lambda d: d.strftime('%Y-%m-%d %a')
rows = []
aware = utc(s['gdpr_aware_utc'])
rows.append(('GDPR', 'Art. 33(1)', 'controller aware ' + aware.strftime('%Y-%m-%d %H:%M UTC'),
             (aware + dt.timedelta(hours=72)).strftime('%Y-%m-%d %a %H:%M UTC'),
             'without undue delay; 72 hours where feasible; a late notice must give reasons'))
found = utc(s['hipaa_discovered_utc']).date()
indiv = found + dt.timedelta(days=60)
rows.append(('HIPAA', '164.404(b)', 'breach discovered ' + str(found), day(indiv),
             'individuals: without unreasonable delay; 60 calendar days is the outer limit'))
most = s['hipaa_max_residents_one_state']
rows.append(('HIPAA', '164.406', 'breach discovered ' + str(found), day(indiv) if most is None or most > 500 else '-',
             'media: %s residents in one state; the rule starts at more than 500' % ('unknown number of' if most is None else most)))
n = s['hipaa_individuals']
size = lambda limit: 'number of people unknown; if ' + limit if n is None else '%d individuals (%s)' % (n, limit)
if n is None or n >= 500:
    rows.append(('HIPAA', '164.408(b)', 'breach discovered ' + str(found), day(indiv),
                 'HHS: ' + size('500 or more') + ': at the same time as individual notice'))
if n is None or n < 500:
    yend = dt.date(found.year, 12, 31)
    rows.append(('HIPAA', '164.408(c)', 'end of ' + str(found.year), day(yend + dt.timedelta(days=60)),
                 'HHS: ' + size('under 500') + ': log it, report within 60 days after the year ends'))
if s['sec_materiality_determined_utc']:
    det = utc(s['sec_materiality_determined_utc']).astimezone(ZoneInfo(s['sec_tz'])).date()
    holidays, d, count = set(s['us_federal_holidays']), det, 0
    while count < 4:
        d += dt.timedelta(days=1)
        if d.weekday() < 5 and str(d) not in holidays:
            count += 1
    rows.append(('SEC', '8-K Item 1.05', 'materiality determined %s %s' % (det, s['sec_tz'].split('/')[-1]),
                 day(d), 'four business days; skipped weekends and listed holidays: ' + (', '.join(sorted(holidays)) or 'none')))
else:
    rows.append(('SEC', '8-K Item 1.05', 'no materiality determination recorded', '-', 'four business days after one is made'))
if s['az_breach_determined_utc']:
    az = utc(s['az_breach_determined_utc']).date()
    extra = '; more than 1,000: also AG, AZ DHS director, 3 largest consumer reporting agencies' if s['az_individuals'] > 1000 else ''
    rows.append(('AZ (example)', 'A.R.S. 18-552(B)', 'breach determined ' + str(az), day(az + dt.timedelta(days=45)),
                 'individuals within 45 days%s' % extra))
else:
    rows.append(('AZ (example)', 'A.R.S. 18-552(B)', 'no breach determination recorded', '-', 'individuals within 45 days after one is made'))
rows.append(('PCI DSS', 'card brands, acquirer', 'per contract', 'per contract',
             'reporting deadlines come from card-brand rules and the acquirer agreement: read them'))
with open('clocks.csv', 'w', newline='') as f:
    w = csv.writer(f, lineterminator='\n')
    w.writerow(['regime', 'citation', 'clock_starts', 'due', 'note'])
    w.writerows(rows)
print('%s: outer notification deadlines, for counsel' % s['id'])
print('These are clocks to check, not a decision that any rule covers Northstar.')
print('%-12s %-21s %-44s %s' % ('regime', 'citation', 'clock starts', 'due'))
for r in rows:
    print('%-12s %-21s %-44s %s' % r[:4])
print('notes:')
for r in rows:
    print('  %-12s %s' % (r[0], r[4]))
EOF
# Make a folder for the real case and work in it
mkdir -p november && cd november
# Copy the header and the two exported datasets from the data map
grep -E '^(system|arctic-seq|lims-samples),' ../datamap-FAKE.csv > exported-FAKE.csv
# Write the recorded facts of the November incident; null means not known
cat > NS-2026-014-FAKE.json <<'EOF'
{"id": "NS-2026-014 (FAKE incident)",
 "gdpr_aware_utc": "2026-11-04T12:10:00Z",
 "hipaa_discovered_utc": "2026-11-04T12:10:00Z",
 "hipaa_individuals": null, "hipaa_max_residents_one_state": null,
 "sec_materiality_determined_utc": null, "az_breach_determined_utc": null}
EOF
# Ask the questions for the exported datasets; grep keeps the headings, the rule of each question and the total
python3 ../questions.py exported-FAKE.csv ../org-FAKE.json | grep -E '^\[|^ +[0-9]+\. |^total'
# Print an empty line between the two outputs
echo
# Print the candidate deadlines and save the rows in november/clocks.csv
python3 ../clocks.py NS-2026-014-FAKE.json
)
```
```text
[arctic-seq: genetic sequences; participant codes; consent forms]
   1. GDPR | Art. 3
   2. GDPR | Art. 4(7), 4(8), 6(1)
   3. GDPR | Art. 9, 35
   4. GDPR | Art. 28(3)
   5. State law | example: A.R.S. 18-552
[lims-samples: sample results; diagnosis codes; participant codes]
   6. HIPAA | 45 CFR 160.103
   7. State law | example: A.R.S. 18-552
[organization: Northstar (FAKE)]
   8. SOX | 15 U.S.C. 7262
   9. SEC | 8-K Item 1.05; S-K Item 106
total questions: 9

NS-2026-014 (FAKE incident): outer notification deadlines, for counsel
These are clocks to check, not a decision that any rule covers Northstar.
regime       citation              clock starts                                 due
GDPR         Art. 33(1)            controller aware 2026-11-04 12:10 UTC        2026-11-07 Sat 12:10 UTC
HIPAA        164.404(b)            breach discovered 2026-11-04                 2027-01-03 Sun
HIPAA        164.406               breach discovered 2026-11-04                 2027-01-03 Sun
HIPAA        164.408(b)            breach discovered 2026-11-04                 2027-01-03 Sun
HIPAA        164.408(c)            end of 2026                                  2027-03-01 Mon
SEC          8-K Item 1.05         no materiality determination recorded        -
AZ (example) A.R.S. 18-552(B)      no breach determination recorded             -
PCI DSS      card brands, acquirer per contract                                 per contract
notes:
  GDPR         without undue delay; 72 hours where feasible; a late notice must give reasons
  HIPAA        individuals: without unreasonable delay; 60 calendar days is the outer limit
  HIPAA        media: unknown number of residents in one state; the rule starts at more than 500
  HIPAA        HHS: number of people unknown; if 500 or more: at the same time as individual notice
  HIPAA        HHS: number of people unknown; if under 500: log it, report within 60 days after the year ends
  SEC          four business days after one is made
  AZ (example) individuals within 45 days after one is made
  PCI DSS      reporting deadlines come from card-brand rules and the acquirer agreement: read them
```

Seven of the nine questions are about data that left the building; the last two are about Northstar itself. The HIPAA question for arctic-seq is missing again, so add it by hand. Now compare the dates with February 15, 2027. If GDPR applies and Northstar is the controller, its 72 hours ended on November 7, 2026. (A processor has another duty: to tell the controller without undue delay. Question 2 asks which one Northstar is.) If HIPAA applies and Northstar is a covered entity, its 60 days ended on January 3, 2027. (A business associate has another duty: to tell the covered entity, also within 60 days at the latest.) Of these dates, only the HHS report for fewer than 500 people, March 1, is still ahead. So the honest first line to the board isn't "we would have 72 hours". It is "some limits may already have passed, and counsel needs to know today".

The dates are candidates, not findings. 58,141 rows aren't 58,141 people, and nobody has recorded how many people or which states are involved. The times are open too. The script counts from the moment the incident was found, but people were already looking at a strange sign-in that morning, the exports were in the portal's log a day earlier, and HIPAA also counts from the day a breach would have been known with reasonable diligence. Which moment counts is for counsel. Arizona and the SEC show no date, because no determination is recorded: that is a question, not good news. And the script computes one state. California and New York, also in org-FAKE.json, have laws of their own, and their limits may differ.

A passed limit is a reason to call counsel the same hour, not to stay quiet: a late GDPR notice, for example, has to give its reasons. Part 1 of Try it has you write that message.

### Worked example: a tabletop

Practice comes second. A tabletop is an exercise on paper, and this one has every trigger time filled in. `evidence.py` writes the evidence record for it.

Run this block after the first two: it needs clocks.py, and `evidence.py` hashes questions.txt and counts its questions. It stops with an error if one is missing.

`evidence.py` saves the record with `json.dump` and prints a copy, made with `dict(rec, collected_utc=...)`, that replaces the collection time with a placeholder and shortens the hashes, so your screen can match the one below.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/m27lab/privacy
cd ~/m27lab/privacy
# Write the FAKE tabletop scenario: trigger times and counts of affected people
cat > scenario-TT-2027-02-FAKE.json <<'EOF'
{"id": "TT-2027-02 (FAKE tabletop)",
 "gdpr_aware_utc": "2027-02-10T14:30:00Z",
 "hipaa_discovered_utc": "2027-02-10T14:30:00Z",
 "hipaa_individuals": 640, "hipaa_max_residents_one_state": 410,
 "sec_materiality_determined_utc": "2027-02-11T21:00:00Z", "sec_tz": "America/New_York",
 "us_federal_holidays": ["2027-02-15"],
 "az_breach_determined_utc": "2027-02-12T17:00:00Z", "az_individuals": 1200}
EOF
# Write evidence.py: writes the evidence record for this worksheet, hashing questions.txt and clocks.csv
cat > evidence.py <<'EOF'
"""Write the evidence record for this worksheet (MODULE 27 format) and print a stable view."""
import datetime, hashlib, json, platform
sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
nq = sum(1 for l in open('questions.txt') if l[:4].strip().rstrip('.').isdigit())
rec = {
 'evidence_id': 'EV-275-01 (FAKE)',
 'control': 'IR-NOTIFY-01 (FAKE Northstar standard): candidate notification clocks prepared for counsel',
 'objective': 'Give rmorales the candidate deadlines the script computes, with citations, within 4 hours of awareness',
 'scope': {'system': 'tabletop TT-2027-02 (FAKE)', 'population': '4 data-map systems, 5 regimes',
           'period': '2027-02-10 to 2027-02-26 (FAKE)'},
 'collected_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
 'collected_by': 'jlee (FAKE)',
 'tool': {'name': 'questions.py and clocks.py (Lesson 27.5 teaching scripts)', 'version': 'Python ' + platform.python_version()},
 'command': 'python3 questions.py datamap-FAKE.csv org-FAKE.json; python3 clocks.py scenario-TT-2027-02-FAKE.json',
 'outputs': [{'file': f, 'sha256': sha(f)} for f in ('questions.txt', 'clocks.csv')],
 'result': {'questions': nq, 'clock_rows': sum(1 for _ in open('clocks.csv')) - 1},
 'exceptions': [],
 'limits': ['outer limits only: GDPR and HIPAA also say without undue or unreasonable delay',
            'does not decide whether any law covers Northstar: counsel decides',
            'not computed: CA and NY law, notices by processors and business associates, GDPR notices to people',
            'business days skip weekends and only the holidays listed in the scenario',
            'filing cut-off times and time zones are not modeled beyond the scenario file'],
 'reviewer': {'name': 'rmorales (FAKE)', 'decision': 'pending', 'signed_utc': None}}
json.dump(rec, open('EV-275-01-FAKE.json', 'w'), indent=1)
view = dict(rec, collected_utc='<set at run time>',
            outputs=[{'file': o['file'], 'sha256': o['sha256'][:16] + '...'} for o in rec['outputs']])
print(json.dumps(view, indent=1))
EOF
# Print each notice deadline for the tabletop and save the rows in clocks.csv
python3 clocks.py scenario-TT-2027-02-FAKE.json
# Print an empty line between the two outputs
echo
# Write the evidence record and print a stable view (needs questions.txt from the first block)
python3 evidence.py
# Count the output lines that state a legal conclusion (grep -c counts, -i ignores case); || true keeps a 0 from stopping the block
echo "conclusion phrases in outputs: $(cat questions.txt clocks.csv | grep -ciE 'does not apply|is not covered|is covered|applies to' || true)"
)
```
```text
TT-2027-02 (FAKE tabletop): outer notification deadlines, for counsel
These are clocks to check, not a decision that any rule covers Northstar.
regime       citation              clock starts                                 due
GDPR         Art. 33(1)            controller aware 2027-02-10 14:30 UTC        2027-02-13 Sat 14:30 UTC
HIPAA        164.404(b)            breach discovered 2027-02-10                 2027-04-11 Sun
HIPAA        164.406               breach discovered 2027-02-10                 -
HIPAA        164.408(b)            breach discovered 2027-02-10                 2027-04-11 Sun
SEC          8-K Item 1.05         materiality determined 2027-02-11 New_York   2027-02-18 Thu
AZ (example) A.R.S. 18-552(B)      breach determined 2027-02-12                 2027-03-29 Mon
PCI DSS      card brands, acquirer per contract                                 per contract
notes:
  GDPR         without undue delay; 72 hours where feasible; a late notice must give reasons
  HIPAA        individuals: without unreasonable delay; 60 calendar days is the outer limit
  HIPAA        media: 410 residents in one state; the rule starts at more than 500
  HIPAA        HHS: 640 individuals (500 or more): at the same time as individual notice
  SEC          four business days; skipped weekends and listed holidays: 2027-02-15
  AZ (example) individuals within 45 days; more than 1,000: also AG, AZ DHS director, 3 largest consumer reporting agencies
  PCI DSS      reporting deadlines come from card-brand rules and the acquirer agreement: read them

{
 "evidence_id": "EV-275-01 (FAKE)",
 "control": "IR-NOTIFY-01 (FAKE Northstar standard): candidate notification clocks prepared for counsel",
 "objective": "Give rmorales the candidate deadlines the script computes, with citations, within 4 hours of awareness",
 "scope": {
  "system": "tabletop TT-2027-02 (FAKE)",
  "population": "4 data-map systems, 5 regimes",
  "period": "2027-02-10 to 2027-02-26 (FAKE)"
 },
 "collected_utc": "<set at run time>",
 "collected_by": "jlee (FAKE)",
 "tool": {
  "name": "questions.py and clocks.py (Lesson 27.5 teaching scripts)",
  "version": "Python 3.12.3"
 },
 "command": "python3 questions.py datamap-FAKE.csv org-FAKE.json; python3 clocks.py scenario-TT-2027-02-FAKE.json",
 "outputs": [
  {
   "file": "questions.txt",
   "sha256": "bfcc5a97fd1e90e5..."
  },
  {
   "file": "clocks.csv",
   "sha256": "6c2eea1fb86a9bf2..."
  }
 ],
 "result": {
  "questions": 15,
  "clock_rows": 7
 },
 "exceptions": [],
 "limits": [
  "outer limits only: GDPR and HIPAA also say without undue or unreasonable delay",
  "does not decide whether any law covers Northstar: counsel decides",
  "not computed: CA and NY law, notices by processors and business associates, GDPR notices to people",
  "business days skip weekends and only the holidays listed in the scenario",
  "filing cut-off times and time zones are not modeled beyond the scenario file"
 ],
 "reviewer": {
  "name": "rmorales (FAKE)",
  "decision": "pending",
  "signed_utc": null
 }
}
conclusion phrases in outputs: 0
```

The GDPR deadline lands on a Saturday, because hours run through weekends. The SEC count skips the weekend and Washington's Birthday, Monday, February 15, and lands on February 18. The HIPAA dates are ceilings, and with no state above 500 residents there is no media date. HIPAA and Arizona count from the trigger's UTC calendar date. HIPAA's clock starts on the first day the breach is known (164.404(a)(2)), and an evening discovery in Phoenix is already the next day in UTC, so which local date counts is a question for counsel; the script does not model it.

The record file holds the real collection time; the printed view shows `<set at run time>`. Rosa's decision is pending, and the last line counts the lines of questions.txt and clocks.csv that contain any of four conclusion phrases (`grep -ciE` counts matching lines, ignoring case). 0 means none of those four phrases appears, not that no conclusion is worded another way. `|| true` keeps the line from failing, because grep exits with status 1 when nothing matches.

The picture lines up five clocks of the tabletop from the worked example, each with the event that starts it.

![The notification clocks clocks.py computed for the first FAKE tabletop, each with its own trigger. GDPR Article 33(1): the controller became aware at 14:30 UTC on 2027-02-10; due 72 hours later, Saturday 2027-02-13 14:30 UTC, weekends included. HIPAA 164.404(b) and 164.408(b): breach discovered 2027-02-10; individuals and HHS by Sunday 2027-04-11, the 60-day outer limit, with 640 individuals; no media notice, because 410 residents in one state is not more than 500. SEC Form 8-K Item 1.05: materiality determined 2027-02-11 New York time; four business days, skipping the weekend and the 2027-02-15 holiday, so Thursday 2027-02-18. Arizona A.R.S. 18-552(B): breach determined 2027-02-12; 45 days, Monday 2027-03-29. PCI DSS: per the card brands and the acquirer contract](assets/27-05-clocks.svg)

### Check your understanding

1. Joe says HIPAA can't apply because Northstar isn't a hospital. Explain to them what 45 CFR 160.103 makes the question turn on and who should answer it.
2. In the tabletop, the GDPR deadline falls on a Saturday while the SEC deadline skips a holiday. Why do the two count differently, and why do the clocks start at different moments?
3. Why does the evidence record list Rosa's decision as pending, and what would she need from it to rely on the dates?

## Common mistakes

**Deciding applicability in the security team.** "That law doesn't apply to us" is a legal conclusion. Bring counsel facts and questions.

**Starting every clock at the same moment.** Awareness, discovery and the two kinds of determination are different events. Record each time.

**Treating the outer limit as the target.** GDPR says without undue delay, HIPAA without unreasonable delay. The 72 hours and 60 days are ceilings. And don't wait for the investigation to end: ask counsel on the day you find the incident which clocks have started.

**Treating PCI DSS as a law with a fixed deadline.** Compliance and reporting run through the card brands and the acquirer agreement.

**Forgetting processors and business associates.** They must tell the controller or covered entity, and the contract should say how fast.

## Try it

This exercise takes about 35 minutes: four short runs and three short written answers. Every block works in `~/m27lab/privacy`, the folder the worked examples made, and changes into it itself. The parts use datamap-FAKE.csv, org-FAKE.json, questions.py, scenario-TT-2027-02-FAKE.json, clocks.py and november/clocks.csv from the worked examples. If any of them is missing, or `cd` reports `No such file or directory`, rerun the three worked example blocks in order, then come back. Every block sets `TZ=UTC` and the scripts convert time zones themselves, so your own time zone does not change the output, and the scripts use only Python's standard library, so WSL2 and the lab guest print the same lines.

**Part 1: Write to counsel about the November exports**

Purpose: put the real exports in front of counsel, with the dates and the gaps, and without a conclusion.

Do: run the block. It reads `november/clocks.csv`, keeps the rows whose due date comes before February 15, 2027, and prints the rule, the citation and the date. `$4 ~ /^20/` keeps only due cells that start with a year, and `$4 < today` compares the text, which works because the dates are written year first. Then write six or seven sentences to Rosa (`rmorales`), the message Jordan sends through Pat the same hour: what was exported and when it was found, which candidate limits have passed if the rules apply, which date is still ahead, what counsel was already told, what isn't known, and what you need from her.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/m27lab/privacy
cd ~/m27lab/privacy
# Print the candidate limits that fall before February 15, 2027 (-F, splits each row at the commas)
awk -F, -v today=2027-02-15 '$4 ~ /^20/ && $4 < today {print $1 " | " $2 " | " $4}' november/clocks.csv
)
```
```text
GDPR | Art. 33(1) | 2026-11-07 Sat 12:10 UTC
HIPAA | 164.404(b) | 2027-01-03 Sun
HIPAA | 164.406 | 2027-01-03 Sun
HIPAA | 164.408(b) | 2027-01-03 Sun
```

Expected: four rows, one GDPR and three HIPAA. The media and 164.408(b) rows count only if the numbers of people are large enough, which isn't known. The 164.408(c) row, due March 1, is missing because it hasn't passed. Your message names the two passed dates with "if", lists the unknowns and ends with questions. Compare it with the model answer.

If it differs: if awk can't open the file, run the worked example about the November exports again. If a sentence says "we missed the deadline" or "we don't have to notify", it decides what only counsel can decide. Write "if GDPR applies and we are the controller, its 72 hours ended on November 7" instead.

**Part 2: Add a system to the data map**

Purpose: see which questions a new row raises and, just as important, which it does not.

Do: Northstar adds an alumni newsletter with subscribers in the EU, sent through a FAKE email service. The block appends one row to datamap-FAKE.csv with `>>` (add to the end of the file) and reruns questions.py. `awk '/^\[alumni-news/,/^$/'` prints from the line that starts with `[alumni-news` through the next empty line, and `grep '^total' questions.txt` shows the total from the file the script just rewrote. Which questions does the new row raise, and which regimes does it not raise?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/m27lab/privacy
cd ~/m27lab/privacy
# Append (>>) the alumni newsletter as a new row of the data map
echo 'alumni-news,names; email addresses; newsletter clicks,contact,yes,alumni sign-up form,MailFlow (FAKE email service),none' >> datamap-FAKE.csv
# Rerun questions.py; awk prints from the line starting [alumni-news through the next empty line
python3 questions.py datamap-FAKE.csv org-FAKE.json | awk '/^\[alumni-news/,/^$/'
# Show the total line from questions.txt, which the script just rewrote
grep '^total' questions.txt
)
```
```text
[alumni-news: names; email addresses; newsletter clicks]
  14. GDPR | Art. 3
      Does GDPR reach this processing (EU establishment, or offering goods or services
      to, or monitoring, people in the Union)? people_in_eu=yes
  15. GDPR | Art. 4(7), 4(8), 6(1)
      Is Northstar the controller or a processor here, and which lawful basis is
      recorded?
  16. GDPR | Art. 28(3)
      Does the contract with MailFlow (FAKE email service) contain the Art. 28(3) terms?
  17. State law | example: A.R.S. 18-552
      Which state breach laws cover residents of AZ, CA, NY for this data?

total questions: 19
```

Expected: an `[alumni-news: ...]` block with questions 14 to 17 (GDPR Art. 3, Art. 4(7), 4(8), 6(1), Art. 28(3) for MailFlow, and the state-law question), then `total questions: 19`. The two organization questions move to 18 and 19.

If it differs: run this part only once. `>>` appends on every run, so a second run adds a second alumni-news row and a second block of questions. To start again, rerun the first worked example block, which rewrites datamap-FAKE.csv with `cat >` and puts back the four-row map, then run this part once. If no alumni-news block appears at all, datamap-FAKE.csv was missing before the append, so the file now holds only the new row: do the same. questions.txt now holds 19 questions, so if you rerun evidence.py later, its question count and the questions.txt hash differ from the worked example; rerun the first worked example block first to get its values back.

**Part 3: Drop below 500 individuals**

Purpose: see how the HHS notice rule changes at 500 people while the individual deadline stays put.

Do: rerun the tabletop with 499 affected individuals instead of 640. The block uses `sed 's/old/new/' input > output` to write a copy of the scenario with the one number changed; the original file is not touched, and rerunning the block simply rewrites the copy. `grep -E` keeps only the heading and the HIPAA lines. What changes for HHS notice, and what stays the same?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/m27lab/privacy
cd ~/m27lab/privacy
# Write a copy of the scenario with 499 affected individuals instead of 640 (the original is untouched)
sed 's/"hipaa_individuals": 640/"hipaa_individuals": 499/' scenario-TT-2027-02-FAKE.json > scenario-499-FAKE.json
# Rerun the clocks on the copy; grep -E keeps only the heading and the HIPAA lines
python3 clocks.py scenario-499-FAKE.json | grep -E '^(regime|HIPAA)|^  HIPAA'
)
```
```text
regime       citation              clock starts                                 due
HIPAA        164.404(b)            breach discovered 2027-02-10                 2027-04-11 Sun
HIPAA        164.406               breach discovered 2027-02-10                 -
HIPAA        164.408(c)            end of 2027                                  2028-02-29 Tue
  HIPAA        individuals: without unreasonable delay; 60 calendar days is the outer limit
  HIPAA        media: 410 residents in one state; the rule starts at more than 500
  HIPAA        HHS: 499 individuals (under 500): log it, report within 60 days after the year ends
```

Expected: the HHS row is now `164.408(c)`, starts at `end of 2027` and is due `2028-02-29 Tue`: December 31, 2027 plus 60 days, and 2028 is a leap year. The individual row still says `2027-04-11 Sun`, and the media row still shows `-`, because 410 residents in one state is not more than 500.

If it differs: if the HHS row still reads `164.408(b)` with 640 individuals, the `sed` pattern did not match, usually because scenario-TT-2027-02-FAKE.json was changed by hand. Rerun the tabletop's worked example block, which rewrites it, then this part. A traceback ending in `FileNotFoundError` means a file from the worked examples is missing: rerun them in order.

**Part 4: A second tabletop and a time zone**

Purpose: practice naming the event and the time zone that start each clock, with every HIPAA threshold crossed.

Do: a second FAKE tabletop starts on Friday, February 26, 2027, with 2,100 people and 730 in one state, and the materiality decision is made late on February 25, New York time (03:00 UTC on February 26). The block writes the new scenario with a heredoc and runs clocks.py on it. When is each notice due, and which date would be wrong if you counted in UTC?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/m27lab/privacy
cd ~/m27lab/privacy
# Write the second FAKE tabletop: starts Friday 2027-02-26, 2,100 people, 730 in one state
cat > scenario-TT-2027-03-FAKE.json <<'EOF'
{"id": "TT-2027-03 (FAKE tabletop)",
 "gdpr_aware_utc": "2027-02-26T16:00:00Z",
 "hipaa_discovered_utc": "2027-02-26T16:00:00Z",
 "hipaa_individuals": 2100, "hipaa_max_residents_one_state": 730,
 "sec_materiality_determined_utc": "2027-02-26T03:00:00Z", "sec_tz": "America/New_York",
 "us_federal_holidays": [],
 "az_breach_determined_utc": "2027-03-01T15:00:00Z", "az_individuals": 300}
EOF
# Print each notice deadline for the second tabletop
python3 clocks.py scenario-TT-2027-03-FAKE.json
)
```
```text
TT-2027-03 (FAKE tabletop): outer notification deadlines, for counsel
These are clocks to check, not a decision that any rule covers Northstar.
regime       citation              clock starts                                 due
GDPR         Art. 33(1)            controller aware 2027-02-26 16:00 UTC        2027-03-01 Mon 16:00 UTC
HIPAA        164.404(b)            breach discovered 2027-02-26                 2027-04-27 Tue
HIPAA        164.406               breach discovered 2027-02-26                 2027-04-27 Tue
HIPAA        164.408(b)            breach discovered 2027-02-26                 2027-04-27 Tue
SEC          8-K Item 1.05         materiality determined 2027-02-25 New_York   2027-03-03 Wed
AZ (example) A.R.S. 18-552(B)      breach determined 2027-03-01                 2027-04-15 Thu
PCI DSS      card brands, acquirer per contract                                 per contract
notes:
  GDPR         without undue delay; 72 hours where feasible; a late notice must give reasons
  HIPAA        individuals: without unreasonable delay; 60 calendar days is the outer limit
  HIPAA        media: 730 residents in one state; the rule starts at more than 500
  HIPAA        HHS: 2100 individuals (500 or more): at the same time as individual notice
  SEC          four business days; skipped weekends and listed holidays: none
  AZ (example) individuals within 45 days
  PCI DSS      reporting deadlines come from card-brand rules and the acquirer agreement: read them
```

Expected: GDPR `2027-03-01 Mon 16:00 UTC`; all three HIPAA rows `2027-04-27 Tue`, because 730 residents in one state is more than 500 and 2100 individuals is 500 or more; the SEC row reads `materiality determined 2027-02-25 New_York` and is due `2027-03-03 Wed`; Arizona is due `2027-04-15 Thu` with no extra notices, because 300 is not more than 1,000. The SEC note says `none` because this scenario lists no holidays, and no federal holiday falls between February 26 and March 3, 2027.

If it differs: an error ending in `ZoneInfoNotFoundError` means the system has no time zone data: see Before you start. The block rewrites the scenario file with `cat >`, so running it again is safe.

**Part 5: A note for counsel**

Purpose: practice writing facts and questions for counsel, not conclusions.

Do: using only Part 4's output and scenario file, write three or four sentences to Rosa about the SEC row. State the trigger time in UTC and in New York time, the two candidate dates (counting from the New York date and from the UTC date), what the business-day count skipped, and end with one question for her. No sentence may say whether Item 1.05 or any other rule covers Northstar.

Expected: a note a lawyer can check against the files: times with their zones, both dates, the empty holiday list, and a question about which date, time zone and filing cut-off apply. Compare yours with the model answer under Check your answers.

If it differs: if a sentence says "we must file by" or "this does not apply to us", it states a conclusion. Rewrite it as a fact ("the script counts from ...") or a question ("Does ...?").

**Part 6: Find the shortcut in the rule set**

Purpose: practice checking a teaching tool against the rule's text before relying on it.

Do: in the first worked example's output, arctic-seq got no HIPAA question, because questions.py asks it only for rows tagged `health`. Reread the HIPAA definition of health information quoted after that output. Write one question for counsel about arctic-seq in the script's style: the rule and citation, then a question that states the facts from the data map and asks about the role, with no conclusion.

Expected: one question that cites 45 CFR 160.103, names the data (genetic sequences, participant codes, consent forms) and its source (EU partner universities, FAKE), and asks whether Northstar holds it as a covered entity, a business associate or neither. Compare it with the model answer.

If it differs: if your question answers itself ("HIPAA does not apply because ..."), turn the reason into a fact inside the question.

## Summary

- Security owns the facts, controls, evidence and trigger times; counsel decides whether a law covers the organization.
- GDPR: personal data, controllers and processors, Art. 32 security, DPIAs for high-risk processing, 72 hours to the authority where feasible, and a record of every breach.
- HIPAA: covered entities and business associates handling PHI, risk analysis and the other Security Rule safeguards, a 60-calendar-day outer limit for individuals, and HHS and media rules by size.
- PCI DSS: a contractual standard for the cardholder data environment; validation and reporting run through brands and acquirers.
- SOX: management's ICFR assessment, tested through IT general controls; the SEC rule adds four business days after a materiality decision.
- State laws add their own triggers and deadlines; Arizona's is one example.
- Put a real incident on the clock first: ask counsel the day it's found which limits are running, and say plainly which candidate dates have passed and what isn't known.
- Crypto-asset businesses face rules of their own: FATF's travel rule, MiCA's ICT, data and custody duties for CASPs, and New York's cybersecurity program for virtual currency licensees.

### Key terms

- **Personal data:** under GDPR, any information relating to an identified or identifiable natural person, the data subject.
- **Data controller:** under GDPR, the person or body that, alone or jointly, determines the purposes and means of processing personal data.
- **Data processor:** under GDPR, a person or body that processes personal data on behalf of a controller.
- **Data protection impact assessment (DPIA):** an assessment, made before processing likely to result in a high risk, of that processing's impact on the protection of personal data.
- **Covered entity:** under HIPAA, a health plan, a health care clearinghouse, or a health care provider that transmits health information electronically in a covered transaction.
- **Business associate:** under HIPAA, a person who, on behalf of a covered entity and not as its workforce, creates, receives, maintains or transmits protected health information.
- **Protected health information (PHI):** under HIPAA, individually identifiable health information in any form or medium, with stated exclusions.
- **Cardholder data environment (CDE):** in PCI DSS, the people, processes and system components that store, process or transmit cardholder or sensitive authentication data, plus components with unrestricted connectivity to them.
- **Internal control over financial reporting (ICFR):** the process that gives reasonable assurance that an issuer's financial reporting is reliable.
- **IT general controls (ITGC):** controls over access, program changes, operations and data in the systems that automated financial controls depend on.
- **Material cybersecurity incident:** for SEC registrants, a cybersecurity incident there is a substantial likelihood a reasonable shareholder would consider important in making an investment decision; it triggers Form 8-K Item 1.05.
- **Breach notification:** a notice of a breach, required by law or contract, to a regulator, the affected people or another party, within a set time after a defined trigger.
- **Travel rule:** FATF's requirement that virtual asset service providers securely collect originator and beneficiary information and pass it on with each transfer.
- **Crypto-asset service provider (CASP):** under the EU's MiCA regulation, a firm that provides crypto-asset services, such as custody, to clients.

## Check your answers

1. **The role, not the building.** HIPAA covers health plans, clearinghouses, providers that transmit health information electronically in covered transactions, and business associates acting for them. Whether Northstar holds lims-samples in one of those roles depends on its agreement with the clinic and what it does with the data. Rosa answers that; security supplies the data map and the contract.
2. **Different rules, different units and triggers.** GDPR counts 72 hours from awareness, so weekends count. Item 1.05 counts four business days, so weekends and federal holidays do not. GDPR's clock starts when the controller becomes aware of a personal data breach; the SEC's starts when the company determines the incident is material.
3. **Counsel has not decided anything yet.** The record shows what was computed, from which inputs, with which tool and limits. To rely on it she needs the exact command, the input files and the output hashes so she can reproduce the dates, plus the limits, such as the holiday list and the time zone used.

**Try it answers.**

1. The run printed GDPR Art. 33(1) with `2026-11-07 Sat 12:10 UTC` and the three HIPAA rows 164.404(b), 164.406 and 164.408(b) with `2027-01-03 Sun`. A model message: "On November 3, 2026 an intruder exported 48,211 rows of arctic-seq and 9,930 rows of lims-samples from the portal. We found the incident on November 4 at 12:10 UTC. If GDPR applies and we are the controller, its 72 hours ended on November 7, 2026; if HIPAA applies and we are a covered entity, its 60 days ended on January 3, 2027, and a report to HHS for fewer than 500 people would be due March 1. Our action list says counsel was told in November, but our file holds no answer. We don't know how many people or which states are involved, which exact fields left, whether any regulator, partner or affected person was notified, or whether a breach determination was ever recorded. What did you decide then and when, which rules apply and from which moment do they count, was anyone notified, and what must we do today? Which other limits, such as California's, New York's and those in the contracts with the EU universities and Desert Clinic, should we check?" **It gives dates with "if", names the gaps and asks. Whether a limit applied, and whether it was missed, is Rosa's decision.**
2. The run printed four questions for alumni-news: GDPR Art. 3, Art. 4(7), 4(8), 6(1), Art. 28(3) for MailFlow, and the state-law question, and the total became 19. **It raised no DPIA, HIPAA or PCI DSS question**, because the row has contact data only, no health or genetic data and no card entry. A rule set this simple can miss things, so counsel still reviews the map.
3. The run printed `164.408(c)  end of 2027 ... 2028-02-29 Tue` and the note "499 individuals (under 500): log it, report within 60 days after the year ends". **HHS notice moves from "with the individual notices" to after the year ends.** The individual deadline, 2027-04-11, does not change.
4. The run printed GDPR `2027-03-01 Mon 16:00 UTC`, HIPAA individuals, media and HHS `2027-04-27 Tue`, SEC `materiality determined 2027-02-25 New_York` and `2027-03-03 Wed`, and Arizona `2027-04-15 Thu` with no extra notices for 300 people. **Counting from the UTC date, February 26, would have given March 4, one day late.** Which time zone and filing cut-off apply is a question for counsel; the script only shows that the choice matters.
5. A model note: "In TT-2027-03 the materiality determination is recorded at 03:00 UTC on February 26, 2027, which is late on February 25 in New York. Counting four business days from the New York date, clocks.py gives Wednesday, March 3; counting from the UTC date gives Thursday, March 4. The scenario lists no holidays, and none falls in that range. If Item 1.05 applies, which date, time zone and filing cut-off should we plan to?" **Each sentence is a fact from the files or a question; none decides coverage.**
6. A model question: "HIPAA | 45 CFR 160.103: arctic-seq holds genetic sequences, participant codes and consent forms received from EU partner universities (FAKE) and hosted by the portal hosting provider (FAKE), and health information includes genetic information. For this data, is Northstar a covered entity, a business associate of a covered entity, or neither?" **It states facts and asks the role question; counsel answers it.**

## Sources and further reading

Sources checked as of November 19, 2026 (Module 27 review; first checked November 7, 2026). The data map, incident, tabletops, people and counts are made-up teaching data.

- U.S. Department of Health and Human Services, [HHS' Office for Civil Rights Settles HIPAA Investigation of Ambry Genetics Phishing Attack Affecting 225,000 Individuals](https://www.hhs.gov/press-room/hhs-office-civil-rights-settles-hipaa-investigation-ambry-genetics-phishing-attack-affecting-225000-individuals.html) (September 17, 2026): $700,000, the two-year corrective action plan, the settlement, the phishing attack, 225,370 people, and the potential Security Rule violations and corrective actions.
- EUR-Lex, [Regulation (EU) 2016/679 (GDPR)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679): Recital 26 and Articles 3, 4(1), 4(7), 4(8), 4(12), 4(21), 6(1), 9, 28, 30, 32, 33, 34, 35 and 51.
- European Parliament, [The Digital Omnibus Regulation Proposal](https://www.europarl.europa.eu/legislative-train/theme-a-new-plan-for-europe-s-sustainable-prosperity-and-competitiveness/file-digital-package) (Legislative Train): COM(2025) 837, tabled November 19, 2025, and its stage. White & Case, [GDPR under revision: Key takeaways from the Digital Omnibus Regulation proposal](https://www.whitecase.com/insight-alert/gdpr-under-revision-key-takeaways-from-digital-omnibus-regulation-proposal) (December 2, 2025): the proposed 96 hours and high-risk threshold.
- U.S. Government Publishing Office, [45 CFR 160.103](https://www.govinfo.gov/content/pkg/CFR-2025-title45-vol2/pdf/CFR-2025-title45-vol2-sec160-103.pdf) (October 1, 2025 edition): covered entity, business associate, health information (including genetic information) and PHI.
- U.S. Government Publishing Office, [45 CFR Part 164 Subpart C, Security Rule](https://www.govinfo.gov/content/pkg/CFR-2025-title45-vol2/pdf/CFR-2025-title45-vol2-part164-subpartC.pdf) (October 1, 2025 edition): 164.306(a), 164.308(a)(1), (a)(3)(ii)(C) and (a)(6), 164.312(a)(2)(i), 164.316(b)(2)(i).
- U.S. Government Publishing Office, [45 CFR Part 164 Subpart D, Breach Notification](https://www.govinfo.gov/content/pkg/CFR-2025-title45-vol2/pdf/CFR-2025-title45-vol2-part164-subpartD.pdf) (October 1, 2025 edition): 164.402 (unsecured PHI), 164.404(a)(2) and (b), 164.406, 164.408, 164.410 and 164.414(b).
- Federal Register, [HIPAA Security Rule To Strengthen the Cybersecurity of Electronic Protected Health Information](https://www.federalregister.gov/documents/2025/01/06/2024-30983/hipaa-security-rule-to-strengthen-the-cybersecurity-of-electronic-protected-health-information) (proposed rule, January 6, 2025) and reginfo.gov, [RIN 0945-AA22 agenda entry](https://www.reginfo.gov/public/do/eAgendaViewRule?pubId=202510&RIN=0945-AA22): the proposal, its listed final-action date and its long-term actions stage.
- PCI Security Standards Council, [PCI DSS](https://www.pcisecuritystandards.org/standards/pci-dss/): purpose, who it is for, compliance programs run by brands and acquirers, QSAs; [Glossary](https://www.pcisecuritystandards.org/glossary/): CDE, cardholder data, scoping and segmentation.
- PCI SSC blog, [Just Published: PCI DSS v4.0.1](https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1) (June 11, 2024) and [Request for Comments: PCI DSS v4.0.1](https://blog.pcisecuritystandards.org/request-for-comments-pci-data-security-standard-pci-dss-v4.0.1) (June 3, 2026).
- Visa, [Data security](https://www.visa.com/en-us/support/business/data-security): notify the acquirer; incident report within 3 calendar days.
- U.S. Government Publishing Office, [15 U.S.C. 7262](https://www.govinfo.gov/content/pkg/USCODE-2023-title15/html/USCODE-2023-title15-chap98-subchapIV-sec7262.htm) (2023 edition): SOX Section 404, management assessment and auditor attestation.
- U.S. Government Publishing Office, [17 CFR 240.13a-15](https://www.govinfo.gov/content/pkg/CFR-2025-title17-vol4/pdf/CFR-2025-title17-vol4-sec240-13a-15.pdf) (April 1, 2025 edition): the definition of ICFR.
- PCAOB, [AS 2110, Identifying and Assessing Risks of Material Misstatement](https://pcaobus.org/oversight/standards/auditing-standards/details/AS2110): paragraphs .B1 and .B4 on IT general controls and risks from IT; [AS 2201](https://pcaobus.org/oversight/standards/auditing-standards/details/AS2201): the audit of ICFR.
- U.S. Securities and Exchange Commission, [SEC Adopts Rules on Cybersecurity Risk Management, Strategy, Governance, and Incident Disclosure by Public Companies](https://www.sec.gov/newsroom/press-releases/2023-139) (July 26, 2023) and the [small business compliance guide](https://www.sec.gov/resources-small-businesses/small-business-compliance-guides/cybersecurity-risk-management-strategy-governance-incident-disclosure) (updated September 10, 2024): Item 1.05 timing, materiality, Item 106.
- U.S. Securities and Exchange Commission, [CTIA comment letter, File No. CLL-15](https://www.sec.gov/comments/CLL-15/cll15-1082159-3759646.pdf) (dated October 2, 2026 in the PDF's properties): a comment on reforming Regulation S-K whose first heading asks the SEC to reconsider its approach to cybersecurity disclosures.
- U.S. Office of Personnel Management, [Federal Holidays](https://www.opm.gov/policy-data-oversight/pay-leave/federal-holidays/): Washington's Birthday, Monday, February 15, 2027.
- Arizona Legislature, [A.R.S. 18-552](https://www.azleg.gov/ars/18/00552.htm): investigation, 45 days after determination, notices above 1,000 individuals, maintainers, law enforcement delay.
- FATF, [Virtual Assets](https://www.fatf-gafi.org/en/topics/virtual-assets.html) (read December 10, 2026): Recommendation 15 as updated in 2019, licensing or registration of virtual asset service providers, customer due diligence, record keeping and suspicious transaction reporting, the travel rule, and the seventh targeted update of July 16, 2026.
- EUR-Lex, [Regulation (EU) 2023/1114 on markets in crypto-assets (MiCA)](https://eur-lex.europa.eu/eli/reg/2023/1114/oj/eng) (May 31, 2023; read December 10, 2026): Articles 68(7), 68(8), 68(9), 75, 143(3) and 149.
- Legal Information Institute, [23 NYCRR Part 200, Virtual Currencies](https://www.law.cornell.edu/regulations/new-york/title-23/chapter-I/part-200) and [200.16, Cyber security program](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-200.16) (both read December 10, 2026): the program's functions, the board-approved written policy, the chief information security officer and yearly report, and penetration testing at least yearly with vulnerability assessments at least quarterly.

---

Previous: [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4)

[Module 27 overview](00_Module_overview.md)

Next: [Audits and metrics](27-06_audits.md) (Lesson 27.6)
