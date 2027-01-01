# Lesson 28.2: Staying current and knowing your limits

Module 28: Professional practice and portfolio · about 85 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On April 28, 2026, NIST released version 2.2.0 of the NICE Framework Components, the official list of cybersecurity work roles and the task, knowledge and skill (TKS) statements behind them. According to NIST's summary of changes, it added a new work role, Cybersecurity Supply Chain Risk Management (OG-WRL-017), updated the Cryptography and DevSecOps competency areas (NIST's groupings of related knowledge and skills; [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4) returns to them), and added 35 new TKS statements for the role and 35 for the two competency areas. NIST calls it a minor update. Even so, the shared vocabulary that employers, schools and agencies use to describe security work changed while this course was being written.

The same release holds a second lesson. NIST's news item and its summary of changes both date v2.2.0 to April 28, 2026. NIST's "Current Version" page, updated May 18, 2026, printed "2.2.0 (April 28, 2025)" when this lesson was written on November 7, 2026, and still printed it when the page was rechecked on November 13 and November 20, 2026. Two official pages from the same publisher disagree. A careful reader notices, records both with the date they looked, and says which one they trust and why. Here that means the news item (dated April 28, 2026 and filed under 2026) and the change summary (titled April 2026) win over one line on a page that was edited weeks later.

Security changes faster than any course can. This lesson builds three habits that keep you useful anyway: knowing where your competence ends, staying current from sources you can check, and choosing where to go deep without losing the base.

## Before you start

- Recall the NICE Framework, work roles and certifications from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2). This lesson links to it instead of repeating its labor figures or certification list.
- Recall escalation from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4), the KEV catalog and CVSS scores from [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3), and threat intelligence from [Intelligence that drives decisions](../19_Threat_intelligence_and_hunting/19-01_threat-intelligence.md) (Lesson 19.1).
- Work as an ordinary user with Python 3. Any Ubuntu 24.04 works: WSL2, a VM or a native install. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; every output below was confirmed there on November 13, 2026. No network, no root, no installs.

Every person, request, product, version, advisory, learning log and skill level here is made up and labeled FAKE. The ISC2 credit rules, the NICE role IDs and names, and the sources are real. The scripts are teaching models.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Decide whether to handle a request, handle it with review, or escalate it, and state the reason.
- Tell a primary source from a secondary one, and filter advisories to the software you actually run.
- Keep a learning log and check it against ISC2's published CPE requirements.
- Compare two NICE work roles and plan depth in one without dropping the skills they share.

## Continuous learning and limits

### The problem

Ana Vega (`avega`) joined Northstar as a junior analyst (FAKE) on March 1, 2027. By March 15 her queue holds eight requests. Some she has practiced, some she has only read about, and one is not a technical question at all. Saying yes to everything to look capable is a fast way for a junior to cause an incident. Saying no to everything helps nobody.

### Scope of competence

Your **scope of competence** is the set of tasks you can do correctly, in a given environment, with evidence that you have done them before. All three parts matter:

- Tasks, not topics. "Triaged 40 practice alerts with Jordan Lee (`jlee`)" is a task with a record. "Knows SIEM" is a topic.
- The environment. Disabling an account in your lab is not the same as disabling one on portal01, where a mistake stops a service.
- Evidence. A dated record someone else can check: a lab write-up, a reviewed dry run, a ticket.

Professional bodies write this into their ethics. The third canon of ISC2's Code of Ethics is "Provide diligent and competent service to principals." Competent service includes saying plainly when a task is outside what you can do yet.

Your scope is not fixed. It grows as you practice and collect evidence (that's what continuous learning looks like day to day), and it shrinks when the tools or systems change under you. So treat it as a decision you make per request, not a label you earn once.

### Handle, review or escalate

For each request there are three sensible outcomes:

- Handle it when it is in your scope, you have evidence, and the work is read-only or easy to reverse.
- Handle it with review when it is in your scope but a mistake would hurt: a production change gets a second person's check before it is applied. That is normal practice, the same idea as change control in Module 13, not a sign of weakness.
- Escalate it when it is not yours to decide. In [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4)'s sense, escalation hands the case to someone else with the evidence so far, so ownership moves. Escalate when you have no evidence for the skill, when the work touches incident evidence (chain of custody), or when the question is legal or HR.

Order matters. A legal question stays a legal question even if you think you know the answer, so those rules come first, before any skill check.

### Worked example: Ana's request queue

`competence-FAKE.json` lists the skills Ana has evidence for, each with an evidence ID. `requests-FAKE.csv` holds the eight requests. `scope.py` checks each request against five rules in order; the first match decides, and the reason is printed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/limits if it is not there yet and work in it
mkdir -p ~/m28lab/limits && cd ~/m28lab/limits
# Write the FAKE scope-of-competence rules, in the order they are checked
cat > competence-FAKE.json <<'EOF'
{
 "person": "avega (FAKE junior analyst, joined 2027-03-01)",
 "as_of": "2027-03-15",
 "evidenced_skills": {
  "account disable": "EV-L-07 (FAKE): runbook dry run reviewed by jlee, 2027-03-12",
  "alert triage": "EV-L-03 (FAKE): 40 practice alerts triaged with jlee, 2027-03-08",
  "linux log search": "EV-L-01 (FAKE): Module 14 lab rerun, 2027-03-03",
  "phishing report handling": "EV-L-05 (FAKE): SOP-11 shadowed twice, 2027-03-10"
 }
}
EOF
# Write the FAKE requests that came in
cat > requests-FAKE.csv <<'EOF'
id,from,ask,skill,changes_production,legal_or_hr,incident_evidence
R-01,mpatel,Is this email with an invoice link phishing?,phishing report handling,n,n,n
R-02,jdoe,Disable the stale svc-print account on portal01,account disable,y,n,n
R-03,tgray,Review a firewall rule change for the lab VLAN,firewall review,y,n,n
R-04,pwalsh,Copy the November 2026 web shell file from the evidence locker for analysis,disk forensics,n,n,y
R-05,dana,Must we notify a research partner about the 2026 exports?,breach notification,n,y,n
R-06,jlee,Search auth logs for logins from 203.0.113.77 in March,linux log search,n,n,n
R-07,mpatel,Why did my VPN login fail three times?,alert triage,n,n,n
R-08,jdoe,Write a detection rule for the PortalSync task name,detection engineering,y,n,n
EOF
# Write scope.py: checks each request against the rules in order; the first rule that matches decides
cat > scope.py <<'EOF'
"""Scope-of-competence decision table (teaching model). Each request is checked against the rules in order;
the first rule that matches decides. Usage: scope.py REQUESTS.csv"""
import csv, json, sys
comp = json.load(open('competence-FAKE.json'))
skills = comp['evidenced_skills']
RULES = [
    ('ESCALATE', lambda r: r['legal_or_hr'] == 'y', 'legal or HR question, not a technical call: pwalsh routes it to rmorales'),
    ('ESCALATE', lambda r: r['incident_evidence'] == 'y', 'touches incident evidence (chain of custody): pwalsh decides who handles it'),
    ('ESCALATE', lambda r: r['skill'] not in skills, 'no evidence yet for "{skill}": hand it to jlee with what you know'),
    ('REVIEW', lambda r: r['changes_production'] == 'y', 'evidenced ({ev}) but changes production: a second person checks first'),
    ('HANDLE', lambda r: True, 'evidenced ({ev}); read-only or reversible'),
]
rows = sorted(csv.DictReader(open(sys.argv[1])), key=lambda r: r['id'])
print('requests for %s, as of %s' % (comp['person'], comp['as_of']))
count = {}
for r in rows:
    decision, why = next((d, w) for d, test, w in RULES if test(r))
    ev = skills.get(r['skill'], '').split(' ')[0]
    print('%-5s %-8s %-25s %s' % (r['id'], decision, r['skill'], why.format(skill=r['skill'], ev=ev)))
    count[decision] = count.get(decision, 0) + 1
print('totals: ' + ', '.join('%s %d' % (k, count[k]) for k in sorted(count)))
EOF
# Print the decision for every request
python3 scope.py requests-FAKE.csv
)
```
```text
requests for avega (FAKE junior analyst, joined 2027-03-01), as of 2027-03-15
R-01  HANDLE   phishing report handling  evidenced (EV-L-05); read-only or reversible
R-02  REVIEW   account disable           evidenced (EV-L-07) but changes production: a second person checks first
R-03  ESCALATE firewall review           no evidence yet for "firewall review": hand it to jlee with what you know
R-04  ESCALATE disk forensics            touches incident evidence (chain of custody): pwalsh decides who handles it
R-05  ESCALATE breach notification       legal or HR question, not a technical call: pwalsh routes it to rmorales
R-06  HANDLE   linux log search          evidenced (EV-L-01); read-only or reversible
R-07  HANDLE   alert triage              evidenced (EV-L-03); read-only or reversible
R-08  ESCALATE detection engineering     no evidence yet for "detection engineering": hand it to jlee with what you know
totals: ESCALATE 4, HANDLE 3, REVIEW 1
```

Three requests are hers to handle: each skill has an evidence ID and the work only reads or answers. R-02 is in scope, since her runbook dry run was reviewed, but it changes production, so Joe Doe (`jdoe`) or Jordan checks it before she applies it. Four go up. R-03 and R-08 name skills with no evidence yet, so she hands them to Jordan with what she found. R-04 is the interesting one: copying a file is easy, but that file is evidence from the November 2026 portal incident, and how it is copied and recorded matters more than the copy itself. R-05 is a legal question for Rosa Morales (`rmorales`), whatever Ana's opinion is.

R-05 also goes up first, the same hour. If a law or the partner's contract sets a deadline, it may have started when the exports were found on November 4, 2026, and it may have passed already. Jordan put the November exports and their candidate dates to Rosa in February ([Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5)), so the answer may exist. Ana doesn't judge that, and she doesn't assume it. She sends Pat the question, who asked it and when it reached her. Pat calls Rosa, and the answer goes back to Dana and into the record of incident NS-2026-014.

How the script decides: each rule in `RULES` is a tuple of a decision, a test and a reason. The test is a `lambda`, a one-line function that takes a request row `r` and returns True or False. `csv.DictReader` gives each CSV row as a dictionary keyed by the header row, and `next(...)` walks the rules in order and stops at the first test that returns True. The last rule always returns True, so every request gets a decision. `skills.get(...)` looks up the evidence ID, and the reason text fills in `{skill}` and `{ev}`.

Four escalations out of eight is normal in a second week. The table changes as her evidence grows. Its limits: it is only as honest as the evidence file, and it ignores urgency, which a real queue sets with priority: it prints R-05 in the middle of the list, in the same words as any other escalation. It also fails open on bad input: the flag tests match exactly `y`, so a request marked `yes` or `Y` in the legal_or_hr column is treated as not legal and can come out HANDLE. A real intake form would accept only y or n and reject anything else.

The picture lays out scope.py's five rules in the order they are checked, with the requests from Ana's queue that each one decided.

![scope.py's five rules for avega's FAKE request queue as of March 15, 2027, checked in order; the first rule that matches decides. Rule 1: a legal or HR question is escalated, pwalsh routes it to rmorales: R-05, breach notification. Rule 2: anything that touches incident evidence is escalated, pwalsh decides who handles it: R-04, disk forensics. Rule 3: a skill with no evidence yet is escalated to jlee with what she knows: R-03, firewall review, and R-08, detection engineering. Rule 4: an evidenced skill that changes production gets a review, a second person checks first: R-02, account disable, evidence EV-L-07. Rule 5: everything else is handled: R-01 phishing report handling, R-06 linux log search and R-07 alert triage, each evidenced and read-only or reversible. Totals: ESCALATE 4, HANDLE 3, REVIEW 1](assets/28-02-decisions.svg)

### Check your understanding

1. Ana is surprised that R-04 is escalated when it only asks her to copy a file. Explain to her why the table escalates it.
2. R-02 and R-06 both name skills Ana has evidence for, yet one is REVIEW and the other HANDLE. Explain to her why.
3. Ana will earn firewall review evidence next month (EV-L-09, FAKE). Explain to her what R-03 becomes and why it still isn't HANDLE.

## Maintaining currency

### The problem

Every week brings vendor advisories, news articles, blog posts and social media threads. Ana cannot read them all, and acting on the wrong one wastes a change window. Jordan has a different problem: they hold a CISSP (FAKE) that lapses unless they earn and record enough continuing education credits.

### Primary and secondary sources

A **primary source** is the original publisher of a fact: the vendor's advisory for its own product, NIST for the NICE Framework, ISC2 for its own certification rules, CISA for its KEV catalog. A **secondary source** reports, summarizes or comments on a primary source: news articles, blogs, social media posts, training sites. Secondary sources are fast and good for discovery. They also drop details such as affected versions, miss later corrections, and sometimes get it wrong.

The course's advice: discover anywhere, act on the primary source, and write down the date you read it. This lesson followed that rule. News sites quote figures from ISC2's 2025 Cybersecurity Workforce Study, but the ISC2 pages fetched for this lesson did not show them, so the lesson does not repeat them. And primary sources can disagree with each other, as the NICE dates above show: record both and say which you trust.

### Security advisories

A **security advisory** is a notice from a vendor or authority that describes a vulnerability or threat, the affected products and versions, and what to do. Vendors publish advisories for their own products. CISA publishes several types, from alerts with succinct information on recent or high-impact threats and their mitigations, workarounds or detections, to cybersecurity advisories with detailed threat actor tactics, techniques and procedures, indicators of compromise and recommended actions.

Three earlier ideas help you read them. A vulnerability in CISA's KEV catalog ([CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3)) has evidence of active exploitation, a strong reason to move it up. A CVSS base score (also [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3)) rates how severe a flaw is in general, from 0.0 to 10.0, before anyone looks at your own systems. And an advisory only becomes threat intelligence ([Intelligence that drives decisions](../19_Threat_intelligence_and_hunting/19-01_threat-intelligence.md) (Lesson 19.1)) when someone checks it against their own environment to support a decision. That check is the filter: does it name a product we run, at a version that is affected?

Write your sort rule down so anyone gets the same order from the same feed. The rule used here is the course's: KEV-listed first, then higher CVSS base score, then older publication date, then ID. Your organization's vulnerability process may differ.

Compare versions as numbers, not text. Real version strings are messier: Ubuntu package versions carry epochs and revisions such as 1:2.43.0-1ubuntu7, which the `ver()` function below cannot parse. `ver()` also fails in two smaller ways: a suffix such as 11.3.0-rc1 stops the script with a ValueError, because "0-rc1" is not a number, and it treats 4.2 as older than 4.2.0, because Python finds the shorter tuple (4, 2) less than (4, 2, 0), so an installed 4.2 against a fix in 4.2.0 is reported affected. On Ubuntu, `dpkg --compare-versions A lt B` applies Debian's real rules.

### Worked example: filter the advisory feed

`stack-FAKE.json` is Northstar's software inventory and `feed-FAKE.json` a local feed of eight FAKE advisories, read from disk. `advisories.py` filters and sorts them.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/limits if it is not there yet and work in it
mkdir -p ~/m28lab/limits && cd ~/m28lab/limits
# Write the FAKE stack: the products and versions Northstar runs
cat > stack-FAKE.json <<'EOF'
{
 "note": "Northstar software inventory (FAKE products and versions)",
 "as_of": "2027-03-15",
 "products": {"limsdb": "11.3.0", "mailguard": "7.0.2", "portalkit": "4.2.1", "sshgate": "2.9.4"}
}
EOF
# Write a FAKE local advisory feed
cat > feed-FAKE.json <<'EOF'
{
 "note": "Local advisory feed (FAKE): made-up products, IDs, scores and KEV flags. No network.",
 "advisories": [
  {"id": "ADV-FAKE-001", "product": "portalkit", "fixed_in": "4.2.3", "cvss": "9.8", "kev": true,
   "published": "2027-03-09", "source_type": "primary", "source": "portalkit vendor advisory (FAKE)"},
  {"id": "ADV-FAKE-002", "product": "limsdb", "fixed_in": "11.2.5", "cvss": "8.1", "kev": false,
   "published": "2027-03-02", "source_type": "primary", "source": "limsdb vendor advisory (FAKE)"},
  {"id": "ADV-FAKE-003", "product": "sshgate", "fixed_in": "2.10.0", "cvss": "7.5", "kev": false,
   "published": "2027-03-11", "source_type": "primary", "source": "sshgate project advisory (FAKE)"},
  {"id": "ADV-FAKE-004", "product": "printhub", "fixed_in": "3.1.0", "cvss": "9.1", "kev": true,
   "published": "2027-03-05", "source_type": "primary", "source": "printhub vendor advisory (FAKE)"},
  {"id": "ADV-FAKE-005", "product": "mailguard", "fixed_in": "7.0.3", "cvss": "6.1", "kev": false,
   "published": "2027-03-01", "source_type": "secondary", "source": "news site summary (FAKE)"},
  {"id": "ADV-FAKE-006", "product": "portalkit", "fixed_in": "4.2.2", "cvss": "5.3", "kev": false,
   "published": "2027-03-14", "source_type": "primary", "source": "portalkit vendor advisory (FAKE)"},
  {"id": "ADV-FAKE-007", "product": "limsdb", "fixed_in": "11.3.1", "cvss": "7.5", "kev": true,
   "published": "2027-03-12", "source_type": "primary", "source": "limsdb vendor advisory (FAKE)"},
  {"id": "ADV-FAKE-008", "product": "sshgate", "fixed_in": "2.9.1", "cvss": "8.8", "kev": false,
   "published": "2027-03-07", "source_type": "primary", "source": "sshgate project advisory (FAKE)"}
 ]
}
EOF
# Write advisories.py: keeps the advisories for the stack and sorts them (KEV first, then CVSS, date, ID); no network
cat > advisories.py <<'EOF'
"""Filter local advisory feeds to the stack and sort them (teaching model; reads files only, no network).
Sort rule: KEV-listed first, then higher CVSS base score, then older publication date, then ID.
Usage: advisories.py STACK.json FEED.json [FEED.json ...]"""
import json, sys
from decimal import Decimal

def ver(s):
    return tuple(int(x) for x in s.split('.'))

stack = json.load(open(sys.argv[1]))
items = []
for f in sys.argv[2:]:
    items += json.load(open(f))['advisories']
hit, fixed, other = [], [], []
for a in sorted(items, key=lambda a: a['id']):
    have = stack['products'].get(a['product'])
    if have is None:
        other.append(a)
    elif ver(have) >= ver(a['fixed_in']):
        fixed.append((a, have))
    else:
        hit.append((a, have))
hit.sort(key=lambda t: (not t[0]['kev'], -Decimal(t[0]['cvss']), t[0]['published'], t[0]['id']))
print('affected, in order (as of %s):' % stack['as_of'])
for n, (a, have) in enumerate(hit, 1):
    print('%d. %s %-9s %-6s fix %-6s KEV %-3s CVSS %-4s %s %s' % (n, a['id'], a['product'], have, a['fixed_in'],
          'yes' if a['kev'] else 'no', a['cvss'], a['published'], a['source_type']))
    if a['source_type'] == 'secondary':
        print('   SECONDARY: confirm at the vendor or authority advisory before acting')
print('not affected (installed version is already fixed):')
for a, have in fixed:
    print('   %s %s %s >= fix %s' % (a['id'], a['product'], have, a['fixed_in']))
print('not in our stack: ' + ', '.join('%s (%s)' % (a['id'], a['product']) for a in other))
print('%d advisories read: %d affected, %d not affected, %d not in stack' % (len(items), len(hit), len(fixed), len(other)))
EOF
# Filter and sort the feed for the stack
python3 advisories.py stack-FAKE.json feed-FAKE.json
# Compare two version numbers as text and as numbers, to show why text comparison gets versions wrong
python3 -c "print('as text: 2.9.4 < 2.10.0 is', '2.9.4' < '2.10.0', '| as numbers:', (2, 9, 4) < (2, 10, 0))"
)
```
```text
affected, in order (as of 2027-03-15):
1. ADV-FAKE-001 portalkit 4.2.1  fix 4.2.3  KEV yes CVSS 9.8  2027-03-09 primary
2. ADV-FAKE-007 limsdb    11.3.0 fix 11.3.1 KEV yes CVSS 7.5  2027-03-12 primary
3. ADV-FAKE-003 sshgate   2.9.4  fix 2.10.0 KEV no  CVSS 7.5  2027-03-11 primary
4. ADV-FAKE-005 mailguard 7.0.2  fix 7.0.3  KEV no  CVSS 6.1  2027-03-01 secondary
   SECONDARY: confirm at the vendor or authority advisory before acting
5. ADV-FAKE-006 portalkit 4.2.1  fix 4.2.2  KEV no  CVSS 5.3  2027-03-14 primary
not affected (installed version is already fixed):
   ADV-FAKE-002 limsdb 11.3.0 >= fix 11.2.5
   ADV-FAKE-008 sshgate 2.9.4 >= fix 2.9.1
not in our stack: ADV-FAKE-004 (printhub)
8 advisories read: 5 affected, 2 not affected, 1 not in stack
as text: 2.9.4 < 2.10.0 is False | as numbers: True
```

How the script works: `ver()` splits a version on dots and turns each piece into an integer, giving a tuple, and Python compares tuples item by item, so (2, 9, 4) is less than (2, 10, 0). Each advisory lands in one of three lists: affected, already fixed, or not in the stack. `hit.sort(key=...)` sorts by a tuple of four values. `not kev` is False for KEV-listed items, and False sorts before True, so KEV comes first. `Decimal` reads the CVSS text as an exact number and the minus sign puts higher scores first. Then the date as text, which sorts correctly because it is written year-month-day, and the ID.

Five of eight apply. ADV-FAKE-007 ranks above ADV-FAKE-003 although both score 7.5, because it is KEV-listed. ADV-FAKE-003 would vanish under a text comparison: the last line shows that as text "2.9.4" is not less than "2.10.0", so a script comparing strings would call sshgate 2.9.4 fixed. ADV-FAKE-005 came from a news summary and is flagged for confirmation. ADV-FAKE-004 is KEV-listed and scores 9.1, yet it is last, because Northstar does not run printhub. That is only true if the inventory is complete.

### Continuing education and the learning log

**Continuing professional education (CPE)** is learning activity that a certification body counts toward keeping a certification active, measured in credits. (In Module 18, CPE meant Common Platform Enumeration; here it means continuing education.) [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2) noted that a certification proves knowledge at one point in time; CPE requirements are how certification bodies push holders to keep it current.

ISC2's Certification Maintenance Handbook sets these rules. Certifications run on a three-year cycle. Group A credits relate directly to the certification's domains; Group B credits are for general professional development. You typically earn one credit per hour, reported in 0.25 steps, with at most 40 credits for a single activity. A CISSP needs 120 credits per cycle, at least 90 of them Group A. Certified in Cybersecurity (CC) needs 45, and CC holders cannot count Group B.

ISC2 suggests an annual minimum (for CISSP, 40 credits a year, 30 of them Group A; for CC, 15 a year) but has no annual requirement except for associates, people who passed an ISC2 exam but do not yet have the required work experience. It recommends keeping proof until at least 12 months after the cycle ends, and it audits submissions at random. ISC2 also charges an annual maintenance fee; check the amount on ISC2's own site.

Other bodies, CompTIA included, run their own programs with different rules. This lesson does not give CompTIA's numbers; read them on CompTIA's own page.

A **learning log** is a dated record of what you studied or practiced, for how long, in which area, and what evidence it left. It serves three uses at once: CPE submissions, seeing where your time actually goes, and the evidence trail that widens your scope of competence.

### Worked example: check Jordan's learning log

Jordan's CISSP cycle (FAKE) runs July 1, 2026 to June 30, 2029. The log and the cycle dates are FAKE; the numbers in `cert-rules.json` are ISC2's, and `cpe.py` totals the log. Rounding hours down to 0.25 steps and the straight-line pace are the course's planning choices, not ISC2 rules.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/limits if it is not there yet and work in it
mkdir -p ~/m28lab/limits && cd ~/m28lab/limits
# Write the FAKE certification credit rules
cat > cert-rules.json <<'EOF'
{
 "source": "ISC2 Certification Maintenance Handbook (footer 01/26) and ISC2 CPE Handbook (updated June 2023), fetched 2026-11-07",
 "credit_per_hour": "1", "increment": "0.25", "max_per_activity": "40",
 "certs": {
  "CISSP": {"total": 120, "group_a_min": 90, "group_b_counts": true},
  "CC": {"total": 45, "group_a_min": 45, "group_b_counts": false}
 }
}
EOF
# Write jlee's FAKE learning log
cat > learning-log-jlee-FAKE.csv <<'EOF'
date,hours,group,topic,activity,evidence
2026-07-15,2.00,A,detection,Webinar on detection tuning (FAKE),cert-2026-07-15.pdf
2026-10-02,1.50,B,communication,Presentation skills workshop (FAKE),cert-2026-10-02.pdf
2026-11-18,6.00,A,incident response,Incident response tabletop exercise (FAKE),attendance-2026-11-18.pdf
2026-12-10,3.00,A,governance,Read NIST SP 800-30 for the risk review (FAKE entry),notes-2026-12-10.md
2027-01-20,2.50,A,detection,Detection rule practice lab (FAKE),lab-notes-2027-01-20.md
2027-02-08,1.00,B,communication,Mentoring session (FAKE),
2027-02-22,4.00,A,cloud,Conference talk recordings on cloud logging (FAKE),
2027-03-09,2.00,A,incident response,Advisory deep-dive with the team (FAKE),notes-2027-03-09.md
EOF
# Write cpe.py: totals a learning log and checks the CPE pace against the credit rules
cat > cpe.py <<'EOF'
"""Learning-log totals and a CPE pace check (teaching model on a FAKE log).
Credit rules from ISC2's handbooks: typically one credit per hour, reported in 0.25 steps, at most 40 for one
activity; CC holders cannot count Group B. The straight-line pace is the course's planning model, not an ISC2 rule.
Usage: cpe.py LOG.csv CERT CYCLE_START CYCLE_END [AS_OF]"""
import csv, datetime, json, sys
from decimal import Decimal, ROUND_DOWN, ROUND_HALF_UP
q1 = lambda d: d.quantize(Decimal('0.1'), ROUND_HALF_UP)
rules = json.load(open('cert-rules.json'))
log, cert = sys.argv[1], sys.argv[2]
start, end = (datetime.date.fromisoformat(x) for x in sys.argv[3:5])
as_of = datetime.date.fromisoformat(sys.argv[5] if len(sys.argv) > 5 else '2027-03-15')
r = rules['certs'][cert]
step, cap = Decimal(rules['increment']), Decimal(rules['max_per_activity'])
rows = sorted(csv.DictReader(open(log)), key=lambda x: (x['date'], x['activity']))
topics, notes = {}, []
got = {'A': Decimal('0.00'), 'B': Decimal('0.00')}
for x in rows:
    h = Decimal(x['hours'])
    topics[x['topic']] = topics.get(x['topic'], Decimal(0)) + h
    c = min((h / step).to_integral_value(ROUND_DOWN) * step, cap)
    if c != h:
        notes.append('%s %s: %s hours counted as %s (0.25 steps, at most %s per activity)' % (x['date'], x['activity'], h, c, cap))
    if x['group'] == 'B' and not r['group_b_counts']:
        notes.append('%s %s: Group B does not count for %s' % (x['date'], x['activity'], cert))
        c = Decimal(0)
    if not x['evidence']:
        notes.append('%s %s: no proof on file' % (x['date'], x['activity']))
    got[x['group']] += c
print('learning log %s: %d entries, %s hours' % (log, len(rows), sum(topics.values())))
for t in sorted(topics):
    print('  %-18s %6s hours' % (t, topics[t]))
total = got['A'] + got['B']
print('credits counted for %s: Group A %s, Group B %s, total %s' % (cert, got['A'], got['B'], total))
days, gone = (end - start).days + 1, (as_of - start).days
frac = Decimal(gone) / Decimal(days)
print('cycle %s to %s, as of %s: %d of %d days gone (%s%%)' % (start, end, as_of, gone, days, q1(frac * 100)))
print('required by cycle end: total %d, Group A at least %d' % (r['total'], r['group_a_min']))
for name, have, need in (('total', total, r['total']), ('Group A', got['A'], r['group_a_min'])):
    pace = q1(need * frac)
    gap = q1(have - pace)
    print('  %-7s %6s now, straight-line pace %5s: %s' % (name, have, pace, ('AHEAD by %s' % gap) if gap >= 0 else ('BEHIND by %s' % -gap)))
left = max(Decimal(r['total']) - total, Decimal('0.00'))
left_a = max(Decimal(r['group_a_min']) - got['A'], Decimal('0.00'))
years = Decimal(days - gone) / Decimal('365.25')
print('still needed: %s credits (%s of them Group A) in %d days, about %s a year' % (left, left_a, days - gone, q1(left / years)))
print('notes:')
for n in notes:
    print('  ' + n)
EOF
# Check jlee's log against the CISSP rules for the cycle 2026-07-01 to 2029-06-30
python3 cpe.py learning-log-jlee-FAKE.csv CISSP 2026-07-01 2029-06-30
)
```
```text
learning log learning-log-jlee-FAKE.csv: 8 entries, 22.00 hours
  cloud                4.00 hours
  communication        2.50 hours
  detection            4.50 hours
  governance           3.00 hours
  incident response    8.00 hours
credits counted for CISSP: Group A 19.50, Group B 2.50, total 22.00
cycle 2026-07-01 to 2029-06-30, as of 2027-03-15: 257 of 1096 days gone (23.4%)
required by cycle end: total 120, Group A at least 90
  total    22.00 now, straight-line pace  28.1: BEHIND by 6.1
  Group A  19.50 now, straight-line pace  21.1: BEHIND by 1.6
still needed: 98.00 credits (70.50 of them Group A) in 839 days, about 42.7 a year
notes:
  2027-02-08 Mentoring session (FAKE): no proof on file
  2027-02-22 Conference talk recordings on cloud logging (FAKE): no proof on file
```

Here is how to read it. A straight-line pace spreads the requirement evenly over the cycle. The cycle has 1,096 days, counting both the first and last day, and 257 are gone, which is 23.4 percent; 23.4 percent of 120 is about 28.1 credits, so a steady earner would have 28.1 by now. The script uses `Decimal`, which does exact decimal arithmetic, so quarter steps never pick up the small errors floats can. `(h / step).to_integral_value(ROUND_DOWN) * step` counts whole quarter hours: 0.60 hours is 2.4 quarters, rounded down to 2, which is 0.50 credits. `min(..., cap)` applies the 40-credit ceiling, and `q1` rounds to one decimal place, halves up. One more limit: `cpe.py` counts every row in the file and does not check that an entry falls inside the cycle dates, so keep one log per cycle.

Jordan has 22.00 credits, 6.1 behind a straight-line pace and 1.6 behind on Group A. That breaks no ISC2 rule; it tells them they need about 42.7 credits a year from now on, slightly more than the 40 a year in ISC2's suggested minimum table. Two entries have no proof on file. Fixing that now takes minutes; finding the certificate during an audit may not be possible. The topic totals show 8 hours on incident response and 4 on cloud, which may or may not match what their job needs: the log shows where time went, and they decide whether that was right.

### Check your understanding

4. Ana trusts the script's ranking completely, including where it put the KEV-listed advisory with the 9.1 score. Explain the situation in which that ranking would put her in danger.
5. Explain to Ana what she should do before acting on ADV-FAKE-005, ranked fourth, and why.
6. The log says Jordan is BEHIND by 6.1. Are they breaking an ISC2 rule, and what should they do with the number?

## Role depth and specialization

### The problem

Ana wants to learn everything at once. Her queue says otherwise: she escalated half of it. She needs a direction, one role to grow deep in, without losing the basics every nearby role needs.

### Specialization and T-shaped skills

**Specialization** is choosing one work role or area in which to build deep, evidenced skill beyond what the rest of your job needs. A useful picture is **T-shaped skills**: broad working knowledge across many areas (the bar of the T) plus deep skill in one (the stem). The bar lets you work with other teams and recognize when a problem belongs to someone else, which is scope of competence again. The stem is the work you are trusted to do alone.

The NICE Framework from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2) helps, because it describes work roles by tasks and nearby roles overlap. This lesson uses two roles confirmed on NICE Framework Online (NICCS): Defensive Cybersecurity (PD-WRL-001) and Incident Response (PD-WRL-003). The framework moves, as v2.2.0 showed, so check the current role list at the source instead of trusting a copy, including the one in this lesson.

The course's advice: build the shared skills first, because both roles use them and they carry over if you switch; then go deep in one role at a time, preferably one your team actually needs. That is a learning plan, not a statement about what any employer hires for.

### Worked example: Ana's base and depth

`roles-FAKE.json` gives each role a short skill list. The labels are the course's own summaries, not NICE TKS text. `skills-avega-FAKE.json` holds Ana's self-rated levels from 0 to 3. `roles.py` splits shared from role-specific skills and builds a plan for the role she picked.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/limits if it is not there yet and work in it
mkdir -p ~/m28lab/limits && cd ~/m28lab/limits
# Write two FAKE work roles and the skills each needs
cat > roles-FAKE.json <<'EOF'
{
 "note": "Role IDs and names from NICE Framework Online (NICCS), checked 2026-11-07. The skill labels are the course's own short summaries (FAKE), not NICE task, knowledge or skill statements.",
 "roles": {
  "PD-WRL-001": {"name": "Defensive Cybersecurity",
   "skills": ["alert triage", "detection tuning", "linux log search", "network traffic reading", "windows event logs", "written escalations"]},
  "PD-WRL-003": {"name": "Incident Response",
   "skills": ["alert triage", "containment decisions", "evidence handling", "incident reports", "linux log search", "timeline building", "windows event logs", "written escalations"]}
 }
}
EOF
# Write avega's FAKE current skill levels
cat > skills-avega-FAKE.json <<'EOF'
{
 "person": "avega (FAKE)", "as_of": "2027-03-15",
 "levels_meaning": "0 none, 1 studied, 2 done with help, 3 done alone with evidence",
 "levels": {"alert triage": 2, "containment decisions": 0, "detection tuning": 0, "evidence handling": 0,
            "incident reports": 1, "linux log search": 3, "network traffic reading": 1,
            "timeline building": 1, "windows event logs": 1, "written escalations": 2}
}
EOF
# Write roles.py: splits shared from role-specific skills and prints a base-then-depth plan
cat > roles.py <<'EOF'
"""Shared versus role-specific skills for two work roles, and a base-then-depth plan (teaching model).
Usage: roles.py SKILLS.json DEPTH_ROLE_ID"""
import json, sys
from decimal import Decimal, ROUND_HALF_UP
roles = json.load(open('roles-FAKE.json'))['roles']
me = json.load(open(sys.argv[1]))
lv = me['levels']
depth = sys.argv[2]
(a, ra), (b, rb) = sorted(roles.items())
shared = sorted(set(ra['skills']) & set(rb['skills']))
only = {a: sorted(set(ra['skills']) - set(rb['skills'])), b: sorted(set(rb['skills']) - set(ra['skills']))}
print('%s, as of %s (levels: %s)' % (me['person'], me['as_of'], me['levels_meaning']))
print('shared by %s and %s:' % (a, b))
for s in shared:
    print('  %-24s level %d' % (s, lv.get(s, 0)))
for rid in (a, b):
    print('only %s %s:' % (rid, roles[rid]['name']))
    for s in only[rid]:
        print('  %-24s level %d' % (s, lv.get(s, 0)))
print('skills at level 2 or more:')
for rid in (a, b):
    sk = roles[rid]['skills']
    n = sum(1 for s in sk if lv.get(s, 0) >= 2)
    pct = (Decimal(100) * n / len(sk)).quantize(Decimal('0.1'), ROUND_HALF_UP)
    print('  %s %-24s %d of %d  %s%%' % (rid, roles[rid]['name'], n, len(sk), pct))
print('plan: depth in %s %s, base first' % (depth, roles[depth]['name']))
plan = [(s, 'base', 2) for s in sorted(shared, key=lambda s: (lv.get(s, 0), s)) if lv.get(s, 0) < 2]
plan += [(s, 'depth', 3) for s in sorted(only[depth], key=lambda s: (lv.get(s, 0), s))]
for n, (s, kind, target) in enumerate(plan, 1):
    print('  %d. %-24s %-5s level %d -> %d' % (n, s, kind, lv.get(s, 0), target))
EOF
# Print avega's plan with PD-WRL-001 as the depth role
python3 roles.py skills-avega-FAKE.json PD-WRL-001
)
```
```text
avega (FAKE), as of 2027-03-15 (levels: 0 none, 1 studied, 2 done with help, 3 done alone with evidence)
shared by PD-WRL-001 and PD-WRL-003:
  alert triage             level 2
  linux log search         level 3
  windows event logs       level 1
  written escalations      level 2
only PD-WRL-001 Defensive Cybersecurity:
  detection tuning         level 0
  network traffic reading  level 1
only PD-WRL-003 Incident Response:
  containment decisions    level 0
  evidence handling        level 0
  incident reports         level 1
  timeline building        level 1
skills at level 2 or more:
  PD-WRL-001 Defensive Cybersecurity  3 of 6  50.0%
  PD-WRL-003 Incident Response        3 of 8  37.5%
plan: depth in PD-WRL-001 Defensive Cybersecurity, base first
  1. windows event logs       base  level 1 -> 2
  2. detection tuning         depth level 0 -> 3
  3. network traffic reading  depth level 1 -> 3
```

In `roles.py`, `set(ra['skills']) & set(rb['skills'])` keeps the skills in both lists, and `-` keeps the skills in one list but not the other. The percentage is the number of a role's skills at level 2 or more, times 100, divided by the role's skill count: 3 of 6 is 50.0 percent.

The two roles share four of the course's skills; two are specific to Defensive Cybersecurity and four to Incident Response. Ana reaches level 2 or more on 3 of 6 for the first role and 3 of 8 for the second. Her plan starts with Windows event logs, a shared skill still at level 1, then goes deep on detection tuning and network traffic reading.

Two limits. The percentages measure overlap with a short list the course wrote, not readiness for a job. And the levels are self-rated until someone else checks them against evidence, which [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4) covers with rubrics and independent review.

### Check your understanding

7. Ana asks why her Defensive Cybersecurity plan puts Windows event logs ahead of detection tuning. Explain it to her.
8. Ana wants to tell a recruiter she's "50% qualified" for PD-WRL-001 because she's at 50.0%. Explain why she shouldn't.

## Common mistakes

**Saying yes to prove yourself.** Taking a task outside your scope to look capable risks the very incident you were hired to prevent. Escalate with your evidence; that is the competent answer.

**Acting on a headline.** A news summary or social post can be wrong, late or missing the affected versions. Confirm at the vendor or authority advisory, and date what you read.

**Comparing versions as text.** As strings, "2.9.4" sorts after "2.10.0". Split versions into numbers before you compare, or a script will call a vulnerable system fixed.

**Counting hours instead of credits.** Caps, 0.25 steps and Group rules change the total; CC holders cannot count Group B at all. Check the certification body's own handbook, and keep proof for each entry.

**Specializing before the base.** Depth in one role does not help when the shared skills underneath are weak. Close the shared gaps first.

## Try it

This exercise takes about 25 minutes. Every part runs in `~/m28lab/limits`, the folder the worked examples created, and uses their files: `competence-FAKE.json`, `scope.py`, `stack-FAKE.json`, `feed-FAKE.json`, `advisories.py`, `cert-rules.json` and `cpe.py`. If a part stops with `FileNotFoundError` or `No such file or directory`, a file is missing: rerun the three worked example blocks in order, then the part again. Every block rewrites its own input file with `cat >`, so running a part twice gives the same result. The scripts take all dates from their input files, so your time zone does not change the output.

**Part 1: Run two new requests through the decision table**

Purpose: see how the environment and the kind of question change the decision for the same skill.

Do: two new requests arrive. Jordan asks Ana to disable an unused account on the training VM, and Dana (`dana`) asks her to send the list of exported rows to outside counsel. Run the block below. It writes `requests-new-FAKE.csv` and runs `scope.py` on it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the limits lab folder ~/m28lab/limits
cd ~/m28lab/limits
# Write the two new requests
cat > requests-new-FAKE.csv <<'EOF'
id,from,ask,skill,changes_production,legal_or_hr,incident_evidence
R-09,jlee,Disable the unused svc-test2 account on the training VM,account disable,n,n,n
R-10,dana,Send the list of exported rows to outside counsel,data handling,n,y,n
EOF
# Print the decision for each new request
python3 scope.py requests-new-FAKE.csv
)
```
```text
requests for avega (FAKE junior analyst, joined 2027-03-01), as of 2027-03-15
R-09  HANDLE   account disable           evidenced (EV-L-07); read-only or reversible
R-10  ESCALATE data handling             legal or HR question, not a technical call: pwalsh routes it to rmorales
totals: ESCALATE 1, HANDLE 1
```

Expected: R-09 is HANDLE with evidence EV-L-07, R-10 is ESCALATE with the legal or HR reason, and the totals line reads `ESCALATE 1, HANDLE 1`. Then answer: why is R-09 HANDLE when R-02 was REVIEW?

If it differs: if R-09 shows ESCALATE with "no evidence yet", `competence-FAKE.json` has changed; rerun the first worked example block.

**Part 2: Add a social media claim to the advisory feed**

Purpose: practice ranking a new item by the written rule while keeping its source in view.

Do: a social media post on March 15 claims a new limsdb flaw. The block puts it in its own feed file and filters all feeds again. Where does it rank, and what does Ana do before anything else?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the limits lab folder ~/m28lab/limits
cd ~/m28lab/limits
# Write the social media claim as its own feed file
cat > feed-social-FAKE.json <<'EOF'
{
 "note": "One more item (FAKE), seen in a social media post on 2027-03-15. No vendor advisory found yet.",
 "advisories": [
  {"id": "ADV-FAKE-009", "product": "limsdb", "fixed_in": "11.3.2", "cvss": "9.0", "kev": false,
   "published": "2027-03-15", "source_type": "secondary", "source": "social media post (FAKE)"}
 ]
}
EOF
# Filter and sort all the feeds again
python3 advisories.py stack-FAKE.json feed-FAKE.json feed-social-FAKE.json
)
```
```text
affected, in order (as of 2027-03-15):
1. ADV-FAKE-001 portalkit 4.2.1  fix 4.2.3  KEV yes CVSS 9.8  2027-03-09 primary
2. ADV-FAKE-007 limsdb    11.3.0 fix 11.3.1 KEV yes CVSS 7.5  2027-03-12 primary
3. ADV-FAKE-009 limsdb    11.3.0 fix 11.3.2 KEV no  CVSS 9.0  2027-03-15 secondary
   SECONDARY: confirm at the vendor or authority advisory before acting
4. ADV-FAKE-003 sshgate   2.9.4  fix 2.10.0 KEV no  CVSS 7.5  2027-03-11 primary
5. ADV-FAKE-005 mailguard 7.0.2  fix 7.0.3  KEV no  CVSS 6.1  2027-03-01 secondary
   SECONDARY: confirm at the vendor or authority advisory before acting
6. ADV-FAKE-006 portalkit 4.2.1  fix 4.2.2  KEV no  CVSS 5.3  2027-03-14 primary
not affected (installed version is already fixed):
   ADV-FAKE-002 limsdb 11.3.0 >= fix 11.2.5
   ADV-FAKE-008 sshgate 2.9.4 >= fix 2.9.1
not in our stack: ADV-FAKE-004 (printhub)
9 advisories read: 6 affected, 2 not affected, 1 not in stack
```

Expected: ADV-FAKE-009 is third, with a `SECONDARY` line under it, and the last line reads `9 advisories read: 6 affected, 2 not affected, 1 not in stack`.

If it differs: if the count says 8 advisories, the third file name is missing from the command. If ADV-FAKE-009 appears under "not affected", `stack-FAKE.json` no longer says limsdb 11.3.0; rerun the second worked example block.

**Part 3: Check a CC learning log**

Purpose: see how the 0.25 steps, the 40-credit cap and the Group B rule turn hours into credits.

Do: Ana has held CC (FAKE) since October 1, 2025. The block writes her learning log, a new input, and checks it against the CC rules. Her raw hours total 49.60, above 45. Is she done?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the limits lab folder ~/m28lab/limits
cd ~/m28lab/limits
# Write avega's FAKE learning log, a new input
cat > learning-log-avega-FAKE.csv <<'EOF'
date,hours,group,topic,activity,evidence
2025-11-12,42.00,A,fundamentals,Week-long security fundamentals bootcamp (FAKE),cert-2025-11-12.pdf
2026-02-03,0.60,A,detection,Short video on log sources (FAKE),
2026-05-20,3.00,B,communication,Business writing course (FAKE),cert-2026-05-20.pdf
2026-09-14,2.00,A,incident response,Incident handling webinar (FAKE),cert-2026-09-14.pdf
2027-03-08,2.00,A,detection,Alert triage practice with jlee (FAKE),EV-L-03 (FAKE)
EOF
# Check avega's log against the CC rules for the cycle 2025-10-01 to 2028-09-30
python3 cpe.py learning-log-avega-FAKE.csv CC 2025-10-01 2028-09-30
)
```
```text
learning log learning-log-avega-FAKE.csv: 5 entries, 49.60 hours
  communication        3.00 hours
  detection            2.60 hours
  fundamentals        42.00 hours
  incident response    2.00 hours
credits counted for CC: Group A 44.50, Group B 0.00, total 44.50
cycle 2025-10-01 to 2028-09-30, as of 2027-03-15: 530 of 1096 days gone (48.4%)
required by cycle end: total 45, Group A at least 45
  total    44.50 now, straight-line pace  21.8: AHEAD by 22.7
  Group A  44.50 now, straight-line pace  21.8: AHEAD by 22.7
still needed: 0.50 credits (0.50 of them Group A) in 566 days, about 0.3 a year
notes:
  2025-11-12 Week-long security fundamentals bootcamp (FAKE): 42.00 hours counted as 40 (0.25 steps, at most 40 per activity)
  2026-02-03 Short video on log sources (FAKE): 0.60 hours counted as 0.50 (0.25 steps, at most 40 per activity)
  2026-02-03 Short video on log sources (FAKE): no proof on file
  2026-05-20 Business writing course (FAKE): Group B does not count for CC
```

Expected: the credits line reads `Group A 44.50, Group B 0.00, total 44.50`, the still-needed line reads `0.50 credits`, and four notes follow: the cap, the rounding, the missing proof and the Group B rule.

If it differs: if Group B shows 3.00, the command named CISSP instead of CC. If you see `KeyError: 'CC'`, `cert-rules.json` is missing its CC entry; rerun the third worked example block.

**Part 4: Write the escalation for R-08**

Purpose: practice the decision behind an ESCALATE, written so the next person can act on it.

Do: no command. In `~/m28lab/limits/notes.md` or on paper, write four short lines from Ana to Jordan about R-08 (a detection rule for the PortalSync task name): what was asked and by whom, what she knows so far, why she is escalating it, and what evidence would let her handle the next one with review.

Expected: each line can be checked against the worked example: the requester, the reason from the table, and a concrete piece of evidence such as a reviewed practice rule.

If it differs: if your note only says "not my area", add what she knows and what would change the answer next time.

**Part 5: Write a learning plan line**

Purpose: turn the first item of Ana's plan into a line her learning log can later prove.

Do: no command. Write one line for "windows event logs, base, level 1 -> 2" from the third worked example: the activity, who checks it, and the evidence it will leave.

Expected: a line someone else could check later, with a dated piece of evidence and a reviewer, in the style of EV-L-03.

If it differs: if your line names a topic ("learn Windows logs") rather than a task with evidence, rewrite it as something done, checked and recorded.

## Summary

- Your scope of competence is the tasks you can do correctly, in a given environment, with evidence; decide it per request.
- Handle in-scope, reversible work; get a review for production changes; escalate missing evidence, incident evidence and legal or HR questions, with what you know.
- Discover anywhere, act on the primary source, and date what you read; primary sources can disagree, so record both.
- Filter advisories to the products and versions you run, sort by a written rule, and compare versions as numbers.
- ISC2 counts CPE in credits on a three-year cycle: CISSP 120 (at least 90 Group A), CC 45 with no Group B.
- A learning log feeds CPE submissions, shows where your time goes, and widens your scope with evidence.
- T-shaped skills: build the shared base first, then go deep in one NICE work role at a time.

### Key terms

- **Scope of competence:** the set of tasks a person can do correctly, in a given environment, with evidence of having done them before.
- **Primary source:** the original publisher of a fact, such as a vendor's advisory for its own product or a standards body's own page.
- **Secondary source:** a source that reports, summarizes or comments on a primary source, such as a news article, blog or social media post.
- **Security advisory:** a notice from a vendor or authority describing a vulnerability or threat, the affected products and versions, and what to do.
- **Continuing professional education (CPE):** learning activity that a certification body counts toward keeping a certification active, measured in credits.
- **Learning log:** a dated record of what someone studied or practiced, for how long, in which area, and what evidence it left.
- **Specialization:** choosing one work role or area in which to build deep, evidenced skill beyond what the rest of the job needs.
- **T-shaped skills:** a skill profile with broad working knowledge across many areas plus deep skill in one.

## Check your answers

1. **The file is incident evidence.** Copying it is easy, but how it is copied, hashed and recorded decides whether it can be trusted later. The table escalates anything that touches incident evidence so Pat Walsh (`pwalsh`) decides who handles it, whatever Ana's skill.
2. **Production versus read-only.** Both skills have evidence, but R-02 disables an account on portal01, a production change where a mistake stops a service, so a second person checks first. R-06 only searches logs, which changes nothing.
3. **REVIEW.** With EV-L-09 the skill is in scope, so the no-evidence rule no longer fires, but a firewall rule change still changes production, so the review rule matches before HANDLE.
4. **When the inventory is incomplete.** The script trusts `stack-FAKE.json`. If some team runs printhub without it being listed, a KEV-listed 9.1 sits at the bottom of the list. The filter is only as good as the inventory under it.
5. **Confirm it at the primary source.** It came from a news summary. Ana finds mailguard's own advisory and checks the affected and fixed versions before asking for a change. If no vendor advisory exists, she records that and treats the claim as unconfirmed.
6. **No.** ISC2 has no annual requirement except for associates; only the cycle totals count. The straight-line pace is the course's planning tool. The number tells Jordan they need about 42.7 credits a year from now on and should plan some Group A learning, and add proof to their two undocumented entries.
7. **Base first.** Windows event logs is shared by both roles and Ana is only at level 1. Both roles depend on it, and it carries over if she switches roles later, so closing it comes before depth.
8. **The list is the course's, and the levels are hers.** The percentage measures overlap with a short skill list the course wrote, not NICE's full task list or any employer's requirements, and the levels are self-rated until someone checks them against evidence.

**Try it answers.**

1. The run printed `R-09  HANDLE` with `evidenced (EV-L-07); read-only or reversible` and `R-10  ESCALATE` with `legal or HR question`. **The environment changed the answer.** The same skill on a training VM is not a production change, so no review rule fires. Sending company data to outside counsel is a legal decision, so Pat routes it to Rosa. Like R-05, it goes up the same hour: it's about the November exports, and a notification clock may be running or may have run out.
2. The run ranked `3. ADV-FAKE-009 limsdb 11.3.0 fix 11.3.2 KEV no CVSS 9.0` with the `SECONDARY` line under it, and `9 advisories read: 6 affected`. **Ranking is not confirmation.** By the written rule it sits third, but the only source is a social media post; Ana looks for limsdb's own advisory before asking for any change, and records what she found and when.
3. The run printed `credits counted for CC: Group A 44.50, Group B 0.00, total 44.50` and `still needed: 0.50 credits`. **Not yet.** The bootcamp counted 40, not 42, the 0.60-hour video counted 0.50, and the 3-hour business writing course is Group B, which does not count for CC. She also needs proof for the video.
4. **Escalate with what you know.** One possible note: "R-08 from Joe: write a detection rule for the PortalSync task name. I can find the task in the logs but have no evidence of writing or testing a detection rule, so I am handing it to you with the log lines I found. A practice rule reviewed by you would let me take the next one with review." It names the requester, the reason, what she has, and the evidence that would widen her scope.
5. **A task with evidence, not a topic.** One possible line: "Windows event logs, base, 1 to 2: work through the Module 7 logging lab again and find the logons for one account with Jordan watching; record it as a new FAKE evidence ID with the date and Jordan as reviewer." The level-2 meaning is "done with help", so a reviewer is part of the evidence.

## Sources and further reading

Sources checked as of November 20, 2026 (Module 28 review; first checked November 7 and rechecked November 13, 2026). Northstar's people, requests, products, versions, advisories, learning logs and skill levels are made-up teaching data.

- NIST, [NICE Releases NICE Framework Components v2.2.0](https://www.nist.gov/news-events/news/2026/04/nice-releases-nice-framework-components-v220) (April 28, 2026): the release date, the new Cybersecurity Supply Chain Risk Management work role (OG-WRL-017), and the Cryptography and DevSecOps competency area updates.
- NIST, [NICE Framework v2.2.0 Summary of Changes](https://www.nist.gov/document/nice-framework-v220-summary-changes-april-2026pdf) (April 2026): 35 new TKS statements for the role and 35 for the competency areas, labeled a minor update.
- NIST, [NICE Framework Current Version](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/current-version) (updated May 18, 2026): still printed "2.2.0 (April 28, 2025)" on November 13 and November 20, 2026; what the Components contain and the formats they are published in.
- CISA NICCS, NICE Framework Online task pages [T1406](https://niccs.cisa.gov/tools/nice-framework/task/t1406) and [T1485](https://niccs.cisa.gov/tools/nice-framework/task/t1485): the work role IDs and names Defensive Cybersecurity (PD-WRL-001) and Incident Response (PD-WRL-003).
- ISC2, [Code of Ethics](https://www.isc2.org/ethics): the four canons, including "Provide diligent and competent service to principals."
- ISC2, [Certification Maintenance Handbook](https://edge.sitecorecloud.io/internationf173-xmc4e73-prodbc0f-9660/media/Project/ISC2/Main/Media/documents/members/MEM-Certification-Maintenance-Handbook-Digital.pdf) (footer dated 01/26): three-year cycle, Group A and Group B, one credit per hour in 0.25 steps, 40 per activity, no Group B for CC holders, no annual requirement except for associates, keeping proof, random audits, and the CISSP total of 120.
- ISC2, [CPE Handbook](https://edge.sitecorecloud.io/internationf173-xmc4e73-prodbc0f-9660/media/Project/ISC2/Main/Media/documents/members/CPE---Handbook.pdf) (updated June 2023): the requirements table as readable text: CISSP 40 a year suggested, 90 Group A and 120 in all per cycle; CC 15 a year suggested and 45 per cycle, all Group A. The current handbook's table gives the same figures but did not extract cleanly.
- CISA, [Cybersecurity Alerts and Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) (Advisory Definitions, read November 20, 2026): the advisory types CISA publishes and how it describes each.

---

Previous: [Tickets, collaboration and runbooks](28-01_runbooks.md) (Lesson 28.1)

[Module 28 overview](00_Module_overview.md)

Next: [Building a portfolio](28-03_portfolio.md) (Lesson 28.3)
