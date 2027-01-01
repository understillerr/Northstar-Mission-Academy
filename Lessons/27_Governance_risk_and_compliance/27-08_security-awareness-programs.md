# Lesson 27.8: Security awareness programs

Module 27: Governance, risk and compliance · about 65 minutes · status: reviewed · facts checked 2026-11-28

## Why this matters

In [Policies and controls](27-02_policies.md) (Lesson 27.2), Northstar's awareness program (FAKE) earned an evidence record: completion stayed at 95.0% while the phishing report rate went from 12.5% to 37.5%. The audit committee liked the result and asked Pat Walsh (`pwalsh`) the next questions. Who gets which training, and when? How is it delivered to 40 people on three shifts? Finance is about to take over supplier payments: what do they need that the rest don't? And the managers want a report per department, plus a list of "the risky people", which Pat has to answer without turning the program into a blame list.

Those are design questions, and they're what most of an awareness manager's year is spent on. NIST SP 800-50 Rev. 1 (September 2024) calls the whole effort a cybersecurity and privacy learning program and expects it to change behavior, not just record attendance. Regulators and prosecutors look at training too: US banks must train appropriate personnel as part of their anti-money laundering programs, and the Department of Justice asks whether a company's compliance training is risk-based and whether it has measured its effect.

This lesson builds a training plan from a staff roster, chooses delivery methods, adds the compliance training some roles need, then designs behavioral tests and turns their results into a managerial report and a behavior risk score that helps people rather than punishes them.

## Before you start

No earlier lesson is required, but this one builds on these:

- [Policies and controls](27-02_policies.md) (Lesson 27.2): what a security awareness program is, NIST SP 800-53's AT-2 control with its practical exercises and social engineering enhancements, phishing simulations, and why the report rate matters more than completion. This lesson doesn't re-teach any of that.
- [Audits and metrics](27-06_audits.md) (Lesson 27.6): KPIs and KRIs, targets and trends, and metrics that measure the wrong thing.
- [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1) and [Threat actors and vectors](../12_Threats_attacks_and_threat_modeling/12-10_threat-actors-and-vectors.md) (Lesson 12.10): the attacks the training is about, including business email compromise, malicious USB devices and collaboration-tool phishing.
- [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4): written authorization, which every test of people needs.
- A Linux shell as an ordinary user with Python 3 (standard library only). No root, no network, no installs. The outputs shown were captured on Ubuntu 22.04 with Python 3.10.12 in November 2026; the scripts use nothing that differs in WSL2's Python 3.12.

Every person, roster, test and number at Northstar in this lesson is made up and labeled FAKE in file names. The scripts are teaching models that show the reasoning; they aren't a product.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Threat actors and vectors](../12_Threats_attacks_and_threat_modeling/12-10_threat-actors-and-vectors.md) (Lesson 12.10): Attackers also target people. ATT&CK says the group Scattered Spider impersonates IT and help-desk staff. Chat apps can carry phishing, and a malicious USB device can inject keystrokes, as if someone were typing.

## What you'll be able to do

- Assign onboarding, ongoing, targeted and corrective training from a roster and a set of written rules.
- Choose delivery mechanisms (a learning management system, self-service portals, one-to-one and one-to-many sessions) and the topics each audience needs.
- Identify compliance training a role requires, such as data handling, anti-money laundering and anti-bribery training, and keep the training records that prove it.
- Plan an authorized behavioral test and tell it apart from a functional test.
- Produce a managerial report and a behavior risk score that protect individuals and lead to help, not punishment.

## Training types, topics and delivery

### The problem

"Everyone does the annual course" is easy to run and easy to audit, and it misses most of what matters. A new hire gets access on day one but no training until the annual cycle comes round. The payments clerk who'll receive the fake supplier email gets the same 20 minutes as someone who never touches money. The person who fell for three simulations in a row gets a fourth email and nothing else. A program needs different training for different moments and roles, delivered in ways people actually take in.

### Four types of training

CompTIA's Security+ SY0-801 objectives name four types, and NIST's controls and guidance describe each:

- **Onboarding training** (initial training) happens when someone joins, before or as they get access. AT-2 asks for literacy training as part of initial training for new users, and one of SP 800-50 Rev. 1's sample policy statements says personnel must complete awareness training within 24 hours of being given a user account, or the account isn't granted or is suspended.
- **Ongoing training** repeats on a schedule (AT-2 leaves the frequency to the organization) and changes when the threats do: AT-2 also asks for content to be updated at a set frequency and after defined events, and for lessons learned from incidents to be folded in. SP 800-50 Rev. 1 adds that awareness activities should run throughout the year, not once: logon messages, newsletters, posters, timely emails after an event.
- **Targeted training** is for roles with more risk or more responsibility. AT-3 requires role-based training before someone is given access or performs the duties, and SP 800-50 Rev. 1 names high-trust, high-impact positions and privileged account holders as priorities. Targeted also covers a team facing a particular threat, such as finance and payment fraud.
- **Corrective training** follows a mistake: a failed simulation, a reported incident, a policy breach. SP 800-50 Rev. 1 says phishing exercises should not be punitive and that their results show which employees may need additional learning support. Corrective training is that support, offered privately.

### Topics

CompTIA lists the common topics: social engineering, emerging security topics, password and credential management, remote work and hybrid work, bring your own device (BYOD), business email compromise (BEC), removable media and cables, situational awareness and operational security. Most map onto attacks this course teaches, so the training can point at real examples:

- Social engineering and BEC: [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1), and the email analysis in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5).
- Passwords, MFA and password managers: [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2). Remote work and BYOD: [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5).
- Removable media and cables: the malicious USB devices in [Threat actors and vectors](../12_Threats_attacks_and_threat_modeling/12-10_threat-actors-and-vectors.md) (Lesson 12.10), which can act as keyboards.
- **Situational awareness** means noticing what's around you: someone following you through a badge door, a stranger looking at your screen on a train, a phone call that's oddly urgent.
- **Operational security** (OPSEC) means not giving away information an attacker can use: travel plans, org charts, project names or screenshots of internal tools posted online. AT-2(3) covers training on social engineering and social mining, which SP 800-53 describes as an attempt to gather information about the organization that may be used to support future attacks.
- Emerging topics: AT-2(6) asks for training on the current cyber threat environment, so a new lure (fake CAPTCHA pages, for example) reaches staff before the next annual course does.

### Delivery mechanisms

How training reaches people matters as much as what it says. CompTIA names four delivery mechanisms:

- A **learning management system (LMS)** delivers courses, registers learners and keeps completion records. SP 800-50 Rev. 1 lists LMSs for content delivery, registration and completion records, and warns that learning data can be sensitive, because training records are often part of employment records: the program has to manage the risks of the LMS and its reports too.
- **Self-service portals** let people learn on demand. SP 800-50 Rev. 1 calls this asynchronous training: the learner accesses material individually and on demand, at their own pace. A good portal also holds the "how do I report this?" page and short how-to videos.
- **One-to-many** sessions put one presenter in front of a group: a workshop, a webinar, a presentation in an auditorium, a tabletop exercise for a team. SP 800-50 Rev. 1 notes that instructor-led training's biggest advantage is that it's interactive.
- **One-to-one** delivery is coaching or mentoring for one person. It costs the most time, so it suits corrective training and senior people with unusual exposure.

SP 800-50 Rev. 1 recommends blending techniques. A typical plan uses the LMS for onboarding and the annual refresher, a workshop for a targeted group, and one-to-one coaching for corrective training.

### Compliance training

Some training is required by law or regulation for particular roles, and the security team often runs or supports it. **Compliance training** is training a law, regulation or contract requires, with records to prove it happened. Three common kinds:

- **Data handling:** how to collect, store, share and dispose of regulated data. The HIPAA Security Rule, for example, requires a covered entity to implement a security awareness and training program for all members of its workforce, including management (45 CFR 164.308(a)(5)), with security reminders, protection from malicious software, log-in monitoring and password management as its implementation specifications.
- **Anti-money laundering and counter-terrorism financing (AML/CTF):** US banks must have an AML program that includes, at a minimum, training for appropriate personnel (31 CFR 1020.210), alongside internal controls, independent testing and a responsible person.
- **Anti-bribery:** the Department of Justice's Evaluation of Corporate Compliance Programs (updated September 2024), used by prosecutors in cases including those under the Foreign Corrupt Practices Act, asks whether the company has provided tailored training for high-risk and control employees, whether training is in a form and language suited to the audience, and how the company has measured the training's effectiveness and its impact on behavior.

Compliance training lives or dies on records. NIST SP 800-53's AT-4 asks organizations to document and monitor training activities and keep individual training records for a set period. An auditor's first request will be the roster of people the rule applies to and the evidence that each was trained.

### Worked example: a training plan from the roster

Pat writes the rules down first, so anyone can check them, then lets a script apply them to the HR roster. The rules, as of March 1, 2027:

- **Onboarding:** started in the last 30 days with no awareness course on record: the LMS course before access.
- **Ongoing:** last awareness course more than 365 days ago: the LMS refresher.
- **Targeted:** payments staff get the BEC and payment-change workshop (one-to-many); administrators get role-based privileged-access training (instructor-led, one-to-many).
- **Corrective:** clicked two or more simulations in the last 12 months: one-to-one coaching, offered privately.
- **Compliance:** data stewards get data-handling training; procurement staff get anti-bribery training (both in the LMS, with records).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages stay in English, as in the captured output; TZ=UTC fixes the time zone
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/awareness and work in it
mkdir -p ~/m27lab/awareness && cd ~/m27lab/awareness
# Write roster-FAKE.csv: the FAKE HR roster with each person's role, start date, last awareness course and simulation clicks in 12 months
cat > roster-FAKE.csv <<'EOF'
user,dept,role,started,last_awareness,sim_clicks_12m
FAKE-U01,Finance,payments,2019-04-01,2026-06-10,1
FAKE-U02,Finance,payments,2027-02-15,,0
FAKE-U03,Finance,procurement,2021-09-13,2025-11-20,1
FAKE-U04,Finance,analyst,2023-01-09,2026-09-02,0
FAKE-U05,Finance,payments,2018-03-05,2025-12-01,2
FAKE-U16,Finance,analyst,2020-02-17,2026-08-19,2
FAKE-U06,Research,scientist,2022-05-16,2026-04-22,3
FAKE-U07,Research,data steward,2020-08-03,2026-10-05,3
FAKE-U08,Research,scientist,2027-02-22,,0
FAKE-U09,Research,scientist,2017-11-20,2025-08-30,2
FAKE-U15,Research,scientist,2023-03-06,2026-05-11,1
FAKE-U17,Research,scientist,2019-10-07,2026-02-26,0
FAKE-U10,IT,admin,2016-02-01,2026-03-14,0
FAKE-U11,IT,admin,2024-07-08,2026-07-01,2
FAKE-U12,IT,helpdesk,2025-10-20,2025-10-24,1
FAKE-U13,Facilities,technician,2015-06-15,2024-12-02,1
FAKE-U14,Facilities,procurement,2026-01-12,2026-01-15,1
EOF
# Write plan.py: applies the written rules to the roster and prints each person's assignments and the totals per type
cat > plan.py <<'EOF'
"""Apply Northstar's FAKE training rules to the roster (teaching model)."""
import collections, csv, sys
from datetime import date
asof = date.fromisoformat(sys.argv[1]) if len(sys.argv) > 1 else date(2027, 3, 1)
RULES = [
    ('onboarding', lambda r: (asof - date.fromisoformat(r['started'])).days <= 30 and not r['last_awareness'], 'LMS course before access'),
    ('ongoing', lambda r: r['last_awareness'] and (asof - date.fromisoformat(r['last_awareness'])).days > 365, 'LMS refresher'),
    ('targeted', lambda r: r['role'] == 'payments', 'BEC and payment-change workshop (one-to-many)'),
    ('targeted', lambda r: r['role'] == 'admin', 'privileged-access training (instructor-led)'),
    ('corrective', lambda r: int(r['sim_clicks_12m']) >= 2, 'one-to-one coaching, offered privately'),
    ('compliance', lambda r: r['role'] == 'data steward', 'data-handling course (LMS, record kept)'),
    ('compliance', lambda r: r['role'] == 'procurement', 'anti-bribery course (LMS, record kept)'),
]
totals = collections.Counter()
print('training plan as of %s' % asof)
for r in csv.DictReader(open('roster-FAKE.csv')):
    got = [(kind, what) for kind, test, what in RULES if test(r)]
    for kind, _ in got:
        totals[kind] += 1
    print('%s %-12s %s' % (r['user'], r['role'], '; '.join('%s: %s' % g for g in got) or '-'))
print('totals: ' + ', '.join('%s %d' % (k, totals[k]) for k in ('onboarding', 'ongoing', 'targeted', 'corrective', 'compliance')))
EOF
# Print the plan as of March 1, 2027
python3 plan.py
)
```

```text
training plan as of 2027-03-01
FAKE-U01 payments     targeted: BEC and payment-change workshop (one-to-many)
FAKE-U02 payments     onboarding: LMS course before access; targeted: BEC and payment-change workshop (one-to-many)
FAKE-U03 procurement  ongoing: LMS refresher; compliance: anti-bribery course (LMS, record kept)
FAKE-U04 analyst      -
FAKE-U05 payments     ongoing: LMS refresher; targeted: BEC and payment-change workshop (one-to-many); corrective: one-to-one coaching, offered privately
FAKE-U16 analyst      corrective: one-to-one coaching, offered privately
FAKE-U06 scientist    corrective: one-to-one coaching, offered privately
FAKE-U07 data steward corrective: one-to-one coaching, offered privately; compliance: data-handling course (LMS, record kept)
FAKE-U08 scientist    onboarding: LMS course before access
FAKE-U09 scientist    ongoing: LMS refresher; corrective: one-to-one coaching, offered privately
FAKE-U15 scientist    -
FAKE-U17 scientist    ongoing: LMS refresher
FAKE-U10 admin        targeted: privileged-access training (instructor-led)
FAKE-U11 admin        targeted: privileged-access training (instructor-led); corrective: one-to-one coaching, offered privately
FAKE-U12 helpdesk     ongoing: LMS refresher
FAKE-U13 technician   ongoing: LMS refresher
FAKE-U14 procurement  ongoing: LMS refresher; compliance: anti-bribery course (LMS, record kept)
totals: onboarding 2, ongoing 7, targeted 5, corrective 6, compliance 3
```

Read the output against the rules. FAKE-U02 and FAKE-U08 are new: onboarding before access. FAKE-U02 is also in payments, so she gets the BEC workshop too, which is the point of targeted training: she's the person the fake "new bank details" email will reach. FAKE-U05 is in payments, clicked two simulations and hasn't had a course since December 2025, so he gets the refresher, the workshop and coaching, not just a third email. FAKE-U12 completed the course four days after starting in October 2025, so as of March 2027 he's overdue. FAKE-U07 needs coaching and, as a data steward, the data-handling course. People with `-` have nothing due.

Two things the script can't decide. Whether 30 days is the right onboarding window is a policy question for the program owner. And the corrective list must stay with the learning team: it's a list of people to help, and SP 800-50 Rev. 1 says no employee should be called out for their response.

### Check your understanding

1. A payments clerk joins on Monday. Which two types of training does she need, and which delivery mechanism suits each?
2. A colleague is puzzled that the auditor asked for the roster before the AML training records. Explain why the roster comes first.
3. Give one example each of situational awareness and operational security that an awareness program could teach.

## Behavioral testing and effectiveness reporting

### The problem

Completion tells you the course was clicked through. It doesn't tell you whether people would spot a fake invoice, challenge someone tailgating them through a door, or report a strange call. Those are behaviors, and the only way to know is to test them, carefully, with permission, and then report the results in a way that improves the program without humiliating anyone.

### Functional and behavioral testing

CompTIA's audit and assessment objective lists both. **Functional testing** checks whether a control does what it's designed to do: the access review happened, the account lockout fires after the set number of failures. [Policies and controls](27-02_policies.md) (Lesson 27.2)'s operating test is functional testing. **Behavioral testing** checks what people actually do in a realistic situation: whether they click, report, hold the door or hand over a password.

NIST SP 800-115, NIST's guide to security testing, describes social engineering testing this way. It tests the human element and user awareness, and can reveal weaknesses in behavior, such as failing to follow standard procedures. It can be done in person or by phone (posing as a help desk agent and calling a user to ask for a password reset is its example) or digitally, by email or instant messaging. It can target specific high-value people or a broad group. It says the results must be used to improve the organization's security and not to single out individuals, and the final report should list both the tactics that worked and the ones that didn't, so the awareness program can be tailored.

Common behavioral tests:

- **Phishing, smishing and vishing simulations:** the practical exercises of AT-2(1), measured as in [Policies and controls](27-02_policies.md) (Lesson 27.2).
- **Physical tests:** a tester tries to follow staff through a badge door or walks the office without a visitor badge to see who asks.
- **Help desk tests:** a caller impersonates an employee and asks for a password reset, SP 800-115's own example; ATT&CK describes Scattered Spider using help-desk impersonation to get administrator access.

Every behavioral test needs written authorization, a defined scope and someone who can stop it, as for any security test ([Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4)). SP 800-50 Rev. 1 adds two cautions for phishing exercises: involve the legal team, so the bait doesn't use real brands or name government agencies; and tell staff that exercises happen at random and that results guide learning, because people don't like being tricked.

### Reporting to managers

Results go to different audiences at different levels of detail:

- **Metrics** are the numbers the program tracks over time: SP 800-50 Rev. 1's examples include completion rates, simulated-attack response tracking, incident-reporting metrics showing staff can recognize and report events, and **performance data by department**. [Audits and metrics](27-06_audits.md) (Lesson 27.6)'s rules for good metrics apply.
- **Managerial reports** give each manager their department's numbers and trend, aggregated so no individual stands out. A department of three people can't be reported separately: one person's click is a third of the result, and everyone knows who it was.
- **Personnel behavior risk scoring** combines each person's recent behavior with the risk of their role into a score that decides who gets extra help first. SP 800-50 Rev. 1 says organizations may be able to identify people who pose greater human risk because of their role, the applications they use or because they haven't adopted good practices yet, and that the program should consider ways to encourage behavior change in positive, non-punitive ways. A score like this is sensitive personal data about employees, and the learning team uses it to decide who gets help first, not to rank people for discipline.

![Behavioral tests (phishing simulations, physical and help desk tests) need written authorization, a scope and someone who can stop them; their results go out as metrics, managerial reports aggregated by department, and behavior risk scores that decide who gets help first, never singling out individuals.](assets/27-08-tests-to-reports.svg)

### Worked example: a managerial report and a behavior risk score

`makesims.py` writes four quarters of FAKE simulation results for everyone on the roster who was employed on each simulation date, from a fixed seed so your files match. `report.py` prints each department's report rate and click rate per quarter, and suppresses any department with fewer than five people tested. `risk.py` scores each person over the four quarters (3 for entering a password, 2 for a click that wasn't reported, minus 1 for each report, plus a role weight of 2 for payments and admin roles) and lists those at 4 or more for the learning team.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages stay in English, as in the captured output; TZ=UTC fixes the time zone
export LC_ALL=C TZ=UTC
# Work in the awareness lab folder ~/m27lab/awareness
cd ~/m27lab/awareness
# Write makesims.py: FAKE results of four quarterly phishing simulations for everyone on the roster, from a fixed seed
cat > makesims.py <<'EOF'
"""Write sims-FAKE.csv: four quarters of FAKE simulation outcomes for everyone employed on each date (teaching model)."""
import csv, random
rng = random.Random(20270301)
people = list(csv.DictReader(open('roster-FAKE.csv')))
rows = []
for q, day, p_click, p_report in (('2026Q2', '2026-05-12', 0.30, 0.15), ('2026Q3', '2026-08-11', 0.25, 0.25),
                                  ('2026Q4', '2026-11-10', 0.20, 0.35), ('2027Q1', '2027-02-09', 0.12, 0.50)):
    for r in people:
        if r['started'] > day:
            continue
        clicked = rng.random() < p_click
        submitted = clicked and rng.random() < 0.4
        reported = rng.random() < p_report
        rows.append([q, r['user'], r['dept'], 'yn'[not clicked], 'yn'[not submitted], 'yn'[not reported]])
with open('sims-FAKE.csv', 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['quarter', 'user', 'dept', 'clicked', 'submitted', 'reported'])
    w.writerows(rows)
print('wrote sims-FAKE.csv: %d rows' % len(rows))
EOF
# Write report.py: report and click rates per department and quarter; departments under the minimum size are suppressed
cat > report.py <<'EOF'
"""Managerial report: per department and quarter, from sims-FAKE.csv. Usage: report.py [MINIMUM_GROUP_SIZE]"""
import collections, csv, sys
minimum = int(sys.argv[1]) if len(sys.argv) > 1 else 5
cells = collections.defaultdict(list)
for r in csv.DictReader(open('sims-FAKE.csv')):
    cells[(r['dept'], r['quarter'])].append(r)
quarters = sorted({q for _, q in cells})
print(('%-11s %s' % ('dept', '  '.join('%-13s' % q for q in quarters))).rstrip())
print(('%-11s %s' % ('', '  '.join('%-13s' % 'report/click' for q in quarters))).rstrip())
for dept in sorted({d for d, _ in cells}):
    row = []
    for q in quarters:
        rs = cells[(dept, q)]
        if len(rs) < minimum:
            row.append('%-13s' % ('n<%d' % minimum))
        else:
            pct = lambda k: round(100 * sum(1 for x in rs if x[k] == 'y') / len(rs))
            row.append('%-13s' % ('%d%%/%d%%' % (pct('reported'), pct('clicked'))))
    print(('%-11s %s' % (dept, '  '.join(row))).rstrip())
EOF
# Write risk.py: a behavior risk score per person over the four quarters, listing those at or above the threshold
cat > risk.py <<'EOF'
"""Behavior risk score (teaching model): +3 password entered, +2 click not reported, -1 per report, plus a role weight
(default 2) for payments and admin roles. Usage: risk.py [ROLE_WEIGHT]. Output is for the learning team only."""
import collections, csv, sys
role_weight = int(sys.argv[1]) if len(sys.argv) > 1 else 2
role = {r['user']: r['role'] for r in csv.DictReader(open('roster-FAKE.csv'))}
score = collections.Counter({u: (role_weight if role[u] in ('payments', 'admin') else 0) for u in role})
for r in csv.DictReader(open('sims-FAKE.csv')):
    u = r['user']
    if r['submitted'] == 'y':
        score[u] += 3
    elif r['clicked'] == 'y' and r['reported'] == 'n':
        score[u] += 2
    if r['reported'] == 'y':
        score[u] -= 1
print('learning team only: offer targeted help, highest score first (threshold 4)')
for u, s in sorted(score.items(), key=lambda x: (-x[1], x[0])):
    if s >= 4:
        print('  %s %-12s score %d' % (u, role[u], s))
EOF
# Generate the simulation results
python3 makesims.py
# Print the managerial report with the default minimum group of 5
python3 report.py
# Print the behavior risk list
python3 risk.py
)
```

```text
wrote sims-FAKE.csv: 60 rows
dept        2026Q2         2026Q3         2026Q4         2027Q1
            report/click   report/click   report/click   report/click
Facilities  n<5            n<5            n<5            n<5
Finance     40%/60%        0%/60%         40%/0%         40%/0%
IT          n<5            n<5            n<5            n<5
Research    0%/60%         20%/60%        40%/40%        80%/20%
learning team only: offer targeted help, highest score first (threshold 4)
  FAKE-U06 scientist    score 6
  FAKE-U01 payments     score 4
  FAKE-U16 analyst      score 4
```

The managerial report gives Finance and Research a trend each manager can act on, and hides IT and Facilities, which have three and two people: their numbers would point at individuals. That's a real cost, and the honest answer to the IT manager is "your team is too small to report separately; it's in the organization-wide figure."

The risk list goes to the learning team, who offer each person targeted help. FAKE-U06 tops it: two unreported clicks, then a password entered in 2027Q1, though he did report that one. FAKE-U01 is on it partly because of her payments role. Notice what the score rewards: reporting lowers it, even after a click. A score that only counted clicks would teach people to hide their mistakes, and a hidden click is the one the SOC can't contain.

### Check your understanding

4. Is checking that the mail gateway quarantines a known malicious attachment functional or behavioral testing? What about calling the help desk pretending to be a user who's locked out?
5. Why does the managerial report hide a department of three people, and what does the manager get instead?
6. A manager thinks someone who clicked a phish should get no credit for reporting it. Explain why the risk score still subtracts points for the report.

## Common mistakes

**One course for everyone, once a year.** It misses new hires for months and gives payment staff nothing about payment fraud. Use onboarding, ongoing, targeted and corrective training.

**Testing people without written authorization.** A phishing or physical test is a security test. It needs a signed scope, legal review of the lures and a way to stop it.

**Naming and shaming.** Publishing who clicked teaches people to hide mistakes and stop reporting. Report in aggregate, keep risk scores with the learning team, and make corrective training an offer of help.

**Reporting groups too small to hide anyone.** A department of three isn't anonymous. Set a minimum group size and fold small groups into a larger figure.

**Forgetting the records.** Compliance training that isn't recorded didn't happen as far as an auditor or regulator is concerned. Keep individual records for the period the rule or policy sets.

## Try it

This exercise takes about 30 minutes. Work in `~/m27lab/awareness`. Parts 1 to 3 need the files from the worked examples; if `ls` doesn't show `roster-FAKE.csv`, `plan.py`, `sims-FAKE.csv`, `report.py` and `risk.py`, rerun both worked-example blocks (the seed makes the files the same).

**Part 1: Run the plan on a new date**

Purpose: see how the same rules give a different plan as time passes.

Do: run the plan as of April 15, 2027 instead of March 1:

**Linux**

```bash
# Work in the awareness lab folder
cd ~/m27lab/awareness
# Print the plan as of April 15, 2027
python3 plan.py 2027-04-15
```

```text
training plan as of 2027-04-15
FAKE-U01 payments     targeted: BEC and payment-change workshop (one-to-many)
FAKE-U02 payments     targeted: BEC and payment-change workshop (one-to-many)
FAKE-U03 procurement  ongoing: LMS refresher; compliance: anti-bribery course (LMS, record kept)
FAKE-U04 analyst      -
FAKE-U05 payments     ongoing: LMS refresher; targeted: BEC and payment-change workshop (one-to-many); corrective: one-to-one coaching, offered privately
FAKE-U16 analyst      corrective: one-to-one coaching, offered privately
FAKE-U06 scientist    corrective: one-to-one coaching, offered privately
FAKE-U07 data steward corrective: one-to-one coaching, offered privately; compliance: data-handling course (LMS, record kept)
FAKE-U08 scientist    -
FAKE-U09 scientist    ongoing: LMS refresher; corrective: one-to-one coaching, offered privately
FAKE-U15 scientist    -
FAKE-U17 scientist    ongoing: LMS refresher
FAKE-U10 admin        ongoing: LMS refresher; targeted: privileged-access training (instructor-led)
FAKE-U11 admin        targeted: privileged-access training (instructor-led); corrective: one-to-one coaching, offered privately
FAKE-U12 helpdesk     ongoing: LMS refresher
FAKE-U13 technician   ongoing: LMS refresher
FAKE-U14 procurement  ongoing: LMS refresher; compliance: anti-bribery course (LMS, record kept)
totals: onboarding 0, ongoing 8, targeted 5, corrective 6, compliance 3
```

Expected: 17 people and a totals line. How many onboarding assignments are there now, and why did they disappear?

If it differs: if Python prints `Invalid isoformat string`, type the date as `2027-04-15`, with dashes and two-digit month and day.

**Part 2: Lower the minimum group size**

Purpose: see what a smaller minimum reveals, and decide whether it's acceptable.

Do: print the report with a minimum group size of 2:

**Linux**

```bash
# Work in the awareness lab folder
cd ~/m27lab/awareness
# Print the managerial report with a minimum group of 2
python3 report.py 2
```

```text
dept        2026Q2         2026Q3         2026Q4         2027Q1
            report/click   report/click   report/click   report/click
Facilities  100%/50%       0%/0%          0%/0%          50%/50%
Finance     40%/60%        0%/60%         40%/0%         40%/0%
IT          33%/33%        0%/0%          67%/33%        67%/33%
Research    0%/60%         20%/60%        40%/40%        80%/20%
```

Expected: no `n<` cells. What is Facilities' click rate in 2027Q1, and what does that tell a manager whose department has two people?

If it differs: if you still see `n<5`, check that you typed `2` after `report.py`.

**Part 3: Remove the role weight**

Purpose: see how the role part of a behavior risk score changes who gets help first.

Do: score everyone on behavior alone, with a role weight of 0 instead of 2:

**Linux**

```bash
# Work in the awareness lab folder
cd ~/m27lab/awareness
# Print the risk list with no extra weight for payments and admin roles
python3 risk.py 0
```

```text
learning team only: offer targeted help, highest score first (threshold 4)
  FAKE-U06 scientist    score 6
  FAKE-U16 analyst      score 4
```

Expected: a list that differs from the worked example's. Who dropped off, and is it right that they did?

If it differs: if the list is unchanged, check that you typed `0` after `risk.py`.

**Part 4: Plan a help desk test**

Purpose: practice what a behavioral test needs before anyone picks up the phone.

Do: Northstar wants to test whether its help desk verifies callers before resetting passwords, after the technique described in [Threat actors and vectors](../12_Threats_attacks_and_threat_modeling/12-10_threat-actors-and-vectors.md) (Lesson 12.10). List what must be in place before the test and how the results will be reported.

Expected: at least five items covering authorization, scope, safety and reporting.

If it differs: compare your list with SP 800-115's advice and the cautions from SP 800-50 Rev. 1 in this lesson.

## Summary

- An awareness program needs four types of training: onboarding before or at access, ongoing on a schedule and after events, targeted for high-risk roles and threats, and corrective as private support after a mistake.
- Delivery mixes a learning management system, self-service portals, one-to-many sessions and one-to-one coaching; training records and learning data are sensitive and need protecting.
- Common topics include social engineering, BEC, passwords, remote work and BYOD, removable media and cables, situational awareness, operational security and emerging threats.
- Compliance training is required by law or contract for some roles, such as HIPAA workforce training, bank AML training and risk-based anti-bribery training, and it has to be recorded.
- Functional testing checks that controls work; behavioral testing checks what people do, and needs written authorization, legal review and results used to improve, not to single anyone out.
- Managerial reports aggregate by department with a minimum group size; a behavior risk score helps the learning team decide who gets help first, and should reward reporting.

### Key terms

- **Onboarding training:** Training given when someone joins, before or as they get access.
- **Ongoing training:** Training repeated on a schedule and updated after events.
- **Targeted training:** Training for roles with higher risk or responsibility, or for a team facing a particular threat.
- **Corrective training:** Private learning support after a mistake, such as a failed simulation.
- **Learning management system (LMS):** Software that delivers courses, registers learners and keeps completion records.
- **Compliance training:** Training a law, regulation or contract requires, with records that prove it.
- **Functional testing:** Testing whether a control does what it's designed to do.
- **Behavioral testing:** Testing what people actually do in a realistic situation.
- **Personnel behavior risk scoring:** Combining a person's recent behavior with the risk of their role to decide who gets help first.

## Check your answers

1. **Onboarding training,** through the LMS before she gets access, and **targeted training** on BEC and payment changes, in a one-to-many workshop with the other payments staff.
2. **Because the records only prove training for the people listed in them.** The auditor first establishes who the rule applies to (the appropriate personnel), then checks each of them has a record; anyone on the roster without one is a gap the records alone would never show.
3. Many answers work. Situational awareness: **noticing someone following you through a badge door, or a stranger reading your screen**. Operational security: **not posting travel plans, org charts or screenshots of internal tools**.
4. The gateway check is **functional testing**: it checks a technical control does what it's designed to do. The call is **behavioral testing**: it checks whether help desk staff follow the verification procedure.
5. **Because with three people, a rate points at individuals.** The manager gets the department included in the organization-wide figure, and an explanation of why.
6. **Because reporting is the behavior the program wants.** A reported click can be contained quickly; a score that only counted clicks would teach people to hide them.

**Try it answers.**

1. **0 onboarding assignments.** FAKE-U02 and FAKE-U08 started on February 15 and 22, more than 30 days before April 15, so the onboarding rule no longer matches them. But they still have no course on record, and no other rule catches that, because the ongoing rule needs a last course date: they've fallen through a gap in the written rules, not finished their training. Fix the rules (for example, the ongoing rule also matches anyone with no course on record). The ongoing total rose to 8 because FAKE-U10's last course, on March 14, 2026, is now more than a year old.
2. **50%**: one of Facilities' two people clicked in 2027Q1 (and reported it). With two people, a 50% click rate tells the manager it was one of two named colleagues, and each of them knows which. That's why the default minimum is 5: below it, a department figure identifies people.
3. **FAKE-U01 dropped off** (her score fell from 4 to 2). She's a payments clerk who entered a password in 2026Q2 and reported a simulation in 2027Q1, so her behavior alone scores 2. Whether that's right is a judgment for the program owner: the role weight puts her on the list because a BEC email to her would cost the most, which is a fair reason to offer help first. FAKE-U06 and FAKE-U16 stay, because their scores come from behavior alone.
4. Many lists work. A good one includes: **written authorization** from someone who can give it, naming the help desk test; **a defined scope** (which numbers, which accounts the caller will claim, the dates); **a stop contact** and a way to stop the test at once; **no real damage**: the account the caller asks to reset belongs to a test user, or the tester stops before the reset happens; **legal review** of the script; **results used to improve the procedure** and the help desk training, reported in aggregate with the tactics that worked and those that didn't (SP 800-115), and **no individual named or punished**.

## Sources and further reading

Sources and facts checked as of November 28, 2026.

- CompTIA, [Security+ SY0-801 V8 exam objectives](https://www.comptia.org/en-us/certifications/security/v8/), Exam Objectives Document Version 2.0: objectives 5.4 (compliance training), 5.5 (functional and behavioral testing) and 5.6 (types of training, delivery mechanisms, reporting and monitoring, common training topics).
- NIST, [SP 800-50 Rev. 1, Building a Cybersecurity and Privacy Learning Program](https://doi.org/10.6028/NIST.SP.800-50r1) (September 2024): the 24-hour sample policy, role-based training priorities, awareness activities through the year, practical exercises and their legal review, non-punitive phishing exercises, synchronous and asynchronous training and other techniques, LMSs and the sensitivity of learning data, quantitative metrics including performance data by department, and identifying people who pose greater human risk with positive, non-punitive incentives.
- NIST, [SP 800-53 Rev. 5.2.0 control catalog](https://github.com/usnistgov/oscal-content) (OSCAL JSON, last modified October 22, 2026): AT-2 and its enhancements (1), (3) and (6), AT-3 role-based training and AT-4 training records.
- NIST, [SP 800-115, Technical Guide to Information Security Testing and Assessment](https://doi.org/10.6028/NIST.SP.800-115) (September 2008), section 5.3: social engineering testing of the human element, the help desk example, and using results to improve security, not to single out individuals.
- eCFR, [45 CFR 164.308](https://www.ecfr.gov/current/title-45/section-164.308), paragraph (a)(5): the HIPAA Security Rule's security awareness and training standard and its four implementation specifications.
- eCFR, [31 CFR 1020.210](https://www.ecfr.gov/current/title-31/section-1020.210): anti-money laundering program requirements for banks, including training for appropriate personnel.
- U.S. Department of Justice, Criminal Division, [Evaluation of Corporate Compliance Programs](https://www.justice.gov/criminal/criminal-fraud/page/file/937501/dl) (updated September 2024), section C, Training and Communications: risk-based training for high-risk and control employees, form and language, and measuring effectiveness and impact on behavior.

---

Previous: [Defense contracts: CUI, CMMC and STIGs](27-07_defense-compliance.md) (Lesson 27.7)

[Module 27 overview](00_Module_overview.md)

Next: [Mission 27](99_Mission.md)
