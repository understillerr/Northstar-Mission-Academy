# Lesson 27.1: Risk registers and treatment

Module 27: Governance, risk and compliance · about 120 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

In 2015 the U.S. Office of Personnel Management (OPM) announced two intrusions. Attackers had stolen personnel data for 4.2 million people and, as OPM announced on July 9, records including the Social Security numbers of 21.5 million people from its background investigation databases. Some records held background interview findings and fingerprints.

None of the underlying weaknesses were a secret. OPM's Office of the Inspector General (OIG), the agency's independent auditor, reviews its security every year under the Federal Information Security Management Act (FISMA). Its FY 2007 audit reported a material weakness, the most serious grade of control problem an auditor reports, for the lack of IT security policies and procedures. In FY 2009 it widened the weakness to cover the lack of a centralized security management structure, and it reported this security governance weakness in every FISMA audit through FY 2013.

Its FY 2014 audit, issued November 12, 2014, found 11 of OPM's 47 major systems (11 of the 21 due for reauthorization that year) operating without a current, valid security authorization (a senior official's formal approval to run a system at its known risk; [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4) covers it) and recommended that the Director consider shutting down systems that did not have one.

At a House hearing on June 16, 2015, the OIG's Assistant Inspector General for Audits testified that none of those systems had been shut down, and that none of the agency's 47 major applications required authentication with a PIV card, the smart-card credential federal employees carry. In September 2016 the House Oversight Committee's report listed among its key findings that OPM leadership failed to heed repeated recommendations from its Inspector General.

The point is not that one recommendation would have stopped the attack; the reports do not say that. The point is that a finding written in an audit report is not a decision. Somebody has to own each risk, choose what to do about it, put a date on it and be asked again when the date comes. That is the job of the register this lesson builds.

Northstar's board audit committee (FAKE) has asked for a post-incident risk review in the first quarter of 2027. Pat Walsh (`pwalsh`), the security lead, runs the register. This lesson builds the review as of February 15, 2027.

## Before you start

- Risk, Likelihood and Impact on 1-to-5 scales come from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1); Inherent risk and Residual risk from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9); Risk acceptance and the Data owner from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1); Vulnerability exception from [Exceptions, retesting and closure](../18_Vulnerability_management/18-05_remediation-closure.md) (Lesson 18.5). Compensating controls come from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), and the CSF 2.0 functions from [Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1).
- Work in WSL2 Ubuntu 24.04 (or the lab guest) as an ordinary user, no root, with Python 3 and openpyxl. The outputs below were confirmed on November 13, 2026 on Ubuntu 24.04.5 LTS under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3 and python3-openpyxl 3.1.2+dfsg-6 (openpyxl 3.1.2). The register's hashes and the evidence record were run again on January 1, 2027 in a Linux container with the same Python and openpyxl versions, after R-01's text changed.

Install openpyxl if you don't have it. This command changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only; on the test system the package was already installed.

**Linux**
```
# Install openpyxl
sudo apt install python3-openpyxl
```

Without openpyxl, the spreadsheet block and the evidence-record block stop with a Python traceback ending in `ModuleNotFoundError: No module named 'openpyxl'`, and no `EV-271-01.json` is written (`evidence.py` imports openpyxl to record its version). Every other block runs. If you can't install it, read those two blocks' captured outputs instead. With another Python or openpyxl version, the evidence record's version line shows yours.

Each lab block runs in a subshell, `( ... )`, with `set -eu` ([Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2)), so an error stops the block without closing your terminal. `cat > file <<'EOF'` writes every line up to `EOF` into the file exactly as typed, and `export LC_ALL=C TZ=UTC` keeps messages from bash and the tools in English and shows times in UTC, so your output matches the captured one. Run the blocks in order in one folder: later blocks read files that earlier ones write.

Every risk, dollar figure, exception, person and record in the labs is made up and labeled FAKE. The scripts are teaching models, not a risk product, and the money figures are estimates chosen for teaching, not industry data.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Build a risk register with an owner, a response and a review date for every entry, and flag the entries that break those rules.
- Tell a board's broad statement about risk from the measurable line a single risk is checked against.
- Compare mitigate, transfer, avoid and accept for one risk with ranged loss estimates instead of single numbers.
- Check exceptions against a date, and turn a data owner's impact estimates into a statement the board can read.

## Risk registers and ownership

### The problem

After the November 2026 portal incident, Northstar's risks are spread across an incident report's corrective actions, emails, two audit notes and Pat's memory. The audit committee asks three questions: what are the biggest risks, who owns each one, and what is being done about it.

### The register

A **risk register** is a maintained list of an organization's identified risks, one entry per risk, recording at least what the risk is, how it is rated, what is being done about it and who owns it. NIST IR 8286 Rev. 1 (December 2025) gives a notional cybersecurity risk register with these fields: an ID, priority, risk description, category, current likelihood, impact and exposure rating, the response type, its cost and description, the risk owner and the status. It says a real register may hold more or fewer fields. Northstar adds two columns that make the register checkable on any day: the last review date and the next one.

Write each risk as a cause and a consequence someone could act on. "Phishing" is a topic. "Lookalike phishing captures staff passwords" is a risk: it names what happens and where, and you can tell when a control has changed it. Each entry carries two ratings on the 1-to-5 scales: inherent (before controls) and residual (with the controls that operate today). The residual score drives priority.

### Owners

A **risk owner** is the person accountable for a risk: they decide how it is treated, answer for its status and have the authority, usually including budget, to act. IR 8286 Rev. 1 describes the risk owner as the party responsible and accountable for ensuring the risk is maintained, who may work with a risk manager who runs the day-to-day response. The owner is often not the person who operates the control. Joe Doe (`jdoe`) will run the new export approval step on the portal, but Dana (`dana`) owns R-04, unapproved export of research data, because she decides what losing that data would cost and what is worth spending.

A risk with no owner gets no decision, no budget and no review, whatever the spreadsheet says.

### Appetite and tolerance

**Risk appetite** is the amount and type of risk an organization is willing to take to meet its objectives, set by its leaders. **Risk tolerance** is the measurable limit on how far a specific risk may go after treatment. IR 8286 Rev. 1 separates them this way and gives an example: an appetite that email be available for the large majority of the day, and a tolerance that it not be interrupted for more than five minutes in core hours. CSF 2.0 makes it an outcome in the Govern function, GV.RM-02: risk appetite and risk tolerance statements are established, communicated and maintained.

Northstar's FAKE appetite statement says the board will take moderate risk to keep research collaboration open but little risk to the confidentiality of research data. Its tolerance turns that into numbers: a residual score of 8 or less for risks to research data, 12 or less for everything else.

### Worked example: score the register

`register-FAKE.csv` holds nine risks from the incident review. `score.py` computes inherent and residual scores, sorts by residual, and flags four problems as of February 15, 2027: no owner, no response, a review date already passed, and residual risk above tolerance.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m27lab/register if it is not there yet and work in it
mkdir -p ~/m27lab/register && cd ~/m27lab/register
# Write the FAKE risk register (one risk per row: owner, likelihood, impact, response, review dates) to register-FAKE.csv
cat > register-FAKE.csv <<'EOF'
id,description,category,owner,likelihood,impact,res_likelihood,res_impact,response,response_cost,response_description,status,last_review,next_review
R-01,Lookalike phishing captures staff passwords,identity,pwalsh,5,4,4,4,mitigate,22000,security keys for email and VPN and portal01 admin accounts and portal users still waiting for one,planned,2027-01-20,2027-03-31
R-02,Standing service account svc-backup1 can log on interactively,identity,jdoe,4,5,3,5,mitigate,3000,restrict logon and rotate password,in progress,2026-11-01,2027-02-01
R-03,Scheduled tasks and services on portal01 are not monitored,detection,,4,4,4,4,,,,open,2026-11-10,2027-02-10
R-04,Research data exported without approval,data,dana,4,5,4,3,mitigate,8000,approval step for bulk exports (target: likelihood 3),in progress,2027-01-15,2027-04-30
R-05,Portal web application compromised (web shell entry path not established),application,jdoe,4,5,3,5,mitigate,15000,patch cadence and file integrity monitoring,in progress,2027-01-20,2027-02-28
R-06,Research data backups never restore-tested,data,jdoe,3,5,3,5,mitigate,4000,quarterly restore test (target: likelihood 2),planned,2026-12-01,2027-02-10
R-07,Legacy LIMS instrument PC cannot use MFA,data,dana,3,4,2,4,accept,0,accepted with exception PE-2026-07,accepted,2026-10-15,2027-03-31
R-08,Staff laptop lost or stolen,device,jdoe,3,3,3,2,accept,0,disk encryption already in place,accepted,2026-09-01,2027-06-30
R-09,LIMS SaaS vendor outage stops sample intake,third-party,dana,2,4,2,4,transfer,0,contract service credits,accepted,2026-12-01,2027-05-31
EOF
# Write score.py: scores each risk as likelihood x impact before and after controls, sorts them and flags gaps
cat > score.py <<'EOF'
"""Score and sort a FAKE risk register (teaching model). Score = likelihood x impact on the 1-to-5
scales of Lesson 1.1, before controls (inherent) and with current controls (residual).
Flags: no owner, no response, review date before the as-of date, residual above tolerance."""
import csv, sys, datetime as dt
from decimal import Decimal, ROUND_HALF_UP
TOLERANCE = {'data': 8}      # residual score the board tolerates for risks to research data (FAKE)
DEFAULT_TOLERANCE = 12       # every other category (FAKE)
src, dst, asof = sys.argv[1], sys.argv[2], dt.date.fromisoformat(sys.argv[3])
rows = list(csv.DictReader(open(src, newline='')))
for r in rows:
    r['inherent'] = int(r['likelihood']) * int(r['impact'])
    r['residual'] = int(r['res_likelihood']) * int(r['res_impact'])
    cut = Decimal(r['inherent'] - r['residual']) * 100 / r['inherent']
    r['reduced_pct'] = str(cut.quantize(Decimal('1'), ROUND_HALF_UP))
    tol = TOLERANCE.get(r['category'], DEFAULT_TOLERANCE)
    flags = []
    if not r['owner']:
        flags.append('NO-OWNER')
    if not r['response']:
        flags.append('NO-RESPONSE')
    if dt.date.fromisoformat(r['next_review']) < asof:
        flags.append('REVIEW-OVERDUE')
    if r['residual'] > tol:
        flags.append('ABOVE-TOLERANCE(%d)' % tol)
    r['flags'] = ' '.join(flags)
rows.sort(key=lambda r: (-r['residual'], -r['inherent'], r['id']))
fields = ['priority', 'id', 'description', 'category', 'owner', 'likelihood', 'impact', 'inherent',
          'res_likelihood', 'res_impact', 'residual', 'reduced_pct', 'response', 'response_cost',
          'response_description', 'status', 'last_review', 'next_review', 'flags']
with open(dst, 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=fields, lineterminator='\n')
    w.writeheader()
    for i, r in enumerate(rows, 1):
        r['priority'] = i
        w.writerow({k: r[k] for k in fields})
print('as of %s' % asof)
print('%-3s %-5s %-11s %-6s %3s %3s %4s %-9s %-10s %s' % ('pri', 'id', 'category', 'owner', 'inh', 'res', 'cut%',
      'response', 'next rev', 'flags'))
for r in rows:
    print(('%-3d %-5s %-11s %-6s %3d %3d %4s %-9s %-10s %s' % (r['priority'], r['id'], r['category'],
          r['owner'] or '-', r['inherent'], r['residual'], r['reduced_pct'], r['response'] or '-',
          r['next_review'], r['flags'])).rstrip())
for flag in ('NO-OWNER', 'NO-RESPONSE', 'REVIEW-OVERDUE', 'ABOVE-TOLERANCE'):
    print('%-16s %d' % (flag, sum(1 for r in rows if flag in r['flags'])))
EOF
# Score and sort the register as of 2027-02-15, write register-scored-FAKE.csv and print the flagged risks
python3 score.py register-FAKE.csv register-scored-FAKE.csv 2027-02-15
)
```
```text
as of 2027-02-15
pri id    category    owner  inh res cut% response  next rev   flags
1   R-01  identity    pwalsh  20  16   20 mitigate  2027-03-31 ABOVE-TOLERANCE(12)
2   R-03  detection   -       16  16    0 -         2027-02-10 NO-OWNER NO-RESPONSE REVIEW-OVERDUE ABOVE-TOLERANCE(12)
3   R-02  identity    jdoe    20  15   25 mitigate  2027-02-01 REVIEW-OVERDUE ABOVE-TOLERANCE(12)
4   R-05  application jdoe    20  15   25 mitigate  2027-02-28 ABOVE-TOLERANCE(12)
5   R-06  data        jdoe    15  15    0 mitigate  2027-02-10 REVIEW-OVERDUE ABOVE-TOLERANCE(8)
6   R-04  data        dana    20  12   40 mitigate  2027-04-30 ABOVE-TOLERANCE(8)
7   R-07  data        dana    12   8   33 accept    2027-03-31
8   R-09  third-party dana     8   8    0 transfer  2027-05-31
9   R-08  device      jdoe     9   6   33 accept    2027-06-30
NO-OWNER         1
NO-RESPONSE      1
REVIEW-OVERDUE   3
ABOVE-TOLERANCE  6
```

Six of nine risks are above tolerance. R-03, the unmonitored scheduled tasks and services on portal01 where the intruder's task PortalSync and service PortalUpdater were found in November, is the worst entry in a different way: no owner, no response and an overdue review. Its score is not the problem; nobody is responsible for changing it. R-02 (svc-backup1, the backup job's account) and R-06 (untested backups) are overdue for review. The three risks inside tolerance are the two accepted ones and the one transferred to a vendor contract.

Residual means with the controls that run today, so ask of every drop which control produced it:

- R-01: since the portal reopened on November 6, its sign-in page asks every user for a security key ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)), so a password typed on a lookalike page no longer opens it. People without a key wait for one. Email and VPN don't ask for a key yet. The admin accounts that log in to the server portal01 itself, a separate sign-in, use a password plus an SMS code, and only from the IT VLAN. (This module calls them the portal admin accounts.) So a stolen password opens fewer doors than in November, but it still opens email and VPN. The keys for those are only planned and count for nothing yet, which is why the drop from 5 to 4 is small.
- R-02: svc-backup1 may log on only on the server backup01. The password rotation is still to come.
- R-05: the rebuilt portal no longer runs files from its upload folder, a condition for reopening in [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5). Whether the intruder came in that way is not established, so the likelihood drops by one step only. The patch cadence and the file integrity monitoring are still in progress and count for nothing yet.
- R-07 and R-08: the instrument PC sits on an isolated VLAN, and the laptops' disks are encrypted. Encryption doesn't stop anyone losing a laptop, so R-08 keeps its likelihood of 3 and only its impact drops.
- R-06 has no drop: a restore test that is planned restores nothing. Its hoped-for likelihood of 2 stands in the response column as a target.
- R-04 shows a cut of 40 percent, and the export approval step can't have produced it, because Joe is still building that step. Its likelihood stays at 4, with 3 as the target. The whole cut comes from the lower impact, 3 instead of 5. Keep that number in mind: Dana's own estimates test it later in this lesson.

How `score.py` does it: `csv.DictReader` reads each row as a dictionary keyed by the header names, and `int()` turns the text ratings into numbers. `Decimal` with `ROUND_HALF_UP` rounds the percentage cut the way you would by hand (R-08's 33.33 becomes 33); Python's own `round()` sends exact halves to the even number, so `round(2.5)` is 2. `dt.date.fromisoformat` turns `2027-02-10` into a date, so `<` compares calendar dates. The sort key `(-r['residual'], -r['inherent'], r['id'])` puts the highest residual first (the minus sign reverses a number's order), then breaks ties on inherent score and ID. The flag counts at the bottom use `in` on the flags text, which is why `ABOVE-TOLERANCE` also matches `ABOVE-TOLERANCE(12)`.

### Worked example: the spreadsheet copy

`to_xlsx.py` writes the scored register with a header row, a filter and flagged rows highlighted, then reads the cells back.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Write to_xlsx.py: saves the scored register as a spreadsheet with flagged rows highlighted, then reads the cells back
cat > to_xlsx.py <<'EOF'
"""Write the scored register to a spreadsheet for the people who live in Excel, then read it back.
openpyxl stamps the save time into the file, so we hash the cell values, not the file."""
import csv, hashlib, json, sys
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font, PatternFill
src, dst = sys.argv[1], sys.argv[2]
rows = list(csv.reader(open(src, newline='')))
wb = Workbook()
ws = wb.active
ws.title = 'Register FAKE'
for row in rows:
    ws.append([int(v) if v.isdigit() else v for v in row])
for cell in ws[1]:
    cell.font = Font(bold=True)
flag_col = rows[0].index('flags') + 1
amber = PatternFill('solid', start_color='FFE699', end_color='FFE699')
for r in range(2, ws.max_row + 1):
    if ws.cell(r, flag_col).value:
        for c in range(1, ws.max_column + 1):
            ws.cell(r, c).fill = amber
ws.freeze_panes = 'A2'
ws.auto_filter.ref = ws.dimensions
wb.properties.creator = 'pwalsh (FAKE)'
wb.save(dst)
back = load_workbook(dst).active
values = [[('' if v is None else v) for v in row] for row in back.iter_rows(values_only=True)]
flagged = sum(1 for row in values[1:] if row[flag_col - 1])
print('sheet %r, range %s, %d risks, %d highlighted' % (back.title, back.dimensions, len(values) - 1, flagged))
print('cell-value sha256', hashlib.sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest())
EOF
# Build register-FAKE.xlsx and print its sheet, range and a hash of the cell values (not of the file)
python3 to_xlsx.py register-scored-FAKE.csv register-FAKE.xlsx
# Hash the plain-text CSV itself: unlike the .xlsx file, its hash stays the same every run
sha256sum register-scored-FAKE.csv
)
```
```text
sheet 'Register FAKE', range A1:S10, 9 risks, 6 highlighted
cell-value sha256 d76399c1ceec69952960eb6e4cdf81f03672af8e93f1f3aac55af136e95a7a58
737d90c3890e504609ba98cabd7a6b3bfbea08f461fc6b5916909f0d4b15ad39  register-scored-FAKE.csv
```

The script prints a hash of the cell values rather than of the file, because openpyxl writes the save time into the file and the file hash changes on every save. The CSV is plain text, so its own sha256 is stable. That difference matters later, when the evidence record has to say which file it vouches for.

In the code, `Workbook()` starts an empty spreadsheet and `ws.append` adds one row per CSV line, turning digit-only text into numbers. `PatternFill` sets the amber background, `freeze_panes = 'A2'` keeps the header row visible while you scroll, and `auto_filter.ref` puts filter arrows on the whole used range. `load_workbook` reads the saved file back, and `iter_rows(values_only=True)` gives each row's cell values, which is what the hash covers. The save time openpyxl stamps goes into the `modified` field of `docProps/core.xml` inside the .xlsx, which is a zip file.

### Check your understanding

1. R-03 has the same residual score as R-01. Why is R-03 the more urgent governance problem, and what single change would let the rest of its row be filled in?
2. R-04 is rated 12 and the tolerance for research data is 8. Is the register saying R-04 is unacceptable, and who should decide what happens next?

## Risk treatment

### The problem

R-01, lookalike phishing for staff passwords, tops the register. Pat has four options and a board that will ask what each costs and what it buys.

### Four responses

**Risk treatment** is choosing and carrying out a response to a risk so that what remains is within tolerance, or is formally accepted. IR 8286 Rev. 1 lists four responses for negative risks:

- Accept: live with a risk that is within tolerance, and monitor it (**risk acceptance**). A risk above tolerance can still be accepted, but only as the documented, time-limited risk acceptance from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1), by someone with authority.
- **Risk mitigation** is applying controls that lower a risk's likelihood, its impact or both, until it is within tolerance.
- **Risk transfer** is shifting part of a risk's consequences to another party, usually by contract or insurance. **Cyber insurance** is the common example: a policy that pays some costs of a covered cyber event, such as forensics, notification or legal costs, above a deductible and up to a limit. IR 8286 Rev. 1 is blunt about the limit of transfer: some financial consequences can move, but others, like the loss of customer trust, cannot.
- **Risk avoidance** is stopping the activity that creates the risk. It is often the cleanest response on paper; IR 8286 Rev. 1 reminds you to count the cost of the lost opportunity.

### Putting money on it

Boards compare options in money. **Annualized loss expectancy (ALE)** is the expected loss from a risk over a year: the loss per event, called single loss expectancy, times the number of events expected per year. NIST IR 8286A Rev. 1 uses both terms.

A single ALE number hides how unsure the inputs are, which is the false precision [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1) warned about. So estimate each input as a range: low, likely and high. IR 8286A Rev. 1 covers three-point estimation and Monte Carlo simulation for this. A Monte Carlo simulation draws one possible year many times from those ranges (here from a triangular distribution: most often near likely, never below low or above high) and reports how the results spread.

You read that spread as percentiles, from [Baselines, anomalies and measurement](../15_Detection_engineering/15-02_baselines.md) (Lesson 15.2): sort the simulated years from cheapest to costliest and read off a position. P10 is one tenth of the way up, so nine years in ten cost more; P50 is the middle year; P90 is a bad year that only one year in ten is worse than. With 20,000 simulated years, P90 is the year at position 18,000, counting from 0. A P10 of 0 means more than one year in ten had no event at all.

### Worked example: four options for R-01

Pat and Dana estimated R-01's frequency and loss per event under each option. Mitigation is R-01's planned response from the register, security keys for email and VPN sign-ins, for portal01's admin accounts and for the portal users who still wait for one. Transfer is a cyber insurance policy. In this FAKE model, 60 percent of each loss is insurable (the rest, such as delayed research, is not); the policy pays that insurable part minus a $50,000 deductible for each event, up to $1,000,000 a year. On a likely $150,000 event it pays $40,000 (60 percent is $90,000, minus $50,000) and Northstar keeps $110,000. Avoidance ends every sign-in from outside Northstar's offices, so a password stolen by phishing can't be used from outside, and external partners lose the portal. Its $180,000 a year counts only the partners' lost work, not staff who can no longer work from outside, so the real price is higher.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Write the FAKE treatment options for R-01 (accept, mitigate, transfer...) with low, likely and high estimates
cat > options-R01-FAKE.json <<'EOF'
{"risk": "R-01", "seed": 20270215, "trials": 20000,
 "note": "FAKE estimates from pwalsh and dana; freq = events per year, loss = dollars per event, each as [low, likely, high]",
 "options": [
  {"name": "accept", "annual_cost": 0, "freq": [0.5, 1, 3], "loss": [40000, 150000, 600000],
   "not_in_numbers": "nothing changes; the risk stays far above tolerance"},
  {"name": "mitigate", "annual_cost": 22000, "freq": [0.05, 0.2, 0.5], "loss": [20000, 60000, 250000],
   "not_in_numbers": "rollout effort and user friction; the controls must actually operate"},
  {"name": "transfer", "annual_cost": 14000, "freq": [0.5, 1, 3], "loss": [40000, 150000, 600000],
   "insurance": {"insurable_share": 0.6, "deductible": 50000, "annual_limit": 1000000},
   "not_in_numbers": "insurer pays only insurable costs above the deductible; delayed research and partner trust stay with Northstar"},
  {"name": "avoid", "annual_cost": 180000, "freq": [0, 0, 0], "loss": [0, 0, 0],
   "not_in_numbers": "cost is lost grant work if external partners lose portal access (dana's estimate)"}]}
EOF
# Write treatment.py: compares the options by three-point ALE and a seeded simulation of many years
cat > treatment.py <<'EOF'
"""Compare treatment options for one risk with ranged estimates (teaching model, not a forecast).
Three-point ALE multiplies low, likely and high frequency by low, likely and high loss. The seeded
simulation draws a yearly rate and per-event losses from triangular ranges and sums a year many times.
Dollar results are rounded to the nearest 1,000: the inputs are guesses, so more digits would be false precision."""
import json, math, random, sys
from decimal import Decimal, ROUND_HALF_UP
cfg = json.load(open(sys.argv[1]))

def k(x):
    v = (Decimal(str(x)) / 1000).quantize(Decimal('1'), ROUND_HALF_UP) * 1000
    return '{:,}'.format(int(v))

def poisson(rng, lam):
    limit, n, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return n
        n += 1

def year(rng, opt):
    lo, mid, hi = opt['freq']
    events = poisson(rng, rng.triangular(lo, hi, mid))
    ins, paid, total = opt.get('insurance'), 0.0, 0.0
    for _ in range(events):
        lo, mid, hi = opt['loss']
        loss = rng.triangular(lo, hi, mid)
        if ins:
            claim = max(0.0, loss * ins['insurable_share'] - ins['deductible'])
            claim = min(claim, ins['annual_limit'] - paid)
            paid += claim
            loss -= claim
        total += loss
    return total

print('%s treatment options (FAKE inputs; teaching model; seed %d, %d simulated years)' % (cfg['risk'], cfg['seed'], cfg['trials']))
print('%-9s %9s %-29s %-29s %10s' % ('option', 'cost/yr', '3-point ALE low/likely/high', 'loss/yr P10 / P50 / P90', 'P50 total'))
for opt in cfg['options']:
    ale = [Decimal(str(f)) * Decimal(str(l)) for f, l in zip(opt['freq'], opt['loss'])]
    rng = random.Random(cfg['seed'])
    years = sorted(year(rng, opt) for _ in range(cfg['trials']))
    p10, p50, p90 = (years[int(cfg['trials'] * q)] for q in (0.1, 0.5, 0.9))
    print('%-9s %9s %-29s %-29s %10s' % (opt['name'], k(opt['annual_cost']), ' / '.join(k(a) for a in ale),
          ' / '.join(k(p) for p in (p10, p50, p90)), k(opt['annual_cost'] + p50)))
print('not in the numbers:')
for opt in cfg['options']:
    print('  %-9s %s' % (opt['name'], opt['not_in_numbers']))
EOF
# Compare R-01's treatment options and print cost, ALE range and simulated yearly loss for each
python3 treatment.py options-R01-FAKE.json
)
```
```text
R-01 treatment options (FAKE inputs; teaching model; seed 20270215, 20000 simulated years)
option      cost/yr 3-point ALE low/likely/high   loss/yr P10 / P50 / P90        P50 total
accept            0 20,000 / 150,000 / 1,800,000  0 / 317,000 / 915,000            317,000
mitigate     22,000 1,000 / 12,000 / 125,000      0 / 0 / 120,000                   22,000
transfer     14,000 20,000 / 150,000 / 1,800,000  0 / 189,000 / 523,000            203,000
avoid       180,000 0 / 0 / 0                     0 / 0 / 0                        180,000
not in the numbers:
  accept    nothing changes; the risk stays far above tolerance
  mitigate  rollout effort and user friction; the controls must actually operate
  transfer  insurer pays only insurable costs above the deductible; delayed research and partner trust stay with Northstar
  avoid     cost is lost grant work if external partners lose portal access (dana's estimate)
```

The three-point ALE for accepting runs from $20,000 to $1,800,000. The high end multiplies the worst frequency by the worst loss, a year that almost never happens; the simulation's bad year (P90) is $915,000.

- Accepting costs nothing up front and leaves a middle year of $317,000, more than the likely-times-likely $150,000, because both ranges stretch much further above "likely" than below it: the frequency range averages 1.5 events a year, not 1, and the loss range averages about $263,000 per event, not $150,000, so a typical simulated year lands above likely-times-likely.
- Mitigation costs $22,000; in most simulated years there is no event, so its P50 loss is 0, and its bad year is $120,000.
- Insurance lowers the middle year to $189,000 but leaves $203,000 in total, because most of each loss stays with Northstar.
- Avoidance costs $180,000 a year in lost grant work; that is Dana's single estimate, so the model shows it as certain when it is not.

The numbers point to mitigation, and the "not in the numbers" lines are part of the answer: mitigation works only if the controls actually operate, which is what [Policies and controls](27-02_policies.md) (Lesson 27.2) tests. The register should lower R-01's residual score when that is proven, not when the purchase order is signed.

Results are rounded to the nearest $1,000 because guessed inputs do not deserve more digits.

How `treatment.py` builds a year:

- `random.Random(cfg['seed'])` makes a random number generator that gives the same sequence every time it starts from the same seed, which is why your numbers match the captured ones. Every option starts from the same seed, so the options are compared on the same run of luck.
- `rng.triangular(lo, hi, mid)` draws one value from a triangular distribution, with the chance falling off in straight lines from likely toward low and high (Python's argument order is low, high, then the most likely value).
- Each simulated year draws an event rate from the frequency range; `poisson()` turns that rate into a whole number of events (a Poisson count: a rate of 1.5 gives 0, 1, 2 or more events, 1.5 on average); and each event draws its own loss from the loss range.
- The 20,000 yearly totals are sorted, and P10, P50 and P90 are the values at positions 2,000, 10,000 and 18,000 of the sorted list, counting from 0.

Real tools often use a PERT (beta) distribution or a lognormal loss instead of a triangle; IR 8286A Rev. 1 shows both the triangular and the weighted beta average.

The picture sets the four options from the worked example side by side: what each costs a year, its ranged loss, and what the numbers leave out.

![The four treatment options for R-01 from the worked example, as treatment.py printed them with seed 20270215 and 20,000 simulated years. Accept: no cost, three-point ALE 20,000 to 150,000 to 1,800,000 dollars, simulated loss P50 317,000 and P90 915,000, P50 total 317,000; the risk stays far above tolerance. Mitigate: 22,000 a year, ALE 1,000 to 12,000 to 125,000, P50 loss 0 and P90 120,000, P50 total 22,000; the controls must actually operate. Transfer: a 14,000 dollar premium, the same ALE as accepting, P50 loss 189,000 and P90 523,000, P50 total 203,000; the insurer pays only insurable costs above the deductible. Avoid: 180,000 a year, no loss, P50 total 180,000; the cost is lost grant work if partners lose portal access. P50 total is the yearly cost plus the middle simulated loss](assets/27-01-treatment.svg)

### Check your understanding

3. A colleague is confused that the three-point ALE for accepting R-01 tops out at $1,800,000 while the simulated P90 is $915,000. Explain why they differ and which the board should see.
4. Insurance lowers the likely yearly loss. Why does it still leave Northstar holding most of the loss in this model?

## Exceptions and business impact

### The problem

Some rules cannot be met on time. A lab instrument PC cannot run MFA; the hardware keys for portal01's admin accounts have not arrived. People ask for exceptions, and over months the exception file turns into a second, unreviewed register.

### Policy exceptions

A **policy exception** is an approved, time-limited permission to not meet a specific policy or standard requirement for a named asset, with a reason, an owner, compensating controls and an expiry date. The vulnerability exception from [Exceptions, retesting and closure](../18_Vulnerability_management/18-05_remediation-closure.md) (Lesson 18.5) is the same idea applied to one finding. Every exception is a risk acceptance in disguise, so it should point to a register entry with an owner. Northstar's FAKE rules: the approver is not the requester, a compensating control is named, an expiry date is set at most 180 days after approval, and the linked risk has an owner.

### Worked example: check the exceptions

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Write the FAKE policy exceptions (requester, approver, compensating control, approval and expiry dates)
cat > exceptions-FAKE.csv <<'EOF'
id,risk,requirement,asset,requester,approver,compensating_control,approved,expires
PE-2026-07,R-07,STD-IAM-04 MFA for every interactive login,lims-inst-pc04,dana,pwalsh,isolated VLAN reachable only from a jump host that requires MFA,2026-10-15,2027-03-31
PE-2026-09,R-02,STD-IAM-05 service account passwords rotated every 90 days,svc-backup1,jdoe,pwalsh,logon allowed only on backup01,2026-10-01,2027-01-31
PE-2026-11,R-05,STD-VUL-01 internet-facing apps patched within 30 days,portal01 web framework,jdoe,jdoe,,2026-11-20,2027-02-28
PE-2026-12,R-03,STD-LOG-04 alert on new scheduled tasks and services,portal01,jdoe,pwalsh,weekly manual review of the task list,2026-12-01,
PE-2027-01,R-01,STD-IAM-01 MFA for every portal administrator (phishing-resistant),portal01 admin accounts,jdoe,pwalsh,SMS codes and admin logins only from the IT VLAN,2027-01-10,2027-02-20
EOF
# Write exceptions.py: checks each exception against the exception rules and dates it as of one day
cat > exceptions.py <<'EOF'
"""Check FAKE policy exceptions against Northstar's FAKE exception rules as of one date:
the approver is not the requester; a compensating control is named; an expiry date is set, at most
180 days after approval; the linked risk is in the register and has an owner. Then date status."""
import csv, datetime as dt, json, sys
exc = list(csv.DictReader(open(sys.argv[1], newline='')))
reg = {r['id']: r for r in csv.DictReader(open(sys.argv[2], newline=''))}
asof = dt.date.fromisoformat(sys.argv[3])
counts = {'VALID': 0, 'EXPIRING': 0, 'EXPIRED': 0, 'INVALID': 0}
print('as of %s' % asof)
for e in exc:
    problems = []
    if e['approver'] == e['requester']:
        problems.append('self-approved by %s' % e['approver'])
    if not e['compensating_control']:
        problems.append('no compensating control named')
    risk = reg.get(e['risk'])
    if risk is None:
        problems.append('linked risk %s is not in the register' % e['risk'])
    elif not risk['owner']:
        problems.append('linked risk %s has no owner' % e['risk'])
    approved = dt.date.fromisoformat(e['approved'])
    if not e['expires']:
        problems.append('no expiry date (open-ended)')
        status = 'INVALID'
    else:
        expires = dt.date.fromisoformat(e['expires'])
        if (expires - approved).days > 180:
            problems.append('lasts %d days; the limit is 180' % (expires - approved).days)
        left = (expires - asof).days
        days = lambda n: '%d day%s' % (n, '' if n == 1 else 's')
        if left < 0:
            status, when = 'EXPIRED', 'expired %s (%s ago)' % (expires, days(-left))
        elif left <= 14:
            status, when = 'EXPIRING', 'expires %s (in %s)' % (expires, days(left))
        else:
            status, when = 'VALID', 'expires %s (in %s)' % (expires, days(left))
    if problems:
        status = 'INVALID'
    counts[status] += 1
    print('%-10s %-4s %-22s %-8s %s' % (e['id'], e['risk'], e['asset'][:22], status,
          when if e['expires'] else 'no expiry'))
    for p in problems:
        print('           - ' + p)
print(' '.join('%s=%d' % kv for kv in counts.items()))
json.dump({'asof': str(asof), 'counts': counts}, open('exceptions-result.json', 'w'))
EOF
# Check every exception against the rules and the scored register as of 2027-02-15
python3 exceptions.py exceptions-FAKE.csv register-scored-FAKE.csv 2027-02-15
)
```
```text
as of 2027-02-15
PE-2026-07 R-07 lims-inst-pc04         VALID    expires 2027-03-31 (in 44 days)
PE-2026-09 R-02 svc-backup1            EXPIRED  expired 2027-01-31 (15 days ago)
PE-2026-11 R-05 portal01 web framework INVALID  expires 2027-02-28 (in 13 days)
           - self-approved by jdoe
           - no compensating control named
PE-2026-12 R-03 portal01               INVALID  no expiry
           - linked risk R-03 has no owner
           - no expiry date (open-ended)
PE-2027-01 R-01 portal01 admin account EXPIRING expires 2027-02-20 (in 5 days)
VALID=1 EXPIRING=1 EXPIRED=1 INVALID=2
```

One exception is clean: the instrument PC's isolation stands in for MFA until March 31. The password-rotation exception for `svc-backup1` expired 15 days ago and the account still runs, so it is now an unapproved deviation, a finding for Joe and Pat. PE-2026-11 was approved by the person who asked for it and names no compensating control. PE-2026-12 never expires and points at R-03, which has no owner. PE-2027-01, the SMS codes for admin logins to the server portal01, ends in 5 days: someone must renew it as a new decision or the keys must arrive.

In `exceptions.py`, subtracting one date from another gives a `timedelta`, and its `.days` is the whole number of days between them: March 31 minus February 15 is 44. A negative number of days left means the date has passed, and the script prints it as days ago. An exception with any problem is INVALID whatever its dates say, which is why PE-2026-11 shows INVALID with 13 days left.

### When the account is the intruder's

Suppose the next request on Joe's desk asks for the same exception for `svc-backup2`: same rule, same reason, "the backup job would break." The name is one digit away from svc-backup1, and an intruder chooses such a name so that nobody looks twice. [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) found svc-backup2 on portal01 as an account the baseline doesn't have, and in [Windows and application artifacts](../17_Digital_forensics/17-04_windows-artifacts.md) (Lesson 17.4) it creates the task PortalSync. The intruder made it, so nobody at Northstar owns it and nobody can ask for an exception for it.

None of the answers in this section fits. Rotating its password, restricting it, giving it an owner or renewing its exception would all keep the intruder's account and tidy its paperwork. It is an incident:

- Stop, and call the incident lead the same day.
- Save the account's record and its sign-in log. Then disable the account and end its sessions. Disable it rather than delete it, because the account itself is evidence.
- Trace everything it did since November 3, 2026, and ask how it survived the cleanup.

So compare a name you don't recognize with the incident record before you give it a row in any register.

### Business impact analysis

The register says R-04 and R-06 have a residual impact of 3 and 5. Where did those numbers come from? A **business impact analysis (BIA)** is a structured estimate, made with the people who run a process, of what losing an asset or process would cost the organization: for how long it can be down, and what loss of availability, integrity or confidentiality would mean in money, mission and reputation. NIST IR 8286D (updated February 2025) notes that BIA was historically used for availability requirements and can be extended to the potential impacts of any type of loss, including confidentiality and integrity. A BIA gives the register's impact column a basis instead of a guess.

### Worked example: Dana's research data

Dana owns lims-samples and arctic-seq, the two systems with logged exports in November (9,930 and 48,211 rows). `bia.py` turns her FAKE ranges into ratings on a FAKE Northstar dollar scale, compares them with the register and writes the statement she can take to the board.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Write the data owner's FAKE business impact estimates (outage, integrity, disclosure in dollars) per asset
cat > bia-FAKE.json <<'EOF'
{"owner": "dana", "asof": "2027-02-15", "note": "FAKE business impact estimates by dana, in dollars as [low, likely, high]",
 "scale": [[250000, 5], [100000, 4], [25000, 3], [5000, 2], [0, 1]],
 "assets": [
  {"asset": "lims-samples", "process": "sample intake", "mtd_days": 3,
   "outage_per_day": [6000, 12000, 25000], "integrity": [15000, 40000, 90000],
   "disclosure": [20000, 120000, 300000], "register": {"R-04": "disclosure", "R-06": "outage"}},
  {"asset": "arctic-seq", "process": "the ARC-27 sequencing analysis", "mtd_days": 10,
   "outage_per_day": [1000, 3000, 8000], "integrity": [30000, 120000, 400000],
   "disclosure": [10000, 50000, 250000], "register": {"R-04": "disclosure", "R-06": "integrity"}}]}
EOF
# Write bia.py: turns the estimates into impact ranges and ratings, checks them against the register, states them plainly
cat > bia.py <<'EOF'
"""Turn a data owner's FAKE business impact estimates into impact ranges, an impact rating on
Northstar's FAKE dollar scale (rated on the likely value), a check against the register, and a plain statement."""
import csv, json, sys, textwrap
b = json.load(open(sys.argv[1]))
reg = {r['id']: r for r in csv.DictReader(open(sys.argv[2], newline=''))}

def usd(x):
    return '${:,}'.format(x)

def rating(x):
    return next(r for floor, r in b['scale'] if x >= floor)

for a in b['assets']:
    impacts = {'outage': [d * a['mtd_days'] for d in a['outage_per_day']],
               'integrity': a['integrity'], 'disclosure': a['disclosure']}
    print('%s (%s), owner %s, tolerable outage %d days' % (a['asset'], a['process'], b['owner'], a['mtd_days']))
    print('  %-11s %10s %10s %10s  rating' % ('loss type', 'low', 'likely', 'high'))
    for name, (lo, mid, hi) in impacts.items():
        print('  %-11s %10s %10s %10s  %d' % (name, usd(lo), usd(mid), usd(hi), rating(mid)))
    for rid, kind in a['register'].items():
        imp, bia = int(reg[rid]['res_impact']), rating(impacts[kind][1])
        print('  register %s residual impact %d vs BIA %s %d: %s' % (rid, imp, kind, bia,
              'consistent' if imp >= bia else 'REVIEW, the register rates it lower'))
    o, i, d = impacts['outage'], impacts['integrity'], impacts['disclosure']
    text = ('Statement: If %s is unavailable, %s stops. %s can tolerate %d days; an outage that long costs '
            'about %s to %s (likely %s). Corrupted records would cost %s to %s to rework. A disclosure could '
            'cost %s to %s; whether any notification duty applies is a question for rmorales.' % (
            a['asset'], a['process'], b['owner'], a['mtd_days'], usd(o[0]), usd(o[2]), usd(o[1]),
            usd(i[0]), usd(i[2]), usd(d[0]), usd(d[2])))
    print(textwrap.fill(text, 100, initial_indent='  ', subsequent_indent='  '))
EOF
# Print the business impact analysis for each asset, checked against the scored register
python3 bia.py bia-FAKE.json register-scored-FAKE.csv
)
```
```text
lims-samples (sample intake), owner dana, tolerable outage 3 days
  loss type          low     likely       high  rating
  outage         $18,000    $36,000    $75,000  3
  integrity      $15,000    $40,000    $90,000  3
  disclosure     $20,000   $120,000   $300,000  4
  register R-04 residual impact 3 vs BIA disclosure 4: REVIEW, the register rates it lower
  register R-06 residual impact 5 vs BIA outage 3: consistent
  Statement: If lims-samples is unavailable, sample intake stops. dana can tolerate 3 days; an
  outage that long costs about $18,000 to $75,000 (likely $36,000). Corrupted records would cost
  $15,000 to $90,000 to rework. A disclosure could cost $20,000 to $300,000; whether any
  notification duty applies is a question for rmorales.
arctic-seq (the ARC-27 sequencing analysis), owner dana, tolerable outage 10 days
  loss type          low     likely       high  rating
  outage         $10,000    $30,000    $80,000  3
  integrity      $30,000   $120,000   $400,000  4
  disclosure     $10,000    $50,000   $250,000  3
  register R-04 residual impact 3 vs BIA disclosure 3: consistent
  register R-06 residual impact 5 vs BIA integrity 4: consistent
  Statement: If arctic-seq is unavailable, the ARC-27 sequencing analysis stops. dana can tolerate
  10 days; an outage that long costs about $10,000 to $80,000 (likely $30,000). Corrupted records
  would cost $30,000 to $400,000 to rework. A disclosure could cost $10,000 to $250,000; whether any
  notification duty applies is a question for rmorales.
```

The BIA caught an error. R-04's residual impact was lowered to 3 on the strength of the export approval step. An approval step makes an unapproved export less likely; it does not make a disclosure of lims-samples cheaper. Dana's likely disclosure cost of $120,000 rates 4, so R-04's residual impact should be 4, not 3, and its residual score 16 (today's likelihood of 4 times 4). Once the approval step runs and evidence shows it working, the target is 12 (3 times 4), which is still above the line of 8. The statement also ends where a security team's job ends: whether any notification duty applies is a question for Rosa Morales (`rmorales`), Northstar's counsel. This lesson is not legal advice.

In `bia.py`, `next(r for floor, r in b['scale'] if x >= floor)` walks the scale from the top and returns the rating of the first floor the value reaches: $120,000 passes $100,000 first, so it rates 4. The check calls the register consistent when its rating is at least the BIA's, and asks for review only when the register rates a loss lower than the data owner does.

### Worked example: the evidence record

Module 27 records every review in one evidence format; [Policies and controls](27-02_policies.md) (Lesson 27.2) explains each field. `evidence.py` writes `EV-271-01.json` for this review, citing the SP 800-53 controls RA-3 and RA-7 and the CSF outcomes from a pinned NIST extract.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Write the extract of NIST SP 800-53 controls the evidence record cites
cat > nist-extract.json <<'EOF'
{
 "note": "Extract from sp800-53-r5.2.0-subset.json (sha256 0ed633a963481322), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "5.2.0",
 "items": [
  {
   "id": "ra-3",
   "label": "RA-3",
   "family": "ra",
   "title": "Risk Assessment",
   "enhancement_of": null,
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH",
    "PRIVACY"
   ]
  },
  {
   "id": "ra-7",
   "label": "RA-7",
   "family": "ra",
   "title": "Risk Response",
   "enhancement_of": null,
   "baselines": [
    "LOW",
    "MODERATE",
    "HIGH",
    "PRIVACY"
   ]
  },
  {
   "id": "pm-9",
   "label": "PM-9",
   "family": "pm",
   "title": "Risk Management Strategy",
   "enhancement_of": null,
   "baselines": [
    "PRIVACY"
   ]
  }
 ]
}
EOF
# Write the extract of NIST CSF 2.0 outcomes the evidence record cites
cat > csf-extract.json <<'EOF'
{
 "note": "Extract from csf-2.0-subset.json (sha256 25aab57a6925e850), built from NIST OSCAL content, oscal-content release v1.6.0. Public domain NIST text, selected and reformatted.",
 "source_version": "1.2.1",
 "items": [
  {
   "id": "GV.RM-02",
   "function": "GV",
   "category": "GV.RM",
   "statement": "Risk appetite and risk tolerance statements are established, communicated, and maintained"
  },
  {
   "id": "ID.RA-06",
   "function": "ID",
   "category": "ID.RA",
   "statement": "Risk responses are chosen, prioritized, planned, tracked, and communicated"
  }
 ]
}
EOF
# Write evidence.py: writes evidence record EV-271-01 for the register review and prints a repeatable view of it
cat > evidence.py <<'EOF'
"""Write evidence record EV-271-01 (FAKE) for the February register review, in the Module 27 format.
Volatile values (real time, OS user, the .xlsx file hash) go into the file; the printed view replaces them
with '<set at run time>' so the output is repeatable."""
import csv, datetime as dt, getpass, hashlib, json, sys
import openpyxl
VOLATILE = '<set at run time>'
sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
nist = {c['label']: c['title'] for c in json.load(open('nist-extract.json'))['items']}
csf = {c['id']: c['statement'] for c in json.load(open('csf-extract.json'))['items']}
reg = list(csv.DictReader(open('register-scored-FAKE.csv', newline='')))
exc = json.load(open('exceptions-result.json'))
count = lambda flag: sum(1 for r in reg if flag in r['flags'])
rec = {
 'evidence_id': 'EV-271-01',
 'control': 'RA-3 %s; RA-7 %s (NIST SP 800-53 %s)' % (nist['RA-3'], nist['RA-7'], '5.2.0'),
 'objective': 'Every register entry has an owner, a response and a current review date, '
              'and residual risk above tolerance is reported (CSF 2.0 GV.RM-02, ID.RA-06).',
 'scope': {'system': 'Northstar risk register (FAKE)', 'population': '%d risks, %d policy exceptions' % (
           len(reg), sum(exc['counts'].values())), 'period': 'as of %s' % exc['asof']},
 'collected_utc': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
 'collected_by': getpass.getuser(),
 'tool': {'name': 'score.py, to_xlsx.py, exceptions.py (Lesson 27.1)', 'version': 'Python %d.%d.%d, openpyxl %s' % (
          sys.version_info[:3] + (openpyxl.__version__,))},
 'command': 'python3 score.py register-FAKE.csv register-scored-FAKE.csv 2027-02-15; '
            'python3 to_xlsx.py register-scored-FAKE.csv register-FAKE.xlsx; '
            'python3 exceptions.py exceptions-FAKE.csv register-scored-FAKE.csv 2027-02-15',
 'outputs': [{'file': 'register-scored-FAKE.csv', 'sha256': sha('register-scored-FAKE.csv')},
             {'file': 'register-FAKE.xlsx', 'sha256': sha('register-FAKE.xlsx'), 'note': 'this saved copy only'}],
 'result': {'risks': len(reg), 'above_tolerance': count('ABOVE-TOLERANCE'), 'no_owner': count('NO-OWNER'),
            'review_overdue': count('REVIEW-OVERDUE'), 'exceptions': exc['counts']},
 'exceptions': [{'id': 'EVX-271-01', 'item': 'R-03', 'justification': 'no owner, so nobody can review or treat it',
                 'compensating_control': 'pwalsh tracks it on the weekly security agenda',
                 'expires': '2027-02-26'}],
 'limits': ['likelihood and impact are estimates on 1-to-5 scales, not measurements',
            'loss figures are FAKE inputs and the simulation is a teaching model',
            'the register holds only risks someone wrote down'],
 'reviewer': {'name': 'pwalsh', 'decision': 'accepted with findings', 'signed_utc': '2027-02-15T17:00:00Z'}}
json.dump(rec, open('EV-271-01.json', 'w'), indent=1)
view = json.loads(json.dumps(rec))
view['collected_utc'] = view['collected_by'] = VOLATILE
view['outputs'][1]['sha256'] = VOLATILE
print(json.dumps(view, indent=1))
EOF
# Write the evidence record and print it (run-time values shown as <set at run time>)
python3 evidence.py
)
```
```text
{
 "evidence_id": "EV-271-01",
 "control": "RA-3 Risk Assessment; RA-7 Risk Response (NIST SP 800-53 5.2.0)",
 "objective": "Every register entry has an owner, a response and a current review date, and residual risk above tolerance is reported (CSF 2.0 GV.RM-02, ID.RA-06).",
 "scope": {
  "system": "Northstar risk register (FAKE)",
  "population": "9 risks, 5 policy exceptions",
  "period": "as of 2027-02-15"
 },
 "collected_utc": "<set at run time>",
 "collected_by": "<set at run time>",
 "tool": {
  "name": "score.py, to_xlsx.py, exceptions.py (Lesson 27.1)",
  "version": "Python 3.12.3, openpyxl 3.1.2"
 },
 "command": "python3 score.py register-FAKE.csv register-scored-FAKE.csv 2027-02-15; python3 to_xlsx.py register-scored-FAKE.csv register-FAKE.xlsx; python3 exceptions.py exceptions-FAKE.csv register-scored-FAKE.csv 2027-02-15",
 "outputs": [
  {
   "file": "register-scored-FAKE.csv",
   "sha256": "737d90c3890e504609ba98cabd7a6b3bfbea08f461fc6b5916909f0d4b15ad39"
  },
  {
   "file": "register-FAKE.xlsx",
   "sha256": "<set at run time>",
   "note": "this saved copy only"
  }
 ],
 "result": {
  "risks": 9,
  "above_tolerance": 6,
  "no_owner": 1,
  "review_overdue": 3,
  "exceptions": {
   "VALID": 1,
   "EXPIRING": 1,
   "EXPIRED": 1,
   "INVALID": 2
  }
 },
 "exceptions": [
  {
   "id": "EVX-271-01",
   "item": "R-03",
   "justification": "no owner, so nobody can review or treat it",
   "compensating_control": "pwalsh tracks it on the weekly security agenda",
   "expires": "2027-02-26"
  }
 ],
 "limits": [
  "likelihood and impact are estimates on 1-to-5 scales, not measurements",
  "loss figures are FAKE inputs and the simulation is a teaching model",
  "the register holds only risks someone wrote down"
 ],
 "reviewer": {
  "name": "pwalsh",
  "decision": "accepted with findings",
  "signed_utc": "2027-02-15T17:00:00Z"
 }
}
```

The printed view replaces the run time, the account that ran it and the .xlsx file hash with `<set at run time>`; the file itself holds the real values. The CSV hash is stable and matches the earlier `sha256sum`. Pat's sign-off time is FAKE scenario time. R-03 appears as the record's own exception: the review cannot fully cover a risk nobody owns. `evidence.py` reads files the earlier blocks wrote (`register-scored-FAKE.csv`, `register-FAKE.xlsx` and `exceptions-result.json`), so run those first; a missing one stops it with a `FileNotFoundError` traceback. `exceptions-result.json` holds the counts from the last exception check you ran, so rerun the February 15 check before this block if you have run it for another date.

### Check your understanding

5. PE-2026-09 was valid when approved, yet svc-backup1 is now a finding. Explain to the account's owner why, and the two ways to fix it.
6. R-04's residual impact is 3 in the register and 4 in the BIA. Explain to the register's author what they confused and which number the board should see.
7. A colleague wants to treat svc-backup2 like svc-backup1: rotate the password and renew the exception. Explain what is different and what happens instead.

## Common mistakes

**Registers without owners.** An entry with no owner gets no decision. Name the owner when the risk is written down, not at the next audit.

**Treating a purchase as a treatment.** A control lowers residual risk when it operates, not when it is bought. Rate it down after evidence shows it working.

**Single-number loss estimates.** One ALE figure hides the uncertainty in every input. Give low, likely and high, and round to what the inputs can support.

**Exceptions with no end.** An exception without an expiry or a compensating control is a permanent, unreviewed risk acceptance. Renewal is a new decision.

**Assuming insurance moves the whole risk.** A policy pays some costs above a deductible and within its terms. Delayed work and lost trust stay with you.

## Try it

This exercise takes about 50 minutes. Every part runs in `~/m27lab/register`, the folder the worked examples filled, and uses their files: `register-scored-FAKE.csv`, `score.py`, `exceptions.py`, `exceptions-FAKE.csv`, `treatment.py` and `options-R01-FAKE.json`. If one is missing, rerun the worked examples' blocks in order, from "Score the register" on. No part needs openpyxl, sudo or the network. Every date is passed on the command line and each block sets `TZ=UTC`, so your own time zone does not change the results.

**Part 1: The exceptions two weeks later**

Purpose: see how an exception's status moves with the calendar, and what an expiry means for the people still relying on it.

Do: run the exception check as of March 1, 2027. `grep -v '^           - '` drops the indented problem lines, so you see one line per exception and the counts.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Check the exceptions as of 2027-03-01; grep -v drops the indented problem lines, leaving one line each and the counts
python3 exceptions.py exceptions-FAKE.csv register-scored-FAKE.csv 2027-03-01 | grep -v '^           - '
)
```
```text
as of 2027-03-01
PE-2026-07 R-07 lims-inst-pc04         VALID    expires 2027-03-31 (in 30 days)
PE-2026-09 R-02 svc-backup1            EXPIRED  expired 2027-01-31 (29 days ago)
PE-2026-11 R-05 portal01 web framework INVALID  expired 2027-02-28 (1 day ago)
PE-2026-12 R-03 portal01               INVALID  no expiry
PE-2027-01 R-01 portal01 admin account EXPIRED  expired 2027-02-20 (9 days ago)
VALID=1 EXPIRING=0 EXPIRED=2 INVALID=2
```

Expected: the output above. Compare it with the February 15 run in the worked example: which exceptions changed status, and what does that mean for the portal admin accounts?

If it differs: `No such file or directory` means a file from the worked examples is missing; rerun them. Running the block twice prints the same lines. One side effect: `exceptions.py` always writes `exceptions-result.json`, so this run replaces the February 15 counts with the March 1 counts. Rerun the worked example "Check the exceptions" before you rerun the evidence-record block, or EV-271-01 will report March 1.

**Part 2: A cheaper insurance quote**

Purpose: decide whether a lower premium is a better treatment once you count what the policy stops paying.

Do: the insurer offers a $9,000 premium with a $150,000 deductible. The block writes a labeled copy, `options-R01-deductible-FAKE.json`, with those two values changed, leaves `options-R01-FAKE.json` as it was, and reruns `treatment.py` on the copy. `grep -E` keeps only the header, accept and transfer lines.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Run the Python below: copy R-01's options with the transfer premium set to $9,000 and the deductible to $150,000
python3 - <<'EOF'
import json
cfg = json.load(open('options-R01-FAKE.json'))
for opt in cfg['options']:
    if opt['name'] == 'transfer':
        opt['insurance']['deductible'] = 150000
        opt['annual_cost'] = 9000
json.dump(cfg, open('options-R01-deductible-FAKE.json', 'w'))
EOF
# Rerun the comparison on the copy; grep -E keeps only the header, accept and transfer lines
python3 treatment.py options-R01-deductible-FAKE.json | grep -E '^(option|accept|transfer)'
)
```
```text
option      cost/yr 3-point ALE low/likely/high   loss/yr P10 / P50 / P90        P50 total
accept            0 20,000 / 150,000 / 1,800,000  0 / 317,000 / 915,000            317,000
transfer      9,000 20,000 / 150,000 / 1,800,000  0 / 283,000 / 778,000            292,000
```

Expected: the output above. Compare the transfer line's P50 total with accepting ($317,000) and with the $14,000 policy in the worked example ($203,000). Is the cheaper policy worth buying?

If it differs: the copy is rebuilt from `options-R01-FAKE.json` on every run, so rerunning is safe. Different numbers mean that file was changed; rerun the worked example "Four options for R-01", which rewrites it, then this block.

**Part 3: Score the vendor risks**

Purpose: score new entries and read the flags that a score alone does not show. No response runs yet, so no residual score is lower than its inherent one.

Do: the vendor review adds three FAKE risks. The block writes them to `register-vendors-FAKE.csv` and scores them as of February 15 into a separate scored file, so the main register is untouched.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the register lab folder ~/m27lab/register
cd ~/m27lab/register
# Write three FAKE third-party and data risks in the same register format
cat > register-vendors-FAKE.csv <<'EOF'
id,description,category,owner,likelihood,impact,res_likelihood,res_impact,response,response_cost,response_description,status,last_review,next_review
R-10,Portal hosting provider staff can reach portal01 disks,third-party,pwalsh,2,5,2,5,mitigate,5000,contract clause and access logging (target: impact 4),planned,2027-02-12,2027-05-31
R-11,LIMS vendor support account shared by several engineers,third-party,,3,4,3,4,,,,open,2027-02-12,2027-02-14
R-12,Participant contact list kept in a spreadsheet on a shared drive,data,dana,3,4,3,4,mitigate,1000,move to the LIMS and delete the copy (target: likelihood 2),planned,2027-02-12,2027-03-15
EOF
# Score and flag the new risks with the same score.py, as of 2027-02-15
python3 score.py register-vendors-FAKE.csv register-vendors-scored-FAKE.csv 2027-02-15
)
```
```text
as of 2027-02-15
pri id    category    owner  inh res cut% response  next rev   flags
1   R-11  third-party -       12  12    0 -         2027-02-14 NO-OWNER NO-RESPONSE REVIEW-OVERDUE
2   R-12  data        dana    12  12    0 mitigate  2027-03-15 ABOVE-TOLERANCE(8)
3   R-10  third-party pwalsh  10  10    0 mitigate  2027-05-31
NO-OWNER         1
NO-RESPONSE      1
REVIEW-OVERDUE   1
ABOVE-TOLERANCE  1
```

Expected: the output above. Which entry needs attention first, and why does a score inside tolerance not settle R-11?

If it differs: the block rewrites the vendor file on every run (`cat >`, not `>>`), so rerunning is safe. A `ValueError` traceback means a line of the CSV was changed; rerun the block as written.

**Part 4: Renew or refuse the portal admin exception**

Purpose: practice the approver's decision and write it down. PE-2027-01 (SMS codes for the admin accounts that log in to the server portal01) ends on February 20, and their hardware keys have not arrived. The portal's own sign-in page isn't part of this exception: it already asks everyone for a key.

Do: as `pwalsh` on February 15, write three or four sentences that renew or refuse PE-2027-01. Say: approve or deny, and why; the compensating control, and whether it really covers the risk; the new expiry date (at most 180 days after the new approval) and what must happen by then; and the register entry it links to, with its owner. Then check a renewal against Northstar's rules. The block works in a `try-it` subfolder, so the worked example's files, including `exceptions-result.json`, stay as they are. It copies the exception file to a labeled copy, appends one renewal row (PE-2027-02: requested by Joe, approved by Pat on February 16, the same compensating control, expiring April 30, 2027) and checks the copy as of February 21, the day after the old exception ends.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the folder try-it inside the register folder and work in it
mkdir -p ~/m27lab/register/try-it && cd ~/m27lab/register/try-it
# Copy the exceptions file here, so the original stays as it was
cp ../exceptions-FAKE.csv exceptions-renewal-FAKE.csv
# Append (>>) a renewal of the portal admin exception as a new row PE-2027-02
cat >> exceptions-renewal-FAKE.csv <<'EOF'
PE-2027-02,R-01,STD-IAM-01 MFA for every portal administrator (phishing-resistant),portal01 admin accounts,jdoe,pwalsh,SMS codes and admin logins only from the IT VLAN,2027-02-16,2027-04-30
EOF
# Check the exceptions, renewal included, as of 2027-02-21
python3 ../exceptions.py exceptions-renewal-FAKE.csv ../register-scored-FAKE.csv 2027-02-21
)
```
```text
as of 2027-02-21
PE-2026-07 R-07 lims-inst-pc04         VALID    expires 2027-03-31 (in 38 days)
PE-2026-09 R-02 svc-backup1            EXPIRED  expired 2027-01-31 (21 days ago)
PE-2026-11 R-05 portal01 web framework INVALID  expires 2027-02-28 (in 7 days)
           - self-approved by jdoe
           - no compensating control named
PE-2026-12 R-03 portal01               INVALID  no expiry
           - linked risk R-03 has no owner
           - no expiry date (open-ended)
PE-2027-01 R-01 portal01 admin account EXPIRED  expired 2027-02-20 (1 day ago)
PE-2027-02 R-01 portal01 admin account VALID    expires 2027-04-30 (in 68 days)
VALID=2 EXPIRING=0 EXPIRED=2 INVALID=2
```

Expected: your decision names all four items. In the output, read the PE-2027-01 and PE-2027-02 lines and the counts line. The tool checks only the written rules; whether SMS codes are good enough is your judgment.

If it differs: the block starts from a fresh copy on every run (`cp`, then one `>>`), so rerunning does not add a second row. If PE-2027-02 shows INVALID, read the problem line under it. If `cp` fails, rerun the worked examples first.

**Part 5: One paragraph for the audit committee**

Purpose: turn Dana's BIA and the tolerance line into a statement the board can act on.

Do: no command. Using the lims-samples lines of the BIA output and the register, write three sentences about R-04 for the audit committee: its corrected residual score against the research-data tolerance, the likely and high disclosure cost from Dana's estimates, and the decision you need and from whom. Do not say whether any law applies; say who answers that.

Expected: three sentences a board member could act on without the spreadsheet, with every number traceable to an output in this lesson.

If it differs: if you can't find a number, rerun the worked example "Dana's research data" and read its lims-samples lines.

## Summary

- A risk register lists each risk with its rating, response, owner, status and review dates. A finding in a report is not a decision until it is in the register with an owner.
- The risk owner is accountable and has authority to act; the owner is often not the control operator.
- Risk appetite is the board's broad statement; risk tolerance is the measurable line residual risk is checked against.
- Treatment means mitigate, transfer, avoid or accept. Transfer moves only some consequences; avoidance costs the lost opportunity; acceptance above tolerance needs a documented decision.
- Estimate loss as ranges, compare options on cost plus remaining loss, and round to what the inputs support.
- A policy exception is a dated, approved deviation with a compensating control; expired or open-ended exceptions are unapproved risk.
- A business impact analysis gives impact ratings a basis, and can show the register is wrong.
- Every review ends with an evidence record that says what was checked, by whom and with what.

### Key terms

- **Risk register:** a maintained list of an organization's identified risks, one entry per risk, recording at least the risk, its rating, its response and its owner.
- **Risk owner:** the person accountable for a risk, with authority to decide its treatment and answer for its status.
- **Risk appetite:** the amount and type of risk an organization is willing to take to meet its objectives, set by its leaders.
- **Risk tolerance:** the measurable limit on how far a specific risk may go after treatment.
- **Risk treatment:** choosing and carrying out a response to a risk so that what remains is within tolerance or formally accepted.
- **Risk mitigation:** applying controls that lower a risk's likelihood, its impact or both.
- **Risk transfer:** shifting part of a risk's consequences to another party, usually by contract or insurance.
- **Cyber insurance:** an insurance policy that pays some costs of a covered cyber event above a deductible and up to a limit.
- **Risk avoidance:** stopping the activity that creates a risk.
- **Annualized loss expectancy (ALE):** the expected loss from a risk over one year: loss per event times expected events per year.
- **Policy exception:** an approved, time-limited permission to not meet a specific policy or standard requirement for a named asset, with a reason, owner, compensating controls and expiry.
- **Business impact analysis (BIA):** a structured estimate, made with the people who run a process, of what losing an asset or process would cost in availability, integrity and confidentiality terms.

## Check your answers

1. **Nobody owns it.** R-01 has an owner and a planned response, so it is moving. R-03 has neither, so nothing will change its score, and its review is already overdue. Naming an owner lets that person choose the response, cost it and set the next review.
2. **No, it says R-04 is above the line.** Above tolerance means action or a decision is required. Dana, as risk owner, chooses more mitigation or asks someone with authority for a documented risk acceptance with an end date.
3. **The extremes rarely happen together.** The three-point high multiplies the worst frequency by the worst loss in every event. The simulation mixes values across many years, so its P90 is a realistic bad year. Show the board the P50 and P90, with the inputs and the word "estimate."
4. **Only the insurable part above the deductible is paid.** In this model the policy pays 60 percent of each loss minus a $50,000 deductible per event, so on a likely $150,000 event it pays $40,000 and Northstar keeps $110,000. The uninsurable 40 percent and the deductible stay with Northstar: delayed research and partner trust have no claim form.
5. **It expired on January 31.** After expiry, nothing approves the deviation, so it is a finding. Either rotate the password and restrict the account, or make a new, dated exception decision with Pat's approval. Both work because svc-backup1 is Northstar's own account with a job to do.
6. **Likelihood and impact.** The approval step lowers the chance of an unapproved export, not the cost of a disclosure. The board should see 4 for impact, backed by Dana's BIA, which puts R-04's residual score at 16 today. The 12 is a target until the approval step runs.
7. **The intruder made svc-backup2.** An exception, an owner or a rotated password would only keep it. Call the incident lead the same day, save its record and sign-in log, disable it, end its sessions, trace its use since November 3 and ask how it survived the cleanup.

**Try it answers.**

1. The run printed `PE-2027-01 R-01 portal01 admin account EXPIRED  expired 2027-02-20 (9 days ago)` and `VALID=1 EXPIRING=0 EXPIRED=2 INVALID=2`. **The portal admin accounts have run on SMS codes without approval for nine days.** PE-2026-11 has also passed its date, but it was never valid. The fix is a renewal decision or the hardware keys, recorded before the date, not after.
2. The run printed `transfer      9,000` with `0 / 283,000 / 778,000` and a P50 total of `292,000`, against `317,000` for accepting. **No: it is cheaper, but it buys much less.** An event reaches this policy only when its loss passes $250,000 (60 percent of $250,000 is the $150,000 deductible), and a little over half of the losses in the $40,000 to $600,000 range stay below that. The $14,000 policy left a P50 total of $203,000, so $5,000 more premium takes about $89,000 off the middle year.
3. The run printed `1   R-11  third-party -       12  12    0 -         2027-02-14 NO-OWNER NO-RESPONSE REVIEW-OVERDUE` and `ABOVE-TOLERANCE  1`. **R-11, the shared vendor support account, has no owner, no response and a passed review date.** Its score of 12 is at the third-party line, not above it, but tolerance does not make ownership optional: an unowned risk at the limit today has no one watching it tomorrow. R-12 scores the same 12 and is above its line of 8, because it concerns research data. Dana owns it and has a dated plan, so it is moving; until the list is out of the shared drive she still needs a decision on the gap.
4. Sample decision: **renewed as a new, shorter decision, not extended.** "I approve PE-2027-02 for the portal01 admin accounts until April 30, 2027. SMS codes are not phishing-resistant, so the real protection is that admin logins come only from the IT VLAN. It links to R-01, owned by Pat, whose residual score of 16 stays above tolerance until the hardware keys are in use. If the keys are not in use by April 30, the exception ends and the decision goes to the audit committee." Refusing is also sound if you say what replaces it, such as stopping admin logins from outside the IT VLAN entirely. Compare the PE-2027-02 line in the output with your decision: the tool checks the approver, the compensating control, the 180-day limit and the linked risk's owner, and nothing about whether SMS codes are adequate.
5. Sample: "R-04, research data exported without approval, is rated 16 after Dana's impact review, twice the board's tolerance of 8 for research data; the export approval step Joe is building should bring it to 12. Dana estimates a disclosure from lims-samples would likely cost $120,000 and could cost $300,000. As risk owner she asks the committee to choose between funding more mitigation and a documented, time-limited acceptance; whether any notification duty would apply is a question for Rosa, Northstar's counsel."

## Sources and further reading

Sources checked as of November 19, 2026 (Module 27 review; first checked November 7, 2026). Northstar's register, estimates, exceptions, BIA and evidence record are made-up teaching data, and the scripts are teaching models.

- U.S. Office of Personnel Management, Office of the Inspector General, [Federal Information Security Management Act Audit FY 2014, Report No. 4A-CI-00-14-016](https://www.oversight.gov/sites/default/files/oig-reports/OPM/federal-information-security-management-act-audit-fy-2014-4a-ci-00-14-016_0.pdf) (November 12, 2014): 11 of 47 systems without a current, valid authorization, the recommendation to consider shutting them down, and the governance finding downgraded to a significant deficiency for FY 2014.
- Michael R. Esser, OPM Assistant Inspector General for Audits, [Statement before the House Committee on Oversight and Government Reform, "OPM: Data Breach"](https://docs.house.gov/meetings/GO/GO00/20150616/103617/HHRG-114-GO00-Wstate-EsserM-20150616.pdf) (June 16, 2015): the material weakness reported from FY 2007 through FY 2013, no systems shut down, and no major application requiring PIV authentication.
- U.S. Air Force (DoD News), [OPM acts to protect federal workers, others from cyber threats](https://www.af.mil/News/Article-Display/Article/608580/opm-acts-to-protect-federal-workers-others-from-cyber-threats/) (July 14, 2015): 4.2 million personnel records and 21.5 million Social Security numbers from background investigation databases.
- U.S. House Committee on Oversight and Government Reform, [Committee Releases Year-Long Investigative Report on OPM Data Breaches](https://oversight.house.gov/release/committee-releases-year-long-investigative-report-opm-data-breaches) (September 7, 2016): the key finding that OPM leadership failed to heed repeated Inspector General recommendations.
- NIST, [IR 8286 Rev. 1, Integrating Cybersecurity and Enterprise Risk Management (ERM)](https://csrc.nist.gov/pubs/ir/8286/r1/final) (December 2025, supersedes the October 2020 original): register fields, risk owner, risk appetite and tolerance, and the accept, transfer, mitigate and avoid responses.
- NIST, [IR 8286A Rev. 1, Identifying and Estimating Cybersecurity Risk for Enterprise Risk Management](https://csrc.nist.gov/pubs/ir/8286/a/r1/final) (December 2025): single and annualized loss expectancy, three-point estimation (triangular and beta averages) and Monte Carlo simulation.
- Python Software Foundation, [random: Generate pseudo-random numbers](https://docs.python.org/3.12/library/random.html) (Python 3.12): `random.Random(seed)` and `triangular(low, high, mode)`, used by `treatment.py`.
- NIST, [IR 8286D, Using Business Impact Analysis to Inform Risk Prioritization and Response](https://csrc.nist.gov/pubs/ir/8286/d/upd1/final) (update 1, February 26, 2025): BIA extended from availability to any type of loss, including confidentiality and integrity.
- NIST, [SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (Release 5.2.0, August 27, 2025) and [The NIST Cybersecurity Framework (CSF) 2.0](https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final) (February 26, 2024): RA-3, RA-7, GV.RM-02 and ID.RA-06, quoted from NIST's OSCAL content, [oscal-content release v1.6.0](https://github.com/usnistgov/oscal-content/releases/tag/v1.6.0) (October 22, 2026).

---

[Module 27 overview](00_Module_overview.md)

Next: [Policies and controls](27-02_policies.md) (Lesson 27.2)
