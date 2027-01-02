# Lesson 28.1: Tickets, collaboration and runbooks

Module 28: Professional practice and portfolio · about 90 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On the morning of February 28, 2017, Amazon's S3 team was debugging a slow billing system in the US-EAST-1 region. An authorized team member, following an established playbook, ran a command meant to remove a small number of servers from one subsystem. In AWS's own words, "one of the inputs to the command was entered incorrectly." The command removed far more servers than intended, including servers that supported two other S3 subsystems in the region: the index subsystem, which tracks the metadata and location of every object, and the placement subsystem, which allocates new storage. Both needed a full restart, and S3 in the region could not serve requests while they restarted. Services built on S3 failed with it, among them the S3 console, new EC2 instance launches, EBS volumes that needed snapshot data and AWS Lambda. AWS's timeline runs from 9:37 AM PST, when the command ran, to 1:54 PM PST, when the placement subsystem finished recovering and S3 was operating normally again.

Read AWS's summary for what changed afterward. AWS did not answer with a reminder to type carefully. It changed the tool so it removes capacity more slowly and refuses to take a subsystem below its minimum required capacity, and it began auditing other operational tools for similar safety checks. The person followed the procedure; the procedure had no guard.

Northstar is far smaller, but the same lesson applies. In March 2027, Pat Walsh (`pwalsh`) asks Jordan Lee (`jlee`) to hand their access-review work to Ana Vega (`avega`), a junior analyst who joined on March 1, and to write down Northstar's on-call rotation, which so far has run on habit. This lesson builds the pieces that make that safe: tickets with a shared meaning of done, a shift handoff, a runbook with a guard, and a rotation with an escalation path.

## Before you start

- Recall the handoff note from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6); playbooks, escalation and triage from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4); the dry run from [Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6).
- Rollback comes from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6), change control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6), idempotent tools from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) and the SLO from [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4).
- Incident severity comes from [Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1); blameless review from [Learning from incidents](../16_Incident_response/16-06_post-incident.md) (Lesson 16.6); tickets with acceptance criteria from [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1); SOPs and evidence records from [Policies and controls](../27_Governance_risk_and_compliance/27-02_policies.md) (Lesson 27.2).
- Work as an ordinary user with Python 3. Any Ubuntu 24.04 works: WSL2, a VM or a native install. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; every output below was confirmed there on November 13, 2026. This lesson does not use git. Nothing is installed and nothing touches the network.

Every ticket, account, page, schedule and agreement here is made up and labeled FAKE. The scripts are teaching models: the runbook changes a CSV file, not a real directory.

**If you have not read one of these, this is enough to start:**

- [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4): A service level objective (SLO) is a measurable target for how well a service should perform over a stated period, such as 99.9 percent of requests succeeding each month. It is an internal target, not a promise to a customer.
- [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6): Change control means every change to a live system is planned, reviewed, approved, recorded and reversible. Here it means that someone other than the author approves the change before the runbook runs.
- [Policies and controls](../27_Governance_risk_and_compliance/27-02_policies.md) (Lesson 27.2): An evidence record is a file written when evidence is collected. It states what was checked, when, by whom, the exact command, the result and a hash of each output file. Tickets here point to one by its ID.

## What you'll be able to do

- Check a ticket queue against a written definition of done and a service level agreement.
- Write a shift handoff that transfers ownership and holds anything ambiguous.
- Write and test a runbook script with a dry run default, a per-run guard, a rollback file and a verification step.
- Build an on-call rotation with a written escalation path, and check its load against stated limits.

## Tickets and collaboration

### The problem

Seven tickets sit in Northstar's access-review queue. Some say closed, some say open, and one names two people. Ana takes over tomorrow. If "closed" can mean "I think I did it" and "owner" can mean "both of us", she inherits guesses, not work.

### Tickets and one owner

A **ticket** is a tracked record of one piece of work: what is needed, who owns it, how urgent it is, its current state and links to the evidence and procedures involved. A ticket outlives the chat where the work was discussed, and it is what an auditor or a new teammate reads months later.

The single most useful rule is one owner per ticket. Two owners usually means each assumes the other is on it. Others can help and comment; one person answers for it. This is the same transfer-of-ownership idea as escalation in [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4): work always has exactly one named holder.

[Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1) defined acceptance criteria, and [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1) put them on development tickets: what must be true for that particular requirement to be met. A team also needs a bar that every ticket must clear before it may be closed.

### Definition of done

A **definition of done** is a written checklist, shared by the whole team, of what must be true before any ticket may be marked closed. The term comes from the Scrum Guide, which describes it as a formal description of the state of the finished piece of work (the Increment) when it meets the quality measures the product requires, and says work that does not meet it cannot be released. Security teams borrow it because "closed" otherwise means whatever the person closing it felt.

Northstar's version has four items: exactly one owner, a link to a known runbook, a known evidence ID (the evidence records from [Policies and controls](../27_Governance_risk_and_compliance/27-02_policies.md) (Lesson 27.2)), and a closure note of at least six words that says what was done and the result. "Done" is not a closure note.

### Service level agreements

Open tickets need a clock too. A **service level agreement (SLA)** is an agreement between a service and its users that sets targets and states the consequences of missing them. Google's SRE book draws the line against the SLO from [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4) like this: ask "what happens if the SLOs aren't met?" If there is no explicit consequence, you are almost certainly looking at an SLO. The consequence is often money, but not always.

Each ticket carries a priority from P1, the most urgent, to P3, the least urgent, like the alert priority of [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4). Northstar's security team has a FAKE internal agreement with the research groups: P1 tickets resolved within 1 day, P2 within 5 days, P3 within 15 days, with every miss reported monthly to the audit committee (FAKE). That report is the consequence that makes it an agreement and not only a target.

### Worked example: check the queue

`tickets-FAKE.csv` holds the queue, `evidence-FAKE.csv` and `runbooks-FAKE.csv` list the IDs that exist, and `dod.py` checks every ticket as of March 15, 2027: closed tickets against the definition of done, open tickets for one owner and their SLA date. It exits 1 if anything needs attention. In the block, `|| echo "exit code $?"` runs only when the script exits with a non-zero status: it prints that status and keeps `set -eu` from ending the subshell. Inside the script, `csv.DictReader` ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) gives each row as a dictionary keyed by the header row, `split(';')` turns `jlee;avega` into a list of two owners, and `date.fromisoformat` plus `timedelta(days=...)` adds the SLA days to the date the ticket was opened.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/runbooks if it is not there yet and work in it
mkdir -p ~/m28lab/runbooks && cd ~/m28lab/runbooks
# Write the FAKE evidence register: each evidence ID and what it is
cat > evidence-FAKE.csv <<'EOF'
evidence_id,description
EV-272-01,Design review and operating test of STD-IAM-03 (Module 27)
EV-272-02,CIS Level 1 scan and triage (Module 27)
EV-281-01,Q1 2027 portal01 privileged access review export
EV-281-02,Firewall exception renewal approved by pwalsh
EOF
# Write the FAKE runbook register
cat > runbooks-FAKE.csv <<'EOF'
runbook_id,title,owner
RB-01,Quarterly privileged access review,jdoe
RB-02,Disable stale service accounts,jlee
RB-03,Risk register scorer: run and publish,jlee
RB-04,Renew a dated exception,jlee
EOF
# Write the FAKE ticket queue: priority, status, owner, runbook, evidence, SLA date, notes
cat > tickets-FAKE.csv <<'EOF'
id,title,priority,state,owners,runbook,evidence,opened,closure_note,next_step
T-101,Q1 access review: portal01 admins,P2,closed,jdoe,RB-01,EV-281-01,2027-03-02,14 accounts reviewed; 1 removal approved by pwalsh and done,
T-102,Q1 access review: LIMS admins,P2,closed,jdoe,RB-01,,2027-03-02,done,
T-103,Disable stale service accounts (Q1),P2,open,jlee;avega,RB-02,,2027-03-12,,Run RB-02 as a dry run and attach the output
T-104,Hand off the risk register scorer,P3,open,jlee,RB-03,,2027-03-08,,Walk avega through RB-03 with the February register
T-105,Renew the firewall exception,P3,closed,jlee,RB-04,EV-281-02,2027-03-03,Exception renewed to 2027-08-31 with pwalsh approval on file,
T-106,Fix the SOP-07 retention gap,P3,open,jdoe,RB-01,,2027-02-20,,Draft retention text for pwalsh to approve
T-107,Confirm owners of stale service accounts,P2,open,jlee,RB-02,,2027-03-11,,Ask dana and jdoe to confirm svc-labsync and svc-printscan
EOF
# Write dod.py: checks the queue against the definition of done and the service agreement
cat > dod.py <<'EOF'
"""Check a FAKE ticket queue against Northstar's definition of done and its service agreement (teaching model)."""
import csv, sys
from datetime import date, timedelta

AS_OF = date(2027, 3, 15)
SLA_DAYS = {'P1': 1, 'P2': 5, 'P3': 15}   # FAKE internal service agreement: days to resolve
MIN_NOTE_WORDS = 6


def ids(path, col):
    return {r[col] for r in csv.DictReader(open(path))}


evidence = ids('evidence-FAKE.csv', 'evidence_id')
runbooks = ids('runbooks-FAKE.csv', 'runbook_id')
rows = sorted(csv.DictReader(open('tickets-FAKE.csv')), key=lambda r: r['id'])
print('as of %s; done = one owner, known runbook, known evidence ID, closure note of %d+ words'
      % (AS_OF, MIN_NOTE_WORDS))
bad = breached = 0
for t in rows:
    problems = []
    owners = [o for o in t['owners'].split(';') if o]
    if len(owners) != 1:
        problems.append('%d owners (%s)' % (len(owners), t['owners'] or 'none'))
    if t['runbook'] not in runbooks:
        problems.append('unknown runbook %s' % (t['runbook'] or '(none)'))
    if t['state'] == 'closed':
        if not t['evidence']:
            problems.append('no evidence ID')
        elif t['evidence'] not in evidence:
            problems.append('unknown evidence ID %s' % t['evidence'])
        if len(t['closure_note'].split()) < MIN_NOTE_WORDS:
            problems.append('closure note too short ("%s")' % t['closure_note'])
        status = 'NOT DONE: ' + '; '.join(problems) if problems else 'DONE'
    else:
        due = date.fromisoformat(t['opened']) + timedelta(days=SLA_DAYS[t['priority']])
        late = due < AS_OF
        breached += late
        sla = 'SLA due %s%s' % (due, ' BREACHED' if late else '')
        status = ('PROBLEM: ' + '; '.join(problems) + '; ' if problems else 'ok; ') + sla
    bad += bool(problems)
    print('%-6s %-3s %-7s %s' % (t['id'], t['priority'], t['state'], status))
print('%d tickets: %d with problems, %d open past SLA' % (len(rows), bad, breached))
sys.exit(1 if bad or breached else 0)
EOF
# Check the queue; if dod.py exits with an error, print its exit code instead of stopping the block
python3 dod.py || echo "exit code $?"
)
```
```text
as of 2027-03-15; done = one owner, known runbook, known evidence ID, closure note of 6+ words
T-101  P2  closed  DONE
T-102  P2  closed  NOT DONE: no evidence ID; closure note too short ("done")
T-103  P2  open    PROBLEM: 2 owners (jlee;avega); SLA due 2027-03-17
T-104  P3  open    ok; SLA due 2027-03-23
T-105  P3  closed  DONE
T-106  P3  open    ok; SLA due 2027-03-07 BREACHED
T-107  P2  open    ok; SLA due 2027-03-16
7 tickets: 2 with problems, 1 open past SLA
exit code 1
```

T-102 says closed, but nothing proves the LIMS review happened, and "done" tells a reader nothing. By the definition of done it is not closed, and it goes back to Joe Doe (`jdoe`). T-103 has two owners, so nobody owns it. T-106 is the SOP-07 retention gap from [Policies and controls](../27_Governance_risk_and_compliance/27-02_policies.md) (Lesson 27.2): it was opened on February 20, so its 15-day SLA ran out on March 7, eight days before this check, and it will appear in the monthly report whether anyone likes it or not.

The checker only proves an evidence ID exists in the register; whether the evidence actually shows the review was done is still a human judgment. It also counts words the simple way: `.split()` breaks the note at spaces, so "1" and "done" each count as a word, and six meaningless words would pass. And it counts calendar days from the `opened` date and never checks how long a closed ticket took. Real ticketing systems often count business hours and pause the clock while waiting on someone outside the team, so read your own agreement's rules.

T-101 shows the largest gap between `DONE` and done. The note says 14 accounts were reviewed, and nothing says the list of 14 was complete. To know, compare it with two lists: the server's own administrator group, and the IAM export, as [Audits and metrics](../27_Governance_risk_and_compliance/27-06_audits.md) (Lesson 27.6) does. Each can hold an account that the other doesn't show. In the audit, the IAM export showed `svc-backup2`, the name of the intruder's account, still enabled for the portal and never reviewed. It was disabled on February 15, 2027, and its case is with Pat Walsh (`pwalsh`) as incident lead of NS-2026-014. So Joe should expect not to find it enabled in March, and should call Pat the same hour if he does. RB-02 below is the wrong tool for such an account. It looks for accounts unused for 90 days, and an intruder may use theirs every day; and it treats what it finds as housekeeping, not as evidence.

### Shift handoffs

A **shift handoff** is the scheduled transfer of responsibility for open work from one person to the next, at the end of a shift or a rotation, completed only when the receiver acknowledges it. [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6)'s handoff note is the document; the shift handoff is the event that the note supports. Its two failure modes are silent: work that nobody picks up, and work that two people think the other picked up.

Three habits help. Order the note by urgency, so the receiver reads the item about to breach first. Transfer only what has one clear owner; hold anything ambiguous and name who decides. And end with an acknowledgment: until the receiver confirms each ticket, the giver still owns it.

### Worked example: Jordan hands off to Ana

`handoff.py` takes Jordan's open tickets, sorts them by SLA date and writes `handoff-jlee-avega-FAKE.txt`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Write handoff.py: writes a shift handoff note from one person's open tickets, most urgent first
cat > handoff.py <<'EOF'
"""Write a shift handoff note from the open tickets one person owns, most urgent first (teaching model)."""
import csv, sys
from datetime import date, timedelta

SLA_DAYS = {'P1': 1, 'P2': 5, 'P3': 15}
giver, taker, when = sys.argv[1:4]
today = date.fromisoformat(when[:10])


def due(t):
    return date.fromisoformat(t['opened']) + timedelta(days=SLA_DAYS[t['priority']])


mine = [t for t in csv.DictReader(open('tickets-FAKE.csv'))
        if t['state'] == 'open' and giver in t['owners'].split(';')]
mine.sort(key=lambda t: (due(t), t['id']))
move = [t for t in mine if t['owners'] == giver]
hold = [t for t in mine if t['owners'] != giver]
out = ['SHIFT HANDOFF (FAKE): %s -> %s, %s' % (giver, taker, when),
       'Most urgent first. %s acknowledges each ticket in the queue before %s goes off shift.' % (taker, giver), '']
for t in move:
    soon = '  DUE SOON' if (due(t) - today).days <= 2 else ''
    out += ['%s %s due %s%s  %s' % (t['id'], t['priority'], due(t), soon, t['title']),
            '  runbook %s; evidence so far: %s' % (t['runbook'], t['evidence'] or 'none'),
            '  next step: %s' % t['next_step']]
for t in hold:
    out.append('HOLD %s due %s: %d owners (%s). pwalsh names one owner before it moves.'
               % (t['id'], due(t), len(t['owners'].split(';')), t['owners']))
out += ['', 'transferred %d, on hold %d' % (len(move), len(hold))]
name = 'handoff-%s-%s-FAKE.txt' % (giver, taker)
open(name, 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
EOF
# Write jlee's handoff to avega at that time into handoff-jlee-avega-FAKE.txt
python3 handoff.py jlee avega "2027-03-15 17:00 UTC"
)
```
```text
SHIFT HANDOFF (FAKE): jlee -> avega, 2027-03-15 17:00 UTC
Most urgent first. avega acknowledges each ticket in the queue before jlee goes off shift.

T-107 P2 due 2027-03-16  DUE SOON  Confirm owners of stale service accounts
  runbook RB-02; evidence so far: none
  next step: Ask dana and jdoe to confirm svc-labsync and svc-printscan
T-104 P3 due 2027-03-23  Hand off the risk register scorer
  runbook RB-03; evidence so far: none
  next step: Walk avega through RB-03 with the February register
HOLD T-103 due 2027-03-17: 2 owners (jlee;avega). pwalsh names one owner before it moves.

transferred 2, on hold 1
```

T-107 comes first because it is due the next day. Each entry carries what Ana needs to continue without calling Jordan: the runbook, the evidence so far, and a concrete next step. T-103 is held, not transferred: with two owners, moving it would just add a third assumption. Pat decides who owns it, which is a one-line decision, made once. Notice that the script lists held tickets last, in their own section, even when they are due sooner: T-103 is due March 17, before T-104. So "most urgent first" covers only the transferred tickets, and Pat's decision on T-103 is urgent too. The script also cannot record an acknowledgment. In a real ticketing system Ana would accept each ticket there, and until she does, Jordan still owns it.

### Check your understanding

1. T-102 is marked closed and Joe is sure he did the review. Under Northstar's definition of done, why is it still not done, and what would make it done?
2. Northstar's P3 target is 15 days. What makes it a service level agreement and not just a service level objective?
3. A colleague asks why the handoff holds T-103 instead of passing it to Ana, who already co-owns it. Explain the reasoning.

## On-call and runbooks

### The problem

T-103 asks for stale service accounts to be disabled. Jordan has done it by hand before. Ana has not, and from March 15 Ana is on the rotation and could do work like this at 03:00 while on call. The procedure has to be safe for a tired person with no one to ask.

### Runbooks

A **runbook** is a written, tested procedure for one operational task on specific systems, with exact commands, the checks that prove each step worked, how to undo it, and when to escalate. Three similar words now sit side by side in this course. A playbook ([Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4)) guides decisions for a type of alert or situation. An SOP ([Policies and controls](../27_Governance_risk_and_compliance/27-02_policies.md) (Lesson 27.2)) is the governance document that carries out a standard. A runbook is the hands-on procedure an operator runs, often as a script. Organizations use the words loosely, so check what yours mean by them.

A useful runbook names its owner and when it was last tested, states its preconditions (a ticket, an approval under change control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6)), and has these safety features:

- Dry run by default: the dry run from [Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6) is what happens unless you add `--apply`.
- A per-run guard: the tool refuses to change more than a set number of items in one run, whatever the inputs say. This is AWS's minimum-capacity fix in miniature: a typo cannot turn a small change into a large one.
- Rollback before change: it writes the rollback file ([Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6)) before touching anything, and refuses to overwrite one left by an earlier run.
- Verification: it re-reads the result and compares it with what it intended, instead of trusting that a write succeeded.
- Idempotence: a second run does nothing, as [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) asks of reliable tools.

### Worked example: RB-02 with a dry run, a rollback and a rehearsal

`runbook-RB-02-FAKE.md` is the written runbook; `disable-stale.py` carries out its steps on `inventory-FAKE.csv`, a FAKE list of seven service accounts. The as-of date is an argument so the output is fixed; a real runbook would use today's date and say so in its output. `argparse` reads the command-line options, and `--apply` is off unless you type it. The script ends with exit code 3 when the guard fires, 4 when a rollback file from an earlier run already exists, and 5 when verification or a rollback fails, so whoever runs it can tell the cases apart.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Write the FAKE inventory of seven service accounts, with last-used dates
cat > inventory-FAKE.csv <<'EOF'
account,owner,enabled,last_used
svc-backup1,jdoe,yes,2027-03-14
svc-labsync,dana,yes,2026-11-30
svc-legacy-ftp,jdoe,no,2026-06-01
svc-portal-ro,jdoe,yes,2027-03-10
svc-printscan,jdoe,yes,2026-12-01
svc-reports,dana,yes,2027-02-20
svc-seqpipe,dana,yes,2027-01-20
EOF
# Write the runbook RB-02 itself, the written steps the script carries out
cat > runbook-RB-02-FAKE.md <<'EOF'
# RB-02 Disable stale service accounts (FAKE)
Owner: jlee. Last tested: 2027-03-15 (dry run, apply, rollback rehearsal).
Use when: the quarterly access review or a ticket names stale service accounts.
Before you start: a ticket with one owner; each account owner asked (T-107); change approved.
1. Dry run: python3 disable-stale.py <inventory> --as-of <date>. Attach the output to the ticket.
2. If GUARD prints, stop. Check the inputs. Never raise --limit to get past it: split the work and get approval.
3. Apply: the same command plus --apply. It writes the rollback file before any change.
4. Verify: the script re-reads the inventory and must print VERIFY OK. Attach the output.
5. Roll back if verification fails or an owner reports breakage: --rollback <file>, then verify.
Escalate: page the on-call secondary if verification or rollback fails.
EOF
# Write disable-stale.py: disables accounts unused too long; dry run unless --apply, with a guard, a rollback file and verification
cat > disable-stale.py <<'EOF'
"""RB-02 (FAKE): disable service accounts unused for more than --max-days.
Dry run unless --apply. Guard: refuses to change more than --limit accounts in one run.
--apply writes a rollback file first, changes the inventory, then re-reads it to verify.
--rollback FILE restores the inventory from a rollback file and checks the result."""
import argparse, csv, hashlib, os, sys
from datetime import date


def load(path):
    with open(path, newline='') as f:
        return list(csv.DictReader(f))


def sha(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()[:16]


def write_bytes(path, data):
    open(path + '.tmp', 'wb').write(data)
    os.replace(path + '.tmp', path)


p = argparse.ArgumentParser()
p.add_argument('inventory')
p.add_argument('--as-of', required=True)
p.add_argument('--max-days', type=int, default=90)
p.add_argument('--limit', type=int, default=2)
p.add_argument('--apply', action='store_true')
p.add_argument('--rollback')
a = p.parse_args()

if a.rollback:
    data = open(a.rollback, 'rb').read()
    write_bytes(a.inventory, data)
    ok = open(a.inventory, 'rb').read() == data
    print('ROLLBACK %s: %s restored from %s (sha256 %s)'
          % ('OK' if ok else 'FAILED', a.inventory, a.rollback, sha(a.inventory)))
    sys.exit(0 if ok else 5)

as_of = date.fromisoformat(a.as_of)
rows = load(a.inventory)
age = {r['account']: (as_of - date.fromisoformat(r['last_used'])).days for r in rows}
stale = sorted(r['account'] for r in rows if r['enabled'] == 'yes' and age[r['account']] > a.max_days)
print('%s: %d accounts, as of %s, stale = enabled and unused more than %d days'
      % (a.inventory, len(rows), as_of, a.max_days))
for r in sorted(rows, key=lambda r: r['account']):
    if r['account'] in stale:
        print('  stale  %-15s owner %-5s last used %s (%d days)'
              % (r['account'], r['owner'], r['last_used'], age[r['account']]))
if not stale:
    print('nothing to do: no enabled account is stale')
    sys.exit(0)
if len(stale) > a.limit:
    print('GUARD: %d accounts selected, limit is %d per run. Nothing changed.' % (len(stale), a.limit))
    print('Check the inputs. If the number is right, split the work and get approval on the ticket.')
    sys.exit(3)
if not a.apply:
    print('DRY RUN: would disable %d. Nothing changed. Re-run with --apply to change.' % len(stale))
    sys.exit(0)
rb = 'rollback-%s-%s' % (as_of, os.path.basename(a.inventory))
if os.path.exists(rb):
    print('STOP: %s exists from an earlier run. Keep it and find out why.' % rb)
    sys.exit(4)
write_bytes(rb, open(a.inventory, 'rb').read())
print('rollback file written first: %s (sha256 %s)' % (rb, sha(rb)))
for r in rows:
    if r['account'] in stale:
        r['enabled'] = 'no'
with open(a.inventory + '.tmp', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
os.replace(a.inventory + '.tmp', a.inventory)
before = {r['account']: r for r in load(rb)}
after = {r['account']: r for r in load(a.inventory)}
bad = sorted(n for n in before
             if after.get(n) != (dict(before[n], enabled='no') if n in stale else before[n]))
if bad or set(after) != set(before):
    print('VERIFY FAILED: %s. Roll back with --rollback %s' % (', '.join(bad) or 'account list', rb))
    sys.exit(5)
print('VERIFY OK: disabled %s; the other %d accounts are unchanged'
      % (', '.join(stale), len(before) - len(stale)))
EOF
# Print the first 16 characters of the inventory's SHA-256, to compare before and after
sha256sum inventory-FAKE.csv | cut -c1-16
# Dry run as of 2027-03-15: list what would be disabled, change nothing
python3 disable-stale.py inventory-FAKE.csv --as-of 2027-03-15
# Apply: write the rollback file, disable the stale accounts, then re-read the inventory to verify
python3 disable-stale.py inventory-FAKE.csv --as-of 2027-03-15 --apply
# Apply again: there should be nothing left to do
python3 disable-stale.py inventory-FAKE.csv --as-of 2027-03-15 --apply
# Rehearse the rollback: restore the inventory from the rollback file and check it
python3 disable-stale.py inventory-FAKE.csv --as-of 2027-03-15 --rollback rollback-2027-03-15-inventory-FAKE.csv
# Print the hash again: it should match the first one
sha256sum inventory-FAKE.csv | cut -c1-16
)
```
```text
92419b2e58250303
inventory-FAKE.csv: 7 accounts, as of 2027-03-15, stale = enabled and unused more than 90 days
  stale  svc-labsync     owner dana  last used 2026-11-30 (105 days)
  stale  svc-printscan   owner jdoe  last used 2026-12-01 (104 days)
DRY RUN: would disable 2. Nothing changed. Re-run with --apply to change.
inventory-FAKE.csv: 7 accounts, as of 2027-03-15, stale = enabled and unused more than 90 days
  stale  svc-labsync     owner dana  last used 2026-11-30 (105 days)
  stale  svc-printscan   owner jdoe  last used 2026-12-01 (104 days)
rollback file written first: rollback-2027-03-15-inventory-FAKE.csv (sha256 92419b2e58250303)
VERIFY OK: disabled svc-labsync, svc-printscan; the other 5 accounts are unchanged
inventory-FAKE.csv: 7 accounts, as of 2027-03-15, stale = enabled and unused more than 90 days
nothing to do: no enabled account is stale
ROLLBACK OK: inventory-FAKE.csv restored from rollback-2027-03-15-inventory-FAKE.csv (sha256 92419b2e58250303)
92419b2e58250303
```

Start with the 16-character value at the top and bottom of the output. It is the first 16 hexadecimal characters of the file's SHA-256 digest ([Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1)): `sha256sum` prints the full digest, `cut -c1-16` keeps characters 1 to 16, and the script's `sha()` function prints the same 16 characters using Python's `hashlib`. The lesson calls it the inventory hash. Change even one byte of the file and the value changes, so the same value before and after shows the bytes are the same. Sixteen characters are plenty for a lab check; real evidence keeps the full digest.

The dry run named two accounts unused for more than 90 days and changed nothing. With `--apply`, the rollback file was written first, carrying the same hash as the inventory at that moment, and verification checked both disabled accounts and the five that should not change. `svc-legacy-ftp` was stale but already disabled, so it was never selected. The second `--apply` found nothing to do. Then the rollback was rehearsed: the inventory hash came back to `92419b2e58250303`, the value before any change. A rollback that has never been run is a hope, not a step. One limit to state honestly: this rollback restores the whole file, so it would also undo any other change made in between.

The rollback file also stays in the folder after the rehearsal. If you run this block a second time in the same folder, the hash and the dry run come out as above, but the first `--apply` stops with the script's STOP message and exit code 4, and `set -eu` ends the block there. That is the refusal working, not a fault. To see the full output again, move the folder aside (for example `mv ~/m28lab/runbooks ~/m28lab/runbooks-old-1`, a new name each time) and rerun the lesson's blocks in order from the first. If the first hash is not `92419b2e58250303`, your inventory is not byte for byte the one in the block (often a changed space in the paste): do the same.

### Worked example: one wrong input

Now the S3 failure in miniature: someone types `--max-days 9` instead of `90`, and adds `--apply`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# The wrong input: --max-days 9 instead of 90, with --apply; print the exit code if the guard stops it
python3 disable-stale.py inventory-FAKE.csv --as-of 2027-03-15 --max-days 9 --apply || echo "exit code $?"
# Print the hash: if the guard held, the inventory is unchanged
sha256sum inventory-FAKE.csv | cut -c1-16
)
```
```text
inventory-FAKE.csv: 7 accounts, as of 2027-03-15, stale = enabled and unused more than 9 days
  stale  svc-labsync     owner dana  last used 2026-11-30 (105 days)
  stale  svc-printscan   owner jdoe  last used 2026-12-01 (104 days)
  stale  svc-reports     owner dana  last used 2027-02-20 (23 days)
  stale  svc-seqpipe     owner dana  last used 2027-01-20 (54 days)
GUARD: 4 accounts selected, limit is 2 per run. Nothing changed.
Check the inputs. If the number is right, split the work and get approval on the ticket.
exit code 3
92419b2e58250303
```

The wrong input selected four accounts, including two used within the last two months, and the guard refused before writing anything: exit code 3, inventory hash unchanged. The guard does not know which input was wrong. It only knows the change is bigger than one run should ever make, and that is enough to stop and look.

The picture puts RB-02's safety features in the order the worked examples ran them, and shows what the guard did with the wrong input.

![RB-02 from the worked example, step by step, on the FAKE inventory of seven service accounts with inventory hash 92419b2e58250303. Dry run, the default: two accounts are stale, svc-labsync unused 105 days and svc-printscan unused 104 days, and nothing changes. Guard: no run may change more than 2 accounts. Apply: the rollback file is written first, with the same hash as the inventory, then the two accounts are disabled. Verify: the script re-reads the inventory and prints VERIFY OK, the other 5 accounts unchanged. A second apply finds nothing to do. The rollback rehearsal restores the inventory and the hash returns to 92419b2e58250303. Below, the wrong input from the second worked example: --max-days 9 with --apply selects 4 accounts, the guard refuses before any write, exit code 3, and the hash is unchanged. Exit codes: 3 guard, 4 a rollback file from an earlier run exists, 5 verification or rollback failed](assets/28-01-runbook.svg)

### On-call rotations and escalation paths

An **on-call rotation** is a schedule that names who must respond to urgent alerts during each period, usually with a primary, a secondary who catches what the primary misses, and a fixed handoff time. A page is an urgent alert sent to the on-call person's phone that expects an answer within minutes, day or night. Acknowledging a page means confirming "I have this", which stops the escalation clock. A new person shadows, following the on-call work without being paged, before carrying the pager: Ana joined March 1, so she shadows for two weeks and is first scheduled on March 15.

An **escalation path** is the written order of people to contact for an urgent problem, with how long to wait at each step before moving on, set by severity. Northstar ties it to the incident severity levels of [Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1), written SEV1 (most severe) to SEV3 (least severe): SEV1 pages primary and secondary at once and reaches the incident commander within 15 minutes; SEV2 moves to the secondary after 15 minutes without an acknowledgment and to tier 3 after 30; SEV3 never pages. Tier 3 here means the third and last step of the path: the person who can act as incident commander. It is a name on this rota, not the SOC tiers of [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4). Escalation in [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) is the act; the path is the plan written before anyone needs it. Each step must name someone who is not already on the path, or the path silently ends.

How much is too much? Google's SRE book describes Google's own practice, not a rule: at most 25 percent of an SRE's time on call, about 6 hours per incident including follow-up, so at most 2 incidents per 12-hour shift, and at least eight engineers for a single-site rotation. Northstar has four people, so each is primary one week in four, plus secondary weeks. A team that small has to keep pages rare, which is why SEV3 makes a ticket and not a page.

### Toil

The SRE book also names the work that crowds out improvement. **Toil**, in the book's words, is "the kind of work tied to running a production service that tends to be manual, repetitive, automatable, tactical, devoid of enduring value, and that scales linearly as a service grows." Google's SRE organization has "an advertised goal of keeping operational work (i.e., toil) below 50% of each SRE's time." The same disk alert acknowledged every night is toil. The fix is to remove its cause or automate the response, and a real incident gets a blameless post-incident review as [Learning from incidents](../16_Incident_response/16-06_post-incident.md) (Lesson 16.6) describes, not a shrug.

### Worked example: March rotation and load check

`oncall.py` builds the March rotation from `team-FAKE.csv` with the tier-3 contact from the written path; `load.py` checks two weeks of FAKE pages against stated limits. Each week, `oncall.py` starts one place further down the team list and wraps round to the top (that is what `(i + k) % len(order)` does); the first two qualified names become primary and secondary, and anyone not yet qualified shadows. `load.py` counts pages per week, per 12-hour window and per alert, and flags acknowledgments slower than the path allows.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Write the FAKE team list, in rotation order, with the date each person is qualified from
cat > team-FAKE.csv <<'EOF'
person,qualified_from
jlee,2026-01-01
jdoe,2026-01-01
avega,2027-03-15
pwalsh,2026-01-01
EOF
# Write the FAKE written escalation path, with the tier-3 contact
cat > escalation-path-FAKE.txt <<'EOF'
Northstar escalation path (FAKE), version 1, approved by pwalsh 2027-03-12
SEV1: page primary and secondary together; primary calls tier 3 (incident commander) within 15 min;
      tier 3 tells rmorales if personal or research data may be exposed.
SEV2: page primary. No acknowledgment in 15 min: page secondary. None in 30 min: call tier 3.
SEV3: never pages. A ticket for the next working day.
Tier 3 is pwalsh; if pwalsh is primary or secondary that week, the next free name in: jlee, jdoe.
EOF
# Write oncall.py: builds the weekly rotation (primary, secondary, tier 3, shadow)
cat > oncall.py <<'EOF'
"""Weekly on-call rotation (FAKE): primary, secondary, tier 3 and shadow per week (teaching model).
Rotation order is the order of team-FAKE.csv. Nobody is primary or secondary before qualified_from."""
import argparse, csv
from datetime import date, timedelta

p = argparse.ArgumentParser()
p.add_argument('--away', action='append', default=[], help='person:week-start, e.g. jdoe:2027-03-29')
a = p.parse_args()
team = list(csv.DictReader(open('team-FAKE.csv')))
order = [t['person'] for t in team]
qualified = {t['person']: date.fromisoformat(t['qualified_from']) for t in team}
away = {tuple(x.split(':')) for x in a.away}
TIER3 = ['pwalsh', 'jlee', 'jdoe']
weeks = [date(2027, 3, 1) + timedelta(weeks=i) for i in range(5)]
primary_weeks = dict.fromkeys(order, 0)
print('on-call rotation (FAKE), handoff Mondays 16:00 UTC; escalation-path-FAKE.txt applies')
print('%-10s  %-8s %-9s %-7s %s' % ('week of', 'primary', 'secondary', 'tier 3', 'shadow'))
for i, w in enumerate(weeks):
    free = [x for x in (order[(i + k) % len(order)] for k in range(len(order)))
            if (x, str(w)) not in away]
    ready = [x for x in free if qualified[x] <= w]
    prim, sec = ready[0], ready[1]
    t3 = next(x for x in TIER3 if x not in (prim, sec) and (x, str(w)) not in away)
    shadow = ','.join(x for x in free if qualified[x] > w) or '-'
    primary_weeks[prim] += 1
    print('%-10s  %-8s %-9s %-7s %s' % (w, prim, sec, t3, shadow))
for x in sorted(away):
    print('away: %s week of %s' % x)
print('primary weeks: ' + ', '.join('%s %d' % (k, primary_weeks[k]) for k in sorted(order)))
EOF
# Write two weeks of FAKE pages
cat > pages-FAKE.csv <<'EOF'
time,sev,host,alert,ack_min
2027-03-02T03:12Z,SEV3,lims01,disk-space,8
2027-03-03T03:15Z,SEV3,lims01,disk-space,11
2027-03-04T03:09Z,SEV3,lims01,disk-space,6
2027-03-05T14:20Z,SEV2,portal01,failed-logins,4
2027-03-06T03:11Z,SEV3,lims01,disk-space,22
2027-03-09T01:05Z,SEV2,vpn01,cert-expiry,9
2027-03-09T02:40Z,SEV3,lims01,disk-space,14
2027-03-09T04:55Z,SEV2,portal01,failed-logins,27
2027-03-11T13:30Z,SEV2,ws07,edr-quarantine,3
2027-03-12T03:10Z,SEV3,lims01,disk-space,7
EOF
# Write load.py: checks the pages against stated on-call load limits
cat > load.py <<'EOF'
"""On-call load check on FAKE pages. The per-shift default copies a figure from Google's SRE book,
which describes Google's own practice; it is an input here, not a rule."""
import argparse, csv
from collections import Counter
from datetime import date, timedelta

p = argparse.ArgumentParser()
p.add_argument('pages')
p.add_argument('--max-per-shift', type=int, default=2)
a = p.parse_args()
ACK_MIN = {'SEV1': 5, 'SEV2': 15}
rows = sorted(csv.DictReader(open(a.pages)), key=lambda r: r['time'])
print('%d pages, %s to %s (FAKE)' % (len(rows), rows[0]['time'][:10], rows[-1]['time'][:10]))
weeks, shifts, repeats = Counter(), Counter(), Counter()
for r in rows:
    d = date.fromisoformat(r['time'][:10])
    weeks[d - timedelta(days=d.weekday())] += 1
    shifts['%s %s UTC' % (d, '00-12' if int(r['time'][11:13]) < 12 else '12-24')] += 1
    repeats[(r['host'], r['alert'])] += 1
for w in sorted(weeks):
    print('week of %s: %d pages' % (w, weeks[w]))
over = ['%s (%d)' % (s, n) for s, n in sorted(shifts.items()) if n > a.max_per_shift]
print('12-hour shifts over %d pages: %s' % (a.max_per_shift, ', '.join(over) or 'none'))
for r in rows:
    target = ACK_MIN.get(r['sev'])
    if target and int(r['ack_min']) > target:
        print('late ack: %s %s %s %s after %s min (target %d: the secondary should have been paged)'
              % (r['time'], r['sev'], r['host'], r['alert'], r['ack_min'], target))
print('SEV3 alerts that paged someone: %d (SEV3 should be a next-working-day ticket)'
      % sum(r['sev'] == 'SEV3' for r in rows))
for (host, alert), n in sorted(repeats.items()):
    if n >= 3:
        print('repeat: %s %s %d times -> toil: fix the cause or automate the fix' % (host, alert, n))
EOF
# Print the March rotation
python3 oncall.py
# Check the two weeks of pages against the load limits
python3 load.py pages-FAKE.csv
)
```
```text
on-call rotation (FAKE), handoff Mondays 16:00 UTC; escalation-path-FAKE.txt applies
week of     primary  secondary tier 3  shadow
2027-03-01  jlee     jdoe      pwalsh  avega
2027-03-08  jdoe     pwalsh    jlee    avega
2027-03-15  avega    pwalsh    jlee    -
2027-03-22  pwalsh   jlee      jdoe    -
2027-03-29  jlee     jdoe      pwalsh  -
primary weeks: avega 1, jdoe 1, jlee 2, pwalsh 1
10 pages, 2027-03-02 to 2027-03-12 (FAKE)
week of 2027-03-01: 5 pages
week of 2027-03-08: 5 pages
12-hour shifts over 2 pages: 2027-03-09 00-12 UTC (3)
late ack: 2027-03-09T04:55Z SEV2 portal01 failed-logins after 27 min (target 15: the secondary should have been paged)
SEV3 alerts that paged someone: 6 (SEV3 should be a next-working-day ticket)
repeat: lims01 disk-space 6 times -> toil: fix the cause or automate the fix
```

Ana shadows the first two weeks and is primary from March 15, with Pat as secondary. In the week of March 22, Pat is primary and Jordan secondary, so tier 3 falls to Joe: the rule found the next free name instead of listing Pat twice. The load check cuts each day into two fixed 12-hour windows, 00:00 to 12:00 and 12:00 to 24:00 UTC; Northstar's real shifts are weekly, so treat the windows as the check's simplification. It found three pages in one window on March 9 (01:05, 02:40 and 04:55), a SEV2 acknowledged after 27 minutes when the path says the secondary should have been paged at 15, and six SEV3 pages that the path says should never page. All six are one alert, `lims01 disk-space`, at about 03:00 on most nights: toil, and a ticket to fix the disk, not a reason to hire.

### Check your understanding

4. The `--max-days 9` run had `--apply` set. Why did nothing change, and what should the operator do next?
5. Explain to a colleague why RB-02 writes the rollback file before changing the inventory, not after.
6. In the week of March 22, why is Joe tier 3 rather than Pat, and what would go wrong if the path just said "tier 3: Pat"?

## Common mistakes

**Closing a ticket with "done".** A closure note must say what was done and the result, and point at evidence someone else can open.

**Giving a ticket two owners.** Shared ownership means nobody owns it. Name one owner and list helpers separately.

**Raising the guard to get past it.** A guard that fires is asking you to check the inputs. If the number is right, split the work and get approval; do not edit the limit.

**Never rehearsing the rollback.** Run the rollback on a copy or in a test before you need it, and verify the result.

**Paging for everything.** Low-severity alerts that page at night wear out a small team and bury the page that matters. Turn them into tickets and fix the repeat offenders.

## Try it

This exercise takes about 25 minutes. Work in `~/m28lab/runbooks`, the folder the worked examples built: every part uses files they made (`tickets-FAKE.csv`, `dod.py`, `oncall.py`, `disable-stale.py` and the rest). If a file is missing, rerun the worked examples' blocks in order, from the first. To start again from scratch, move the old folder aside first (for example `mv ~/m28lab/runbooks ~/m28lab/runbooks-old-1`): RB-02 refuses to overwrite the rollback file its earlier run left, so in the old folder its block would stop at the first `--apply`.

**Part 1: Catch an evidence ID that only looks right**

Purpose: see the definition of done check reject a closed ticket whose evidence field is filled in but wrong.

Do: Ana closes T-108, a review of the VPN administrators, with evidence `EV-281-O3`. The block adds that ticket to the end of the queue with `>>` and runs the check. What does it find?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Append (>>) T-108, closed with evidence EV-281-O3, to the end of the queue
echo 'T-108,Q1 access review: VPN admins,P2,closed,avega,RB-01,EV-281-O3,2027-03-15,9 accounts reviewed; no changes needed; export attached,' >> tickets-FAKE.csv
# Check the queue again; print the exit code if it fails
python3 dod.py || echo "exit code $?"
)
```
```text
as of 2027-03-15; done = one owner, known runbook, known evidence ID, closure note of 6+ words
T-101  P2  closed  DONE
T-102  P2  closed  NOT DONE: no evidence ID; closure note too short ("done")
T-103  P2  open    PROBLEM: 2 owners (jlee;avega); SLA due 2027-03-17
T-104  P3  open    ok; SLA due 2027-03-23
T-105  P3  closed  DONE
T-106  P3  open    ok; SLA due 2027-03-07 BREACHED
T-107  P2  open    ok; SLA due 2027-03-16
T-108  P2  closed  NOT DONE: unknown evidence ID EV-281-O3
8 tickets: 3 with problems, 1 open past SLA
exit code 1
```

Expected: eight tickets. T-101 to T-107 read as in the worked example, the new T-108 line says NOT DONE with an unknown evidence ID, and the totals line counts 3 with problems. The new ID's second-to-last character is a capital letter O, not a zero. Look closely at the ID in the T-108 line.

If it differs: if T-108 appears twice and the totals count 9 tickets, you ran this block twice and `>>` added the line again. Rerun the first worked example's block (it rewrites `tickets-FAKE.csv` from scratch), then this block once. Do the same if the T-101 to T-107 lines differ from the worked example.

**Part 2: Cover an absence in the rotation**

Purpose: check that the rotation and the escalation path still name three different people when someone is away.

Do: Joe is away the week of March 29. Rebuild the rotation with that absence. Who covers, and does the escalation path still name three different people?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Rebuild the rotation with jdoe away the week of 2027-03-29
python3 oncall.py --away jdoe:2027-03-29
)
```
```text
on-call rotation (FAKE), handoff Mondays 16:00 UTC; escalation-path-FAKE.txt applies
week of     primary  secondary tier 3  shadow
2027-03-01  jlee     jdoe      pwalsh  avega
2027-03-08  jdoe     pwalsh    jlee    avega
2027-03-15  avega    pwalsh    jlee    -
2027-03-22  pwalsh   jlee      jdoe    -
2027-03-29  jlee     avega     pwalsh  -
away: jdoe week of 2027-03-29
primary weeks: avega 1, jdoe 1, jlee 2, pwalsh 1
```

Expected: the first four weeks match the worked example; only the week of March 29 changes, and an `away:` line names `jdoe`. Read across that week's row: primary, secondary and tier 3 are the three names to compare.

If it differs: this part writes nothing, so it is safe to repeat. If the March 29 row is unchanged, the text after the colon did not match a week start exactly: the script compares the text, so it must be the Monday written as `2027-03-29`. If other weeks differ, rerun the March rotation block, which rewrites `team-FAKE.csv`.

**Part 3: Run RB-02 on a new inventory**

Purpose: see the guard fire when the inputs are right, and decide what to do next.

Do: after the move to a new sequencing pipeline, Dana (`dana`) sends a new inventory for the LIMS accounts. The block writes it, prints its hash, runs RB-02 with the correct inputs and `--apply`, prints the hash again and lists the rollback files in the folder. What happens, and what should Ana do?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Write dana's new FAKE inventory of the LIMS accounts
cat > inventory-lims-FAKE.csv <<'EOF'
account,owner,enabled,last_used
svc-arctic-load,dana,yes,2026-10-02
svc-arctic-qc,dana,yes,2026-10-02
svc-lims-import,dana,yes,2026-11-20
svc-newpipe,dana,yes,2027-03-14
svc-newpipe-qc,dana,yes,2027-03-14
svc-seq-archive,dana,yes,2026-09-15
svc-seq-index,dana,yes,2026-11-01
EOF
# Print the first 16 characters of the new inventory's SHA-256
sha256sum inventory-lims-FAKE.csv | cut -c1-16
# Run RB-02 on it with --apply; print the exit code if it stops
python3 disable-stale.py inventory-lims-FAKE.csv --as-of 2027-03-15 --apply || echo "exit code $?"
# Print the hash again, to see whether anything changed
sha256sum inventory-lims-FAKE.csv | cut -c1-16
# List the rollback files in the folder
ls rollback-*
)
```
```text
175128b7c2558c3c
inventory-lims-FAKE.csv: 7 accounts, as of 2027-03-15, stale = enabled and unused more than 90 days
  stale  svc-arctic-load owner dana  last used 2026-10-02 (164 days)
  stale  svc-arctic-qc   owner dana  last used 2026-10-02 (164 days)
  stale  svc-lims-import owner dana  last used 2026-11-20 (115 days)
  stale  svc-seq-archive owner dana  last used 2026-09-15 (181 days)
  stale  svc-seq-index   owner dana  last used 2026-11-01 (134 days)
GUARD: 5 accounts selected, limit is 2 per run. Nothing changed.
Check the inputs. If the number is right, split the work and get approval on the ticket.
exit code 3
175128b7c2558c3c
rollback-2027-03-15-inventory-FAKE.csv
```

Expected: five stale accounts, the GUARD line and exit code 3; the same hash before and after, because nothing was written; and only the rollback file left by the worked example. The two `svc-newpipe` accounts were used the day before and were not selected.

If it differs: if `ls` also lists a rollback file for `inventory-lims-FAKE.csv`, a run got past the guard: check that you did not add `--limit`. If `ls` finds no rollback file at all, you are in a folder where the RB-02 worked example never ran; the guard result teaches the same thing. Repeating this block is safe: the heredoc rewrites the inventory, and the guard writes nothing.

**Part 4: Make T-108 done**

Purpose: practice the fix the definition of done asks for: file the evidence first, then point the ticket at it.

Do: work on a labeled copy so the queue from Part 1 stays as it was. The block copies the queue, both registers and `dod.py` into `try-t108`, adds the VPN review export to the copy of the evidence register as `EV-281-03`, and runs `sed -i 's/EV-281-O3/EV-281-03/'` on the copy of the queue. In that `sed` command, `s/old/new/` replaces the first match on each line, and `-i` edits the file in place. Then it runs the check inside the copy.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the runbooks lab folder ~/m28lab/runbooks
cd ~/m28lab/runbooks
# Make the folder try-t108 for a labeled copy, so the queue from Part 1 stays as it was
mkdir -p try-t108
# Copy dod.py, both registers and the queue into try-t108
cp dod.py evidence-FAKE.csv runbooks-FAKE.csv tickets-FAKE.csv try-t108/
# Work in the copy folder
cd try-t108
# Add (>>) the VPN review export to the copy of the evidence register as EV-281-03
echo 'EV-281-03,Q1 2027 VPN administrators access review export' >> evidence-FAKE.csv
# Fix the evidence ID in the copy of the queue (letter O to zero); -i edits the file in place
sed -i 's/EV-281-O3/EV-281-03/' tickets-FAKE.csv
# Check the copied queue; print the exit code if it fails
python3 dod.py || echo "exit code $?"
)
```
```text
as of 2027-03-15; done = one owner, known runbook, known evidence ID, closure note of 6+ words
T-101  P2  closed  DONE
T-102  P2  closed  NOT DONE: no evidence ID; closure note too short ("done")
T-103  P2  open    PROBLEM: 2 owners (jlee;avega); SLA due 2027-03-17
T-104  P3  open    ok; SLA due 2027-03-23
T-105  P3  closed  DONE
T-106  P3  open    ok; SLA due 2027-03-07 BREACHED
T-107  P2  open    ok; SLA due 2027-03-16
T-108  P2  closed  DONE
8 tickets: 2 with problems, 1 open past SLA
exit code 1
```

Expected: compare your T-108 line and totals line with Part 1. Then check the T-108 line against all four items of the definition of done yourself: one owner, a known runbook, an evidence ID that is now in the register, and a closure note of at least six words. T-102, T-103 and T-106 have not changed, so look at the last line for the exit code.

If it differs: the block copies fresh files each time, so rerunning it undoes anything and the `>>` line is never added twice. If T-108 still shows an unknown evidence ID, check that the T-108 line in `tickets-FAKE.csv` contains `EV-281-O3` exactly; if T-108 is missing, run Part 1 first; if it appears twice, follow Part 1's If it differs step. The real queue in `~/m28lab/runbooks` is never touched.

**Part 5: Write the ticket comment after the guard fired**

Purpose: practice what an operator writes when a guard stops a run: what ran, what it said, what is held, and who decides.

Do: no command. Using your output from Part 3, write a ticket comment of three to five lines for the LIMS clean-up. Include the command and the inventory hash, what the guard reported and the exit code, that nothing changed, the next step and its owner, and who must approve the split. Write it so whoever picks up the ticket next could act on it without calling Ana.

Expected: a comment someone else could check line by line against the Part 3 output. Compare yours with the model answer under Check your answers.

If it differs: a comment such as "guard fired, will retry" names no hash, no next step and no decider: add them. If yours proposes `--limit 5`, reread Common mistakes.

## Summary

- A ticket is the durable record of one piece of work; give every ticket exactly one owner.
- A definition of done is the team's shared bar for closing any ticket: owner, runbook, evidence ID and a real closure note.
- An SLA states targets and the consequence of missing them; without an explicit consequence, it is almost certainly an SLO.
- A shift handoff is complete only when the receiver acknowledges each item; hold anything with unclear ownership.
- A runbook gives exact steps with verification, rollback and escalation, and its script defaults to a dry run.
- A per-run guard stops a wrong input from becoming a large change, as AWS's minimum-capacity fix did after February 28, 2017.
- An on-call rotation needs a written escalation path by severity and a load check; repeated alerts are toil to remove.

### Key terms

- **Ticket:** a tracked record of one piece of work: what is needed, its one owner, urgency, state, and links to evidence and procedures.
- **Definition of done:** a written checklist, shared by the whole team, of what must be true before any ticket may be marked closed.
- **Service level agreement (SLA):** an agreement between a service and its users that sets targets and states the consequences of missing them.
- **Shift handoff:** the scheduled transfer of responsibility for open work from one person to the next, completed only when the receiver acknowledges it.
- **Runbook:** a written, tested procedure for one operational task on specific systems, with exact commands, verification, rollback and when to escalate.
- **On-call rotation:** a schedule naming who must respond to urgent alerts in each period, usually with a primary, a secondary and a fixed handoff time.
- **Escalation path:** the written order of people to contact for an urgent problem, with how long to wait at each step, set by severity.
- **Toil:** operational work that is manual, repetitive, automatable and tactical, has no lasting value, and grows in step (linearly) with the service.

## Check your answers

1. **It has no evidence and no real closure note.** Being sure is not proof. The definition of done needs a known evidence ID, such as the export of the LIMS review filed as an evidence record, and a note of at least six words saying what was reviewed and the result. Until then the ticket goes back to Joe.
2. **A stated consequence.** Every missed target is reported monthly to the audit committee (FAKE). An SLO is a target with no agreed consequence; the report is what makes this an agreement with the research groups.
3. **Two owners means nobody owns it.** Moving it would leave Ana assuming Jordan still has part of it, and Jordan assuming Ana has all of it. Pat names one owner first; then it can move with a clear holder.
4. **The guard fired before any write.** Four accounts were selected against a limit of 2, so the script exited 3 and the hash stayed `92419b2e58250303`. The operator checks the inputs, sees 9 instead of 90, and reruns the dry run with the right value. They do not raise `--limit`.
5. **The rollback must exist before anything can go wrong.** If the change failed halfway, a rollback written afterward would capture the damaged state, or nothing at all. Writing it first means the undo exists before the first change.
6. **Pat is already primary that week.** A path that lists the same person twice has one fewer step than it claims: if Pat sleeps through a SEV2 page and Jordan misses it too, the 30-minute step calls Pat again and the path ends with nobody awake. The rule skips anyone already on the path and takes the next free name, Joe.

**Try it answers.**

1. The run printed `T-108  P2  closed  NOT DONE: unknown evidence ID EV-281-O3` and `8 tickets: 3 with problems, 1 open past SLA`. **The evidence ID has a letter O where a zero belongs.** The checker compares IDs with the evidence register, so a typo cannot hide behind a field that merely looks filled in. Correcting the letter is not enough on its own: the register holds no EV-281-03 yet. Ana files the VPN review export as an evidence record first, then points T-108 at that ID and reruns the check (Part 4).
2. The week of March 29 printed `jlee     avega     pwalsh` and `away: jdoe week of 2027-03-29`. **Ana becomes secondary that week.** She is qualified from March 15, so the rule may use her; tier 3 is Pat, so the path still names three different people. Whether a new analyst should be secondary in her fifth week is a judgment for Pat, not the script.
3. The run listed five stale accounts and printed `GUARD: 5 accounts selected, limit is 2 per run. Nothing changed.` with `exit code 3`; the hash stayed `175128b7c2558c3c` and the only rollback file was the earlier one. **Here the inputs were right and the guard still fired.** Ana confirms each account with Dana (T-107 style), then splits the work into approved runs of at most two, each with its own dry run and verification. Raising the limit to 5 would remove the safety the guard exists for. This teaching script has no option to pick accounts, so with it a split means a smaller inventory file per run, and that file is itself an input someone must check; a real tool would take an approved list of account names.
4. **File the evidence, then point the ticket at it.** In the copy, `EV-281-03` exists in the evidence register, so the check that failed in Part 1 has an ID to match, and the closure note already had eight words. The run printed `T-108  P2  closed  DONE` and `8 tickets: 2 with problems, 1 open past SLA`: in the copy, the ticket now meets the definition of done. The run still ends with exit code 1, because T-102, T-103 and T-106 are unchanged. In real work the evidence record is the actual export filed under its own ID, never a line typed to make a check pass.
5. **Say what ran, what it said, and who decides.** A comment that would do: "2027-03-15, Ana: ran disable-stale.py inventory-lims-FAKE.csv --as-of 2027-03-15 --apply (inventory hash 175128b7c2558c3c). GUARD: 5 accounts selected, limit 2 per run; exit code 3; hash unchanged, nothing changed. I skipped RB-02 step 1, the dry run; next time I start there. Next: Ana asks Dana to confirm all five are retired pipeline accounts. Held: splitting into runs of at most two needs Pat's approval under change control; the limit stays at 2." A reviewer can check every claim in it against the output.

## Sources and further reading

Sources checked as of November 20, 2026 (Module 28 review; first checked November 13, 2026). Northstar's tickets, accounts, pages, rotation and agreement are made-up teaching data.

- Amazon Web Services, [Summary of the Amazon S3 Service Disruption in the Northern Virginia (US-EAST-1) Region](https://aws.amazon.com/message/41926/) (post-event summary of February 28, 2017): the playbook, the incorrectly entered input, the index and placement restarts, affected services, the timeline, and the tool changes (slower removal, minimum-capacity safeguard, audit of other tools).
- Google, Site Reliability Engineering (2016 book, pages marked copyright 2017), [Chapter 11, Being On-Call](https://sre.google/sre-book/being-on-call/) by Andrea Spadaccini: the 25 percent on-call limit, about 6 hours per incident and at most 2 incidents per 12-hour shift, eight engineers for a single-site rotation, primary and secondary rotations, 5 and 30 minute response targets, and clear escalation paths. Google's practice, not a rule.
- Google, Site Reliability Engineering, [Chapter 5, Eliminating Toil](https://sre.google/sre-book/eliminating-toil/) by Vivek Rau: the definition and characteristics of toil and the goal of keeping it below 50 percent.
- Google, Site Reliability Engineering, [Chapter 4, Service Level Objectives](https://sre.google/sre-book/service-level-objectives/) by Chris Jones, John Wilkes and Niall Murphy with Cody Smith: the SLA as a contract with consequences, and how to tell it from an SLO.
- Ken Schwaber and Jeff Sutherland, [The 2020 Scrum Guide](https://scrumguides.org/scrum-guide.html) (November 2020): "Commitment: Definition of Done".

---

[Module 28 overview](00_Module_overview.md)

Next: [Staying current and knowing your limits](28-02_continuous-learning.md) (Lesson 28.2)
