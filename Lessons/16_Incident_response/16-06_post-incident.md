# Lesson 16.6: Learning from incidents

Module 16: Incident response · about 100 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In the summer of 2023, a China-linked espionage group that Microsoft calls Storm-0558 broke into the Microsoft-hosted mailboxes (Exchange Online) of 22 organizations and over 500 individuals, including senior U.S. government officials. It did it with forged authentication tokens signed by a Microsoft key created in 2016. On April 2, 2024, the U.S. Cyber Safety Review Board (CSRB), a government board set up to review major cyber incidents, published its review of the incident, dated March 20, 2024. Its conclusion was that the intrusion was preventable and should never have occurred, and that the attacker succeeded because of "a cascade of security failures at Microsoft." It also recorded that, as of the report, Microsoft didn't know how or when the attacker had obtained the key.

What makes the report worth studying here isn't the criticism. It's where the review looked. It didn't stop at the technical question of how the key was misused, and it didn't name an engineer to blame. It asked why the failures were possible: which decisions, priorities and processes let them happen, and what would have to change so they don't happen again. (In January 2025 the Department of Homeland Security ended the memberships of all its advisory committees, which removed the CSRB's members from outside government; the report itself still stands.) Its recommendations were about the organization, not one person: Microsoft's security culture, and practices for cloud service providers in general.

Every incident, however small, deserves a review that asks the same questions. And the cheapest time to learn is before an incident, by rehearsing one. This lesson covers both.

## Before you start

This lesson builds on these:

- Incident roles, severity and the NIST lifecycle, from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1).
- Situation reports and holding statements, from [Incident communication](16-04_incident-communication.md) (Lesson 16.4).
- Root cause, contributing factors and recovery acceptance criteria, from [Eradication and recovery](16-05_eradication.md) (Lesson 16.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3; nothing in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Eradication and recovery](16-05_eradication.md) (Lesson 16.5): The root cause is the weakness that, if fixed, would have prevented the incident. A contributing factor made it more likely, more damaging or slower to detect. Recovery acceptance criteria are conditions a system must meet before returning to use.

## What you'll be able to do

- Run a blameless post-incident review that focuses on systems, not people.
- Turn review findings into corrective actions that have owners, dates and a real change.
- Check that every root cause and contributing factor has an action.
- Plan and facilitate a tabletop exercise with injects, and turn its findings into actions.

## Post-incident review and exercises

### The problem

Northstar's portal has been back since November 6. It asks for phishing-resistant MFA, and it refuses uploads that could run as code. Everyone is tired, and there's a strong temptation to move on. But nothing about the next phishing campaign has changed unless the organization changes it. The incident is the most expensive training the team will ever get; the only question is whether anyone learns from it.

### The post-incident review

A **post-incident review** is a structured meeting and written report after an incident, examining what happened, why, what went well, and what should change, and producing corrective actions. It's sometimes called a postmortem, an after-action review or a lessons-learned meeting. [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) explained that NIST SP 800-61 Rev. 3 places lessons learned under the Improvement category (ID.IM) of the NIST Cybersecurity Framework (CSF) 2.0, part of its Identify function, and recommends sharing them as soon as they're identified, not saving them for one meeting at the end. Most organizations still hold a formal review as well. SP 800-61 Rev. 3 describes lessons-learned meetings held "when an incident's recovery efforts are concluding", and it sets no fixed deadline; hold yours soon after recovery, while memories are fresh.

A useful review covers:

- **The timeline**, from the incident timeline in [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2), including detection and response, not just the attack.
- **The root cause and contributing factors**, from [Eradication and recovery](16-05_eradication.md) (Lesson 16.5).
- **What went well.** The containment actions were planned together and started at one agreed time, isolating the whole server also cut off a service nobody had found yet, and later checks caught what the plan had missed. Things that worked should be kept deliberately, not left to luck next time.
- **What was hard.** Containment was declared at 14:00 while one account's sessions were still open, because nobody had checked. The search since then found nothing done with them, but that was luck. Then the unowned task, the hurried handoff, the draft statement that claimed too much.
- **What isn't known.** How the attacker became administrator on portal01, how their program got onto ws21, how the password of the third account (`bcole`) was taken, and where the exported data went. One question could be answered: the portal's own log, copied again before the server was replaced, shows no export by `bcole`. A review that leaves these out reads as if they were settled.
- **Changes to make**, each with an owner and a date.

### Blameless review

The most important rule is how people are discussed. A **blameless review** is a post-incident review that treats people's actions as the reasonable result of the information, tools and pressures they had at the time, and looks for the system conditions that made a mistake possible rather than for someone to punish. The idea comes from site reliability engineering: Google's SRE book calls blameless postmortems "a tenet of SRE culture", and says a blameless write-up "assumes that everyone involved in an incident had good intentions and did the right thing" with what they knew.

Blameless doesn't mean nobody is responsible, or that negligence is ignored. It means the review assumes people did what made sense to them at the time, and asks why it made sense. The reason is practical: if people expect to be blamed, they hide mistakes, and the review loses the facts it needs. Maya Patel (`mpatel`) entering a password on a convincing lookalike page isn't the finding. The finding is that one password was enough to export research data, and that nothing alerted on a 48,000-row export. What started the response was something else: the daily check of the proxy log against new lookalike domains, on November 4 at 12:10, a day after the exports.

Compare two sentences that could appear in Northstar's report:

- "Maya failed to notice the phishing page and gave away her password."
- "The lookalike page copied the portal's sign-in screen closely, and a password alone was enough to sign in."

The first ends the conversation. The second leads straight to the root cause.

### Corrective actions

A **corrective action** is a specific change, with an owner and a due date, that addresses a root cause or contributing factor identified in a review. The words that matter are specific and change. "Remind staff to be careful" changes nothing measurable. "Require phishing-resistant MFA on the portal" changes the system so the same attack fails. Good corrective actions:

- **Change a system, process or tool**, rather than asking people to try harder.
- **Have one owner and a due date**, and are tracked to completion like any other work.
- **Map to a finding.** Every root cause and contributing factor gets at least one action, or a recorded decision to accept the risk.

![A real incident's post-incident review and a tabletop exercise's after-action report both produce blameless findings. Each finding gets a corrective action that changes a system, process or tool, with one owner and a due date, tracked to completion, or a recorded decision to accept the risk.](assets/16-06-review-to-action.svg)

### Worked example: checking Northstar's corrective actions

The review's factors and its first draft of corrective actions are below. A teaching tool checks each action for an owner, a due date and vague wording, flags overdue actions on a given date, and lists any factor without an action.

Look at the two input files first. factors.txt has one factor per line: a kind (`root` for the root cause, `contrib` for a contributing factor, `detection` for a detection gap, `response` for something the team's own response lacked, `open` for a question the investigation didn't settle), some spaces, then the factor's text. actions.csv is a CSV file ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) that uses `|` instead of a comma as the separator, because action text can contain commas, as in "5,000 rows". Its header row names five columns: `action`, `addresses` (the text of the factor the action deals with), `owner`, `due` (a date written YYYY-MM-DD) and `status` (`open` or `done`). In the fourth action, `|||` leaves the owner and due date empty.

The 5,000 rows in the fifth action are a first guess. Before that alert goes live, Jordan Lee (`jlee`) compares it with a month of honest exports and moves it if normal work would set it off, as [Baselines, anomalies and measurement](../15_Detection_engineering/15-02_baselines.md) (Lesson 15.2) teaches.

The last line of the block runs the checker as if today were December 5, 2026. The date is passed in rather than read from the clock, so everyone gets the same output:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/review && cd ~/m16lab/review
# Write factors.txt: the review's findings by kind (root cause, contributing, detection, response, open), one per line
cat > factors.txt <<'EOF'
root        The portal accepted a password alone (no MFA)
contrib     Staff entered passwords on a lookalike page
contrib     The lookalike domain wasn't blocked
detection   No alert on unusually large exports
contrib     An unused service account was stored on portal01
contrib     The portal accepted uploads that the web server could run
detection   No alert when the portal's web server starts a command shell
open        How a portal user became administrator on portal01
open        How the attacker's program got onto ws21
open        How bcole's password was taken
open        Where the exported data went
detection   A request from the blocked address reached the new server
response    Containment was declared before anyone checked old sessions
response    The shift handoff named no owners and no times
response    Nobody owned the question of what lims-samples contains
response    No approved holding statement was ready
EOF
# Write actions.csv: the corrective actions (fields split by a bar): what, which factor it addresses, owner, due date, status
cat > actions.csv <<'EOF'
action|addresses|owner|due|status
Require phishing-resistant MFA for portal sign-in|The portal accepted a password alone (no MFA)|jdoe|2026-11-06|done
Refuse uploads that can run; store uploads where nothing runs|The portal accepted uploads that the web server could run|jdoe|2026-11-06|done
Run the portal's web service without administrator rights|How a portal user became administrator on portal01|jdoe|2026-11-06|done
Remind staff to be more careful with links|Staff entered passwords on a lookalike page|||open
Alert when one account exports more than 5,000 rows in an hour|No alert on unusually large exports|jlee|2026-12-15|open
Alert when the portal's web server starts a command shell|No alert when the portal's web server starts a command shell|jlee|2026-12-18|open
Finish the ws21 search; report the way in or accept the risk|How the attacker's program got onto ws21|jlee|2026-12-12|open
Search mail and proxy logs for bcole; report the result|How bcole's password was taken|jlee|2026-12-22|open
Cover the new server with the address block; test it from outside|A request from the blocked address reached the new server|jlee|2026-11-09|done
Treat both datasets as stolen; tell counsel and their owners|Where the exported data went|pwalsh|2026-11-10|done
Review all service accounts and disable unused ones|An unused service account was stored on portal01|jdoe|2026-12-01|open
Test an old password and session before declaring containment|Containment was declared before anyone checked old sessions|pwalsh|2026-11-20|done
Use a handoff form with an owner and a time for each action|The shift handoff named no owners and no times|pwalsh|2026-12-22|open
EOF
# Write actioncheck.py: flags actions with no owner, no due date, overdue or vague wording, and factors no action addresses
cat > actioncheck.py <<'EOF'
#!/usr/bin/env python3
"""Check a corrective action list (teaching tool).
Usage: actioncheck.py factors.txt actions.csv TODAY"""
import csv, sys
VAGUE = ('be more careful', 'remind', 'try to', 'be aware', 'as appropriate')
factors = [l.split(None, 1) for l in open(sys.argv[1]) if l.strip()]
actions = list(csv.DictReader(open(sys.argv[2]), delimiter='|'))
today = sys.argv[3]
for a in actions:
    issues = []
    if not a['owner']: issues.append('no owner')
    if not a['due']: issues.append('no due date')
    elif a['status'] != 'done' and a['due'] < today: issues.append('overdue')
    if any(v in a['action'].lower() for v in VAGUE): issues.append('vague: what will change?')
    print('%-5s %-66s %s' % (a['status'], a['action'], '; '.join(issues) or 'ok'))
covered = {a['addresses'] for a in actions}
for kind, text in factors:
    if text.strip() not in covered:
        print('NO ACTION for %s factor: %s' % (kind, text.strip()))
EOF
# Check the action list as of December 5, 2026
python3 actioncheck.py factors.txt actions.csv 2026-12-05
```

```text
done  Require phishing-resistant MFA for portal sign-in                  ok
done  Refuse uploads that can run; store uploads where nothing runs      ok
done  Run the portal's web service without administrator rights          ok
open  Remind staff to be more careful with links                         no owner; no due date; vague: what will change?
open  Alert when one account exports more than 5,000 rows in an hour     ok
open  Alert when the portal's web server starts a command shell          ok
open  Finish the ws21 search; report the way in or accept the risk       ok
open  Search mail and proxy logs for bcole; report the result            ok
done  Cover the new server with the address block; test it from outside  ok
done  Treat both datasets as stolen; tell counsel and their owners       ok
open  Review all service accounts and disable unused ones                overdue
done  Test an old password and session before declaring containment      ok
open  Use a handoff form with an owner and a time for each action        ok
NO ACTION for contrib factor: The lookalike domain wasn't blocked
NO ACTION for response factor: Nobody owned the question of what lims-samples contains
NO ACTION for response factor: No approved holding statement was ready
```

The root cause is addressed and done, and so is the upload hole: both had to be closed before the portal reopened. Four problems remain. "Remind staff to be more careful with links" has no owner, no date and no real change; a better action addresses the same factor by changing something, such as reporting lookalike domains automatically or making the portal's sign-in page show which device is signing in. The service account review is overdue on December 5, which is exactly how corrective actions die: quietly. And nobody wrote an action for the unblocked lookalike domain. That might be fine, since blocking one domain doesn't stop the next, but the review should record that decision rather than skip it. The last two lines are about the team's own response, the findings a review most easily drops, because nobody outside noticed them.

Two rows deserve a second look. The web shell was already on the server when the backup of November 4 was taken, and no alert would have shown it. The signal to use is behavior: a portal's web server process has no reason to start `cmd.exe` or `powershell.exe`, so when it does, somebody should look, whatever the file is called. And the web service action is marked done, but the question it addresses is still open. Taking administrator rights away from the service blocks one likely way. It doesn't show that the attacker used it.

### How the checker decides

Read actioncheck.py top to bottom. `sys.argv` holds the command-line arguments: the factors file, the actions file and today's date. `l.split(None, 1)` splits each non-blank factor line once, at the first run of spaces, into the kind and the rest of the text. `csv.DictReader(..., delimiter='|')` reads each row of actions.csv into a dictionary keyed by the header row, so `a['owner']` is that row's owner. For each action the tool builds a list of issues. `any(v in a['action'].lower() for v in VAGUE)` is true if any phrase in VAGUE appears anywhere in the lowercased action text. The format `'%-5s %-66s %s'` prints the status padded to 5 characters, the action padded to 66, then the issues joined with `; `, or `ok` when there are none. Finally `covered` is a set of every `addresses` value, and each factor whose text isn't in that set gets a `NO ACTION` line.

It's a teaching model, and four of its shortcuts matter:

- **Vague wording is a fixed list of five phrases.** "Educate users about phishing" passes, and "Send reminder emails before certificates expire" is flagged because it contains "remind". Deciding whether an action really changes something is the reviewer's job; the tool only catches the obvious phrases.
- **Overdue compares the dates as text.** That works only because YYYY-MM-DD dates sort in date order; a date written 12/1/2026 would give wrong answers. An action due on the day you check isn't overdue yet, and a `done` action is never overdue.
- **Coverage is an exact text match.** A factor counts as covered only when an action's `addresses` field matches its text character for character, so a typo gives a `NO ACTION` line. And any matching action counts, even a vague one with no owner: "Remind staff" covered the lookalike-page factor.
- **`done` is taken on trust.** Real teams track corrective actions in a ticket system and check that a finished action actually works, as in [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6)'s control validation, before closing it. A decision to accept a risk instead of fixing it needs someone with the authority to accept it ([Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1)).

### Check your understanding

1. Rewrite "`tgray` should have reported the email sooner" as a blameless finding that points at something the organization can change.
2. A colleague's corrective action reads "Remind staff to be more careful with links," with an owner and a date. Explain why it's still weak.
3. Name two things a post-incident review should record besides the root cause.

## Running a tabletop exercise

### The problem

The review found that Northstar's plan didn't say who owns the question "what's in this dataset?", and that the team had no holding statement ready. Those gaps were found by having an incident. It would have been much cheaper to find them in a meeting room, with coffee, before any real attacker arrived.

### Tabletop exercises and injects

A **tabletop exercise** is a discussion-based rehearsal in which the people who would handle an incident talk through a realistic scenario step by step, explaining what they would do, so that gaps in the plan, roles and communication show up before a real incident. Nothing is touched for real: no systems are switched off and no statements are published. Its value is in the questions it forces people to answer out loud, like "who can authorize that?", often for the first time.

The scenario unfolds through injects. An **inject** is a piece of new information introduced at a set point in an exercise, such as an alert, a phone call or a reporter's email, to move the scenario forward and force decisions. Each inject comes with questions for the players.

A tabletop exercise has a few standard parts:

- **An objective.** One or two things the exercise is meant to test, such as who can authorize a shutdown, or how fast the team can produce a holding statement. Without one, it becomes a pleasant chat.
- **Players**, the people who'd really do the work, in their real roles, including leadership and communications, not just the technical team.
- **A facilitator**, who presents the injects, asks follow-up questions, and keeps the exercise moving without solving problems for the players.
- **A note-taker**, who records decisions, disagreements and gaps. NIST SP 800-84, NIST's guide to exercises, calls this role the data collector.
- **An after-action report**, written after the exercise. SP 800-84 says it holds background (the purpose, objectives, participants and scenario), the observations of the facilitator and data collector, and recommendations for improving the plan. Each recommendation then becomes a corrective action, like the findings of a post-incident review. SP 800-61 Rev. 3 asks for an after-action report after real incidents too.

You don't need to write scenarios from scratch. CISA, the U.S. Cybersecurity and Infrastructure Security Agency, publishes more than 100 Tabletop Exercise Packages with customizable scenarios, objectives, discussion questions and after-action report templates.

### Worked example: a facilitator's script

The scenario below is made up for Northstar's first tabletop: ransomware on the research file share, a different incident from the portal, chosen to test whether the shutdown authority written in the plan works in practice. A teaching tool prints the facilitator's script:

**Linux**

```bash
# Make a second lab folder for the exercise and move into it
mkdir -p ~/m16lab/tabletop && cd ~/m16lab/tabletop
# Write scenario.json: a tabletop exercise (title, objective, players, timed injects with questions)
cat > scenario.json <<'EOF'
{"title": "Ransomware on the research file share", "objective": "Test who can authorize taking the file share offline, and how fast",
 "players": ["incident commander", "IT admin", "research lead (data owner)", "communications"],
 "injects": [
  {"t": "09:00", "event": "The service desk gets three calls: files on the research share have the extension .lockd", "ask": ["Who is told first?", "Is this an event or an incident? What severity?"]},
  {"t": "09:20", "event": "EDR shows encryption spreading to a second file server", "ask": ["Who can authorize taking the file servers offline?", "What does it cost the research team per hour?"]},
  {"t": "10:05", "event": "A reporter emails communications: 'We hear Northstar has been hit by ransomware. Comment?'", "ask": ["What does the holding statement say?", "Who approves it?"]},
  {"t": "13:00", "event": "Restore testing shows the last clean backup is from 26 hours ago", "ask": ["Who decides whether 26 hours of data loss is acceptable?", "What are the recovery acceptance criteria?"]}]}
EOF
# Write tabletop.py: prints the facilitator's script, every inject or only inject N
cat > tabletop.py <<'EOF'
#!/usr/bin/env python3
"""Print a facilitator's script for a tabletop exercise: one inject at a time (teaching tool).
Usage: tabletop.py scenario.json [N]   (N: show only inject N)"""
import json, sys
s = json.load(open(sys.argv[1]))
only = int(sys.argv[2]) if len(sys.argv) > 2 else None
if only is None:
    print('EXERCISE: %s\nObjective: %s\nPlayers: %s\n' % (s['title'], s['objective'], ', '.join(s['players'])))
for n, i in enumerate(s['injects'], 1):
    if only in (None, n):
        print('INJECT %d (%s): %s' % (n, i['t'], i['event']))
        for q in i['ask']:
            print('   ? ' + q)
EOF
# Print the whole script
python3 tabletop.py scenario.json
```

```text
EXERCISE: Ransomware on the research file share
Objective: Test who can authorize taking the file share offline, and how fast
Players: incident commander, IT admin, research lead (data owner), communications

INJECT 1 (09:00): The service desk gets three calls: files on the research share have the extension .lockd
   ? Who is told first?
   ? Is this an event or an incident? What severity?
INJECT 2 (09:20): EDR shows encryption spreading to a second file server
   ? Who can authorize taking the file servers offline?
   ? What does it cost the research team per hour?
INJECT 3 (10:05): A reporter emails communications: 'We hear Northstar has been hit by ransomware. Comment?'
   ? What does the holding statement say?
   ? Who approves it?
INJECT 4 (13:00): Restore testing shows the last clean backup is from 26 hours ago
   ? Who decides whether 26 hours of data loss is acceptable?
   ? What are the recovery acceptance criteria?
```

The tool reads scenario.json with `json.load`, prints the title, objective and players, then numbers the injects from 1 with `enumerate(..., 1)`. Give it a number as a second argument and it prints only that inject, without the header; a number with no matching inject prints nothing.

Look at how the injects are built. Each one adds pressure and forces a decision the plan should already answer. Inject 2 tests the objective directly: encryption is spreading, so who can take the servers offline, and does everyone in the room agree? Inject 3 tests communication under time pressure, and [Incident communication](16-04_incident-communication.md) (Lesson 16.4)'s holding statement. Inject 4 tests the recovery acceptance and restore-point questions from [Eradication and recovery](16-05_eradication.md) (Lesson 16.5). The times matter too: 20 minutes between the first two injects, then 45 minutes, then almost three hours, tell players how fast the situation moves.

During the exercise the facilitator should resist answering. If nobody knows who can authorize the shutdown, the right move is to let the silence happen and have the note-taker write it down. That silence is the finding.

### Worked example: from findings to actions

Suppose the exercise ran and the note-taker recorded three findings. The same corrective action checker used for the review works here. The block runs `~/m16lab/review/actioncheck.py` from the first worked example, so run that block first if the file is missing. This folder gets its own actions.csv; the review's file isn't touched:

**Linux**

```bash
# Work in the exercise folder
cd ~/m16lab/tabletop
# Write findings.txt: what the exercise found
cat > findings.txt <<'EOF'
contrib     Nobody knew who could authorize taking the file servers offline; 25 minutes lost finding out
contrib     No holding statement template existed; communications drafted one from scratch
detection   Nobody knew how old the last clean backup was until restore testing began
EOF
# Write actions.csv: the exercise's actions, in the same format as the review's
cat > actions.csv <<'EOF'
action|addresses|owner|due|status
Name who can take file servers offline, and a deputy, in the plan|Nobody knew who could authorize taking the file servers offline; 25 minutes lost finding out|pwalsh|2026-12-10|open
Draft and pre-approve a holding statement template|No holding statement template existed; communications drafted one from scratch|comms-lead|2026-12-17|open
EOF
# Check them with the same tool from the review folder
python3 ~/m16lab/review/actioncheck.py findings.txt actions.csv 2026-12-05
```

```text
open  Name who can take file servers offline, and a deputy, in the plan  ok
open  Draft and pre-approve a holding statement template                 ok
NO ACTION for detection factor: Nobody knew how old the last clean backup was until restore testing began
```

Two findings have good actions. The third, nobody knowing how old the last clean backup was, has none. That's the kind of gap that's easy to discuss in the room and forget afterward, which is why the after-action report and its tracker matter as much as the exercise itself. A sensible action would make the backup age visible on a dashboard, or schedule regular restore tests as in [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).

### Check your understanding

4. What's the difference between a tabletop exercise and a real incident, in terms of what players actually do?
5. Write one more inject for the ransomware scenario that would test out-of-band communication ([Incident communication](16-04_incident-communication.md) (Lesson 16.4)), with one question for the players.
6. You're coaching a new tabletop facilitator. Explain how they should handle the moment in inject 2 when the room can't name who may approve taking the file servers offline, and why.

## Common mistakes

**Skipping the review because the incident was small.** Small incidents are cheap lessons. Review them, more briefly.

**Naming a person as the cause.** People act on the information and pressures they have. Find the system condition that made the mistake possible, or people will start hiding mistakes.

**Writing corrective actions that change nothing.** "Be more careful" and "remind staff" aren't changes. Every action should change a system, process or tool, and have an owner and a date.

**Not tracking actions to completion.** Corrective actions are forgotten quietly. Track them like any other work, and check them at the next review.

**Running a tabletop without an objective.** Decide what you're testing before writing injects, invite the people who'd really decide, and turn every gap into an action.

## Try it

This exercise takes about 70 minutes. It reuses the files from both worked examples: `~/m16lab/review` (factors.txt, actions.csv and actioncheck.py) and `~/m16lab/tabletop` (scenario.json and tabletop.py). If either folder is missing, or you've changed its files, rerun that worked example's block; it rewrites every file from scratch. Each part starts with `cd` into the folder it needs.

**Part 1: Check the actions two weeks later**

Purpose: see how corrective actions slip when nobody chases them.

Do: run the checker as if today were December 20. `| head -13` passes the output to `head`, which keeps only the first thirteen lines: the thirteen action lines, without the factor lines below them.

**Linux**

```bash
# Work in the review folder
cd ~/m16lab/review
# Check the list as of December 20; head -13 keeps the first thirteen lines
python3 actioncheck.py factors.txt actions.csv 2026-12-20 | head -13
```

```text
done  Require phishing-resistant MFA for portal sign-in                  ok
done  Refuse uploads that can run; store uploads where nothing runs      ok
done  Run the portal's web service without administrator rights          ok
open  Remind staff to be more careful with links                         no owner; no due date; vague: what will change?
open  Alert when one account exports more than 5,000 rows in an hour     overdue
open  Alert when the portal's web server starts a command shell          overdue
open  Finish the ws21 search; report the way in or accept the risk       overdue
open  Search mail and proxy logs for bcole; report the result            ok
done  Cover the new server with the address block; test it from outside  ok
done  Treat both datasets as stolen; tell counsel and their owners       ok
open  Review all service accounts and disable unused ones                overdue
done  Test an old password and session before declaring containment      ok
open  Use a handoff form with an owner and a time for each action        ok
```

Expected: thirteen lines, one per action, in the same order as on December 5. Compare each line's issues with the December 5 output. What has changed, and what should the team do about it?

If it differs: `No such file or directory` means the review folder is missing; rerun the first worked example's block. If the lines don't match the thirteen actions in the worked example, actions.csv was changed; rerun the block to rewrite it.

**Part 2: Facilitate one inject**

Purpose: practice what a facilitator does before reading an inject aloud: look at it alone and know what the players must decide.

Do: print inject 3 only. Then answer three injects as the players would, in two or three sentences each: inject 3, and injects 2 and 4 from the worked example's script. Who decides, and what must they know first?

**Linux**

```bash
# Work in the exercise folder
cd ~/m16lab/tabletop
# Print inject 3 only
python3 tabletop.py scenario.json 3
```

```text
INJECT 3 (10:05): A reporter emails communications: 'We hear Northstar has been hit by ransomware. Comment?'
   ? What does the holding statement say?
   ? Who approves it?
```

Then answer its two questions for Northstar in two or three sentences, using what you learned in [Incident communication](16-04_incident-communication.md) (Lesson 16.4).

Expected: inject 3 and its two questions, with no EXERCISE header above them.

If it differs: a number with no inject, such as 5, prints nothing; use 1 to 4. A word instead of a number stops with a `ValueError` traceback. A `FileNotFoundError` means the tabletop folder is missing; rerun the second worked example's block.

**Part 3: Fix the action list**

Purpose: replace the vague action with a real change, record the decision about the lookalike domain, and write two actions yourself, so every factor is covered.

Do: the block makes a fixed copy, actions-fixed.csv, and leaves actions.csv as it was. `sed 's/OLD/NEW/'` replaces the first match of OLD on each line with NEW. Here OLD is `^Remind staff to be more careful with links|.*$`: a line that starts (`^`) with the vague action, then anything (`.*`) up to the end of the line (`$`). In sed's basic patterns `|` is an ordinary character, so it matches the separator. `> actions-fixed.csv` writes sed's output to the new file. `cat >> actions-fixed.csv` then appends one line: the decision to accept the lookalike-domain risk. The last command checks the fixed copy on December 5.

**Linux**

```bash
# Work in the review folder
cd ~/m16lab/review
# Replace the vague "Remind staff" row with a concrete action, owner and date, writing actions-fixed.csv
sed 's/^Remind staff to be more careful with links|.*$/Add a Report phishing button to the mail client that alerts the security team|Staff entered passwords on a lookalike page|jdoe|2026-12-19|open/' actions.csv > actions-fixed.csv
# Append one row (>>): a recorded risk acceptance for the lookalike-domain factor
cat >> actions-fixed.csv <<'EOF'
Accept risk: lookalike domains change faster than blocklists; phishing-resistant MFA limits the impact|The lookalike domain wasn't blocked|pwalsh|2026-12-05|done
EOF
# Check the fixed list as of December 5
python3 actioncheck.py factors.txt actions-fixed.csv 2026-12-05
```

```text
done  Require phishing-resistant MFA for portal sign-in                  ok
done  Refuse uploads that can run; store uploads where nothing runs      ok
done  Run the portal's web service without administrator rights          ok
open  Add a Report phishing button to the mail client that alerts the security team ok
open  Alert when one account exports more than 5,000 rows in an hour     ok
open  Alert when the portal's web server starts a command shell          ok
open  Finish the ws21 search; report the way in or accept the risk       ok
open  Search mail and proxy logs for bcole; report the result            ok
done  Cover the new server with the address block; test it from outside  ok
done  Treat both datasets as stolen; tell counsel and their owners       ok
open  Review all service accounts and disable unused ones                overdue
done  Test an old password and session before declaring containment      ok
open  Use a handoff form with an owner and a time for each action        ok
done  Accept risk: lookalike domains change faster than blocklists; phishing-resistant MFA limits the impact ok
NO ACTION for response factor: Nobody owned the question of what lims-samples contains
NO ACTION for response factor: No approved holding statement was ready
```

Now write the two missing actions yourself, for the two response findings. Copy the fixed list, add your two rows to the copy, and check it:

**Linux**

```bash
# Work in the review folder
cd ~/m16lab/review
# Copy the fixed list, so your own rows go in a file of their own
cp actions-fixed.csv actions-mine.csv
# Open the copy in nano; add two rows at the end, then save with Ctrl+O, Enter and leave with Ctrl+X
nano actions-mine.csv
# Check your list as of December 5
python3 actioncheck.py factors.txt actions-mine.csv 2026-12-05
```

Each row has the five columns `action|addresses|owner|due|status`. Copy the `addresses` text from the `NO ACTION` line, give the action one owner and a date after December 5, and make it change something.

Expected: the first block prints fourteen action lines and two `NO ACTION` lines, and the only issue on an action is `overdue` on the service account review. The second prints your two rows as `ok`, and no `NO ACTION` line.

If it differs: if "Remind staff" is still there, sed found no match; copy the whole sed line again. A `NO ACTION` line for your own rows means an `addresses` value doesn't match its factor exactly; compare the spelling with factors.txt. The first block is safe to repeat: `>` rewrites actions-fixed.csv from actions.csv every time, so the appended line appears only once. To start over, just run it again; actions.csv is never changed.

**Part 4: Decide what to escalate**

Purpose: practice the reviewer's decision and writing, not just running the tool.

Do: check the fixed list on December 20. You need actions-fixed.csv from Part 3.

**Linux**

```bash
# Work in the review folder
cd ~/m16lab/review
# Check the fixed list as of December 20
python3 actioncheck.py factors.txt actions-fixed.csv 2026-12-20
```

```text
done  Require phishing-resistant MFA for portal sign-in                  ok
done  Refuse uploads that can run; store uploads where nothing runs      ok
done  Run the portal's web service without administrator rights          ok
open  Add a Report phishing button to the mail client that alerts the security team overdue
open  Alert when one account exports more than 5,000 rows in an hour     overdue
open  Alert when the portal's web server starts a command shell          overdue
open  Finish the ws21 search; report the way in or accept the risk       overdue
open  Search mail and proxy logs for bcole; report the result            ok
done  Cover the new server with the address block; test it from outside  ok
done  Treat both datasets as stolen; tell counsel and their owners       ok
open  Review all service accounts and disable unused ones                overdue
done  Test an old password and session before declaring containment      ok
open  Use a handoff form with an owner and a time for each action        ok
done  Accept risk: lookalike domains change faster than blocklists; phishing-resistant MFA limits the impact ok
NO ACTION for response factor: Nobody owned the question of what lims-samples contains
NO ACTION for response factor: No approved holding statement was ready
```

Then write a three-sentence update to the manager who owns Northstar's corrective action list: how many actions are overdue, which one you'd chase first and why, and what you're asking for.

Expected: every action that is past its due date and not `done` says `overdue`; the `done` actions and the two due on December 22 say `ok`. The two `NO ACTION` lines are there again, because this is the list without your rows.

If it differs: `No such file or directory` for actions-fixed.csv means Part 3 hasn't been run; run it first.

**Part 5: Write an inject of your own**

Purpose: practice planning a tabletop: an inject should force a decision the plan ought to answer.

Do: the block runs a short Python program from a heredoc (`python3 -` reads the program from standard input). It loads scenario.json, appends one new inject to the list of injects, writes the result to scenario-plus.json with `json.dump`, and then prints only the new inject.

**Linux**

```bash
# Work in the exercise folder
cd ~/m16lab/tabletop
# Run the Python below: adds a fifth inject (bring the share back early) and writes scenario-plus.json
python3 - <<'EOF'
import json
s = json.load(open('scenario.json'))
injects = s['injects']
injects.append({"t": "15:30", "event": "The research lead asks IT to bring the file share back now, before anyone has confirmed the attacker is gone",
                "ask": ["Who decides when the share comes back?", "Which recovery acceptance criteria must be met first?"]})
with open('scenario-plus.json', 'w') as f:
    json.dump(s, f, indent=1)
EOF
# Print the new inject 5
python3 tabletop.py scenario-plus.json 5
```

```text
INJECT 5 (15:30): The research lead asks IT to bring the file share back now, before anyone has confirmed the attacker is gone
   ? Who decides when the share comes back?
   ? Which recovery acceptance criteria must be met first?
```

Now write an inject of your own: change the time, the event and the two questions inside the quotes, keeping every quote and bracket, and run the block again. Make it test one decision from the review, such as who approves an emergency change.

Expected: INJECT 5 with your time, event and two questions. scenario.json itself is unchanged, and rerunning the block rebuilds scenario-plus.json from it, so the new inject is never added twice.

If it differs: a `SyntaxError` or `JSONDecodeError` usually means a quote or bracket was lost while you edited; copy the block again and change only the text between quotes. If nothing prints, check the last line asks for inject 5.

**Part 6: Write a short review from raw notes**

Purpose: do what the first objective asks. So far the findings were given to you; here you write them, from notes as messy as real ones.

Do: the first block saves the notes of Northstar's response. Times are UTC, the first number is the day in November, and the quotes come from the phone bridge. It also saves a weak review by a colleague and checks it. The notes and quotes were made up for this part.

**Linux**

```bash
# Work in the review folder
cd ~/m16lab/review
# Write raw-notes.txt: the notes of the response, from detection to reopening
cat > raw-notes.txt <<'EOF'
04 morning  dana's account: an unknown phone, then a sign-in from 203.0.113.77. Account disabled. Handled as a case of its own
04 12:10    daily proxy check: staff visited a new lookalike of the portal the day before
04 12:16    jdoe: "That address? Jordan had it on the screen this morning and did nothing with it. Careless."
04 12:31    bcole signs in to the portal from 203.0.113.77
04 12:52    pwalsh: "Exports are STILL on? Who is asleep there?"
04 12:55    portal exports switched off
04 13:10    evidence collection starts on ws21 and portal01
04 13:45    pwalsh briefs counsel on the two exports
04 14:00    three accounts reset, ws21 and portal01 isolated. Containment declared
04 15:00    mail search done: the message is in three more mailboxes
05 08:10    clean portal server ready
05 09:05    pwalsh: "Theo's old session still works. Jordan forgot it."
05 09:20    tgray's sessions ended, an old one refused
06 07:00    portal reopened, first for people with a security key
EOF
# Write factors-weak.txt: the colleague's two findings
cat > factors-weak.txt <<'EOF'
response    Jordan did nothing with the address from the morning case
response    People were asleep while exports were still on
EOF
# Write actions-weak.csv: the colleague's two actions
cat > actions-weak.csv <<'EOF'
action|addresses|owner|due|status
Remind analysts to look at closed cases|Jordan did nothing with the address from the morning case|jlee||open
React faster next time|People were asleep while exports were still on||2026-12-18|open
EOF
# Check the weak review as of December 5
python3 actioncheck.py factors-weak.txt actions-weak.csv 2026-12-05
```

```text
open  Remind analysts to look at closed cases                            no due date; vague: what will change?
open  React faster next time                                             no owner
```

The checker sees the missing date, the missing owner and the word "remind". It doesn't see that both findings blame people, or that "React faster next time" changes nothing. That's your job. Now write your own review in three steps:

1. **The timeline of the response.** Six to eight lines: time, what happened, and nothing about what anyone should have done. Work out three gaps: from detection to exports off, from detection to briefing counsel, and from detection to the moment containment was really complete.
2. **Two findings without blame** that aren't in factors.txt yet. Each says what the process, tool or plan lacked. If the notes show that something took long but not why, write the delay as the finding and the "why" as a question for the meeting.
3. **Two actions**, one per finding, each with an owner and a date after December 5.

Put the findings and actions in files of your own and check them:

**Linux**

```bash
# Work in the review folder
cd ~/m16lab/review
# Start your files from the weak ones
cp factors-weak.txt factors-response.txt && cp actions-weak.csv actions-response.csv
# Replace both findings with yours (save with Ctrl+O, Enter; leave with Ctrl+X)
nano factors-response.txt
# Replace both actions with yours; copy each finding's text into the second column
nano actions-response.csv
# Check your review as of December 5
python3 actioncheck.py factors-response.txt actions-response.csv 2026-12-05
```

Expected: two lines that end in `ok`, and no `NO ACTION` line. Then read your findings once more: does a name or a judgment about a person stand in them? If so, rewrite them, because the checker won't tell you.

If it differs: `NO ACTION` means the second column doesn't match the finding's text exactly. An `IndexError` or `ValueError` from the checker means a line in factors-response.txt has only one word, so the kind (`response`) or the text is missing.

## Summary

- A post-incident review examines what happened, why, what went well and what should change, and produces corrective actions.
- Blameless reviews look for the system conditions behind mistakes, because people who fear blame hide the facts a review needs.
- Corrective actions change a system, process or tool, have an owner and a date, map to a finding, and are tracked to completion.
- A tabletop exercise rehearses an incident through discussion, using injects to force the decisions a plan should already answer.
- Exercises need an objective, the real decision-makers, a facilitator who doesn't solve problems for players, and an after-action report.
- Findings from exercises become corrective actions, just like findings from real incidents.

### Key terms

- **Post-incident review:** A structured meeting and report after an incident that examines what happened, why, what went well and what should change, and produces corrective actions.
- **Blameless review:** A post-incident review that treats people's actions as reasonable given what they knew at the time, and looks for the system conditions behind mistakes instead of someone to punish.
- **Corrective action:** A specific change, with an owner and due date, that addresses a root cause or contributing factor found in a review or exercise.
- **Tabletop exercise:** A discussion-based rehearsal in which responders talk through a realistic incident scenario step by step to find gaps before a real incident.
- **Inject:** A piece of new information introduced at a set point in an exercise to move the scenario forward and force decisions.

## Check your answers

1. A good answer: **"The phishing email looked like a routine portal message, and staff had no quick way to report a suspicious one."** That points at changes like a report button or clearer guidance, instead of at Theo Gray (`tgray`).
2. **Because it doesn't change anything that would make the attack fail next time.** People will still be fooled sometimes. A strong action changes the system, for example MFA that a lookalike page can't capture, or automatic reporting of lookalike domains.
3. Any two of: **the timeline** (including detection and response), **the contributing factors**, **what went well**, **what was hard**, and **corrective actions with owners and dates.**
4. **In a tabletop exercise, players only discuss what they would do.** No systems are touched and no statements are published; the goal is to find gaps in the plan, roles and communication.
5. A good answer: "10:30: IT discovers that the attacker has an administrator account in the email system." Question: **"Where does the response team coordinate now, and how does everyone find out?"**
6. **Let the gap stand and have it recorded.** The facilitator shouldn't solve it for them, because the purpose of the exercise is to find exactly this kind of gap before a real incident. It becomes a finding and then a corrective action.

**Try it answers.**

1. The real run now shows the export alert, the command shell alert and the ws21 search as `overdue`, as well as the service account review. **Four actions have slipped, three of them since December 5.** The vague "Remind staff" action still has its problems too, and `head -13` hid the three `NO ACTION` lines, which haven't gone away. The team should check whether the late actions are blocked, re-plan them with realistic dates, and raise them with whoever owns the corrective action list, rather than letting them fade.
2. The real run printed inject 3, the reporter's email, with `What does the holding statement say?` and `Who approves it?`. A good answer: a short statement acknowledging an incident affecting some systems, saying the team is working to restore them and will share an update at a stated time, with no claims about cause or data; approved by whoever the plan names, for example the incident commander together with communications.

    Inject 2: **the incident commander may order it, and the plan should let the on-call IT admin act alone when encryption is spreading.** Disconnect the servers from the network and leave the power on, so memory survives. The research lead puts a number on each hour without the share; that number belongs in the plan, not in the meeting. Inject 4: **the data owner, here the research lead, decides whether 26 hours may be lost,** the role that knows which work can be repeated. IT says what other copies exist and what they cost, and leadership decides if the loss goes beyond what the plan allows. Nothing comes back before the way in is closed, the backup is checked for the attacker's items, and passwords and sessions are reset.
3. **After your two rows, every factor has an action, and the only issue left is the overdue service account review.** Two rows that would do: `Name an owner for each dataset, with its fields listed, in the data inventory|Nobody owned the question of what lims-samples contains|dana|2026-12-18|open` and `Write a holding statement template and have it approved in advance|No approved holding statement was ready|pwalsh|2026-12-18|open`. Each leaves something behind that the next incident can use: a list and a text. The phishing report button changes a tool and has an owner and a date. The risk decision is recorded with an owner; in a real review, note who has the authority to accept that risk ([Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1)). Your own wording can differ, as long as it avoids the vague phrases and its `addresses` text matches the factor exactly.
4. **Chase the action that closes the biggest gap first.** A good update: "Five corrective actions are past due: the service account review (due December 1), the ws21 search (December 12), the export alert (December 15), the command shell alert (December 18) and the phishing report button (December 19). The export alert matters most, because nothing would yet alert on a repeat of the 48,000-row export. I'm asking Jordan Lee (`jlee`) and Joe Doe (`jdoe`) for new dates by Friday, and for what's blocking them." The ws21 search is a defensible first choice too: until it's finished, nobody can say who else received the same program. The real run marks those five `overdue`.
5. A good inject adds pressure and forces a decision, for example "16:00: Finance asks whether the team can buy outside incident response help today", with the questions **"Who can approve the spending?"** and **"Who briefs the new team?"**. If nobody in the room can answer, that's a finding for the after-action report.
6. Gaps: **45 minutes** from detection to exports off (12:10 to 12:55), **95 minutes** to briefing counsel (12:10 to 13:45), and **21 hours 10 minutes** to complete containment (November 4, 12:10 to November 5, 09:20), not the 1 hour 50 minutes that "declared at 14:00" suggests. Two findings that fit the notes:

    - `response    A new case's addresses aren't looked up in the other recent cases`
    - `response    Exports stayed on for 45 minutes after detection`

    And two actions, both `ok` in the real run:

    - `Add a step to the case form: search every address in the last 30 days of cases|A new case's addresses aren't looked up in the other recent cases|jlee|2026-12-11|open`
    - `Let the on-call responder switch portal exports off alone; test it each quarter|Exports stayed on for 45 minutes after detection|jdoe|2026-12-18|open`

    The second finding doesn't say why it took 45 minutes, because the notes don't. Ask in the meeting: did nobody know how, or did nobody dare without permission? The briefing of counsel after 95 minutes is a good finding too. `tgray`'s session is already in factors.txt. "Jordan forgot it" becomes "nothing in the containment checklist asked for a test of an old session". Compare the weak review: its findings name people, and nothing in it would be different at the next incident.

## Sources and further reading

Sources and facts checked as of November 13, 2026. The first worked example and Parts 1, 3 and 4 were run on December 31, 2026.

- Cyber Safety Review Board, [Review of the Summer 2023 Microsoft Exchange Online Intrusion](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion) (CISA's page for the report, which is dated March 20, 2024 and was released April 2, 2024; checked November 19, 2026): the primary source for "preventable and should never have occurred", "a cascade of security failures at Microsoft", the 22 organizations and over 500 individuals, the forged tokens signed by a key created in 2016, that Microsoft did not know how or when Storm-0558 obtained the key, and the recommendations on Microsoft's security culture and on cloud service providers.
- U.S. Department of Homeland Security, [Cyber Safety Review Board Releases Report on Microsoft Online Exchange Incident from Summer 2023](https://www.dhs.gov/news/2024/04/02/cyber-safety-review-board-releases-report-microsoft-online-exchange-incident-summer) (release date April 2, 2024, checked November 19, 2026).
- Nextgov/FCW, [DHS cyber review board cleaned out in Trump move to eliminate 'misuse of resources'](https://www.nextgov.com/cybersecurity/2025/01/dhs-cyber-review-board-cleaned-out-trump-move-eliminate-misuse-resources/402386) (January 2025): the DHS memo "directing the termination of all current memberships on advisory committees within DHS", which cleared the CSRB of its members from outside government.
- Google, Site Reliability Engineering, [Chapter 15: Postmortem Culture: Learning from Failure](https://sre.google/sre-book/postmortem-culture/): "Blameless postmortems are a tenet of SRE culture" and the blameless write-up that "assumes that everyone involved in an incident had good intentions and did the right thing".
- NIST, [SP 800-84, Guide to Test, Training, and Exercise Programs for IT Plans and Capabilities](https://csrc.nist.gov/pubs/sp/800/84/final) (September 2006): tabletop exercises, the facilitator and data collector roles, and what an after-action report contains.
- CISA, [CISA Tabletop Exercise Packages](https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages): over 100 packages with customizable objectives, scenarios, discussion questions and after-action report templates.
- NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): lessons learned within the CSF 2.0 Improvement category (ID.IM), shared as soon as they're identified; lessons-learned meetings "when an incident's recovery efforts are concluding"; an after-action report after an incident (RC.RP-06).

---

Previous: [Eradication and recovery](16-05_eradication.md) (Lesson 16.5)

[Module 16 overview](00_Module_overview.md)

Next: [Mission 16](99_Mission.md)
