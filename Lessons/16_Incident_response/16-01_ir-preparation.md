# Lesson 16.1: Preparing for incidents

Module 16: Incident response · about 100 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

It's 05:10 on a Wednesday in Arizona. A lookalike of Northstar's research portal has been collecting staff passwords, and an attacker has been signing in to the real portal with them and exporting research data. Somebody now has to decide whether to take the portal offline, which stops a dozen research teams and two partner universities from working. Can the on-call analyst make that call? Can the IT manager? Who tells the partners, and what are they allowed to say? Who calls the lawyers?

Every one of those questions has a good answer, and none of them is a technical question. If the answers are decided at 05:10 by whoever is awake, they're decided badly, slowly, or by the wrong person. NIST's incident response guidance makes the same point plainly: an organization's policies should define "which roles have the authority to confiscate, disconnect, or shut down technology assets." Incident response succeeds or fails mostly on work done before the incident: who is in charge, what counts as an incident, how severe it is, and what the plan says to do. This lesson is that preparation.

## Before you start

This lesson builds on these:

- The incident responder role, from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2).
- Alert dispositions, escalation and playbooks, from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4).
- Detections and what they're worth, from [Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3).
- Change control, from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user. Module 16's labs need Python 3 and, in two Try it steps, jq; nothing else needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3 and jq 1.7.1 (that package's `jq --version` prints `jq-1.7`).

Check for jq with `jq --version`. If it's missing, the next command installs it. It changes the system, so run it only in WSL2 or the lab guest:

**Linux**
```
# Install jq
sudo apt install jq
```

No jq, or no sudo? That's fine. Every Try it step in this lesson that uses jq also gives a `python3` command that writes the same file.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Describe the roles an incident needs and check a roster for missing authority and missing backups.
- Tell a security event from a security incident, and assign a severity with stated criteria.
- Explain the incident response lifecycle in both the classic four-phase form and NIST SP 800-61 Revision 3's CSF 2.0 form.
- Record an incident in VERIS terms, as actor, action, asset and attribute, so it can be counted and shared.
- Say what an incident response plan must contain before the first incident.

## Roles and authority

### The problem

During an incident, many people work at once under pressure: analysts, system administrators, managers, lawyers, communications staff. Without clear roles, two people give contradictory instructions, nobody tells the business what's happening, and an urgent decision waits while everyone assumes someone else will make it.

### Who does what

An **incident response plan** is a documented, approved description of how an organization prepares for, detects, responds to and recovers from security incidents: who is involved, who decides what, how incidents are classified, how people communicate, and which playbooks apply. It's written, approved by leadership and tested before it's needed. Typical roles in it:

- An **incident commander** is the person who leads the response to an incident: coordinating the work, making or obtaining decisions, and owning the overall status. The incident commander doesn't need to be the best technician; often they shouldn't be, because hands-on work and coordination compete for the same attention. The title comes from the Incident Command System (ICS) that FEMA teaches U.S. emergency responders, in which the Incident Commander is responsible for the overall management of the incident; NIST SP 800-61 Revision 3 calls the same role an incident lead.
- A technical lead directs the investigation and containment work (often a senior analyst or incident responder, the role from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2)).
- A communications lead handles messages to staff, leadership, customers and partners ([Incident communication](16-04_incident-communication.md) (Lesson 16.4)).
- Legal, privacy and HR contacts advise on obligations, evidence and people issues.
- An executive sponsor holds authority for decisions with major business impact, such as shutting down a critical service.

Every role needs a named person and a backup, and every high-impact decision needs a named role with the authority to make it. NIST SP 800-61 Revision 3 notes that leadership may hold decision-making authority over high-impact actions such as shutting down or rebuilding critical services, while policies define which roles may confiscate, disconnect or shut down technology. Write it down, so nobody has to guess under pressure.

### Worked example: checking Northstar's roster

Northstar's draft plan names its roles and the decisions each role owns. The roster is made up for this lesson. A teaching tool checks it for decisions nobody can make (no owner, or an owner role with nobody in it), roles without a backup, and people holding several roles:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/preparation && cd ~/m16lab/preparation
# Write roster.json: Northstar's made-up IR roles (who holds each) and which role owns each decision
cat > roster.json <<'EOF'
{"roles": {
   "incident commander": ["pwalsh", "jdoe"],
   "technical lead": ["jlee"],
   "communications lead": ["dana"],
   "legal contact": [],
   "executive sponsor": ["cfo"]},
 "decisions": {
   "declare an incident": "incident commander",
   "isolate a workstation": "technical lead",
   "disable a user account": "technical lead",
   "shut down the research portal": "executive sponsor",
   "contact law enforcement": "legal contact",
   "notify research partners": null}}
EOF
# Write rostercheck.py: flags decisions with no owner or an empty owner role, roles with no backup, and people holding several roles
cat > rostercheck.py <<'EOF'
#!/usr/bin/env python3
"""Check an incident response roster for gaps (teaching tool). Usage: rostercheck.py roster.json"""
import json, sys
from collections import Counter

r = json.load(open(sys.argv[1]))
roles, decisions = r['roles'], r['decisions']
problems = []
for decision, role in decisions.items():
    if role is None:
        problems.append('nobody has authority to "%s"' % decision)
    elif not roles.get(role):
        problems.append('"%s" belongs to %s, but no one holds that role' % (decision, role))
for role, people in roles.items():
    if len(people) == 1:
        problems.append('%s has no backup (%s only)' % (role, people[0]))
held = Counter(p for people in roles.values() for p in people)
for person, n in held.items():
    if n > 1:
        problems.append('%s holds %d roles' % (person, n))
print('%d roles, %d decisions, %d problems' % (len(roles), len(decisions), len(problems)))
for p in problems:
    print('  - ' + p)
EOF
# Check the roster and list its problems
python3 rostercheck.py roster.json
```

```text
5 roles, 6 decisions, 5 problems
  - "contact law enforcement" belongs to legal contact, but no one holds that role
  - nobody has authority to "notify research partners"
  - technical lead has no backup (jlee only)
  - communications lead has no backup (dana only)
  - executive sponsor has no backup (cfo only)
```

Five problems, and two of them would hurt badly at 05:10:

- **"Contact law enforcement" belongs to a role nobody holds.** The decision exists on paper, with no one to make it.
- **"Notify research partners" has no owner at all.** Under pressure it will be made by whoever feels responsible, or by nobody.
- **Three roles have no backup.** If Jordan Lee (`jlee`) is on holiday, nobody leads the technical work; if Dana (`dana`) is unreachable, nobody can speak to the partners.

The fixes are organizational: name an outside legal contact, give partner notification to a role (with the executive sponsor's approval for anything sensitive), and name deputies. Notice the incident commander role is fine: Pat Walsh (`pwalsh`) with Joe Doe (`jdoe`) as deputy.

How the checker works, line by line:

- `json.load` reads the whole file into Python dictionaries and lists. JSON's `null` becomes Python's `None`, which is why `role is None` finds the decision with no owner.
- `roles.get(role)` looks up a role's list of people. It gives `None` for a role that isn't in the roster, and the empty list `[]` for "legal contact". Python treats both as false, so `not roles.get(role)` catches either.
- `len(people) == 1` flags a role with exactly one person. A role with nobody in it isn't flagged there: the checker only notices an empty role through a decision it owns. An empty role that owns no decision is never reported, so read the roster yourself as well.
- `Counter` from Python's `collections` module counts how often each item appears. The part inside the brackets, `p for people in roles.values() for p in people`, is a generator expression: it walks every role's list and hands over each name in turn. So `held` ends up holding the number of roles per person.
- `'%s has no backup (%s only)' % (role, people[0])` is %-formatting: each `%s` (text) or `%d` (a whole number) is replaced, in order, by the values after the `%`.

### Check your understanding

1. An incident commander wants to dig into the logs themselves. Explain why doing both jobs is often a mistake.
2. The roster gives "isolate a workstation" to the technical lead but "shut down the research portal" to the executive sponsor. Why might those two decisions sit at different levels?

## Events and incidents

### The problem

A SOC handles thousands of things a day. Most are routine; a few are serious. If everything is called an incident, the response process collapses under its own weight. If nothing is until it's obvious, real incidents wait in the queue. The organization needs an agreed definition, and a severity scale that sets how hard to respond.

### Events, incidents and severity

NIST's guidance uses two definitions that most organizations adopt or adapt:

- A **security event** is any observable occurrence involving computing assets that may be relevant to security, such as a sign-in, a blocked connection or an alert. NIST's wording is "any observable occurrence that involves computing assets", and its guide focuses on the adverse ones.
- A **security incident** is an occurrence that actually or imminently jeopardizes, without lawful authority, the confidentiality, integrity or availability of information or a system, or that violates or imminently threatens to violate law, security policy or acceptable use policy. That's NIST's definition, which it takes from the Federal Information Security Modernization Act of 2014 (FISMA), the U.S. law on federal agencies' information security.

Every incident starts as events, but most events never become incidents. An alert is an event; [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4)'s triage decides whether it's part of an incident. Two parts of the definition are easy to miss: a policy violation can be an incident with no attacker at all (a researcher copying restricted data to a personal drive), and an imminent threat counts before anything has happened.

**Incident severity** is a rating that sets how urgently and at what level an incident is handled, based on its actual or potential impact, such as SEV1 to SEV3. In this course SEV1 is the most severe. That's a common industry convention, not a NIST rule: Revision 3 asks responders to estimate each incident's severity and how urgently to respond, but it doesn't prescribe a scale, and organizations choose their own labels and number of levels. Severity decides who is woken up, how fast, who must be informed, and how often updates go out. The criteria must be written down in advance, because during an incident everyone's sense of severity is distorted, in both directions. Write the level down together with its reason: the course's [incident briefing template](../../My_Work/templates/incident.md) starts with a line for both.

### Worked example: classifying events

Northstar's draft criteria: an incident is malicious activity that reached its systems, a policy violation, or an imminent threat; SEV1 if a critical system or data exposure is involved, SEV2 if several systems are involved, otherwise SEV3. Six recent events are scored against them. The events are made up, several of them from earlier lessons:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# Write events.jsonl: six made-up events, one JSON object per line, with the facts the criteria test (null = nobody knows yet)
cat > events.jsonl <<'EOF'
{"id": "E1", "summary": "Port scan from the lab printer, explained by printer discovery", "malicious": false, "policy_violation": false, "imminent": false, "systems": 1, "critical": false, "data_exposed": false}
{"id": "E2", "summary": "dana's password guessed from 203.0.113.77; attacker registered a phone and signed in", "malicious": true, "policy_violation": false, "imminent": false, "systems": 1, "critical": false, "data_exposed": null}
{"id": "E3", "summary": "Password spray from 198.51.100.40 against 8 accounts, no success", "malicious": true, "policy_violation": false, "imminent": false, "systems": 0, "critical": false, "data_exposed": false}
{"id": "E4", "summary": "Researcher copied a restricted dataset to a personal cloud drive", "malicious": false, "policy_violation": true, "imminent": false, "systems": 1, "critical": false, "data_exposed": true}
{"id": "E5", "summary": "Vendor reports a critical flaw in the portal software, exploitation seen elsewhere, no sign of it here", "malicious": false, "policy_violation": false, "imminent": true, "systems": 1, "critical": true, "data_exposed": false}
{"id": "E6", "summary": "Office started encoded PowerShell on ws21; beacon to an outside address; portal export by mpatel's account from 203.0.113.77", "malicious": true, "policy_violation": false, "imminent": false, "systems": 3, "critical": true, "data_exposed": true}
EOF
# Write classify.py: decides incident or event for each line, then SEV1 (critical or data exposed), SEV2 (several systems) or SEV3, and names every fact nobody knows yet
cat > classify.py <<'EOF'
#!/usr/bin/env python3
"""Classify security events as incidents and assign a severity (teaching model).
Incident: malicious activity against our systems, a policy violation, or an imminent threat.
SEV1: critical system or data exposure; SEV2: several systems; otherwise SEV3.
A fact that is null or missing is not known yet: the verdict is then a lower limit."""
import json, sys

FACTS = ['malicious', 'policy_violation', 'imminent', 'systems', 'critical', 'data_exposed']
for line in open(sys.argv[1]):
    e = json.loads(line)
    unknown = [k for k in FACTS if e.get(k) is None]
    systems = e.get('systems') or 0
    incident = (e.get('malicious') and systems > 0) or e.get('policy_violation') or e.get('imminent')
    if not incident:
        verdict = 'event only'
    elif e.get('critical') or e.get('data_exposed'):
        verdict = 'incident SEV1'
    elif systems > 1:
        verdict = 'incident SEV2'
    else:
        verdict = 'incident SEV3'
    if unknown and verdict != 'incident SEV1':
        verdict += ' or higher' if incident else ' so far'
    print('%-3s %-23s %s' % (e['id'], verdict, e.get('summary', '')[:70]))
    if unknown:
        print('%-3s   not known: %s' % (e['id'], ', '.join(unknown)))
    if not incident and e.get('malicious') and e.get('critical'):
        print('%-3s   review: attack on a critical system' % e['id'])
EOF
# Score all six events against the criteria
python3 classify.py events.jsonl
```

```text
E1  event only              Port scan from the lab printer, explained by printer discovery
E2  incident SEV3 or higher dana's password guessed from 203.0.113.77; attacker registered a phone
E2    not known: data_exposed
E3  event only              Password spray from 198.51.100.40 against 8 accounts, no success
E4  incident SEV1           Researcher copied a restricted dataset to a personal cloud drive
E5  incident SEV1           Vendor reports a critical flaw in the portal software, exploitation se
E6  incident SEV1           Office started encoded PowerShell on ws21; beacon to an outside addres
```

Three notes on reading the code and its output. `json.loads(line)` turns one line of the file into a dictionary, which is why the file holds one JSON object per line. `'%-3s %-23s %s'` prints the ID padded to 3 characters, the verdict padded to 23 (the `-` means left-aligned, so the columns line up), then the summary. `e.get('summary', '')[:70]` keeps only the first 70 characters of the summary, which is why E2, E5 and E6 stop mid-word. The file still holds the full text; only the display is shortened. `e.get(k)` gives `None` both for a JSON `null` and for a field that isn't there, so a fact nobody has checked yet never counts as "no" in silence: the script names it, and `or higher` marks the severity as a lower limit.

The rules sorted the obvious cases: the printer scan is only an event, and the ws21 intrusion with a data export is a SEV1 incident. The others show why criteria need human review:

- **E3, the failed spray, is only an event:** nothing reached a system. Many organizations would still open an incident to check whether any guessed password worked elsewhere. The criteria could say so.
- **E4, the restricted dataset copy, is a SEV1 incident with no attacker:** a policy violation with data exposed. It goes to HR and legal as much as to the SOC.
- **E5, the vendor's critical flaw, is an incident only because "imminent" is in the definition.** Some organizations handle that through vulnerability management instead; either is defensible if the plan says which.
- **E2, Dana's compromised account, comes out as "SEV3 or higher"**, because the model counts systems and critical assets, and the attacker had reached only one system and nothing marked critical. The "or higher" is there because nobody has checked yet what the attacker opened while signed in as Dana. Unknown isn't the same as no: the commander sets the level now, and a time by which someone has settled the open fact. An analyst would almost certainly raise it: a confirmed account takeover with an attacker's phone registered for MFA is serious even before the next step. A severity model is a starting point, and the plan should say who can override it.

### Check your understanding

3. Give an example from this lesson of an incident that involves no attacker, and explain why it's still an incident.
4. A manager wants to decide severity criteria when an incident happens, case by case. Explain why they should be agreed beforehand.
5. The model rated E2 as SEV3 or higher. What criterion would you add so that confirmed account takeovers start at SEV2 at least?

## The incident response lifecycle (NIST SP 800-61)

### The problem

Incidents feel chaotic, but the work has a recognizable shape: get ready, notice, understand, stop the damage, remove the attacker, recover, and learn. Naming the stages lets a team see what's done, what's next, and what's being skipped in the rush.

### From four phases to CSF 2.0

The **incident response lifecycle** is the sequence of stages an organization's incident handling moves through, from preparation to lessons learned. For almost thirteen years the standard description was NIST SP 800-61 Revision 2 (August 2012), with four phases that you'll still see in job interviews, certifications and many organizations' plans:

1. **Preparation:** plans, roles, tools, training.
2. **Detection and analysis:** noticing, triaging, scoping ([Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)).
3. **Containment, eradication and recovery:** stopping the damage, removing the attacker, restoring service ([Containment decisions](16-03_containment.md) (Lesson 16.3) and *Eradication and recovery*).
4. **Post-incident activity:** learning and improving (*Learning from incidents*).

In April 2025 NIST replaced it with SP 800-61 Revision 3, which describes incident response as part of the organization's whole cybersecurity risk management, organized around the six functions of the NIST Cybersecurity Framework (CSF) 2.0. NIST's reasons: the old model fitted an era when incidents were rare and narrow and response usually finished within a day or two, whereas incidents are now frequent and recovery can take weeks or months. In Revision 3:

- **Preparation** is the Govern, Identify and Protect functions: broad risk management that supports incident response.
- **Incident response itself** is Detect, Respond and Recover.
- **Lessons learned** sit in Identify's Improvement category, and Revision 3 says lessons should often be shared as soon as they're identified, not saved for after recovery.

The picture puts the two views side by side, with Revision 3's three levels drawn the way NIST's own figure stacks them.

![The incident response lifecycle two ways: the four classic phases of SP 800-61 Revision 2 on the left, and Revision 3's three levels on the right, with preparation in Govern, Identify and Protect, response in Detect, Respond and Recover, and Improvement in between](assets/16-01-lifecycle-views.svg)

The two views don't contradict each other. The four phases describe one incident's journey; the CSF 2.0 view places that journey inside everything else the organization does, so preparation and improvement never stop.

### Worked example: placing activities in the lifecycle

Here are Northstar activities from this and earlier modules, placed in both views:

| Activity | Classic phase | CSF 2.0 function |
| --- | --- | --- |
| Naming an incident commander and deputies | Preparation | Govern |
| Keeping the asset list and log-source coverage current (14.1) | Preparation | Identify |
| Enforcing phishing-resistant MFA (10.2) | Preparation | Protect |
| A detection firing on failures then success (Mission 15) | Detection and analysis | Detect |
| Building the timeline and deciding the scope (16.2) | Detection and analysis | Respond |
| Isolating ws21 and revoking sessions (16.3) | Containment | Respond |
| Removing the attacker's scheduled task (16.5). The purpose decides: taking away a way back in now is containment (16.3); finding and cleaning everything is eradication. Save a copy first | Eradication | Respond |
| Restoring the portal from a trusted backup (16.5) | Recovery | Recover |
| A note to the detection team, during the incident, that a rule missed a variant | Post-incident activity | Identify (Improvement) |
| The post-incident review and its corrective actions (16.6) | Post-incident activity | Identify (Improvement) |

Notice the mapping isn't one to one: classic detection and analysis splits between Detect (noticing) and Respond, whose Incident Analysis category (RS.AN) covers scoping and the timeline. NIST's own table of the old phases is coarser: it maps detection and analysis to Detect (plus Identify's Improvement category) and puts Respond under containment, eradication and recovery. This table follows the CSF 2.0 categories instead, where working out what happened and how far it reaches is Incident Analysis (RS.AN-03 and RS.AN-08), part of Respond. Either reading is fine if you say which you're using.

Look at the ninth row. In the classic model, that note waits for the post-incident meeting, possibly weeks later. In Revision 3's view it goes to the detection team immediately, because the same gap could be missing a second intrusion right now.

### Recording incidents the same way: VERIS

Lessons learned only add up if incidents are recorded in a form you can count and compare. "Phishing thing in March" and "the `dana` account issue" can't be compared across years, or with another organization's incidents. **VERIS**, the Vocabulary for Event Recording and Incident Sharing, is a common language for that: a schema, published on GitHub, with fixed fields and fixed choices. Verizon's Data Breach Investigations Reports give statistics from thousands of incidents classified with VERIS, and the VERIS Community Database (VCDB) is an open, free collection of publicly reported incidents in the same format.

VERIS describes every incident with four A's, which VERIS calls the minimum information necessary to describe an incident:

- **Actor:** who caused it. External, Internal or Partner.
- **Action:** what they did. Seven categories: Malware, Hacking, Social, Misuse, Physical, Error and Environmental.
- **Asset:** which systems, people or data were affected.
- **Attribute:** how each asset was affected. VERIS pairs six attributes: confidentiality and possession, integrity and authenticity, availability and utility. Its own site notes they're commonly called the Parkerian hexad, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). The pairs separate what you know from what you fear: confidentiality is lost when data was actually observed or disclosed to someone unauthorized, while possession is lost when the organization no longer has exclusive control of it, or can't prove it does, even if nobody is known to have read it.

Take E2 from the classifying events example. The actor is External: whoever used 203.0.113.77. The action is Hacking: a guessed password used to sign in. The asset is `dana`'s account in the identity provider. The attribute is integrity: the attacker changed the account by registering their own phone for MFA. Written that way, E2 can be counted with every other external credential attack Northstar records, and shared in the same terms with partners who use VERIS.

VERIS doesn't replace the severity model or the plan. It's the record kept at the end, and during the incident when lessons are shared early, so that next year's preparation rests on counts instead of memories.

### Check your understanding

6. According to NIST, why was the Revision 2 lifecycle replaced?
7. Explain to a colleague how Revision 3 splits the CSF 2.0 functions between incident response itself and preparation.
8. Record E4, the researcher who copied a restricted dataset to a personal cloud drive, in VERIS's four A's. Which attribute fits if nobody is known to have opened the copy?

## Common mistakes

**Writing the plan after the first incident.** The plan's value is in decisions made calmly in advance: who's in charge, what counts as an incident, who can shut things down.

**Roles without backups.** Incidents happen on holidays and at night. Every role needs a named deputy who has rehearsed it.

**Calling everything an incident, or nothing.** Use written criteria. Too many incidents and the process is ignored; too few and serious problems wait in the queue.

**Treating severity as fixed.** Severity reflects what's known now. Raise or lower it as the scope becomes clear, and record who changed it and why.

**Learning only at the end.** A lesson found during the incident, such as a broken detection or a missing log source, should be fixed or passed on immediately.

## Try it

This exercise takes about 55 minutes. Work in `~/m16lab/preparation`. Parts 1 to 4 need the files from the worked examples: `roster.json`, `rostercheck.py`, `events.jsonl` and `classify.py`. If any is missing (`ls` shows what's there), rerun the worked examples' two Linux blocks first. Every part writes new files with `>` and never changes the originals, so you can repeat any part safely.

**Part 1: Fix two roster gaps**

Purpose: Practice fixing a roster with a precise, repeatable change, then checking it again.

Do: The jq filter `.roles["legal contact"] = ["counsel"]` sets that key's value; `|` hands the changed document to the next assignment, which gives "notify research partners" an owner. jq prints the result, and `>` saves it as a new file.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# Give legal contact a holder (counsel) and give "notify research partners" an owner, saving the result as roster-v2.json
jq '.roles["legal contact"] = ["counsel"] | .decisions["notify research partners"] = "communications lead"' roster.json > roster-v2.json
# Check the new roster
python3 rostercheck.py roster-v2.json
```

```text
5 roles, 6 decisions, 4 problems
  - technical lead has no backup (jlee only)
  - communications lead has no backup (dana only)
  - legal contact has no backup (counsel only)
  - executive sponsor has no backup (cfo only)
```

No jq? This `python3` command makes the same change and writes the same file. `json.dumps(r, indent=2)` lays the JSON out the way jq does.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# Same change without jq: load roster.json, set the two keys, print it as indented JSON into roster-v2.json
python3 -c 'import json; r = json.load(open("roster.json")); r["roles"]["legal contact"] = ["counsel"]; r["decisions"]["notify research partners"] = "communications lead"; print(json.dumps(r, indent=2))' > roster-v2.json
# Check the new roster
python3 rostercheck.py roster-v2.json
```

```text
5 roles, 6 decisions, 4 problems
  - technical lead has no backup (jlee only)
  - communications lead has no backup (dana only)
  - legal contact has no backup (counsel only)
  - executive sponsor has no backup (cfo only)
```

Expected: The first line ends in `4 problems`, and every problem left is a role without a backup.

If it differs: `jq: command not found` means jq isn't installed: use the `python3` command. `No such file or directory` means you're in the wrong folder or `roster.json` is missing: rerun the worked example. Still 5 problems? Check that the last command reads `roster-v2.json`, not `roster.json`.

**Part 2: Approve or reject a deputy**

Purpose: Practice an approval decision. Someone proposes Joe, already the incident commander's deputy, as the technical lead's deputy too.

Do: `.append("jdoe")` adds Joe to the end of the technical lead's list. The command reads `roster-v2.json` from Part 1 and writes `roster-v3.json`.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# Add jdoe as the technical lead's backup (append to that role's list) and save the result as roster-v3.json
python3 -c 'import json; r = json.load(open("roster-v2.json")); r["roles"]["technical lead"].append("jdoe"); print(json.dumps(r, indent=2))' > roster-v3.json
# Check the roster again
python3 rostercheck.py roster-v3.json
```

```text
5 roles, 6 decisions, 4 problems
  - communications lead has no backup (dana only)
  - legal contact has no backup (counsel only)
  - executive sponsor has no backup (cfo only)
  - jdoe holds 2 roles
```

Then decide: would you approve this change? Write two sentences to the executive sponsor saying yes or no and why.

Expected: The technical lead's "no backup" line is gone, but a new line reports that Joe holds 2 roles, so the count stays at 4.

If it differs: `No such file or directory` for `roster-v2.json` means Part 1 didn't run: do Part 1 first.

**Part 3: Change one event and reclassify it**

Purpose: See how one changed fact moves an event across the incident line, and judge whether the model got it right.

Do: Suppose the spray (E3) had touched one Northstar system, the identity provider. `sed 's/old/new/'` replaces the first match of `old` on each line. Here `\(.*\)` captures everything between `"id": "E3", ` and `"systems": 0`, and `\1` puts that captured text back unchanged, so only E3's `systems` value changes; lines without `"id": "E3"` pass through untouched. `grep E3` then keeps only output lines that contain `E3`.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# On E3's line only, change "systems": 0 to 1 (\(.*\) keeps the text between, \1 puts it back) and save as events-v2.jsonl
sed 's/"id": "E3", \(.*\)"systems": 0/"id": "E3", \1"systems": 1/' events.jsonl > events-v2.jsonl
# Score the changed events and keep only E3's line
python3 classify.py events-v2.jsonl | grep E3
```

```text
E3  incident SEV3           Password spray from 198.51.100.40 against 8 accounts, no success
```

How does E3's classification change? Do you agree with the result?

Expected: One line for E3, now an incident rather than an event only.

If it differs: Still `event only`? The `sed` pattern didn't match: run `grep E3 events-v2.jsonl` and check that the line shows `"systems": 1`. If you typed the command rather than pasting it, check the straight quotes and the spaces after each colon.

**Part 4: Tell the incident commander**

Purpose: Practice the writing a responder does when the model's answer is wrong. You think E2 should be raised above SEV3.

Do: Show the model's verdict on E2 again:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# Score the events again and keep only E2's lines (grep E2)
python3 classify.py events.jsonl | grep E2
```

```text
E2  incident SEV3 or higher dana's password guessed from 203.0.113.77; attacker registered a phone
E2    not known: data_exposed
```

Then write a note of three to five sentences to the incident commander. Say the current severity, the severity you recommend, the evidence for it, and what you're asking them to approve.

Expected: The command prints the same two E2 lines as the worked example. Your note fits on a phone screen and could be acted on by someone who hasn't read the logs.

If it differs: No line printed means `events.jsonl` is missing: rerun the worked example.

**Part 5: Write the severity criteria**

Purpose: Practice the preparation work itself: criteria written calmly, before they're needed.

Do: Write Northstar's severity criteria in your own words as a short table (SEV1 to SEV3), in a text file or on paper. For each level, give the criteria, who must be informed and how quickly, and how often updates go out. Include your fix from question 5, and name the role that may override the model.

Expected: Every level has criteria someone else could apply without asking you, and E2 and E4 from the worked example land where you think they belong.

If it differs: If two people would put the same event at different levels, the criteria are too vague: name the systems, the data and the people involved instead.

**Part 6: Run CISA's ransomware tabletop for Northstar (optional, online)**

Purpose: a plan nobody has rehearsed fails at the first surprise. A tabletop exercise is a rehearsal in a meeting room: people talk through a made-up incident, step by step, and find the gaps before a real one does. CISA, the US Cybersecurity and Infrastructure Security Agency, publishes free Tabletop Exercise Packages (CTEPs) so organizations can run their own.

**Before you do it:** no account and no payment: the package is a Word document on cisa.gov, marked TLP:CLEAR, which means it may be shared freely. CISA's CTEP fact sheet says each package includes a Situation Manual and handbooks for planners and facilitators. Word, LibreOffice Writer or a browser preview can open it. Work alone or with two or three others playing roles.

Do:

1. Download the ransomware Situation Manual: `https://www.cisa.gov/sites/default/files/2023-02/ransomware-ctep-situation-manual-ncep-072022-508_0.docx`.
2. Replace `<Organization>` in your head with Northstar, and read the scenario: a threat actor targets the system administrator with a phishing email.
3. Work through Module 1 (events that affect IT users, such as an unsupported operating system, a lost laptop and the phishing email). Answer each discussion question with Northstar's preparation from this lesson: who is called, which playbook applies, what evidence is kept.
4. Work through Module 2 (data exfiltration, website changes and the ransomware).
5. Write a one-page after-action note: three things Northstar's plan covered, three gaps the questions exposed, and one owner and date for fixing each gap.

Expected: written answers to both modules' questions and the one-page note.

If it differs: if the link no longer works, search cisa.gov for "CISA Tabletop Exercise Packages": CISA keeps the packages on that page and updates them. If a question asks about something Northstar doesn't have (a public information officer, for example), that's a gap: write it down rather than inventing an answer.

**Part 7: Look for the event that isn't alone**

Purpose: The model scored six events one by one. An incident commander also asks which of them belong together, and whether anyone who is supposed to lead the response is one of the victims.

Do: `grep -o` prints only the part of each line that matches. `[0-9.]*[0-9]` matches a run of digits and dots that ends in a digit, so the pattern finds each event's ID and every outside address that starts with 203 or 198.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/preparation
# Print each event's ID, and under it any outside address its summary names (-E extended patterns, -o only the matching text)
grep -Eo '"id": "E[0-9]"|(203|198)\.[0-9.]*[0-9]' events.jsonl
```

```text
"id": "E1"
"id": "E2"
203.0.113.77
"id": "E3"
198.51.100.40
"id": "E4"
"id": "E5"
"id": "E6"
203.0.113.77
```

Then answer, in writing: (a) Which events share an indicator? (b) What does that prove, and what doesn't it prove? (c) Look at `roster.json`: which person who holds a role may be a victim, and what changes in the roster today? (d) Which other member of the response team should be checked first, and how does the team talk until that's done?

Expected: Six IDs, with three addresses under them, one of them printed twice. Your answer to (b) has both halves.

If it differs: `203.0.113.77` printed only once means your `events.jsonl` is from an earlier version of this lesson: rerun the worked example's block.

**Part 8: Check a one-page plan**

Purpose: The roster says who decides. A plan must also work at 05:10, when those people are asleep, and when the attacker may be reading the team's mail.

Do: Read this made-up draft. It uses the roster as you left it in Part 1.

> **Northstar incident response plan, draft, one page**
>
> 1. **Reaching people.** Call the incident commander at their desk phone. Office hours are 08:00 to 17:00. All other numbers are on the intranet.
> 2. **Talking to each other.** The team uses a new email thread for each incident.
> 3. **Who decides.** The technical lead isolates workstations and disables accounts. The executive sponsor, the CFO, shuts down the portal. Nobody else may do that. The executive sponsor also approves messages to partners.
> 4. **Severity.** SEV1 to SEV3, by the written criteria from Part 5.
> 5. **Playbooks.** Phishing, stolen account, ransomware. The technical lead keeps them on the file server.

Ask five questions of it. For each, write "holds" or "fails", the words that show it, and a repaired sentence if it fails:

- **Night contact:** can the analyst on call reach the commander and the deputy at 05:10, with the intranet down?
- **Separate channel:** can the team talk if the attacker reads its mail?
- **Decision owners:** does every decision in `roster-v2.json` have an owner in the plan?
- **Deputies:** who can shut down the portal if the sponsor is on a plane?
- **Criteria and playbooks:** are they named, and can the team open them during an incident that hits the file server?

Expected: Five answers, each with words quoted from the draft. Each repair names a role, a place or a number to call that exists before the incident. No command is needed.

If it differs: If a question holds for you, test it with one sentence: "It's 05:10, the intranet and the mail are off, and the first person I call doesn't answer." What does the page tell you to do next?

## Summary

- An incident response plan, written and approved in advance, names roles with deputies, decision authority, classification, night contacts, a channel the attacker can't read, and playbooks the team can open when its systems are down.
- The incident commander coordinates and decides; every role needs a backup, and every high-impact decision needs an owner.
- A security event is any observable occurrence; a security incident jeopardizes confidentiality, integrity or availability, or violates policy, actually or imminently.
- Incident severity sets urgency, escalation and update frequency, from written criteria that analysts can override with a reason. A fact nobody has checked is unknown, not "no", and makes the severity a lower limit.
- Events that share an indicator are one case until shown otherwise, and the response team checks itself for victims first.
- NIST SP 800-61 Revision 3 (2025) places incident response inside CSF 2.0: preparation in Govern, Identify and Protect; response in Detect, Respond and Recover; lessons learned in Identify's Improvement category, shared as soon as they're found, where possible.
- VERIS records each incident as actor, action, asset and attribute from fixed categories, so incidents can be counted, compared and shared.

### Key terms

- **Incident response plan:** A documented, approved description of how an organization prepares for, detects, responds to and recovers from security incidents, including roles, authority, classification and communication.
- **Incident commander:** The person who leads the response to an incident, coordinating the work, making or obtaining decisions and owning the overall status.
- **Security event:** Any observable occurrence involving computing assets that may be relevant to security.
- **Security incident:** An occurrence that actually or imminently jeopardizes the confidentiality, integrity or availability of information or a system without lawful authority, or violates or imminently threatens to violate law or security policy.
- **Incident severity:** A rating that sets how urgently and at what level an incident is handled, based on its actual or potential impact.
- **Incident response lifecycle:** The sequence of stages incident handling moves through, from preparation to lessons learned.
- **VERIS:** The Vocabulary for Event Recording and Incident Sharing, a schema that describes each incident by its actors, actions, assets and attributes.

## Check your answers

1. **Because coordination and hands-on work both need full attention.** A commander deep in a log investigation stops tracking the overall picture, decisions wait, and nobody keeps leadership informed. The commander should be free to coordinate.
2. **Because their business impact differs enormously.** Isolating one workstation affects one person for a few hours and is easy to reverse; shutting down the portal stops research and partner work, so it needs someone with authority over that business trade-off.
3. **E4: a researcher copying a restricted dataset to a personal cloud drive.** It violates security policy and exposes data, which meets the definition whether or not anyone meant harm.
4. **Because judgment under pressure is unreliable in both directions:** a frightening alert feels worse than it is, and a slow-burning compromise feels minor. Criteria agreed calmly make the response consistent and defensible.
5. For example: **"a confirmed compromise of an account (an attacker signed in) is at least SEV2"**, or more strongly, "SEV1 if the account has access to restricted data or administrative rights".
6. **Because it reflected an era when incidents were rare and narrow, and response usually finished within a day or two.** Incidents are now frequent and recovery can take weeks or months, so NIST integrated incident response into overall cybersecurity risk management.
7. **Detect, Respond and Recover** are incident response; **Govern, Identify and Protect** are preparation. Identify's Improvement category is the odd one out: Revision 3's figure draws it as its own layer that every function feeds, and its table of the old phases lists Improvement under detection, containment and post-incident activity alike.
8. **Actor Internal, action Misuse, asset the restricted dataset (and the server it came from), attribute possession or control.** Northstar no longer has exclusive control of the copy. Confidentiality would be recorded only if someone unauthorized is known to have seen it.

**Try it answers.**

1. The first line ends in `4 problems`: the technical lead, communications lead, legal contact (now `counsel` alone) and executive sponsor each have no backup. Both decisions now have an owner. The jq and `python3` routes print the same thing, and in the real run they wrote byte-identical files. Fix what's left by naming a deputy for each role, and confirm the deputies have rehearsed it.
2. The count stays at 4: the technical lead's gap closes, but the checker now reports that Joe holds 2 roles. Reject it. If Pat and Jordan are both out, Joe must coordinate and do hands-on work at once, the conflict from question 1. For example: "I don't recommend Joe as deputy technical lead, because Joe is already the incident commander's deputy and can't do both jobs in the same incident. Please name another senior analyst."
3. E3 becomes `incident SEV3`. Touching the identity provider makes the spray "malicious activity that reached our systems", so the model calls it an incident; it stays SEV3 because it's one system, not critical, with no data exposed. That's defensible if any account might have been compromised; many teams would keep a failed, blocked spray as an event but check every targeted account's sign-ins before closing it.
4. Answers vary. For example: "E2 is rated SEV3 by our model; I recommend SEV2. An attacker signed in to `dana`'s account from 203.0.113.77 and registered their own phone for MFA, so they can sign in again whenever they like. Nobody has checked yet what they opened. Please approve raising it to SEV2. Under the plan the technical lead is saving the sign-in evidence, disabling the account, ending its sessions and removing that phone now." A good note leads with the decision you need and keeps the evidence to one sentence. It also asks only for what needs asking: the roster gives "disable a user account" to the technical lead, so that work doesn't wait for a signature. And it names the sessions, because a disabled account can leave a session that's already open working for a while (*Containment decisions* shows how long).
5. Answers vary. A good table names the criteria (critical systems, restricted data, confirmed account takeover, number of systems), who is informed (for example, SEV1: executive sponsor and legal within an hour; SEV3: SOC lead), the update cadence (for example, SEV1 every two hours, SEV3 daily), and who may override the model (for example, the incident commander, with the reason recorded).
6. Answers vary; the note is the deliverable. Strong notes tie each gap to this lesson: a question such as "How would you be able to distinguish between normal and abnormal traffic?" exposes a missing baseline; a question about who decides to take systems offline exposes unclear authority in the plan. A gap with no owner and date isn't a finding yet.
7. (a) E2 and E6 both name `203.0.113.77`; E3's `198.51.100.40` appears once. (b) **A shared address is a strong lead, not proof.** It's enough to treat both events as one case until something shows otherwise, so that the evidence is kept together and the scope of one includes the other. It doesn't prove one attacker: an address can be a VPN exit or a rented server that several people use. (c) **Dana is the communications lead, and the account the attacker used is Dana's.** Until that account has been cleaned up and what was read is known, someone else has to speak for the team, and Part 1's result shows that nobody is named: the role has no backup. Name a deputy today. (d) Pat, the incident commander: everything about the case passes through Pat's mailbox, so check that mailbox and its sign-ins next. Until then the team coordinates **out of band**, by phone or in a channel that doesn't depend on Northstar's accounts, because an attacker who reads the team's mail reads the plan. *Incident communication* covers how. This isn't suspicion of Dana or Pat: they're possible victims.
8. **All five fail, at least in part.** For example:

    - **Night contact:** "The analyst on call phones the commander's mobile, then the deputy's after ten minutes without an answer. The numbers are on a printed card and in each team member's phone." A desk phone and an intranet page both fail at 05:10.
    - **Separate channel:** "The team talks on a phone bridge, or in a messaging service that doesn't use Northstar's accounts. It's set up and tested every quarter." An email thread is readable by anyone who holds a team member's mailbox.
    - **Decision owners:** The plan leaves out who declares an incident (the incident commander) and who contacts law enforcement (the legal contact). For partners, it names who approves, but not who sends the message.
    - **Deputies:** "If the CFO can't be reached within 15 minutes, a second executive, named here, may shut down the portal. If neither answers, the incident commander may, and reports it at once." The first draft leaves the portal running until one person lands. The CFO has to agree to this in writing beforehand, and the other roles need deputies too.
    - **Criteria and playbooks:** Both are named. But the playbooks are only on the file server, so ransomware locks them too: "A printed copy and an offline copy are kept with the contact card."

    The minutes are examples. Leadership sets them, and a rehearsal such as Part 6 shows whether they hold.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- NIST, [SP 800-61 Rev. 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025; supersedes Rev. 2 of August 2012), [full text](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf): the Rev. 2 phases and why they changed; the mapping of preparation, response and lessons learned to CSF 2.0 functions; the event and incident definitions; "which roles have the authority to confiscate, disconnect, or shut down technology assets."
- NIST, [The NIST Cybersecurity Framework (CSF) 2.0](https://www.nist.gov/cyberframework), NIST's CSF home page. The six functions (Govern, Identify, Protect, Detect, Respond, Recover) and category names such as Incident Analysis (RS.AN), Improvement (ID.IM) and Cybersecurity Supply Chain Risk Management (GV.SC, in Govern) are in [NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) (checked November 19, 2026).
- FEMA, [National Incident Management System](https://www.fema.gov/emergency-managers/nims) and [Incident Commander](https://emilms.fema.gov/is_0029a/groups/32.html) (FEMA's ICS course IS-29.A): "The Incident Commander is responsible for the overall management of the incident" (checked November 19, 2026).
- VERIS, [verisframework.org](https://verisframework.org/) and [Incident description](https://verisframework.org/incident-desc.html) (both read December 10, 2026): the schema on GitHub, the VERIS Community Database, the Data Breach Investigations Reports' use of VERIS, the four A's as "the minimum information necessary", the actor and action categories, and the paired attributes "commonly called the 'Parkerian Hexad'", with confidentiality loss meaning data actually observed or disclosed and possession loss meaning lost exclusive control.
- CISA, [CISA Tabletop Exercise Packages fact sheet](https://www.cisa.gov/sites/default/files/2023-02/ctep_fact_sheet_v._11_16_2021_final.pdf) (November 16, 2021: packages help stakeholders conduct their own exercises; each has a Situation Manual, planner and facilitator handbooks and templates; ransomware scenarios listed) and the [Ransomware CTEP Situation Manual](https://www.cisa.gov/sites/default/files/2023-02/ransomware-ctep-situation-manual-ncep-072022-508_0.docx) (TLP:CLEAR; phishing of a system administrator; Modules 1 and 2 with discussion questions), read December 14, 2026. Used by Try it Part 6 (optional).

---

[Module 16 overview](00_Module_overview.md)

Next: [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)
