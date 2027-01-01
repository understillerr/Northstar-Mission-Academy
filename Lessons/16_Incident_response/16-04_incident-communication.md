# Lesson 16.4: Incident communication

Module 16: Incident response · about 90 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

On January 20, 2022, Okta's security team was alerted that a new sign-in factor had been added to the account of a support engineer at Sitel, a company Okta contracted for customer support. Okta reset the account and told Sitel, which hired a forensic firm. Okta's customers heard nothing about it.

Two months later, on March 22, the Lapsus$ extortion group posted screenshots of Okta's internal systems online. Okta confirmed the January incident that day, saying there was no evidence of ongoing malicious activity beyond what it had detected in January. That evening it said about 2.5% of its customers might have been affected, and the next day it put the maximum at 366.

A few days later Okta wrote: "We want to acknowledge that we made a mistake." In January, it said, it hadn't recognized that there was a risk to Okta and its customers.

Its final investigation, published on April 20, 2022, found the real impact far smaller than the maximum it had announced: the attacker had controlled one support engineer's workstation for 25 minutes on January 21 and had accessed two customer tenants (a tenant is one customer's own Okta environment).

The technical response in January wasn't the problem: Okta detected the activity and acted on it. The communication was. Customers learned about it from the attacker, and the company's account of the incident changed within hours. Trust that takes years to build can be lost in a day of bad communication. And inside the response team, poor communication causes slower, quieter failures: a task nobody owned, a handoff that dropped a lead, a leadership decision made on stale facts. This lesson covers both.

## Before you start

This lesson builds on these:

- Observation, inference and confidence, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- Handoff notes, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- Out-of-band verification, from [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1).
- The incident commander and severity, from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1).
- Tipping off, from [Containment decisions](16-03_containment.md) (Lesson 16.3).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3; nothing in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Write a situation report that separates what's known, what's inferred and what's unknown.
- Check a handoff for owners, times and a next update.
- Choose a communication channel the attacker can't read.
- Tailor incident information to each audience on a need-to-know basis.
- Draft a holding statement that doesn't claim more than the evidence supports.

## Communication and handoffs

### The problem

It's 13:30 UTC on November 4. Northstar found its incident 80 minutes ago, and the attacker has been inside for more than a day. The incident commander, Pat Walsh (`pwalsh`), has a technical team working on containment, a research director asking whether participant data is involved, staff wondering why the portal won't export, and the next shift taking over at 14:00. Everyone needs information, nobody has time to ask for it twice, and the facts change every hour.

### The situation report

The core document of an incident is the **situation report** (often called a sitrep): a short, regular update on an incident's current state, stating what's known, what's inferred, what's unknown, what's being done and by whom, what decisions are needed, and when the next update will come. A good one has these properties:

- **It separates observation from inference.** The distinction from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) matters more here than anywhere. "Both accounts signed in from the attacker's address" is observed. "Both passwords were captured" is inferred, and says so, with a confidence level.
- **It says what isn't known.** Unknowns aren't an admission of failure. They're what the team is working on, and they stop readers from filling the gaps with assumptions.
- **It gives every action an owner, a time and a status.** An action without an owner is an action nobody is doing. The status (open, done or blocked) answers the reader's first question: has it happened yet? An action that's still open after its time is flagged, not quietly kept as a plan.
- **It promises the next update.** That stops people interrupting responders to ask for news, because they know when it's coming.

### Out-of-band communication

Where the response team talks matters too. Northstar's attacker has signed in as four people, Dana among them, who normally speaks for the team. With those passwords, they may be able to read those people's email and chat. If the team discusses its containment plan in a chat channel the attacker can read, it has tipped them off without taking a single action.

**Out-of-band communication** means coordinating an incident over channels that are separate from the systems that may be compromised, so the attacker can't read or interfere with the response. In practice that means a phone bridge, a separate messaging service, or accounts that aren't tied to the organization's normal sign-in. It's the same principle as the out-of-band verification in [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1), applied to the whole response. The incident response plan from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) should set those channels up in advance, because setting up a new channel in the middle of an incident is slow and easy to get wrong. Joint guidance from CISA and its partners in Australia, Canada, New Zealand and the UK lists communicating over the same network the response is being conducted on as a common incident-handling mistake, and says to ensure all communications are held out-of-band.

### Worked example: building a situation report

The incident file below is made up for this lesson. It records Northstar's facts at 13:30, each marked observed, inferred or unknown and tagged with the audiences that need it. It also lists actions, decisions and the next update time. A teaching tool turns it into a situation report for one audience, and warns about gaps:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/comms && cd ~/m16lab/comms
# Write incident.json: the incident's facts (observed, inferred or unknown, and which audiences see each) and its actions with owners and due times
cat > incident.json <<'EOF'
{"incident": "NS-2026-014", "as_of": "13:30 UTC", "severity": "SEV1", "commander": "pwalsh",
 "facts": [
  {"kind": "observed", "text": "A fake page imitating the research portal's sign-in screen was used to collect staff passwords", "for": ["staff"]},
  {"kind": "observed", "text": "Two staff accounts (mpatel, tgray) signed in from 203.0.113.77 on November 3, after visiting a lookalike portal page", "for": ["tech", "leadership"]},
  {"kind": "observed", "text": "A third account (bcole) signed in from the same address today at 12:31, after our alert; our logs show no visit to the page", "for": ["tech", "leadership"]},
  {"kind": "observed", "text": "A fourth account (dana) was used from the same address and is already disabled", "for": ["tech", "leadership"]},
  {"kind": "observed", "text": "48,211 rows of arctic-seq and 9,930 rows of lims-samples were exported from the research portal on November 3", "for": ["tech", "leadership"]},
  {"kind": "observed", "text": "The attacker has had administrator rights on the portal server since November 3", "for": ["tech", "leadership"]},
  {"kind": "observed", "text": "Scheduled task PortalSync was created on portal01 on November 3 at 11:38:53", "for": ["tech"]},
  {"kind": "observed", "text": "portal01 also holds an added administrator account (svc-backup2) and a web shell (/portal/img/thumb.aspx)", "for": ["tech"]},
  {"kind": "observed", "text": "ws21 connects to 203.0.113.77 every five minutes", "for": ["tech"]},
  {"kind": "observed", "text": "Exports from the research portal are switched off for now", "for": ["tech", "leadership", "staff"]},
  {"kind": "inferred", "conf": "medium", "text": "The passwords of mpatel and tgray were captured by the lookalike page", "for": ["tech", "leadership"]},
  {"kind": "inferred", "conf": "low", "text": "lims-samples may include participant contact details", "for": ["tech", "leadership"]},
  {"kind": "unknown", "text": "Whether other staff received the phishing link", "topics": ["staff", "other"], "for": ["tech", "leadership", "staff"]},
  {"kind": "unknown", "text": "Where the exported data went, and exactly what it contains", "topics": ["data"], "for": ["tech", "leadership"]},
  {"kind": "unknown", "text": "How the password of bcole was taken, and whether that account exported anything", "topics": ["bcole"], "for": ["tech", "leadership"]},
  {"kind": "unknown", "text": "How the attacker became administrator on portal01, and how the program got onto ws21", "topics": ["administrator"], "for": ["tech"]}],
 "actions": [
  {"what": "Brief the legal contact on the two exports and ask which notification deadlines may have started", "owner": "pwalsh", "due": "13:45", "status": "open"},
  {"what": "Coordinated containment (reset three accounts and end their sessions, isolate ws21 and portal01)", "owner": "jlee", "due": "14:00", "status": "open"},
  {"what": "Search mail logs for the phishing message and other recipients", "owner": "jdoe", "due": "15:00", "status": "open"},
  {"what": "Confirm what fields lims-samples contains", "owner": "", "due": "15:00", "status": "open"}],
 "asks": ["If you entered your password on an unfamiliar portal page this week, phone the IT service desk",
          "Don't discuss the incident in chat or email; the incident team will contact you by phone"],
 "decisions": ["Isolate the portal server at 14:00; the portal is then unavailable until a clean server is ready, expected tomorrow morning (leadership)"],
 "release": {"staff": "HOLD until pwalsh confirms containment; then managers by phone, then mail"},
 "next_update": "15:30 UTC"}
EOF
# Write sitrep.py: builds a situation report for one audience (tech, leadership or staff) and warns about actions that are late or have no owner
cat > sitrep.py <<'EOF'
#!/usr/bin/env python3
"""Build a situation report for one audience from an incident file (teaching tool).
Usage: sitrep.py incident.json AUDIENCE     AUDIENCE: tech, leadership or staff"""
import json, sys

inc, aud = json.load(open(sys.argv[1])), sys.argv[2]
mine = [f for f in inc['facts'] if aud in f['for']]
print('SITUATION REPORT %s, as of %s (for: %s)' % (inc['incident'], inc['as_of'], aud))
if aud in inc.get('release', {}):
    print('Release: ' + inc['release'][aud])
print('Severity %s. Incident commander: %s.' % (inc['severity'], inc['commander']))
for kind, head in (('observed', 'What we know'), ('inferred', 'What we think'), ('unknown', "What we don't know yet")):
    items = [f for f in mine if f['kind'] == kind]
    if items:
        print(head + ':')
        for f in items:
            print('  - ' + f['text'] + (' (%s confidence)' % f['conf'] if 'conf' in f else ''))
if aud == 'staff':
    print('What we need from you:')
    for a in inc['asks']:
        print('  - ' + a)
else:
    print('Actions:')
    for a in inc['actions']:
        print('  - [%s] %s: %s, by %s' % (a['status'], a['owner'] or 'NO OWNER', a['what'], a['due']))
    print('Decisions needed:')
    for d in inc['decisions'] or ['none right now']:
        print('  - ' + d)
print('Next update: ' + (inc.get('next_update') or 'NOT SET'))
problems = ['action without an owner: ' + a['what'] for a in inc['actions'] if not a['owner']]
problems += ['late, still %s after %s: %s' % (a['status'], a['due'], a['what'])
             for a in inc['actions'] if a['status'] != 'done' and a['due'] < inc['as_of'][:5]]
if not inc.get('next_update'):
    problems.append('no next update time')
sys.stdout.flush()   # print the report before any warning, even when output goes to a file
for p in problems:
    print('WARNING ' + p, file=sys.stderr)
EOF
# Build the report for leadership
python3 sitrep.py incident.json leadership
```

```text
SITUATION REPORT NS-2026-014, as of 13:30 UTC (for: leadership)
Severity SEV1. Incident commander: pwalsh.
What we know:
  - Two staff accounts (mpatel, tgray) signed in from 203.0.113.77 on November 3, after visiting a lookalike portal page
  - A third account (bcole) signed in from the same address today at 12:31, after our alert; our logs show no visit to the page
  - A fourth account (dana) was used from the same address and is already disabled
  - 48,211 rows of arctic-seq and 9,930 rows of lims-samples were exported from the research portal on November 3
  - The attacker has had administrator rights on the portal server since November 3
  - Exports from the research portal are switched off for now
What we think:
  - The passwords of mpatel and tgray were captured by the lookalike page (medium confidence)
  - lims-samples may include participant contact details (low confidence)
What we don't know yet:
  - Whether other staff received the phishing link
  - Where the exported data went, and exactly what it contains
  - How the password of bcole was taken, and whether that account exported anything
Actions:
  - [open] pwalsh: Brief the legal contact on the two exports and ask which notification deadlines may have started, by 13:45
  - [open] jlee: Coordinated containment (reset three accounts and end their sessions, isolate ws21 and portal01), by 14:00
  - [open] jdoe: Search mail logs for the phishing message and other recipients, by 15:00
  - [open] NO OWNER: Confirm what fields lims-samples contains, by 15:00
Decisions needed:
  - Isolate the portal server at 14:00; the portal is then unavailable until a clean server is ready, expected tomorrow morning (leadership)
Next update: 15:30 UTC
WARNING action without an owner: Confirm what fields lims-samples contains
```

Read it as the research director would. In under a minute they know four accounts were used from the attacker's address, two datasets were exported (where the data went is still listed as unknown) and the portal server itself was taken over. They know the team thinks two of the passwords were phished and doesn't know how the third was taken, and that whether participant details are involved is a low-confidence possibility, not a fact. They also know which decision is waiting for them, what it costs and by when it's needed. The warning at the end is the tool catching a real problem: nobody owns the task of finding out what's in `lims-samples`, which is exactly the question leadership most needs answered. The first action doesn't wait for that answer. Some legal duties to notify run from the moment an organization becomes aware of a breach, so counsel hears about the two exports now. A plan like the one in [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) often tells legal of a SEV1 within an hour. Northstar found this one at 12:10, so that hour has already passed, and the report shouldn't hide it. The split is simple: the responder collects facts and times, and counsel decides whether there's a duty and by what date. *Privacy and regulations* covers the rules.

Here's how the tool gets there.

`incident.json` is one JSON object ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)). Its `facts` key holds an array of smaller objects, one per fact: `kind` is observed, inferred or unknown, `text` is the sentence, `conf` is the confidence of an inference, and `for` lists the audiences allowed to see it (`topics` is used by a checker later in this lesson). `release` says when and how an audience's report may be sent. `sitrep.py` reads the file with `json.load`, takes the file name and the audience from the command line (`sys.argv`), keeps only the facts whose `for` list contains that audience, and prints them under three headings in a fixed order. The `if aud == 'staff'` branch prints the requests for staff; every other audience name gets the actions and decisions.

That's a teaching shortcut with a sharp edge: the tool doesn't check the name, so a typo such as `leadershp` prints no facts but still prints every action and decision, with no warning.

Last, the tool collects problems (an action with an empty `owner`, an action that isn't done after its time, or no `next_update`) and prints them with `file=sys.stderr`, so they go to standard error, not standard output ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)). It finds late actions by comparing two times as text: `inc['as_of'][:5]` is the first five characters, `13:30`, and two-digit times sort correctly as text within one day. So `python3 sitrep.py incident.json leadership > report.txt` would save the report in the file and still show the warning on your screen, because `>` only redirects standard output. In a real incident a person, usually the incident commander or a communications lead, writes each situation report from a template; no script decides what an audience is told.

### Worked example: checking a handoff

At 13:30 Jordan Lee (`jlee`) hands the work to `amorgan` on the next shift. Here's the note Jordan writes in a hurry, and a simple checker that expects every line after the first to name an owner, written as `@name`, and a time, written as `HH:MM`:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Write handoff.txt: the hurried shift handoff note as jlee wrote it
cat > handoff.txt <<'EOF'
Handoff 13:30 jlee -> amorgan (next shift)
- Containment done at 14:00? check with jlee
- Mail search running
- Waiting on someone re lims-samples fields
- Talk to legal maybe
EOF
# Write handoffcheck.py: flags every line after the header that has no owner (@name) or no time (HH:MM)
cat > handoffcheck.py <<'EOF'
#!/usr/bin/env python3
"""Check a handoff note: every line after the header should name an owner (@name) and a time (HH:MM)."""
import re, sys
lines = open(sys.argv[1]).read().splitlines()
bad = 0
for n, line in enumerate(lines[1:], 2):
    missing = [w for w, pat in (('owner', r'@\w+'), ('time', r'\b\d{2}:\d{2}\b')) if not re.search(pat, line)]
    if missing:
        bad += 1
        print('line %d: no %s: %s' % (n, ' or '.join(missing), line.strip()))
if not any('next update' in l.lower() for l in lines):
    print('note: no next update time')
print('%d of %d lines need fixing' % (bad, len(lines) - 1))
EOF
# Check the hurried note
python3 handoffcheck.py handoff.txt
```

```text
line 2: no owner: - Containment done at 14:00? check with jlee
line 3: no owner or time: - Mail search running
line 4: no owner or time: - Waiting on someone re lims-samples fields
line 5: no owner or time: - Talk to legal maybe
note: no next update time
4 of 4 lines need fixing
```

Every line fails. "Waiting on someone re lims-samples fields" is the same unowned task from the situation report, and now it's passed to a person who doesn't know who "someone" is. "Talk to legal maybe" is a decision nobody made. A fixed version names each owner and time, for example "@jdoe mail search for other recipients, results by 15:00", and ends with the next update time. [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6)'s test applies: can `amorgan` carry on without calling Jordan? With this note, no.

The checker only checks the shape of each line. The pattern `@\w+` means an @ sign followed by letters, digits or underscores, and `\b\d{2}:\d{2}\b` means two digits, a colon and two digits. So line 2 fails as "no owner" even though it mentions Jordan, because there's no @ sign; "@jdoe mail search for other recipients, results by 15:00" passes; and so would "@someone" or a time like 99:99. A time written as 9:30 fails, because it has one digit before the colon. The next-update check only looks for the words "next update" anywhere in the note, not for a time. A pass means the note has the right shape, not that the owners are real people who agreed to the work. Real teams usually get the shape from a handoff template in their ticketing or incident tool, and the person taking over still reads every line.

### Check your understanding

1. In the situation report, "The passwords of `mpatel` and `tgray` were captured by the lookalike page" is listed under "What we think", not "What we know". Why does that placement matter for the reader?
2. A responder starts discussing containment in the company's usual chat service. Explain why the team should avoid that.
3. Name two things the hurried handoff note is missing that a good one would include.

## Stakeholder communication

### The problem

Not everyone should get the same report. Staff don't need the attacker's IP address or the scheduled task's name, and spreading those details widely makes leaks more likely and helps no one. Leadership needs decisions and business impact, not log lines. The public, customers and research participants need honesty without speculation. And some of them may need to be told by law, within deadlines; those rules are [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5)'s subject. This lesson is about how to say things well to each audience.

### Need-to-know

**Need-to-know** means sharing incident information only with people whose role requires it, and only at the level of detail their role requires. It's least privilege, from earlier lessons, applied to information. Least privilege limits what an account can reach; need-to-know limits which incident details a person is told, so even someone with wide system access hears only what their part in the response needs. It protects the investigation (fewer people who might mention it in the wrong channel), protects the people involved (`mpatel` and `tgray` were very likely phished, and that shouldn't become office gossip), and keeps each audience focused on what they can act on.

Need-to-know isn't secrecy for its own sake. Staff do need to know some things: that a phishing page is circulating, what to do if they entered their password on it, and that they shouldn't discuss the incident in chat. Leaving that out would be a failure too.

When you send it matters as well, and waiting has a price on both sides. Each minute without a warning, one more person may type a password into the fake page. But the attacker may read the same mailboxes as staff, so a notice sent before 14:00 tells them they've been found while they still hold the portal server. Northstar prepares the staff report at 13:30 and puts a hold on it, printed at the top: Pat releases it once containment is confirmed, with one line added (the portal is unavailable). Managers phone their teams first, and the mail follows. If people have to be warned before that, managers phone them and nothing goes out by mail or chat.

### Worked example: the same incident for staff

The same incident file, run for the staff audience:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Build the report for all staff
python3 sitrep.py incident.json staff
```

```text
SITUATION REPORT NS-2026-014, as of 13:30 UTC (for: staff)
Release: HOLD until pwalsh confirms containment; then managers by phone, then mail
Severity SEV1. Incident commander: pwalsh.
What we know:
  - A fake page imitating the research portal's sign-in screen was used to collect staff passwords
  - Exports from the research portal are switched off for now
What we don't know yet:
  - Whether other staff received the phishing link
What we need from you:
  - If you entered your password on an unfamiliar portal page this week, phone the IT service desk
  - Don't discuss the incident in chat or email; the incident team will contact you by phone
Next update: 15:30 UTC
WARNING action without an owner: Confirm what fields lims-samples contains
```

Compare it with the leadership version. The staff report leaves out the accounts, datasets, row counts, actions and decisions. It includes the two facts staff need, written for them (a fake sign-in page was collecting passwords, and exports are switched off), the one unknown they can help with, and two concrete requests. The second request is out-of-band communication, explained to people who don't know the term. (The owner warning still appears, because it's about the incident file, not the audience. It goes to standard error, so it wouldn't end up in a staff report saved with `>`. It's for the incident commander, not for staff.)

### Holding statements

When an incident becomes public, or is likely to, the organization usually needs to say something before it knows much. A **holding statement** is a short, prepared public statement that acknowledges an incident, says what's being done and when more will be shared, without speculating about cause, scope or impact. Many organizations draft templates in advance, as part of the plan, so the words can be approved quickly.

The biggest risk in a holding statement is saying something that turns out to be false. Okta's first statement on March 22 described the January activity as "an unsuccessful attempt to compromise the account of a customer support engineer", said "The Okta service has not been breached", and said there were no corrective actions customers needed to take. That evening it said about 2.5% of customers might have been affected, and the next day up to 366. Each update may have been accurate when written, but customers watched the picture grow by the hour. Then, in April, the count of customers actually accessed came down to two. A worst-case number published early is the one people remember, so when you give one, say plainly that it's a maximum the team is still narrowing. Reassuring words like "no data was taken" or "only two accounts" are exactly the claims an early investigation can't support. Every correction costs more trust than the original reassurance gained.

![One incident told three ways: the response team's situation report over an out-of-band channel (observed apart from inferred, unknowns, owners and times, decisions, next update), staff told only what they need to act on, and the public given a holding statement that acknowledges the incident without guessing at cause, scope or impact.](assets/16-04-three-audiences.svg)

### Worked example: checking a draft statement

A teaching checker reads a draft statement sentence by sentence. It splits the draft into sentences wherever a full stop is followed by a space (a question mark doesn't count), and flags absolute wording (no, none, never, only, fully, all, limited to, not affected) as whole words, in any capitals. When a sentence is flagged, it also checks it against each unknown in the incident file: if any keyword from that unknown's `topics` list appears anywhere in the lowercased sentence, it prints the unknown as "still unknown". That's a plain text match, so the topic `other` would also match "another", and a sentence about an unknown that uses none of its keywords gets no such line. Here's a first draft:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Write draft1.txt: a first draft of the public statement
cat > draft1.txt <<'EOF'
Northstar Research is investigating a security incident affecting our research portal. No research data was taken. The attack was limited to two accounts. We have fully contained the incident.
EOF
# Write stmtcheck.py: flags sentences that make absolute claims (no, only, fully, limited to) the incident file can't support
cat > stmtcheck.py <<'EOF'
#!/usr/bin/env python3
"""Flag sentences in a draft statement that make absolute claims (no, only, fully, limited to...)
about things the incident file still lists as unknown, or at all (teaching tool)."""
import json, re, sys
inc = json.load(open(sys.argv[1]))
unknowns = [f for f in inc['facts'] if f['kind'] == 'unknown']
ABS = r'\b(no|none|never|only|fully|all|limited to|not affected)\b'
for s in re.split(r'(?<=\.)\s+', open(sys.argv[2]).read().strip()):
    hits = re.findall(ABS, s, re.I)
    if not hits:
        print('ok      ' + s)
        continue
    clash = [u['text'] for u in unknowns if any(t in s.lower() for t in u['topics'])]
    print('CHECK   ' + s)
    print('        absolute wording: %s' % ', '.join(sorted(set(h.lower() for h in hits))))
    for c in clash:
        print('        still unknown: ' + c)
EOF
# Check each sentence of the first draft
python3 stmtcheck.py incident.json draft1.txt
```

```text
ok      Northstar Research is investigating a security incident affecting our research portal.
CHECK   No research data was taken.
        absolute wording: no
        still unknown: Where the exported data went, and exactly what it contains
CHECK   The attack was limited to two accounts.
        absolute wording: limited to
CHECK   We have fully contained the incident.
        absolute wording: fully
```

All three flagged sentences are claims the team can't make yet. "No research data was taken" is contradicted by evidence: two datasets were exported. The checker only knows the destination is unknown, but the observed exports make the sentence worse than unsupported: it's false. "Limited to two accounts" is false as well: the incident file already lists four, and the mail search hasn't finished. "Fully contained" was written at 13:30, before the 14:00 containment. Notice that the checker printed no "still unknown" line for the two-accounts sentence: none of the topic keywords (`staff`, `other`, `data`) appear in it, so you made that link, not the tool. A second draft claims only what holds at 13:30:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Write draft2.txt: the reworded draft
cat > draft2.txt <<'EOF'
Northstar Research is investigating a security incident affecting our research portal. We are taking steps to secure the affected accounts and systems, and exports from the portal are switched off for now. We are working to understand what information was involved, and we will contact anyone affected directly. We will share an update by 17:00 UTC.
EOF
# Check the reworded draft
python3 stmtcheck.py incident.json draft2.txt
```

```text
ok      Northstar Research is investigating a security incident affecting our research portal.
ok      We are taking steps to secure the affected accounts and systems, and exports from the portal are switched off for now.
ok      We are working to understand what information was involved, and we will contact anyone affected directly.
ok      We will share an update by 17:00 UTC.
```

Nothing is flagged, and the statement still says something real: there's an incident, action is under way, exports are off, affected people will be contacted, and an update is coming at a stated time. The second sentence says "are taking steps", not "have secured", because containment is half an hour away. "Secured" may replace it only when every containment action has been checked. The statement waits for the same moment as the staff report: published before 14:00, it would warn the attacker too. The checker is a crude aid: it catches risky words, not every risky meaning. A person still reads every sentence against the evidence before anything is published, and the plan from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) says who approves it.

### Check your understanding

4. Give one example from Northstar's incident of information that staff need and one that they don't, and explain each with need-to-know.
5. A colleague thinks "No research data was taken" in the first draft is merely unsupported. Explain why it's worse than that.
6. The second draft passes the checker and a colleague wants to publish it now. Explain one thing a person should still check first.

## Common mistakes

**Reporting inferences as facts.** "The passwords were stolen" and "the passwords were very likely captured by the lookalike page (medium confidence)" lead to different decisions. Label which is which.

**Leaving actions without owners or times.** An unowned task in a situation report or handoff is a task nobody is doing. Every line gets a name and a time.

**Coordinating in a channel the attacker can read.** If accounts are compromised, assume their email and chat are too. Use the out-of-band channels the plan set up.

**Sending everyone the same report.** Staff, leadership and the public need different detail. Share on a need-to-know basis, and include what each audience must act on.

**Reassuring too early.** "No data was taken" and "fully contained" are the claims most likely to need correcting. Say what you know, what you're doing, and when you'll say more.

## Try it

This exercise takes about 55 minutes. Every part works in `~/m16lab/comms` and uses the files the worked examples made there: `incident.json`, `sitrep.py`, `handoffcheck.py` and `stmtcheck.py`. If `cd` fails or a file is missing, rerun the worked examples' **Linux** blocks in order, then come back. No part changes `incident.json`, and every file a part writes is overwritten with `>`, so you can repeat any part.

**Part 1: The technical team's report**

Purpose: see which facts the `for` tags give the technical team, and practice hiding standard error.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Build the tech report; 2>/dev/null throws away standard error (the warning), head -13 keeps the first 13 lines
python3 sitrep.py incident.json tech 2>/dev/null | head -13
```

`2>/dev/null` sends stream 2, standard error, to `/dev/null`, a special file that throws away whatever is written to it, so the owner warning disappears. Standard output still goes through the pipe to `head -13`, which prints only the first 13 lines.

Expected:

```text
SITUATION REPORT NS-2026-014, as of 13:30 UTC (for: tech)
Severity SEV1. Incident commander: pwalsh.
What we know:
  - Two staff accounts (mpatel, tgray) signed in from 203.0.113.77 on November 3, after visiting a lookalike portal page
  - A third account (bcole) signed in from the same address today at 12:31, after our alert; our logs show no visit to the page
  - A fourth account (dana) was used from the same address and is already disabled
  - 48,211 rows of arctic-seq and 9,930 rows of lims-samples were exported from the research portal on November 3
  - The attacker has had administrator rights on the portal server since November 3
  - Scheduled task PortalSync was created on portal01 on November 3 at 11:38:53
  - portal01 also holds an added administrator account (svc-backup2) and a web shell (/portal/img/thumb.aspx)
  - ws21 connects to 203.0.113.77 every five minutes
  - Exports from the research portal are switched off for now
What we think:
```

Compare the "What we know" lines with the leadership report. Which three facts appear for the technical team that leadership didn't see, and why is that a reasonable need-to-know choice?

If it differs: if you see a `WARNING` line, check you typed `2>` with no space between the 2 and the `>`. If you get `No such file or directory`, you're in the wrong folder or the worked examples' files are missing: rerun them. If the report has no facts at all, check the audience is spelled `tech`: the tool doesn't reject unknown names.

**Part 2: Find and fix the unowned task**

Purpose: show only the warnings, give the unowned task an owner without hand-editing JSON, and confirm the warning goes away.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Show only the warnings: 2>&1 sends errors to the screen, then >/dev/null throws the report away
python3 sitrep.py incident.json leadership 2>&1 >/dev/null
# Give the unowned action an owner (amorgan) and save the result as incident-fixed.json
sed 's/"owner": ""/"owner": "amorgan"/' incident.json > incident-fixed.json
# Count the empty owners in each file (-c prints a count per file)
grep -c '"owner": ""' incident.json incident-fixed.json
# Show only the warnings again, now for the fixed file
python3 sitrep.py incident-fixed.json leadership 2>&1 >/dev/null
# Print a marker, so an empty check above is easy to see
echo "second check finished"
```

Redirections are read left to right. `2>&1` points standard error at wherever standard output points at that moment, which is your screen; then `>/dev/null` sends standard output away. So only the warnings reach the screen. Written the other way round, `>/dev/null 2>&1`, both streams end up in `/dev/null` and you'd see nothing. `sed 's/old/new/'` replaces the first match on each line, and only one line of `incident.json` has an empty owner. Without `-i`, `sed` doesn't change `incident.json`: it prints the changed copy, and `>` saves it as `incident-fixed.json`. `grep -c` counts the matching lines in each file. `amorgan` is a sensible owner because they lead the next shift; in a real incident the incident commander assigns the owner and that person agrees.

Expected:

```text
WARNING action without an owner: Confirm what fields lims-samples contains
incident.json:1
incident-fixed.json:0
second check finished
```

Look for one `WARNING` line from the first run, a count of 1 for `incident.json` and 0 for `incident-fixed.json`, and no warning between the second run and `second check finished`.

*Undo:* there's nothing to undo, because `incident.json` is unchanged. To start again, run `rm incident-fixed.json`, or just rerun the block: `>` overwrites the copy.

If it differs: if the count for `incident-fixed.json` is 1, the `sed` pattern didn't match: copy the block again exactly, including the space after each colon. If the first run prints no warning, `incident.json` was already edited: rerun the worked example's first block to recreate it.

**Part 3: Check a reassuring line**

Purpose: test a colleague's suggested sentence against what the team actually knows, and rewrite it so it's true today.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Write a one-sentence draft into draft3.txt
echo 'Only two staff accounts were involved, and no other staff received the message.' > draft3.txt
# Check that sentence
python3 stmtcheck.py incident.json draft3.txt
```

Expected:

```text
CHECK   Only two staff accounts were involved, and no other staff received the message.
        absolute wording: no, only
        still unknown: Whether other staff received the phishing link
```

What does the checker say, and how would you rewrite the line so it's true today? Put your rewrite in a file the same way, `echo 'YOUR SENTENCE' > draft4.txt`, and run `python3 stmtcheck.py incident.json draft4.txt` on it. A pass only means it avoids the risky words; read it against the incident file too.

If it differs: if the sentence shows as `ok`, check that `draft3.txt` holds the sentence (`cat draft3.txt`). If there's no `still unknown` line, `incident.json` has been changed: rerun the worked example's first block.


**Part 4: Write a handoff that passes, then read it as amorgan**

Purpose: practice the handoff outcome, and see what the checker can't tell you.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Write handoff2.txt: the rewritten handoff note, each line with an owner and a time
cat > handoff2.txt <<'EOF'
Handoff 13:30 jlee -> amorgan (next shift)
- @amorgan confirm coordinated containment finished (three accounts reset and signed out, ws21 and portal01 isolated, each checked) by 14:15
- @jdoe mail search for other recipients running, results by 15:00
- @someone confirm what fields lims-samples contains by 15:00
- @pwalsh brief counsel on the two exports by 13:45 (the one-hour limit for a SEV1 has passed); answer on deadlines expected by 16:00
- @amorgan next update to pwalsh at 15:30 UTC
EOF
# Check the rewritten note
python3 handoffcheck.py handoff2.txt
```

Expected:

```text
0 of 5 lines need fixing
```

Does the note pass the checker? Which line would still fail [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6)'s test, and how would you fix it?

If it differs: if a line is reported, compare it with the block: each line needs an @ sign before the name and a two-digit hour such as 14:15. If the shell waits for more input, the closing `EOF` wasn't alone on its line: press Ctrl+C and copy the block again.

**Part 5: Decide what to say, to whom, and when**

Purpose: practice the responder's decision and writing, not just the tool. It's 15:00. Joe Doe (`jdoe`) phones the bridge: the mail search found the phishing message in three more staff mailboxes.

Do: this small script makes a 15:00 copy of the incident file. It marks two actions done (counsel has been briefed, the mail search is finished) and leaves containment open, because not every check has come back. It swaps the answered question for the mail search finding and the questions that follow from it, removes the decision leadership has made, and adds three actions, one without an owner. Then the block prints the leadership report and the staff report. The script reads `incident.json` and writes `incident-1500.json`, so it's safe to repeat.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/comms
# Write update1500.py: makes the 15:00 version (two actions done, containment still open, the mail search result and its new questions, one new unowned action) as incident-1500.json
cat > update1500.py <<'EOF'
#!/usr/bin/env python3
import json
inc = json.load(open('incident.json'))
inc['as_of'] = '15:00 UTC'
team = ['tech', 'leadership']
# The mail search answered this question, so it goes, and the finding and its new questions come in
inc['facts'] = [f for f in inc['facts'] if f['text'] != 'Whether other staff received the phishing link']
inc['facts'] += [
    {'kind': 'observed', 'text': 'The mail search found the phishing message in three more staff mailboxes', 'for': team},
    {'kind': 'observed', 'text': 'At 14:00 three accounts were reset and ws21 and portal01 were isolated; not every check has been reported yet', 'for': team},
    {'kind': 'observed', 'text': 'The research portal is unavailable while its server is replaced', 'for': ['staff']},
    {'kind': 'unknown', 'text': 'Whether any of the three new recipients entered a password', 'topics': ['staff', 'password', 'recipient'], 'for': team},
    {'kind': 'unknown', 'text': 'Which notification deadlines have started (counsel has been asked)', 'topics': ['notif'], 'for': team},
    {'kind': 'unknown', 'text': 'Whether anyone else entered a password on the fake page', 'topics': [], 'for': ['staff']}]
for a in inc['actions']:
    if a['what'].startswith(('Brief the legal contact', 'Search mail logs')):
        a['status'] = 'done'
for what, owner, due in (('Report the check of each containment action, old sessions included', 'jlee', '15:30'),
                         ('Prepare a clean portal server', 'jdoe', 'tomorrow 08:00'),
                         ('Check sign-ins for the three new recipients', '', '15:30')):
    inc['actions'].append({'what': what, 'owner': owner, 'due': due, 'status': 'open'})
inc['decisions'] = []
with open('incident-1500.json', 'w') as out:
    json.dump(inc, out, indent=1)
print('wrote incident-1500.json')
EOF
# Run it
python3 update1500.py
# Build the leadership report from the 15:00 version
python3 sitrep.py incident-1500.json leadership
# Build the staff report from it too
python3 sitrep.py incident-1500.json staff
```

Expected:

```text
wrote incident-1500.json
SITUATION REPORT NS-2026-014, as of 15:00 UTC (for: leadership)
Severity SEV1. Incident commander: pwalsh.
What we know:
  - Two staff accounts (mpatel, tgray) signed in from 203.0.113.77 on November 3, after visiting a lookalike portal page
  - A third account (bcole) signed in from the same address today at 12:31, after our alert; our logs show no visit to the page
  - A fourth account (dana) was used from the same address and is already disabled
  - 48,211 rows of arctic-seq and 9,930 rows of lims-samples were exported from the research portal on November 3
  - The attacker has had administrator rights on the portal server since November 3
  - Exports from the research portal are switched off for now
  - The mail search found the phishing message in three more staff mailboxes
  - At 14:00 three accounts were reset and ws21 and portal01 were isolated; not every check has been reported yet
What we think:
  - The passwords of mpatel and tgray were captured by the lookalike page (medium confidence)
  - lims-samples may include participant contact details (low confidence)
What we don't know yet:
  - Where the exported data went, and exactly what it contains
  - How the password of bcole was taken, and whether that account exported anything
  - Whether any of the three new recipients entered a password
  - Which notification deadlines have started (counsel has been asked)
Actions:
  - [done] pwalsh: Brief the legal contact on the two exports and ask which notification deadlines may have started, by 13:45
  - [open] jlee: Coordinated containment (reset three accounts and end their sessions, isolate ws21 and portal01), by 14:00
  - [done] jdoe: Search mail logs for the phishing message and other recipients, by 15:00
  - [open] NO OWNER: Confirm what fields lims-samples contains, by 15:00
  - [open] jlee: Report the check of each containment action, old sessions included, by 15:30
  - [open] jdoe: Prepare a clean portal server, by tomorrow 08:00
  - [open] NO OWNER: Check sign-ins for the three new recipients, by 15:30
Decisions needed:
  - none right now
Next update: 15:30 UTC
WARNING action without an owner: Confirm what fields lims-samples contains
WARNING action without an owner: Check sign-ins for the three new recipients
WARNING late, still open after 14:00: Coordinated containment (reset three accounts and end their sessions, isolate ws21 and portal01)
SITUATION REPORT NS-2026-014, as of 15:00 UTC (for: staff)
Release: HOLD until pwalsh confirms containment; then managers by phone, then mail
Severity SEV1. Incident commander: pwalsh.
What we know:
  - A fake page imitating the research portal's sign-in screen was used to collect staff passwords
  - Exports from the research portal are switched off for now
  - The research portal is unavailable while its server is replaced
What we don't know yet:
  - Whether anyone else entered a password on the fake page
What we need from you:
  - If you entered your password on an unfamiliar portal page this week, phone the IT service desk
  - Don't discuss the incident in chat or email; the incident team will contact you by phone
Next update: 15:30 UTC
WARNING action without an owner: Confirm what fields lims-samples contains
WARNING action without an owner: Check sign-ins for the three new recipients
WARNING late, still open after 14:00: Coordinated containment (reset three accounts and end their sessions, isolate ws21 and portal01)
```

A time such as `tomorrow 08:00` is never flagged as late, because letters sort after digits. Now write your answers to five questions, as you would in the incident:

- Leadership asks: "Is it contained?" What does the report let you say?
- Do you tell Pat now or at the 15:30 update, and over which channel?
- Who should own the new action? Write it as one handoff line with an @name and an HH:MM time.
- May the staff report go out now? What does it leave out on purpose?
- Does the 17:00 holding statement need to change? Write one sentence for the statement that will still be true at 17:00.

If it differs: if "Whether other staff received the phishing link" still appears, the text in `incident.json` doesn't match the script: rerun the worked example's first block, then this block. A `KeyError` or `No such file or directory` means `incident.json` is missing or changed in the same way.

## Summary

- A situation report separates what's known, inferred and unknown, gives every action an owner and time, and promises the next update.
- A handoff passes if the next person can continue without calling you: owners, times, open questions and the next update.
- Coordinate out-of-band when accounts may be compromised, so the response doesn't tip off the attacker.
- Share on a need-to-know basis, giving each audience what they can act on.
- A holding statement acknowledges the incident, says what's being done and when more will come, and claims nothing the evidence can't support.
- Notification duties to regulators and affected people are covered in [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5).

### Key terms

- **Situation report:** A short, regular update on an incident's state: what's known, inferred and unknown, what's being done and by whom, decisions needed, and the next update time.
- **Out-of-band communication:** Coordinating an incident over channels separate from the systems that may be compromised, so the attacker can't read or interfere with the response.
- **Need-to-know:** Sharing incident information only with people whose role requires it, at the level of detail their role requires.
- **Holding statement:** A short, prepared public statement that acknowledges an incident and says what's being done and when more will be shared, without speculating.

## Check your answers

1. **Because readers act on it differently.** A reader who sees it as fact might stop asking how the accounts were compromised. Listed as an inference with medium confidence, it tells them it's the team's best explanation, still open to change, so decisions built on it should allow for being wrong.
2. **Because the attacker may be able to read it.** The attacker has used four people's accounts and may have access to those people's email or chat. Discussing the plan there could tip them off before containment. Use the out-of-band channels instead.
3. Any two of: **an owner for each item, a time or deadline for each item, a clear status** (done, running, or blocked and on what), **who decides the open question** (legal), and **the next update time.**
4. A good answer: staff **need** to know a fake portal sign-in page was collecting passwords, because they can act on it by reporting if they used it. They **don't need** the attacker's address or the scheduled task on portal01, because they can't act on it and spreading it widely adds risk without benefit.
5. **Because the evidence contradicts it.** The portal log shows two datasets were exported. Saying no data was taken isn't just unproven; it's false, and it would have to be corrected publicly.
6. Any of: **that every statement is still true at the time of publishing** (for example, "we are taking steps" must still fit, and "we have secured the accounts" may follow only after containment is confirmed), **that it doesn't go out before containment** (it would warn the attacker), **that the update time is one the team can meet**, **that the person the plan names has approved it**, and **that any legal notification duties have been checked** (*Privacy and regulations*).

**Try it answers.**

1. Three facts are for the technical team only: the scheduled task `PortalSync`, the added administrator account with the web shell, and the connections from ws21. **They're technical details the responders need to act on**: each has to be copied, cut off and checked. Leadership gets the one sentence that all three add up to, "the attacker has had administrator rights on the portal server", because that's what its decision rests on.
2. The first run prints `WARNING action without an owner: Confirm what fields lims-samples contains`. After the `sed` copy, `grep` counts one empty owner in `incident.json` and none in `incident-fixed.json`, and the second run prints no warning before `second check finished`. **That task answers leadership's most important open question**, so leaving it unowned delays every decision about notification.
3. The real run flagged the sentence for `no, only` and printed `still unknown: Whether other staff received the phishing link`. **The first half is already false:** four accounts were used. **The second half the team doesn't know yet.** The checker found only the risky words and the open question; that the number is wrong you get from reading the incident file. A true version: "We are checking whether anyone else received the message, and we will contact anyone affected."
4. The real run printed `0 of 5 lines need fixing`: every line has an @name and an HH:MM time, and the note mentions the next update. **But "@someone" passes and is still unowned:** `amorgan` would have to call Jordan to find out who that is. The fix is a real owner who has agreed, for example "@amorgan confirm what fields lims-samples contains by 15:00". The checker can't tell a placeholder from a person. The legal line is a repair, not a success: counsel should have heard about a SEV1 in its first hour, and the note says so instead of hiding it.
5. A good answer: **containment was carried out at 14:00 and isn't confirmed.** That's why the action is still open and flagged as late. Don't say "contained" before every check is back: on November 5 one of them turns out to have failed (*Eradication and recovery* shows it). **Tell Pat now, on the phone bridge, not at 15:30.** The finding widens the scope: three more people may have entered their passwords, and one further account, `bcole`, is already in use without any visit to the page in the logs, so check first whether `bcole` is one of the three. Whatever the answer, any resets must be coordinated with the containment already done ([Containment decisions](16-03_containment.md) (Lesson 16.3)). The next update time is the latest people hear news, not the earliest, and the news doesn't go in normal chat or email. **The incident commander assigns a named owner who agrees, with a time,** for example "- @jdoe check sign-ins for the three new recipients by 15:30"; until then the report shows the new action as NO OWNER. **The staff report stays on hold** until Pat confirms containment. It rightly leaves out the three mailboxes: its request already fits (phone the service desk if you entered your password), and the three people can't wait for it, so they're phoned directly and not named to everyone. The 17:00 statement shouldn't put a number on the accounts; "We are contacting staff who may have received the message" stays true.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- TechCrunch, [Okta confirms January breach after hackers publish screenshots of its internal network](https://techcrunch.com/2022/03/22/okta-january-hack-breach/) (March 22, 2022): Lapsus$ screenshots; Okta's confirmation, its statement that there was "no evidence of ongoing malicious activity beyond the activity detected in January", and the January 16 to 21 window.
- Okta, [Updated Okta Statement on LAPSUS$](https://www.okta.com/blog/2022/03/updated-okta-statement-on-lapsus/) (March 22, 2022): the morning statement and the 6:31 PM PT update with "approximately 2.5%".
- CyberScoop, [Okta says 366 customers potentially affected in data breach](https://cyberscoop.com/okta-breach-366-customers/) (March 23, 2022): the 366 maximum, first given on a nine-minute Zoom call on March 23 (checked November 19, 2026).
- BleepingComputer, [Okta: "We made a mistake" delaying the Lapsus$ hack disclosure](https://www.bleepingcomputer.com/news/security/okta-we-made-a-mistake-delaying-the-lapsus-hack-disclosure/) (March 27, 2022): the January 20 alert, 366 customers (2.5%), and Okta's acknowledgment that "we made a mistake".
- Okta, [Okta Concludes its Investigation Into the January 2022 Compromise](https://www.okta.com/blog/company-and-culture/okta-concludes-its-investigation-into-the-january-2022-compromise/) (April 20, 2022): the final findings, control of one workstation for 25 consecutive minutes on January 21, 2022, two customer tenants accessed, and impact significantly less than the 366 maximum.
- Canadian Centre for Cyber Security with CISA and partners, [Technical Approaches to Uncovering and Remediating Malicious Activity](https://www.cyber.gc.ca/en/guidance/joint-cybersecurity-advisory) (AR20-245A, September 1, 2020): common incident-handling mistakes, including "Communicating over the same network as the incident response is being conducted" instead of out-of-band, and tipping off the adversary (checked November 19, 2026).
- NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): incident response recommendations within CSF 2.0.

---

Previous: [Containment decisions](16-03_containment.md) (Lesson 16.3)

[Module 16 overview](00_Module_overview.md)

Next: [Eradication and recovery](16-05_eradication.md) (Lesson 16.5)
