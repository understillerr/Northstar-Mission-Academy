# Lesson 14.4: Alert triage and the SOC workflow

Module 14: Logging, SIEM and security operations · about 180 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

At 23:18 UTC on January 20, 2022, Okta's security team received an alert that a new factor had been added to the Okta account of a support engineer who worked for Sitel, one of Okta's contractors, from a new location. Okta's own timeline shows what happened next: 28 minutes later the team had investigated the alert and escalated it to a security incident, and at 00:28 on January 21 the Service Desk terminated the user's sessions and suspended the account. That's fast, well-run triage.

Then the case left the SOC's hands. Okta notified Sitel, Sitel hired a forensic firm, and Okta waited. Sitel's report later showed a five-day window, January 16 to 21, when the attacker had access to Sitel's environment. Okta received that summary report on March 17, and only after the Lapsus$ group posted screenshots on March 22 did Okta connect them to the January alert. Okta's final investigation, concluded in April 2022, found that the attacker had controlled the Sitel engineer's workstation for 25 consecutive minutes on January 21 and had accessed two active customer tenants. Okta's chief security officer later wrote that once Okta received the Sitel summary report, "we should have moved more swiftly to understand its implications," and the company acknowledged it should have more actively compelled information from Sitel.

The alert was triaged in minutes. What failed was what happens after triage: who owns the follow-up, when it's checked, and when a case is truly closed. This lesson covers both halves: deciding quickly what an alert means and how urgent it is, and running the queue, escalations and handoffs so that nothing important is left waiting on someone else.

## Before you start

This lesson builds on these:

- True positives and false positives, and alert fatigue, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- The SOC and the SOC analyst role, from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2), and handoff notes, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- Alerts with levels from a SIEM, from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), and source health, from [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2).
- Change records and emergency changes, from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- Insider and third-party access, from [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4).
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The worked examples need `python3` and `jq`. If `jq --version` fails, install jq first (about 64 kB); it's the same tool as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1; on Ubuntu 24.04 `jq --version` prints `jq-1.7` for that package) in November 2026. The install command below changes the system: run it only in WSL2 or the lab guest. If you can't install software, read the jq commands and compare with the captured outputs.

**Linux**
```
# Install jq
sudo apt install jq
```

- For Try it Part 8, Security Onion, a free platform for network security monitoring from Security Onion Solutions, installed in a VirtualBox VM as the PC & lab setup page "Security Onion" shows. It needs no account or subscription; it's under the Elastic License 2.0, which Setup asks you to accept, and the third-party tools in it keep their own open-source licenses. The installer is about 12.8 GB. Its smallest install type, Import, needs at least 2 CPUs, 4 GB of RAM and a 100 GB disk; the course's VM had 4 CPUs and 8 GB, and the install took about 25 minutes plus about 70 for Setup. Part 8 ran with Security Onion 3.5.0 in VirtualBox 7.2 on Windows 11 in December 2026. Without it, do Part 8 from the outputs in Check your answers.
- For Try it Part 9 (optional), Podman in WSL2 Ubuntu as the PC & lab setup page "Podman" shows, then two free container images: Microsoft's Kusto emulator, which runs Kusto Query Language (KQL), and Splunk Enterprise under its Free license, which runs Splunk's Search Processing Language (SPL). Neither needs an account or a card, and both work offline once downloaded; the setup pages "Kusto emulator" and "Splunk Free" give their licenses and sizes (about 3.5 GB and 5.5 GB of images). Part 9 ran with Podman 4.9.3 on Ubuntu 24.04.5 in December 2026. Without them, read Part 9 and compare with the outputs in Check your answers.

**If you have not read one of these, this is enough to start:**

- [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6): A change record, with an ID such as CHG-1043, says what will change on a live system, why, and who approved it, often with a time window. An emergency change gets faster approval but is still recorded.

## What you'll be able to do

- Triage an alert, from a queue or in a real IDS console such as Security Onion: decide whether it's real, what it affects, and how urgent it is.
- Rank an alert queue by priority using rule severity, asset criticality and confidence.
- Close alerts with the right disposition, including benign true positives, and say what evidence supports it.
- Describe SOC tiers, escalation and playbooks, and measure a queue against its service levels, in jq or in the KQL and SPL a SIEM uses.
- Write a shift handoff that leaves no alert without an owner.

## Triage and lifecycle

### The problem

A SOC receives far more alerts than it can investigate deeply. Most are noise, some are expected activity, and a few are the start of an intrusion. Treat every alert the same and the important ones wait behind the trivial ones; skim them all and the important ones get closed by mistake. Triage is the skill of spending the first few minutes on each alert well.

### What triage is

**Triage** is the quick first assessment of an alert to decide whether it reflects real activity, what it affects, how urgent it is, and what happens next: close it, keep investigating, or escalate. The word comes from emergency medicine, and the idea is the same: sort first, treat in order.

A good triage answers four questions, usually in this order, using the alert itself and quick lookups (the SIEM search, the asset inventory, the change calendar):

1. **Is it real?** Does the evidence show the activity the rule claims? Is the data trustworthy (source healthy, time correct, not a duplicate, as in [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2))?
2. **What does it affect?** Which host, user and data, and how important are they?
3. **Is it expected?** Is there a change record, a known administrator task, a scheduled scan, a test?
4. **What next?** Close with a reason, gather more evidence, or escalate now.

### Priority and disposition

Rules carry a severity, but severity alone isn't urgency. The same "admin group changed" alert matters more on a domain controller than on a lab printer. **Alert priority** is the urgency assigned to an alert for handling, usually combining the rule's severity with the importance of the affected asset and the confidence that the alert is accurate. Priority decides the order of the queue and the time allowed to respond.

When triage or investigation ends, the alert gets a recorded outcome. An **alert disposition** is the recorded conclusion for an alert: typically true positive (escalated or handled), false positive, benign true positive, or duplicate, with the evidence that supports it. Two kinds are easy to confuse:

- A false positive, in triage, is an alert where the rule matched the wrong thing: the activity didn't happen the way the rule thought. [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) uses the word more widely, for every alert on harmless activity.
- A **benign true positive** is an alert that correctly detected the activity it was written for, but the activity was authorized or expected, such as an administrator's approved change or a scheduled security test.

The difference matters for tuning. A false positive means the rule is wrong and should be fixed. A benign true positive means the rule is right, and the fix (if any) is an exception tied to a change record, never silencing the rule. Measuring a rule's accuracy precisely is [Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3)'s subject.

Products name these outcomes differently. Microsoft Sentinel, for example, closes an incident as True Positive (suspicious activity), Benign Positive (suspicious but expected), False Positive (incorrect alert logic, or incorrect data) or Undetermined. Undetermined is an honest outcome when the evidence runs out; it isn't a false positive. Whatever the labels, the questions are the same: did the activity happen as the rule describes, and was it authorized?

An alert's life looks like this: *new* (in the queue), *acknowledged* (someone owns it), *in triage*, then either *closed* with a disposition, or *escalated* to an investigation, which may become an incident under the response process in *Preparing for incidents*. Okta's alert went from new to escalated in 28 minutes. Its weakness was afterward: an escalated case needs an owner and a next check date, or it can sit "with the vendor" for two months.

### Worked example: ranking Northstar's queue

Northstar's overnight queue has seven alerts. Their times are in UTC, like every normalized event since [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2); Northstar is in Phoenix (UTC-7 all year), so 09:15 UTC is 02:15 local, in the middle of Jordan Lee's (`jlee`) night shift. This teaching model scores each alert as rule severity (1 to 3) times asset criticality (1 to 3, from the asset list) times the rule's confidence (0 to 1), and maps scores to P1 (5 and above), P2 (3 to just under 5) and P3 (below 3). The alerts and scores are made up for this lesson; real SOCs tune the weights to their own environment.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/alert-triage && cd ~/m14lab/alert-triage
# Write assets.json: each host's criticality from 1 to 3 (sample data)
cat > assets.json <<'EOF'
{"dc01": 3, "dc02": 3, "fs01": 3, "portal01": 3, "ws07": 2, "ws12": 2, "jump01": 3, "lab-printer": 1}
EOF
# Write queue.jsonl: seven alerts with rule, severity, confidence, host and user (sample data)
cat > queue.jsonl <<'EOF'
{"id": "A-301", "time": "2026-11-05T09:15:03Z", "rule": "Office app started PowerShell", "severity": 3, "confidence": 0.9, "host": "ws07", "user": "jlee"}
{"id": "A-302", "time": "2026-11-05T09:16:10Z", "rule": "Failed sign-ins", "severity": 1, "confidence": 0.5, "host": "dc01", "user": "dana"}
{"id": "A-303", "time": "2026-11-05T09:18:44Z", "rule": "New scheduled task", "severity": 2, "confidence": 0.6, "host": "jump01", "user": "jdoe"}
{"id": "A-304", "time": "2026-11-05T09:19:30Z", "rule": "Port scan from inside", "severity": 2, "confidence": 0.7, "host": "lab-printer", "user": null}
{"id": "A-305", "time": "2026-11-05T09:20:41Z", "rule": "Regular connections to one address", "severity": 2, "confidence": 0.8, "host": "ws07", "user": null}
{"id": "A-306", "time": "2026-11-05T09:21:05Z", "rule": "Admin group membership changed", "severity": 3, "confidence": 0.9, "host": "dc02", "user": "jdoe"}
{"id": "A-307", "time": "2026-11-05T09:22:00Z", "rule": "Antivirus test file detected", "severity": 1, "confidence": 1.0, "host": "ws12", "user": "pwalsh"}
EOF
# Write triage.py: scores each alert as severity x asset criticality x confidence, gives it P1, P2 or P3 and sorts the queue
cat > triage.py <<'EOF'
#!/usr/bin/env python3
"""Order an alert queue by priority (teaching model).
priority score = rule severity (1-3) x asset criticality (1-3) x confidence (0-1)"""
import json, sys

crit = json.load(open(sys.argv[1]))
alerts = [json.loads(l) for l in open(sys.argv[2])]
for a in alerts:
    a['score'] = round(a['severity'] * crit.get(a['host'], 1) * a['confidence'], 1)
    a['priority'] = 'P1' if a['score'] >= 5 else 'P2' if a['score'] >= 3 else 'P3'
for a in sorted(alerts, key=lambda a: (-a['score'], a['time'])):
    print('%s  %s  score %4.1f  %-11s %-36s %s' % (a['priority'], a['id'], a['score'],
          a['host'], a['rule'], a['user'] or '-'))
EOF
# Order the queue
python3 triage.py assets.json queue.jsonl
```

```text
P1  A-306  score  8.1  dc02        Admin group membership changed       jdoe
P1  A-301  score  5.4  ws07        Office app started PowerShell        jlee
P2  A-303  score  3.6  jump01      New scheduled task                   jdoe
P2  A-305  score  3.2  ws07        Regular connections to one address   -
P3  A-307  score  2.0  ws12        Antivirus test file detected         pwalsh
P3  A-302  score  1.5  dc01        Failed sign-ins                      dana
P3  A-304  score  1.4  lab-printer Port scan from inside                -
```

The picture draws each alert's score to scale against the P1 and P2 cut-offs.

![The seven alerts in Northstar's overnight queue, scored as severity times asset criticality times confidence and drawn to scale. A-306, the admin group change on dc02, scores 8.1 and A-301, Office starting PowerShell on ws07, 5.4: both P1, at 5 and above. A-303 scores 3.6 and A-305 3.2: P2, from 3 to just under 5. A-307 scores 2.0, A-302 1.5 and A-304, the printer, 1.4: P3, below 3.](assets/14-04-queue-scores.svg)

The queue is now in the order Jordan, the night-shift analyst, should work it. A change to an admin group on a domain controller (A-306) comes first, because a domain controller is the most critical kind of asset and the rule is reliable. Office starting PowerShell on Jordan's own workstation (A-301), the alert you met in [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), is also P1. (This queue is a separate exercise with its own times, so the regular-connections alert on ws07 comes at 09:20:41 here and at 09:45:41 in that lesson.) A port scan from the lab printer (A-304) comes last: it's real-looking, but the printer has little to lose. Notice that the alert generated earliest isn't first. Queues are worked by priority, not arrival.

Here's how the script does it. `json.load(open(sys.argv[1]))` reads the whole asset file as one JSON object, a dictionary from host name to criticality. The queue is JSON Lines, one JSON object per line, so the next line reads it with `json.loads(l)` once per line. `crit.get(a['host'], 1)` looks up the host's criticality and returns 1 if the host isn't in the list. That default is a teaching shortcut with a real danger: a new server nobody added to the asset list is scored as the least important asset in the building. A real SOC treats an unknown asset as a finding in itself and ranks it as if it were critical until someone checks; Try it part 2 shows the effect.

`round(..., 1)` keeps one decimal, and the priority is set from that rounded score. The line `'P1' if ... else 'P2' if ... else 'P3'` is a chained conditional expression: Python tests the conditions left to right and uses the first one that's true. `sorted(alerts, key=lambda a: (-a['score'], a['time']))` sorts by a tuple. A `lambda` is a one-line function without a name; here it returns the sort key for each alert. Tuples compare item by item, so alerts are ordered by the first item and only ties fall through to the second. The minus sign puts the highest score first. The second item breaks ties by the earlier time, which works because ISO 8601 times written in the same format and the same zone (UTC, the `Z`) sort as text in time order. In the `print` line, `%4.1f` prints a number four characters wide with one decimal, and `%-11s` pads text to 11 characters, left-aligned, which lines up the columns.

The multiplication and the cut-offs at 5 and 3 are this lesson's choice, not a standard. Real SIEM products each compute severity or risk scores their own way, and many SOCs add other factors, such as whether the user is an administrator.

### Worked example: choosing dispositions

Jordan triages three alerts. No tool is needed; the reasoning is the skill.

| Alert | What triage found | Disposition |
| --- | --- | --- |
| A-306: `jdoe` added to Domain Admins on dc02 | Change record CHG-1043 approves `jdoe`'s temporary admin rights for an overnight DC upgrade window, 09:00 to 12:00 UTC (02:00 to 05:00 in Phoenix). The change came from `jdoe`'s PAW, through the jump host, at 09:21. | **Benign true positive.** The rule worked; the change was authorized. Close it with the change ID, and add a check that the rights are removed at 12:00. |
| A-304: port scan from lab-printer | The flagged traffic is the print server polling the printer's status on ports 9100 and 515 every night at 09:19 UTC. The rule counted the printer's replies as connections the printer started; the printer itself contacted no other host. | **False positive.** No scan happened: the rule matched the wrong thing by reading replies as outgoing connections. Close it and ask the detection team to fix the rule so it counts only connections the host starts. |
| A-301: outlook.exe started PowerShell with an encoded command on ws07 | `jlee` hasn't run scripts from Outlook before; the command is encoded; the next alert on ws07 (A-305) shows a five-minute beacon to a new address (a connection repeated on a fixed timer, a common sign of command and control from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6)). | **True positive, escalate now.** Enough evidence to act: isolate ws07 with EDR and hand the case to Tier 2 with the evidence above. |

The first row is the one beginners close wrongly in both directions: either they call it a false positive and tune the rule away, or they escalate an approved change. The change record decides it. And the A-306 disposition still includes a follow-up check, because "temporary admin rights" is exactly the kind of exception that quietly becomes permanent.

The A-301 row also takes an action: isolating ws07 is containment, not triage, so the playbook must say in advance that Tier 1 may do it without waiting for approval, and for which alerts. EDR isolation ([SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3)) blocks the host's network traffic, except its connection to the EDR service, and leaves it running. That protects evidence: RFC 3227, the classic guide to collecting evidence, ranks memory as more volatile than disk and says "Don't shutdown until you've completed evidence collection." Isolation still has a cost. It stops the user's work, and the same RFC warns that cutting a system off from the network can set off code written to destroy evidence when the connection is lost. That's why the playbook decides, in advance, which alerts justify it. Choosing between containment options is *Containment decisions*'s subject.

### Before you close an alert as benign

Closing is the riskiest triage decision, because a closed alert gets no second look. CISA's federal incident response playbooks ask for procedures to "deconflict potential incidents with authorized activity", and NIST SP 800-61r3 says to apply incident criteria while considering known false positives. Before you close an alert as a benign true positive, check that:

- **The record matches every detail.** The change record, ticket or test plan names the same account, the same asset, the same action and a window that covers the event time. Compare times in one zone: CHG-1043 is written in UTC, like the alert. A record for a different program, host or day doesn't count.
- **The activity stayed inside what was approved.** Joe Doe (`jdoe`) was approved to join Domain Admins. Adding a second account, or working from a laptop instead of the PAW, falls outside it.
- **Nothing nearby points the other way.** Look at the same user and host in the minutes around the alert. An approved change on a host that also raised an alert like A-301 isn't routine.
- **The data can be trusted.** The source was healthy and its clock right ([The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2)); a wrong clock can move an event into or out of a change window.
- **The evidence is written down.** The disposition names the record and what you checked, so a reviewer can repeat it.

If any check fails, it isn't benign yet: keep investigating or escalate. If the evidence runs out, record it as undetermined where your process allows that and say what's missing; never close an alert as benign to empty the queue.

### Check your understanding

1. A colleague says the triage model failed because the domain controller alert ranked above the workstation alert that was the real attack. Explain why the ranking happened and whether it's a flaw.
2. A rule alerts every night when the backup service account reads every file on fs01. The backup is approved and expected. Which disposition is that, and what's the right long-term fix?
3. What was strong about Okta's triage on January 20, 2022, and what lifecycle step was weak?

## SOC tiers, queues, playbooks and shift handoff

### The problem

Triage is one person's skill. A SOC is a team working in shifts, around the clock, with too many alerts and finite expertise. Without structure, the easy alerts get done, the hard ones bounce between people, and alerts acknowledged at 16:55 are forgotten at 17:00. Structure is what makes speed repeatable.

### Tiers and escalation

Many SOCs organize work in levels. A **SOC tier** is a level of a SOC's escalation structure, defined by the work and expertise at that level. A common shape:

- **Tier 1** monitors the queue, triages alerts, closes clear false positives and benign true positives, and escalates the rest with evidence.
- **Tier 2** investigates escalated alerts in depth, scopes what happened and starts containment.
- **Tier 3** handles the hardest investigations, hunts for threats no rule caught, and improves detections (Modules 15 and 19).

**Escalation** is formally handing an alert or case to a higher tier, a specialist team or management, with the evidence gathered so far, because it needs more expertise, authority or urgency than the current owner has. Good escalation is a transfer of ownership, not a forwarded email: the receiver acknowledges it, and the sender knows who has it. The criteria are written down before they're needed. NIST's incident response guide, SP 800-61 Revision 3 (2025), says incidents are declared when adverse events meet defined incident criteria, and that escalation generally means increasing the resources or time frames given to an incident. NIST uses a separate word, elevation, for bringing in a higher level of management; many SOCs call both escalation, as this lesson does. A playbook line that starts "escalate if" is that criterion, written where the analyst will find it.

Small teams like Northstar's often don't have three tiers. The functions still exist; Jordan simply wears more than one hat, and Pat Walsh (`pwalsh`) reviews their closed alerts.

### Playbooks and service levels

A **playbook** is a documented, step-by-step procedure for handling a specific type of alert or situation: what to check, what evidence to collect, what actions are allowed, when to escalate and to whom. A playbook for "Office app started PowerShell" might say: check the parent process and command line in EDR, check the user's recent sign-ins, search for other hosts contacting the same address, and if two of three are suspicious, isolate the host and escalate to Tier 2. Playbooks make triage consistent across analysts and shifts, and they're the starting point for automation in *Automation and SOAR*.

Queues have time targets. A service level for a SOC queue typically sets how fast an alert of each priority must be acknowledged and resolved, for example P1 within 15 minutes, P2 within an hour, P3 within four hours. These are the SLO idea from [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4) applied to people. Many SOCs call them SLAs (service level agreements) even when they're internal targets; strictly, an agreement is a commitment to a customer, often in a contract. The next example's output uses the short label SLA for Northstar's targets. Measuring them shows where the process breaks, as the next example does.

Averaged over many alerts, time to acknowledge becomes mean time to acknowledge (MTTA). Teams also report mean time to detect (MTTD, from when the activity began to the first alert) and mean time to respond or resolve (MTTR; the R is used both ways, so check which one a report means). A single very slow alert pulls a mean up, and alerts nobody has acknowledged are left out of it entirely, so read these numbers with the queue beside them.

### Shift handoff

The most dangerous moment in a SOC is the end of a shift. A shift handoff is a handoff note, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6), with a specific job: every open alert or case is listed with its state, its owner and its next action, and nothing is left unowned. It's how Okta-style follow-up stops depending on someone remembering.

### Worked example: measuring the queue

Here is what happened to the seven alerts by the end of Jordan's night shift at 13:00 UTC, which is 06:00 in Phoenix, when the day shift takes over. The record is made up for this lesson. A `jq` command measures time to acknowledge against Northstar's service levels (P1 15 minutes, P2 60, P3 240) and flags breaches; for alerts nobody acknowledged, it measures how long they've been waiting at 13:00.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Write worked.jsonl: what happened to each alert during the shift, when it was acknowledged and closed (sample data)
cat > worked.jsonl <<'EOF'
{"id": "A-301", "priority": "P1", "created": "2026-11-05T09:15:03Z", "acked": "2026-11-05T09:19:40Z", "closed": null, "disposition": "escalated", "owner": "jlee"}
{"id": "A-306", "priority": "P1", "created": "2026-11-05T09:21:05Z", "acked": "2026-11-05T09:58:12Z", "closed": "2026-11-05T10:20:00Z", "disposition": "benign true positive", "owner": "jlee"}
{"id": "A-305", "priority": "P2", "created": "2026-11-05T09:20:41Z", "acked": "2026-11-05T09:31:02Z", "closed": null, "disposition": "escalated", "owner": "jlee"}
{"id": "A-303", "priority": "P2", "created": "2026-11-05T09:18:44Z", "acked": "2026-11-05T10:40:15Z", "closed": null, "disposition": null, "owner": "jlee"}
{"id": "A-304", "priority": "P3", "created": "2026-11-05T09:19:30Z", "acked": "2026-11-05T11:02:00Z", "closed": "2026-11-05T11:10:00Z", "disposition": "false positive", "owner": "jlee"}
{"id": "A-302", "priority": "P3", "created": "2026-11-05T09:16:10Z", "acked": null, "closed": null, "disposition": null, "owner": null}
{"id": "A-307", "priority": "P3", "created": "2026-11-05T09:22:00Z", "acked": "2026-11-05T09:40:00Z", "closed": "2026-11-05T09:41:00Z", "disposition": "benign true positive", "owner": "jlee"}
EOF
# For each alert, minutes until it was acknowledged (or still waiting at 13:00), against the SLA for its priority, marking BREACH
jq -r --argjson sla '{"P1": 15, "P2": 60, "P3": 240}' '
  def mins(a; b): ((b | fromdateiso8601) - (a | fromdateiso8601)) / 60 | floor;
  (if .acked then mins(.created; .acked) else mins(.created; "2026-11-05T13:00:00Z") end) as $m
  | "\(.id) \(.priority)  \(if .acked then "acknowledged after" else "still waiting after" end) \($m) min (SLA \($sla[.priority]))\(if $m > $sla[.priority] then "  BREACH" else "" end)"' worked.jsonl
```

```text
A-301 P1  acknowledged after 4 min (SLA 15)
A-306 P1  acknowledged after 37 min (SLA 15)  BREACH
A-305 P2  acknowledged after 10 min (SLA 60)
A-303 P2  acknowledged after 81 min (SLA 60)  BREACH
A-304 P3  acknowledged after 102 min (SLA 240)
A-302 P3  still waiting after 223 min (SLA 240)
A-307 P3  acknowledged after 18 min (SLA 240)
```

The real attack (A-301) was picked up in 4 minutes. But two alerts breached: the domain controller change (A-306) waited 37 minutes because Jordan was busy with A-301 and A-305, and the jump host's new scheduled task (A-303) waited 81 minutes. With one analyst and two P1s at once, a 15-minute target can't be met; that's a staffing or escalation-path finding, not a personal failing, and it's exactly the kind of evidence a SOC lead needs. A-302 hasn't breached yet, but its 240 minutes run out at 13:16, 16 minutes into the next shift, unless someone picks it up.

Here's how the filter works. `-r` prints plain text instead of JSON strings in quotes. `--argjson sla '{...}'` hands the filter a JSON object as the variable `$sla`, so `$sla[.priority]` looks up the target for this alert's priority (15 for P1). `def mins(a; b): ...;` defines a small helper function with two arguments. Inside it, `fromdateiso8601` turns a time written exactly like `2026-11-05T09:15:03Z` into a count of seconds since January 1, 1970 UTC, so subtracting two of them gives the seconds between. `/ 60` turns that into minutes and `floor` drops the fraction, so 4 minutes 37 seconds becomes 4. `if .acked then ... else ... end` uses the acknowledgment time if there is one (a null counts as false) or the fixed shift-end time 13:00 if there isn't. `... as $m` saves the result under the name `$m` for the rest of the filter. The output line is one string, and each `\(...)` inside it is replaced by the value of the expression in the parentheses: that's jq's string interpolation.

Two shortcuts are worth knowing. The shift-end time is typed into the filter instead of read from the clock, so every run gives the same answer. And dropping the seconds means an alert acknowledged after 15 minutes 59 seconds counts as 15, not a breach; a real case tool compares exact times.

### Worked example: drafting the handoff

This teaching tool drafts the handoff from the same record: open items first, with state and owner, then what was closed. One simplification first: in `worked.jsonl` the `disposition` field also holds `escalated`, so one field does two jobs, the alert's state and its outcome, and `handoff.py` prints it as the state. Escalated is a stage in the alert's life, not a conclusion. Real case tools keep a status (new, acknowledged, escalated, closed) separate from the disposition, which is set only when the case closes, by whoever closes it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Write handoff.py: drafts a shift handoff listing open items with their owner and the items closed this shift
cat > handoff.py <<'EOF'
#!/usr/bin/env python3
"""Draft a shift handoff from the worked queue (teaching tool). Usage: handoff.py worked.jsonl"""
import json, sys
items = [json.loads(l) for l in open(sys.argv[1])]
print('# Shift handoff, night shift to day shift, 2026-11-05 13:00 UTC (06:00 Phoenix)\n')
print('## Open, needs action')
for a in items:
    if a['closed'] is None:
        state = a['disposition'] or ('in triage' if a['acked'] else 'NOT STARTED')
        print('- %s (%s): %s, owner %s' % (a['id'], a['priority'], state, a['owner'] or 'NONE'))
print('\n## Closed this shift')
for a in items:
    if a['closed']:
        print('- %s (%s): %s' % (a['id'], a['priority'], a['disposition']))
EOF
# Draft the handoff
python3 handoff.py worked.jsonl
```

```text
# Shift handoff, night shift to day shift, 2026-11-05 13:00 UTC (06:00 Phoenix)

## Open, needs action
- A-301 (P1): escalated, owner jlee
- A-305 (P2): escalated, owner jlee
- A-303 (P2): in triage, owner jlee
- A-302 (P3): NOT STARTED, owner NONE

## Closed this shift
- A-306 (P1): benign true positive
- A-304 (P3): false positive
- A-307 (P3): benign true positive
```

The draft is a start, not the handoff. Jordan still has to do three things a script can't:

- **Reassign.** A-301 and A-305 are escalated but still list Jordan as owner; they're going home. Each needs a named owner on the next shift (or in Tier 2) who acknowledges it.
- **Add next actions.** "Escalated" says nothing about what's next. A good line reads: "A-301: ws07 isolated at 09:31; Tier 2 (`pwalsh`) scoping fs01 access; next check 14:00."
- **Fix the orphan.** A-302 has no owner at all and will breach at 13:16. The handoff must give it one.

And one closed item needs a follow-up: A-306's temporary admin rights end at 12:00. Did they? The handoff should say "checked at 12:05, removed" or carry it forward as open.

### Check your understanding

4. A new analyst thinks escalating an alert just means forwarding it to tier 2. Explain the difference.
5. Two P1 alerts arrive at once and there's one analyst. What should the playbook or process say, so the second doesn't simply breach?
6. Why is a handoff line like "A-301: escalated" not good enough, and what should it contain instead?

## Common mistakes

**Working the queue in arrival order.** The oldest alert isn't the most urgent. Rank by priority (severity, asset criticality and confidence) and work from the top.

**Calling expected activity a false positive.** If the rule detected exactly what it was written for, it's a benign true positive. Close it with the change or task reference; don't tune away a correct rule.

**Closing an escalated case because someone else has it.** A case with a vendor, another team or Tier 2 still needs an owner who checks on it by a set time. Okta's January alert was handled in minutes; the follow-up drifted for weeks.

**Letting playbooks live in people's heads.** Without written steps, two analysts handle the same alert two ways and a new analyst handles it neither way. Write playbooks for common alerts and update them after each incident.

**Ending a shift with unowned alerts.** Every open alert needs a named owner, a state and a next action in the handoff, or it will breach unseen overnight.

## Try it

This exercise takes about 125 minutes, in nine parts: 45 for Parts 1 to 7, 40 for Part 8 and 40 for Part 9 (optional), plus downloads and Security Onion's install. Part 8 works in a Security Onion VM and your browser instead, and needs none of the earlier files. Part 9 runs two query engines in Podman and needs only the worked examples' queue files. Each part says what it's for, what to do, what you should see and what to do if you see something else. Answers are under "Check your answers".

**Before you start.** Work in the lab folder and check that the worked-example files are there.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Check the five files from the worked examples are here
ls
```

You need `assets.json`, `queue.jsonl`, `triage.py`, `worked.jsonl` and `handoff.py`. If any is missing, or `cd` says there's no such directory, run the three worked-example blocks of this lesson again in order; each one rebuilds its files from scratch. Parts 1, 3 and 4 need `jq`. If you can't install it, read the commands, work the numbers by hand as the answers do, and compare with the captured outputs.

**Part 1: Re-rate the printer.**

Purpose: see that asset criticality alone can change an alert's priority.

Do: suppose the lab printer is the one in the room where research samples are labeled, and Northstar rates it critical. Make a copy of the asset list with that one value changed, then score the queue against it. In the filter, `.["lab-printer"] = 3` sets the key `lab-printer` to 3; the key needs the quoted form in brackets because it contains a hyphen. `grep A-304` keeps only that alert's line.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Copy the asset list with the printer rated 3 (critical)
jq '.["lab-printer"] = 3' assets.json > assets-v2.json
# Order the queue again and show only A-304
python3 triage.py assets-v2.json queue.jsonl | grep A-304
```

Expected: one line for A-304. Note its score and priority and compare them with the worked example, where it was P3 with 1.4.

If it differs: if nothing prints, run `cat assets-v2.json`; a jq error leaves the file empty, so check the quotes in the filter. If jq is missing, use the captured line in the answer.

**Part 2: Find the asset the model forgets.**

Purpose: see what the scorer does with a host that isn't in the asset list, and decide what to fix.

Do: a new domain controller, dc03, went live last week, but nobody added it to `assets.json`. An alert arrives for it. Copy the queue, append the new alert with a heredoc and rank the queue again. Then add dc03 to a copy of the asset list and rank once more. `cp` makes a fresh copy each time you run the block, and `>>` appends to the copy instead of overwriting it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Copy the queue
cp queue.jsonl queue-v3.jsonl
# Append a new alert on dc03, a host the asset list doesn't know (>> appends)
cat >> queue-v3.jsonl <<'EOF'
{"id": "A-308", "time": "2026-11-05T09:23:12Z", "rule": "Admin group membership changed", "severity": 3, "confidence": 0.9, "host": "dc03", "user": "svc-deploy"}
EOF
# Order the new queue
python3 triage.py assets.json queue-v3.jsonl
# Copy the asset list with dc03 rated 3
jq '.dc03 = 3' assets.json > assets-v3.json
# Order the queue again and show only A-308
python3 triage.py assets-v3.json queue-v3.jsonl | grep A-308
```

```text
P1  A-306  score  8.1  dc02        Admin group membership changed       jdoe
P1  A-301  score  5.4  ws07        Office app started PowerShell        jlee
P2  A-303  score  3.6  jump01      New scheduled task                   jdoe
P2  A-305  score  3.2  ws07        Regular connections to one address   -
P3  A-308  score  2.7  dc03        Admin group membership changed       svc-deploy
P3  A-307  score  2.0  ws12        Antivirus test file detected         pwalsh
P3  A-302  score  1.5  dc01        Failed sign-ins                      dana
P3  A-304  score  1.4  lab-printer Port scan from inside                -
P1  A-308  score  8.1  dc03        Admin group membership changed       svc-deploy
```

Expected: the first run lists eight alerts; find A-308 and note where it ranks. The last line shows A-308 again, scored with dc03 rated critical. Work out both scores by hand from the formula and check they match. Then decide: what should change so this can't happen silently next time?

If it differs: if A-308 is missing, the heredoc didn't finish: `EOF` must be alone on its line. If you see a `JSONDecodeError`, compare the alert line with the block above character by character.

**Part 3: Measure the queue at 13:30.**

Purpose: see an unowned alert breach, and learn to rerun a measurement for a different time without editing the filter by hand.

Do: save the worked example's filter in a file, with the shift-end time replaced by a variable `$now` that you pass in with `--arg` (which passes text, where `--argjson` passes JSON). `-f ack.jq` tells jq to read the filter from that file. Run it first for 13:00, which must reproduce the worked example, then for 13:30, as if nobody had picked up A-302 by then.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Write ack.jq: the SLA filter from the worked example, with the "now" time taken from $now
cat > ack.jq <<'EOF'
def mins(a; b): ((b | fromdateiso8601) - (a | fromdateiso8601)) / 60 | floor;
(if .acked then mins(.created; .acked) else mins(.created; $now) end) as $m
| "\(.id) \(.priority)  \(if .acked then "acknowledged after" else "still waiting after" end) \($m) min (SLA \($sla[.priority]))\(if $m > $sla[.priority] then "  BREACH" else "" end)"
EOF
# Check the SLAs as of 13:00 (--arg now passes the time, -f reads the filter file)
jq -r --argjson sla '{"P1": 15, "P2": 60, "P3": 240}' --arg now 2026-11-05T13:00:00Z -f ack.jq worked.jsonl
# Check them again as of 13:30
jq -r --argjson sla '{"P1": 15, "P2": 60, "P3": 240}' --arg now 2026-11-05T13:30:00Z -f ack.jq worked.jsonl
```

```text
A-301 P1  acknowledged after 4 min (SLA 15)
A-306 P1  acknowledged after 37 min (SLA 15)  BREACH
A-305 P2  acknowledged after 10 min (SLA 60)
A-303 P2  acknowledged after 81 min (SLA 60)  BREACH
A-304 P3  acknowledged after 102 min (SLA 240)
A-302 P3  still waiting after 223 min (SLA 240)
A-307 P3  acknowledged after 18 min (SLA 240)
A-301 P1  acknowledged after 4 min (SLA 15)
A-306 P1  acknowledged after 37 min (SLA 15)  BREACH
A-305 P2  acknowledged after 10 min (SLA 60)
A-303 P2  acknowledged after 81 min (SLA 60)  BREACH
A-304 P3  acknowledged after 102 min (SLA 240)
A-302 P3  still waiting after 253 min (SLA 240)  BREACH
A-307 P3  acknowledged after 18 min (SLA 240)
```

Expected: the first seven lines match the worked example's output exactly. In the second seven, one line changes. Which one is it, and why do the other six stay the same?

If it differs: if the first seven lines don't match the worked example, `worked.jsonl` or `ack.jq` has changed; rerun the worked example's block and this part's block. An error mentioning `$now` or `$sla` means one of the `--arg` or `--argjson` options is missing.

**Part 4: Compute MTTA and see what it hides.**

Purpose: compute a queue metric and judge what it leaves out.

Do: `-s` (slurp) reads every line of the file into one array, so the filter can work across all alerts at once. `.[]` takes the alerts one by one, `select(.acked)` keeps only those with an acknowledgment time, and the square brackets around the whole expression collect the results back into an array of minutes. `add` sums the array and `length` counts it. The second command lists the IDs of alerts nobody acknowledged.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Count the acknowledged alerts and their mean time to acknowledge in minutes (MTTA)
jq -s '[.[] | select(.acked) | ((.acked | fromdateiso8601) - (.created | fromdateiso8601)) / 60] | {acknowledged: length, mtta_min: (add / length | floor)}' worked.jsonl
# List the alerts nobody acknowledged
jq -s '[.[] | select(.acked == null) | .id]' worked.jsonl
```

```text
{
  "acknowledged": 6,
  "mtta_min": 42
}
[
  "A-302"
]
```

Expected: a small JSON object with the number of acknowledged alerts and their mean time to acknowledge in whole minutes, then a list of unacknowledged IDs. Decide: if you reported only the MTTA to the SOC lead, what would they not see?

If it differs: if `acknowledged` isn't 6, `worked.jsonl` has changed; rebuild it from the worked example. Without `-s`, jq runs the filter on each line separately and `add` fails.

**Part 5: Make the call.**

Purpose: practice the analyst's decision, not the script.

Do: three more alerts reach Jordan's queue. For each one, write down the disposition (or why it can't have one yet), whether you close or escalate and to whom, what evidence you'd collect next, and what, if anything, should be tuned.

| Alert | What triage found |
| --- | --- |
| A-309: "Failed sign-ins" on dc01 | 212 failed sign-ins in 4 minutes from 10.20.30.41, against 180 different accounts, one or two attempts each. The asset list doesn't name 10.20.30.41, and there's no change record or scheduled test. Two of the accounts signed in successfully from the same address a minute later. |
| A-310: "Regular connections to one address" on ws07 | Same host, rule, event time (09:20:41) and source event ID as A-305. It reached the SIEM at 11:05, after the log forwarder on ws07 reconnected. |
| A-311: "New scheduled task" on fs01, created by the backup service account | Change record CHG-0988 from last month installed the backup agent with a nightly task. This task runs C:\Users\Public\b.exe, not the agent's installed program, and was created at 10:52 UTC, outside any change window. |

Expected: three short written decisions, each naming the evidence it rests on.

If it differs: if you closed A-311 because a change record exists, reread "Before you close an alert as benign": a record only decides the case when its details match.

**Part 6: Finish the handoff.**

Purpose: turn the draft into a handoff that leaves nothing unowned.

Do: count the open items with no owner, then save the draft to a file and rewrite it in any text editor (for example `nano handoff-final.md`) as `jlee` should leave it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/alert-triage
# Count the handoff lines that have no owner (NONE)
python3 handoff.py worked.jsonl | grep -c NONE
# Save the draft handoff to handoff-final.md, to rewrite by hand
python3 handoff.py worked.jsonl > handoff-final.md
```

Expected: the first command prints a single number, the count of lines containing NONE. Your rewritten handoff gives every open item a named owner on the day shift, its state, what's been done with times, and a next action with a check time.

If it differs: if the count is 0, `worked.jsonl` was edited; rebuild it from the worked example. If your rewrite still says just "escalated" anywhere, add who has it and what happens next.

**Part 7: Write a playbook.**

Purpose: write down the steps so the next analyst handles A-303 the same way.

Do: write a five-step playbook for alert A-303 ("New scheduled task" on the jump host). Include what to check, which change records to look for, when to close as a benign true positive, and when to escalate.

Expected: five numbered steps, each one an action an analyst can do, with a clear close condition and a clear escalate condition.

If it differs: if a step says "investigate" without saying what to look at, replace it with the specific field, log or record to check.

**Part 8: Triage real IDS alerts in Security Onion.**

Purpose: triage alerts that a real IDS raised, using its alerts, its network logs and the packets themselves, and see that a rule's severity label isn't the verdict. Security Onion is a free platform for network security monitoring and log management from Security Onion Solutions. It runs Suricata, an IDS, and Zeek, which writes a log line for each connection, web request and DNS lookup it sees; it stores the results in Elasticsearch and shows them in its web console, SOC. Its Import install type does this for capture files you upload instead of live traffic.

Do: first install Security Onion in a VirtualBox VM as the PC & lab setup page "Security Onion" shows, choosing **IMPORT** in Setup. Its check ends with you signed in to SOC at `https://192.168.56.120` in Chrome or Edge on Windows, with **Grid** showing the node as OK. Part 8 needs none of the earlier files. Then:

1. In WSL2, build the capture. The script writes a small, made-up capture: three web requests to a diagnostics page on a lab web server, web03 (10.14.20.15), and one DNS lookup, on December 1, 2026 between 14:05 and 14:14 UTC. No real host is involved, and the script uses only Python's standard library. Change `<you>` to your Windows user name, the folder under `C:\Users`:

**Linux**

```bash
# Make a folder for Part 8 and move into it
mkdir -p ~/m14lab/alert-triage/so && cd ~/m14lab/alert-triage/so
# Write the capture builder
cat > makepcap.py <<'EOF'
# Build so-lab.pcap: a small, made-up capture for the Security Onion lab (no real hosts)
import struct, time, calendar

OUT = "so-lab.pcap"
T0 = calendar.timegm((2026, 12, 1, 14, 5, 0))   # 2026-12-01 14:05:00 UTC
MAC_A, MAC_B = bytes.fromhex("020000000a01"), bytes.fromhex("020000000b02")
pkts = []

def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def ip4(a):
    return bytes(int(x) for x in a.split("."))

def ip_packet(src, dst, proto, payload, ident):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload

def add(t, src, dst, proto, seg, ident):
    eth = MAC_B + MAC_A + b"\x08\x00"
    pkts.append((t, eth + ip_packet(src, dst, proto, seg, ident)))

def tcp(t, src, sport, dst, dport, seq, ack, flags, data=b"", ident=1):
    off = 5 << 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off, flags, 64240, 0, 0)
    pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(data))
    c = csum(pseudo + hdr + data)
    hdr = hdr[:16] + struct.pack("!H", c) + hdr[18:]
    add(t, src, dst, 6, hdr + data, ident)

def udp(t, src, sport, dst, dport, data, ident=1):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 17, len(hdr) + len(data))
    c = csum(pseudo + hdr + data) or 0xFFFF
    add(t, src, dst, 17, hdr[:6] + struct.pack("!H", c) + data, ident)

def http(t, cli, cport, srv, request, response):
    # Three-way handshake, request, response, close: one complete TCP session
    S, A, P, F = 0x02, 0x10, 0x08, 0x01
    c, s = 1000, 5000
    tcp(t, cli, cport, srv, 80, c, 0, S); tcp(t + 0.01, srv, 80, cli, cport, s, c + 1, S | A)
    tcp(t + 0.02, cli, cport, srv, 80, c + 1, s + 1, A)
    tcp(t + 0.03, cli, cport, srv, 80, c + 1, s + 1, P | A, request)
    tcp(t + 0.05, srv, 80, cli, cport, s + 1, c + 1 + len(request), P | A, response)
    tcp(t + 0.06, cli, cport, srv, 80, c + 1 + len(request), s + 1 + len(response), A)
    tcp(t + 0.07, srv, 80, cli, cport, s + 1 + len(response), c + 1 + len(request), F | A)
    tcp(t + 0.08, cli, cport, srv, 80, c + 1 + len(request), s + 2 + len(response), F | A)
    tcp(t + 0.09, srv, 80, cli, cport, s + 2 + len(response), c + 2 + len(request), A)

def resp(body, ctype="text/plain"):
    return (b"HTTP/1.1 200 OK\r\nServer: lab-diag/1.0\r\nContent-Type: " + ctype.encode()
            + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)

def req(path, host, agent):
    return ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, host, agent)).encode()

WEB, ADMIN, OUTSIDE = "10.14.20.15", "10.14.10.22", "203.0.113.66"
# 14:05:00 an admin checks the diagnostics page normally
http(T0, ADMIN, 51544, WEB, req("/diag.cgi?host=10.14.20.1", "web03.lab.test", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
     resp(b"PING 10.14.20.1: 3 packets transmitted, 3 received, 0% packet loss\n"))
# 14:12:30 an outside address probes the same page with a command after a semicolon
http(T0 + 450, OUTSIDE, 40112, WEB, req("/diag.cgi?host=127.0.0.1;id", "203.0.113.10", "curl/8.5.0"),
     resp(b"PING 127.0.0.1: 3 packets transmitted, 3 received, 0% packet loss\nuid=0(root) gid=0(root) groups=0(root)\n"))
# 14:12:41 it reads the password file the same way
http(T0 + 461, OUTSIDE, 40114, WEB, req("/diag.cgi?host=127.0.0.1;cat%20/etc/passwd", "203.0.113.10", "curl/8.5.0"),
     resp(b"PING 127.0.0.1: 3 packets transmitted, 3 received, 0% packet loss\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"))
# 14:13:05 the web server looks up a name: DNS query and answer
q = b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x06update\x08lab-test\x07example\x00" + b"\x00\x01\x00\x01"
a = b"\x13\x37\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04" + ip4("203.0.113.66")
udp(T0 + 485, WEB, 53001, "10.14.20.2", 53, q); udp(T0 + 485.01, "10.14.20.2", 53, WEB, 53001, a)

pkts.sort(key=lambda p: p[0])
with open(OUT, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for t, data in pkts:
        sec = int(t); usec = int(round((t - sec) * 1e6))
        f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)
print("wrote", OUT, len(pkts), "packets")
EOF
# Run it: it writes so-lab.pcap
python3 makepcap.py
# Print the capture's SHA-256 and MD5 to compare with the expected values
sha256sum so-lab.pcap && md5sum so-lab.pcap
# Copy it to your Windows Downloads folder, where the browser can pick it up (change <you>)
cp so-lab.pcap "/mnt/c/Users/<you>/Downloads/"
```

2. Upload it. In SOC, open **Grid** in the left menu, expand the `so-import` row and click the upload icon under the node's status (its tooltip is **Upload PCAP/EVTX**). In the form **Upload a PCAP or EVTX File**, pick `so-lab.pcap` from Downloads and click **UPLOAD**. Security Onion runs its `so-import-pcap` tool on the file: Suricata checks every packet against its rules and Zeek writes its logs, all with the capture's original times.

3. See the alerts. Wait a minute, then open **Alerts**. The capture's events keep their December 1, 2026 times, so the default range, the last 24 hours, shows nothing: change the time range above the results to the last 60 months. Alerts groups the alerts by rule name and module, with a count and a severity for each. Note which one is high.

4. Read two alerts closely. Click the rule name **GPL ATTACK_RESPONSE id check returned root** and choose **Drilldown**, then expand the event to see its fields. Read `source.ip` and `destination.ip`, the rule text in `rule.rule` (what it looks for) and `network.data.decoded` (the bytes that matched). Go back and do the same for the high one, **ET HUNTING Suspicious Fake Windows User-Agent in HTTP Header**: which host sent it, and what exactly does its rule look for?

5. Hunt Zeek's logs for the whole story. Open **Hunt**, set the same 60-month range, type each query into the search box and press Enter. The first lists every web request in the capture, the second every DNS lookup:

```text
event.dataset:zeek.http | groupby source.ip http.method http.uri http.useragent http.status_code
event.dataset:zeek.dns | groupby source.ip dns.query.name dns.answers.name
```

6. Pull the packets. Still in **Hunt**, search `event.dataset:suricata.alert`, click the rule name **ET ATTACK_RESPONSE Output of id command from HTTP server** in the events list, then choose **Actions** and **PCAP**. A job page opens with that session's packets; click **Expand All** to see each packet's bytes and read the request and the reply.

7. Decide. Write a disposition for the alerts with its evidence, as in Part 5: which are true positives, which benign true positives or false positives, and which can't be decided yet, at what priority, what to collect next, and whether to tune anything.

8. Shut the VM down as the setup page's Save and stop section shows.

Expected:

- Step 1 prints `wrote so-lab.pcap 29 packets`, the SHA-256 `da4717badb2a0c12913bf0c1614eca9e20363c3ec9105543af7b2e802bfae64e` and the MD5 `4c6c7e0d01d47a34d4d13378e90f6121`.
- In step 2 a status message appears, then a link to the import's logs.
- In step 3, Alerts shows 5 alerts in 5 groups, all from Suricata: **ET ATTACK_RESPONSE Output of id command from HTTP server**, **ET ATTACK_RESPONSE Possible /etc/passwd via HTTP (linux style)**, **ET HUNTING Suspicious Fake Windows User-Agent in HTTP Header** (the only high one), **ET WEB_SERVER /etc/passwd Detected in URI** and **GPL ATTACK_RESPONSE id check returned root**. SOC shows times in your browser's time zone: the course's run, at UTC-7, showed 07:05:00 for the first and 07:12:30 to 07:12:41 for the others, which is 14:05:00 and 14:12:30 to 14:12:41 UTC.
- In step 4 the GPL alert's decoded bytes end with `uid=0(root) gid=0(root) groups=0(root)`, and its fields include `event.imported` true and `import.id`, the capture's MD5.
- In step 5 the HTTP query gives three rows and the DNS query one.
- In step 6 the job page shows 9 packets between 203.0.113.66 and 10.14.20.15 port 80.

Write down who attacked, what they ran, what came back, what web03 did next, and why the high alert fired.

If it differs: if the SHA-256 differs, the script was pasted incompletely: delete `makepcap.py` and paste the whole block again. If `cp` says there's no such directory, `<you>` is wrong: `ls /mnt/c/Users` lists the names. If Alerts shows 0, wait another minute, then check the time range: the events are from December 2026, not today. If Grid shows a fault with "System appears to be restarting", the VM started only minutes ago: in the course's run the services took about 8 minutes after boot, so wait and reload. If the upload says the file was already imported, Security Onion knows it by its MD5 and its alerts are already there. If the browser says the connection isn't private, that's the certificate Setup made for itself: the setup page says what to check. Rule names, IDs and severities come from the rule sets in your version, so a newer one may show different names or counts: compare by what each rule matched.

**Part 9: Ask the queue the same questions in KQL and SPL.**

Purpose: ask three questions about this lesson's queue in the two query languages SIEMs use most, run each in a real engine, and check that the answers agree. Kusto Query Language (KQL) is the language of Microsoft Sentinel and Defender; Search Processing Language (SPL) is Splunk's. Both read the same way: a source, then a pipeline of steps joined by `|`. *Searching and correlating events*, [Event search, joins and time windows](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1), teaches both properly; here you meet them on a queue you already know, so you can judge every answer. The same question can still come back different, because each engine stores your data in its own way. Spotting that is the skill.

You need two free programs, both run in Podman in WSL2 (the PC & lab setup pages "Kusto emulator" and "Splunk Free" show how to get Podman and what each needs). Microsoft's Kusto emulator is the query engine of Azure Data Explorer in a Linux container; it's free under its own Microsoft license terms, needs no Azure account and works without the internet once downloaded. It needs an Intel or AMD processor with AVX2 (ARM isn't supported) and at least 2 GB of RAM. Splunk Free is Splunk Enterprise under its Free license: no card and no expiry, up to 500 MB of data a day, and no sign-in page, because the Free license has no users. Its official container image needs no account, only that you accept the Splunk General Terms. The two images take about 3.5 GB and 5.5 GB of disk; in the course's run the two containers used about 2 GB of RAM together, and the emulator's `-m 4g` caps it at 4 GB. Parts 1 to 8 aren't needed, only the worked examples' files `queue.jsonl` and `worked.jsonl`.

Do:

1. Start both engines. The first run downloads the images, which takes a while. `-p 127.0.0.1:...` publishes each port on this computer only, and `:ro` shares the data folder read-only.

**Linux**

```bash
# Make a folder the two query engines can read, and copy the queue files into it
mkdir -p ~/siemlab/data && cp ~/m14lab/alert-triage/queue.jsonl ~/m14lab/alert-triage/worked.jsonl ~/siemlab/data/
# Start Microsoft's Kusto emulator: ACCEPT_EULA=Y accepts its license terms, and the data folder is shared read-only
podman run -d --name kusto -e ACCEPT_EULA=Y -m 4g -p 127.0.0.1:8080:8080 -v ~/siemlab/data:/kustodata/lab:ro -t mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
# Start Splunk Enterprise under the Free license: the two flags accept the Splunk General Terms, and the random password is never needed
podman run -d --name splunk -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com -e SPLUNK_LICENSE_URI=Free -e SPLUNK_PASSWORD="$(openssl rand -base64 18)" -p 127.0.0.1:8000:8000 -v ~/siemlab/data:/lab:ro docker.io/splunk/splunk:10.6.2.5
```

2. Write two small helpers. The emulator answers over HTTP, so `kql.sh` sends a query to it with `curl` and prints the table from the JSON reply with `jq`. A query that starts with a dot is a management command, such as making a table; everything else is a query. `spl.sh` hands a search to Splunk's own command-line search inside its container, over all time. Both read the query from standard input, so you can paste a query of several lines between `<<'EOF'` and `EOF`. Modules 16 to 19 use them again.

**Linux**

```bash
# Write kql.sh: sends the KQL it reads to the emulator and prints the answer as a table
cat > ~/siemlab/kql.sh <<'EOF'
#!/usr/bin/env bash
# Usage: kql.sh DATABASE, with the query or command on standard input
set -o pipefail
q=$(cat)
# Commands start with a dot and go to the management endpoint; queries go to the query endpoint
case "$q" in .*) ep=mgmt ;; *) ep=query ;; esac
out=$(curl -s -X POST -H 'Content-Type: application/json' \
  --data "$(jq -n --arg db "$1" --arg csl "$q" '{db: $db, csl: $csl}')" \
  "http://127.0.0.1:8080/v1/rest/$ep")
# Print the first result table, or the error text as it came
echo "$out" | jq -r '.Tables[0] | (.Columns | map(.ColumnName)), (.Rows[] | map(. // "" | tostring)) | @tsv' 2>/dev/null | column -t -s $'\t' || echo "$out"
EOF
# Write spl.sh: runs the SPL it reads with Splunk's own command-line search, over all time
cat > ~/siemlab/spl.sh <<'EOF'
#!/usr/bin/env bash
# Usage: spl.sh, with the search on standard input
podman exec -u splunk splunk /opt/splunk/bin/splunk search "$(cat)" -earliest_time 0 2>&1 | grep -v '^WARNING: Server Certificate'
EOF
# Make both runnable
chmod +x ~/siemlab/kql.sh ~/siemlab/spl.sh
```

3. Load the data into the emulator. It starts empty: make a database, make two tables with a type for every column, then load each file. `volatile` keeps the database in memory, so it's gone when the container stops. `time` is a KQL keyword, so that column's name is written as `['time']`.

**Linux**

```bash
# Wait until the emulator answers (its first start takes about a minute)
until curl -s -o /dev/null http://127.0.0.1:8080/v1/rest/mgmt; do sleep 5; done
# Make an in-memory database called Lab
echo '.create database Lab volatile' | ~/siemlab/kql.sh NetDefaultDB
# Make both tables in one command; time is a KQL keyword, so that column's name goes in ['...']
echo ".create tables Queue (id: string, ['time']: datetime, rule: string, severity: int, confidence: real, host: string, user: string), Worked (id: string, priority: string, created: datetime, acked: datetime, closed: datetime, disposition: string, owner: string)" | ~/siemlab/kql.sh Lab
# Load queue.jsonl into its table (multijson reads one JSON object after another)
echo '.ingest into table Queue (@"/kustodata/lab/queue.jsonl") with (format="multijson")' | ~/siemlab/kql.sh Lab
# Load worked.jsonl the same way
echo '.ingest into table Worked (@"/kustodata/lab/worked.jsonl") with (format="multijson")' | ~/siemlab/kql.sh Lab
```

4. Load the same files into Splunk. Splunk needs no table first: it indexes each line as an event, and the `_json` source type tells it to read the JSON fields. It also takes each event's time from the first time it finds in the event, here `time` and `created`.

**Linux**

```bash
# Wait until the image's setup has finished (two or three minutes the first time); Splunk Web answers before the Free license is set
until podman logs splunk 2>&1 | grep -q 'Ansible playbook complete'; do sleep 10; done
# Index queue.jsonl once; the _json source type reads one JSON object per event
podman exec -u splunk splunk /opt/splunk/bin/splunk add oneshot /lab/queue.jsonl -index main -sourcetype _json
# Index worked.jsonl the same way
podman exec -u splunk splunk /opt/splunk/bin/splunk add oneshot /lab/worked.jsonl -index main -sourcetype _json
```

5. Question 1: how many alerts does each host have? In KQL, `summarize ... by host` groups the rows and counts each group; in SPL, `stats count BY host` does the same. Run both and compare.

**Linux**

```bash
# Question 1 in KQL: how many alerts each host has, most first
~/siemlab/kql.sh Lab <<'EOF'
Queue
| summarize alerts = count() by host
| sort by alerts desc, host asc
EOF
# Question 1 in SPL, first try
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/queue.jsonl"
| stats count AS alerts BY host
| sort -alerts, host
EOF
```

Every Splunk event already has a `host` field: the name of the machine that sent it to Splunk, here the container. When the JSON brings its own `host`, Splunk keeps its own and files the JSON's value as `extracted_host`. Ask again with that field:

**Linux**

```bash
# Question 1 in SPL again, counting the field Splunk filled from the JSON
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/queue.jsonl"
| stats count AS alerts BY extracted_host
| sort -alerts, extracted_host
EOF
```

6. Question 2: which alerts did nobody acknowledge? In the file, an alert nobody acknowledged has `"acked": null`. KQL's `isnull()` finds it; try the same in SPL, then the way Splunk actually stores it.

**Linux**

```bash
# Question 2 in KQL: which alerts nobody acknowledged
~/siemlab/kql.sh Lab <<'EOF'
Worked
| where isnull(acked)
| project id, priority, created, owner
EOF
# Question 2 in SPL, first try
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/worked.jsonl"
| where isnull(acked)
| table id, priority, created, owner
EOF
# Question 2 in SPL again: a JSON null arrives in Splunk as the text "null"
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/worked.jsonl" acked="null"
| table id, priority, created, owner
EOF
```

7. Question 3: what's the mean time to acknowledge for each priority? This is the per-priority report Part 4's answer recommends. In KQL, subtracting two `datetime` values gives a time span, and dividing by `1m` turns it into minutes. In SPL the times are text, so `strptime` turns each into seconds first.

**Linux**

```bash
# Question 3 in KQL: mean minutes to acknowledge for each priority, acknowledged alerts only
~/siemlab/kql.sh Lab <<'EOF'
Worked
| where isnotnull(acked)
| extend minutes = (acked - created) / 1m
| summarize acknowledged = count(), mtta_min = round(avg(minutes), 1) by priority
| sort by priority asc
EOF
# Question 3 in SPL: strptime turns each time text into seconds, so the difference / 60 is minutes
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/worked.jsonl" acked!="null"
| eval minutes = (strptime(acked, "%Y-%m-%dT%H:%M:%SZ") - strptime(created, "%Y-%m-%dT%H:%M:%SZ")) / 60
| stats count AS acknowledged, avg(minutes) AS mtta_min BY priority
| eval mtta_min = round(mtta_min, 1)
| sort priority
EOF
```

8. See the same search in Splunk Web. In Chrome or Edge on Windows, open `http://localhost:8000/en-US/app/search/search`. There's no sign-in. A first-visit window explains that Splunk shares product usage data (not the data you index) and how to turn that off in its Instrumentation settings; click **Got it!**. Paste Question 3's SPL into the search box, set the time range picker to **All time** and click the search button. Then try one change of your own in each language, for example counting by `rule` instead of `host`.

9. Stop both containers when you're done: `podman stop -t 30 kusto splunk`. `podman start kusto splunk` starts them again later; Splunk keeps what it indexed, the emulator's `volatile` database doesn't, so redo step 3 after a restart.

Expected: steps 1 and 4 print each container's ID and `Oneshot '/lab/queue.jsonl' added` (and the same for `worked.jsonl`). Step 3 prints one small table per command: the new database, the two tables, then one row per file loaded. In step 5, KQL lists six hosts, `ws07` with 2 alerts and the other five with 1. The first SPL try prints a single row: a 12-character name you've never seen, with 7. The second matches KQL. In step 6, KQL finds A-302, and so does the second SPL search; the first SPL search prints nothing. In step 7 both print the same three rows. Write down the numbers, then decide which of the three questions came back wrong on the first try, why, and what that means for a query copied from a KQL rule into a Splunk search.

If it differs:

- If `podman run` says `address already in use`, another lab still holds port 8080 or 8000: `podman ps` lists running containers; stop the one you don't need.
- If the emulator prints `General_BadRequest: Request is invalid and cannot be executed.`, the command or query has a typing error; this emulator doesn't say where, so compare it with the block character by character (a missing `['...']` around `time` is the usual one).
- `jq: command not found` means jq isn't installed: see this lesson's Before you start.
- If step 4 prints `Authentication needed, run "splunk login"`, it ran before the image's setup finished and switched Splunk to the Free license: wait a minute and run step 4 again.
- If `spl.sh` prints nothing for Question 1 or 3, the files weren't indexed: run step 4 again.
- If Splunk Web shows no results, the time range picker is still on the last 24 hours; these events are from November 2026.
- If the emulator stops by itself while loading, it ran out of memory: close other containers and VMs.

The container ID and the emulator's version will differ from the course's run; the numbers in the tables must not.

## Summary

- Triage is the quick first assessment of an alert: is it real, what does it affect, is it expected, and what happens next.
- Alert priority combines rule severity, asset criticality and confidence; queues are worked by priority, not arrival.
- Every alert closes with a disposition and its evidence; a benign true positive is correct detection of authorized activity, closed with a change reference, not by tuning the rule away.
- An alert moves from new to acknowledged, in triage, then closed or escalated; escalated cases still need an owner and a next check.
- SOC tiers divide triage, investigation and hunting; escalation transfers ownership with evidence; playbooks make handling consistent.
- Measuring time to acknowledge against service levels shows where the process breaks. The same question in KQL and SPL can come back different, because each engine stores the data its own way, so check a query's result on data whose answer you know.
- A shift handoff lists every open item with owner, state and next action, and leaves nothing unowned.
- In a real IDS console the same triage uses the alert, the network logs and the packets together; in Security Onion the only "high" alert came from an admin's workstation and wasn't part of the attack, and the four medium ones were the attack.

### Key terms

- **Triage:** The quick first assessment of an alert to decide whether it reflects real activity, what it affects, how urgent it is and what happens next.
- **Alert priority:** The urgency assigned to an alert for handling, combining rule severity with asset importance and confidence.
- **Alert disposition:** The recorded conclusion for an alert, such as true positive, false positive, benign true positive or duplicate, with its supporting evidence.
- **Benign true positive:** An alert that correctly detected the activity it was written for, where the activity was authorized or expected.
- **SOC tier:** A level of a SOC's escalation structure, defined by the work and expertise at that level.
- **Escalation:** Formally handing an alert or case to a higher tier, specialist or manager, with the evidence so far, so that ownership transfers.
- **Playbook:** A documented, step-by-step procedure for handling a specific type of alert or situation.

## Check your answers

1. **Because priority is decided before the facts are known, from the rule, the asset and the confidence.** A change to admin rights on a domain controller is the more dangerous *kind* of alert, so it's right to look first. It isn't a flaw: triage of A-306 took minutes (the change record answered it), and A-301 was still a P1 handled within its target. A model that ranked by hindsight would be impossible.
2. **Benign true positive:** the rule correctly detected mass file reads, and they were authorized. The long-term fix is a narrow, documented exception for the backup service account at its scheduled time, tied to the backup's change or system record, not disabling the rule.
3. **Strong:** acknowledgment and triage were fast (escalated within 28 minutes, the account suspended within about 70 minutes of the alert). **Weak:** follow-up after escalation. The case passed to the vendor without an Okta owner actively driving it to closure, so the full picture arrived two months later.
4. **Escalating transfers ownership, with evidence, to someone who acknowledges it;** forwarding just sends a message. After a forward, both people may assume the other is handling it.
5. It should define an **escalation path for overload**: page a second analyst or the on-call Tier 2 when two P1s are open at once, and say which kinds of P1 take precedence. Service levels are only realistic if the process says what to do when the queue exceeds one person.
6. **Because it doesn't say who has it now, what's been done, or what happens next.** A good line names the current owner, the actions taken with times, the open questions and the next check, for example: "A-301: ws07 isolated 09:31; Tier 2 (`pwalsh`) scoping fs01; next check 14:00."

**Try it answers.**

1. The real run printed `P2  A-304  score  4.2  lab-printer Port scan from inside                -`. With criticality 3, the same alert moves from P3 to P2: asset importance changes urgency even though the rule and evidence are identical.
2. With dc03 missing, the script uses criticality 1: 3 x 1 x 0.9 = 2.7, so A-308 is P3, below both P2 alerts and in the same band as the antivirus test file. With dc03 rated 3: 3 x 3 x 0.9 = 8.1, P1, the same score as A-306; the tie goes to the earlier time, so A-306 (09:21:05) stays first and A-308 (09:23:12) comes second. Add dc03 to the asset list now, but also fix the cause: change the script's default so a missing host is scored as critical and flagged for the inventory, and make "add it to the asset list" a step in building any new server. And triage A-308 itself: a service account changing admin group membership on a domain controller needs a matching change record.
3. 09:16:10 to 13:30:00 is 253 minutes 50 seconds, which the filter rounds down to 253, above 240, so A-302's line now ends in BREACH. The other six alerts were acknowledged, so their times come from `acked` and don't depend on `$now`.
4. Six alerts were acknowledged, after 277, 2,227, 621, 4,891, 6,150 and 1,080 seconds: 15,246 seconds in all, a mean of 2,541 seconds, about 42.35 minutes, shown as 42. The second command lists A-302. The mean hides two things: A-302, the one alert nobody picked up, isn't in it at all, and it mixes a 4-minute P1 with a 102-minute P3. Report MTTA per priority, next to the count of unacknowledged alerts and the breaches.
5. **A-309: true positive, escalate now.** Many accounts, one or two tries each, from one source is password spraying ([Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2)), and two successes mean two accounts are probably compromised. Escalate to Tier 2 at P1, whatever the rule's severity 1 said. Collect what the two accounts did after signing in, which device had 10.20.30.41 at the time (DHCP lease records, [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)) and which process sent the sign-ins (EDR). Tune nothing, but the severity of a "many accounts from one source" pattern deserves review, and the unknown address is an inventory gap. **A-310: duplicate** of A-305. Close it with a link to A-305; at-least-once delivery ([The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2)) means some events arrive twice. The fix is in the pipeline or SIEM, deduplicating on the source event ID, not in the rule. **A-311: no disposition yet, escalate.** The change record covers a different program, so it doesn't make this benign. Collect the task definition, the file's hash, where the backup account signed in from when it created the task, and whether other hosts have the same task. Tune nothing.
6. The real run printed `1` (A-302). A good rewritten handoff gives A-302 a day-shift owner with a note that it breaches at 13:16, reassigns A-301 and A-305 to named owners with their latest actions and next check times, keeps A-303 open with what's been checked so far, and records whether A-306's admin rights were removed at 12:00.
7. A good playbook: (1) identify the task's name, command, trigger and creating account in the event or EDR; (2) check for a change record or known automation by that account on the jump host; (3) check the creating account's sign-in (from a PAW, through the expected path, with MFA); (4) close as a benign true positive if an approved change matches all three, recording its ID; (5) otherwise escalate to Tier 2 at P1, because persistence on a management-zone host is high risk ([Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2)), and preserve the task definition.
8. The course's run (Security Onion 3.5.0 in VirtualBox, December 17, 2026) showed the five alerts listed under Expected; the rule IDs were 2019284, 2002034, 2063592 (the high one), 2049400 and 2100498.

    Zeek's web log tells the story the alerts hint at: 203.0.113.66, using `curl/8.5.0`, sent `GET /diag.cgi?host=127.0.0.1;id` at 14:12:30 UTC and `GET /diag.cgi?host=127.0.0.1;cat /etc/passwd` 11 seconds later, and both got status 200. The packets show the replies: `uid=0(root) gid=0(root) groups=0(root)`, then the start of the password file. That's command injection: the page hands `host` to a shell, the semicolon starts a second command, and it runs as root. At 14:13:05, Zeek's DNS log shows web03 itself looking up `update.lab-test.example` and getting 203.0.113.66, the attacker's address: a web server reaching back out to its attacker is the next step of an attack, such as fetching a tool.

    **The four medium alerts are one true positive: escalate it at P1** to Tier 2 or incident response with the times, the two requests and the DNS lookup. Collect web03's web server logs, the `diag.cgi` script, every connection web03 made after 14:12, and any other host that talked to 203.0.113.66. Tune nothing.

    **The only high alert isn't part of the attack.** Rule 2063592 looks for the exact user agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` with nothing after it, a fake browser string from an attack tool's profile (its reference is a Brute Ratel profile page). Here it matched the admin workstation, 10.14.10.22, making an ordinary diagnostics request at 14:05 with a tool that sends that short string. Its own rule text says `signature_severity Minor` and confidence Medium. The rule found exactly the string it looks for, so this isn't a false positive. Until you know which tool sent it, the disposition is undetermined: ask the admin. If the tool is approved, close the alert as a benign true positive with that evidence, and add a narrow exception for that host and that string; don't turn the rule off. If nobody knows the tool, escalate.

    Ranked by severity label alone, the queue would have put the harmless request first.
9. The course's run (December 18, 2026) printed these tables. Question 1 in KQL:

```text
host         alerts
ws07         2
dc01         1
dc02         1
jump01       1
lab-printer  1
ws12         1
```

The first SPL try printed one row, the container's ID with 7 (`43f48375b324      7` in that run): every event came from the same container, so Splunk's own `host` field has one value. With `extracted_host` the SPL table matched KQL row for row. Question 2: KQL printed `A-302  P3        2026-11-05T09:16:10Z` with an empty owner; the first SPL search printed nothing, because Splunk stored the JSON null as the four letters `null`, which `isnull()` doesn't match; the second printed A-302 with `null` as the owner. Question 3, in both languages:

```text
priority  acknowledged  mtta_min
P1        2             20.9
P2        2             45.9
P3        2             60.3
```

Check it by hand: P1 is A-301 (4 minutes 37 seconds, 4.6) and A-306 (37 minutes 7 seconds, 37.1), a mean of 20.9; P2 is 10.35 and 81.5, a mean of 45.9; P3 is 102.5 and 18, a mean of 60.3 (to one decimal place; Part 4 dropped the seconds). Questions 1 and 2 came back wrong on the first SPL try, and Question 3 would have too without `acked!="null"`: Splunk would have counted A-302 as a third acknowledged P3, `count` giving 3 while `avg` silently skipped it. A query translated from one SIEM's language to another's isn't checked until its result matches on data whose answer you know.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- Okta, [Okta's Investigation of the January 2022 Compromise](https://www.okta.com/blog/2022/03/oktas-investigation-of-the-january-2022-compromise/) (David Bradbury, March 2022, with updates; rechecked November 14, 2026): the five-day window, January 16 to 21, 2022, when the threat actor had access to the Sitel environment; the timeline (alert 23:18 UTC January 20, escalated 23:46, Service Desk added 00:18, sessions terminated and account suspended 00:28 January 21; summary report March 17; screenshots March 22) and "we should have moved more swiftly to understand its implications."
- Okta, [Frequently Asked Questions Regarding January 2022 Compromise](https://support.okta.com/help/s/article/Frequently-Asked-Questions-Regarding-January-2022-Compromise), as reported by CyberScoop, [Lack of speedy notification was 'a mistake,' Okta says](https://cyberscoop.com/lack-of-speedy-notification-was-a-mistake-okta-says/) (March 2022): "We should have more actively and forcefully compelled information from Sitel."
- Microsoft Learn, [Navigate, triage, and manage Microsoft Sentinel incidents in the Azure portal](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage) (updated July 2, 2026; fetched November 14, 2026): the closing classifications True Positive (suspicious activity), Benign Positive (suspicious but expected), False Positive (incorrect alert logic, or incorrect data) and Undetermined.
- NIST, [SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025; fetched November 14, 2026): DE.AE-08, "Incidents are declared when adverse events meet the defined incident criteria", with the recommendation to "consider known false positives"; RS.MA-04, "Escalation generally refers to increasing resources or time frames", while elevation means involving a higher level of management.
- CISA, [Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) (November 2021; fetched November 14, 2026): "Ensure there are procedures to deconflict potential incidents with authorized activity."
- Microsoft Learn, [Take response actions on a device](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts) (updated July 23, 2026; fetched November 14, 2026): isolation disconnects the device from the network but keeps its connection to the Defender for Endpoint service, which goes on monitoring it; the device can be released from isolation at any time.
- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (February 2002; fetched November 14, 2026): section 2.1, the order of volatility (memory before disk), and section 2.2, "Don't shutdown until you've completed evidence collection" and the warning that disconnecting a system from the network may trigger "deadman switches" that wipe evidence.
- Okta, [Okta Concludes its Investigation Into the January 2022 Compromise](https://www.okta.com/blog/company-and-culture/okta-concludes-its-investigation-into-the-january-2022-compromise/) (David Bradbury, April 2022): control of the Sitel workstation "for 25 consecutive minutes on January 21, 2022", and the threat actor "accessed two active customer tenants."
- Security Onion Solutions, [Security Onion documentation, version 3](https://docs.securityonion.net/en/3/main/) (source repository `Security-Onion-Solutions/docs`, branch 3/main, commit 3cbd599 of December 9, 2026, read December 13 to 17, 2026): Hardware Requirements (Import, the smallest type, at least 2 CPU cores, 4 GB of RAM, 100 GB of storage and 1 NIC, "the absolute bare minimum requirements"), so-import-pcap (Suricata alerts and Zeek metadata stored with the original timestamps, the capture kept where SOC can find it, uploads through Grid run it automatically, a folder under `/nsm/import/` named by the file's MD5, and the already-imported message), Grid (the upload form, status message and link), VirtualBox (Oracle Linux 9.x, Skip Unattended Installation), Airgap and License (the Elastic License 2.0 applies to Security Onion, accepted during installation; other third-party software in it is under open-source licenses); and Security Onion Solutions, [DOWNLOAD_AND_VERIFY_ISO.md](https://github.com/Security-Onion-Solutions/securityonion/blob/3.5.0-20261208/DOWNLOAD_AND_VERIFY_ISO.md) at tag 3.5.0-20261208 (the ISO's address, SHA-256 and signature). The ISO's SHA-256 and signature were checked, and Try it Part 8 ran on December 17, 2026 with Security Onion 3.5.0 (an Import node) in VirtualBox 7.2.10 on Windows 11, in Google Chrome; rule names, IDs, severities and rule texts are as that version's SOC showed them.
- Microsoft Learn, [Azure Data Explorer Kusto emulator](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-overview) (updated December 11, 2025) and [Install the Azure Data Explorer Kusto emulator](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-install) (updated July 23, 2026), both read December 18, 2026: a free offering under the Microsoft Software License Terms, accepted with `ACCEPT_EULA=Y`; a Linux container image, `mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest`, with a query endpoint over HTTP on port 8080; no internet connection or Azure account needed; at least 2 GB of RAM (4 GB or more recommended), SSE4.2/AVX2, no ARM; no authentication or HTTPS; ingestion with commands from local files, data kept only as long as the container. Microsoft, [Microsoft Software License Terms, Azure Data Explorer Emulator](https://aka.ms/adx.emulator.license), read December 18, 2026: installation for your internal purposes, no live operating environment, no commercial, non-profit or revenue-generating use, no redistribution.
- Splunk, [About Splunk Free](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free) (Splunk Enterprise 10.6 Admin Manual, last updated September 9, 2026; read December 18, 2026): the Free license does not expire, allows 500 MB of indexing a day, has no users or roles and no login, and has no alerting. Splunk, [docker-splunk README and EXAMPLES](https://github.com/splunk/docker-splunk) (branch develop, read December 18, 2026): `SPLUNK_START_ARGS=--accept-license` and, from 10.x images, `SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com` to accept the Splunk General Terms; `SPLUNK_LICENSE_URI=Free` for a Splunk Free standalone instance; the container's software is under the Splunk General Terms.
- Try it Part 9 ran on December 18, 2026 in rootless Podman 4.9.3 on Ubuntu 24.04.5 (the course's cloud test machine, as an ordinary user): the Kusto emulator image pulled that day (`.show version` printed build 1.0.9848.8634, product version 2026.12.18.0439) and `docker.io/splunk/splunk:10.6.2.5` (`splunk version` printed Splunk 10.6.2.5). Every output in answer 9 is from that run, including Splunk filing the JSON `host` as `extracted_host` and a JSON null as the text `null`; Splunk Web opened with no sign-in and showed the usage-data window. KQL syntax is as *Searching and correlating events*'s sources give it.

---

Previous: [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3)

[Module 14 overview](00_Module_overview.md)

Next: [Analyzing a phishing report](14-05_phishing-analysis.md) (Lesson 14.5)
