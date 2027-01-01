# Lesson 16.3: Containment decisions

Module 16: Incident response · about 130 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

Colonial Pipeline staff identified a ransomware attack at about 5 a.m. on May 7, 2021. The company activated its incident response process, and at 5:55 a.m. employees began shutting down the entire 5,500-mile fuel pipeline. By 6:10 it was stopped. The ransomware was in Colonial's business IT systems, not in the systems that run the pipeline itself, and the company didn't yet know whether it would spread there. Its CEO later told the U.S. Senate that if there was a one percent chance the operational systems were compromised, it was worth shutting the pipeline down. The pipeline stayed down from that Friday until the following Wednesday afternoon, and the East Coast had fuel shortages for days.

That's a containment decision made in an hour, with incomplete information, at enormous cost, and the CEO stood by it. Most containment decisions are smaller, but they share its shape. You have to act before you know everything. Every action has a cost to the business. Some actions warn the attacker. And acting on part of the problem can be worse than waiting an hour and acting on all of it. This lesson is about choosing well under those conditions.

## Before you start

This lesson builds on these:

- Colonial Pipeline's attack and its availability impact, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1).
- Persistence and scheduled tasks, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Session revocation, from [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3).
- EDR and remote isolation, from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3).
- Approval gates, from [Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6).
- The incident commander and authority for high-impact actions, from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1).
- Northstar's portal incident and its scope, from [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2).
- A terminal: WSL2 Ubuntu 24.04 (or the Ubuntu 24.04 lab guest from Module 1) as an ordinary user, with Python 3. Part 3 of Try it uses jq, and gives a Python alternative if you don't have jq or can't install it. Nothing else in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3 and jq 1.7.1 (that package's `jq --version` prints `jq-1.7`).

To check for jq, run `jq --version`. If it says `command not found` and you can use sudo, install it. This command changes the system: run it in WSL2 or the lab guest only.

**Linux**
```
# Install jq
sudo apt install jq
```

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3): After sign-in, the server remembers the visit as a session and gives the browser a token. Whoever holds that token is treated as that user, with no password asked. Revoking the session on the server makes the token worthless.

## What you'll be able to do

- List an attacker's footholds and match each to the containment action that removes it.
- Explain why piecemeal containment can tip off an attacker and leave them a new foothold.
- Weigh a containment action's speed, completeness and business cost, and say who should approve it.
- Recognize when to contain immediately instead of waiting to coordinate.
- Explain who decides whether to negotiate with or pay a ransomware operator, and the sanctions and reporting questions that decision raises.

## Containment tradeoffs

### The problem

It's 12:45 UTC on November 4. [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2) ended with three accounts used from the attacker's address: `mpatel` and `tgray`, both very likely phished, and `bcole`, who came late, at 12:31 today, and whose password was taken in a way nobody knows yet. There are two workstations (ws21 and ws09), an outside address (`203.0.113.77`) and two exported datasets. A fourth account, Dana's, is event E2 of [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1): the technical lead has already disabled it, ended its sessions and removed the attacker's phone. That was right, and it was visible, so the attacker may already know that someone is looking.

Since then the team has searched the endpoints and portal01, the portal's server. These made-up records are what it found, in UTC:

| Where | Record | What it shows, and how sure |
| --- | --- | --- |
| Endpoint log of ws21 | 12:34:10, 12:39:10 and 12:44:10 on November 4, the same process connects to `203.0.113.77:443` | A connection every five minutes is the check-in pattern of command and control (C2) from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6). High confidence that something on ws21 answers to that server |
| Security log of portal01 | 11:38:53 on November 3, event 4698: scheduled task `PortalSync` created | High: Windows wrote the record. No change ticket names the task |
| Process list of ws09 | No unknown process, no new task, no connection to `203.0.113.77` | Nothing found, which doesn't prove it's clean. ws09 stays in use for now, is watched, and gets reimaged after the incident |

Why didn't [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2) see ws21's connections? It searched the web proxy's log, and this process connects directly, past the proxy.

How the program got onto ws21 isn't known. The lookalike page is a tempting answer, and nothing supports it: ws09 opened the same page and shows no such process. One record points somewhere else. In event E6 of [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1), Office started encoded PowerShell on ws21, which suggests a document (an inference, medium confidence). So the team also searches the mail logs for attachments from the same sender, for every recipient.

The incident commander now has to decide what to do, and there's pressure to do something right now. Every minute the attacker has access is a minute they could take more data.

### What containment is

**Containment** means the actions that stop an incident from spreading or causing more harm, by limiting the attacker's access and ability to act, while the team prepares to remove the attacker completely. It isn't the cleanup. Removing malware, closing the hole they came in through and rebuilding systems are eradication and recovery, in [Eradication and recovery](16-05_eradication.md) (Lesson 16.5). Containment is about stopping the damage first.

The useful way to plan it is by **foothold**s: each separate way the attacker can still act in your environment. Northstar's are:

- Three passwords the attacker knows: Maya Patel's (`mpatel`), Theo Gray's (`tgray`) and the one for `bcole`.
- Three portal sessions the attacker holds, one for each of those accounts. [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3) showed that a session outlives a password change unless it's revoked. In a real identity provider, revocation isn't instant either. In Microsoft Entra ID, revoking a user's sessions stops new tokens being issued, but an access token already issued keeps working until it expires, by default after an hour, unless the application supports Continuous Access Evaluation, which lets it reject the token early.
- The implant on ws21: the attacker's malware, still running there.
- The scheduled task on portal01, which is persistence in the sense of [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).

That's eight footholds. An account doesn't drop off this list because it was found late, or because nobody knows how its password was taken.

Each foothold needs its own action. Resetting a password doesn't end a session. Revoking a session doesn't change a password. Blocking an IP address removes no foothold: the attacker still knows the passwords, holds the sessions and has the implant, and can come back from a new address in minutes. A block can still cut off traffic in progress to or from that one address, such as an export, or malware checking in with a server at that address, so it's often worth doing as a speed bump. It just isn't containment of any foothold.

### Host isolation

For a compromised machine, the standard first action is **host isolation**: cutting a device off from the network, except for the connection to the organization's security tools, so the attacker can no longer use it but responders can still investigate it. EDR tools ([SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3)) can usually do it with one click, and the device stays powered on. In Microsoft Defender for Endpoint, for example, an isolated device keeps its connection to the Defender service, which goes on monitoring it, and selective isolation can also leave Outlook and Teams working.

That last part matters. Pulling the network cable also isolates a machine. Powering it off is different: it destroys what's in its memory: running processes, network connections, sometimes the only copy of the malware. *Handling evidence you can defend* covers evidence handling properly, and *Acquiring disks and memory* covers capturing memory and other volatile evidence. For now, the rule is: isolate, don't power off, unless something is actively being destroyed and you have no other way to stop it.

Isolation has a cost. The user can't work, and if the machine is a server, everyone who depends on it can't either. Isolating a workstation is cheap. Isolating the portal is a business decision.

### Tipping off

Containment actions are visible. A user who's suddenly logged out, a machine that stops answering, a scheduled task that disappears: an attacker who's watching will notice. **Tipping off** means alerting an attacker, through a visible response action, that they've been detected, which can prompt them to change tactics before containment is complete. A tipped-off attacker may create new accounts or persistence the team doesn't know about, speed up data theft, or, in a ransomware case, start encrypting early.

So the order and timing of actions matter as much as the actions themselves. There are two broad approaches:

- **Piecemeal containment:** act on each foothold as soon as it's found. It feels responsive, and against an attacker who isn't watching, it works. Against one who is, each action warns them while they still hold other footholds they can use to dig in.
- **Coordinated containment:** finish scoping, plan every action, and carry them all out at an agreed time, as close to simultaneously as possible. The attacker loses everything at once and has no foothold left to respond with. The cost is time: the attacker keeps acting while you plan.

Neither is always right. That's the tradeoff.

### Worked example: piecemeal versus coordinated

The files below describe Northstar's situation for a teaching tool. `situation.json` lists the footholds and the actions, each with what it removes and a rough cost in person-hours of disruption (one person unable to work for one hour is one person-hour). The tool plays a plan against a simple attacker model. Each argument is one batch of actions done together: actions joined by commas, with no spaces, are one batch, and a space starts the next batch. After a batch, if the attacker still holds any foothold, they notice the response and use a remaining foothold to create a new one: a backup administrator account on the portal that isn't in anyone's list. In this model they do that once, and only while the portal can be reached: nobody can add an account to a portal that's cut off.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m16lab/containment && cd ~/m16lab/containment
# Write situation.json: the attacker's footholds and the containment actions, each with what it removes and its cost
cat > situation.json <<'EOF'
{"footholds": {
   "mpatel-password": "attacker knows mpatel's password",
   "mpatel-session": "attacker holds a valid portal session for mpatel",
   "tgray-password": "attacker knows tgray's password",
   "tgray-session": "attacker holds a valid portal session for tgray",
   "bcole-password": "attacker knows bcole's password",
   "bcole-session": "attacker holds a valid portal session for bcole",
   "ws21-implant": "malware on ws21 beaconing out",
   "portal01-task": "scheduled task on portal01 that reopens access"},
 "actions": {
   "block-ip": {"removes": [], "cost_hours": 0, "note": "blocks 203.0.113.77; the attacker can change address"},
   "suspend-exports": {"removes": [], "cost_hours": 3, "note": "a brake on data leaving through the portal, not containment"},
   "reset-mpatel": {"removes": ["mpatel-password"], "cost_hours": 0.5},
   "revoke-mpatel": {"removes": ["mpatel-session"], "cost_hours": 0.2},
   "reset-tgray": {"removes": ["tgray-password"], "cost_hours": 0.5},
   "revoke-tgray": {"removes": ["tgray-session"], "cost_hours": 0.2},
   "reset-bcole": {"removes": ["bcole-password"], "cost_hours": 0.5},
   "revoke-bcole": {"removes": ["bcole-session"], "cost_hours": 0.2},
   "isolate-ws21": {"removes": ["ws21-implant"], "cost_hours": 4},
   "remove-task": {"removes": ["portal01-task"], "cost_hours": 0.5},
   "portal-offline": {"removes": ["mpatel-session", "tgray-session", "bcole-session", "portal01-task", "backup-admin"], "cost_hours": 120}}}
EOF
# Write contain.py: plays your plan batch by batch; after each batch, any foothold the attacker still holds is used to make a new one
cat > contain.py <<'EOF'
#!/usr/bin/env python3
"""Play a containment plan against a simple attacker (teaching model).
Usage: contain.py situation.json "a1,a2" "a3" ...   Each argument is one batch of actions done at once.
Model: every action is visible to an attacker who is watching. After each batch, if the attacker
still holds any foothold, they use it to create a new one (a backup admin account on the portal),
unless the portal can't be reached any more. "contained" means the footholds listed in the file."""
import json, sys

s = json.load(open(sys.argv[1]))
held = set(s['footholds'])
cost, cut_off = 0, False
for n, batch in enumerate(sys.argv[2:], 1):
    actions = batch.split(',')
    for a in actions:
        held -= set(s['actions'][a]['removes'])
        cost += s['actions'][a]['cost_hours']
        cut_off = cut_off or a in ('portal-offline', 'isolate-portal01')
    print('batch %d: %-48s attacker keeps %d foothold(s)' % (n, ', '.join(actions), len(held)))
    if held and cut_off:
        print('         portal cut off: no new portal account possible')
    elif held and 'backup-admin' not in held:
        held.add('backup-admin')
        print('         attacker notices and uses %s to add a backup admin account' % sorted(held - {'backup-admin'})[0])
print('result: %s; disruption about %g person-hours' % (
    'contained (listed footholds only)' if not held else 'NOT contained, attacker keeps: ' + ', '.join(sorted(held)), cost))
EOF
# Print a heading for the first run
echo "== Piecemeal: one action at a time, as each problem is found"
# Piecemeal plan: each space-separated argument is its own batch, so the attacker sees each action alone
python3 contain.py situation.json reset-mpatel revoke-mpatel isolate-ws21 reset-tgray,revoke-tgray reset-bcole,revoke-bcole remove-task
# Print a heading for the second run
echo "== Coordinated: everything at once, at an agreed time"
# Coordinated plan: one argument, every action joined by commas, so all happen in one batch
python3 contain.py situation.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,remove-task
```

```text
== Piecemeal: one action at a time, as each problem is found
batch 1: reset-mpatel                                     attacker keeps 7 foothold(s)
         attacker notices and uses bcole-password to add a backup admin account
batch 2: revoke-mpatel                                    attacker keeps 7 foothold(s)
batch 3: isolate-ws21                                     attacker keeps 6 foothold(s)
batch 4: reset-tgray, revoke-tgray                        attacker keeps 4 foothold(s)
batch 5: reset-bcole, revoke-bcole                        attacker keeps 2 foothold(s)
batch 6: remove-task                                      attacker keeps 1 foothold(s)
result: NOT contained, attacker keeps: backup-admin; disruption about 6.6 person-hours
== Coordinated: everything at once, at an agreed time
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, remove-task attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 6.6 person-hours
```

The picture counts the footholds the attacker holds after each batch of the two runs.

![Footholds the attacker holds after each batch: piecemeal containment ends with one foothold left, the backup admin account it created after the first action, while coordinated containment ends with none](assets/16-03-footholds.svg)

Read the piecemeal run batch by batch. The first action, resetting Maya's password, is correct and necessary, and it's the one that loses the incident. The attacker sees it, still holds seven other footholds, and uses one of them to add a backup admin account. Every action after that is correct too, and at the end the team has removed every foothold it knew about and the attacker is still in. The team would probably report the incident as contained.

The coordinated run removes the same eight footholds with the same disruption, about 6.6 person-hours in this model, but in one batch. The attacker never has a moment between noticing and losing everything. Doing everything at once cost nothing extra here; what it cost was the time spent planning before acting, which the model doesn't show.

Read the last words of the result too: `listed footholds only`. The tool can't know about a foothold nobody wrote into the file, and neither can the team. "Contained" always means "contained as far as we know", which is why the watching described below is part of containment.

This is a model, not a prediction. Real attackers don't always watch, don't always react, and sometimes have more footholds than any model includes. What it does show reliably is the logic: any visible action taken while the attacker still holds another foothold gives them a chance to respond.

The model takes three shortcuts you should know about. First, the attacker reacts only once: after adding `backup-admin` they never add another, and no account action in `situation.json` removes it, so once it exists only cutting off the portal itself ends the attacker's use of it. Real attackers can react again and again, and real responders go looking for exactly this kind of account. Second, the foothold the attacker "uses" is just the first remaining name in alphabetical order, not the one a real attacker could actually use. That's why so many runs in this lesson name `bcole-password`: nothing in the model checks whether a password alone gets them in, though on this portal it does. Third, a batch counts as perfectly simultaneous. Real coordinated containment happens in a window of minutes, and some actions, like revoking sessions in a real identity provider, take time to take effect, so even a good plan leaves a short gap.

Here's how `contain.py` does its work. `json.load(open(sys.argv[1]))` reads the situation file into a dictionary, and `set(s['footholds'])` makes a set of the foothold names (a set built from a dictionary takes its keys). `enumerate(sys.argv[2:], 1)` walks through the remaining arguments, numbering the batches from 1. `batch.split(',')` cuts one argument at its commas into a list of action names. For each action, `held -= set(...)` takes that action's footholds out of the set (set difference: what's left of the set once those items are taken out), and `cost +=` adds its person-hours, so the total is the sum over every action in every batch. In the print lines, `%-48s` pads the action list to 48 characters, left-aligned, so the counts line up, and `%g` prints the total without trailing zeros, as 6.6 rather than 6.600000. `cut_off` turns true as soon as a batch takes the portal away, and stays true. `sorted(...)` puts the remaining footholds in alphabetical order, and `[0]` takes the first.

### Worked example: when coordination isn't enough, and the big switch

Coordinated containment only works on the footholds you know about. Suppose the scope had missed the scheduled task. Then consider the opposite approach: Colonial's, shutting the whole service down.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Print a heading
echo "== Coordinated, but the scheduled task was never found"
# One batch with everything except remove-task (the task was never found)
python3 contain.py situation.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21
# Print a heading
echo "== Take the portal offline instead"
# One action only: take the whole portal offline
python3 contain.py situation.json portal-offline
# Print a heading
echo "== Portal offline first, then every known action"
# Two batches: the big switch at once, then the whole coordinated plan
python3 contain.py situation.json portal-offline reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,remove-task
```

```text
== Coordinated, but the scheduled task was never found
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21 attacker keeps 1 foothold(s)
         attacker notices and uses portal01-task to add a backup admin account
result: NOT contained, attacker keeps: backup-admin, portal01-task; disruption about 6.1 person-hours
== Take the portal offline instead
batch 1: portal-offline                                   attacker keeps 4 foothold(s)
         portal cut off: no new portal account possible
result: NOT contained, attacker keeps: bcole-password, mpatel-password, tgray-password, ws21-implant; disruption about 120 person-hours
== Portal offline first, then every known action
batch 1: portal-offline                                   attacker keeps 4 foothold(s)
         portal cut off: no new portal account possible
batch 2: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, remove-task attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 126.6 person-hours
```

The first run is the coordinated plan with one foothold missing. The attacker loses seven footholds at once, uses the eighth to create another, and keeps both. That's why scoping comes before containment, and why the team should look for persistence specifically ([Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4)'s list of persistence points is a starting checklist) before it acts.

The second run takes the portal offline. It ends all three portal sessions and the scheduled task in one move and costs about 120 person-hours: everyone who uses the portal, for days. The attacker can't add an account to a portal that isn't there. And it still doesn't contain the incident, because they know three passwords and have malware on ws21. When the portal comes back, so do they. A big switch is fast and covers what you don't know about the systems it shuts down, but it isn't a substitute for dealing with each foothold.

The third run does both, in that order, and ends contained. It costs 126.6 person-hours against 6.6 for the coordinated plan. What the extra 120 buys is time: the attacker has no moment in which to react on the portal, however long the rest of the plan takes. It's a sound plan when you suspect more on the server than you've found.

That doesn't make Colonial's decision wrong. Colonial wasn't trying to remove the attacker by shutting the pipeline down. It was stopping the worst possible harm, ransomware reaching the systems that control physical equipment, while it found out more. When the potential harm is that severe and you can't rule it out, a big switch buys time at a known cost. That's a legitimate containment choice, and it's the kind of high-impact action that [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) said should have its authority defined in the plan before the incident.

### Choosing

When deciding how to contain, the incident commander weighs these questions:

- **Is serious harm happening right now?** Data actively leaving, encryption spreading, or physical safety at risk all mean contain immediately, even piecemeal, even at high cost. Tipping off an attacker matters less than stopping ransomware from reaching the next hundred machines.
- **Do we know the footholds?** If scoping isn't finished, especially if nobody has looked for persistence, a coordinated plan may still leave something behind. Finishing the scope may be worth an hour.
- **Is the attacker watching?** Interactive activity, like Northstar's sign-ins and exports, suggests yes. A machine that only beacons on a schedule may not have a person behind it right now.
- **What does each action cost, and who approves it?** Isolating a workstation is the technical lead's call, as in [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1)'s roster. Taking a business service offline is leadership's. The plan from [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1) says which, and a SOAR playbook's approval gate ([Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6)) is where that rule gets enforced.
- **What evidence do we keep?** Copy what an action would destroy before it runs. Isolate rather than power off, and record every action with its time, so it can be separated from the attacker's activity in the timeline.

For Northstar, the two known exports are a day old, but the sign-in as `bcole` at 12:31, after the alert, says the attacker is active now. Twice before, a sign-in from that address led to an export within minutes. So the team may take time to coordinate only if the wait is short and protected:

1. **Suspend portal exports at once.** Joe, who owns the portal as a system, approves it, and Dana, who owns the data, is told by phone. The price: researchers can't export until it's lifted, and the attacker may notice. The limit: it's a brake, not containment. Someone who can run commands on portal01 can copy data without the export function.
2. **Contain everything together within the hour or so it takes to prepare:** agreed time 14:00.
3. **Don't wait for 14:00 if a warning sign appears.** Each sign has to come before data leaves, because a new line in the export log comes too late: any attempted export, any sign-in from `203.0.113.77`, or any sign-in to one of the three accounts from an outside address. Then reset all three passwords and revoke all three sessions immediately, accept the tip-off and finish the plan as fast as the teams can. Revoking the sessions alone isn't enough: the attacker knows the passwords and could sign straight back in.

Under the roster of [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1), the technical lead may disable an account and isolate a workstation without asking. Once the incident commander has agreed a joint plan, the technical lead holds those steps back for the agreed time, and still doesn't need permission when a warning sign appears.

### Account actions: order, evidence and watching afterward

For a compromised account there are three separate actions, and each removes something different:

- **Disabling the account** blocks every new sign-in through that directory, whatever password is used. It also stops the real user working.
- **Resetting the password** makes the stolen password useless for new sign-ins. Don't count on it to end sessions already open: some products end some of them on a reset, but in Microsoft Entra ID even an administrator's reset leaves some kinds of session alive.
- **Revoking sessions** tells the identity provider to stop honoring the sessions it issued, so they have to sign in again. It doesn't change the password, and it doesn't reach every kind of access, as the next paragraph shows.

Order matters.

Microsoft's emergency procedure is one documented example. For an account that exists only in Entra ID, it disables the account first, then revokes its sessions, then disables the user's registered devices. Where on-premises Active Directory is synchronized with Entra ID (the hybrid setup of [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6)), it starts on-premises: disable the account in Active Directory and reset its password twice, then carry out the Entra ID steps as well. Microsoft gives the reason for the second reset as the risk of pass-the-hash ([Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)), especially when password changes are slow to replicate on-premises.

In a hybrid setup, acting on one side only leaves sign-ins or sessions alive on the other. Other identity providers have their own procedures and limits, so follow the documented one for yours. The logic carries over: if you revoke sessions while the attacker still knows a working password, they sign straight back in and get new sessions. Stop new sign-ins first (disable, or reset), then revoke what was already issued.

Even then, some access outlives the revocation. In Entra ID, an access token already issued works until it expires, an hour by default, unless the application supports Continuous Access Evaluation, and an application that issues its own session tokens has to end those sessions itself; Entra ID can't revoke them.

So the plan names every application the account can reach and who ends its sessions. In `contain.py` a batch is instant; in a real batch the identity team still works in this order.

Before you act, save what the action will change. An account's current sessions, registered devices and sign-in factors, and its recent sign-ins are evidence, and the session and device lists change the moment you revoke or disable. CISA's federal incident response playbook lists evidence preservation among the things a containment strategy must weigh, next to service availability, resources and duration. NIST SP 800-61 Rev. 3 asks that responders' actions be recorded with their integrity preserved (RS.AN-06). Write down each action, who did it and when, in UTC, so it can be told apart from the attacker's activity in the timeline.

The same order works for an account, a key or a whole server, so learn it once:

1. **Save** the evidence that the next step would destroy.
2. **Disable or reset**, so nothing new can be opened with the stolen secret.
3. **End** the sessions and tokens that are already open.
4. **Close the other ways in:** added sign-in factors, app consents, tasks, services, accounts, web shells.
5. **Search for past use:** what was the secret used for between the theft and step 2, and which log shows it?

Then watch. Containment isn't finished when the last action runs. The CISA playbook tells responders to "monitor for signs of threat actor response to containment activities", and if new signs of compromise appear, to go back to analysis and rescope. Containment has worked only when no new signs appear. The playbook calls these first moves short-term mitigations: they hold the line while eradication (*Eradication and recovery*) removes the attacker for good.

### A server the attacker controlled

A user account has a short list of things to undo. A server on which the attacker had administrator rights doesn't, because an administrator can change anything on it, including the tools you'd use to look. Removing the items you found leaves the ones you didn't. So the containment action for such a server is host isolation, as for a workstation: network cut, power on, the connection to the security tools kept. That stops everything on it from reaching out, known or not, and nothing on it is lost as evidence.

Three rules go with it:

- **Copy before you remove.** Memory, the task's file, the web shell, the details of the added account: once removed, they're gone. *Handling evidence you can defend* covers how to copy them. Copying mustn't delay the isolation, because an isolated server that stays on can still be copied.
- **Every secret stored on it counts as stolen.** Block each one where it's used, such as the database account on the database server. Put new ones only on the clean server: a new secret on the old server would be exposed again. Think past passwords: the private key of the portal's TLS certificate, the keys the web application uses to sign its session cookies (`machineKey` in an ASP.NET application; whoever has it can forge a sign-in), and the server's own computer account.
- **If leadership keeps the server running, say what that means:** "known items removed, server not trusted", what its secrets can still reach, and the time by which it's replaced. Don't call it contained.

The price is real. The portal is unavailable until a clean server is ready, so this is leadership's decision, asked for with a cost and a time.

### Every account, key and address, with a check

An action isn't done when someone has clicked it. It's done when someone has checked it, from the attacker's side. This is Northstar's list for 14:00, including what Try it Part 3 finds on portal01:

| Item | Action | Check that it worked |
| --- | --- | --- |
| Accounts `mpatel`, `tgray`, `bcole` | Save sessions, devices, factors and sign-ins; reset; revoke; remove unknown factors | The old password is refused, an old session is refused, and the factor list was read to its user by phone |
| Account `dana` | Already disabled, sessions ended, phone removed | Still disabled at 14:00, and no sign-in since |
| Account the attacker made on portal01 | Copy its details; portal01 isolated, so it reaches nothing | No sign-in with that name on any other system |
| Secrets on portal01: the database account, the portal's API key, the certificate's private key, the application's signing keys, the server's computer account, and the passwords of the administrators who signed in there (`Administrator`, `jdoe`) | Blocked where they're used, or reset from a clean machine; new ones only on the clean server | An attempt with the old secret is refused and shows up in the log |
| Server portal01 | Copy memory, disk, task and web shell; isolate | Nothing answers from outside; the security tool still sees it |
| Workstation ws21 | Copy memory; isolate through EDR; copy the disk before it's reimaged | The five-minute connections stop, and stay stopped |
| Workstation ws09 | Searched, nothing found; watched; reimaged after the incident | No connection to the address; reimaging has a ticket and an owner |
| Address `203.0.113.77` | Block in and out at the firewall, and at the identity provider | Search every log for it, both before and after the block |
| Domain `account-verify.example` | Block at the proxy, the mail gateway and in DNS | A test request is refused; every recipient of the mail is known |

The last two rows remove no foothold, and they still belong on the list: they give the checks something to catch.

### Negotiation: when the attacker names a price

In a ransomware case, containment runs alongside a question no technical lead answers: whether to talk to the attacker, and whether to pay. **Ransom negotiation** is contact with an extortionist, directly or through hired specialists, about what they demand and what they promise in return. Colonial Pipeline left a public record of that decision, because its CEO, Joseph Blount, described it to the U.S. Senate on June 8, 2021.

- **Who decided.** Blount told the committee "I made the decision to pay", and said the company understood the decision to be solely its own, as a private company.
- **When and how.** The company decided on the evening of May 7 to negotiate with DarkSide, the group behind the attack, and paid the next day. It hired experts on the legal side and on the negotiation side, had no direct contact with DarkSide itself, and, Blount said, checked repeatedly that DarkSide was not on the U.S. sanctions list.
- **What it bought.** The committee's chairman put the payment at 75 bitcoins, about $4.4 million, and noted that the Department of Justice had just announced the recovery of 63.7 of them. The payment bought a decryption tool. Blount said it worked to some degree but was not perfect, and that a month after the attack the company was still bringing back seven finance systems.

The U.S. government's agencies advise against paying, and say why. The FBI's ransomware page says it does not support paying a ransom: payment doesn't guarantee any data back, and it encourages attackers to target more victims. The #StopRansomware Guide (CISA, the FBI, NSA and MS-ISAC, May 2023) adds that paying doesn't ensure the data is decrypted, that the systems are no longer compromised, or that the data won't be leaked.

The legal risk comes from sanctions. The Treasury's Office of Foreign Assets Control (OFAC) set out its position in an advisory of September 21, 2021. U.S. persons are generally prohibited from dealing with anyone on OFAC's sanctions list or in a comprehensively embargoed country, and OFAC can impose civil penalties on a **strict liability** basis: a company can be held liable even if it didn't know, and had no reason to know, that the recipient was sanctioned.

The risk reaches those who pay on a victim's behalf too, and the advisory names financial institutions, cyber insurers and incident response firms. OFAC reviews license applications for ransom payments case by case, with a presumption of denial.

What it counts in a company's favor: security measures taken before the attack, such as offline backups and an incident response plan; a complete report to law enforcement or CISA as soon as possible after discovery; and full, ongoing cooperation. The advisory says itself that it is explanatory only and does not have the force of law, and points to the legally binding provisions it cites. Sanctions lists and reporting rules change, so these are questions for the organization's legal counsel at the time, not for the responder.

What that means for the incident team:

- The decision to negotiate or pay belongs to leadership, with legal counsel, and [Preparing for incidents](16-01_ir-preparation.md) (Lesson 16.1)'s plan should say who holds it before an incident starts. Contact with the attacker is part of that decision, so nobody opens it on their own initiative.
- Containment and recovery go on either way. A payment removes no foothold, and the Guide warns that the systems may still be compromised. Restoring from backups (*Eradication and recovery*) runs in parallel, not after a decision about paying.
- Keep the evidence. The #StopRansomware Guide lists a copy of the ransom note among the information to share with CISA and law enforcement, and warns not to remove the ransomware's readme file, or decryption may not be possible. OFAC asks for the ransom demand and the payment instructions to be passed to law enforcement as soon as possible.

### Check your understanding

1. A colleague is puzzled that the first action in the piecemeal run was right and the attacker still kept access. Explain why, using the idea of a foothold.
2. Block the attacker's IP address and reset all three passwords: why is this not enough to contain Northstar's incident, even if done at once?
3. Give one situation where you'd contain immediately, piecemeal, accepting the tip-off, and say why.

## Common mistakes

**Resetting a password or blocking an IP and calling it done.** A password reset doesn't end existing sessions, and doesn't touch malware or persistence. An IP block removes no foothold, because the attacker can come back from another address in minutes. List every foothold and the action that removes each.

**Acting on the first finding, or waiting while harm is happening.** Each visible action can tip off the attacker, so normally you finish scoping, including a deliberate search for persistence, and contain everything at once. But if data is leaving or encryption is spreading, stop it first and accept the tip-off. And don't wait for a sign that has already come: check each trigger in your plan against the timeline.

**Cleaning a server and calling it contained.** Where the attacker was administrator, the list of what you found isn't the list of what's there. Isolate the server, copy it, and replace it.

**Powering off a compromised machine.** It destroys memory evidence. Isolate it instead, unless powering off is the only way to stop active damage.

**Making a business decision at analyst level.** Taking a service offline is leadership's call. Know from the plan who can approve which actions, before you need to.

## Try it

This exercise takes about 75 minutes. Every part works in `~/m16lab/containment`. Parts 1 to 5 need `situation.json` and `contain.py` from the first worked example. If the folder or either file is missing, or you've changed them, rerun the first worked example's **Linux** block: it recreates both with `cat >`, so it's safe to run again. Parts 3 and 4 also use `situation-v2.json`, which part 3 makes. Part 6 makes its own two files and needs nothing from the other parts.

Two mistakes give the same kind of error in every part. A `KeyError` naming an action means you mistyped an action name: the tool only knows the names under "actions" in the situation file, so copy the command again. More `batch` lines than you expected means a space crept in after a comma: a space starts a new batch.

**Part 1: Block the address and nothing else**

Purpose: see what the most tempting action actually removes.

Do: play a plan whose only action is the IP block.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Try blocking the attacker's IP address as the only action
python3 contain.py situation.json block-ip
```

```text
batch 1: block-ip                                         attacker keeps 8 foothold(s)
         attacker notices and uses bcole-password to add a backup admin account
result: NOT contained, attacker keeps: backup-admin, bcole-password, bcole-session, mpatel-password, mpatel-session, portal01-task, tgray-password, tgray-session, ws21-implant; disruption about 0 person-hours
```

Expected: one batch line, a line saying the attacker uses one of their footholds to add a backup admin account, and a `NOT contained` result with a disruption of 0 person-hours. Count the names on the result line. How many footholds does the attacker end with, and what does the zero cost tell you about why this action is tempting?

If it differs: `No such file or directory` means you aren't in `~/m16lab/containment` or the files are missing. Rerun the first worked example's block and try again.

**Part 2: The forgotten foothold**

Purpose: practice matching every foothold to the action that removes it.

Do: play two plans. In the first, a responder resets all three passwords, isolates ws21 and removes the task, all at once, but forgets something. The second was written this morning, before the late sign-in arrived.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Print a heading
echo "== Plan 1"
# One batch that resets the passwords but does not revoke the sessions
python3 contain.py situation.json reset-mpatel,reset-tgray,reset-bcole,isolate-ws21,remove-task
# Print a heading
echo "== Plan 2, written before the late sign-in"
# One batch from the earlier scope of two accounts
python3 contain.py situation.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,isolate-ws21,remove-task
```

```text
== Plan 1
batch 1: reset-mpatel, reset-tgray, reset-bcole, isolate-ws21, remove-task attacker keeps 3 foothold(s)
         attacker notices and uses bcole-session to add a backup admin account
result: NOT contained, attacker keeps: backup-admin, bcole-session, mpatel-session, tgray-session; disruption about 6 person-hours
== Plan 2, written before the late sign-in
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, isolate-ws21, remove-task attacker keeps 2 foothold(s)
         attacker notices and uses bcole-password to add a backup admin account
result: NOT contained, attacker keeps: backup-admin, bcole-password, bcole-session; disruption about 5.9 person-hours
```

Expected: for each plan one batch line, then the backup admin line, then a result line naming the footholds the plan never touched. What did each plan miss, which actions in `situation.json` remove it, and which earlier lesson covers why a password reset doesn't end a session?

If it differs: if you see more than one `batch` line for a plan, you typed a space after a comma. Remove the spaces and run it again.

**Part 3: The scope grows**

Purpose: see that a plan written for the old scope fails against the new one, and fix it.

At 13:05 a closer check of portal01 finds two more footholds: an administrator account the attacker created, and a web shell (a small script the attacker left on the web server so they can run commands on it through ordinary web requests). Responders find and remove web shells; they don't write them. The made-up records:

```text
Security log   2026-11-03T11:36:20Z  4720  user account created: svc-backup2    by PORTAL01$
Security log   2026-11-03T11:36:21Z  4732  svc-backup2 added to Administrators  by PORTAL01$
File list      /portal/img/thumb.aspx, not in the release's file list; its file date says 2024-06-11
```

Events 4720 and 4732 are from [Windows event logs](../07_Windows/07-05_windows-logging.md) (Lesson 7.5). `PORTAL01$` is the computer's own account, so whoever made `svc-backup2` was already running as the system: how they got that far isn't known. The web shell's date is no evidence of when it arrived, because a file's date can be set to anything. Its content is worth a detection rule later: a web server process that starts a command shell ([From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6) names that signal).

Do: make a copy of the situation file with both new footholds, an action that removes each, and a third action, `isolate-portal01`, that cuts the whole server off. Its cost, 40 person-hours, stands for the portal being unavailable until a clean server is ready the next morning. Then play three plans against the copy: the old one, the old one plus the two removals, and one that isolates the server instead of cleaning it. Before you run the block, write down which of the three you'd put in front of the incident commander.

The jq filter makes five changes, joined by `|`, which passes the result of one change on to the next. `.footholds["portal01-admin"] = "..."` sets the key `portal01-admin` inside the `footholds` object to that text; the key doesn't exist yet, so jq adds it. `.actions["disable-admin"] = {...}` adds a new action the same way, with the JSON object after `=` as its value. jq prints the changed JSON and `>` writes it to a new file, so `situation.json` stays as it was. Running the block again simply overwrites `situation-v2.json`, so it's safe to repeat.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Add the two new footholds (admin account, web shell), the two actions that remove them, and isolate-portal01; save as situation-v2.json
jq '.footholds["portal01-admin"] = "administrator account the attacker created on portal01" | .footholds["portal01-webshell"] = "web shell on portal01" | .actions["disable-admin"] = {"removes": ["portal01-admin"], "cost_hours": 0.2} | .actions["remove-webshell"] = {"removes": ["portal01-webshell"], "cost_hours": 0.5} | .actions["isolate-portal01"] = {"removes": ["portal01-task", "portal01-admin", "portal01-webshell", "backup-admin"], "cost_hours": 40}' situation.json > situation-v2.json
# Print a heading
echo "== Old plan against the new scope"
# The old one-batch plan against the wider scope
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,remove-task
# Print a heading
echo "== Old plan plus the two new actions"
# The old plan plus disable-admin and remove-webshell, still one batch
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,remove-task,disable-admin,remove-webshell
# Print a heading
echo "== Isolate the server instead of cleaning it"
# The account actions and ws21 as before, with portal01 cut off as a whole
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,isolate-portal01
```

```text
== Old plan against the new scope
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, remove-task attacker keeps 2 foothold(s)
         attacker notices and uses portal01-admin to add a backup admin account
result: NOT contained, attacker keeps: backup-admin, portal01-admin, portal01-webshell; disruption about 6.6 person-hours
== Old plan plus the two new actions
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, remove-task, disable-admin, remove-webshell attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 7.3 person-hours
== Isolate the server instead of cleaning it
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, isolate-portal01 attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 46.1 person-hours
```

If you don't have jq and can't install it, this block makes the same file with Python instead and then plays the same three plans. `python3 -` runs the Python program that the heredoc feeds it. It loads `situation.json` into a dictionary, adds the two footholds and three actions as new keys, and writes the result with `json.dump(..., indent=2)`, which lays the file out the way jq does: in the real run the two files were byte for byte the same. Running it rewrites `situation-v2.json`, so it's also safe to repeat.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Same change without jq: the Python below adds the two footholds and three actions and writes situation-v2.json
python3 - <<'EOF'
import json
with open('situation.json') as f:
    s = json.load(f)
s['footholds']['portal01-admin'] = 'administrator account the attacker created on portal01'
s['footholds']['portal01-webshell'] = 'web shell on portal01'
s['actions']['disable-admin'] = {'removes': ['portal01-admin'], 'cost_hours': 0.2}
s['actions']['remove-webshell'] = {'removes': ['portal01-webshell'], 'cost_hours': 0.5}
s['actions']['isolate-portal01'] = {'removes': ['portal01-task', 'portal01-admin', 'portal01-webshell', 'backup-admin'], 'cost_hours': 40}
with open('situation-v2.json', 'w') as f:
    json.dump(s, f, indent=2)
    f.write('\n')
EOF
# Print a heading
echo "== Old plan against the new scope"
# The old one-batch plan against the wider scope
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,remove-task
# Print a heading
echo "== Old plan plus the two new actions"
# The old plan plus disable-admin and remove-webshell, still one batch
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,remove-task,disable-admin,remove-webshell
# Print a heading
echo "== Isolate the server instead of cleaning it"
# The account actions and ws21 as before, with portal01 cut off as a whole
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole,isolate-ws21,isolate-portal01
```

```text
== Old plan against the new scope
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, remove-task attacker keeps 2 foothold(s)
         attacker notices and uses portal01-admin to add a backup admin account
result: NOT contained, attacker keeps: backup-admin, portal01-admin, portal01-webshell; disruption about 6.6 person-hours
== Old plan plus the two new actions
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, remove-task, disable-admin, remove-webshell attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 7.3 person-hours
== Isolate the server instead of cleaning it
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole, isolate-ws21, isolate-portal01 attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 46.1 person-hours
```

Expected: the old plan ends `NOT contained`, and the result line names the two new footholds and the backup admin account. The second and third plans both end `contained (listed footholds only)`: the second with 0.7 person-hours more disruption than the worked example's coordinated run (0.2 for disabling the account plus 0.5 for removing the web shell), the third with 46.1 person-hours in all. The tool calls them equal. Which one do you recommend for a server where the attacker was administrator, and what do the extra 38.8 person-hours buy?

If it differs: `jq: command not found` means jq isn't installed; install it as shown in Before you start, or use the Python block. A `jq: error` message means part of the filter was lost when you copied it, usually a quote; copy the whole line again. If the second plan still says `NOT contained`, check that both new action names are in the same comma-separated batch.

**Part 4: When you can't wait**

Purpose: practice the emergency decision: act on part of the problem now, and know what it costs you.

Suppose that twenty minutes before the agreed time the portal log shows an export attempted from `mpatel`'s account, refused because exports are suspended. You're the technical lead. You reset all three passwords and revoke all three sessions at once, as one batch, then carry out the rest of the plan as a second batch as soon as the teams are ready.

Do: play that two-batch plan against the new scope, once with the removals on portal01 and once with the server isolated. The space between the two lists makes them two batches.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Print a heading
echo "== Then clean portal01"
# Two batches (the space splits them): the account actions first, then the rest
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole isolate-ws21,remove-task,disable-admin,remove-webshell
# Print a heading
echo "== Then isolate portal01"
# The same first batch, then the server cut off as a whole
python3 contain.py situation-v2.json reset-mpatel,revoke-mpatel,reset-tgray,revoke-tgray,reset-bcole,revoke-bcole isolate-ws21,isolate-portal01
```

```text
== Then clean portal01
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole attacker keeps 4 foothold(s)
         attacker notices and uses portal01-admin to add a backup admin account
batch 2: isolate-ws21, remove-task, disable-admin, remove-webshell attacker keeps 1 foothold(s)
result: NOT contained, attacker keeps: backup-admin; disruption about 7.3 person-hours
== Then isolate portal01
batch 1: reset-mpatel, revoke-mpatel, reset-tgray, revoke-tgray, reset-bcole, revoke-bcole attacker keeps 4 foothold(s)
         attacker notices and uses portal01-admin to add a backup admin account
batch 2: isolate-ws21, isolate-portal01                   attacker keeps 0 foothold(s)
result: contained (listed footholds only); disruption about 46.1 person-hours
```

Expected: two batch lines in each run. After the first batch, the attacker still holds footholds on portal01 and ws21 and uses one to add a backup admin account. Cleaning portal01 then ends `NOT contained` even though every known foothold is gone. Isolating it ends `contained`, because the account nobody knew about sits on the server that was cut off. Then write two or three sentences, as you'd say them to the incident commander: was acting early still the right call, and what does the team have to do next because of it?

If it differs: if a run has only one batch line, you joined the two lists with a comma; there must be a space between them. If `situation-v2.json` is missing, run part 3 first.

**Part 5: Write the plan for the incident commander**

Purpose: practice the writing half of a containment decision: a plan that someone else can approve and carry out.

Do: write a short containment plan for Northstar's incident commander, based on the plan you recommended in part 3. The block makes a skeleton file with one line for each thing the plan must say. Open `plan.txt` in any text editor (for example `nano plan.txt`; save with Ctrl+O and Enter, exit with Ctrl+X) and fill in each line. Running the block again overwrites `plan.txt`, so copy your text somewhere else first if you want to keep it.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Write plan.txt: a blank containment plan form for you to fill in
cat > plan.txt <<'EOF'
Containment plan: Northstar portal incident
Agreed time:
Do now, before the agreed time:
Copy before anything changes:
Actions, and who carries out each:
How each action is checked:
Which actions need whose approval:
What gets recorded:
Act immediately instead if:
EOF
# Show the form
cat plan.txt
```

```text
Containment plan: Northstar portal incident
Agreed time:
Do now, before the agreed time:
Copy before anything changes:
Actions, and who carries out each:
How each action is checked:
Which actions need whose approval:
What gets recorded:
Act immediately instead if:
```

Expected: the nine lines of the skeleton. Your finished plan covers every account, server, workstation and address in the lesson's list, who carries out and who checks each action, who approves them, what gets recorded, and the conditions for acting early, with what you'd do then. No condition is something that has already happened.

If it differs: if the prompt changes to `>` and waits, the closing `EOF` line wasn't on a line of its own. Press Ctrl+C and copy the block again.

**Part 6: The order of account actions**

Purpose: watch the order rule from "Account actions" fail and then hold, one step at a time, and write the order the way you'd post it in the incident channel.

`contain.py` treats a batch as instant, so it can't show what order does inside a batch. This part uses a second, smaller model. For this part only, suppose `mpatel`'s account exists only in the cloud directory, and Theo's is hybrid: synchronized from on-premises Active Directory to the cloud directory, with one password that works on both sides.

`accounts.json` holds the two accounts and a rule table with three rules, one for each account action this lesson taught:

- `disable` closes sign-in on the side where it's done, and keeps sessions.
- `reset` makes the known password stop working, which closes sign-in on every side, and keeps sessions.
- `revoke` ends the sessions on its side, and leaves sign-in as it was.

Each account lists the steps that exist for it, as a side and a rule: `cloud-revoke` is the `revoke` rule on the `cloud` side. `order.py` plays the steps you name from left to right and prints the state after each. Its attacker is as simple as the one in `contain.py`. They start with one session and know the password. After any step that leaves them with no session while a sign-in is still open, they sign in again and hold a new session. Nothing here is a real directory, account or password: the model tracks only whether each side is enabled, whether the known password still works, and which sessions exist.

Do: run the block. It plays five orders. Before you read the output, decide which of the five will end contained.

**Linux**

```bash
# Work in the lab folder
cd ~/m16lab/containment
# Write accounts.json: the two accounts (mpatel cloud only, tgray hybrid) and the steps possible on each side
cat > accounts.json <<'EOF'
{"accounts": {
   "mpatel": {"kind": "exists only in the cloud directory", "sides": ["cloud"],
     "steps": {"cloud-disable": ["cloud", "disable"], "cloud-reset": ["cloud", "reset"], "cloud-revoke": ["cloud", "revoke"]}},
   "tgray": {"kind": "hybrid: synchronized from on-premises to the cloud directory", "sides": ["onprem", "cloud"],
     "steps": {"onprem-disable": ["onprem", "disable"], "onprem-reset": ["onprem", "reset"],
               "cloud-disable": ["cloud", "disable"], "cloud-revoke": ["cloud", "revoke"]}}},
 "rules": {
   "disable": {"signin": "closed on this side", "sessions": "kept"},
   "reset": {"signin": "closed on every side", "sessions": "kept"},
   "revoke": {"signin": "unchanged", "sessions": "ended on this side"}}}
EOF
# Write order.py: runs account steps left to right and shows after each one where a sign-in is still open and what sessions the attacker keeps
cat > order.py <<'EOF'
#!/usr/bin/env python3
"""Play account actions in order against a rule table (teaching model: no real directory or account).
Usage: order.py accounts.json ACCOUNT step step ...   Steps run one after another, left to right.
Model: the attacker starts with one session and knows the password. A sign-in is open on a side
while the account is enabled there and the known password still works. After each step, if the
attacker holds no session and a sign-in is open, they sign in again there and hold a new session."""
import json, sys

t = json.load(open(sys.argv[1]))
acct = t['accounts'][sys.argv[2]]
enabled = {side: True for side in acct['sides']}
password_known = True
sessions = [acct['sides'][-1]]
open_on = list(acct['sides'])
for n, step in enumerate(sys.argv[3:], 1):
    side, action = acct['steps'][step]
    rule = t['rules'][action]
    if rule['signin'] == 'closed on this side':
        enabled[side] = False
    if rule['signin'] == 'closed on every side':
        password_known = False
    if rule['sessions'] == 'ended on this side':
        sessions = [s for s in sessions if s != side]
    open_on = [s for s in acct['sides'] if enabled[s] and password_known]
    print('step %d: %-15s sign-in open on: %-14s attacker sessions: %s' % (
        n, step, ', '.join(open_on) or 'none', ', '.join(sessions) or 'none'))
    if open_on and not sessions:
        sessions.append(open_on[0])
        print('        attacker signs in again on the %s side with the known password: new session' % open_on[0])
print('result: %s' % ('contained in this model' if not sessions and not open_on else
      'NOT contained, attacker sessions: %s; sign-in open on: %s' % (', '.join(sessions) or 'none', ', '.join(open_on) or 'none')))
EOF
# Print a heading
echo "== mpatel (cloud only): revoke, then reset"
# mpatel: revoke the sessions first, then reset the password
python3 order.py accounts.json mpatel cloud-revoke cloud-reset
# Print a heading
echo "== mpatel: reset, then revoke"
# mpatel: the same two steps in the other order
python3 order.py accounts.json mpatel cloud-reset cloud-revoke
# Print a heading
echo "== tgray (hybrid): the cloud side only"
# tgray: act on the cloud side only
python3 order.py accounts.json tgray cloud-disable cloud-revoke
# Print a heading
echo "== tgray: both sides, cloud first"
# tgray: both sides, cloud steps first
python3 order.py accounts.json tgray cloud-disable cloud-revoke onprem-disable onprem-reset
# Print a heading
echo "== tgray: both sides, on-premises first"
# tgray: both sides, on-premises steps first
python3 order.py accounts.json tgray onprem-disable onprem-reset cloud-disable cloud-revoke
```

```text
== mpatel (cloud only): revoke, then reset
step 1: cloud-revoke    sign-in open on: cloud          attacker sessions: none
        attacker signs in again on the cloud side with the known password: new session
step 2: cloud-reset     sign-in open on: none           attacker sessions: cloud
result: NOT contained, attacker sessions: cloud; sign-in open on: none
== mpatel: reset, then revoke
step 1: cloud-reset     sign-in open on: none           attacker sessions: cloud
step 2: cloud-revoke    sign-in open on: none           attacker sessions: none
result: contained in this model
== tgray (hybrid): the cloud side only
step 1: cloud-disable   sign-in open on: onprem         attacker sessions: cloud
step 2: cloud-revoke    sign-in open on: onprem         attacker sessions: none
        attacker signs in again on the onprem side with the known password: new session
result: NOT contained, attacker sessions: onprem; sign-in open on: onprem
== tgray: both sides, cloud first
step 1: cloud-disable   sign-in open on: onprem         attacker sessions: cloud
step 2: cloud-revoke    sign-in open on: onprem         attacker sessions: none
        attacker signs in again on the onprem side with the known password: new session
step 3: onprem-disable  sign-in open on: none           attacker sessions: onprem
step 4: onprem-reset    sign-in open on: none           attacker sessions: onprem
result: NOT contained, attacker sessions: onprem; sign-in open on: none
== tgray: both sides, on-premises first
step 1: onprem-disable  sign-in open on: cloud          attacker sessions: cloud
step 2: onprem-reset    sign-in open on: none           attacker sessions: cloud
step 3: cloud-disable   sign-in open on: none           attacker sessions: cloud
step 4: cloud-revoke    sign-in open on: none           attacker sessions: none
result: contained in this model
```

Expected: five runs, two of them contained. In the first, the revoke works and the session still comes back in the same step, because sign-in was open; the reset then closes sign-in and keeps the new session. In the third, everything is done on the cloud side and the session comes back on the on-premises side. The fourth does all four correct steps and still ends `NOT contained`. Find the step where it was lost, and say why no later step repairs it.

Then write the containment order for `tgray`'s account as you'd post it in the incident channel, in five to eight lines: what's saved as evidence before anyone acts, each step in order with the team that carries it out, who approves, where each step's UTC time gets recorded, and what stays under watch afterward, for how long and by whom. No command is needed.

What the result doesn't prove: `contained in this model` is a statement about three rules, not about a real identity provider. The model's revoke is instant and complete. A real one isn't: in Entra ID an access token already issued can work until it expires, and an application's own sessions are the application's to end. The model's reset takes effect on every side at once, while Microsoft's page warns of delays in on-premises password replication. The model has no other footholds and no tip-off, which is what `contain.py` is for. And its reason for doing the on-premises side first is this lesson's logic, close every sign-in before you revoke; Microsoft's page lists the on-premises steps first without giving a reason for the order. For a real account, follow your identity provider's documented procedure, not this table.

If it differs: a `KeyError` naming a step means the step was mistyped or doesn't exist for that account. Maya has no `onprem` steps, and Theo has no `cloud-reset`, because in this model a hybrid account's password is reset on-premises. A `KeyError` naming an account means the name after `accounts.json` isn't `mpatel` or `tgray`. If the prompt changes to `>` and waits, a closing `EOF` line wasn't on a line of its own: press Ctrl+C and copy the block again.

## Summary

- Containment stops an incident from spreading or causing more harm; eradication and recovery come after.
- Plan containment by footholds: each separate way the attacker can still act needs its own action. A password reset doesn't end sessions, and an IP block removes no foothold.
- Isolate compromised hosts rather than powering them off, to keep evidence. A server on which the attacker was administrator is isolated and replaced, not cleaned and trusted.
- One order for an account, a key or a server: save the evidence, disable or reset, end sessions and tokens, close the other ways in, then search for past use.
- Every account, key and address in the evidence gets an action and a check. "Contained" covers only the footholds on the list.
- Visible actions can tip off a watching attacker. Coordinated containment removes every known foothold at once; piecemeal containment gives them a chance to dig in.
- Contain immediately when serious harm is happening now, and leave high-impact actions to whoever the plan says can approve them.
- Whether to negotiate with or pay a ransomware operator is leadership's decision with legal counsel: U.S. agencies advise against paying, OFAC sanctions apply on strict liability, and containment and recovery go on either way.

### Key terms

- **Containment:** Actions that stop an incident from spreading or causing more harm, by limiting the attacker's access and ability to act, while removal is prepared.
- **Foothold:** Each separate way an attacker can still act in an environment, such as a known password, a live session, malware or persistence.
- **Host isolation:** Cutting a device off from the network, except for the connection to security tools, so the attacker can't use it but responders can still investigate it.
- **Tipping off:** Alerting an attacker, through a visible response action, that they've been detected, which can prompt them to change tactics before containment is complete.
- **Ransom negotiation:** Contact with an extortionist, directly or through hired specialists, about what they demand and what they promise in return; the decision to negotiate or pay belongs to leadership.
- **Strict liability:** Liability that does not depend on knowing: OFAC can penalize a sanctions violation even if the payer did not know, and had no reason to know, that the recipient was sanctioned.

## Check your answers

1. **Because the attacker still held other footholds when they noticed.** Resetting Maya's password removed one foothold, but the attacker still had seven others, among them Maya's portal session and the password for `bcole`, and used one to add a backup admin account. Every later action removed a known foothold, but not the new one nobody knew about.
2. **Because neither action touches the sessions, the implant or the scheduled task.** The attacker's three existing portal sessions stay valid after a password change, ws21 keeps connecting to the attacker's server, and the task on portal01 can reopen access. The IP block removes no foothold, since the attacker can switch addresses.
3. A good answer names harm that's happening now and is worse than a tip-off. For example: ransomware is encrypting file shares and spreading to new machines, so you isolate infected hosts as each is found, because every minute of waiting means more encrypted machines. Or someone signs in to one of the known accounts from the attacker's address, so you reset the passwords and revoke the sessions at once, before the export that followed the last two such sign-ins.

**Try it answers.**

1. The real run printed `attacker keeps 8 foothold(s)`, then the attacker added a backup admin account, ending with nine footholds and `disruption about 0 person-hours`. **It removes nothing.** It's tempting because it's free, fast and feels like action, and in this model it also tipped off the attacker.
2. Plan 1 kept `bcole-session`, `mpatel-session` and `tgray-session`, and the attacker used one to add a backup admin. **The sessions were never revoked.** `revoke-mpatel`, `revoke-tgray` and `revoke-bcole` remove them. A password change doesn't end existing sessions; that's session revocation, from [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3). Plan 2 kept `bcole-password` and `bcole-session`. **The plan was right when it was written, and the scope changed under it.** `reset-bcole` and `revoke-bcole` close that gap. Before you carry out a plan, compare its list of accounts with the newest scope.
3. With the old plan, the real run printed `attacker keeps 2 foothold(s)`, the attacker used `portal01-admin` to add a backup admin account, and the result was `NOT contained, attacker keeps: backup-admin, portal01-admin, portal01-webshell`. Adding `disable-admin,remove-webshell` to the same batch printed `contained (listed footholds only); disruption about 7.3 person-hours`, and isolating the server printed the same words with 46.1. **Recommend isolating portal01.** The tool can't tell the two apart, because it only knows the listed footholds. The attacker was administrator there, so there may be more that nobody has found, and the 38.8 extra person-hours buy protection against exactly that. (*Eradication and recovery* finds a fourth item on this server.) It's leadership's decision, because the portal is unavailable until a clean server is ready. Copy the memory, the task's file, the web shell and the account's details first. If leadership keeps the server running, report "known items removed, server not trusted", with a time by which it's replaced, and never "contained". The jq block and the Python block should print the same lines.
4. **Yes, acting early was the right call**: the attacker was trying to take data, the suspended export function only slows that down, and data leaving is worse than a tip-off. Resetting the passwords together with revoking the sessions meant the attacker couldn't simply sign back in. In this model the attacker uses the first remaining foothold in alphabetical order, so the first batch line is followed by `portal01-admin` adding the backup admin account, as the real run shows. Cleaning portal01 afterward leaves `backup-admin` in place; isolating it cuts that account off too, although nobody has found it yet. Cut off isn't gone: put the same server back without rebuilding it, and the account is back as well. What you tell the incident commander: the early action stopped the attempt but gave the attacker a moment to react, so before anyone calls the incident contained the team must finish the plan and then search for anything created since the early action: new accounts, new scheduled tasks and new sign-ins. In the model the backup admin account is invisible; in real life it's exactly what that search is for.
5. A good plan:

    "**Now:** portal exports are suspended (approved by Joe as system owner; Dana told by phone). **Copied before 14:00, by Joe:** memory of ws21 and portal01, portal01's disk, the task's file, the web shell, the details of the added account, and the sessions, devices, factors and sign-ins of `mpatel`, `tgray` and `bcole`. **At 14:00, together:** the identity team resets the three passwords, then revokes all three users' sessions, and removes any sign-in factor the user doesn't recognize; the endpoint team isolates ws21 and portal01 through EDR, power on, and copies ws21's disk afterward; the database and application teams block the portal's stored secrets; the network team blocks `203.0.113.77` and the lookalike domain. `dana` stays disabled, and ws09 stays under watch. **Checks:** for each action someone other than the person who did it tries the old way in and looks for the refusal in the log. **Approval:** the incident commander approves the plan and its time; disabling accounts and isolating ws21 are the technical lead's own calls; isolating portal01 needs leadership, because the portal is unavailable until a clean server is ready, expected tomorrow morning. **Recorded:** every action's UTC time and who did it. **Act immediately instead if** an export is attempted, anyone signs in from `203.0.113.77`, or one of the three accounts is used from any outside address: reset all three passwords, revoke all three sessions, accept the tip-off, and finish the rest as fast as the teams can."

    Two things to check in your own version. Is every account from [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2) in it, `bcole` included? And has any of your conditions already come true? A plan that says "act if there's a new sign-in from the address" would have fired at 12:31 today: from now on it means the next one.
6. The real run ended `NOT contained` in the first, third and fourth runs and `contained in this model` in the second and fifth. In the first, step 1 printed `sign-in open on: cloud` and `attacker sessions: none`, and the attacker signed in again at once; the reset at step 2 closed sign-in and left the new session alive. In the third and fourth, the new session appeared on the `onprem` side straight after `cloud-revoke`. The fourth run was lost at step 2: the last two steps close sign-in on-premises, and neither is a rule that ends sessions, so the session opened at step 2 stays.

    **Close every sign-in on every side first, then revoke.**

    A good post for the channel: "Theo's account, containment order, approved by the incident commander. Saved first by the identity team, attached to the ticket: Theo's current sessions, registered devices, sign-in factors and recent sign-ins. Order: 1. directory team disables Theo on-premises. 2. directory team resets Theo's password twice. 3. identity team disables Theo in the cloud directory. 4. identity team revokes Theo's sessions. 5. identity team disables Theo's registered devices. 6. portal administrator ends Theo's portal sessions. Each team replies here with the UTC time when its step is done. The SOC watches until the incident commander says stop: any sign-in or attempt as `tgray` on either side, any use of a token issued before step 4 during the next hour, and any new account, device or sign-in factor. Theo and Theo's manager have been told the account is disabled."

    Steps 5 and 6 aren't in the model: they come from Microsoft's procedure and from the rule that an application ends its own sessions. How long to watch is the incident commander's decision, so the post says who ends it. The model shows the order is consistent with the three rules; it can't show that the real directory, or the portal, behaved that way, which is why the watch is in the post.

## Sources and further reading

Sources and facts checked as of November 5, 2026; additions checked November 14, 2026. The negotiation sources (the Senate hearing record, OFAC's advisory, the FBI and the #StopRansomware Guide) were added and checked on November 28, 2026.

- U.S. Senate Committee on Homeland Security and Governmental Affairs, [Examining the Colonial Pipeline Cyberattack](https://www.govinfo.gov/content/pkg/CHRG-117shrg46569/html/CHRG-117shrg46569.htm) (hearing of June 8, 2021): Blount's testimony that "if there was one percent chance that that OT system was compromised, it was worth shutting the pipeline system down" (OT, operational technology, means the systems that control physical equipment such as the pipeline), and that restoration took from Friday to the following Wednesday afternoon. Read again November 28, 2026: Blount's statement "I made the decision to pay"; that the decision was understood to be solely the company's; the decision to negotiate on the evening of May 7 and payment the following day; experts hired on the legal and negotiation sides, no direct contact with DarkSide, and repeated checks that DarkSide was not OFAC-listed; the decryption tool "not a perfect tool"; seven finance systems coming back that week; and Chairman Peters' opening statement (75 bitcoins, about $4.4 million; 63.7 bitcoins recovered by the Department of Justice).
- U.S. Department of the Treasury, OFAC, [Updated Advisory on Potential Sanctions Risks for Facilitating Ransomware Payments](https://ofac.treasury.gov/media/912981/download) (September 21, 2021; supersedes the October 1, 2020 advisory): the U.S. government "strongly discourages all private companies and citizens from paying ransom or extortion demands"; prohibitions under IEEPA and TWEA; civil penalties based on strict liability; facilitators named (financial institutions, cyber insurance firms, digital forensics and incident response companies); license applications reviewed case by case with a presumption of denial; mitigating factors (cybersecurity measures such as offline backups and incident response plans, a complete report to law enforcement or CISA as soon as possible, full and ongoing cooperation including the ransom demand and payment instructions); footnote 1, explanatory only, without the force of law.
- FBI Internet Crime Complaint Center (IC3), [Ransomware](https://www.ic3.gov/CrimeInfo/Ransomware) (read December 21, 2026, no page date shown): the FBI does not support paying a ransom; payment does not guarantee data back and encourages more attacks; report to IC3.
- CISA, FBI, NSA and MS-ISAC, [#StopRansomware Guide](https://www.ic3.gov/CSA/2023/230523.pdf) (publication May 2023, the copy on ic3.gov): Part 2, the authoring organizations do not recommend paying ransom and the three things payment does not ensure; sanctions risk with a pointer to OFAC's September 2021 advisory; information to share, including a copy of the ransom note, and "DO NOT REMOVE" the readme file or decryption may not be possible.
- Colonial Pipeline Company, [Testimony of Joseph Blount, President and Chief Executive Officer, Colonial Pipeline Company](https://www.colpipe.com/news/press-releases/hearing-before-the-united-states-senate-committee-on-homeland-security-governmental-affairs-testimony-of-joseph-blount-president-and-chief-executive-officer-colonial-pipeline-company) (written testimony to the Senate Committee on Homeland Security and Governmental Affairs, June 8, 2021): the attack was identified just before 5:00 a.m. EDT on Friday, May 7, when an employee found the ransom note on a system in the IT network; shutdown began at about 5:55 a.m. and all 5,500 miles were confirmed shut down by 6:10.
- CISA, [Cybersecurity Incident & Vulnerability Response Playbooks](https://cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf): containment by isolating systems and blocking unauthorized access, and the warning that some adversaries monitor the response, so responders should avoid "tipping off" the adversary; checked November 14, 2026: in the containment checklist (Appendix B, step 7, "Contain Activity (Short-term Mitigations)"), step 7a is "Determine appropriate containment strategy", listing the requirement to preserve evidence, availability of services, resource constraints and duration of containment steps; step 7k is "Monitor for signs of threat actor response to containment activities"; step 7m is "If new signs of compromise are found, return to technical analysis (Step 4) to re-scope the incident"; the containment section calls for "short-term mitigations to isolate threat actor activity and prevent additional damage".
- Microsoft Learn, [Revoke user access in an emergency in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access): access tokens last one hour by default and the user loses access when the token expires; Continuous Access Evaluation lets capable applications revoke access tokens in near real time; checked November 14, 2026 (page updated June 19, 2026): for a hybrid environment the on-premises steps come first (disable the user in Active Directory, then "Reset the user's password twice", "to mitigate the risk of pass-the-hash, especially if there are delays in on-premises password replication") and the Entra steps follow; the Entra steps disable the user, revoke the user's refresh tokens and disable the user's devices; and "Microsoft Entra ID can't directly revoke a session token issued by an application."
- Microsoft Learn, [Refresh tokens in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens) (checked November 19, 2026, page updated November 5, 2025): its revocation table shows a non-password-based session cookie staying alive when an administrator resets the password in the Microsoft Entra admin center.
- Microsoft Learn, [Take response actions on a device](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts): device isolation disconnects the device from the network while keeping its connection to the Defender for Endpoint service; full and selective isolation.
- NIST, [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): incident response recommendations within CSF 2.0; RS.AN-06, "Actions performed during an investigation are recorded, and the records' integrity and provenance are preserved" (checked November 14, 2026).

---

Previous: [Scoping and building a timeline](16-02_incident-scoping.md) (Lesson 16.2)

[Module 16 overview](00_Module_overview.md)

Next: [Incident communication](16-04_incident-communication.md) (Lesson 16.4)
