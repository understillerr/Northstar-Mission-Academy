# Capstone 2: Network traffic investigation

Prerequisites: [Capturing and reading packets](../Lessons/04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), [DNS](../Lessons/05_Core_network_services/05-01_dns.md) (Lesson 5.1), [DHCP, ICMP and NTP](../Lessons/05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2), [HTTP and the web](../Lessons/05_Core_network_services/05-03_http.md) (Lesson 5.3) and [Intrusion detection and prevention](../Lessons/06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6). Each lists its own prerequisites.

The [portfolio playbook](00_Portfolio_Playbook.md) helps you choose a project and write it up. Use only the made-up data of this page or your own lab traffic, and follow the [safe lab setup guide](../Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

Parts A and B are a warm-up with traffic you made yourself. Part C is the capstone: somebody hands you a recording from an office you don't know, and you decide what happened, what to do about it and what nobody can know from it. No page of this course tells you what is in it.

Build estimate: about three to five hours for Part C. Parts A and B take a share of Lessons 4.6 (planned at 130 minutes) and 6.6 (planned at 160 minutes), and nothing extra if you have done them. These are estimates; nobody was timed.

Part A, the capture (Lesson 4.6, Try it, Part C, parts 9 and 10):

1. Have `home.pcap` in `~/m4lab/own-capture`, recorded with the lesson's block as written, and one TCP stream followed with `tshark`.
2. Have the files that `--export-objects http,objects` pulled out of it.

Part B, detection (Lesson 6.6, Try it, Parts 8 and 9):

1. Run Suricata with the ET Open ruleset on `home.pcap`, check `suricata.log` for errors, and count the alerts by rule. For each rule answer two separate questions: did the rule match what it looks for, and was the activity harmful? Name a second source for each answer.
2. Run Zeek on the same file and answer the lesson's three questions, each with its log line.

Do not capture household or campus traffic for any part of this capstone.

Part C, an office you don't know:

Get the kit, [network-case.zip](../Lab_Toolkit/Capstone02/network-case.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Capstone02`. The library, its people and its machines are made up. The recording comes from real programs talking to each other in a closed lab; a few packets that only the lab produced were taken out. It holds no malware and no real person's data.

This block unpacks it into `~/capstone02` and lists what arrived:

**Linux**

```bash
# Run the block in a subshell: its settings end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find network-case.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\network-case.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the folder for this capstone
mkdir -p ~/capstone02
# Unpack the kit into it with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/capstone02
# List what arrived
ls ~/capstone02/network-case
)
```

```text
answer.locked
office-notes.md
office.pcap
open_model.py
report-template.md
```

Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/network-case.zip`. If it says `No such file or directory`, the path is wrong: copy it again. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again.

Then you get this message. It is Tuesday, October 20, 2026, 11:10 UTC.

> Hello,
>
> Ines does our IT and left for her holiday this morning. Before she went she recorded the staff network for three quarters of an hour. She does that every few months, and somebody from outside looks at it. This time that is you.
>
> I can't read the file. Please tell me what went on in it, whether I have to do anything, and what you can't tell me. If it was an ordinary morning, say so and tell me how you know.
>
> I need your report by 15:00. If something has to be done, I want to know what comes first and who should do it, because I will have to ask them. Ines left some notes about the network, they are with the file.
>
> Marta Solberg, deputy director, Larkfield Library

That is the whole task. There are no steps, and the order is yours. What you have:

- `office.pcap`, the recording, and `office-notes.md`, the notes. Read the notes first.
- The tools of Parts A and B: `tshark`, Suricata and Zeek. Point them at `~/capstone02/network-case/office.pcap` and give each run a new folder. An alert is a claim and silence is not proof, so neither replaces looking.
- The lessons of Modules 4 and 5, if you want to look up what an everyday protocol normally does.

Copy `report-template.md` to `my-report.md` in the same folder and fill in every section. Marta reads only the summary. The support firm reads the rest and will act on it.

Design at least one check of your own: write down an explanation you believe, what the recording should show if it is wrong, and then look for exactly that. Keep the result, also when it goes against you.

**After your report is finished,** open the model report. It refuses a report with empty or very short sections, and it keeps a dated copy of yours first. It is a lid, not a safe: anyone can take it apart, and then the exercise is gone for good.

**Linux**

```bash
# Go to the kit's folder
cd ~/capstone02/network-case
# Check that every section is filled in, keep a dated copy of your report, then unpack the model report
python3 open_model.py my-report.md answer.locked
```

Compare the two and score yourself with the guide below. Do not change your report afterward. Write your scores, line by line with one reason each, and what you missed into a separate file, `what-i-missed.md`, in the same folder. Your first action may differ from the model's and still earn everything.

Present a three-minute investigation of Part C: what was observed, one explanation you ruled out and how, what the recording cannot show, and what should be done first. Include screenshots only if you actually ran the analyzer.

**Where it goes:** make one project folder, `~/capstone02/project`, for everything in the list below, your README included. Copy `my-report.md`, its dated copy and `what-i-missed.md` there from the kit's folder. Nobody collects it. It is your copy for a portfolio, and the scores are for you.

## Required evidence

From Part A: the `tshark` stream follow for your request, and the list of files exported from the capture.

From Part B: the alert count by rule, both answers for each rule with the second source, the three Zeek answers with their log lines, the tool versions, and the date you downloaded the ruleset, because the ruleset changes daily.

From Part C: `my-report.md` as you handed it in, with the dated copy and the SHA-256 that `open_model.py` printed.

From Part C: a README with the commands and outputs behind every claim in the report, and the check you designed yourself with its result.

The log of one repeat: someone else, or you in a new folder at least a day later, got one result of Part C again using only the README. Keep the date, the tool versions and the output.

`what-i-missed.md`: your scores with their reasons, what the model report has and yours does not, and the other way round.

My part: what the course supplied, what you decided, and what help you had, AI included.

## Portfolio rubric (100 points)

- Scope and architecture: 10. Whose traffic it is, where it was recorded, which machines are in it, and what the recorder could not see.
- Working implementation or accurately labeled simulation: 10. Commands, versions and outputs that somebody can repeat.
- Meaningful tests: 15. Claims checked against a second source, and at least one check you designed to prove yourself wrong.
- Security reasoning: 10. Rule match and harm kept apart, observation and conclusion kept apart, and other explanations weighed.
- Communication: 10. A summary Marta can act on, a report the support firm can use, and a three-minute presentation.
- Findings of Part C: 20. What happened, whom it touches and how sure you are, or why nothing needs action.
- Set aside and not knowable: 10. What needs no action and why, and which open questions matter.
- First action and its defense: 15. What comes first, by whom, what it costs, what comes second and what has to wait.

Aim for 80+, with no unsafe scope and no claim the files do not support. Two limits:

- Parts A and B alone stay in the lowest level of the first five lines and earn nothing in the last three: 23 points at most.
- If Findings of Part C scores under 14, the total stops at 79, whatever the other lines add up to. Careful work around a wrong conclusion is still a wrong conclusion.

## Scoring guide

Score after you have read the model report, but score only what stood in yours when you handed it in. Evidence means a file, an output or a sentence in the project folder, not something you remember doing. When a line sits between two levels, take the lower. A line with no evidence scores 0. If you have nobody to ask, put the folder away for a day, then read it again against this table, one line at a time.

| Line (points) | 90 to 100% | 70 to 89% | 50 to 69% | under 50% |
|---|---|---|---|---|
| Scope and architecture (10) | Names the place, the span and the clock of the recording, gives every machine in it an address and a role, and says what the recorder could not see and how that limits the report. | All machines are named, but the limits are listed without saying what they mean for the conclusions. | The machines the report talks about are named, others are missing without a word. | Only Parts A and B are described, or traffic you were not entitled to capture (unsafe scope: fix that before scoring). |
| Working implementation or accurately labeled simulation (10) | Every claim has its command and output, with versions and the ruleset date, and the log of one repeat from the README is kept. | Commands and outputs are complete, but no repeat is logged or a version is missing. | The main claim can be repeated, smaller ones can't. | Screenshots without commands, or runs for Parts A and B only. |
| Meaningful tests (15) | Each conclusion rests on two sources, and a check of your own could have proved you wrong; its result is kept and used. | The main conclusion has two sources and there is a check of your own, but it could hardly have failed. | Second sources for some claims, and no check beyond those the lessons supply. | Tool output taken at face value, or checks for Parts A and B only. |
| Security reasoning (10) | Each rule in Part B gets both answers, match and harm. In Part C every conclusion is marked as one, and another explanation is weighed with evidence. | Both are there, but one conclusion is written as if it had been seen. | Match and harm are mixed up in places, or other explanations are named and not weighed. | An alert is called an attack, silence is called safety, or only Part B is judged. |
| Communication (10) | Marta can act on the summary alone, the support firm finds times, addresses and names without asking, and the presentation fits three minutes. | Both readers are served, but one has to search for something. | One of the two readers can't use the report. | Raw output, or no report for Part C. |
| Findings of Part C (20) | States what happened in the right order with evidence for each step, names everyone it touches and nobody else, and gives a reasoned degree of certainty. Or shows, machine by machine, why nothing needs action. | The conclusion is right and supported, but a step, somebody it touches or the certainty is missing. | Something relevant is described correctly, but not what it adds up to. | A conclusion the recording contradicts, or none. |
| Set aside and not knowable (10) | What was set aside has evidence, not only a familiar name. Open questions are the ones that matter for the decision, each with the place where the answer would be. | Both parts are there, but a reason or a place to look is missing. | One of the two parts is missing, or is a general list that would fit any recording. | Something harmless is reported as an attack, or a guess fills an open question. |
| First action and its defense (15) | One first action, given to a person who can do it, argued from evidence against a real alternative, with its cost and with what has to wait. Any action argued this well earns this level. | The action and the person fit the evidence, but the alternative or the cost is thin. | A sensible list without an order, or an order without reasons. | No action and no reason for that, an action that nobody named could carry out, or one that destroys what is still needed. |

If your conclusion is that nothing needs action, the last line scores that decision the same way: who should hear it, what you considered doing and why it can wait.

## Worked examples (FAKE data)

The three submissions below are made up for this page. They are about another invented recording, from a garden center whose checkout was slow. Names, counts and scores are invented to show how the guide reads evidence, and nothing in them says anything about your recording.

**Strong submission (FAKE), 90 of 100: meets the 80+ aim.** Chris Okafor (FAKE) found that one till sent each day's sales file to the server of a former bookkeeper.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 9 | All nine machines with address and role. Says that the card terminals use a line of their own, so the report can't speak for them. Loses 1: one role is described in two words. |
| Working implementation | 9 | Commands, outputs, versions, ruleset of 2026-11-02 (FAKE), and a repeat done two days later in a new folder. Loses 1: the outputs are in no clear order. |
| Meaningful tests | 14 | Own check: if the address were the new bookkeeper's too, other tills would use it; none did. Loses 1: the check is described after its result, not before. |
| Security reasoning | 9 | Part B: all four rules matched what they look for, and none of the activity was harmful. Checksums: wrong in the file, because it was recorded on the sending machine. `id` reply: the learner's own text file, shown by the stream. The two lookup rules: one question for a name that does not exist, shown by `dns.log`; at work this one would need a follow-up, who asked and why. Loses 1: one reason is short. |
| Communication | 9 | The owner can act on six sentences. Loses 1: one table is hard to read. |
| Findings of Part C | 17 | Right conclusion, with five transfers and their times. The report doesn't say how sure it is, so this is the second level, at most 17. |
| Set aside and not knowable | 9 | The shop's radio stream, the largest transfer of all, is set aside on its address and its steady rate. Open: whether anyone opened the files, which only the old server's log can tell. Loses 1: the second open question matters less than the space it gets. |
| First action and its defense | 14 | First call the former bookkeeper, then change the till: she can delete the files today, and the till sends only at night. Names the cost, an awkward call. Loses 1: the defense repeats itself. |
| Total | 90 | |

**Middling submission (FAKE), 69 of 100: under the 80+ aim.** Lena Hart (FAKE) saw the same transfers.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 8 | All machines are there. "The recorder misses some things" is not tied to any conclusion. |
| Working implementation | 8 | Complete commands, but no repeat is logged. |
| Meaningful tests | 11 | Two sources for the transfers. The own check, "is the till in the recording?", could not fail. |
| Security reasoning | 6 | Part B calls the lookup rules "false" because no harm was done, which mixes the two questions. |
| Communication | 8 | A clear summary. The support firm has to search for the address. |
| Findings of Part C | 13 | "The till sends files outside every evening" is right, but not that the receiver no longer works for the shop. Under 14, so the total could not pass 79 anyway. |
| Set aside and not knowable | 6 | The radio stream is set aside with evidence. The open questions would fit any recording. |
| First action and its defense | 9 | Five sensible steps in no order, without a person. |
| Total | 69 | |

**Weak submission (FAKE), 26 of 100: well under the 80+ aim.** Dee Park (FAKE) wrote that the shop had been hacked.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 4 | Parts A and B are described. For Part C only one address is named. |
| Working implementation | 3 | Alert screenshots without commands or versions. |
| Meaningful tests | 4 | The lesson's checks from Part B, nothing for Part C. |
| Security reasoning | 2 | "No alert, so the rest is safe." |
| Communication | 3 | Eleven pages of output and one alarming sentence for the owner. |
| Findings of Part C | 5 | The radio stream is called stolen data; its address and its steady rate say otherwise. |
| Set aside and not knowable | 2 | "Nothing was unclear." |
| First action and its defense | 3 | "Wipe all tills today", which would delete the only list of what was sent. |
| Total | 26 | |

No score repairs traffic you were not entitled to record: delete such a capture, and start that part again with your own.

## Before you publish

Publishing is your own decision, and this course does not upload anything. If you publish:

- Leave `home.pcap` out, or check it first: it holds your own addresses.
- Remove credentials, personal information, raw device identifiers and sensitive infrastructure details from everything that came from your own machine.
- Treat the invented office like a real one. Leave out everything that would be private in a real office, also from screenshots, and say that the case is made up.
- Leave out the model report and the kit, and link the course instead, so the next learner still has a case to solve.
- Keep the section My part. It tells a reader what is yours.
