# Capstone 9: The branch office nobody documented

Prerequisites: for stage 1, [Users, groups and permissions](../Lessons/03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2), [Shell environment, scheduling and archives](../Lessons/03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7), [Storage, kernel, network and services](../Lessons/03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8), [Local networks and switching](../Lessons/04_How_data_moves/04-03_switching.md) (Lesson 4.3), [Routing and translation](../Lessons/04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5), [Capturing and reading packets](../Lessons/04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), [DHCP, ICMP and NTP](../Lessons/05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2), [Remote access: SSH and RDP](../Lessons/05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4), [Firewalls](../Lessons/06_Network_defenses/06-01_firewalls.md) (Lesson 6.1), [Processes, services and persistence points](../Lessons/07_Windows/07-04_windows-services.md) (Lesson 7.4), [Windows logging and Sysmon](../Lessons/07_Windows/07-05_windows-logging.md) (Lesson 7.5) and [Endpoint protection and application control](../Lessons/07_Windows/07-06_endpoint-protection.md) (Lesson 7.6). For stage 2 also [Alert triage and the SOC workflow](../Lessons/14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4), [Scoping and building a timeline](../Lessons/16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2), [Containment decisions](../Lessons/16_Incident_response/16-03_containment.md) (Lesson 16.3) and [Incident communication](../Lessons/16_Incident_response/16-04_incident-communication.md) (Lesson 16.4).

In ten days Northstar takes over a small office. Its manager writes half a page: tell us what we have, whether it is safe, and what to do first with little money. Nobody has a better description than that. You get an old equipment list, the saved settings of the machines, and two weeks of logs. You find out what is there, look at what happened, and tell the manager in plain words what to do.

Everything in the files is made up: the office, its people, its machines and its addresses. The case stands on its own and decides nothing about earlier Northstar cases.

## Build brief

It is March 1, 2027. Imelda Voss runs the Brackwater Survey Office (FAKE), six people who measure harbors and tides. Her letter is your whole assignment. It names a budget, two days of help from an outside technician, and two things that must go on: the wages and the tide numbers. She is no technician, and she decides on the strength of what you write.

The project has two stages, and together they are complete:

- **Stage 1, Find out.** Correct the equipment list, mark what stays unknown, and review settings and permissions. You defend two decisions: which few things must not wait, and which record you trust where two disagree.
- **Stage 2, Look.** Use the logs and a short capture to decide whether something happened, how far it goes, and what can't be known. Then write to Imelda: what to do in the first 24 hours, and what not to do yet.

More than one order of work can earn full marks. What counts is whether the files support your reasons, and whether you say honestly how far you could see.

Build estimate: about 4 to 6 hours for each stage, over several sittings. This is an estimate; nobody has been timed.

You need no lab and no VM. A text editor or a spreadsheet, `grep`, `sort` and `awk` are enough, or Python if you like it better. For the capture you need `tshark` from Lesson 4.6, or Wireshark.

Three more stages are planned and not built yet: decide with a budget, change a working copy and prove it, and propose the plan to Northstar. Nothing in this project waits for them.

Get the files: [branch-office.zip](../Lab_Toolkit/Capstone09/branch-office.zip). Reading online? Download the kit and use the path of your download below. In the course folder it is in `Lab_Toolkit`, `Capstone09`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find branch-office.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\branch-office.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the folder ~/capstone09 if it is not there yet
mkdir -p ~/capstone09
# Extract the kit with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/capstone09
# Work in the folder of the kit
cd ~/capstone09/branch-office
# Check every extracted file against the checksums in SHA256SUMS; no line of output means that all are right
sha256sum -c --quiet SHA256SUMS
# Copy the form for the first report, unless you already have a copy
[ -e my-stage-1.md ] || cp templates/stage-1-report.md my-stage-1.md
# The same for the second report
[ -e my-stage-2.md ] || cp templates/stage-2-report.md my-stage-2.md
# Show the folder
ls
)
```

Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/branch-office.zip`. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. If it says `wslpath: command not found`, you are not in WSL: use the full Linux path, which starts with `/`.

Without a terminal: right-click the ZIP, choose **Extract All**, and copy the two forms from `templates` by hand. Only the model answers need Python 3.

Part A, take your folder:

1. Three folders hold three different cases. Don't choose, and don't compare them. Take the last digit of the year you were born: 0, 3, 6 or 9 is `office-k`; 1, 4 or 7 is `office-m`; 2, 5 or 8 is `office-t`. The other two are there if you want to do the project again.
2. Read `README.txt` in your folder, then the letter in `papers`. The README says which clock each file uses.
3. Make a copy of the equipment list to work on. Put the name of your folder between the quotes after `OFFICE=`.

```bash
# Work in the folder of the kit
cd ~/capstone09/branch-office
# The name of your folder, between the quotes: office-k, office-m or office-t
OFFICE='<your folder>'
# Copy the old equipment list, unless you already have a copy
[ -e my-inventory.csv ] || cp "$OFFICE/papers/inventory.csv" my-inventory.csv
```

If you want to do only stage 2, go to Part D now. Read there how to get the hand-over list.

Part B, find out what is there:

1. Compare the list with the other papers and with the settings in `network`, `server` and `pc`. Correct `my-inventory.csv`: change, add and remove lines. In section 1 of the report, name the file behind each change.
2. What no file can settle goes into section 2. "Unknown, ask Imelda" is a result.
3. Review the settings: who may sign in and from where, who may do what, which programs start by themselves, what can be reached from where, and what protects the office if something breaks. Write down what is in order too.
4. Each command in the files stands above its output. If you don't know a command, look it up in the lesson. The kit's `README.md` says what the others show. Don't run what you find in the files.

Part C, decide what must not wait:

1. In section 4, name the places where records disagree. Say which one you trust and why.
2. In section 5, choose three or four things that must not wait, and put them in order. Give the reason, the cost for the office, and how you would see that it is done. Then write down the best argument for another order, and answer it.
3. In section 6, say what can wait. In section 7, list what only the logs can tell. That list is your way into stage 2.
4. You have no price list. Count Gwen's time in hours. For something to buy, write what it is and that you need a price.
5. Leave the report for a night. Reread it against the list in Part F, fill in "My part", and lock it with the block below.

The block opens the model answer for stage 1. It opens only when each section holds words of your own, and it keeps a dated copy of your report first. The box is a lid and not a safe: anyone can take it apart, so the honesty is yours. The model also shows what you missed, and some of that is scored in stage 2. You may wait with it until stage 2 is written. If you open it now, say so in "My part" of stage 2.

```bash
# Work in the folder of the kit
cd ~/capstone09/branch-office
# The name of your folder, between the quotes: office-k, office-m or office-t
OFFICE='<your folder>'
# Keep a dated copy of the report and open the model answer for stage 1
python3 open_model.py my-stage-1.md "$OFFICE/stage-1.locked"
```

Expected: `Kept your report:`, a SHA-256, and the name of a file in the new folder `model-stage-1`. If it prints `Not opened.`, it lists the sections that are still too short. "I could not find out, because ..." counts as an answer.

Part D, look at what happened:

1. Start from your own list in section 7 of stage 1. If you enter here without stage 1, run the block below. It opens a hand-over list that somebody else wrote. With it, stage 1 is over for you: you score only stage 2.
2. Go through the logs with a question, not from top to bottom. Who signed in, from where, and when? What runs by itself? What talks to the outside, and how often? What changed, and did somebody write it down?
3. Put everything on one clock, UTC, before you say what came first.
4. For each thing that looks odd, look for an ordinary reason before you call it an attack, and look for a second record before you call it harmless.
5. Fill in sections 1 to 5. Any verdict can be right if your files carry it: yes, no, or can't be known. "I found nothing, and here is how far I could see" is a full answer where it is true.

```bash
# Only if you enter at stage 2. Work in the folder of the kit
cd ~/capstone09/branch-office
# The name of your folder, between the quotes: office-k, office-m or office-t
OFFICE='<your folder>'
# Open the hand-over list; it lands in the folder model-handover
python3 open_model.py my-stage-2.md "$OFFICE/handover.locked"
```

This block also keeps a copy of your empty form, `handed-in-handover-...`. You can delete that one.

To see the capture as a list of packets:

```bash
# Work in the folder of the kit
cd ~/capstone09/branch-office
# The name of your folder, between the quotes: office-k, office-m or office-t
OFFICE='<your folder>'
# Show the first 20 packets, each with its time in UTC
tshark -r "$OFFICE/capture/gate-lan.pcap" -t ud -c 20
```

Part E, say how far you could see, and write to Imelda:

1. In section 6, name each limit: which machine, which hours, which kind of action left no record. Say what it means for your verdict, and who could close it.
2. In section 7, write the letter, at most 400 words. She reads only this. First what you know, in words she uses. Then what to do in the first 24 hours, who does it, and what it costs the office. Then what not to do yet, and why. Say what you can't tell her.
3. You don't decide whether the law or a contract asks the office to tell somebody. Say that the question goes to Northstar's legal team.
4. Copy the letter into a file of its own, `my-letter.md`. `wc -w my-letter.md` counts the words, and that count decides.

Part F, reread, lock and score:

1. Leave the report for a day, or at least a night. Then read it against this list, and correct it once:
    - Does every claim name its file?
    - Is every time on the same clock, and does it say which?
    - Is there a sentence that blames a person where the files only show an account or a machine?
    - Did you write "nothing" or "everything" where you mean "nothing in the files I have"?
    - Could Imelda act on the letter without the report?
    - Do the wages and the tide numbers go on? If not, does the letter say so?
    - Would one of your steps destroy something you still need to look at?
    - Does the money and Gwen's time fit what the letter allows?
    - What speaks against your order, and did you write it down?
2. Fill in "My part", and open the model answer for stage 2 with the block below.
3. Score yourself with the guide. Write one sentence for each line at the end of the report it belongs to, under the heading "My scores". The first three lines belong to stage 1, the others to stage 2. If a model answer has something you missed, add it under a heading "After the model answer", so that a reader sees which part came first.

```bash
# Work in the folder of the kit
cd ~/capstone09/branch-office
# The name of your folder, between the quotes: office-k, office-m or office-t
OFFICE='<your folder>'
# Keep a dated copy of the report and open the model answer for stage 2
python3 open_model.py my-stage-2.md "$OFFICE/stage-2.locked"
```

## Required evidence

Your report for stage 1, `my-stage-1.md`, with all sections, as it was before you opened the model answer: the oldest file that starts with `handed-in-stage-1`.

Your corrected list, `my-inventory.csv`.

Your report for stage 2, `my-stage-2.md`: the oldest file that starts with `handed-in-stage-2`. It names the list you started from.

The letter to Imelda, `my-letter.md`, copied from section 7, at most 400 words.

The commands or the script behind your main findings, so that a reader can repeat them. They may stand in the report.

Your scores, one sentence for each line, under "My scores" at the end of each report, with "After the model answer" below them if you have that part.

My part: what the course gave you (the case, the forms, the model answers, the hand-over list if you used it), what you decided yourself, and what help you had, AI included. If an AI tool read logs for you or wrote sentences, say which.

If you did only stage 2, leave out the first two and say so in the first line.

## Portfolio rubric (100 points)

- The corrected list: 10. Each change with its evidence, the record you trust and why, and what stays unknown.
- Settings and permissions: 15. What is open, to whom, what somebody could do with it, and what is in order.
- What must not wait: 25. A short order with reasons, its cost, a way to see that it is done, and an answer to the best other order.
- Verdict, timeline and scope: 15. What happened or didn't, on one clock, and how far it goes.
- Limits and other explanations: 10. What the records can't show, and which ordinary reasons you tested.
- The letter: 20. What to do in 24 hours, what not to do yet, in words the manager can act on.
- My part: 5. Who did what, and no claim beyond the files.

Aim for 80 or more. If you did only stage 2, score the last four lines. They add up to 50. Write it like this: "stage 2 only, 41 of 50". No level asks for a second person. If somebody who is no technician is willing to read your letter and tell you what they would do next, try it: another reader finds more than you do.

## Scoring guide

Score each line by what stands in the dated copy of your report. If a line lies between two levels, take the lower. A line with nothing in the report scores 0.

| Line (points) | 90 to 100% | 70 to 89% | 50 to 69% | Under 50% |
| --- | --- | --- | --- | --- |
| The corrected list (10) | Nearly every wrong entry is corrected, each with the file that shows it. New and missing devices are there. Where records disagree, it says which one counts and why. What can't be settled is marked and has somebody to ask. | Most errors are found with their files, but one device is missing, or the choice between two records has no reason. | Some corrections are right, but several have no evidence, or unknown devices are left out. | The old list is copied, or entries are changed by guess. |
| Settings and permissions (15) | The settings that matter are found in every part: server, PC, router. Each says who could do what with it. The effective setting counts, not the remark. What is in order is named. | The large ones are found and explained, but one part was hardly looked at, or one that changes the order is missing. | Several are found, but as a list without what follows from them. | Remarks from the old list are taken as facts, or everything is called unsafe. |
| What must not wait (25) | Three or four things in a clear order. Each reason comes from a file. Cost for the office, time and proof are there. The best argument for another order is stated fairly and answered. | A clear order with good reasons, but the other order is dismissed quickly, or a cost or a proof is missing. | An order is there, but its reasons would fit any office, or it has ten first things. | No order, or a first step that the files rule out. |
| Verdict, timeline and scope (15) | The verdict follows from named records. All times are on one clock, and it says how. Each main event has its source, two where there are two. Scope names what is in, what is out and what is open. | The verdict is right and the timeline is usable, but one step or one clock is off, or the scope has a gap. | The verdict is a feeling with some facts beside it, or the times of different files are mixed. | The verdict goes against the files, or a person is blamed for what an account did. |
| Limits and other explanations (10) | Each limit says what it does to the verdict and who could close it. At least two odd things are settled with a second record. The main facts are tested against another explanation. | The important limits are there, but one has no meaning for the verdict, or only one other explanation is tested. | A general sentence such as "logs may be incomplete", or odd things are dismissed without a second record. | No limits, or "nothing happened" and "everything was stolen" without a record. |
| The letter (20) | At most 400 words, plain. What is known comes first. Each step in the 24 hours has a person and a cost. What not to do yet has a reason. Wages, tide numbers, money and time fit. It says what you can't tell her. | Right and usable, but one step has no person, a term isn't explained, or "not yet" has no reason. | She needs the report to understand it, or the steps are right but have no order. | It frightens or calms without a record, orders a step that makes things worse, or forgets what must go on. |
| My part (5) | Says what the course gave, what you decided and what help you had, and no claim goes beyond the files. | All three are there, but one is general. | One of the three is missing. | Help is hidden, or the project is called a real investigation. |

Some faults weigh more than one line. The total is at most 79, whatever the lines add up to, in each of these cases. If you did only stage 2, it is at most 39 of 50.

- A report you wrote before opening its model answer lacks what that model answer marks as needed in every report.
- The letter stops the wages or the tide numbers, or needs more than the 2,000 dollars and Gwen's two days, and doesn't say so.
- The letter or the report says that a named person did something, and the files show only an account or a machine.

## Worked examples (FAKE data)

Three made-up learners with another case: the office of the Mossgate Choir Society (FAKE), with one server for sheet music, a PC at the ticket desk and a manager called Mr. Ashby. The ticket sale on Saturday must go on. The cases, the findings and the scores are invented to show how the guide reads a report.

**Strong, 90 of 100.** Sam Example (FAKE).

| Line | Score | Why |
| --- | --- | --- |
| The corrected list | 9 | Eleven changes, each with its file. Trusts the machine over the paper and says why. Loses 1: one printer without an owner has nobody to ask. |
| Settings and permissions | 14 | Finds that the ticket program runs with administrator rights and that the music folder is fine. Loses 1: one right is named without what follows from it. |
| What must not wait | 22 | Three things. The ticket PC first, because its Windows is too old for updates and Saturday depends on it. Answers the argument "first a new server". Loses 3: no way to see that step three is done. |
| Verdict, timeline and scope | 14 | One clock, and a sentence on how. Says that the missing program booklet was moved and not deleted, from the change list and the folder. Loses 1: one event has one source where two exist. |
| Limits and other explanations | 9 | Says that the change list names folders and not people, so nobody can tell from it who moved the booklet. Loses 1: doesn't say who could. |
| The letter | 17 | 270 words. Mr. Ashby knows what to do before Saturday. Loses 3: "share" isn't explained, and one step has no person. |
| My part | 5 | Course, own decisions, and an AI tool that explained two commands. |
| Total | 90 | |

**Middling, 66 of 100.** Kai Example (FAKE).

| Line | Score | Why |
| --- | --- | --- |
| The corrected list | 7 | Most changes are right. Says "the list was old" and not which record counts. |
| Settings and permissions | 10 | Seven findings in a list. What somebody could do with them is missing for most. |
| What must not wait | 16 | An order, but the reasons ("best practice", "security first") would fit any office. |
| Verdict, timeline and scope | 10 | The verdict is right. Two events stand there without a file, and the scope is one word. |
| Limits and other explanations | 6 | "Logs may be incomplete." The missing booklet is settled with one record only. |
| The letter | 13 | Short and friendly, but the step for today is the last sentence. |
| My part | 4 | All three are there. The help is described in two words. |
| Total | 66 | |

**Weak, 27 of 100.** Robin Example (FAKE).

| Line | Score | Why |
| --- | --- | --- |
| The corrected list | 3 | Two changes, no files named. |
| Settings and permissions | 5 | Copies the remarks of the old list. |
| What must not wait | 8 | Fourteen first things. Number one is a new server for 6,000 dollars, and the budget is 900. |
| Verdict, timeline and scope | 3 | "The old server ate the booklet." The change list shows that it was moved. |
| Limits and other explanations | 1 | None. |
| The letter | 6 | Two pages. Tells Mr. Ashby to switch everything off on Friday and doesn't mention the ticket sale. |
| My part | 1 | "All done by me." |
| Total | 27 | |

Kai can gain most with one evening: name the file behind each event, and replace each reason that would fit any office with one from a file.

## What this project doesn't show

It is a paper task. You didn't save evidence from a running machine, change a live router, work against a clock, or talk to a frightened customer. The files were handed to you, and in real work getting them is half the job. Don't claim those skills from this project. Claim what you did: reading settings and logs from three kinds of systems, deciding with reasons, and writing to somebody who is no technician.

## Before you publish

Publishing is your own choice. The reports count just as much on your own disk, in `~/capstone09/branch-office`, and the course uploads nothing. Your scores stay in your reports: nobody collects them.

If you publish, show the two reports, the corrected list and the letter. Leave out the `.locked` files, the folders whose names start with `model-`, and the name of your office folder together with its solution in one headline, so that the next learner still has the task. Say at the top that office, people, machines and logs are made up, and that the case comes from this course. Check that no path with your user name slipped in, no real name of a colleague or employer, and no comment of an editor or AI tool. The [portfolio playbook](00_Portfolio_Playbook.md) tells you how to build the page around it.

Don't call this an incident response or an audit of a real company. Say what it is: two reports and a letter on a made-up office, with reasons, on a date.
