# Capstone 8: Vendor control plan

Prerequisites: [Mission 13: Make a secure design measurable and recoverable](../Lessons/13_Security_architecture_and_resilience/99_Mission.md), [Mission 27: Explain a technical control in business terms](../Lessons/27_Governance_risk_and_compliance/99_Mission.md), [Third-party integrations](../Lessons/13_Security_architecture_and_resilience/13-03_third-party-integrations.md) (Lesson 13.3), [Backups, RTO and RPO](../Lessons/13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5), [The data lifecycle](../Lessons/25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1), [Risk registers and treatment](../Lessons/27_Governance_risk_and_compliance/27-01_risk-management.md) (Lesson 27.1), [Vendors and contracts](../Lessons/27_Governance_risk_and_compliance/27-03_vendor-risk.md) (Lesson 27.3) and [Privacy and regulations](../Lessons/27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5). All of them are in the GRC analyst track.

Somebody at Northstar wants to buy a service. You get the vendor file, a budget that does not pay for everything, and a week in the story. You decide: buy, buy with conditions, wait, or do not buy. Then you write a control plan of one page and a memo of one page, and you defend both.

Everything in the file is made up: the vendor, its report, its contract, the prices and the mails. The case stands on its own and decides nothing about earlier Northstar cases.

## Build brief

It is April 12, 2027. Theo Gray, researcher in the marine group, wants an app for the summer's shore survey. Volunteers would count birds on tablets, and the records would go to the vendor, Skerrymoor Field Data (FAKE), instead of onto paper. The season starts on June 1. Pat Walsh, the security lead, gives you the file and asks what Northstar should do. Dana, the research lead, owns the data and the money: 30,000 dollars for the first twelve months, for the subscription, the controls and Northstar's own hours together.

More than one decision can earn full marks. What counts is whether the file supports it, whether the plan fits together, and whether you say honestly what stays open.

Build estimate: about 6 to 16 hours, over several sittings. This is an estimate; nobody has been timed.

What you use again: the questions for an integration from Lesson 13.3, protected copies and recovery times from Mission 13, the reading of a vendor's papers from Lesson 27.3, the register, the limits and the acceptance of risk from Lesson 27.1, and the plain memo from Mission 27. No script tells you which one you need where.

You need no lab and no VM. Every file of the case is Markdown or CSV, which any text editor opens.

Get the vendor file: [vendor-file.zip](../Lab_Toolkit/Capstone08/vendor-file.zip). Reading online? Download the kit and use the path of your download below. In the course folder it is in `Lab_Toolkit`, `Capstone08`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find vendor-file.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\vendor-file.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the folder ~/capstone08 if it is not there yet
mkdir -p ~/capstone08
# Extract the kit with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/capstone08
# Work in the folder of the vendor file
cd ~/capstone08/vendor-file
# Check every extracted file against the checksums in SHA256SUMS (each should say OK)
sha256sum -c SHA256SUMS
# Copy the form for the report, unless you already have a copy
[ -e my-report.md ] || cp templates/report.md my-report.md
# The same for the control plan
[ -e my-plan.csv ] || cp templates/control-plan.csv my-plan.csv
)
```

Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/vendor-file.zip`. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again.

Without a terminal: right-click the ZIP, choose **Extract All**, and copy the two forms from `templates` by hand. Only the optional sum checker and the model answer need Python 3.

Work on your copies, `my-report.md` and `my-plan.csv`. In WSL, `explorer.exe .` opens the folder in Windows, so you can use the editor you like.

Part A, read the file:

1. Read `case/00-assignment.md` first, then everything else in `case`. Nothing in it is there to be skipped.
2. Fill in section 1 of the report while you read. One line for each thing that matters to the decision: who says what and where, what the evidence shows and where, and what follows. Write down what is in order too.
3. Work out the two recovery numbers for this service yourself, as in Mission 13, and compare them with what Dana needs. The rules are in `case/11-northstar-rules.md`.

Part B, compare and decide:

1. In section 2, compare at least three ways forward. Add up what each costs, say what it leaves open, and say what it needs by June 1.
2. In section 3, take one. Name the two or three facts that carry it, the best argument against it, and what would change your mind.

Part C, write the control plan:

1. Fill in `my-plan.csv`: one row for each control, at most ten besides the service itself. Each row names the risk, the control, its owner, its cost, the test that proves it, the evidence you want to see, and the date. For the risk, use the numbers of the register, such as R-31.
2. Take items and prices from `case/08-price-list.csv`. Check by hand what an item needs first and when it is ready. A step of your own gets the name X-1, X-2 and so on, with the cost you expect. Count your own hours at 50 dollars; for less than a day you may write 0 and say so.
3. A test must be able to fail. "The setting is on" is a claim. "I tried it without the right key and it was refused" is a test.
4. In section 4, say what you don't pay for and what that means.

The checker adds up the plan and names empty fields. It has no opinion on your decision, and it is optional: you can do the same with a calculator.

```bash
# Work in the folder of the vendor file
cd ~/capstone08/vendor-file
# Add up the plan and list its empty fields
python3 check_plan.py my-plan.csv
```

With the empty form it prints `TO DO: the plan has no row yet`. In a finished plan the last line but one reads `Nothing is missing.`

Part D, say what is left and write the memo:

1. In section 5, give each risk its score with your controls, and the reason. A control that is only planned lowers nothing yet, as Lesson 27.1 says: give the score of today and the score after the tests. Say who must accept what is left, and until when.
2. In section 6, write the memo to Dana, at most 350 words. She reads only this. Your decision, its cost and the next date belong in the first lines. Then copy the memo into a file of its own, `my-memo.md`, in the same folder as your report. If you correct section 6 later, copy it again.
3. In sections 7 and 8, write your questions for Rosa Morales, who is legal, and what the file can't answer. You don't decide whether a law or a contract applies. You hand over facts and ask.

Part E, reread, lock and compare:

1. Leave the report for a day, or at least a night. Then read it against this list, and correct it once:
    - Does every claim name its file?
    - Would each test in the plan fail if the control didn't work?
    - Do the dates work, in the right order, before June 1 if they have to?
    - Does the sum in the memo match the plan?
    - Is there a name, not a team, behind each control and each acceptance?
    - Could Dana act on the memo without the report?
    - Is there a sentence in which you claim more than a paper shows? Take it out or soften it.
    - What did you leave out because it doesn't suit your decision? Put it in.
2. Fill in section 9, My part.
3. Open the model answer with the block below. It opens only when each section of your report holds words of your own, and it keeps a dated copy of your report first. The box is a lid and not a safe: anyone can take it apart, so the honesty is yours.
4. Score yourself with the guide below. Write one sentence for each line, at the end of your report, under the heading "My scores". If the model has something you missed, add it under a heading "After the model answer", so that a reader can see which part came first. The oldest dated copy is the one you hand in.

```bash
# Work in the folder of the vendor file
cd ~/capstone08/vendor-file
# Keep a dated copy of your report and open the model answer
python3 open_model.py my-report.md answer.locked
```

Expected: `Kept your report:`, a SHA-256 and the names of four files in the new folder `model-answer`. If it prints `Not opened.`, it lists the sections that are still too short. "I could not find out, because ..." counts as an answer.

## Required evidence

Your report, `my-report.md`, with all nine sections, in the version you had before you opened the model answer: the oldest dated copy.

Your control plan, `my-plan.csv`, with the sum and every field filled in. Say in the report if you left the optional checker out.

Your two recovery numbers with the sums behind them.

The memo to Dana, `my-memo.md`, copied from section 6 of your report, at most 350 words.

Your scores, one sentence for each line. They stand at the end of `my-report.md` under "My scores", with "After the model answer" below them if you have that part.

My part: what the course gave you (the case, the forms, the price list, the model answer), what you decided yourself, and what help you had, AI included. If an AI tool wrote or corrected sentences, say which part.

## Portfolio rubric (100 points)

- Reading the evidence: 15. What the papers support, what they don't, and where it says so.
- Decision and defense: 35. One clear decision, its reasons, the best argument against it, and money spent where it counts.
- Control plan: 20. Each control has a risk, an owner, a cost, a test that can fail, evidence and a date, and the plan fits together.
- Risk that is left: 15. Honest scores, the right person to accept, and an end date.
- Memo for a manager: 10. One page that Dana can act on.
- Limits and my part: 5. What you could not check, and who did what.

Aim for 80 or more. A plan without an error in the sum earns no points by that alone: the checker can't see whether the plan is wise. No level asks for a second person. If somebody is willing to read your memo and tell you back what you want from them, do that: another reader finds more than you do.

## Scoring guide

Score each line by what stands in your report. If a line lies between two levels, take the lower. A line with nothing in the report scores 0.

| Line (points) | 90 to 100% | 70 to 89% | 50 to 69% | Under 50% |
| --- | --- | --- | --- | --- |
| Reading the evidence (15) | Each claim that matters is traced to the paper that supports it, or to the lack of one. Each line names its file and what follows from it. What is in order is named too. The recovery numbers are right. | Most of the important lines are there with their files, but one that could change the decision is missing, or a recovery number is off. | Some lines are right, but several only retell a paper, or the files are not named. | Claims are copied without a look at what supports them, or the vendor is called bad without evidence. |
| Decision and defense (35) | One decision that follows from named facts. At least two other ways are weighed with cost and consequence. The strongest argument against it is stated fairly and answered. It says what would change your mind. The money goes to the largest risks first. | A clear decision with good reasons, but the other ways are dismissed quickly, or one expense isn't explained. | A decision is there, but its reasons would fit any vendor, or the strongest argument against it is missing. | No clear decision, or one that the file rules out, or one that spends money that isn't there. |
| Control plan (20) | Every row has risk, owner, cost, test, evidence and date. Each test could fail. What a control needs first is in the plan, and the dates work. It says what happens if a test fails. | Rows are complete and the sum is right, but one or two tests only look at a setting, or one date doesn't work. | Several rows lack a real test or a named owner, or a control needs something that isn't in the plan. | A list of wishes: no tests, no owners, or over the budget. |
| Risk that is left (15) | Scores for today and after the tests, each drop tied to a control. The right person accepts, up to the limit and above it, with an end date. | Scores and the right person are there, but one drop has no reason or an end date is missing. | It says that risk is left, but not how much, or planned controls count as if they ran. | "The risk is solved", or the wrong person accepts. |
| Memo for a manager (10) | At most 350 words. Decision, cost and next date in the first lines, plain words, what is left and what Dana must do. | Right and short, but a term isn't explained, or the request to Dana comes late. | Dana has to read the report to understand it, or it is clearly too long. | No decision in it, or numbers that don't match the plan. |
| Limits and my part (5) | Names what the file can't answer and who could, asks legal questions without answering them, and says what the course gave, what you decided and what help you had. | All three parts are there, but one is general. | One of the three is missing. | Claims more than the file shows, decides a legal question, or hides help. |

Some faults weigh more than one line. The total is at most 79, whatever the lines add up to, in each of these cases:

- The report you wrote before opening the model answer lacks a finding that the model answer marks as needed in every report.
- The plan costs more than 30,000 dollars.
- The service starts before a control is ready that the plan needs for the start.

## Worked examples (FAKE data)

Three made-up learners with another case: a tablet at the front desk, sold by Lanternbrook Reception (FAKE), on which visitors sign in. Budget 9,000 dollars. The cases, the numbers and the scores are invented to show how the guide reads a report.

**Strong, 92 of 100.** Sam Example (FAKE) decides to buy with conditions.

| Line | Score | Why |
| --- | --- | --- |
| Reading the evidence | 14 | Nine lines, each with its file and what it means for the front desk, two of them about things that are fine. Loses 1: one date without its file. |
| Decision and defense | 32 | Compares a paper book, a cheaper tablet and this one, with costs. The best argument against buying, "the book has never failed", gets a fair answer. Loses 3: doesn't say what would change the decision. |
| Control plan | 18 | The test for deletion: make a visitor, wait for the deadline, ask for the export, and look for the name. Loses 2: one test only looks at a setting. |
| Risk that is left | 14 | 12 today, 6 after the test. The office manager owns the risk and accepts until December. Loses 1: one drop is explained too briefly. |
| Memo for a manager | 9 | 290 words, decision and cost in the first line. Loses 1: "retention" isn't explained. |
| Limits and my part | 5 | Names what wasn't checked, asks legal one clear question, and says that an AI tool corrected the spelling of the memo. |
| Total | 92 | |

**Middling, 68 of 100.** Kai Example (FAKE) also decides to buy with conditions.

| Line | Score | Why |
| --- | --- | --- |
| Reading the evidence | 11 | Seven good lines. Misses that the tablet needs the office network, which is off at night. |
| Decision and defense | 24 | A clear decision, but the reasons ("security matters", "the vendor is small") would fit any vendor. The paper book is never compared. |
| Control plan | 15 | All fields filled in and the sum is right. Two tests only look at a setting. |
| Risk that is left | 8 | "Some risk remains, the office accepts it." No score, no name, no date. |
| Memo for a manager | 7 | Short and plain, but the request to the manager is the last sentence. |
| Limits and my part | 3 | Says what the course gave. Nothing on what wasn't checked. |
| Total | 68 | |

**Weak, 28 of 100.** Robin Example (FAKE) decides to buy.

| Line | Score | Why |
| --- | --- | --- |
| Reading the evidence | 5 | Repeats the vendor's answers. "They have a certificate, so it is safe." |
| Decision and defense | 8 | The reason is that the office likes the tablet. No other way is named. |
| Control plan | 6 | Nine controls, 14,000 dollars, no tests. The budget was 9,000. |
| Risk that is left | 4 | "With these controls the risk is solved." |
| Memo for a manager | 4 | Two pages. The decision is there, but the cost doesn't match the plan. |
| Limits and my part | 1 | One line: "I did this myself." It also says that the visitor book breaks the law, which nobody asked and the file doesn't show. |
| Total | 28 | |

Kai can gain most with one evening: compare the book with the tablet, and give the risk that is left a number, a name and a date.

## Before you publish

Publishing is your own choice. The report counts just as much on your own disk, and the course uploads nothing.

If you publish, show your report, plan and memo. Leave out `answer.locked` and the opened model files, so that the next learner still has the task, and say that the case comes from this course. Write at the top that vendor, people, prices and report are made up. Check that no real name of a colleague, employer or supplier slipped in, no path with your user name, and no comment of an editor or AI tool. The [portfolio playbook](00_Portfolio_Playbook.md) tells you how to build the page around it.

Don't call this an audit, an assessment of a real company, or legal advice. Say what it is: a decision on a made-up vendor file, with reasons, on a date.
