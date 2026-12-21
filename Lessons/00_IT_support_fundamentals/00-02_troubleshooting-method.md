# Lesson 0.2: A troubleshooting method

Module 0: IT support fundamentals · about 60 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

A help desk technician spends most of the day being told that something doesn't work. Some problems are solved in two minutes, some take a week, and a few turn out to be something else entirely. What separates a good technician from a lucky one is not knowing every answer. It is having a method that works on problems you have never seen before, and a ticket at the end that shows what you did.

CompTIA's A+ objectives for Core 1 (220-1201) print a six-step **troubleshooting methodology**, an ordered set of steps for solving problems, near the front of the document. CompTIA says plainly where the method stands: the experts who built the exam judged it an effective best practice for new technicians, but decided not to test it. It appears as part of the "competency standard", not as an exam objective, and CompTIA encourages training programs for people heading into their first IT job to teach it anyway. In the previous series (220-1101) the same method was objective 5.1, with more detail under each step. This lesson teaches the current six steps and borrows the useful detail from the older version, labeled as such.

The method matters for security work too. A security analyst investigating an alert follows the same arc: work out what is actually happening, list the explanations, test them, act, check the action worked and write it down. Learning the shape at the help desk, on printers and monitors, makes it automatic before the stakes go up.

## Before you start

This lesson builds on [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1): Northstar's categories, severity table, escalation levels and ticket fields. It needs no lab. The Try it parts are written answers you check against the answers at the end of the lesson.

The thinking behind the first three steps (pinning down the question, reproducing the problem, listing competing explanations and testing one thing at a time) has its own lesson in Module 1, [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5). This lesson doesn't teach that reasoning again. It shows the procedure a help desk wraps around it, and you can read the two lessons in either order.

As in [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1), Northstar Research, its people, its tickets and its rules are made up. Where this lesson states a Northstar rule (for example, how long level 1 works on a ticket before escalating), it is an invented example of the kind of rule real help desks write, not a standard.

## What you'll be able to do

- List the six steps of CompTIA's troubleshooting methodology in order and say what each one produces.
- Start with the obvious causes, and research before guessing.
- Turn a failed test into the right next move: a new theory or an escalation.
- Verify a fix fully and add a preventive measure where one fits.
- Know when to stop troubleshooting: when a time limit is reached, when a change needs approval, and when the problem may be a security issue.

## The six steps of the troubleshooting method

### The problem

Kosei, on Northstar's help desk, gets this ticket at 09:10: "Since I moved to desk 4-12 this morning my right-hand monitor stays black." The tempting move is to try things: restart the laptop, reinstall the display driver, swap the monitor. Any of those might work. None of them tells Kosei why it broke, and if the third thing fixes it, Kosei won't know whether the first two did something too. A method gives the work an order.

### The steps

These are the six steps exactly as CompTIA's A+ Core 1 (220-1201) document lists them:

1. Identify the problem.
2. Establish a theory of probable cause (question the obvious). Research the knowledge base or the internet, if applicable.
3. Test the theory to determine the cause.
4. Establish a plan of action to resolve the problem and implement the solution.
5. Verify full system functionality and, if applicable, implement preventive measures.
6. Document findings and lessons learned, actions, and outcomes.

Each step produces something you can point to:

| Step | What you do | What it produces |
|---|---|---|
| 1 Identify | Ask questions, read any error message, find out what changed, see the problem yourself if you can | A clear issue description (the five questions from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1)) |
| 2 Theory | List the likely causes, obvious ones first; search the knowledge base | A short list of theories, each one testable |
| 3 Test | Check one theory at a time without changing anything else | A confirmed cause, or a theory ruled out |
| 4 Plan and act | Decide the fix, check it is allowed and safe, then do it | The change, made once |
| 5 Verify | Check everything the user needs works, not just the part that broke; prevent a repeat | A confirmed fix, and sometimes a preventive measure |
| 6 Document | Write what you found, what you did and what you learned | Progress notes, a resolution and maybe a knowledge base article |

### Identify the problem

Step 1 is where most bad troubleshooting goes wrong, because it feels like a delay. It isn't. The five questions from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) (what the person was trying to do, what happened instead, the exact error, when it started, what changed since it last worked) are step 1. The older A+ series spelled out two more parts of it. First, gather information from the user and find out what the user changed. Second, ask about changes around them, in the environment or the infrastructure. A desk move, a new dock, a Windows update last night or a power cut in the building all count.

If you can, see the problem yourself. *Reasoning from evidence* calls this reproducing it, and explains why a problem you have watched happen is so much easier to work on than one you have only been told about.

### A theory of probable cause, and "question the obvious"

A **theory of probable cause** is your best explanation of what is causing the problem, specific enough to test. "Something with the display" is not a theory. "The monitor is set to the wrong input" is.

CompTIA's wording adds a reminder in brackets: **question the obvious**. Most help desk problems have plain causes. A cable is loose, the device is off, the wrong input is selected, the user is on the wrong Wi-Fi network. Experienced technicians check these first, not because users are careless but because these checks are fast and they are right often enough. Asking about the obvious isn't an insult; how you ask is a communication skill, and "Could you check the cable is pushed all the way in at both ends? They work loose" lands better than "Is it plugged in?"

The same step tells you to research the knowledge base or the internet. The knowledge base articles from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) exist so that a problem solved once is solved in minutes the next time. Search before guessing.

Write the theories down, obvious ones first. *Reasoning from evidence* explains why you list several (competing hypotheses) rather than chasing the first one that comes to mind.

### Test, plan, verify, document

**Step 3, test.** Check one theory without changing anything else, so a result points at that theory. If the test confirms it, move on to the fix. If it doesn't, the older A+ wording gives the two ways forward: establish a new theory, or escalate. The second section of this lesson covers when to choose which.

**Step 4, plan and act.** A **plan of action** says what you will change, how you'll undo it if it goes wrong and whether you are allowed to make it. On one user's monitor, the plan is a sentence. On anything shared, it is a change request (the next section). The older A+ series added one more point here: refer to the vendor's instructions.

**Step 5, verify.** "Full system functionality" means checking everything the user needs, not only the thing that broke. Fixing the monitor but leaving the dock's network port dead is not done. Then ask whether a **preventive measure** fits: a step that stops the same problem happening again, such as adding a check to a checklist or a label to a cable.

**Step 6, document.** Write the progress notes and resolution from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1). CompTIA's current wording asks for findings and **lessons learned**, not just the fix: what would make the next case like this faster.

### Worked example: the black monitor at desk 4-12

Here is Kosei's ticket worked through the six steps.

**1 Identify.** Kosei calls the user, Lena Novak (`lnovak`), and asks the five questions. Lena was starting the day's work. The left monitor works; the right one lights up, shows "No signal" for a few seconds, then goes dark. It started this morning, the first time Lena used desk 4-12. What changed: the desk, and so the dock and both monitors. Kosei connects to the laptop remotely (Northstar's help desk tool, made up for this course) and sees that Windows detects only one external display. Scope: one desk, one monitor, since the move.

**2 Theory.** Kosei searches Northstar's knowledge base for "desk 4" and "second monitor": nothing. Kosei writes three theories, obvious first:

| Theory | If true, we'd expect |
|---|---|
| T1 The right monitor is set to the wrong input | The monitor shows "No signal" (it does); choosing the right input fixes it |
| T2 The right monitor's cable is loose or in the wrong place | Following the cable finds a loose or wrong end |
| T3 The dock can't drive a second monitor the way it is connected | Both cables in place and the right input selected, but still no picture |

CompTIA's Core 1 objectives list both "incorrect input source" and "physical cabling issues" among the common display symptoms, which is why T1 and T2 come first.

**3 Test.** Kosei asks Lena to press the input button on the right monitor and step through each input. "No signal" on every one. T1 is ruled out; nothing else was changed. Kosei asks Lena to follow the right monitor's cable from the back of the monitor. It is pushed in at the monitor, but its other end lies loose behind the desk: whoever used the desk last unplugged it. T2 confirmed.

**4 Plan and act.** The plan: plug the loose end into the dock's free video port, the one the left monitor's cable doesn't use. It is a one-user, easily undone change, which Northstar lets level 1 make without approval. Lena plugs it in.

**5 Verify.** The right monitor shows the desktop. Kosei checks the rest: Windows now detects two external displays, they are in the right order (Lena drags a window from left to right and it moves the expected way), and the dock's network and keyboard still work. Preventive measure: Kosei asks the facilities team, who prepare desks for moves, to add "both monitor cables seated at the dock" to their desk-move checklist.

**6 Document.** The resolution reads: "Right monitor cable unplugged at the dock after desk 4-12 was cleared. Reseated in the dock's second video port; both displays detected and arranged correctly; dock network and USB checked. Facilities asked to add a cable check to the desk-move checklist." The lesson learned is the checklist line: the next move to a cleared desk won't produce this ticket.

The whole ticket took about ten minutes. Most of that was step 1, and it is why steps 2 to 4 went quickly.

### Check your understanding

1. What are the six steps, in order?
2. Why does Kosei check the monitor's input before anything else?
3. In step 5, Kosei checks the dock's network and keyboard as well as the monitor. Why?

## Using the method at the help desk: limits, changes and escalation

### The problem

The method doesn't say how long to keep going. A technician who has tested four theories in an hour and is reaching for a fifth is often stuck, and the user is still not working. The method also says nothing about whose permission you need, or what to do when a theory is "someone else is using this account". A help desk adds its own rules around the six steps.

### New theory or escalate

When a test doesn't confirm your theory, step 3 gives two choices: a new theory, or escalate. Choosing well is most of what makes level 1 fast.

Choose a new theory when you still have untested theories that level 1 can test, and time left. Escalate when the remaining theories need skills, access or tools level 1 doesn't have (opening a laptop, server access, a vendor), or when you have run out of time.

Many help desks write the time limit down. A **time box** is a fixed amount of working time for a task, after which you stop and change course whatever the state. Northstar's rule (made up for this course): level 1 works an S2 or S3 ticket for up to 30 minutes of hands-on time, then escalates with notes; S1 tickets go to their level at once, as [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) says. A time box is not a failure line. It stops one stubborn ticket from eating the queue, and it brings in someone with more tools while the trail is fresh.

An escalation is only as good as its notes. The six steps are a ready-made escalation note: what you identified, the theories you tested and how each came out, what you didn't get to and why. Level 2 should be able to start at the next untested theory, not at step 1.

![The six troubleshooting steps in a row: identify, theory, test, plan and act, verify, document. A confirmed test goes on to step 4. A test that fails leads either back to a new theory, when level 1 still has theories it can test and time left, or to escalation with notes when it lacks the skills, access or tools, or the 30-minute time box has run out.](assets/00-02-six-steps.svg)

### One change at a time, and changes that need permission

Testing one thing at a time is what makes a result mean something. *Reasoning from evidence* calls it a controlled test and explains it properly. At the help desk the rule is simple: if you change two things and the problem goes away, you don't know which one fixed it, and you can't write a useful resolution.

Some fixes are not yours to make alone. The older A+ series said to "always consider corporate policies, procedures, and impacts before implementing changes", and to perform backups before making changes where that applies. In practice:

- A change to one user's device that can be undone easily (reseating a cable, clearing a stuck print job) is usually level 1's to make.
- A change that could lose data (reinstalling an application, resetting a profile, reimaging a laptop) needs the user's files backed up first.
- A change to anything shared (a server, a network setting, a group policy, a printer everyone uses) goes through change control, the approval process Module 13 teaches in [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6). Level 1 writes the request and escalates; it doesn't make the change.

### When the method stops: possible security issues

One theory changes everything. If at any point a theory is "this might be an attack" (an account signing in from somewhere it shouldn't, a program the user didn't install, files renamed with a strange extension), stop troubleshooting. Don't test that theory by poking at the machine. [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1)'s rule applies: record what you saw, give the user Northstar's first steps, and hand the ticket to the security team at once. *Reasoning from evidence* explains why: tests such as restarting, reinstalling or deleting can destroy the evidence the security team needs.

This is the one place where the six steps deliberately stop at step 2.

### Worked example: Ravi Patel's laptop shuts itself off

**1 Identify.** The ticket from Ravi Patel (`rpatel`) says: "Laptop turned itself off three times this week." Kosei asks the five questions. Each time was in the afternoon, during a video call. There was no error and no blue screen; the screen went black and the laptop was off. It started last week. Ravi mentions the underside is "really hot" before it happens. What changed: nothing Ravi knows of. The laptop sits on a soft fabric laptop bag on the desk "to raise it up".

**2 Theory.** Knowledge base search for "shuts off" and "hot": one article about a docking station firmware update, not this model. Kosei's theories, obvious first:

| Theory | If true, we'd expect |
|---|---|
| T1 Overheating because the vents are blocked | Shutdowns stop when the laptop sits on a hard surface |
| T2 Overheating because the cooling inside has failed | Shutdowns continue on a hard surface; the laptop stays hot |
| T3 A recent update causes the shutdowns | An update installed just before the first shutdown |

CompTIA lists "overheating" and "random shutdown" together among the common symptoms for motherboard, CPU and power problems. Dell's safety guidance warns that blocking air vents can cause overheating, and says to keep equipment off soft surfaces such as beds, sofas and carpets because they restrict airflow. A fabric bag under the vents is the obvious first theory.

**3 Test.** Kosei asks Ravi to put the laptop straight on the desk for the rest of the week and to report any shutdown. Next afternoon, during a call, it shuts off again. T1 is not confirmed. Kosei checks the update history: the last update was three weeks ago, before the problem started. T3 is not supported. That leaves T2, and testing it means opening the laptop, which Northstar keeps for level 2. Kosei has also used about 30 minutes of hands-on time.

**Escalate.** Kosei escalates to level 2 with this note: "Random shutdowns during afternoon video calls since last week, underside very hot first. T1 blocked vents: laptop moved off fabric bag onto desk, shut down again next day. T3 update: last update 3 weeks ago, before first shutdown. Not tested: internal cooling (needs the case open). User can work on a loan laptop if needed."

**Level 2's result and step 6.** Level 2 opens the laptop and finds the fan doesn't spin. The laptop is under warranty, so the repair goes to the vendor (level 3). The resolution: "Fan failed; replaced under warranty by vendor. Shutdowns stopped." The lessons learned line Kosei adds to the knowledge base: "Random shutdowns with a hot underside that continue on a hard surface: escalate to level 2 for a cooling check; don't keep testing at level 1."

Notice what the method did. Kosei's first theory was wrong, and that was fine: it was the fastest one to test, and ruling it out made the escalation note sharper.

### Check your understanding

4. A test doesn't confirm your theory. What are your two choices, and what decides between them?
5. Why should level 1 not reimage a laptop as a test, even if it would probably fix the problem?
6. You are testing theories on a slow laptop and find a program running that the user says they never installed. What do you do?

## Common mistakes

**Skipping step 1.** Jumping to fixes before you know what is happening. A few questions save most of the time.

**Not questioning the obvious.** Spending twenty minutes on drivers before checking the cable or the input. Obvious causes are cheap to test and often right.

**Calling it fixed too early.** Checking only the part that broke, or writing only "fixed". Verify everything the user needs, then write the cause, the fix and the lesson learned.

**Testing past the time box.** Trying a fifth and sixth theory alone instead of escalating with good notes.

**Troubleshooting a possible attack.** Restarting, reinstalling or "cleaning up" a machine that may be compromised destroys evidence. Stop and hand it to the security team.

## Try it

This exercise takes about 30 minutes. It needs no lab: write your answers in a notebook or a text file, then compare them with the Try it answers at the end of the lesson. Use Northstar's rules from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) and this lesson.

**Part 1: Label the steps**

Purpose: recognize each step of the method in real ticket notes.

Do: these notes from one ticket are out of order. Write the step number (1 to 6) for each, then put them in order.

- A. "Asked the user to print a test page from Notepad: it printed. Printing from the finance app still fails."
- B. "Resolution: finance app's saved printer pointed at the old print server. Changed it to the new one; KB article written."
- C. "User says nothing from the finance app has printed since Monday; Word prints fine. Error: 'Printer not found'."
- D. "Printed from the finance app, Word and Notepad; all three printed. User confirmed the morning report prints."
- E. "Theories: finance app has its own saved printer setting; printer offline; user's permissions changed."
- F. "Changed the finance app's printer setting to the new print server, nothing else."

Expected: six labels and the notes in order.

If it differs: re-read the "What it produces" column of the steps table. Each note produces one of those things.

**Part 2: Write theories and tests**

Purpose: put obvious causes first and design tests that change one thing.

Do: a ticket says "My laptop has no internet at home since this morning. My phone on the same Wi-Fi works." Write three theories, most obvious first, and for each one a test the user can do that changes only one thing.

Expected: three theories in a sensible order, each with a single-change test.

If it differs: check that each test can come out differently depending on whether the theory is true, and that no test changes two things.

**Part 3: Continue, escalate or hand over**

Purpose: decide what to do after a test, using Northstar's rules.

Do: for each situation, write "new theory", "escalate" or "hand to security", with one sentence of reason.

1. An S3 ticket. You have tested two theories in 15 minutes; one more theory is left that you can test from your desk.
2. An S2 ticket. You have used 30 minutes of hands-on time and your next theory needs the server's logs, which level 1 can't read.
3. A slow laptop. You find a scheduled task that downloads a file from an unknown internet address every hour. The user doesn't know what it is.

Expected: one decision per situation, with a reason that uses the rules.

If it differs: re-read "New theory or escalate" and "When the method stops".

## Summary

- CompTIA's A+ Core 1 (220-1201) document lists six steps: identify the problem; establish a theory of probable cause (question the obvious, research the knowledge base); test the theory; plan and implement the fix; verify full functionality and add preventive measures; document findings, lessons learned, actions and outcomes.
- In the 220-1200 series the method is part of CompTIA's competency standard, not a tested objective; in 220-1101 it was objective 5.1.
- Step 1 is the five questions from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1) plus seeing the problem yourself; the reasoning behind steps 1 to 3 is taught in *Reasoning from evidence*.
- Check obvious causes first: they are fast to test and often right.
- A failed test leads to a new theory or an escalation; a time box stops level 1 from testing alone for too long.
- Test one change at a time; back up before changes that could lose data, and send changes to shared systems through change control.
- A possible security issue stops the method: record, give first steps and hand the ticket to the security team.
- Verify everything the user needs, and write the cause, the fix and the lesson learned.

### Key terms

- **Troubleshooting methodology:** An ordered set of steps for solving problems, such as the six steps CompTIA lists for A+.
- **Theory of probable cause:** The technician's best explanation of what is causing a problem, specific enough to test.
- **Question the obvious:** Checking simple, common causes such as power, cables and settings before complex ones.
- **Plan of action:** The decided fix, with how to undo it and whether it is allowed, made before the change.
- **Preventive measure:** A step taken after a fix so the same problem doesn't happen again.
- **Lessons learned:** What a solved problem taught that will make the next one like it faster or prevent it.
- **Time box:** A fixed amount of working time for a task, after which you stop and change course.

## Check your answers

1. **Identify the problem; establish a theory of probable cause; test the theory; establish a plan of action and implement it; verify full system functionality and add preventive measures; document findings, actions and outcomes.**
2. **Because it is an obvious cause that is fast to check,** and CompTIA lists an incorrect input source among the common display symptoms. Question the obvious first.
3. **Because step 5 is full system functionality,** everything the user needs, not only the part that broke. Reseating cables at a dock could disturb its other connections.
4. **A new theory or escalate.** Choose a new theory when you have one level 1 can test and time left in the time box; escalate when the remaining theories need skills, access or tools you don't have, or the time box is used up.
5. **Because reimaging could lose the user's data and changes many things at once.** It needs a backup first and isn't a test: if it works, you still don't know the cause.
6. **Stop troubleshooting and hand it to the security team.** Record what you found, give the user Northstar's first steps and escalate at once; don't remove or test the program, because that can destroy evidence.

**Try it answers.**

1. Part 1: C is step 1 (identify: what happened, the error, when, what still works). E is step 2 (theories). A is step 3 (a test: printing works in general, so the problem is the finance app). F is step 4 (the change, made once). D is step 5 (verify: all three apps and the user's real task). B is step 6 (document the cause, the fix and the knowledge base article). In order: C, E, A, F, D, B.
2. Part 2: a reasonable answer, most obvious first: (1) the laptop is joined to a different network, such as a neighbor's or a phone hotspot (test: look at the network name the laptop is connected to and compare it with the phone's); (2) the laptop's Wi-Fi is off or in airplane mode (test: check the Wi-Fi and airplane mode setting, change nothing else); (3) something on the laptop changed since yesterday, such as an update or a VPN (test: ask what changed, and check whether the VPN is connected; disconnect it only after the first two tests). Your theories may differ. The order should put quick checks first, and each test should change at most one thing.
3. Part 3: (1) New theory: an S3 ticket, inside the 30-minute time box, with a theory level 1 can test. (2) Escalate: the time box is used up and the next test needs access level 1 doesn't have; send the notes so level 2 starts at the server's logs. (3) Hand to security: an unknown scheduled download from the internet is a possible security issue, so stop, record it, don't delete it, and send it to the security team at once.

## Sources and further reading

Sources and facts checked as of November 27, 2026. Northstar's people, tickets, remote help desk tool, time box, approval rules and knowledge base entries in this lesson are made up for this course.

- CompTIA, [A+ 220-1201 V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/34be017cb73211ef8985a6f347fbf652) (Exam Objectives Document Version 4.0, on CompTIA's file host): the "Troubleshooting methodology knowledge" section (the six steps; deemed a best practice, not included in the exam, part of the competency standard; training institutions encouraged to teach it); objective 5.1 common symptoms (overheating, random shutdown); objective 5.3 common symptoms (incorrect input source, physical cabling issues).
- CompTIA, [A+ Core 1 220-1101 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/355f5fccb73211ef995fea59e01d0905) (Exam Objectives Version 1.0, the previous series): objective 5.1 "apply the best practice methodology to resolve problems", with its sub-points (consider corporate policies, procedures and impacts before changes; gather information and identify user changes; perform backups before making changes; inquire about environmental or infrastructure changes; if the theory is not confirmed, re-establish a new theory or escalate; refer to the vendor's instructions).
- Dell, [Electrical Safety for Dell Product Repair: ESD Protection and Precautions](https://www.dell.com/support/kbdoc/en-us/000137973/esd) (article 000137973): blocking air vents can cause overheating; keep equipment off soft surfaces such as beds, sofas and carpets, which restrict airflow.

---

Previous: [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1)

[Module 0 overview](00_Module_overview.md)

Next: [Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3)
