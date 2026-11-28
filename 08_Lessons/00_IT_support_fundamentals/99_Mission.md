# Mission 0: Work a help desk queue: sort it, fix what level 1 can and hand the rest on with notes the next technician can use

Module 0: IT support fundamentals

## Briefing

It is your first full shift on Northstar Research's help desk. avega is on leave, and the queue below is yours from 08:00 to 12:00. Your team lead wants three things by the end of the shift: every ticket sorted with a category, a severity and an escalation level; the tickets worked in the right order; and notes good enough that the afternoon technician can pick up anything still open without calling anyone.

Nothing here needs a lab or a computer beyond the app. The skill is judgment and writing, and it is the work a level 1 technician does every day.

This Mission is a draft. It covers what Lessons 0.1 to 0.6 teach; a later session adds fresh data for each attempt.

## Before you start

This Mission applies [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1): Northstar's categories, severity table, escalation levels, the ticket fields from CompTIA's A+ objective 4.1, and the password reset rule. Tasks 7 and 8 apply [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2) (the six steps, the time box and when to escalate) and [Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3) (the symptoms table and the safety rules). Tasks 9 to 11 apply [Accounts, passwords and access requests](00-04_account-support.md) (Lesson 0.4) (verify first, read the account, the 4740 event, approvals and end dates), [Windows support tools](00-05_windows-support-tools.md) (Lesson 0.5) (the System log, Task Manager, and checks before repairs) and [Network problems from the help desk chair](00-06_help-desk-network.md) (Lesson 0.6) (scope first and the order of checks).

Keep the lesson's three tables open beside you. Write your answers in a text file named `mission0.txt`. When you finish, put it in this Mission's hand-in folder, `06_My_Work\00_IT_support_fundamentals`.

All people, devices and tickets are made up.

## Your tasks

The queue at 08:00:

| # | Arrived | From | What they wrote |
|---|---|---|---|
| 1 | 07:40 | wgarcia | Outlook keeps asking for my password, I typed it 3 times |
| 2 | 07:44 | Reception | Main lobby screen showing "no signal" |
| 3 | 07:47 | hsato | Got a text from "Northstar IT" saying my account expires today, link to renew |
| 4 | 07:50 | Lab 2 (8 people) | Lab 2 Wi-Fi down since 07:30, the wired bench PCs still work |
| 5 | 07:53 | pmorris | Need Visio installed for a project starting next month |
| 6 | 07:55 | ekowalski | Laptop won't turn on at all, presentation to a client at 10:00 |
| 7 | 07:58 | Caller | Says he is the IT director, locked out, wants the reset code read out over the phone |
| 8 | 07:59 | Payroll (5 people) | Payroll application shows "database connection failed", payroll runs today |

1. **Sort the queue.** For each ticket, write its category, severity and escalation level, using Northstar's tables from Lesson 0.1. Give a one-line reason for each severity.
2. **Order the work.** List the eight tickets in the order you would work them. Where two tickets share a severity, say how you broke the tie.
3. **Handle the security tickets.** For each ticket you put in the Security category, write the first steps you give the person (if any) and what you hand to the security team.
4. **Apply the reset rule.** For ticket 7, write exactly what you do and don't do, and why.
5. **Write one full ticket.** Ticket 1 turns out to be this: wgarcia changed her password on Friday; her phone still has the old one saved in its mail app; the account locked at 07:39 after five failures from her phone; her laptop signs in fine. You told her how to update the password on the phone at 08:20, she did it at 08:25, and the lockouts stopped. Write ticket 1 in full, with every field from the lesson, two or more dated progress notes and a resolution.
6. **Hand over.** It is 12:00. Ticket 4 is still open: level 2 found the Lab 2 access point offline after a power cut and is waiting for a replacement power adapter. Write the handover note the afternoon technician needs.
7. **Work ticket 2 with the method.** Here is what you find, in the order you find it: the lobby screen is on and shows "No signal" on every input; the small media player behind it, which feeds the screen, has no lights at all; its power adapter is plugged into a power strip under the reception desk, and the strip's switch is off; reception says the cleaners were in last night. Write ticket 2's notes as the six steps: what you identified, at least two theories with the most obvious first, the test that confirmed one, the fix, what you checked to verify it, one preventive measure, and the resolution.
8. **Work ticket 6, then stop.** ekowalski's laptop shows no lights when the power button is pressed. Plugged in, the adapter's own light stays off. With a spare adapter from the store room the laptop charges and starts at 08:40. Write (a) the level 1 checks you made, in order, with the lesson rule behind each, and what happens to the old adapter. Then, at 08:45, ekowalski mentions that the case near the touchpad has started to bulge. Write (b) what you tell ekowalski to do right now, what you do and don't do, the category, severity and escalation level, and how the 10:00 presentation still goes ahead.

9. **Ticket 1's lockout comes back.** At 10:40 wgarcia is locked out again. The domain controller shows LockedOut True, BadLogonCount 5, and a 4740 event at 10:38 with Caller Computer Name NS-LT-0412. wgarcia's laptop is NS-LT-0388; nobody on the asset list has NS-LT-0412. At 10:45 a message arrives from wgarcia's manager: "Please give wgarcia read access to the Payroll-Archive folder until the audit ends on June 30." Write (a) what you do about the lockout and why, with the category and severity, and (b) how you handle the access request: who must approve, how you grant it, and the end date you would record.
10. **Work ticket 5's PC.** Before installing Visio, you look at pmorris's PC, which pmorris says has been "really slow since Monday". You find: Task Manager's Startup apps lists an app named "UpdaterSvc" with publisher blank, Enabled, High impact, that pmorris doesn't recognize; the System log filtered to levels 1 and 2 shows a disk error every few minutes since Monday; `sfc /verifyonly` says "Windows Resource Protection did not find any integrity violations." Write your progress notes in order: what each finding rules in or out, what you do and don't do about UpdaterSvc, and who gets the ticket next.
11. **Work ticket 4's evidence.** Before level 2 found the power cut, one Lab 2 technician sent this from a bench PC on Wi-Fi: `ipconfig /all` shows IPv4 address 169.254.77.21, no default gateway, no DNS server; the wired bench PCs work. Write which layer failed, what it means, and the evidence line for the handover note in task 6.

## What to hand in

One file, `mission0.txt`, in `06_My_Work\00_IT_support_fundamentals`, with:

- Task 1: eight lines, each with the ticket number, category, severity, escalation level and reason.
- Task 2: the eight ticket numbers in order, with your tie-break rule.
- Tasks 3 and 4: a short paragraph for each ticket they cover.
- Task 5: ticket 1 written out in full.
- Task 6: the handover note.
- Task 7: ticket 2's notes as the six steps.
- Task 8: parts (a) and (b).
- Tasks 9 to 11: a short paragraph or set of notes for each.

## Check your work

Compare your answers with these points. Your wording will differ; the decisions should not.

- Tickets 3 and 7 are Security, S1, straight to the security team. Ticket 3 is a phishing attempt by text message (Module 12 names the kinds): tell hsato not to tap the link, and to tell the help desk at once if they already did. Ticket 7 is the password reset rule: no code read out over the phone, call back on the director's number in the staff directory, and record the number the caller used.
- Ticket 8 is S1 (five people blocked, and payroll is due today), Software, level 2. Ticket 4 is Network and S3, because the wired bench PCs are a workaround, so it goes to level 1 first and then level 2.
- Ticket 6 is Hardware, S2 (one person fully blocked, a deadline at 10:00), level 1: the usual first step is a loan laptop so the presentation can go ahead while the broken one is fixed.
- Ticket 1 is Account and access, S2 if she can't work, S3 if the laptop signs in (it does), level 1. Ticket 2 is Hardware, S3, level 1. Ticket 5 is a Request, S4, level 1.
- A reasonable order: 3 and 7 (Security, S1), then 8 (S1), then 6 (S2), then 1 (it turned out to have a workaround), 4 and 2 (S3), then 5 (S4). A tie between same-severity tickets goes to the one that arrived first unless one has a deadline or is a security issue.
- Ticket 1 has user and device fields, Account and access, a severity with its reason, an issue description that says what happened, the exact message, when it started and what changed (the Friday password change), dated notes at 08:20 and 08:25, and a resolution naming the cause (old password saved on the phone) and the fix.
- The handover note says what is open, what level 2 found, what it is waiting for, who to contact and what Lab 2 can do in the meantime (the wired PCs).
- Task 7 follows the six steps in order. Identify: "No signal" on every input, player has no lights, since the cleaners' visit. Theories, obvious first: the player has no power (strip switched off, adapter unplugged), then a loose video cable, then a failed player. The test: the strip's switch is off, so the player's lights are the check; switch the strip on and change nothing else. Fix: strip on (a one-device change level 1 may make). Verify: the player boots, the screen shows the lobby content on the right input, and nothing else on that strip (for example a reception phone charger) lost power. Preventive measure: label or cover the strip's switch, or ask facilities to tell the cleaners. Resolution: cause (strip switched off overnight), fix and the lesson learned.
- Task 8 (a): the outlet and cable checked, the adapter's light checked (off), a known-good adapter tried as a one-change test, and the laptop started. The sources are Dell's no-POST and safety guidance in Lesson 0.3: check the power connection and the adapter's light; an adapter whose light doesn't come on is disconnected and inspected, and a damaged one isn't used. The old adapter is labeled faulty and goes to level 2 for replacement or recycling, not back into the store room.
- Task 8 (b): a swollen battery is a stop-now symptom. ekowalski stops using the laptop and unplugs it; nobody presses, punctures, pries or charges it. Hardware, S2 (one person fully blocked, a deadline at 10:00), level 2 at once. The presentation goes ahead on a loan laptop, as in task 1's sort; whether anything is copied off the damaged laptop is level 2's decision.

- Task 9 (a): don't just unlock. The lockout came from a computer that isn't wgarcia's and isn't on the asset list: a possible attack. Security, S1, to the security team with the 4740 details (time, account, Caller Computer Name); wgarcia stays locked until the security team says otherwise, and you tell wgarcia what happens next. (b): the manager's message isn't enough on its own: Northstar needs the manager and the owner of Payroll-Archive to approve in the ticket. Grant read through the folder's read group, not directly, and record the end date as July 1 (in the lab an end date took effect at the start of the given day), with a follow-up to remove the membership.
- Task 10: Startup apps shows UpdaterSvc as a theory for "slow", but an unknown startup item with no publisher is a possible security issue: write down its name, status and impact, don't disable or delete it, and hand it to the security team. The repeated disk errors point at the disk (Lesson 0.3's symptoms; chkdsk /scan or the drive's health is level 2's), and sfc's clean result rules out damaged system files. Visio waits until the PC is cleared.
- Task 11: the address layer failed. A 169.254 address is APIPA: the PC asked for an address by DHCP and nobody answered, which fits the Lab 2 access point being without power. Evidence line: "Bench PC on Lab 2 Wi-Fi: IPv4 169.254.77.21, no gateway, no DNS (APIPA, no DHCP answer); wired bench PCs fine."

## If your computer can't run a VM

Nothing in this Mission needs a VM or any software beyond the app and a text editor.

---

[Module 0 overview](00_Module_overview.md)
