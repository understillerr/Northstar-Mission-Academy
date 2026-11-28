# Mission 0: Work a help desk queue: sort it, fix what level 1 can and hand the rest on with notes the next technician can use

Module 0: IT support fundamentals

## Briefing

It is your first full shift on Northstar Research's help desk. avega is on leave, and the queue below is yours from 08:00 to 12:00. Your team lead wants three things by the end of the shift: every ticket sorted with a category, a severity and an escalation level; the tickets worked in the right order; and notes good enough that the afternoon technician can pick up anything still open without calling anyone.

Nothing here needs a lab or a computer beyond the app. The skill is judgment and writing, and it is the work a level 1 technician does every day.

This Mission is a draft. It covers what Lesson 0.1 teaches. Later lessons in Module 0 (the troubleshooting method, hardware, accounts, Windows tools and network problems) will add tasks to it.

## Before you start

This Mission applies [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1): Northstar's categories, severity table, escalation levels, the ticket fields from CompTIA's A+ objective 4.1, and the password reset rule.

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

## What to hand in

One file, `mission0.txt`, in `06_My_Work\00_IT_support_fundamentals`, with:

- Task 1: eight lines, each with the ticket number, category, severity, escalation level and reason.
- Task 2: the eight ticket numbers in order, with your tie-break rule.
- Tasks 3 and 4: a short paragraph for each ticket they cover.
- Task 5: ticket 1 written out in full.
- Task 6: the handover note.

## Check your work

Compare your answers with these points. Your wording will differ; the decisions should not.

- Tickets 3 and 7 are Security, S1, straight to the security team. Ticket 3 is a phishing attempt by text message (Module 12 names the kinds): tell hsato not to tap the link, and to tell the help desk at once if they already did. Ticket 7 is the password reset rule: no code read out over the phone, call back on the director's number in the staff directory, and record the number the caller used.
- Ticket 8 is S1 (five people blocked, and payroll is due today), Software, level 2. Ticket 4 is Network and S3, because the wired bench PCs are a workaround, so it goes to level 1 first and then level 2.
- Ticket 6 is Hardware, S2 (one person fully blocked, a deadline at 10:00), level 1: the usual first step is a loan laptop so the presentation can go ahead while the broken one is fixed.
- Ticket 1 is Account and access, S2 if she can't work, S3 if the laptop signs in (it does), level 1. Ticket 2 is Hardware, S3, level 1. Ticket 5 is a Request, S4, level 1.
- A reasonable order: 3 and 7 (Security, S1), then 8 (S1), then 6 (S2), then 1 (it turned out to have a workaround), 4 and 2 (S3), then 5 (S4). A tie between same-severity tickets goes to the one that arrived first unless one has a deadline or is a security issue.
- Ticket 1 has user and device fields, Account and access, a severity with its reason, an issue description that says what happened, the exact message, when it started and what changed (the Friday password change), dated notes at 08:20 and 08:25, and a resolution naming the cause (old password saved on the phone) and the fix.
- The handover note says what is open, what level 2 found, what it is waiting for, who to contact and what Lab 2 can do in the meantime (the wired PCs).

## If your computer can't run a VM

Nothing in this Mission needs a VM or any software beyond the app and a text editor.

---

[Module 0 overview](00_Module_overview.md)
