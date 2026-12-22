# Lesson 0.1: The help desk and the support ticket

Module 0: IT support fundamentals · about 60 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

Most people who work in IT have sat at a help desk, and many security analysts started there. The help desk is the front door of an IT department: people call, chat, email or walk up when something stops working or when they need something new, such as an account, a laptop or access to a shared folder. Each of those contacts becomes a ticket, a written record that follows the problem until it is solved.

CompTIA's A+ certification, the usual first certification for help desk jobs, gives this its own objective. In the A+ Core 2 exam (220-1202), objective 4.1 asks you to "implement best practices associated with documentation and support systems information management", and the first thing it lists under that is ticketing systems. The Operational Procedures domain that holds it is 21 percent of the exam.

It matters for security too. A user who clicked a strange link, lost a laptop or got a call from someone pretending to be IT usually tells the help desk first, not the security team. If the technician files that as an ordinary password problem and puts it at the back of the queue, the security team hears about it hours late, or never. This lesson teaches you to sort incoming work, decide how urgent it is and where it goes, and write a ticket that the next person can act on without calling you.

## Before you start

This is the first lesson of Module 0, and it needs nothing from earlier lessons and no lab. You need only the app. The Try it parts are written answers that you check against the answers at the end of the lesson.

Northstar Research is the made-up company used across this course. In this module you work on its help desk. The people, the tickets and Northstar's severity and escalation rules are invented for teaching. Every organization writes its own rules, and the ones here show the usual shape, not a standard you will find word for word at a real employer.

## What you'll be able to do

- Name the information CompTIA's A+ objectives list for a ticket, and say why each piece is there.
- Sort incoming work into categories and give each ticket a severity using a written rule.
- Choose an escalation level and know which problems go straight to the security team.
- Rewrite a vague ticket into one another technician can act on: a clear issue description, progress notes and a resolution.
- Use the communication habits A+ lists: clarify, restate, set expectations and follow up.

## Help desk work: categories, severity and escalation levels

### The problem

It is 08:05 on a Monday at Northstar. Ana Vega (`avega`), the help desk technician on shift, has nine new tickets. One says "printer broken". One says "can't log in". One says "weird email, clicked it, now my screen flashed". They arrived in the order people happened to write, and that order has nothing to do with which one matters most. If Ana works them top to bottom, the clicked link waits behind the printer.

### What a help desk does

A **help desk** is the team that takes users' requests and problems, records them, solves what it can and hands on what it can't. Some organizations call it a service desk. The work falls into a few kinds:

- Something is broken: a laptop won't start, an application crashes, the Wi-Fi drops.
- Someone needs something: a new account, a software install, access to a folder, a replacement mouse.
- Someone has a question: how to set up an out-of-office reply, where a form lives.
- Something looks wrong: a strange email, a pop-up asking for a password, a lost device.

CompTIA's A+ objective 4.1 lists the pieces a ticketing system holds: user information, device information, a description of the issue, categories, severity, escalation levels, and clear, concise written communication, which it breaks into the issue description, progress notes and the issue resolution. This section covers categories, severity and escalation. The next section covers the writing.

### Categories

A ticket's **category** says what kind of problem it is, so the right person sees it and so the team can count what goes wrong most often. Northstar's help desk uses six:

| Category | Covers |
|---|---|
| Account and access | Sign-in problems, password resets, locked accounts, new access |
| Hardware | Laptops, monitors, docks, printers, phones |
| Software | Installs, crashes, updates, licensing |
| Network | Wi-Fi, VPN, slow or missing connections |
| Request | New equipment, new staff setup, moves, questions |
| Security | Suspicious email, clicked links, lost or stolen devices, anything that looks like an attack |

The category is a first guess, and it can change. "Can't log in" looks like Account and access, but if the account was locked because someone tried 400 passwords overnight, it belongs in Security.

### Severity

A ticket's **severity** says how urgent it is, so the queue is worked in the right order. A good severity rule asks two things: how many people or how much work is affected, and whether there is a way to keep working in the meantime. Northstar's rule has four levels:

| Severity | When | Northstar's first response |
|---|---|---|
| S1 Critical | Many people can't work, or a possible security incident | Within 15 minutes, and tell the team lead |
| S2 High | One person or a small team fully blocked, no workaround | Within 1 hour |
| S3 Medium | Something is wrong but there is a **workaround**, a way to keep working until it is fixed | Within 1 business day |
| S4 Low | Requests and questions | Within 3 business days |

Two habits keep this honest. First, severity describes the effect, not how loudly the person asked: a senior manager's missing desktop wallpaper is still S4. Second, every possible security issue starts at S1, because nobody at the help desk can tell yet whether it is nothing or the start of an incident. The security team decides that, and it can lower the severity in a minute. Nobody can win back the hours a clicked link spent waiting at S3.

### Escalation levels

An **escalation level** is the next group a ticket goes to when the current one can't solve it, or shouldn't. Escalating isn't a failure. It's how a help desk stays fast: level 1 solves the common problems quickly and passes the rest on with good notes. Northstar's levels:

| Level | Who | Typical work |
|---|---|---|
| Level 1 | Help desk (`avega`'s team) | Resets, unlocks, common software and hardware fixes, requests |
| Level 2 | Desktop and systems team | Reimaging laptops, server and network problems, anything needing admin rights on servers |
| Level 3 | Engineers and outside vendors | Faults in the systems themselves, vendor bugs, hardware repair under warranty |
| Security | Security team (`jlee`) | Every ticket in the Security category, straight away, whatever level is working it |

The Security row works differently from the others. A level 1 technician doesn't try to fix a possible security problem first and escalate if it doesn't work. They write down what the user says, tell the user what to do right now (for example, unplug the network cable or stop using the device), and hand the ticket to the security team at once. Trying to "clean up" a suspicious machine yourself can destroy the evidence the security team needs. Module 16 covers why.

![Northstar's escalation path: level 1, the help desk, passes tickets with notes to level 2, the desktop and systems team, which passes them to level 3, engineers and vendors. A ticket in the Security category goes from any level straight to the security team, without cleaning the machine first.](assets/00-01-escalation-levels.svg)

### Worked example: Ana's Monday queue

These are five of Ana's nine tickets as they arrived, with the category and severity Ana gave each and the reason.

| Arrived | From | What they wrote | Category | Severity | Goes to |
|---|---|---|---|---|---|
| 07:52 | Ravi Patel (`rpatel`) | Printer on floor 2 broken | Hardware | S3 (the floor 3 printer works) | Level 1 |
| 07:58 | Mina Khan (`mkhan`) | Can't log in, says account locked | Account and access | S2 (fully blocked) | Level 1 |
| 08:01 | Diego Lopez (`dlopez`) | Weird email from "IT" asking me to confirm my password, I clicked it, screen flashed | Security | S1 | Security, now |
| 08:02 | Lab team (6 people) | Shared drive gone since 07:30 | Network | S1 (many can't work) | Level 2 |
| 08:04 | Tam Nguyen (`tnguyen`) | Please install a PDF editor | Request | S4 | Level 1 |

The order of work is now Diego's email (S1, Security), the lab team's drive (S1, Level 2), Mina's lockout (S2), the printer (S3) and the PDF editor (S4).

Two decisions in this table are worth slowing down for. Mina's lockout went to Account and access, but Ana checked one thing before unlocking: the sign-in history showed three failed attempts at 07:55 from Mina's own laptop, the pattern of someone who forgot a changed password. If it had shown hundreds of failures from an address outside Northstar, the ticket would move to Security and S1. And Diego's ticket went to the security team at once, even though Ana could probably have run a malware scan. Ana's job on that ticket was to record what Diego said, tell Diego to stop using the laptop, leave it switched on and unplug it from the network (Northstar's written instruction for that case), and call Jordan Lee (`jlee`).

### Check your understanding

1. Why does Northstar start every possible security issue at S1, even when it turns out to be nothing?
2. The printer on floor 2 is broken and floor 3's works. Why is that S3 and not S2?
3. What would move Mina's lockout from Account and access to Security?

## Writing a support ticket another technician can act on

### The problem

At 11:30 Ana's shift ends and Kosei takes over. One open ticket says, in full: "user has wifi issue, tried stuff, still broken". Kosei has to call the user back, ask every question Ana already asked and try the same things again. The user, already annoyed, explains it all a second time. Bad tickets cost time twice: once for the technician who has to repeat the work, and once for the user who has to answer the same questions again.

### What a ticket holds

A+ objective 4.1 lists the parts. Northstar's ticket form has a field for each:

- **User information:** who has the problem and how to reach them. Name, team, phone or chat handle, and when they are available.
- **Device information:** which machine. The asset tag (the ID label on the device), the model, the operating system and its version.
- **Description of the issue:** what happens, in the user's words and then in yours.
- **Category, severity and escalation level:** from the first section.
- **Progress notes:** what you did, in order, with the result of each step.
- **Resolution:** what fixed it, so the next technician with the same problem can find it.

The written parts are where tickets usually fail. A useful issue description answers five questions: what the person was trying to do, what happened instead, any error message word for word, when it started, and what has changed since it last worked. "Wi-Fi issue" answers none of them.

### Progress notes and the resolution

A **progress note** is a dated entry recording one thing you did and what happened. Write it for a reader who wasn't there: someone on the next shift, a level 2 engineer, or you in three weeks. Each note should say what you did, what you saw, and what that rules in or out. "Tried stuff" fails all three.

The resolution states the cause, if you found it, and the fix. When the same fix will come up again, write it up as a **knowledge base article**: a short, searchable page that explains a known problem and its fix, so the next technician can solve it in minutes. A+ objective 4.1 lists knowledge base articles among the documents a help desk keeps, alongside standard operating procedures and new-user and leaving-user checklists.

### Talking to the person behind the ticket

A ticket is only as good as what you get out of the person who reported the problem. A+ objective 4.7 covers communication and professionalism, and several of its points are the same skills that produce a good ticket:

- **Clarify.** Ask open-ended questions to narrow the problem ("What were you doing when it stopped?" rather than "Did it stop?"), restate the problem in your own words and check you have it right.
- **Listen and don't dismiss.** Let the person finish, and don't treat their problem as small or judge them for it.
- **Set and meet expectations.** Say what happens next and roughly when, and update the person if that changes.
- **Document and follow up.** Record what you did, and check back later that the fix held.
- **Handle confidential material properly.** Anything you see on someone's screen, desk or printer while you help them stays private.

Clarifying is also a security habit. A caller who says they are a manager locked out before a big meeting, and who wants a password reset right now, may not be that manager. Northstar's rule is that a password reset requested by phone is confirmed by calling back the number in the staff directory, never the number the caller gives. Module 12 explains why attackers call help desks with exactly this story.

### Worked example: rewriting the Wi-Fi ticket

Here is Ana's ticket again, and what it should have said. The facts in the second version are the ones Ana had gathered but not written down.

Before:

> user has wifi issue, tried stuff, still broken

After:

> **User:** Sam Ortiz (Finance), ext. 4417, at desk until 17:00.
>
> **Device:** NS-LT-0388, Windows 11 laptop.
>
> **Category / severity / level:** Network / S3 (wired dock at desk works) / Level 1.
>
> **Issue:** Since about 09:00 today the laptop shows "No internet, secured" on the NorthstarStaff Wi-Fi network in the Finance area only. Wi-Fi works in the lobby. Plugged into the desk dock, everything works. Nothing installed or changed since Friday, per the user.
>
> **Progress notes:**
>
> - 10:12 Restarted the laptop. Same message in Finance.
> - 10:20 Asked the user's neighbor: their laptop on NorthstarStaff in the same area works. Points at this laptop, not the access point.
> - 10:31 Forgot the NorthstarStaff network on the laptop and rejoined. Same message.
> - 10:40 Saw the clock in the corner was 2 days behind. Not yet fixed; may matter for sign-in. Handing over.
>
> **Next step:** correct the clock and rejoin; if it still fails, Level 2 to check the laptop's network certificate.
>
> **Resolution:** (open)

Kosei can pick this up without calling Sam. The notes show what was ruled out (the access point, a stale saved network) and the lead Ana found last (the wrong clock). In this case Kosei corrected the clock, the laptop joined, and the resolution line became: "Laptop clock 2 days behind after a failed update; corrected, rejoined, works. KB article written: Wi-Fi fails, clock wrong." Later modules explain why a wrong clock can break a secure network sign-in. The point here is that Ana wrote the clue down, so it wasn't lost at the handover.

### Check your understanding

4. Name the five questions a useful issue description answers.
5. What are the three things each progress note should say?
6. A new technician thinks calling back the mobile number an urgent caller gives is the helpful thing to do. Explain to them why Northstar's rule says otherwise.

## Common mistakes

**Ranking by who is loudest.** Severity comes from the effect and whether there is a workaround, not from the person's job title or tone.

**Fixing a security problem yourself first.** Running cleanup tools on a machine that may be compromised can destroy evidence. Record what the user says, give them the written first steps, and hand it to the security team.

**Writing notes only for yourself.** "Tried stuff" and "same as last time" mean nothing to the next shift. Write what you did and what happened.

**Leaving the resolution blank or vague.** "Fixed" helps no one. The cause and the fix are what make the next ticket like this one fast.

**Escalating with no notes.** Passing a ticket to level 2 with nothing in it makes level 2 start from zero. Say what you tried and what you ruled out.

## Try it

This exercise takes about 30 minutes. It needs no lab: write your answers in a notebook or a text file, then compare them with the Try it answers at the end of the lesson. Use Northstar's tables from this lesson.

**Part 1: Sort the rest of the queue**

Purpose: give each ticket a category, a severity and an escalation level, using a written rule rather than instinct.

Do: these are Ana's other four Monday tickets. For each, write the category, the severity and where it goes.

| Arrived | From | What they wrote |
|---|---|---|
| 08:06 | Ben Chen (`bchen`) | Laptop left on the train last night, has my email on it |
| 08:09 | Front desk | Visitor badge printer jammed, using paper sign-in for now |
| 08:11 | Jamila Farah (`jfarah`) | Starting Monday next week, needs laptop and accounts (from HR) |
| 08:14 | Whole Finance team (12) | Nobody can open the accounting system, error "license server unavailable" |

Expected: four rows with a category, a severity and a destination each. Then put all nine of Ana's tickets (the five in the worked example plus these four) in the order they should be worked.

If it differs: check each ticket against the severity table's "When" column, word by word. If a ticket names a way to keep working, check the S3 row; anything that might expose company data is a possible security issue.

**Part 2: Rewrite a ticket**

Purpose: turn a vague ticket into one the next shift can act on.

Do: rewrite this ticket using the fields from this lesson. Where a fact is missing, write the question you would ask the user to get it.

> printer not working for user, told them to restart, didn't help

Expected: a ticket with user and device fields (or the questions to fill them), a category, severity and level, an issue description that answers the five questions (or the questions to ask), and a dated progress note for the restart.

If it differs: compare your version with the Wi-Fi example field by field. The usual gap is the issue description: "not working" doesn't say what the user tried to print, what happened instead, or whether anyone else can print.

**Part 3: Spot the social engineering**

Purpose: tell a real request from an attempt to trick the help desk.

Do: a caller says: "This is the CFO's assistant. She's in the air, her phone is dead, and she needs her password reset before she lands. Text the new one to this number." Write what you would do, step by step, using Northstar's rules, and give the ticket a category and severity.

Expected: a short list of steps that never sends a password to the number the caller gave, and a category and severity with your reason.

If it differs: re-read the password reset rule in "Talking to the person behind the ticket", and the severity rule for possible security issues.

## Summary

- The help desk takes users' problems and requests, records each as a ticket, solves what it can and escalates the rest.
- CompTIA's A+ objective 4.1 lists what a ticket holds: user information, device information, the issue description, category, severity, escalation level, progress notes and the resolution.
- Severity comes from how much work is stopped and whether there is a workaround, not from who is asking.
- Every possible security issue starts at the highest severity and goes straight to the security team; the help desk records, gives first steps and hands over rather than cleaning up.
- A good issue description says what the person tried, what happened, the exact error, when it started and what changed.
- Progress notes say what you did, what you saw and what it rules out; the resolution says the cause and the fix, and repeated fixes become knowledge base articles.
- Clarifying, setting expectations and following up (A+ objective 4.7) produce better tickets, and checking who is really asking stops social engineering.

### Key terms

- **Help desk:** The team that takes users' IT problems and requests, records them as tickets, solves what it can and escalates the rest; also called a service desk.
- **Severity:** How urgent a ticket is, set from how much work is affected and whether there is a workaround.
- **Workaround:** A way for the user to keep working until the real fix is made.
- **Escalation level:** The next group a ticket is handed to when the current one can't or shouldn't solve it.
- **Progress note:** A dated entry in a ticket recording one action and its result.
- **Knowledge base article:** A short, searchable write-up of a known problem and its fix.

## Check your answers

1. **Because the help desk can't tell yet whether it is nothing or an incident,** and the cost is lopsided. The security team can lower the severity in a minute; nobody can get back the hours a real incident spent waiting in the queue.
2. **Because there is a workaround:** people on floor 2 can print on floor 3. S2 is for someone fully blocked with no workaround.
3. **A sign-in history that looks like an attack,** such as hundreds of failed attempts or attempts from an address outside Northstar, rather than a few failures from the user's own laptop. Then it is a possible security issue: Security category, S1.
4. **What the person was trying to do, what happened instead, the exact error message, when it started, and what changed since it last worked.**
5. **What you did, what you saw, and what that rules in or out.**
6. **Call back the number in the staff directory, never the number the caller gives.** A caller with an urgent story is the classic help desk attack. The directory number reaches the real person, so an impostor's request goes nowhere.

**Try it answers.**

1. Part 1: Ben's lost laptop is Security, S1, straight to the security team (a lost device holding company email is a possible security issue; the security team decides about remote wipe and password changes). The badge printer is Hardware, S3 (paper sign-in is a workaround), Level 1. Jamila's setup is Request, S4, Level 1 (it is planned work with a date; Northstar would schedule it so it is ready before Monday). Finance's accounting system is Software, S1 (twelve people can't work), Level 2, and probably Level 3 if the license server is the vendor's. The order for all nine: Diego's email and Ben's laptop first (S1, Security, both handed to Jordan at once), then the lab team's shared drive and Finance's accounting system (S1, many people blocked; between two S1s, start with whichever arrived first, 08:02 before 08:14), then Mina (S2), then the floor 2 printer and the badge printer (S3), then Tam Nguyen (`tnguyen`)'s PDF editor and Jamila's setup (S4).
2. Part 2: your version should have user and device fields (or questions such as "Which printer, by name or location?" and "Which computer are you printing from?"), Hardware or Software, S3 if other printers or other people can print and S2 if this person has no way to print something they need now, Level 1, an issue description built from the five questions (what the user tried to print, what happened instead, any error on screen or on the printer's panel, when it started, what changed), and a dated progress note such as "09:40 User restarted the PC. Same result." The exact wording will be yours.
3. Part 3: don't reset the password on this call and never text a password to the number given. Look up the CFO in the staff directory and call that number, or the assistant's own directory number, to confirm. Record the call, the number the caller gave and the exact request in a ticket: Security category, S1, to the security team, because a caller using urgency and a third party to get around the callback rule is a possible social engineering attempt. The security team, not the help desk, decides whether it was real.

## Sources and further reading

Sources and facts checked as of November 27, 2026. Northstar's categories, severity levels, response times, escalation levels, password reset rule and every ticket in this lesson are made up for this course.

- CompTIA, [A+ Core 2 (220-1202) V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/cefedfb2b8a511ef809306d06d323538) (Exam Objectives Document Version 4.0, on CompTIA's file host): objective 4.1 (ticketing systems with user information, device information, description of issues, categories, severity, escalation levels and clear, concise written communication with issue description, progress notes and issue resolution; knowledge base articles, SOPs and onboarding and off-boarding checklists among the document types) and objective 4.7 (communication techniques and professionalism); the Operational Procedures domain is 21 percent of the exam.
- CompTIA, [A+ Core 2 V15](https://www.comptia.org/en-us/certifications/a/core-2-v15/): exam code 220-1202, launch date March 25, 2025, domain weights.

---

[Module 0 overview](00_Module_overview.md)

Next: [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2)
