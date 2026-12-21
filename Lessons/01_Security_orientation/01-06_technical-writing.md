# Lesson 1.6: Writing up your work

Module 1: Security orientation · about 75 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

At 02:40 on a Saturday, a Northstar Research analyst sees something odd on the research portal and writes one line in the ticket: "Weird logins on portal, looked into it, seems fine for now." Then the shift ends.

On Monday, the portal's data shows up on a public site. The incident team opens the ticket. Which logins? From where? What did "looked into it" mean: which logs, which time range, which query? What made it "seem fine"? Nobody can tell. The analyst may have seen the first sign of the breach, but the note can't be reproduced, checked or built on. The team has to start from zero, two days late.

Every security job family writes. SOC analysts write ticket notes, responders write timelines and reports, testers write findings, GRC analysts write risk entries. The quality of that writing decides whether the next person can act on your work. This lesson teaches two kinds of writing (technical notes for people who will check your work, and summaries for people who will make decisions), plus the diagrams and handoffs that let work continue when you're not there.

## Before you start

You don't need to have finished an earlier lesson. This one uses examples from Northstar Research, the lab you met in [What security protects](01-01_cia-and-risk.md) (Lesson 1.1), and it reuses three ideas from this module: the CIA properties and risk scores from that lesson, the job families from [Security roles and career paths](01-02_careers.md) (Lesson 1.2), and observations, inferences and confidence from [Reasoning from evidence](01-05_evidence-reasoning.md) (Lesson 1.5). The finding note you wrote in that lesson reported the end of an investigation. The evidence note you learn here is smaller: it records one observation at the moment you make it, and a finding is built from several of them. Have a notebook ready for the Try it exercise.

## What you'll be able to do

- Write an evidence note that someone else could reproduce: what you saw, when, where, how you found it, what you don't know and what happens next.
- Rewrite the same finding as a short executive summary that leads with impact and the decision needed.
- Draw a simple data-flow diagram that shows systems, connections and trust boundaries.
- Write a shift handoff note that lets the next person continue without asking you anything.

## Technical and executive writing

### The problem

Security writing has two audiences who want opposite things. A technical reader (another analyst, an engineer, an auditor) wants enough detail to repeat your steps and check your conclusion. An executive reader (a manager, a director, a client) wants to know what happened, what it means for the organization and what they need to decide, in under a minute.

Beginners usually write one blend for both, and it fails both: too vague to reproduce, too detailed to skim. The fix is to write two separate things from the same facts.

### Plain language first

Both kinds of writing start from the same habits. The U.S. federal government's plain language guidance, published on digital.gov, gives a useful baseline. Its first rule is to write for your audience: match your language to what readers know and need. It also recommends active voice (it makes clear who should do what), short sections, shorter words, present tense where accurate, and replacing "hidden verbs" with direct ones, so "conduct an analysis of the logs" becomes "analyze the logs." It recommends lists and tables for detailed information and a summary at the start of long documents. The Plain Writing Act of 2010 requires federal agencies to use plain writing, which it defines as clear, concise and well-organized writing suited to the intended audience, in the documents people use to get a federal benefit or service, file taxes or comply with a federal requirement.

In security writing, active voice matters for a second reason. "The account was disabled" hides who disabled it, and when you're reconstructing an incident, that's exactly the fact you need. Write "J. Ortiz disabled the account at 03:12 UTC." UTC is the worldwide reference time, explained below.

### Technical writing: the evidence note

**Technical writing** is writing meant to let another skilled person repeat, check and continue your work. Its test is reproducibility: could someone with your access get the same result by following what you wrote?

The basic unit of technical writing in security is the **evidence note**: a short, structured record of one observation, written when you make it. This course uses the same evidence-note format in every lab and Mission, starting with Mission 1. It has seven fields:

| Field | What goes in it |
| --- | --- |
| What I saw | The observation itself, in specific terms. Counts, names, values. |
| When | The time of the observation and of the events, with a time zone. |
| Where | The system, file, log, account or network location. |
| How I found it | The exact steps, command, query or screen, so someone can repeat them. |
| What it means | Your interpretation, and how confident you are. |
| What I don't know | The open questions and the limits of what you checked. |
| Next step | What should happen next, and who should do it. |

Above the seven fields goes one header line: a note number, your name and the time you wrote the note. "The account was disabled" hides who acted, and a note that says "I" with no author has the same problem. The number lets other documents point to the note: a handoff can say "see EN-01 to EN-04" (evidence notes 1 to 4) instead of repeating them.

Three of those fields deserve extra attention.

**When needs a time zone.** "02:40" means nothing to a team spread across several regions, or next to logs that record time in Coordinated Universal Time (UTC), the single worldwide reference clock, which never shifts for daylight saving. A **time zone** is a region whose clocks all follow the same rule for how far they are from UTC. That distance is the UTC offset. Phoenix, Arizona is UTC-07:00 all year. New York is UTC-05:00 in winter and UTC-04:00 during daylight saving time, so the offset depends on the date as well as the place. To convert local time to UTC, add the hours for a minus offset and subtract them for a plus offset: 02:40 at UTC-07:00 is 02:40 plus 7 hours, which is 09:40 UTC, and 14:00 at UTC+02:00 is 12:00 UTC. If the result passes midnight, the date changes too: 18:50 on October 23 at UTC-07:00 is 01:50 UTC on October 24. Write times as UTC, or with an explicit offset, every time. Mismatched time zones are a classic way to build a wrong timeline.

**How I found it must be exact.** "Looked at the logs" can't be repeated. "Searched the portal authentication log for failed logins between 01:00 and 03:00 UTC, filtered by source address" can. When you used a command or a query, paste it exactly. When you used a screen instead, name the tool or log and the filters you set, as the worked example below does.

**What I don't know is not optional.** It's the field beginners skip, and the one reviewers value most. It separates what you checked from what you assumed, which is the same honesty about uncertainty you practiced with risk scores.

Official guidance points the same direction. NIST SP 800-61 Revision 3 (April 2025), the U.S. government's incident response recommendations, says actions performed during an investigation should be recorded, with the records' integrity preserved, and that responders should work out the sequence of events and the assets involved in each. CISA's federal incident notification guidelines ask reporters for, among other things, when the activity was first detected, how many systems, records and users are affected, and where on the network the activity was observed, and they accept best estimates when full information isn't available yet. An evidence note gives you all of that as you go.

### Executive writing: lead with impact

**Executive writing** is writing for a decision-maker who needs the meaning of the facts, not the facts' details. Its test is different: can the reader understand the situation and what's being asked of them in under a minute?

The standard shape is an **executive summary**: a short paragraph, or five or so sentences, that a busy reader can act on. A reliable order:

1. **What happened**, in one plain sentence.
2. **Impact**, in business terms: which data, which people, which service, using the CIA properties if they help.
3. **Status**: what's been done and whether it's contained.
4. **Confidence and unknowns**: what's not yet known, stated plainly.
5. **The ask**: the decision or support needed, and by when.

No jargon the reader doesn't use, no commands, no log excerpts. Link to the technical notes for anyone who wants them.

### Worked example: one finding, two documents

Here is the Saturday ticket note again: "Weird logins on portal, looked into it, seems fine for now."

**Step 1: Ask what each word hides.** "Weird" is a conclusion with no observation behind it. "Logins" doesn't say successful or failed, how many or which accounts. "Looked into it" gives no method. "Seems fine" gives no reason and no confidence. "For now" hints at an open question that isn't written down.

**Step 2: Rebuild it as an evidence note**, using only facts the analyst actually had. (The details are a training scenario.) The Next step field also records the action the analyst should have taken: once the note is specific, it is obvious that "seems fine" was not justified.

```text
EN-01  Author: SOC analyst on shift  Written: 2026-10-24 09:50 UTC
What I saw:   212 failed logins to the research portal for 9 different staff
              accounts, followed by 1 successful login for account mchen.
When:         Failures 2026-10-24 09:02 to 09:31 UTC; success 09:33 UTC.
              Observed by me at 09:40 UTC (02:40 Phoenix, UTC-07:00).
Where:        Portal authentication log on portal-01. All attempts from one
              source address, 203.0.113.45.
How I found it: Alert "Portal: many failed logins" fired at 09:35 UTC. I
              searched the portal auth log for 09:00 to 09:40 UTC, grouped
              by account and source address, then checked for successes
              from the same address.
What it means: Pattern fits password guessing across many accounts that
              succeeded once. Moderate confidence. A forgotten password
              would not explain 9 accounts.
What I don't know: Whether mchen made the successful login. What the session
              did after 09:33. Whether 203.0.113.45 appears elsewhere.
Next step:    Escalated to on-call lead (A. Patel) at 09:45 UTC to confirm
              with mchen and review session activity. Not contained.
```

Read it as the Monday team would. Every claim has a count, a time with a zone, a place and a method. The interpretation is labeled as an interpretation, with a confidence level. The unknowns tell the next person exactly where to start. The first line is the header: the note number, the author and the time it was written.

A few words in the note are everyday security vocabulary that later modules teach properly. A ticket is the tracked record of one case in the team's work system. An alert is an automatic warning from a monitoring tool. The source address, 203.0.113.45, is the IP address the login attempts came from: the number that identifies a device on a network. To escalate is to pass a case to someone with more authority or skill, here the on-call lead, the senior person reachable outside office hours. "Not contained" means nothing has yet been done to stop the activity.

**Step 3: Write the executive summary** from the same facts, for Northstar's director:

> Early Saturday, someone tried to log in to the research portal as nine different staff members and succeeded once, as one researcher. We don't yet know whether that researcher made the login or what the session accessed, so we are treating it as a possible break-in to unreleased study data. The on-call lead is confirming with the researcher and reviewing the session now; the account has not been locked yet. We will know more within two hours. We need your approval to lock the account immediately if the researcher can't be reached, which will block their work until Monday.

Five sentences: what happened, impact, status, unknowns with a time frame, and a decision with its cost. No IP addresses, no log names. The director can say yes or no in thirty seconds.

### Check your understanding

1. A teammate's note reads "Checked the firewall, nothing suspicious." Explain to them what a reader can't tell from it and which fields they should add.
2. A staff member in Phoenix (UTC-07:00) says a strange pop-up appeared at 18:50 on October 23. The portal log shows a login to their account at 01:47 UTC on October 24. Which happened first, and by how many minutes?
3. A colleague's executive summary says "Correlation of auth.log events with the 203.0.113.45 IOC yielded one true positive." Explain why an executive would struggle with it and give them a rewrite.

## Diagrams and handoffs

### The problem

Some knowledge is hard to write in sentences. "The portal talks to the database, which is reached through the internal firewall, but the backup server also connects to the database directly from the admin network" takes effort to follow, and a reader can easily come away with the wrong picture. And some knowledge only exists in your head at the end of a shift: what you were in the middle of, what you were about to try. If it isn't written down, it leaves when you do.

Diagrams solve the first problem. Handoffs solve the second.

### Diagrams that answer a question

A **data-flow diagram** is a drawing of the systems involved in a piece of work, the connections between them and what data moves over each connection. Formal data-flow diagrams point each arrow the way the data travels. The diagrams in this course are a simpler kind suited to tickets: each arrow points from the system that starts the connection to the system that accepts it, because that is what a firewall rule controls, and the label says what moves. Security diagrams add one more thing: **trust boundaries**, the lines where data crosses from one level of trust to another, such as from the internet into the internal network. Attacks and controls cluster at trust boundaries, so marking them makes the diagram useful for security decisions.

A good diagram answers one question. "How does a researcher's request reach the study database?" is a good question. "Everything about our network" is not, and produces a diagram nobody can read.

The labels in these diagrams use a few networking terms that later modules teach properly. A hostname is a device's name, such as portal-01. A port is a number that says which service on a device a connection is for: 443 is the usual port for HTTPS, the encrypted web traffic your browser uses, and 5432 in the example below is the port the study database listens on for queries. A firewall rule export is the saved list of which connections a firewall allows. Addresses that start with 203.0.113, like the one in the evidence note, are reserved for examples and belong to nobody.

Rules that keep diagrams useful:

- **Label every box** with a name someone can find (a hostname or service name), not just "server."
- **Label every arrow** with what flows and how (for example "HTTPS 443"), and point it from the system that starts the connection to the system that accepts it. If the data mainly moves back the other way, as when a backup server connects to a database and copies data out, say so in the label.
- **Draw trust boundaries** as clearly marked lines or groups.
- **Date it and say what it's based on.** A diagram drawn from memory and one drawn from firewall rules are different kinds of evidence.

You don't need special software. A text diagram in a ticket is better than no diagram.

### Handoffs that need no follow-up

A **handoff note** is a written transfer of work in progress from one person to the next, at the end of a shift or when a case changes owner. Its test: can the next person continue without contacting you?

A handoff note has four parts:

1. **Status in one line.** Open or closed, whether it is contained, and how urgent. Contained means the harm has been stopped from spreading or continuing (for example the account is locked), even though the investigation is still open.
2. **What's done**, with links to the evidence notes.
3. **What's in progress and what's next**, as specific actions with owners.
4. **Watch for**: anything that would change the plan, and who to call.

NIST SP 800-61 Revision 3 recommends tracking each incident's status with a summary, indicators of compromise (the traces that point to an attack, such as the address the logins came from), the status and time frame of each assigned action, and next steps. A handoff note is that tracking, written for a person.

![An evidence note with its header and seven fields feeds three documents: an executive summary for a decision-maker, a handoff note for the next analyst that links to the notes instead of repeating them, and a data-flow diagram that answers one question and says what it is based on.](assets/01-06-three-readers.svg)

### Worked example: diagram and handoff for the portal case

By 13:00 UTC, the Saturday case has grown. The on-call lead, A. Patel, needs to hand it to the day-shift analyst, who starts at 13:00 UTC (06:00 in Phoenix). First, a diagram that answers one question: "How could the login from 203.0.113.45 reach research data?" It is drawn from the firewall rule export dated 2026-10-20, not from memory.

```text
      INTERNET              #    NORTHSTAR INTERNAL NETWORK
                            #
 [203.0.113.45] --HTTPS 443-#--> [portal-01] --SQL 5432--> [studydb-01]
   (source of               #    web portal                study data
    the logins)             #                                   ^
                            #                                   |
    trust boundary 1        #        SQL 5432 (copies data out) |
  (internet to internal)    #                                   |
                            #  === trust boundary 2 ============|============
                            #     (admin network to internal)   |
                            #                              [backup-01]
                            #                             ADMIN NETWORK
```

Read it in order. The source address reaches only the portal, over HTTPS, and to do so it crosses trust boundary 1, the column of `#` marks between the internet and the internal network. The portal sits inside the internal network and reaches the study database. The backup server also reaches the database, from the admin network, across trust boundary 2, the row of `=` marks. Each arrow points from the system that starts the connection, so the backup arrow points at the database even though the copied data travels back to backup-01, and its label says so. The question has a visible answer: anyone logged in to the portal is one connection away from study data.

Then the handoff note:

```text
HANDOFF 2026-10-24 13:00 UTC  A. Patel -> R. Gomez
Status:    OPEN, contained since 11:20 UTC. High priority.
Done:      mchen confirmed by phone at 10:50 UTC that the 09:33 login was
           not theirs. Account locked 11:20 UTC (approved by director).
           Evidence notes EN-01 to EN-04 in ticket 4471. Diagram attached.
In progress / next:
           1. R. Gomez: review portal-01 session log for mchen, 09:33 to
              11:20 UTC; list every record viewed or exported.
           2. R. Gomez: search all logs for 203.0.113.45 since 2026-10-17.
           3. A. Patel (Monday): password reset plan for the other 8 accounts.
Watch for: Any export in step 1 means a confirmed data exposure. Call
           A. Patel at once; the director must be told within 1 hour.
```

Notice how the handoff repeats nothing the evidence notes already say. It links to them, gives each next step an owner, and says exactly what would change the plan.

### Check your understanding

4. A colleague shows you a diagram of five unlabeled boxes joined by plain lines. Explain what you'd ask them to add first and how each addition helps a reader.
5. A teammate asks why you keep drawing dashed lines for trust boundaries on every diagram. Explain what those lines tell a reader.
6. A handoff says "Still looking at the logs, more tomorrow." Rewrite it so the next person could continue without contacting you. You can invent reasonable details.

## Common mistakes

**Writing conclusions instead of observations.** "Suspicious traffic" and "seems fine" are judgments. Write what you saw (counts, names, times), then label your interpretation separately, with a confidence level. Readers can't check a judgment, but they can check an observation.

**Leaving out the time zone.** A timeline that mixes local time and UTC can put the attacker's actions before the alert that detected them. Write every time with UTC or an explicit offset, every time.

**Skipping "What I don't know."** Leaving out unknowns makes a note look more certain than the work behind it. The next person then trusts something you never checked. Always write what you didn't look at.

**Writing one document for two audiences.** A summary full of commands loses the executive; a technical note full of business framing loses the engineer. Write the evidence note first, then derive the summary from it.

**Drawing everything.** A diagram of the whole network answers no question. Pick the question first, then draw only what answers it.

## Try it

This exercise takes about 40 minutes. You need your notebook (or a text file) and your own computer. Each part practices one outcome from the top of this lesson. Only Part 1 has commands. They only read information and change nothing.

**Part 1: an evidence note about your own computer.** Purpose: practice all seven fields on something you can observe yourself, with an exact method and a time in UTC. Work through the steps in order.

Step 1. Open Settings > System > About. Under "Windows specifications", write down the Edition, Version and OS build rows exactly as shown.

Step 2. Open PowerShell: right-click the Start button and choose Terminal (on some PCs the entry is called Windows PowerShell). A window opens with a line that starts with `PS` and ends with `>`. That line is the prompt, where you type. If the line has no `PS` at the start, you are in Command Prompt; type `powershell` and press Enter.

Step 3. Type this command and press Enter. `Get-CimInstance Win32_OperatingSystem` asks Windows for its own description of the operating system, the `|` passes that description to the next command, and `Select-Object Caption, Version` keeps two items from it: the product name and the version number.

**Windows PowerShell**

```powershell
# Read the operating system's details and keep only its name (Caption) and version number
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version
```

Expect one row with a name such as `Microsoft Windows 11 Pro` and a number in the form `10.0.` followed by five digits. The five digits should match the first part of the OS build row from Step 1. The number does not look like the Version row (for example 26H2); they are two labels for the same release, so record both.

Step 4. Run this command. It prints your computer's current date and time, followed by its current offset from UTC.

**Windows PowerShell**

```powershell
# Print the current date and time, with K adding this computer's offset from UTC
Get-Date -Format "yyyy-MM-dd HH:mm K"
```

```text
2026-11-12 10:51 -07:00
```

Step 5. Run this command. It prints the same moment converted to UTC.

**Windows PowerShell**

```powershell
# Take the current time, convert it to UTC and print it in the same date format
(Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm")
```

```text
2026-11-12 17:51
```

Step 6. Check the two times against each other by hand, using the offset from Step 4. If your offset is -07:00, the UTC time should be 7 hours later than the local time. If it does not match (allow a minute for the gap between commands), you have mistyped a command or misread the sign of the offset. Fix that before you write anything.

Step 7. Write an evidence note with a header line (note number, your name, time written) and all seven fields. "When" gives the time in UTC and in local time with the offset. "How I found it" gives the Settings path and the commands exactly as you typed them.

If a command prints an error instead of the result described, compare what you typed with the lesson character by character, including the quotation marks, and run it again. If it still fails, write the note from the Settings page alone and record the failed command and its error under "What I don't know". That is a legitimate note. If your computer runs macOS or Linux, use its About panel for Step 1 (on macOS, Apple menu > About This Mac; on Linux, your desktop's About or Details panel) and convert the time by hand. On Linux you can record a command instead of a menu path: `grep PRETTY_NAME /etc/os-release` prints the version, and `timedatectl` shows your local time, UTC and time zone on one screen.

**Part 2: rebuild a bad note.** Purpose: turn a vague ticket line into an evidence note. A VPN is the secure connection staff use to reach work systems from outside the office. A help desk analyst in Phoenix (UTC-07:00) wrote this:

> "VPN acting up again for some people, told them to restart, prob fine."

Here is what the analyst actually knew. Use these facts and invent nothing else.

- Date: Tuesday 2026-11-03. Four staff called between 08:10 and 08:25 local time.
- All four saw the message "Authentication failed" when connecting to the VPN service on vpn-01.
- The analyst told each caller to restart their computer.
- By 08:40 local time, three of the four had called back to say it worked. The fourth, rlee, did not call back.
- The analyst did not open the vpn-01 log.
- The same complaint came in the previous Tuesday morning. Nobody wrote down how many people were affected or what fixed it.

Write the evidence note, with a header line and every time in UTC. Then check it. Does "What I saw" contain only things from the list? Is "prob fine" gone, replaced by an interpretation with a confidence level? Does "What I don't know" have at least three entries?

**Part 3: the executive summary.** Purpose: the same facts for a different reader. Write a summary of your Part 2 note for a manager who has never heard of a VPN. Use three to five sentences and keep all five parts (what happened, impact, status, unknowns, the ask). To get down to three sentences, merge impact into the first sentence and unknowns into the status sentence. Then check it: no server names, no error text, no time more precise than "Tuesday morning", and a last sentence that asks for something specific.

**Part 4: a diagram that answers one question.** Purpose: practice boxes, labeled arrows and a trust boundary. Draw a text diagram that answers this question: "How does my computer reach a website?" Include your computer, your home router, your internet provider and the website. Label every box and every arrow (for example "Wi-Fi" or "HTTPS 443"), point each arrow from the system that starts the connection to the system that accepts it, and mark one trust boundary. Under the diagram, write the date and what it is based on. You are drawing from general knowledge, not from a configuration, so say that.

**Part 5: the handoff.** Purpose: practice the four-part handoff note. It is 09:00 local time on the same Tuesday (16:00 UTC) and your shift is over. The VPN problem from Part 2 is still open, and T. Nguyen takes over. Write the handoff note: status in one line, what is done (point to your Part 2 note by its number), what is next as specific actions with an owner each, and what to watch for. Then read it as T. Nguyen would. If there is anything you would have to phone the writer to ask, add it.

## Summary

- Security writing serves two audiences: technical readers who need to reproduce your work, and executives who need to decide.
- Plain language habits help both: write for your audience, use active voice, short sections, direct verbs, lists and tables.
- The evidence note has seven fields: what I saw, when, where, how I found it, what it means, what I don't know, next step.
- Every time carries a time zone; every method is exact enough to repeat; every unknown is written down.
- An executive summary leads with what happened and its impact, then status, unknowns and the decision needed.
- A good diagram answers one question, labels every box and arrow and marks trust boundaries.
- A handoff note lets the next person continue without contacting you: status, done, next steps with owners, what to watch for.

### Key terms

- **Technical writing:** Writing that lets another skilled person repeat, check and continue your work.
- **Evidence note:** A short, structured record of one observation, written when it is made, with seven fields from "what I saw" to "next step."
- **Time zone:** A region whose clocks follow the same rule for their offset from Coordinated Universal Time (UTC).
- **Executive writing:** Writing for a decision-maker, giving the meaning of the facts and the decision needed rather than technical detail.
- **Executive summary:** A short summary, often about five sentences, that a busy reader can act on.
- **Data-flow diagram:** A drawing of the systems in a piece of work, the connections between them and what data moves over each connection.
- **Trust boundaries:** Lines where data crosses from one level of trust to another, such as from the internet into an internal network.
- **Handoff note:** A written transfer of work in progress that lets the next person continue without contacting the writer.

## Check your answers

1. **Any three of:** when (with a time zone), where (which firewall, which logs), how I found it (what was searched and for what period), what I don't know, and next step. "Nothing suspicious" is also a conclusion, not an observation.
2. **The login, by 3 minutes.** 18:50 at UTC-07:00 is 18:50 plus 7 hours, which is 01:50 UTC on October 24. The login at 01:47 UTC came first. Read without converting, the two times look seven hours apart and in the opposite order, which is how a timeline goes wrong when one time is local and the other is UTC.
3. **It's written for the wrong audience.** An executive doesn't use "auth.log" (the name of a login log file), "IOC" (indicator of compromise, a trace that points to an attack, here the address 203.0.113.45) or "true positive" (an alert that turned out to be real). A better version: "One login to the portal came from the same outside address as the attempted break-in, and we're checking what that session did."
4. **Labels on the boxes and labels on the arrows.** Box names (hostnames or services) let a reader find the real systems; arrow labels say what flows, and each arrow points from the system that starts the connection. Then mark trust boundaries.
5. **That's where data changes trust level**, so it's where attacks typically cross and where controls such as firewalls and authentication sit. Marking boundaries shows where to look and where to defend.
6. **A strong answer** gives a status, what was checked (which logs, which time range), what's next with an owner and a time, and what would change the plan. For example: "OPEN, low priority. Checked portal auth log 09:00 to 12:00 UTC, no further failures (EN-05). Next: R. Gomez to check the VPN log for 203.0.113.45, Monday morning. If found, call A. Patel."

**Try it answers.**

1. **Part 1:** a strong note has a header line and all seven fields. "What I saw" names the exact edition, version and build. "When" has both UTC and local time with the offset, and the two agree when you apply the offset. "How I found it" names the Settings path and gives the exact commands, so someone could repeat them. On a Windows 11 Pro test VM, the `Get-CimInstance` command printed `Microsoft Windows 11 Pro` and `10.0.26300`. The last number on your computer depends on its Windows release, so it may differ. If your computer runs Linux and you used the `grep` command: in the course's WSL2 Ubuntu 24.04 terminal, which you set up in the next lesson, it printed `PRETTY_NAME="Ubuntu 24.04.5 LTS"`. "What I don't know" might say you didn't check whether updates are pending.
2. **Part 2:** a strong note has a header line (EN-01, your name, the time written in UTC) and these fields.

    - What I saw: 4 staff reported they could not connect to the VPN, and all 4 saw the message "Authentication failed".
    - When: reports 2026-11-03 15:10 to 15:25 UTC (08:10 to 08:25 Phoenix, UTC-07:00); 3 of 4 working again by 15:40 UTC.
    - Where: the VPN service on vpn-01; reports came by phone to the help desk.
    - How I found it: user phone reports only; I told each caller to restart; I did not open the vpn-01 log.
    - What it means: restarting was followed by success for 3 users, but there is no evidence it was the cause; low confidence; a similar complaint last Tuesday suggests a repeating problem.
    - What I don't know: whether rlee can connect, what vpn-01 logged between 15:10 and 15:40 UTC, how many people were affected last Tuesday, and whether other users failed and did not call.
    - Next step: help desk to call rlee by 16:30 UTC; network team to review the vpn-01 log for both Tuesdays.

    Check yours for the UTC conversion (08:10 at UTC-07:00 is 15:10 UTC), for "prob fine" replaced by a low-confidence interpretation, and for the unopened log listed as an unknown.
3. **Part 3:** a strong summary avoids the word VPN or explains it, states the impact in work terms and ends with a specific ask. For example: "On Tuesday morning four staff could not use the secure connection that lets them work from outside the office, and three were working again within half an hour. We have not yet confirmed that the fourth person is connected or found the cause, and the same thing happened last Tuesday. We need the network team to spend an hour this week reviewing the connection service's records for both mornings."
4. **Part 4:** the diagram shows your computer, the router, the internet provider and the website, with labeled arrows (for example "Wi-Fi," "HTTPS 443"). Every arrow points away from your computer and toward the website, because your computer starts the connection, and the trust boundary sits between your home network and the internet, usually at the router. Under it are the date and a line such as "drawn from general knowledge, not from a configuration."
5. **Part 5:** a strong handoff has all four parts. For example: "HANDOFF 2026-11-03 16:00 UTC, (your name) to T. Nguyen. Status: OPEN, not contained (cause unknown), low priority, 3 of 4 users working. Done: 4 failure reports recorded in EN-01; users told to restart. Next: 1. T. Nguyen: call rlee by 16:30 UTC and confirm they can connect. 2. Network team: review the vpn-01 log for 15:10 to 15:40 UTC today and for last Tuesday morning. Watch for: more than 4 users failing at once, or any failure that survives a restart. If either happens, raise the priority and call the network team lead." The test is whether T. Nguyen could act without calling you.

## Sources and further reading

Sources and facts checked as of November 17, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Digital.gov (U.S. General Services Administration), [Principles of plain language](https://digital.gov/guides/plain-language/principles) and [Writing for understanding](https://digital.gov/guides/plain-language/writing), accessed October 29, 2026 (formerly plainlanguage.gov).
- U.S. Congress, [Plain Writing Act of 2010, Public Law 111-274](https://www.govinfo.gov/content/pkg/PLAW-111publ274/html/PLAW-111publ274.htm), read November 17, 2026: the definition of plain writing and the documents it covers.
- NIST, [SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025): RS.AN-03, RS.AN-06 and RS.MA recommendations.
- CISA, [Federal Incident Notification Guidelines](https://www.cisa.gov/federal-incident-notification-guidelines), accessed October 29, 2026.
- Further reading: [Digital.gov plain language guides](https://digital.gov/guides/plain-language), including how to test whether readers understand your writing.

---

Previous: [Reasoning from evidence](01-05_evidence-reasoning.md) (Lesson 1.5)

[Module 1 overview](00_Module_overview.md)

Next: [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7)
