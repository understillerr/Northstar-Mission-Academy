# Lesson 1.3: Controls and how defenders think

Module 1: Security orientation · about 105 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

In July 2020, attackers phoned Twitter employees, posed as the company's IT help desk, and talked them into entering their credentials (their usernames and passwords) on a fake login page. With those accounts, the attackers reached Twitter's internal account-management tools and took over 130 accounts, including those of Barack Obama, Joe Biden, Elon Musk, Apple and Uber. They used 45 of them to tweet a bitcoin scam and collected about $118,000.

The New York Department of Financial Services investigated. One finding stands out: more than 1,000 Twitter employees had access to those powerful internal tools. The first employee the attackers fooled did not have that access. But that account let them browse Twitter's internal sites and learn who did, and with more than 1,000 possible targets they found and fooled one the next day. They never needed a senior engineer.

Twitter had security controls. The problem was which controls, how many layers, and who had access to what. This lesson teaches how defenders think about exactly those questions: what kinds of controls exist, how to layer them so one failure isn't fatal, and how to give people only the access their work needs.

## Before you start

This lesson builds on [What security protects](01-01_cia-and-risk.md) (Lesson 1.1). It uses that lesson's idea of risk: a control is something you put in place to reduce the likelihood or impact of a risk. It also reuses three words from that lesson: phishing, ransomware and patch. If that sentence and those words make sense, you're ready.

## What you'll be able to do

- Classify a control by category (technical, managerial, operational, physical) and by type (preventive, deterrent, detective, corrective, compensating, directive).
- Explain defense in depth and identify the layers protecting a system.
- Spot a separation-of-duties failure and propose a fix.
- Apply least privilege and least functionality to a user, a service account and a server.

## Control categories and types

### The problem

"Add more security" is not a plan. A team that only buys technology ends up with a firewall nobody monitors and no policy saying who may change it. A team that only writes policies ends up with rules nothing enforces. To see the gaps, you need a way to sort controls.

### What a control is

A **security control** is a safeguard or countermeasure an organization puts in place to protect the confidentiality, integrity and availability of a system and its information. NIST uses this definition throughout SP 800-53 Revision 5, its catalog of security and privacy controls, which as of October 2026 has 20 control families such as Access Control and Risk Assessment.

Controls can be sorted two ways at once: by *how* they work (category) and by *what they do* in time (type). The names below are the ones listed in objective 1.1 of the CompTIA Security+ SY0-701 exam, and they are common across the industry. SY0-701 has the English retirement date June 11, 2027, and August 13, 2027 in Japanese, Portuguese, Spanish and Thai. Its replacement, SY0-801, has a launch date of November 17, 2026. Objective 1.1 there lists the same four categories and the same six types, with double names for three categories (technical/logical, managerial/administrative, physical/environmental) and "deterring" for deterrent.

### Four categories: how a control works

- **Technical controls** are enforced by technology: a firewall rule, encryption, a login requirement. A firewall is a device or program that allows or blocks network traffic according to rules someone has written.
- **Managerial controls** are decisions and documents that direct security: policies, risk assessments, onboarding rules.
- **Operational controls** are carried out by people as part of daily work: a guard checking badges, staff training, log review. A log is the record a system keeps of what happened on it, such as who logged in and when.
- **Physical controls** protect the physical world: door locks, fences, cameras, fire suppression.

### Six types: what a control does

- **Preventive controls** stop something from happening. A locked door, a firewall rule blocking a port. A port is a numbered entry point that network traffic uses to reach one particular program on a computer.
- **Deterrent controls** discourage an attacker without physically stopping them. A warning sign, a login banner saying activity is monitored.
- **Detective controls** notice that something happened. Log review, a motion sensor, an alert on failed logins.
- **Corrective controls** fix things after an event. Restoring from backup after ransomware, a fire extinguisher.
- **Compensating controls** stand in when the recommended control can't be used. NIST defines a compensating control as one used instead of a recommended control while still giving "equivalent or comparable protection." Blocking traffic to a server that can't be patched yet is a common example.
- **Directive controls** tell people what to do. A policy, a sign reading "authorized personnel only," a training requirement.

Most controls have one main category and one main type, but some fit more than one: a visible camera both deters and detects. Classify by the use you're describing, and say which use that is. A firewall rule is technical and preventive. A guard patrolling a parking lot is operational and detective. A data-handling policy is managerial and directive.

### Worked example: sorting Northstar's controls

One term first, because the first control uses it. Multi-factor authentication (MFA) means logging in with two or more different kinds of proof, usually something you know (a password) plus something you have. The second proof is called the second factor. It can be a code shown by a phone app, a prompt on your phone that you tap to approve (a push prompt), or a hardware security key, a small device you plug into the computer or tap against it. [What security protects](01-01_cia-and-risk.md) (Lesson 1.1) called this "a second check" on a login.

Northstar Research's IT lead lists the controls protecting the research portal. Let's classify each one with two questions.

*Category: who or what carries it out?* Ask these in order and stop at the first yes.

1. Does it control or watch a physical space or object? Then it is physical, even if electronics are involved. A badge reader is technology, but its job is to control a door.
2. Does hardware or software enforce it automatically? Then it is technical.
3. Is it a decision or a written rule from management? Then it is managerial. A document enforces nothing by itself; it directs the people and systems that do.
4. Is it a task people carry out as part of daily work? Then it is operational.

*Type: when does it act, and how?* A control that acts before an event is preventive if it blocks the action, deterrent if it only discourages it, and directive if it tells people what to do. A control that acts after an event is detective if it notices the event and corrective if it repairs the damage. Compensating is different: it describes why a control exists (it stands in for a recommended one), not when it acts.

| Control | Who or what enforces it? | When does it act? | Category | Type |
| --- | --- | --- | --- | --- |
| The portal requires a password and a code from a phone app | Software | Before: stops logins without both | Technical | Preventive |
| The portal's logs are reviewed every morning by an analyst | A person | After: finds what already happened | Operational | Detective |
| A written policy says research data may not be emailed outside the lab | A document | Before: tells people what to do | Managerial | Directive |
| The server room door has a badge reader | A lock | Before: stops entry | Physical | Preventive |
| Nightly backups are restored if data is lost | Technology and a procedure | After: repairs the damage | Technical | Corrective |

The backup row is technical because the copy itself runs automatically; the procedure is the restore, which a person carries out.

Expect some disagreement between sources on category. This course calls a person reviewing logs operational, because a person does the work every day. Some Security+ study material files "reviewing login reports" under managerial, treating it as a management process. Both readings are defensible: the policy that requires the review is managerial, and the daily act of reviewing is operational. Say which one you mean.

Now look at what's missing. Every preventive control is about logins and doors. Only one control detects anything, and only once a day. If an attacker got in at 9 a.m., nobody would know until the next morning. Sorting the controls didn't just label them; it showed a gap in detection. That is the real purpose of categories and types.

### Check your understanding

1. Staff review lobby camera footage after a reported theft. Explain to a colleague how you'd classify the camera by category and type for this use, and why the use matters.
2. Explain to a colleague why isolating an unpatchable lab instrument on its own segment counts as a compensating control rather than a preventive one alone.
3. A manager has a plain list of 40 controls and asks why you want to sort them by category and by type. Explain what each view would show them.

## Defense in depth and separation of duties

### The problem

Every control fails sometimes. Passwords get phished. Firewalls get misconfigured. Guards get distracted. If an organization relies on a single control, one failure is a breach. Defenders plan for failure in two ways: they stack controls so that one failure is caught by another, and they split power so that no single person's mistake or misconduct can do serious harm alone.

### Defense in depth

**Defense in depth** is a security strategy that uses people, technology and operations together to put several different barriers between a threat and what it wants. NIST describes it in SP 800-53 Rev. 5 as an integrated strategy creating barriers across an organization's layers and missions. Another NIST source describes the same idea in simpler terms: several countermeasures in sequence, so an attack that one technology misses is caught by another.

The key word is *different*. Two firewalls from the same vendor with the same rules are one control twice. A firewall, plus login with a second factor, plus monitoring, plus backups are four controls that fail in different ways.

An analogy: a bank vault isn't protected only by its door. There's a locked building, a guard, cameras, a time lock on the vault, and an alarm. A burglar who defeats one still faces the rest, and the cameras and alarm make sure someone notices.

### Separation of duties

**Separation of duties** is the principle that no single person should have enough privileges to misuse a system alone. NIST's definition notes it can be enforced in advance, by defining roles one person can't hold together, or at the moment of access, as in a **two-person rule**, where a sensitive action needs a second person to approve it.

NIST SP 800-53 control AC-5 (Separation of Duties) asks organizations to identify which duties must be separated and set system access to support that separation. Its examples include keeping business functions apart from the IT support of those functions, and keeping the people who administer access control separate from the people who administer audit logs, the logs kept so that actions can be checked afterward. The second example matters: if the same person can grant themselves access *and* delete the record of it, nobody can catch them.

Separation of duties protects against honest mistakes too. A second reviewer catches errors the first person was too close to see.

### Worked example: layering and splitting at the Twitter incident

Return to the 2020 Twitter incident from the start of this lesson. Using the Department of Financial Services report, let's see where layers and separation could have stopped it.

**Layer 1: employee awareness (operational, preventive).** Attackers phoned employees pretending to be the help desk. Employees believed them. This layer failed.

**Layer 2: multi-factor authentication (technical, preventive).** Twitter used app-based push prompts as a second factor. The attackers had employees approve the prompts themselves, so this layer failed too. The report says hardware security keys would have stopped this attack.

**Layer 3: access to internal tools (technical, preventive).** More than 1,000 employees could use the account-management tools. The first stolen account could not, so this layer held for a moment. The attackers then used that account to find employees who did have access and phished those the next day. A limit shared by more than 1,000 people gave them more than 1,000 chances.

**Layer 4: approval for high-risk actions (separation of duties).** The report recommended that high-risk functions require a second employee's approval. Taking over a world leader's account is a high-risk action. A two-person rule here would have meant one stolen account wasn't enough.

![Four layers stacked between the attackers' phone calls and Twitter's account tools. Employee awareness failed, the phone-app push prompts failed, the limit on internal tools failed because more than 1,000 employees had access, and a second approval for high-risk actions was missing. 130 accounts were taken over.](assets/01-03-twitter-layers.svg)

The lesson: Twitter had layers, but they all failed the same way (a fooled employee) and nothing split the power to take over an account. Good depth means layers that fail *differently*, and separation where one person's compromise must not be enough.

### Check your understanding

4. Northstar's portal is protected by a firewall, a password plus a phone-app code, and nightly backups. An attacker phishes a scientist's password and code, logs in, and quietly copies data for a week. Which layers did the attacker get past, which layer never came into play, and what type of control is missing?
5. Explain to a new administrator why the same person shouldn't both create user accounts and be able to delete the logs that record account creation.
6. Northstar's finance clerk can add a new supplier to the payment system and can also approve payments to suppliers. Describe how this could be misused. Then propose one fix that is set up in advance and one that applies at the moment of the action.

## Least privilege and least functionality

### The problem

Every permission a person or program has is something an attacker inherits if they take it over. Every running service is something an attacker can try to break. A service is a program that runs in the background, usually starting with the computer, and waits to do a job: a print service waits for print jobs. Most systems are built with far more of both than anyone needs, because extra access and default features are convenient. Defenders cut both down to what the work actually requires.

### Least privilege

**Least privilege** is the principle that users, and the programs acting for them, get only the access they need to do their assigned tasks, and nothing more. NIST SP 800-53 control AC-6 states it this way, and its discussion makes two points beginners often miss:

- **It applies to programs, not just people.** A system process should run with the lowest privilege level that still lets it do its job. A web server that runs as an administrator gives an attacker administrator access the moment it's compromised.
- **It can mean more accounts, not fewer.** Organizations may create additional roles or accounts to keep privileges small. An IT administrator should use an ordinary account to read email and a separate administrator account only for administrative work, so a phishing link opened from email doesn't run with administrator power.

A **service account** is an account used by a program rather than a person, such as the account a backup tool uses to read files. Service accounts are easy to overlook and often given broad access "to make it work." They need least privilege as much as people do.

### Least functionality

**Least functionality** means configuring a system to provide only the capabilities its mission needs, and turning off or blocking everything else. NIST SP 800-53 control CM-7 asks organizations to configure systems for essential capabilities only and to prohibit or restrict functions, ports, protocols, software and services they don't need.

A protocol is an agreed set of rules for how two programs talk to each other over a network. Web browsing, email and file transfer each use their own. A service usually waits for traffic on a port and speaks one protocol, so an unneeded service means an open port and a protocol the system has no reason to accept. Later modules cover all three in detail. For now, read "functions, ports, protocols, software and services" as "everything the system is able to do or accept."

The control's discussion gives typical targets: functions and services switched on by default that aren't needed, unused software, and unused ports and protocols. It also cautions against running many services on one component, because each added service adds risk.

Least privilege and least functionality are two sides of one idea: shrink what an attacker could use. Least privilege shrinks what an account can *do*. Least functionality shrinks what a system *offers*.

### Worked example: tightening Northstar's file server

Northstar's file server stores research data. Here's what the IT lead finds, and how each finding maps to the two principles.

**Finding 1: all 40 scientists are in a group with write access to every project folder.** A scientist only works on one or two projects. *Least privilege:* give each scientist write access only to their own project folders, and read access only where a collaboration needs it. Now one phished scientist exposes one project, not all of them.

**Finding 2: the backup software's service account is a domain administrator, an account with full control over every computer and account on the office network.** It only needs to read files to copy them. *Least privilege:* create a service account that can read the data folders and write to the backup storage, and nothing else.

**Finding 3: the server also runs a print service, an old file-transfer service and a web-based admin panel reachable from the whole office.** Nobody prints from it, the file-transfer service was used once in 2019, and only the IT lead uses the admin panel. *Least functionality:* remove the print and file-transfer services, and limit the admin panel to the IT lead's workstation.

**Finding 4: the IT lead uses one account for email and server administration.** *Least privilege, using an extra account:* create a separate administrator account used only for administration, and keep the everyday account ordinary.

After these changes the server does the same job for its users. What changed is how much an attacker could get from any single foothold.

### Check your understanding

7. A web application runs as the system's administrator account "so permission errors don't happen." Which principle does this break, and what happens if an attacker exploits the application?
8. A user says the extra services on their new laptop do no harm if they never use them. Explain the principle that disagrees and what you'd do with the remote-desktop, game store and file-sharing services.
9. An administrator complains that having a separate admin account is a hassle. Explain to them what the second account protects against.

## Common mistakes

**Relying on one kind of control.** A team with strong preventive controls and no detective ones won't know when prevention fails, and sooner or later it will. Sort your controls by type and look for empty columns.

**Calling repetition "depth."** Stacking identical controls only adds cost. Layers should fail in different ways: one technical, one human, one that detects, one that recovers.

**Letting one person hold both the keys and the logbook.** Whoever can grant access should not also be able to erase the record of it. Split duties that would let one person act and hide the action.

**Forgetting non-human accounts.** Service accounts and applications often run with far more privilege than people, because "it made the error go away." Apply least privilege to them first; attackers often target them.

**Leaving defaults on.** Vendors enable features so products work out of the box, not so they're secure. Every default service you don't need is an extra way in. Turn it off, then confirm it's off.

## Try it

This exercise takes about 45 minutes. Parts 1 to 4 use only what this lesson taught and need a notebook. Part 5 looks at your own computer. Compare your answers with the ones at the end only after you finish each part.

Northstar's new lab-booking system lets scientists reserve lab time on a website. The lab door opens only for people with a booking. The system has these controls:

- A. A sign on the lab door says "Booked users only. Access is logged."
- B. The booking website requires a password and a hardware security key.
- C. The lab door has a badge reader that unlocks only for a person with a current booking.
- D. A weekly report lists who entered the lab, and the lab manager reviews it.
- E. A written policy says only the lab manager may approve bookings.
- F. The booking database is copied every night, and the IT lead restores the copy if data is lost.
- G. The badge reader runs old software that can't be updated until next year, so IT has put it on a separate network that only the booking server can reach.

A review of the system also finds these facts:

1. The lab manager can approve bookings and can also edit the entry logs.
2. Every one of the 40 scientists can view and cancel anyone's bookings. Each scientist only needs to manage their own.
3. The booking application connects to its database with the database administrator account, the account that has full control of the database.
4. The booking server also runs an email service nobody uses and a test database left over from setup.

**Part 1: classify (outcome 1).** Draw a table with the columns Control, Who or what carries it out, When and how it acts, Category, Type. Fill in one row for each of controls A to G, using the ordered questions from the first worked example. Control A makes two statements; give each statement its own row. You should end up with eight rows. Then check whether you used each of the six types at least once.

**Part 2: find the layers (outcome 2).**

a. A stranger on the internet wants to change booking records. Which of controls A to G stand in the way or limit the damage?
b. A stranger in the corridor wants to walk into the lab. Which controls stand in the way or would reveal it afterward?
c. A scientist's password and security key are both stolen and used on the website. Which control would notice? How long could the misuse go on?
d. Name one layer this system is missing and the type of control that would fill it.

**Part 3: separation of duties (outcome 3).** Which of facts 1 to 4 breaks separation of duties? Describe one way it could be misused and one honest mistake it would hide. Propose a fix, and say whether your fix is set up in advance or applies at the moment of the action.

**Part 4: least privilege and least functionality (outcome 4).** For each of the three remaining facts, name the principle and propose a fix. Then write one sentence saying what an attacker who took over that one account or server could do before your fix and after it. One fact concerns a user, one a program's account and one a server; say which is which.

**Part 5: look at your own computer.** Least functionality starts with knowing what is switched on, and least privilege starts with knowing what your own account can do. The commands below only read information. They change nothing. Do not stop or disable anything in this part.

The main path is Windows 11. There are five steps.

Step 1: open the command window. Click Start, type PowerShell, and click Windows PowerShell. Do not choose "Run as administrator." A window opens with a line ending in `>`. That line is the prompt: you type a command after it and press Enter.

Step 2: count the running services. Type this and press Enter:

**Windows PowerShell**

```powershell
# List every service, keep (|) only those whose Status equals (-eq) Running, and count what is left
Get-Service | Where-Object Status -eq Running | Measure-Object
```

What it does: `Get-Service` lists every service on the computer. The `|` character is called the pipe, and it hands the result of one command to the next. On a US keyboard you type it with Shift plus the backslash key. `Where-Object Status -eq Running` keeps only the services whose Status equals Running (`-eq` means "equals"). `Measure-Object` counts what is left.

What to look at: the Count line is how many services are running. The other lines (Average, Sum and the rest) have no values; ignore them. Write the number down.

If your result differs: red text means you mistyped something and the command did not run. Nothing has been changed. Check the spelling, the spaces and the two pipe characters, then try again.

Step 3: see the names. Run the same command without the counting step:

**Windows PowerShell**

```powershell
# List every service and keep only the running ones, this time showing their names instead of a count
Get-Service | Where-Object Status -eq Running
```

What to look at: a table with three columns, Status, Name and DisplayName, and one row for each running service. Name is the service's short name and DisplayName is its readable name. One row from the Windows 11 PC used for this course reads `Running  Appinfo  Application Information`. Pick one you don't recognize and write down both names.

Step 4: see what is waiting for network connections. Run:

**Windows PowerShell**

```powershell
# List TCP connections in the Listen state (a program waiting for someone to connect); show only the first 5
Get-NetTCPConnection -State Listen | Select-Object -First 5
```

What it does: `Get-NetTCPConnection` lists network connections. `-State Listen` keeps only the ones where a program is waiting for someone to connect. `Select-Object -First 5` shows the first five rows so the list stays short.

What to look at: the LocalPort column is the port number a program is waiting on. The LocalAddress column says who can reach it: `127.0.0.1` or `::1` means only programs on this same computer, and `0.0.0.0` or `::` means any network the computer is connected to. Any other address means only the one network that address belongs to. Write down one port and its address.

If your result differs: if the list is empty or you get an error, write that down and move on. You will return to this command in the networking modules.

Step 5: see what your account can do. Run:

**Windows PowerShell**

```powershell
# Show the account you are logged in as; /groups lists the groups it belongs to
whoami /groups
```

What it does: `whoami` shows the account you are logged in as, and `/groups` lists the groups your account belongs to. A group is a named set of accounts that share the same access.

What to look at: find the line that starts with `BUILTIN\Administrators`. If it is not there, you are using a standard account, which is what least privilege recommends for everyday work. If it is there, your everyday account can act as an administrator. If that line also says "Group used for deny only", Windows is holding the administrator power back until you approve a prompt.

If you already have a Linux terminal, you can run the Linux versions as well. If you don't, skip them and come back after [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7).

**Linux**

```bash
# List the services that are running now, one per row (press q to leave the list)
systemctl list-units --type=service --state=running
```

This lists the running services, one per row, and the last lines give the total. If the list stays on screen, press `q` to leave it.

**Linux**

```bash
# List network connections: -t TCP only, -l only those waiting for a connection, -n port numbers instead of names
ss -tln
```

`ss` lists network connections. `-t` keeps TCP connections, `-l` keeps the ones waiting for a connection and `-n` shows port numbers instead of names. The port is the number after the last colon in the Local Address:Port column.

**Linux**

```bash
# Show your account and the groups it belongs to (look for sudo)
id
```

This shows your account and its groups. On Ubuntu, look for `sudo` in the list: it means the account can act as administrator after entering its password.

On a Mac, come back to this part after [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7) and run the Linux commands in the terminal you set up there.

Record four things in your notebook: how many services are running, one listening port with its address, whether your account is in an administrators group, and the name of one service you don't recognize. Then answer two questions. How would you find out what that service does and whether this computer needs it, without switching it off? Which of the two principles from this lesson does each of your four findings relate to?

Don't post this output publicly: it describes your own machine.

**Part 6: Test yourself with Professor Messer's free Security+ material (optional, online)**

Purpose: this course maps its lessons to CompTIA Security+ SY0-801. Professor Messer publishes a free video course for that exam and a free weekly pop quiz. Checking yourself against an outside source shows whether the control types from this lesson stick when the wording isn't the course's.

**Before you do it:** nothing to install and no payment. Professor Messer's SY0-801 course page, read December 14, 2026, says the video course, the live study groups and the pop quiz questions are free; his course notes, practice exams and the CertMaster products are paid, and this part needs none of them. The weekly pop quiz comes by email, so join it only if you want that.

Do:

1. Open the free SY0-801 course page at `https://www.professormesser.com/sy0-801-certification-course/` and follow the link to the free video course.
2. Find the video for the exam objective on security controls (the categories and types of control) and watch it.
3. Without looking back at this lesson, write one example of your own for each control category (technical, managerial, operational, physical) and each control type (preventive, deterrent, detective, corrective, compensating, directive) that the video names.
4. Compare your list with this lesson's worked examples and with the video. Mark any example you placed differently and decide which placement is right, and why.

Expected: a short list, one example per category and type, with at most a few disagreements, each settled with a reason.

If it differs: if the page shows a different exam version first, choose SY0-801 in its menu: the page also still lists the SY0-701 course, whose exam has the English retirement date June 11, 2027. If a video names a control type this lesson doesn't, add it to your notes rather than forcing it into one of the lesson's.

## Summary

- A security control is a safeguard that protects confidentiality, integrity and availability. NIST SP 800-53 Rev. 5 is the U.S. government's control catalog.
- Controls have a category (technical, managerial, operational, physical) and a type (preventive, deterrent, detective, corrective, compensating, directive). Sorting by both reveals gaps.
- Defense in depth layers different controls so one failure is caught by another.
- Separation of duties keeps any single person from being able to misuse a system alone, often through a two-person rule.
- Least privilege gives users and programs only the access their tasks need, including service accounts.
- Least functionality turns off every function, port, protocol and service a system doesn't need.
- The 2020 Twitter incident showed three of these failing together: layers that all failed the same way (weak defense in depth), powerful tools open to more than 1,000 employees (least privilege) and no second approval for high-risk actions (separation of duties).

### Key terms

- **Security control:** A safeguard or countermeasure that protects the confidentiality, integrity and availability of a system and its information.
- **Technical controls:** Controls enforced by technology, such as firewalls and encryption.
- **Managerial controls:** Decisions and documents that direct security, such as policies and risk assessments.
- **Operational controls:** Controls carried out by people in daily work, such as guards, training and log review.
- **Physical controls:** Controls that protect the physical environment, such as locks, fences and cameras.
- **Preventive controls:** Controls that stop an event from happening.
- **Deterrent controls:** Controls that discourage an attacker without stopping them.
- **Detective controls:** Controls that notice an event has happened.
- **Corrective controls:** Controls that repair damage after an event.
- **Compensating controls:** Controls used instead of a recommended control that give equivalent or comparable protection.
- **Directive controls:** Controls that tell people what to do, such as policies and signs.
- **Defense in depth:** A strategy of layering different people, technology and operations controls so one failure is caught by another.
- **Separation of duties:** The principle that no single person should have enough privileges to misuse a system alone.
- **Two-person rule:** A requirement that a sensitive action be approved by a second person.
- **Least privilege:** Giving users and the programs acting for them only the access their assigned tasks need.
- **Service account:** An account used by a program rather than a person.
- **Least functionality:** Configuring a system to provide only the capabilities it needs and disabling the rest.

## Check your answers

1. **Physical and detective.** The camera protects a physical space, and reviewing footage finds what already happened. (Some people class a visible camera as deterrent too; the review use described here is detective.)
2. **Compensating.** The recommended control, patching, can't be applied, so isolation stands in and gives comparable protection by keeping attackers from reaching the instrument.
3. **Because each view shows different gaps.** Category shows whether you rely on only one kind of enforcement, such as only technology. Type shows whether you can prevent, detect and recover, or only one of those.
4. **The firewall and the login were passed; the backups never came into play; a detective control is missing.** The firewall allows logins to the portal, so a login with stolen proof goes straight through. Backups are corrective and help when data is lost or damaged, not when it is copied. Nothing here notices misuse. A detective control, such as an alert on unusual logins or large downloads, is the missing layer.
5. **Separation of duties.** The administrator could create an account for themselves or someone else and erase the evidence. NIST AC-5 gives this exact case: separate those who administer access from those who administer audit logs.
6. **The clerk could add a fake supplier and approve a payment to it, and an honest mistake in either step would go unchecked.** In advance: split the roles so the person who adds suppliers cannot approve payments. At the moment of the action: a two-person rule, where a payment to a new supplier needs a second person's approval.
7. **Least privilege.** If an attacker exploits the application, they get the administrator's full power over the system instead of the application's limited rights.
8. **Least functionality.** Turn off or remove the remote-desktop, game store and file-sharing services, then check they are really off.
9. **So the everyday account can't do admin damage.** Email and web browsing happen on the ordinary account. If that account is phished, the attacker doesn't get administrator rights. NIST's AC-6 discussion notes organizations may create additional accounts to keep privileges minimal.

**Try it answers.**

Part 1.

| Control | Category | Type | Why |
| --- | --- | --- | --- |
| A, "Booked users only" | Physical | Directive | A sign at a door that tells people what to do |
| A, "Access is logged" | Physical | Deterrent | It blocks nobody; it discourages misuse |
| B | Technical | Preventive | Software refuses a login without both proofs |
| C | Physical | Preventive | It is electronic, but its job is to control a door, and physical is asked first |
| D | Operational | Detective | A person reviews what already happened (managerial is defensible if you mean the requirement to review) |
| E | Managerial | Directive | A written rule from management |
| F | Technical | Corrective | It repairs the damage after data is lost |
| G | Technical | Compensating | Updating is the recommended control and can't be done yet, so isolation stands in |

All six types appear. If one is missing from your table, recheck A and G, the two most often misread.

Part 2. (a) B stops a login without both proofs, and F limits the damage if records are changed or destroyed. G doesn't count here: it protects the badge reader, not the booking records. (b) A discourages and instructs, C blocks the door, and D would reveal the entry afterward. (c) Nothing watches the website. D covers door entries only, and even there the review is weekly, so misuse of the website could continue until someone happens to notice. (d) Strong answers: a **detective** control on the website, such as an alert when bookings are changed or canceled in bulk or when an account logs in from a new place, or a daily review in place of a weekly one.

Part 3. **Fact 1.** The manager could approve a booking for someone who should not have one and then remove the entry from the log, and an honest mistake in an approval would leave no reliable record to check. Fix in advance: take log editing away from the manager, or make the logs read-only for everyone and copy them to a system the manager cannot change. Fix at the moment of the action: require a second person to approve any change to a log.

Part 4. **Fact 2 is least privilege for a user.** Let each scientist view and cancel only their own bookings. Before: one phished scientist could cancel everyone's lab time. After: only their own. **Fact 3 is least privilege for a program's account.** Give the application its own database account that can read and write the booking tables and nothing else. Before: an attacker who exploited the application controlled the whole database. After: only the booking tables. **Fact 4 is least functionality for a server.** Remove the email service and the test database. Before: two extra programs an attacker could try to break. After: only the booking system is offered.

Part 5. Your numbers will differ. A strong answer gives the count, one port with its address, the group check and the name of a service, and it describes how to learn about that service before touching it: look up its exact name, see what it runs (the Services app on Windows, `systemctl status NAME` on Linux) and ask whoever manages the computer. Switching services off comes after you know what they do. The service count and the listening port relate to least functionality; the group check relates to least privilege.

For comparison, on the Windows 11 PC used to write this course, 156 services were running, the listening ports included 60008 and 49670, and `whoami /groups` listed `BUILTIN\Administrators` in a window running with administrator rights. Yours, run from a normal window, may differ on that line. In the course's WSL2 Ubuntu 24.04 terminal (November 2026), 14 services were running (among them `cron`, `dbus` and `rsyslog`), `ss -tln` showed only port 53, used for name lookups, on local addresses, and `id` showed the account in the `sudo` group. An everyday account with administrator power is exactly what least privilege warns about, which is why Ubuntu asks for your password with `sudo` before acting as administrator.

**Part 6.** Answers vary. What counts is that each example does what its type says: a locked server room is physical and preventive, a log review is operational and detective, an acceptable use policy is managerial and directive. A disagreement is usually one control doing two jobs, such as a camera that deters and also detects; name both.

## Sources and further reading

- New York State Department of Financial Services, [Twitter Investigation Report](https://dfs.ny.gov/reports-and-publications/other-reports/Twitter_Report) (2020): attack method, 130 accounts, 45 used to tweet, about $118,000, more than 1,000 employees with tool access, and recommendations on access, approvals and security keys.
- NIST, [SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (September 2020, updated December 10, 2020; Release 5.2.0 August 27, 2025): controls AC-5 Separation of Duties, AC-6 Least Privilege and CM-7 Least Functionality.
- NIST Computer Security Resource Center Glossary: [security control](https://csrc.nist.gov/glossary/term/security_control), [defense-in-depth](https://csrc.nist.gov/glossary/term/defense_in_depth), [least privilege](https://csrc.nist.gov/glossary/term/least_privilege), [separation of duty](https://csrc.nist.gov/glossary/term/separation_of_duty) and [compensating security control](https://csrc.nist.gov/glossary/term/compensating_security_control).
- CompTIA, [Security+ V7 (SY0-701)](https://www.comptia.org/en-us/certifications/security/v7/), opened January 1, 2027, for the retirement dates; control categories and types as taught for objective 1.1, summarized by [Professor Messer, Security Controls (SY0-701 1.1)](https://www.professormesser.com/security-plus/sy0-701/sy0-701-video/security-controls-sy0-701/).
- Further reading: the AC and CM families in [SP 800-53 Rev. 5](https://doi.org/10.6028/NIST.SP.800-53r5), especially the discussion sections of AC-5, AC-6 and CM-7.
- Professor Messer, [SY0-801 CompTIA Security+ certification course](https://www.professormesser.com/sy0-801-certification-course/), read December 14, 2026 and rechecked December 18, 2026: the video course, study groups and pop quiz questions are free ("100% Free"); course notes, practice exams and CertMaster products are paid; SY0-801 released November 17, 2026, SY0-701 retiring June 11, 2027 (the page's FAQ, December 18, 2026). Used by Try it Part 6 (optional).

---

Previous: [Security roles and career paths](01-02_careers.md) (Lesson 1.2)

[Module 1 overview](00_Module_overview.md)

Next: [Law, ethics and permission](01-04_law-and-ethics.md) (Lesson 1.4)
