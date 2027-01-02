# Lesson 1.2: Security roles and career paths

Module 1: Security orientation · about 90 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

Search a job board for "cybersecurity" and you'll get thousands of postings with titles that seem to mean the same thing: Security Analyst, Cyber Defense Analyst, Information Security Specialist, SOC Analyst I. Then you read the requirements and they're all different. One wants packet analysis, another wants audit experience, a third wants you to write Python. Some ask for five years of experience for an "entry-level" role.

That confusion costs beginners months. People study for the wrong certification, build projects nobody screens for, or apply for jobs that are really three years beyond where they are.

This lesson gives you a map. You'll learn the five job families most people mean when they say "security," and a sixth, IT support and administration, which is not a security job but a common way in. You'll see what each one does all day and the realistic routes into them, including which certifications matter and what they can't do for you. The rest of the course is organized so that each module builds skills one or more of these families use, so knowing the families also tells you why each module is there.

## Before you start

This lesson assumes [What security protects](01-01_cia-and-risk.md) (Lesson 1.1), because the job descriptions use threat, vulnerability and risk as that lesson defined them. It sits early in Module 1 so you can choose a direction before the technical work starts.

## What you'll be able to do

- Describe what a SOC analyst, security engineer, incident responder, penetration tester and GRC analyst each do, and name the evidence each produces.
- Classify a real job posting into a job family by reading its duties, not its title.
- Explain what Network+, Security+ and CySA+ each cover and who they are designed for.
- Identify the common entry routes into security work and the four things employers screen for in entry-level candidates.
- Build a realistic first-year plan that pairs a target role with skills, a certification and evidence.

## Security job families

### The problem

Job titles in security are unreliable. Two companies can use the title "Security Analyst" for completely different work, and two different titles can describe the same job. If you choose a direction by title, you'll be guessing.

What stays stable is the *work*. Every security job is a set of tasks, and the tasks cluster into a few families. Once you can recognize the family from the duties, the title stops mattering.

### A common language: the NICE Framework

The U.S. government publishes a shared vocabulary for this. The **NICE Framework** describes cybersecurity work as a set of **work roles**, where a work role is a defined set of tasks and the knowledge and skills needed to do them. Its full name is the Workforce Framework for Cybersecurity, and the National Institute of Standards and Technology publishes it as NIST Special Publication 800-181 Revision 1. NICE stands for National Initiative for Cybersecurity Education. Employers, schools and government agencies use it to write job descriptions and training plans.

NIST keeps the framework's lists of roles separate from the publication so they can be updated. As of November 2026, the current list is NICE Framework Components version 2.2.0, announced by NIST on April 28, 2026. Roles are grouped into categories such as Oversight and Governance, Design and Development, Implementation and Operation, Protection and Defense, and Investigation. Each role has an ID like PD-WRL-001.

You don't need to memorize the framework. It's useful because it describes work by tasks, which is exactly how you should read a job posting. In this course, a **job family** means a group of jobs that share the same core tasks, whatever their titles say. Here are six families, each with the NICE work roles closest to it. The first five are security work. The sixth, IT support and administration, is where many people start.

Before the families, a few working words. The descriptions below and real job postings use them constantly. Later modules teach each one properly; for now you only need the plain meaning.

- A log is a record a computer keeps of what happened on it and when: who signed in, which program started, which connection was refused.
- An alert is a message from a security tool saying that something it saw might be an attack. Many alerts turn out to be harmless, which is why a person has to check them.
- A ticket is the written record of one piece of work (one alert, one request, one problem) in a tracking system, so anyone can see what was done and what is still open.
- Triage means sorting incoming alerts quickly: which are real, which are urgent and which can be closed.
- To escalate is to hand a case to someone with more authority or expertise, with your evidence attached.

Four more words appear in passing. A firewall is a device or program that allows or blocks network traffic according to rules. Hardening means changing a system's settings so there are fewer ways to attack it. A control is any safeguard that reduces risk, such as a lock, a password rule or a backup; the next lesson is about controls. A framework, in security management, is a published list of controls or practices that an organization measures itself against. That is a different meaning from the web framework in the Equifax example, which was a software toolkit for building websites.

### 1. SOC analyst

A **security operations center (SOC)** is the team that watches an organization's systems for signs of attack and responds to alerts, often around the clock. A **SOC analyst** reviews alerts from security tools, decides which ones are real, gathers evidence, and escalates or closes them.

- **Closest NICE role:** Defensive Cybersecurity (PD-WRL-001), responsible for analyzing data collected from cybersecurity defense tools to reduce risk.
- **A typical day:** working through an alert queue, searching logs, checking whether a login was really the employee, writing ticket notes another analyst can follow.
- **Evidence the job produces:** triage notes, escalations, short incident summaries.
- **Where this course builds it:** logging, SIEM (the tool that collects logs from many systems in one place and raises alerts) and detection (Modules 14 and 15), plus the networking and operating system foundations underneath them.

It is one of the most common entry points into security, which is why this course spends so much time on its skills.

### 2. Security engineer

A **security engineer** builds and maintains the defenses: configuring firewalls, deploying endpoint protection, hardening servers, automating checks, and designing how systems should be protected.

- **Closest NICE roles:** Systems Security Analysis (IO-WRL-006) for implementing and operating security, and Cybersecurity Architecture (DD-WRL-001) for designing it.
- **A typical day:** changing a configuration through change control (the organization's process for approving and recording changes), writing a script that checks every server for a setting, reviewing a design for a new system.
- **Evidence the job produces:** configurations, scripts, design documents, change records.
- **Where this course builds it:** operating systems, network defenses, identity, architecture, cloud and containers.

Engineering roles usually expect prior IT experience. Few people start here; many arrive after a year or more in IT or a SOC.

### 3. Incident responder

An **incident responder** takes over when an alert turns out to be a real compromise. They work out what happened, how far it spread, how to contain it and how to recover.

- **Closest NICE role:** Incident Response (PD-WRL-003), responsible for investigating, analyzing and responding to cybersecurity incidents.
- **A typical day:** quiet weeks of preparation and exercises, broken by intense days of building timelines, isolating machines and communicating with managers.
- **Evidence the job produces:** timelines, containment decisions, incident reports.
- **Where this course builds it:** incident response and digital forensics (Modules 16 and 17).

Responders are often promoted from SOC roles, because they need the same log and system skills plus judgment under pressure.

### 4. Penetration tester

A **penetration tester** is hired to attack a system, with written permission, to find weaknesses before criminals do. Then they write a report explaining what they found and how to fix it.

- **Closest NICE role:** Vulnerability Analysis (PD-WRL-007), responsible for assessing systems and networks to find deviations from acceptable configurations and policy, and for measuring how well layered defenses hold up.
- **A typical day:** reading the scope and rules for a test, running scans, trying to chain findings together, and spending a large share of the time writing the report.
- **Evidence the job produces:** test plans, findings with proof, remediation advice.
- **Where this course builds it:** web and API security and authorized testing (Modules 21 and 22), always inside your own lab.

This is the role beginners most often want first, and one of the hardest to start in. A tester has to understand systems well enough to break them, which means networking, operating systems and web technology come first. The written authorization is not a formality: testing without the owner's permission can be a crime, which is why every hands-on step in this course stays inside your own lab.

### 5. GRC analyst

**Governance, risk and compliance (GRC)** is the part of security that sets policy, measures risk and proves to auditors and regulators that controls work. A **GRC analyst** maintains risk registers, maps controls to frameworks, collects audit evidence and explains security in business terms. A risk register is the organization's list of known risks, each with a score and an owner. An audit is a formal check, by someone independent, of whether the organization does what its own rules and its chosen frameworks say.

- **Closest NICE role:** Security Control Assessment (OG-WRL-012), responsible for independently assessing whether management, operational and technical security controls work.
- **A typical day:** interviewing a system owner, checking whether evidence proves a control, updating a risk register, preparing for an audit.
- **Evidence the job produces:** risk assessments, policy documents, audit findings.
- **Where this course builds it:** governance, risk and compliance (Module 27), building on the risk ideas from the previous lesson.

GRC is often the most accessible family for people coming from business, healthcare, finance or quality roles, because it rewards careful documentation and an understanding of how organizations run. It still requires real technical literacy: you can't judge whether a control works if you don't understand the system.

### 6. IT support and administration

This family keeps an organization's computers, accounts and networks working. It is not itself a security job, but it is a common way into one. An **IT support specialist** helps the people who use the systems. A **systems administrator** sets up and maintains the systems themselves.

- **Closest NICE roles:** Technical Support (IO-WRL-007), responsible for helping customers use their hardware and software, and Systems Administration (IO-WRL-005), responsible for setting up and maintaining a system or parts of it.
- **A typical day in support:** working through a ticket queue, finding out why a laptop will not connect, resetting a password after checking who is asking, and escalating what you can't fix.
- **A typical day in administration:** installing updates, managing accounts and permissions, checking that backups ran, and fixing servers and networks.
- **Evidence the job produces:** tickets, step-by-step guides, change records, backup and update records.
- **First titles to search for:** help desk technician, IT support technician, desktop support technician.
- **Where this course builds it:** IT support fundamentals (Module 0), operating systems, networking, identity and directories (Modules 2 to 5, 7, 10 and 11).

What is asked differs between the two halves. The U.S. Bureau of Labor Statistics (BLS) says network support workers typically need an associate's degree and user support workers some college courses, though user support jobs don't always need a college degree. It lists no earlier related work experience for them, and says many move on to other IT jobs, such as systems administrator or information security analyst. Administrators typically need a bachelor's degree, BLS says, while some employers ask for a certificate or an associate's degree.

This course's advice: treat support as the usual first job and administration as the job that usually follows after some years. BLS gives no number of years, so read the experience line of each administrator posting before you apply.

### Where cloud, identity, application and vulnerability work fit

Postings also name these four specialties. They aren't extra families. Read the duties, as with any posting, and expect most of them to sit here:

- **Cloud security:** usually security engineering, on rented systems. Modules 23 and 24 teach it.
- **Identity and access:** creating and removing accounts is administration; designing sign-in and access rules is security engineering. Modules 10 and 11.
- **Application security:** finding and fixing flaws in software, between security engineering and penetration testing. Modules 20 and 21. Many people come to it from software development.
- **Vulnerability management:** scanning, ranking and following up fixes. It sits between security engineering and GRC, and its closest NICE role is the penetration tester's, Vulnerability Analysis. Module 18.

### How the families connect

The families feed each other. A penetration tester's finding becomes an engineer's fix. A SOC analyst's escalation becomes an incident responder's case. The responder's report becomes a GRC analyst's risk entry and an engineer's new control. Administrators put many of those fixes and controls in place, and support staff are often the first to hear that something looks wrong. Knowing the families means knowing who you'll work with, not just what you'll do.

Artificial intelligence (AI) assistants are now part of the work in every family. Analysts and engineers use them to summarize alerts, draft search queries and detection rules, and explain unfamiliar logs or code, and NIST's draft Cyber AI Profile (December 2025) names AI-enabled cyber defense as one of its three focus areas. The assistant doesn't take over the responsibility: you check everything it drafts against the data, a source or a test before it goes into a ticket, and you give it evidence or customer data only where your organization has decided that's allowed. Elective A, at the end of the course, has a lesson on using AI in security operations.

![The six job families and how their work flows: a SOC analyst's escalation becomes an incident responder's case, the responder's report becomes a GRC analyst's risk entry and a security engineer's new control, a penetration tester's finding becomes an engineer's fix, and IT support and administration puts the fix in place.](assets/01-02-families-connect.svg)

### Worked example: reading a job posting by its duties

Northstar Research posts this opening. Read it the way a hiring manager wrote it: for the tasks.

> **Information Security Specialist I.** Monitor alerts from our endpoint and email security tools. Review authentication logs for suspicious activity. Document findings in tickets and escalate confirmed incidents to the on-call lead. Help maintain playbooks for common alert types. Requirements: understanding of networking (TCP/IP, DNS), Windows and Linux logs; Security+ or equivalent knowledge preferred.

**Step 1: Ignore the title.** "Information Security Specialist" could be anything.

**Step 2: List the verbs.** Monitor alerts. Review logs. Document. Escalate. Maintain playbooks.

**Step 3: Match the verbs to a family.** Monitoring alerts and reviewing logs is triage. Escalating confirmed incidents means someone else handles the response. That is the SOC analyst family, closest to the NICE Defensive Cybersecurity role.

**Step 4: Read the requirements as a study list.** Networking, Windows and Linux logs, and Security+-level knowledge. Every one of those is taught in the foundation modules of this course (Modules 2 to 8). You will not know every word in a posting yet. Here, TCP/IP and DNS are the basic rules computers use to talk over a network and to look up names, an endpoint is a user's device such as a laptop, and a playbook is a written step-by-step procedure for one type of alert. Do not skip an unknown word: write it on your gap list.

**Step 5: Notice what's absent.** No penetration testing, no policy writing, no firewall design. If your goal is penetration testing, this job can still be a good first step (you'll learn how attacks look from the defender's side), but you should apply knowing that.

The same method works on any posting: verbs first, family second, requirements as a gap list. Some postings mix families, especially at small employers where one person covers several jobs. When the verbs point to two families, count the duties on each side, call the posting by the family with more, and note the second. The second family tells you what else you would be asked to do.

### Check your understanding

1. A friend applying for a "Cyber Analyst" job says it must be SOC work. The duties are the risk register, mapping controls to NIST and ISO, and audit evidence. Explain to them which job family this really is and how you can tell.
2. A classmate is picking jobs to apply for by the most exciting titles. Explain to them why reading the duties is the better guide.
3. A SOC analyst escalates a confirmed compromise. Which job family usually takes the case next, and what is one piece of evidence that family produces?

## Entry routes and certifications

### The problem

Most entry-level security postings ask for some combination of a degree, experience and certifications. Beginners often read that as a checklist and assume a certification alone opens the door. It rarely does. To plan well, you need to know what employers actually screen for, what each common certification proves, and what it doesn't.

### What the labor data says about entry

The U.S. Bureau of Labor Statistics (BLS) tracks the occupation it calls information security analysts, which covers most of the five security families above. Its Occupational Outlook Handbook reports, as of the May 2025 data:

- **Pay:** a median annual wage of $129,180. The median is the middle of everyone in the occupation, including people with many years of experience, so it is not a starting salary. BLS does not publish a starting figure, but it reports that the lowest-paid 10 percent earned less than $75,090 and the highest-paid 10 percent more than $199,850. Expect a first role to sit toward the lower end, and expect pay to vary by region and employer.
- **Size and growth:** about 192,900 jobs in 2025, with employment projected to grow 21 percent from 2025 to 2035, much faster than average, and about 14,100 openings a year.
- **Education:** typically a bachelor's degree in a computer-related field, although some workers enter with a high school diploma plus relevant training and certifications.
- **Experience:** usually less than five years in a related occupation first. Many analysts start in IT departments, often as network and computer systems administrators.

Two things stand out. The pay and growth are real. And the path BLS describes often runs *through* IT, not straight into security. Treat both facts together: the field is worth entering, and most people enter it from a neighboring job.

### Four common entry routes

An **entry route** is the path someone takes from where they are now to their first security role. These are the common ones:

1. **IT first.** Start in the sixth family, usually in help desk or desktop support, then move into a SOC or security engineering role. Plan on one to two years or more. This is the route BLS describes when it says many analysts have experience in an IT department first.
2. **SOC directly.** Some organizations, especially managed security providers that run SOCs for many clients, hire junior analysts with strong fundamentals, a certification and evidence of hands-on work but little job experience.
3. **Lateral from another field.** People from compliance, auditing, healthcare, finance or manufacturing quality often move into GRC, bringing knowledge of how their industry is regulated. People from software development often move into application security.
4. **Degree and internship.** A computing degree with one or more security internships. The internship is often what turns the degree into an offer.

None of these is the "right" one. The right one is the route that starts closest to where you already are.

### What certifications are and what they prove

A **certification** is a credential from a vendor or professional body showing that you passed its exam on a defined body of knowledge. Many security exams include **performance-based questions**, which ask you to complete a task in a simulated environment rather than pick an answer.

A certification proves you know a body of material at one point in time. It doesn't prove you can do the job. Employers use certifications as a filter, especially for entry roles and government work, and then test your skills in interviews.

These three exams from CompTIA come up most often for entry roles. CompTIA is a company that certifies IT workers. Until its name and its certifications were sold, it was part of a trade association, which took the name GTIA in January 2025. Its exams are vendor-neutral, meaning they test general knowledge and not one company's products. All details below are from CompTIA's official pages, as of October 2026; the Security+ row was rechecked on November 19, 2026, and the dates of Security+ and CySA+ on January 1, 2027. Three things in the table need explaining. The exam code (such as N10-009) and the version (V7, V8) identify one edition of an exam. CompTIA replaces each edition roughly every three years, so check the current version before you buy study material. The passing score is a scaled score on CompTIA's own scale of 100 to 900. CompTIA does not publish how many questions you need to answer correctly, so do not read 750 as a percentage of the questions. And A+, in the first row, is CompTIA's entry-level IT support certification, the step before Network+.

| Certification | Current exam | Format | Passing score | CompTIA's recommended experience |
| --- | --- | --- | --- | --- |
| Network+ | N10-009 (launched June 20, 2024) | Up to 90 questions, 90 minutes | 720 on a 100 to 900 scale | A+ and 9 to 12 months as a junior network administrator or network support technician |
| Security+ | SY0-801 (V8, launch date November 17, 2026); SY0-701 (V7) has the English retirement date June 11, 2027, and August 13, 2027 in Japanese, Portuguese, Spanish and Thai | Up to 90 questions, 90 minutes | 750 on a 100 to 900 scale | Two years of hands-on work as a security administrator (the V7 page also names Network+) |
| CySA+ | CS0-004 (V4, launched June 23, 2026); CS0-003 (V3) retired on December 22, 2026 in English and retires on March 23, 2027 in Japanese, Portuguese and Spanish | Up to 85 questions, 165 minutes | 750 on a 100 to 900 scale | About four years as a SOC analyst or vulnerability analyst |

Read the last column carefully. These are recommendations, not entry requirements. CompTIA's pages call them recommended experience, and CompTIA says of Security+ that it has no prerequisites and that the experience is recommended, not required. What the column shows is who each exam was written for, and so the intended order: Network+ for networking fundamentals, Security+ as the broad security baseline, and CySA+ for analysts who already do the work. The new Security+ V8 page no longer names Network+ in its recommended experience, but networking still comes first: a security administrator works on top of the network every day.

The size of the gap matters. Security+ is written as a baseline and is commonly named in entry-level postings, so a beginner can reasonably sit it after serious study of networking and operating systems, without the two years. CySA+ assumes you have spent years working alerts and vulnerability findings. A beginner who passes it holds a credential that says "experienced analyst" with nothing behind it, and an interviewer will test exactly that. CySA+ is not a beginner certification, even though beginners often buy it first.

Three more practical notes. Every exam version retires after a few years and is replaced by a new one: CompTIA's Network+ page says retirement is usually three years after launch, and each exam's page gives its retirement date once CompTIA sets one. Plan to sit an exam before its version retires, or study for the version that replaces it. A certificate also runs out. CompTIA's renewal page says it expires three years from the date you earn it, and you must renew before that day. You renew by collecting continuing education units (CEUs) from approved activities, or with one larger step such as passing the newest version of the exam. Renewal has fees too. And certification exams cost money. The tools in this course are free, but exams are not, so check the current price on the vendor's site before you budget.

### What employers screen for

Put the BLS data, the certification recommendations and the job posting from the worked example together, and entry-level screening usually comes down to four things:

1. **Fundamentals.** Networking, Windows and Linux. Almost every posting lists them, because every family depends on them.
2. **A recognized baseline credential.** Security+ is commonly named in entry-level postings, as in the worked example above. It gets you past filters; it doesn't win the interview.
3. **Evidence you can do the work.** Lab write-ups, scripts, detection rules, a home lab, a portfolio. This is where you separate yourself from people who only passed an exam. Module 28 is about building this honestly.
4. **Communication.** Every family writes: ticket notes, reports, risk entries. Clear writing is one of the most underrated hiring signals in security, and Writing up your work, later in this module, teaches it.

### Worked example: a first-year plan for Renee

Renee has worked for six years as a production supervisor at a manufacturer. She tracks quality metrics, writes corrective-action reports and has helped with an ISO 9001 audit. She has no IT job experience. She wants a security career within two years.

**Step 1: Find the closest route.** Her audit and documentation experience points to GRC as a lateral move (route 3). Her lack of IT experience makes a direct SOC hire (route 2) harder, but not impossible.

**Step 2: Pick a target family and a backup.** Target: GRC analyst. Backup: SOC analyst, which shares the same fundamentals.

**Step 3: List the gaps against what employers screen for.**

- Fundamentals: none yet. She needs networking and operating systems first, because a GRC analyst who can't read a network diagram can't judge a control.
- Credential: Security+ after the fundamentals. Following the order the table shows, Network+-level knowledge comes first, whether or not she takes that exam.
- Evidence: a risk assessment of a fictional company, a control mapping and a policy she wrote, all in a portfolio.
- Communication: already a strength. She should say so, with her audit work as proof.

**Step 4: Sequence it.** Months 1 to 6: the foundation modules of this course (Modules 2 to 8) for fundamentals. These modules and their Missions hold about 130 hours by the course's own estimates, which is about 5 hours every week. Renee plans 8 to 9, because review and repeats take time too. With fewer hours she would stretch the months, not skip the review. Months 6 to 9: study for and take Security+. Months 9 to 12: Module 27 and two GRC portfolio pieces, then start applying for GRC analyst roles and SOC roles in parallel.

Notice what the plan does: it starts from her real strengths, follows the certification order the vendor itself recommends, and puts evidence alongside the credential instead of after it.

### Check your understanding

4. A beginner with no IT experience plans to start with CySA+ to impress employers. Explain to them, using CompTIA's own recommended experience, where they should start instead.
5. A friend worries that taking a help desk or sysadmin job first is a detour from security. Explain what the BLS says about how analysts get in and what that means for them.
6. Name two things a certification does not prove to an employer, and one kind of evidence that does.

## Common mistakes

**Choosing a direction by job title.** Titles vary wildly between employers. Read the duties, identify the family, then decide. The worked example's five steps work on any posting.

**Starting with the most advanced certification.** CySA+ recommends about four years of analyst experience, and Security+ recommends two years of hands-on work as a security administrator. Taking an exam far ahead of your experience risks failing it, or passing without the understanding to back it up in an interview. Follow the vendor's own order.

**Treating a certification as the finish line.** A credential gets you past a filter. Interviews test whether you can explain your reasoning and do the work. Build evidence while you study, not after.

**Aiming only at penetration testing.** Testing is one of five security families and usually not the first job. The defensive families have more entry openings, and their skills transfer directly into testing later. Aim for a family you can enter now, with a path to the one you want.

**Ignoring the skills you already have.** Career changers often hide their previous work. Audit experience, writing reports, managing people and working under pressure are all security skills. Put them on the plan and in your applications.

## Try it

This exercise takes about 55 minutes. Parts 1 to 4 use only what this lesson taught; Part 5 needs the internet. Write in your notebook, finish each part, then compare with the answers at the end. There are five parts: classifying postings, matching certifications to people, matching entry routes to people, building your own plan, and finding people who do this work.

Three terms appear in the postings that you have not met. A SIEM (security information and event management) is the tool that collects logs from many systems in one place and raises alerts. EDR (endpoint detection and response) is a tool that watches individual computers for suspicious activity. SOC 2 is a kind of audit report on a company's security controls; in that name SOC stands for System and Organization Controls and has nothing to do with a security operations center.

**Part 1: classify five postings.** The purpose is to practice reading duties instead of titles, across the five security families. None of these postings is from the sixth family, IT support and administration.

**Posting A: Junior Security Analyst.** Review vulnerability scan results and track remediation with system owners. Maintain evidence for SOC 2 audits. Update the information security policy annually. Security+ preferred.

**Posting B: Associate Detection Analyst.** Triage alerts from our SIEM and EDR. Investigate suspicious logins and process activity. Tune noisy detection rules. Escalate confirmed incidents. Knowledge of Windows event logs, Linux and networking required.

**Posting C: Security Analyst II.** Deploy and maintain endpoint protection on 400 laptops. Write scripts that check servers for required settings and report exceptions. Review requests to change firewall rules. Record every change in the change log. Two years of IT or systems administration experience required.

**Posting D: Cybersecurity Engineer.** Lead investigations of confirmed compromises. Build timelines from logs and other evidence. Decide with system owners when to isolate affected machines. Write the incident report and present it to management. Three years of SOC experience required.

**Posting E: Associate Security Consultant.** Perform authorized tests of client web applications within an agreed scope. Attempt to exploit the weaknesses you find and record proof. Write findings with remediation advice. Present results to the client.

For each posting, write one row with these five columns:

1. The duty verbs, copied from the posting.
2. The job family. If the verbs point to two families, count the duties on each side, choose the family with more, and note the second one.
3. The closest NICE work role named in this lesson.
4. One piece of evidence that job produces, taken from the family descriptions.
5. Yes or no: could someone with no job experience realistically apply? Base this only on the requirements line and on what this lesson said about the family.

You should finish with five rows and five different families. If two of your rows have the same family, reread the verbs of both: one of them describes building, investigating or testing, not watching alerts.

**Part 2: match the certification to the person.** The purpose is to practice using the certification table. Use only the table and the paragraphs under it.

1. Priya has worked as a SOC analyst for three years and holds Security+. Which of the three exams fits her next, and which exam code should her study material match?
2. Marcus has worked on a help desk for eight months and holds A+. He wants to understand networks properly. Which exam fits him?
3. Lena has no IT experience. A posting she likes lists CySA+, so she plans to buy a CySA+ exam voucher this week. What do you tell her, and what does the table say that supports you?
4. Before anyone buys a study book for any of these exams, which two facts should they check on the vendor's own page?

**Part 3: match the entry route to the person.** The purpose is to practice choosing a route from someone's starting point. For each person, name the closest of the four entry routes and say which of the four things employers screen for (fundamentals, credential, evidence, communication) is their biggest gap.

1. Sam leads an inventory team in a warehouse. No degree, no IT experience, comfortable with computers.
2. Aisha has been an internal auditor at a bank for five years.
3. Tom is in the second year of a computing degree and has never had a technical job.
4. Grace has two years on a help desk, holds Security+ and has written up four investigations from her home lab.

**Part 4: build your own first-year plan.** The purpose is to produce a plan you can actually follow, using the same four steps as Renee's plan, after one number. Write one or two lines for each step.

First write down the hours a week you really have for this. Count last week, not a good week.

1. **Closest route.** Which of the four entry routes starts nearest to where you are now, and what in your background makes it the nearest?
2. **Target and backup.** One target family and one backup family that shares its fundamentals.
3. **Gaps.** One line each for fundamentals, credential, evidence and communication. For each, write what you have now and what is missing. Be specific: "have never read a Windows log" is useful, "need to learn security" is not.
4. **Sequence.** Split twelve months into three or four blocks and say what each block is for. Put at least one piece of evidence in the same block as your certification study, not after it. For each block write its hours, and check that your weeks hold them.

If you cannot decide on a route because nothing in your background seems relevant, choose IT first (route 1) with SOC analyst as the target. It is the route with the fewest assumptions about where you start. Your first applications then go to the support titles in family 6. Check your finished plan against the five tests in the answers.

**Part 5: find one group.** The purpose is to know where people who do this work meet, before you need them. Later Missions ask for someone to read your report.

1. Open [When you are stuck, and who can look at your work](../../Reference_Library/10_When_you_are_stuck.md) and read its list of public groups.
2. Pick one that meets near you or online. Open its own page and find its next event.
3. Write one line in your plan from Part 4: the group, the date, the place or link, and what it costs. If no date is listed, write that down and try one more group.

You don't have to go, join or sign up for anything today.

**Optional: a real posting.** Find one entry-level security posting on any public job board and give it a Part 1 row. Real postings are messier than these five. Expect unknown words (add each to your gap list) and duties from more than one family (use the counting rule from Part 1).

## Summary

- Security job titles are unreliable; the duties tell you the job family.
- Five security families: SOC analyst (triage alerts), security engineer (build defenses), incident responder (handle compromises), penetration tester (authorized attacks and reports) and GRC analyst (policy, risk and audit).
- A sixth family, IT support and administration, is not a security job but a common way in. Support is the usual first job; administration usually follows after some years.
- The NICE Framework describes cybersecurity work as work roles defined by tasks; its components are updated separately from the publication.
- The BLS reports strong pay and growth, and says many analysts enter after related IT work.
- Network+, Security+ and CySA+ have an intended order, and CompTIA recommends real experience before each.
- A certification passes filters; evidence of hands-on work and clear writing win interviews.
- The best entry route starts closest to the skills you already have.

### Key terms

- **NICE Framework:** The U.S. Workforce Framework for Cybersecurity (NIST SP 800-181 Rev. 1), a shared vocabulary that describes cybersecurity work as work roles.
- **Work roles:** In the NICE Framework, defined sets of tasks together with the knowledge and skills needed to do them.
- **Job family:** A group of jobs that share the same core tasks, whatever their titles say.
- **Security operations center (SOC):** The team that monitors an organization's systems for signs of attack and responds to alerts.
- **SOC analyst:** A person who reviews security alerts, decides which are real, gathers evidence and escalates or closes them.
- **Security engineer:** A person who builds, configures and maintains security defenses.
- **Incident responder:** A person who investigates, contains and recovers from confirmed compromises.
- **Penetration tester:** A person who attacks systems with written permission to find weaknesses, then reports how to fix them.
- **Governance, risk and compliance (GRC):** The part of security that sets policy, measures risk and proves controls work to auditors and regulators.
- **GRC analyst:** A person who maintains risk registers, maps controls to frameworks and gathers audit evidence.
- **IT support specialist:** A person who helps an organization's computer users, fixes what they can and escalates the rest.
- **Systems administrator:** A person who sets up and maintains an organization's servers, accounts and networks.
- **Entry route:** The path from someone's current position to their first security role.
- **Certification:** A credential showing someone passed a vendor's or professional body's exam on a defined body of knowledge.
- **Performance-based questions:** Exam questions that ask you to complete a task in a simulated environment instead of choosing an answer.

## Check your answers

1. **GRC analyst.** Risk registers, control mapping and audit evidence are governance, risk and compliance tasks, whatever the title says. The closest NICE role is Security Control Assessment.
2. **Because duties are stable and titles aren't.** Different employers use the same title for different work. The duties tell you what you'll actually do every day.
3. **The incident response family.** Responders take over confirmed compromises. Any of the three kinds of evidence from the lesson is correct: a timeline of what happened, a record of containment decisions, or the incident report.
4. **Start earlier in the sequence.** CompTIA recommends about four years of SOC or vulnerability analyst experience for CySA+. A beginner should build networking and operating system fundamentals and aim at Security+ first, which itself recommends two years of hands-on work as a security administrator.
5. **They work in a related occupation first.** The BLS says many start in IT departments, often as network and computer systems administrators, with usually less than five years there. That suggests a well-used route into security runs through IT, so a first job in IT is progress toward security, not a detour.
6. **A certification doesn't prove you can do the job, or that your knowledge is current or hands-on; it shows you passed an exam at one point in time.** Evidence that does: lab write-ups, scripts, detection rules, a documented home lab or portfolio pieces.

**Try it answers.**

**Part 1.**

| Posting | Verbs | Family | Closest NICE role | Evidence | Open to no experience? |
| --- | --- | --- | --- | --- | --- |
| A | review, track, maintain, update | GRC analyst (second family: the vulnerability work touches Vulnerability Analysis) | Security Control Assessment | risk assessments, policy documents, audit findings | Yes. It asks only for Security+ "preferred". |
| B | triage, investigate, tune, escalate | SOC analyst | Defensive Cybersecurity | triage notes, escalations, short incident summaries | Yes, if you can show the fundamentals it lists. |
| C | deploy, maintain, write scripts, review, record | Security engineer | Systems Security Analysis | configurations, scripts, change records | No. It requires two years of IT experience. |
| D | lead investigations, build timelines, decide, write, present | Incident responder | Incident Response | timelines, containment decisions, incident reports | No. It requires three years of SOC experience. |
| E | perform tests, exploit, record, write, present | Penetration tester | Vulnerability Analysis | test plans, findings with proof, remediation advice | Unlikely. The posting lists no requirement, but this lesson explained why testing is one of the hardest families to start in. |

Posting A is a mixed posting: one duty is vulnerability tracking and two are audit and policy, so GRC wins the count. Small teams often combine families like this. Postings C and D show why titles mislead: C is called "Analyst" and is engineering work, and D is called "Engineer" and is incident response. If you classified C or D by the title, go back to Step 1 of the worked example.

**Part 2.**

1. **CySA+.** Priya is close to the experience CompTIA recommends for it (about four years). Her material should match **CS0-004**, the current CySA+ version, not material written for the older V3 exam.
2. **Network+.** Marcus holds A+ and is close to the 9 to 12 months CompTIA recommends.
3. **Not yet.** The table shows CySA+ is written for someone with about four years as a SOC or vulnerability analyst. Lena should build networking and operating system fundamentals first and aim at Security+, which is the baseline entry-level postings name. One posting listing CySA+ does not change who the exam is written for.
4. **The current exam version (its code) and its retirement date.** Checking the price as well is a good third answer.

**Part 3.**

1. **Sam: IT first (route 1).** Biggest gap: fundamentals. A help desk or desktop support job builds them while he studies.
2. **Aisha: lateral from another field (route 3), into GRC.** Biggest gap: fundamentals. Her audit experience already covers communication and part of the evidence.
3. **Tom: degree and internship (route 4).** Biggest gap: evidence. The internship and lab write-ups are what turn the degree into an offer.
4. **Grace: she is already on route 1 and is ready to move.** She has fundamentals, a credential, evidence and two years of ticket writing. Her next step is applying for SOC roles, not another certification.

If you named a different route for Sam or Tom and can justify it from their starting point, that is acceptable. Naming CySA+ or penetration testing as anyone's first step is not.

**Part 4.** Plans differ. Check yours against these five tests, and fix any that fail:

1. The route starts from something true about you now, not from the job you want.
2. The target family is one this lesson said beginners can enter (SOC analyst or GRC analyst, or IT support on the way to a security or administrator job), or you have written down why your case is different.
3. Every gap is a specific item you could tick off, and the hours of each block fit the hours a week you wrote down, with time left for review.
4. The certification is in the vendor's intended order for your experience.
5. At least one piece of evidence is being built during the certification block, and the plan ends with applying, not with more study.

**Part 5.** Your line names one real group and where you read its next date, for example: "OWASP chapter in my city, talk on March 4, community hall, free, from the chapter's page on owasp.org." (That example is made up.) The date comes from the group's own page, not from a search result, because old event pages stay online. "I looked at two groups and neither lists a date" is a correct answer too.

## Sources and further reading

- U.S. Bureau of Labor Statistics, [Occupational Outlook Handbook: Information Security Analysts](https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm) (pay data May 2025; projections 2025 to 2035), accessed October 29, 2026.
- U.S. Bureau of Labor Statistics, [Occupational Outlook Handbook: Computer Support Specialists](https://www.bls.gov/ooh/computer-and-information-technology/computer-support-specialists.htm) and [Network and Computer Systems Administrators](https://www.bls.gov/ooh/computer-and-information-technology/network-and-computer-systems-administrators.htm) (duties, education, experience and advancement; both last modified August 27, 2026), accessed January 1, 2027.
- NIST, [SP 800-181 Rev. 1, Workforce Framework for Cybersecurity (NICE Framework)](https://csrc.nist.gov/pubs/sp/800/181/r1/final) (November 2020).
- NIST, [NICE Releases NICE Framework Components v2.2.0](https://www.nist.gov/news-events/news/2026/04/nice-releases-nice-framework-components-v220) (April 28, 2026): the release date of Components v2.2.0.
- NIST, [NICE Framework Current Versions](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/nice-framework-current-versions): the current Components files; this page prints the release date as April 28, 2025, which disagrees with the news release ([Staying current and knowing your limits](../28_Professional_practice_and_portfolio/28-02_continuous-learning.md) (Lesson 28.2) looks at why).
- NIST, [NICE Framework Components v2.2.0 (JSON)](https://csrc.nist.gov/csrc/media/Projects/cprt/documents/nice/v2-2-0_nf_components.json) (role names, IDs and descriptions for PD-WRL-001, PD-WRL-003, PD-WRL-007, IO-WRL-006, DD-WRL-001 and OG-WRL-012), accessed November 20, 2026; IO-WRL-005 and IO-WRL-007 read January 1, 2027.
- NIST, [IR 8596 (Initial Preliminary Draft), Cybersecurity Framework Profile for Artificial Intelligence (Cyber AI Profile)](https://csrc.nist.gov/pubs/ir/8596/iprd) (December 16, 2025; still the latest version listed), accessed November 14, 2026.
- CompTIA, [Network+](https://www.comptia.org/en-us/certifications/network/), [Security+](https://www.comptia.org/en-us/certifications/security/), [Security+ V7](https://www.comptia.org/en-us/certifications/security/v7/), [Security+ V8](https://www.comptia.org/en-us/certifications/security/v8/), [CySA+](https://www.comptia.org/en-us/certifications/cybersecurity-analyst/) and [CySA+ V4](https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/) certification pages, accessed October 29, 2026 (the three Security+ pages rechecked November 19, 2026; the Security+ V7 and V8, CySA+ V4 and [CySA+ V3](https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v3/) pages opened January 1, 2027, for the launch and retirement dates).
- CompTIA, [How to Renew Your CompTIA Certification](https://www.comptia.org/en-us/resources/ce/learn/how-to-renew/) and [CE Renewal Cycle](https://www.comptia.org/en-us/resources/ce/learn/how-to-renew/ce-renewal-cycle/), read January 1, 2027: expiry three years after the date you earn a certification, renewal with CEUs or a single activity, and the fees.
- GTIA, [press release on its new name](https://prnewswire.com/news-releases/global-technology-industry-association-gtia-debuts-new-name-singular-focus-on-it-channel-302346387.html) (January 9, 2025): the CompTIA brand was sold, and training and certification run as a separate for-profit company.
- Further reading: [NICE Framework at CISA NICCS](https://niccs.cisa.gov/workforce-development/nice-framework), where you can browse the work role categories and role descriptions. As of November 20, 2026 it still shows the older Components v1.0.0 and no role IDs, so use NIST's v2.2.0 file above for the IDs.

---

Previous: [What security protects](01-01_cia-and-risk.md) (Lesson 1.1)

[Module 1 overview](00_Module_overview.md)

Next: [Controls and how defenders think](01-03_security-controls.md) (Lesson 1.3)
