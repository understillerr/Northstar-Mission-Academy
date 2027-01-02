# Lesson 1.4: Law, ethics and permission

Module 1: Security orientation · about 85 minutes · status: reviewed · facts checked 2026-11-14

## Why this matters

Nathan Van Buren, a police sergeant in Georgia, used his patrol-car computer to look up a license plate in a law-enforcement database, in exchange for money. The request was part of an FBI sting: the FBI had arranged it to see whether he would take the money. A jury convicted him under the federal computer-crime law, and he was sentenced to 18 months in prison. On June 3, 2021, the Supreme Court reversed the appeals court ruling that had upheld the computer-crime conviction. He was allowed to search that database, and the Court read "exceeds authorized access" to mean reaching into parts of a computer that are off-limits to you, not misusing information you're entitled to reach. The ruling was narrow, and it didn't make curiosity legal.

Curiosity is one of a security practitioner's most useful qualities. It is also a poor substitute for permission. Imagine seeing a login form on a public website and wondering whether an input could reveal another user's information. The website is reachable, but that does not mean its owner has agreed to your experiment. The distinction matters before you send a test request, browse an accidentally exposed folder, or follow a vulnerability report into a live service.

Security work means making technical decisions inside legal and ethical limits. People can lose privacy, access to important services, or confidence in an organization even when a curious person says they were only looking. The fact that a system responds to a request does not, by itself, establish the right to make that request. Nor does a good intention automatically make an action lawful.

Every Northstar exercise uses your own lab, or data supplied for that exercise. That way you practice on systems whose owner (you) has agreed, and nobody else is pulled in without knowing. This lesson introduces the legal and ethical decisions you should make **before** touching a system. It is educational information, not legal advice.

## Before you start

This lesson uses two ideas from earlier in the module. From [What security protects](01-01_cia-and-risk.md) (Lesson 1.1): a vulnerability is a weakness that could be exploited, and confidentiality, integrity and availability describe what security decisions are meant to preserve. From [Security roles and career paths](01-02_careers.md) (Lesson 1.2): professional testers work only with the owner's written authorization. This lesson explains why.

## What you'll be able to do

- Explain in plain language the access-related prohibitions in the federal Computer Fraud and Abuse Act.
- Identify Arizona's computer-tampering statute and examples of conduct it addresses.
- Explain why Northstar requires specific written permission before security testing.
- Classify practical scenarios and identify whose permission and what limits are missing.

## Computer crime law

### The problem

A student discovers that changing a number in a website address appears to show another person's record. Nothing had to be installed and no password was guessed. Is the discovery itself permission to continue? No. Four different things are in play. Observation is noticing what the site showed during normal use. Access is deliberately asking for more, such as trying other numbers to see other people's records. Disclosure is showing or sending what you saw to someone else. Approved testing is probing the site with its owner's agreement. Only the first has happened, and it was unplanned. The other three are choices, and the student has no permission for any of them. A technically possible action is not an allowed one.

### Understanding the legal boundaries

The **Computer Fraud and Abuse Act (CFAA)** is the main federal computer-crime law. A written law passed by a legislature is called a statute. This one is cited as 18 U.S.C. section 1030: Title 18 (the criminal title) of the United States Code, the organized collection of federal statutes, section 1030. The section is divided into lettered subsections, and subsection (a) lists the offenses in seven numbered paragraphs, (a)(1) to (a)(7).

The offense that matters most to a curious learner is (a)(2). It covers a person who "intentionally accesses a computer without authorization or exceeds authorized access, and thereby obtains" information from, among other sources, any protected computer.

Those two phrases describe two different people. Accessing a computer **without authorization** means using a computer you have no permission to use at all. This is the outsider. Signing in to a stranger's account with a guessed password is the standard example. The second phrase, **exceeding authorized access**, means you are allowed onto the computer but go into a part of it that is closed to you. This is the insider. The statute defines it as accessing a computer with authorization and using that access to obtain or alter information the person is not entitled to obtain or alter. An employee who may open the shared sales folder but finds a way into the payroll database is the standard example.

Other paragraphs of subsection (a) cover fraud, damage, trading in stolen passwords, and extortion. Each offense has its own elements: the separate facts a prosecutor must prove, such as that the access was intentional and that information was obtained. If one element is missing, that offense is not made out, so a violation is not established merely because a computer was involved. The penalties are real. A first offense under (a)(2) can bring up to one year in prison, and up to five years if it was done for commercial advantage or private financial gain, to further a crime or civil wrong under federal or state law, or to obtain information worth more than $5,000. A person harmed by a violation can also sue for damages in some circumstances under subsection (g).

A **protected computer** includes, among other categories, a computer "used in or affecting interstate or foreign commerce or communication". Interstate commerce is business or communication that crosses state lines, and nearly anything connected to the internet does that. The Supreme Court observed in *Van Buren* that the (a)(2) prohibition now applies, at a minimum, to all information from all computers that connect to the internet. So it would be unsafe to assume that a small website, a home router or a club's server falls outside the federal statute because it has few users.

In *Van Buren v. United States* (2021), the Supreme Court addressed what it means to exceed authorized access under section 1030(a)(2). The Court asked a yes-or-no question: was this part of the computer open to the person, or closed? Reaching into a closed part can exceed authorized access. Misusing information from a part you're allowed into does not, by that fact alone, violate this subsection.

An acceptable-use policy is an organization's written rules for how its computers may be used, for example "work purposes only". Breaking a rule about the purpose of your access, as Van Buren did, does not by itself establish this particular CFAA offense.

The Court expressly left one question open (footnote 8 of the opinion): whether a part of a computer counts as closed only when a technical barrier such as a password blocks it, or also when a contract or policy says it is off limits. Until courts settle that, treat a written "do not access" rule as a closed gate.

DOJ's charging policy draws a similar line: it will not prosecute only for breaking a website's terms of service, but it still brings cases where a written policy entirely forbids access to an area. That holding does not give someone permission to enter another person's account, circumvent access restrictions, or test somebody else's website. It also does not resolve every legal issue under state law, contract, privacy law, or other federal provisions.

Prosecutors decide which cases to bring to court, and the U.S. Department of Justice (DOJ) gives its federal prosecutors written rules for those decisions in a handbook called the Justice Manual. On May 19, 2022, DOJ revised its CFAA rules, known as its charging policy. The policy says a federal prosecutor should decline to prosecute if the available evidence shows that the conduct consisted of, and the person intended, **good-faith security research**. It defines that as accessing a computer solely for good-faith testing, investigation or correction of a security flaw, in a manner designed to avoid any harm to individuals or the public, where the information gained is used primarily to promote the security or safety of that kind of device or service, or of the people who use it. The word "solely" matters. The policy states that searching for security holes in order to extort the owner is not good faith, whatever the person calls it.

Read the limits carefully. This is an internal instruction to federal prosecutors. It is not a statute, a blanket exemption, or a substitute for permission. The policy itself says it is guidance for federal prosecutors only and creates no right that anyone can rely on in court. It does not apply to state prosecutors, who can charge under state law. It does not stop the owner of the system from suing. It does not decide whether the conduct violates other laws, and DOJ can revise it. Northstar therefore does not treat it as authorization to test public systems.

State law also matters. U.S. states have their own computer-crime statutes, and a state prosecutor can charge under them whatever federal prosecutors decide. This course uses Arizona's as its example, and in Try it you will look up your own state's if you live elsewhere.

Arizona Revised Statutes (A.R.S.) section 13-2316 defines **computer tampering**. It applies to a person who "acts without authority or who exceeds authorization of use" and does one of eight listed things. Six of them matter here:

- **A.1:** accessing, altering, damaging or destroying a computer as part of a scheme to defraud or deceive.
- **A.2:** knowingly altering, damaging, deleting or destroying computer programs or data.
- **A.3:** knowingly introducing a computer contaminant. That is Arizona's legal term for computer instructions, such as viruses or worms, designed to modify, damage, destroy, record or transmit information without the owner's permission.
- **A.4:** recklessly disrupting computer or network services, or denying them to an authorized user.
- **A.7:** knowingly obtaining confidential or non-public records from computers operated by the state, its political subdivisions, health-care providers or clinical laboratories.
- **A.8:** knowingly accessing any computer, computer system or network, or any software, program or data in one.

Two of those words describe a state of mind. Roughly, "knowingly" means the person was aware of what they were doing, and "recklessly" means they were aware of a substantial risk and consciously disregarded it.

Paragraph A.8 is the one to remember. It does not require that anything was damaged, copied or taken. Knowing access without authority is the whole offense, and the statute makes it a class 6 felony. Arizona also defines "access" broadly: "to instruct, communicate with, store data in, retrieve data from or otherwise make use of any resources of a computer, computer system or network" (A.R.S. section 13-2301). Other states and countries have their own rules. In the United Kingdom, for example, section 1 of the Computer Misuse Act 1990 makes it an offence to make a computer perform any function to gain access you know is unauthorized. A defense for security research has been proposed there but was not law when this lesson was checked. The Arizona text cited here was last checked on November 12, 2026, and the federal text on October 30, 2026. Statutes are amended and courts reinterpret them, so read the current text before relying on either.

### Worked example: an unexpectedly visible report

A volunteer helping with a club website can edit its public event calendar. A link unexpectedly opens an administrative report containing members' contact information. The volunteer is not authorized to review member records just because the server displays them. A responsible response is to stop, avoid copying or circulating the contents, and report the unexpected exposure through the club's designated contact. The authorization for calendar editing does not establish authorization for unrelated private records.

Whether a law was broken depends on more facts, such as what access the volunteer was given and what they actually did. But you don't need to guess how a court would rule to know what to do now: do not expand access, preserve a minimal factual description, and seek instructions.

Who is the right contact? For a club or small business it is the owner or whoever runs the system, reached through a normal channel such as the contact address on the site. Larger organizations often publish a vulnerability disclosure policy, a page that says how to report a security problem, which systems the policy covers, and what the organization commits to in return. Some also pay rewards for valid reports, an arrangement usually called a bug bounty program. Those published rules are a form of written authorization, and they have a scope like any other, so follow them exactly. A typical policy also tells you to stop testing and notify the organization at once if you reach personal or sensitive data, and not to share it with anyone. It usually leaves out systems run by the organization's vendors, even when they are linked from the organization's site. A report needs only what you saw, where and when. It never needs a copy of someone else's data.

### Check your understanding

1. A site accepts a request from your browser. Why does that response not automatically authorize deeper testing?
2. What did *Van Buren* clarify about exceeding authorized access, and what did it **not** authorize?
3. A friend says the 2022 DOJ policy means "security research is legal now". Give two reasons that is wrong, and name the Arizona provision that could still apply to someone who only looked.

## Authorization in writing

### The problem

A classmate says, "You can try your scanner on the server I use for my internship. I think the company won't mind." A scanner is a program that sends many automated requests to a computer to learn what software it runs and what weaknesses it may have. The classmate has login access but may not have authority to approve testing. The statement also does not say which server, what actions, or when. The problem is not only uncertainty about the law. Nobody has defined what you would be allowed to do.

### Permission is specific, not assumed

**Authorization in writing** is a documented agreement from a person or organization with the authority to permit the proposed actions. This course always asks for it, even though the legal rules about consent differ from place to place. Written permission provides evidence of what was agreed and reduces misunderstandings about scope.

The owner, or someone the owner has named, can approve a test. A friend, an ordinary employee, a customer, or someone who only knows a password can't. The person granting permission should be identified, and the learner should verify that the person can actually approve the work. If a third-party service or shared infrastructure is involved, the organization's permission may not cover systems operated by another provider.

A useful **scope of authorization** statement names the assets to be examined, permitted methods, testing dates, limitations, the contact for problems, and how findings will be shared. An asset here is any specific thing to be examined: a named computer, website, account or network. A limit such as "inspect configuration and collect screenshots; do not alter accounts or data" is much clearer than "see what you can find." Specificity protects both the system owner and the tester.

Some work could affect a live service, personal information or production systems, the ones people rely on for real work, as opposed to test copies. For that work, the owner should also set stop conditions: events that end the work at once, such as the service slowing down or personal data appearing on screen. The owner should also name the person to contact when one occurs.

Permission also ends the moment the owner withdraws it. If the owner or their contact tells you to stop, stop at once, even in the middle of a step. DOJ's charging policy treats an express revocation, such as a written cease-and-desist letter, as the end of authorization.

An **out-of-scope** asset or action remains off limits even when it is accessible from an approved asset. For example, authorization for a test web application does not automatically cover the control panel of the cloud provider (the company that rents out the computers the application runs on), all of the organization's employees, or other customer accounts. A technically successful step can still be outside the agreement. If something unexpected appears, stop and ask for written clarification before proceeding.

Permission covers data too. An AI tool from another company is one more place where data can go without its owner's permission. Never paste passwords or other secrets into an AI tool. Don't paste customer data, evidence or personal data either, unless your organization has approved that tool for that data. Even then, take out names and addresses that the question doesn't need.

The simplest learning environment is one you own and control. In this course that will be a virtual machine (VM): a simulated computer that runs as a program inside your real one, which you will build in [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7). It will hold practice software that is vulnerable on purpose, or files supplied for a Northstar assignment. Even on your own computer, treat shared accounts, software your employer installed to manage the machine, and online services run by someone else as distinct systems with their own owners and rules. Northstar's instruction to use your own lab or supplied data is a baseline for every exercise, not a loophole for testing unrelated resources.

In professional engagements, permission is formalized through a document called the rules of engagement, which sets out operational constraints and reporting procedures. You will study this more fully in [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).

### Worked example: two requests, two decisions

Request A: "My neighbor wants me to check their home router. They texted me that I can review its settings tonight and share a list of changes. They own it and have given me the administrator account." Before proceeding, verify that the neighbor controls the router (some routers belong to the internet provider and are only rented) and that the message identifies the device. Then read what it allows. "Review its settings" and "share a list of changes" cover looking and recommending. They do not say you may make the changes yourself. Treat the job as read-only, meaning you look and record but change nothing, until the neighbor says otherwise in writing. Do not assume permission to test the internet provider's systems or to interrupt the household's connection.

Request B: "A startup's marketing employee asks me to test every address under the company's domain over the weekend." A domain is an organization's name on the internet, such as `northstar.example`, together with every website and service whose name ends in it. The requester may lack approval authority, the word "test" is undefined, and the domain may include third-party services. Ask for written approval from the designated owner, exact targets, permitted methods, dates, and stop conditions. Until then, do not test.

### Worked example: reading a written authorization

Here is a short authorization of the kind a beginner might receive. The organization and the laptop are fictional.

```text
To:    (your name), student volunteer
From:  IT Manager, Northstar Research
Date:  March 2, 2026

I authorize you to review the configuration of one computer: the training
laptop with asset tag NR-LAB-014, owned by Northstar Research.

Allowed:      sign in with the account "labreview" that I created for you,
              view settings and installed software, take screenshots.
Not allowed:  changing settings, installing or removing software, opening
              other users' files, connecting to any other Northstar system.

When:         Saturday, March 7, 2026, 9:00 to 13:00 Arizona time.
If anything unexpected happens, or you are unsure whether something is
allowed: stop and contact me at the IT desk before continuing.
Findings:     one written summary, sent to me only, by March 9, 2026.

IT Manager
```

Read any permission by asking five questions. If one has no answer, you do not have authorization yet.

1. Who is giving permission, and can they? Here it is the IT Manager of the organization that owns the laptop. A coworker who merely uses it could not.
2. What exactly? One laptop, identified by its asset tag. Not "the lab" and not "our computers".
3. How? Viewing and screenshots only, with a list of what is forbidden. This is a read-only job.
4. When? One four-hour window on one date. At 13:01 the permission has ended.
5. What if something goes wrong, and where do results go? Stop and contact the IT Manager. Findings go to the IT Manager alone.

Now test it. While signed in, you see that the laptop has a saved connection to a Northstar file server and that it opens without asking for a password. The server is reachable, and it belongs to the same organization. It is still out of scope: question 2 names one laptop, and the "Not allowed" line names other Northstar systems. You note that the saved connection exists, do not open it, and tell the IT Manager. That note is a useful finding. Opening the server would have been unauthorized access.

![The five questions to ask of any permission: who is giving it and can they, what exactly, how, when, and what happens if something goes wrong and where results go. No answer to one means no authorization yet. Something reachable from an approved asset is still out of scope: note it, don't open it, tell the owner.](assets/01-04-five-questions.svg)

### Check your understanding

4. A colleague who uses the portal every day says you can test it. Explain to them why their OK may not be enough.
5. A letter authorizes a read-only review of the computer named `lab.example` on Saturday. (Names ending in `.example` are set aside for examples and belong to no real organization.) Is changing an account on a different computer, `mail.example`, on Sunday covered? Name every limit that is broken.
6. An office manager at a small company sends you this message: "Sure, go ahead and test our site this week." Using the five questions from the worked example, list what is missing.

## Common mistakes

**Mistaking reachability for permission.** A public network address, open directory, or responsive form can be accessible without an invitation to probe it. Confirm authority before acting.

**Treating good intentions as a legal exception.** A desire to help or to report a bug does not make every form of access lawful. The DOJ policy is a prosecutorial instruction, not a universal permission slip.

**Assuming one approval covers everything.** Permission may be limited by asset, action, time, or type of information. Verify each dimension and request a revised written scope when it changes.

## Try it

This exercise takes 45 to 60 minutes. You need a notebook or a text file and a web browser. You will read two public law pages and write. You will not visit, log in to, or test any system described in the scenarios. Answers are under "Check your answers".

**Part 1: Read the federal statute (about 10 minutes).** Purpose: to check this lesson against the law's own text and to practice finding a provision by its citation.

1. Open the first link under "Sources and further reading" (18 U.S.C. section 1030).
2. Find subsection (a), then paragraph (2). Copy its opening words, up to the word "obtains", into your notes. Expected: "intentionally accesses a computer without authorization or exceeds authorized access, and thereby obtains".
3. Scroll to subsection (e), paragraph (6), which defines "exceeds authorized access". Copy the definition. Expected: it says the term "means to access a computer with authorization and to use such access to obtain or alter information in the computer" that the person is not entitled to.
4. If the page will not load, read the same section at law.cornell.edu/uscode/text/18/1030. If the wording you find differs from the expected text, do not assume you made a mistake: write down the date and the difference. Laws are amended, and the current text wins over this lesson.
5. Now close the page and write three or four sentences, in words a friend with no legal background would follow, explaining the difference between accessing a computer without authorization and exceeding authorized access. Give one example of each that this lesson did not use.

**Part 2: Read the Arizona statute (about 10 minutes).** Purpose: to identify the statute and connect its paragraphs to conduct.

1. Open the second link under "Sources and further reading" (A.R.S. section 13-2316).
2. Find subsection A, paragraph 8. Write down what it prohibits. Then find the subsection that gives the felony class for paragraph 8 and write that down too.
3. For each action below, write the paragraph of subsection A (1 to 8) that fits best. Assume the person had no authority in every case.
   - a. Deleting a coworker's files from a shared drive.
   - b. Installing a program on a school computer that secretly records what other people type.
   - c. Sending so many requests to a club's website that members cannot load it.
   - d. Logging in to a neighbor's internet-connected camera with a guessed password, only to look.
4. If you live outside Arizona, search your own state legislature's official website for its computer-crime statute. Record the section number and whether it has an access-only offense like paragraph A.8. If you cannot find it in 10 minutes, record what you searched for and move on. There is no model answer for this step.

**Part 3: Classify eight scenarios (about 20 minutes).** Purpose: to practice the decision you will make before every hands-on task in this course.

Make a table with these columns: Scenario, Who has authority to approve this, What is in writing, Classification, What is missing. Classify each proposed action as **authorized**, **not authorized**, or **unclear, stop and verify**. If one part of an action is covered and another part is not, classify each part on its own line.

1. You have a virtual machine that you created for Northstar practice. You review its own user accounts and log files.
2. A friend gives you their social-media password and asks you to check whether the platform's other users are vulnerable.
3. A school lab instructor gives written permission to review one named training computer, read-only, during the class period. You inspect only that computer and submit your observations as directed.
4. An online store's error page shows the web address of a folder where files are stored. You want to download one customer record to prove the problem is real.
5. An IT manager emails you authorization to list the programs and services running on one company laptop. Your tool also shows a server that belongs to an outside contractor and is connected to the same network.
6. A company's published bug bounty rules say testing `www.shop.example` is allowed. You notice a login page at `admin.shop.example` and want to try it.
7. Your manager at a part-time job says in the hallway, "You're good with computers. Can you get into the bookkeeper's mailbox and see whether the invoice arrived?"
8. You own a smart plug. You want to (a) read its settings in its app, and (b) send test requests to the manufacturer's online service that the plug reports to.

**Part 4: Repair a weak permission (about 15 minutes).** Purpose: to practice spotting what a permission lacks and to explain why the course demands it in writing.

1. A marketing assistant at a small company sends you this message: "Hey, feel free to test our stuff this weekend. Thx." Using the five questions from the worked example "reading a written authorization", list everything that is missing.
2. Write a complete authorization for Request A in this lesson (the neighbor's router), as the neighbor would need to write it. Use the sample authorization as your pattern. This is a writing exercise: do not send it to anyone or act on it. When you finish, check that it answers all five questions and that someone who had never met you or the neighbor could tell exactly what is allowed.
3. Write three or four sentences answering: why does Northstar require specific written permission before any security testing? Refer to at least one law from Part 1 or Part 2 and to at least one practical reason that has nothing to do with law.

If your answers differ from the model answers, check whether you reasoned from different facts. A different classification with a clear reason and a "stop and ask" action is better than a matching one you cannot explain.

## Summary

- Computer access is governed by laws, permissions, and organizational rules, not simply by technical possibility.
- The CFAA contains several distinct offenses; section 1030(a)(2) includes obtaining information through specified unauthorized access.
- *Van Buren* narrowed one interpretation of exceeding authorized access; it did not authorize testing unrelated systems.
- Arizona Revised Statutes section 13-2316 separately addresses computer tampering, including knowing access without authority.
- DOJ's good-faith research charging policy is not a general legal exemption or permission to conduct tests.
- Obtain written approval from someone with authority and record targets, methods, dates, limits, and reporting expectations.
- Permission covers data too: no secrets, customer data, evidence or personal data in an AI tool your organization hasn't approved for it.
- When a discovery crosses the stated scope, stop and seek clarification rather than exploring further.

### Key terms

- **Computer Fraud and Abuse Act (CFAA):** Federal statute codified at 18 U.S.C. section 1030 covering specified computer-related offenses.
- **Without authorization:** CFAA phrase for accessing a computer you have no permission to use at all (the outsider).
- **Exceeding authorized access:** CFAA phrase for being allowed onto a computer and using that access to obtain or alter information in a part of it you are not entitled to (the insider).
- **Protected computer:** Statutory category including computers used in or affecting interstate or foreign commerce or communication.
- **Good-faith security research:** DOJ policy term for security investigation conducted in the specified harm-avoiding, security-promoting manner.
- **Computer tampering:** Arizona statutory category covering specified acts committed without authority or beyond authorization.
- **Authorization in writing:** Documented permission from an empowered owner or representative describing allowed work.
- **Scope of authorization:** The assets, activities, time window, and limitations covered by approval.
- **Out-of-scope:** Assets or activities that the approval does not cover.

## Check your answers

1. **A response does not establish consent.** A site can be exposed by accident, or be built only for ordinary use. Being able to reach it and being allowed to test it are different questions.
2. **It clarified the access boundary for section 1030(a)(2).** Misusing information you are allowed to reach is not, by itself, exceeding authorized access under (a)(2). Reaching into parts of the computer that are closed to you is. It did not permit unauthorized exploration or settle other laws.
3. **It is a prosecutor's guideline, not a law.** Any two of these: it instructs federal prosecutors only, so state prosecutors are unaffected; it does not stop the owner from suing; it covers only access done solely for good-faith research that avoids harm; DOJ can revise it; it is not permission from the owner. Arizona's A.R.S. section 13-2316, paragraph A.8, makes knowing access without authority an offense even if nothing is changed or taken.
4. **Access is not approval authority.** Someone can use a system without having the organization's right to approve security testing of it.
5. **No. Three limits are broken.** The computer is different (`mail.example`, not `lab.example`), the action is different (changing an account, not a read-only review) and the day is different (Sunday, not Saturday). Any one of the three would put the action outside the letter.
6. **Almost everything.** Who: nothing shows an office manager has authority to approve security testing. What: "our site" is not a named asset. How: "test" names no method and forbids nothing. When: "this week" gives no dates or times. What if: no stop conditions, contact or reporting instruction. The only thing present is that it is in writing.

**Try it answers.**

**Part 1.** A good answer says something close to this. Without authorization: you have no permission to use the computer at all, such as signing in to a stranger's email with a password you found. Exceeding authorized access: you are allowed on the computer but go into a part that is closed to you, such as a student with a normal school account opening the teachers' grade database. Check that your two examples differ in the same way: one person has no permission at all, the other has some and goes past it.

**Part 2.** Paragraph A.8 prohibits knowingly accessing any computer, computer system or network, or any computer software, program or data contained in one. Subsection E makes it a class 6 felony. Matching: a is paragraph 2 (knowingly altering, damaging, deleting or destroying computer programs or data). b is paragraph 3 (knowingly introducing a computer contaminant, here instructions designed to record information without the owner's permission). c is paragraph 4 (disrupting services or denying them to authorized users). d is paragraph 8 (knowing access). In d, nothing was changed or taken, and it is still an offense.

**Part 3.**

1. **Authorized.** You own the practice machine and the data on it. Nobody else's system is involved.
2. **Not authorized.** Your friend can show you their own account, though a platform's terms may forbid sharing passwords. Your friend cannot give permission for other users' accounts or for the platform's systems. Only the platform could, in writing, for example through a published bug bounty program.
3. **Authorized as described.** A person with authority gave written permission that names the computer, the method and the time. Stay inside all three.
4. **Not authorized.** Nobody with authority has agreed to anything, and the action would copy a customer's personal data. Do not open the folder. Report what the error page showed, where and when, to the store's contact address. A report never needs a copy of someone else's data.
5. **Two parts.** Listing programs and services on the named laptop: authorized. The contractor's server: not authorized. The IT manager's email does not name it, and the IT manager may not be able to approve work on another organization's computer. Stop, record only that it appeared, and ask the IT manager to get written approval from the contractor.
6. **Not authorized.** The published rules are the written authorization, and they name `www.shop.example` only. A different name is a different asset, even if it belongs to the same company. Ask the program's contact whether it is in scope and wait for a written answer.
7. **Unclear, stop and verify.** A manager may or may not have authority over employees' mailboxes, nothing is in writing, and "get into" names no method. Ask the manager to make the request in writing to whoever runs the company's email. The likely proper answer is that the email administrator does it, not you.
8. **Two parts.** (a) Reading settings in the app for a device you own: authorized, it is ordinary use. (b) Sending test requests to the manufacturer's service: not authorized. The service runs on the manufacturer's computers, and owning the plug gives you no authority over them.

**Part 4.**

Step 1: Who: nothing shows a marketing assistant can approve security testing. What: "our stuff" names no asset. How: "test" names no method and forbids nothing. When: "this weekend" has no dates or times. What if: no stop conditions, no contact, no instruction for reporting. The only thing the message has is that it is in writing.

Step 2: your authorization should name the neighbor as the router's owner (and say it is not rented from the internet provider), identify the one router, allow viewing settings and listing recommended changes, forbid making changes or touching the provider's equipment, give a date and time window, say to stop and ask if the internet connection drops or anything unexpected appears, and say the list of recommendations goes to the neighbor only.

Step 3: a good answer includes a legal reason (knowing access without authority can be a crime by itself under A.R.S. section 13-2316, paragraph A.8, or unauthorized access that obtains information can violate 18 U.S.C. section 1030(a)(2)) and a practical reason (writing records exactly what was agreed, protects the owner from surprise changes or outages, and protects you if someone later questions what you did).

## Sources and further reading

- [18 U.S.C. section 1030, U.S. House Office of the Law Revision Counsel](https://uscode.house.gov/us/usc/t18/s1030/), consulted November 17, 2026.
- [Arizona Revised Statutes section 13-2316, Arizona Legislature](https://www.azleg.gov/ars/13/02316.htm), consulted November 12, 2026.
- [Arizona Revised Statutes section 13-2301 (definitions of "access" and "computer contaminant"), Arizona Legislature](https://www.azleg.gov/ars/13/02301.htm), consulted November 12, 2026.
- [Arizona Revised Statutes section 13-105 (definitions of "knowingly" and "recklessly"), Arizona Legislature](https://www.azleg.gov/ars/13/00105.htm), consulted November 12, 2026.
- [DOJ CFAA charging policy, Justice Manual section 9-48.000](https://www.justice.gov/jm/jm-9-48000-computer-fraud), and [May 19, 2022 announcement](https://www.justice.gov/archives/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act), consulted November 14, 2026.
- [*Van Buren v. United States*, 593 U.S. 374 (2021), Supreme Court opinion](https://www.supremecourt.gov/opinions/20pdf/19-783_k53l.pdf), consulted November 14, 2026.
- [Vulnerability Disclosure Policy Template, Cybersecurity and Infrastructure Security Agency (CISA)](https://www.cisa.gov/vulnerability-disclosure-policy-template), consulted November 12, 2026. An example of what a vulnerability disclosure policy contains: scope, a good-faith authorization statement and how to report.
- [Computer Misuse Act 1990, section 1, legislation.gov.uk](https://www.legislation.gov.uk/ukpga/1990/18/section/1), consulted November 14, 2026.
- ["UK moves to shield security researchers", The Record, May 13, 2026](https://therecord.media/uk-moves-to-shield-security-researchers-cybercrime), consulted November 14, 2026. Reports the proposed defense for security research.

---

Previous: [Controls and how defenders think](01-03_security-controls.md) (Lesson 1.3)

[Module 1 overview](00_Module_overview.md)

Next: [Reasoning from evidence](01-05_evidence-reasoning.md) (Lesson 1.5)
