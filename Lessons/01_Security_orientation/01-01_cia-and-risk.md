# Lesson 1.1: What security protects

Module 1: Security orientation · about 90 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

Imagine three bad mornings at Northstar Research, the small lab you'll be helping to protect throughout this course.

On Monday, a stranger posts a spreadsheet of Northstar's unreleased study results online. On Tuesday, nobody notices anything wrong, but a number in a published report has been quietly changed from 0.04 to 0.4, and a funding decision is made on the wrong figure. On Wednesday, the research portal won't load at all, and forty scientists sit idle with a grant deadline two days away.

Those are three very different problems. In the first, the wrong people saw something. In the second, something was changed when it shouldn't have been. In the third, the right people couldn't get to what they needed. Security work starts by naming which of these you're protecting against, because the fixes for each are different.

This lesson gives you the vocabulary every other lesson in the course is built on: what security protects, what it protects against, and how to decide which problems matter most.

## Before you start

This is the first lesson of Module 1, and it assumes nothing. If you have never worked in IT support, start one step earlier with Module 0, IT support fundamentals: its first lesson is [The help desk and the support ticket](../00_IT_support_fundamentals/00-01_help-desk-tickets.md) (Lesson 0.1). You don't need any tools yet. Have a notebook (paper or digital) ready for the Try it exercise near the end.

## What you'll be able to do

- Explain confidentiality, integrity and availability, and give an example of a failure of each.
- Tell apart a threat, a vulnerability and an exploit in a real incident.
- Describe risk in terms of likelihood and impact, and rank a small set of risks.
- Say what you don't know when you estimate a risk, instead of hiding it.
- Name the three properties the Parkerian hexad adds to the triad, and spot an incident the triad alone would blur.

## Confidentiality, integrity and availability

### The problem

"Make it secure" is not something anyone can act on. Secure against what? A system can be perfectly protected from strangers reading it and still lose every file in a power failure. To do useful work, you need to say precisely which property of the information you're protecting.

Security professionals use three properties for this, usually called the **CIA triad** (nothing to do with the intelligence agency). The definitions below come from U.S. federal law and are used throughout the security publications of NIST, the National Institute of Standards and Technology. NIST is the U.S. government agency that writes widely used security standards and guidance, and you'll see its name throughout this course.

### Confidentiality

**Confidentiality** means keeping information away from people who aren't authorized to see it. The legal definition is "preserving authorized restrictions on information access and disclosure," including protections for personal privacy and proprietary information (information a business owns and keeps private).

The key word is *authorized*. Confidentiality doesn't mean nobody sees the data. It means only the right people do. A doctor reading your medical record is fine. The same record posted on a public website is a confidentiality failure.

Examples of confidentiality failures:

- A database of customer names and Social Security numbers is stolen.
- An employee emails a confidential contract to the wrong recipient.
- A laptop is left in a taxi, and its files aren't encrypted. (To encrypt information is to scramble it so that only someone with the right key can read it. Without encryption, whoever finds the laptop can read everything on it.)

Notice that the last two didn't involve an attacker at all. Mistakes and accidents can break confidentiality just as surely as criminals can.

### Integrity

**Integrity** means information is not changed or destroyed improperly. The legal definition is "guarding against improper information modification or destruction," which also covers making sure information is authentic and that people can't later deny actions they took.

Integrity failures are easy to underestimate because nothing visibly breaks. An outage announces itself. A quietly changed number does not, and you may keep making decisions on bad information for months. Stolen data can also go unnoticed for a long time, as you'll see in the Equifax example below, but a copy being taken doesn't corrupt the original. With an integrity failure, the information you still hold can no longer be trusted.

Examples of integrity failures:

- An attacker changes the bank account number on an invoice, so a payment goes to the wrong account.
- A student breaks into a school system and changes a grade.
- A software update is tampered with before it reaches customers.

### Availability

**Availability** means authorized people can get to information and systems when they need them. The legal definition is "ensuring timely and reliable access to and use of information."

Availability is the property most people notice first, because an outage is visible immediately. A website that won't load, a hospital system that's offline, a factory line that stops: these are availability failures.

Examples of availability failures:

- Ransomware locks a company's files so nobody can open them. (Ransomware is harmful software that criminals use to encrypt a victim's files and then demand payment for the key.)
- A flood of junk traffic overwhelms a website so real customers can't reach it.
- A storage drive fails and there is no working backup.

### The three properties pull against each other

Strengthening one property can weaken another. Locking a file behind three layers of approval improves confidentiality but hurts availability for the people who legitimately need it. Keeping five copies of a database improves availability but gives you five places where confidentiality can fail.

There is no setting where all three are at maximum. Good security work means deciding, for each system, which property matters most and how much of the others you can trade away. A public weather website cares mostly about availability and integrity; nobody minds who reads the forecast. A patient-records system needs strong confidentiality and integrity, and still can't be unavailable during an emergency.

### Beyond the triad: the Parkerian hexad

The three properties aren't the only way to divide up security. In 1991, Donn Parker of SRI International called the three properties "a dangerously oversimplified definition" of information security, because many kinds of loss fit none of them. His answer, set out in full in his 1998 book *Fighting Computer Crime*, is now called the **Parkerian hexad**: six properties of information, the three you know plus three more.

- **Authenticity** asks whether the information is genuine, and whether it really came from where it claims. A forged invoice can be perfectly intact and readable and still be a lie about its source.
- **Possession or control** asks whether you still hold the information, even if nobody has read it yet. If a thief takes a sealed envelope holding a bank card and its PIN, nothing has been seen so far, so confidentiality hasn't failed. You've still lost control of it, and the thief can open it whenever they like.
- **Utility** asks whether the information is still useful. Data encrypted on a disk whose key has been lost is private, intact, authentic and still on the disk, so it's even available in the narrow sense. It's useless all the same.

The three additions make you ask questions the triad lets you skip. A stolen backup tape that is encrypted is a possession loss: you plan as if the attacker will keep trying, and you can't prove they won't succeed. A ransomware gang that encrypts your files has damaged utility as well as availability. A message spoofed from your CEO's address is first of all an authenticity failure.

The triad still covers most of this if you read it generously. US federal law, which defines information security for government systems in 44 U.S.C. 3552, folds authenticity into integrity: integrity "includes ensuring information nonrepudiation and authenticity." NIST's glossary uses the same idea when it defines authenticity as "the property of being genuine and being able to be verified and trusted." So the hexad isn't a rival standard. This course keeps the triad as its vocabulary and uses the hexad as a checklist for the cases the triad blurs. When you classify an incident with the triad, ask the three extra questions as well: was anything forged, was anything taken even though it wasn't read, and is what's left still usable?

### Worked example: Northstar's three bad mornings

Let's classify the three incidents from the start of the lesson. For each, ask: was information *seen* by the wrong people, *changed* when it shouldn't have been, or *unreachable* when needed?

1. **Monday, the leaked spreadsheet.** Unreleased results were seen by people who weren't authorized. That is a **confidentiality** failure.
2. **Tuesday, the changed number.** Nobody unauthorized necessarily saw anything, and the report was still available. But a value was modified improperly. That is an **integrity** failure.
3. **Wednesday, the portal outage.** The data may be perfectly intact and private, but authorized scientists couldn't reach it. That is an **availability** failure.

Real incidents often hit more than one property. Ransomware gangs today commonly encrypt files (availability) *and* steal copies first to threaten publication (confidentiality). When you analyze an incident, list every property affected, not just the most obvious one.

### Check your understanding

1. A cleaner photographs a patient chart left on a desk, but the records system stays up and accurate. Explain to a new colleague which property failed and why the other two didn't.
2. An attacker who can't read a payroll file deletes it, and the last backup is a month old. Walk a colleague through each of the three properties and say whether it was affected.
3. A manager says outages are always the worst failures because everyone notices them. Explain to them how a quiet integrity failure can do more harm.

## Threats, vulnerabilities and exploits

### The problem

When something goes wrong, people say "we got hacked" or "there was a breach." Those phrases blur together several different things: who or what caused the harm, what weakness made it possible, and how the weakness was used. You can only fix a problem once you've separated those pieces, because each piece has a different fix.

### Three words, three different things

A **threat** is anything that could cause harm to a system or the people relying on it. NIST describes it as any circumstance or event that could adversely affect an organization's operations, assets or people. Threats include criminals and spies, but also insiders, honest mistakes, hardware failures and natural events like floods.

A **vulnerability** is a weakness that a threat could take advantage of. NIST describes it as a weakness in a system, its security procedures, its internal controls or how it was implemented. Vulnerabilities aren't only software bugs. A missing step in a process, a default password nobody changed and an employee who was never trained are all vulnerabilities.

An **exploit** is the specific method someone deliberately uses to take advantage of a vulnerability: the actual code, command or trick. An accident or a natural event can trigger a vulnerability, but only a deliberate act is called an exploit. If the vulnerability is the weakness, the exploit is the tool that uses it.

### An analogy: the house

Think of a house.

- The **threat** is a burglar in the neighborhood. You can't control whether burglars exist.
- The **vulnerability** is the ground-floor window you left unlocked. That one you can control.
- The **exploit** is the burglar sliding the window open and climbing through.

The analogy shows why these distinctions matter. You can't remove the threat, but you can lock the window (fix the vulnerability). And if you know burglars are active nearby (the threat is high), checking your windows becomes more urgent.

The analogy has one limit: in computing, a single vulnerability can be exploited by thousands of attackers at once, from anywhere in the world, within hours of the weakness becoming public. A real window can't be climbed through by everyone simultaneously. That's why speed matters so much in fixing software vulnerabilities, which you'll see in the next example.

### Worked example: the Equifax breach (2017)

Equifax, one of the three major U.S. consumer credit agencies, was breached in 2017. Investigations by the U.S. Government Accountability Office (GAO) and the House Committee on Oversight and Government Reform give a clear picture. Let's separate the pieces.

**The vulnerability.** Equifax ran a website where consumers could dispute errors on their credit reports. It was built with Apache Struts, a widely used web framework: a set of ready-made building blocks for websites, published free for anyone to use. On March 7, 2017, the Apache Struts project publicly disclosed a serious flaw and released a fix the same day. A fix for a software flaw is called a patch, and a system that hasn't had the fix applied is called unpatched. The flaw is tracked as CVE-2017-5638. A CVE number is a public ID given to one specific known flaw, so that everyone can refer to the same one. Equifax didn't apply the patch to its dispute portal. The unpatched flaw was the vulnerability.

**The threat.** Attackers were scanning the internet for systems that still had this flaw. Scanning means using automated tools to check thousands of internet-facing systems, one after another, for a known weakness. It begins quickly after a flaw becomes public, and whoever runs the scan doesn't need to know or care who owns each system. In February 2020 the U.S. Justice Department charged four members of China's military with the Equifax intrusion, so by the government's account the threat here was a state-backed group, not ordinary criminals. A charge is an accusation, not a conviction.

**The exploit.** GAO reports that on March 10, 2017, three days after the fix was released, attackers used the flaw to get into the dispute portal from the internet. The House committee's report is more cautious: it calls March 10 the first sign of the flaw being used against Equifax's systems and found no direct link between that activity and the attack that followed. Starting May 13, 2017, attackers got in through the portal again and reached databases holding personal information.

**The harm.** GAO reports that the attack went on for about 76 days before Equifax staff noticed suspicious traffic on July 29, 2017. GAO also reports that the personal information of at least 145.5 million people was exposed. Later counts are higher: the U.S. Federal Trade Commission puts the total at 147 million. That is a massive **confidentiality** failure.

Now look at what the investigation found went wrong. GAO listed four factors:

- **Identify:** Equifax didn't identify the vulnerable system.
- **Detect:** it didn't detect the intrusion quickly.
- **Segment:** it didn't wall its databases off from each other, so getting into one system opened the way to the others.
- **Data governance:** it had poor rules and records about what information was stored where and who could reach it.

Notice that only the first is about the original software flaw. The other three are vulnerabilities in monitoring, network design and process. That's typical: one flaw lets attackers in, and other weaknesses decide how much damage they can do.

### Check your understanding

4. A company's server room is in a basement in a flood zone, and the region gets a heavy storm. Identify the threat and the vulnerability. Is there an exploit?
5. In the Equifax breach, what fix would have closed the original vulnerability, and how long was it available before the attackers got in?
6. In the breach story, a teammate calls the attackers "the vulnerability." Explain how you'd sort the attackers, the unpatched portal and the attack code into threat, vulnerability and exploit.

## Risk and uncertainty

### The problem

Every organization has more vulnerabilities than it can fix and more threats than it can track. A security team might have a list of 2,000 open issues and time to fix 50 this month. The question isn't "is this bad?" (almost everything on the list is bad). The question is "which of these matters *most*?" That's what risk is for.

### What risk means

**Risk** is a measure of how much a possible event threatens an organization. NIST describes it as a combination of two things: the **impact**, meaning how much harm the event would cause if it happened, and the **likelihood**, meaning how probable it is that the event happens.

You need both. A meteor destroying the data center would have enormous impact but tiny likelihood. A user forgetting their password has high likelihood but small impact. Neither is likely to top the list. The risks that deserve attention first are the ones where likelihood and impact are both meaningful.

Risk needs three things to be present together: a threat, a vulnerability the threat can reach, and something of value. Without a threat, a vulnerability does no harm. Without a vulnerability, a threat has no way in. Without something valuable at stake, there's no impact. An unpatched server holding no data, on a network no one can reach, is a low risk even though the vulnerability is real.

### A simple way to rank risks

Organizations measure risk in many ways, from detailed financial models to quick team discussions. For beginners, a 1-to-5 scale for each factor works well:

| Score | Likelihood | Impact |
| --- | --- | --- |
| 1 | Very unlikely in the next year | Minor inconvenience |
| 2 | Unlikely | Some disruption, quickly fixed |
| 3 | Possible | Serious disruption, or an incident that must be reported to customers or a regulator |
| 4 | Likely | Major harm to operations, money or people |
| 5 | Almost certain | Threatens the organization's survival or people's safety |

Multiply the two scores to get a rough risk score from 1 to 25. The number itself means little. What matters is the *ranking*: it helps you decide what to work on first and explain why.

### Worked example: ranking three Northstar risks

Northstar's IT lead lists three problems. Let's score them.

**Risk A: the research portal's web framework is two months behind on security patches.** The portal faces the internet, and flaws in popular frameworks are scanned for within days of disclosure, as Equifax showed. Likelihood: **4**. The portal holds unreleased study data, so a breach would be a serious confidentiality failure. Impact: **4**. Score: **16**. What we don't know: whether any of the missing patches fixes a flaw that attackers are already using.

**Risk B: the office printer still uses its factory default admin password.** The printer is only reachable from inside the office network. Likelihood: **2**. Someone who took it over could read printed documents or misuse it, but it holds no research data. Impact: **2**. Score: **4**. What we don't know: whether the printer keeps copies of the documents it has printed.

**Risk C: the remote-access login for staff uses only a password, with no second check.** Passwords get stolen all the time. Two common ways are phishing, where a fake message tricks someone into typing their password into a fake login page, and reuse, where a password stolen from one website is tried on others. Likelihood: **4**. Anyone with a valid password gets into the internal network, where they could reach every system the lab depends on, not only the portal. For a small lab that could threaten its survival. Impact: **5**. Score: **20**. What we don't know: how many remote-access accounts exist and whether any belong to people who have left.

Ranked: C (20), A (16), B (4). Risk C goes first. The grid shows the same three risks: the further up and to the right a risk sits, the higher its score.

![A five-by-five grid with impact from 1 to 5 across and likelihood from 1 to 5 up; each cell shows the two numbers multiplied. Risk C sits at likelihood 4 and impact 5 (score 20), Risk A at likelihood 4 and impact 4 (16) and Risk B at likelihood 2 and impact 2 (4).](assets/01-01-risk-grid.svg)

Risk C isn't hypothetical. In May 2021, Colonial Pipeline, a fuel pipeline system that runs from Houston to New York Harbor, was hit by ransomware. Its CEO told the U.S. Senate that attackers got in through an old remote-access (VPN) account protected only by a password, with no second verification step. The company shut down the pipeline for several days and paid a ransom of 75 bitcoin; the Justice Department later recovered 63.7 of them, worth about $2.3 million at the time. One stolen password led to an availability failure felt at gas stations across the region.

### Uncertainty: say what you don't know

Every score you just read was an estimate. Was Risk A's likelihood really 4, or was it 3? Nobody knows exactly. That's normal. Security decisions are almost always made with incomplete information.

What matters is being honest about it. Good practice:

- **Write down why** you chose each score, so others can challenge your reasoning.
- **Note what you don't know.** "Likelihood 4, but we don't know whether the portal has been scanned already" is more useful than "4."
- **Use a range when you're unsure.** "Impact 3 to 4" tells a decision-maker more than a single number you're not confident in.
- **Revisit scores when facts change.** If a public exploit appears for Risk A's framework, its likelihood goes up immediately.

A confident-looking number that hides uncertainty is worse than an honest range. You'll go deeper into how organizations record and act on risks in [Risk registers and treatment](../27_Governance_risk_and_compliance/27-01_risk-management.md) (Lesson 27.1).

### Check your understanding

7. Explain to a colleague how a real, unpatched vulnerability on a laptop can still be low risk while the laptop is powered off and locked in a safe.
8. Two risks both score 12. One is likelihood 4 and impact 3, a day of disrupted office work. The other is likelihood 3 and impact 4, where the harm is hundreds of staff not being paid on time. Why might you still treat them differently?
9. Your manager asks for the likelihood of a risk and you honestly think it's somewhere between 2 and 4. What should you tell them?

## Common mistakes

**Treating "secure" as one thing.** Saying a system is "secure" without saying secure in which way leads to blind spots. A team that encrypts everything (confidentiality) but never tests its backups (availability) is not secure. Always name the property.

**Forgetting non-malicious threats.** Many serious incidents start with mistakes, failures or accidents, not attackers. A misdirected email or a failed drive with no backup can do as much harm as a criminal. Include them when you list threats.

**Calling the attacker a vulnerability.** People often say "the hacker is our biggest vulnerability." The attacker is a threat. Your weaknesses are the vulnerabilities. Keeping these separate matters because you fix vulnerabilities, while you can usually only watch and plan for threats.

**Thinking the first flaw is the whole story.** In the Equifax breach, the unpatched portal let attackers in, but missing detection, databases that weren't walled off from each other and weak data governance decided how much they could take. When reviewing an incident, look for every weakness that made it worse, not just the entry point.

**Presenting estimates as facts.** A risk score of 16 looks precise, but it rests on two guesses. Showing your reasoning and your uncertainty lets others improve your estimate instead of trusting a false precision.

## Try it

This exercise takes about 35 minutes and uses only what this lesson taught. It has five parts: one for each of the first four skills in "What you'll be able to do," and a last part that puts them together. Write your answers in your notebook before you look at the answers at the end. Getting an item wrong and then working out why teaches more than reading the answer first.

**Part 1: name the property (about 5 minutes).** The purpose is to practice the seen, changed or unreachable test from the first worked example. For each event, name every CIA property affected and write a few words saying why.

1. A ransomware gang encrypts a clinic's patient files and threatens to publish copies.
2. A storm knocks out power to a small business with no backup generator, and its website goes down.
3. A former employee who still has access edits product prices on the company website.
4. A nurse emails a patient's test results to a different patient with a similar name.
5. A faulty update to a shop's database sets every customer's account balance to zero. The website stays up and nobody outside the company sees anything.

If your answer differs from the answer key, go back to the event and ask the three questions one at a time: was something seen by the wrong people, changed or destroyed when it shouldn't have been, or unreachable when needed? Most misses come from stopping at the first property you spot.

**Part 2: write your own failures (about 5 minutes).** The purpose is to check that you can produce examples, not only recognize them. Pick one system you use yourself, such as online banking, a school portal or your phone's photo library.

6. Write one realistic confidentiality failure, one integrity failure and one availability failure for that system. At least one of the three must involve no attacker at all. Then write one sentence saying which property matters most for that system and why.

There is no single right answer here. Check each example yourself with the same three questions from Part 1. If one of your examples fits a different property better than the one you wrote it for, rewrite it. The answer key shows a sample for a school portal.

**Part 3: threat, vulnerability, exploit (about 8 minutes).** The purpose is to separate the three pieces in an incident, including a real one. For each event, name the threat, the vulnerability and the exploit. If there is no exploit, say so and say why.

7. Northstar's staff file-sharing site still accepts the default password "admin" for its management page. Someone on the internet finds the page with an automated search tool, logs in with "admin," and downloads files.
8. The Colonial Pipeline incident from this lesson. Use only the facts given in the Risk section. Also name the CIA property that failed.
9. A Northstar researcher deletes a shared project folder by mistake. The most recent backup is a week old, so a week of work is gone.

If your answer differs, test it against these three sentences: the threat is who or what could cause the harm, the vulnerability is the weakness you could have fixed in advance, and the exploit is the deliberate action that used the weakness. If you wrote an attacker as a vulnerability, reread the third common mistake.

**Part 4: score and rank (about 10 minutes).** The purpose is to practice ranking risks and stating what you don't know. Fill in this table on the page, one row for each risk (type straight into its empty cells; it saves as you type), using the 1-to-5 table from the lesson. Where you're unsure, write a range such as "3 to 4" instead of forcing a single number.

| Risk | Likelihood | Why | Impact | Why | Score | One thing I don't know |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | | | | | | |
| 11 | | | | | | |
| 12 | | | | | | |

10. The lab's only copy of ten years of research data sits on a single storage drive with no backup.
11. Visitors can plug a USB stick into the lobby's public information kiosk, which isn't connected to the research network. (A USB stick can carry harmful software that runs on the computer it's plugged into.)
12. Staff receive realistic phishing emails several times a month, and there's been no training in two years.

Then write the three risks in order, highest first.

If your scores are a point away from the answer key but your ranking and your reasons match, that's a good result. If your ranking differs, compare the "Why" columns, not the numbers. Find the one assumption you made differently and decide whether the lesson's facts support it.

**Part 5: update when facts change (about 7 minutes).** The purpose is to practice treating scores as estimates. Three new facts arrive. For each, say which score changes, in which direction, and give the new score or range.

13. The storage drive in risk 10 is eight years old and logged read errors last month.
14. Northstar's staff logins turn out to require a second check after the password: a code from the staff member's phone.
15. A technician finds the kiosk in risk 11 is in fact plugged into the same network as the research systems.
16. Rank the three risks again. Then write a note of two or three sentences to Northstar's IT lead that names the top risk, gives its score as a number or range, gives your main reason, and states one thing you still don't know.

If your new ranking differs from the answer key, check that you changed only the score the new fact affects. A fact about how often something happens changes likelihood. A fact about how much damage it could do changes impact.

## Summary

- Security protects three properties of information: **confidentiality** (only the right people see it), **integrity** (it isn't changed or destroyed improperly) and **availability** (the right people can get to it when needed).
- A **threat** is anything that could cause harm, a **vulnerability** is a weakness it could use, and an **exploit** is the specific method that uses the weakness.
- Threats include accidents, failures and insiders, not only attackers.
- **Risk** combines **likelihood** and **impact**, and it needs a threat, a vulnerability and something of value together.
- Ranking risks tells you what to fix first. Every estimate is uncertain, so show your reasoning and use ranges.
- The Parkerian hexad adds authenticity, possession or control, and utility to the triad: ask whether anything was forged, taken unread, or left unusable.

### Key terms

- **CIA triad:** The three core properties security protects: confidentiality, integrity and availability.
- **Confidentiality:** Keeping information away from people who aren't authorized to see it.
- **Integrity:** Making sure information isn't changed or destroyed improperly, and that it is authentic.
- **Availability:** Making sure authorized people can get to information and systems when they need them.
- **Threat:** Anything that could cause harm to a system or the people relying on it, including attackers, insiders, mistakes, failures and natural events.
- **Vulnerability:** A weakness in a system, process, control or implementation that a threat could take advantage of.
- **Exploit:** The specific method, code or trick deliberately used to take advantage of a vulnerability.
- **Risk:** A measure of how much a possible event threatens an organization, based on its likelihood and impact.
- **Likelihood:** How probable it is that a harmful event happens.
- **Impact:** How much harm an event would cause if it happened.
- **Parkerian hexad:** Donn Parker's six properties of information: confidentiality, possession or control, integrity, authenticity, availability and utility.
- **Possession or control:** Still holding information and controlling its use, even when nobody has read it yet.
- **Utility:** Information still being useful, for example not encrypted under a lost key or converted into an unusable form.

## Check your answers

1. **Confidentiality.** Someone unauthorized saw patient information. The system's integrity and availability were never affected.
2. **Integrity and availability.** Deleting the file is improper destruction (integrity), and staff can't get to the current payroll data (availability). Confidentiality isn't affected because the attacker couldn't read the file.
3. **Because it can go unnoticed.** An outage is visible right away, so people react. A quiet change can sit undetected while people keep making decisions on wrong information.
4. **Threat:** the storm and flooding. **Vulnerability:** the server room's location in a flood-prone basement. **Exploit:** none. Exploits are deliberate methods; a flood is a natural event, so this is a threat taking advantage of a vulnerability without any exploit.
5. **Applying the Apache Struts fix** released on March 7, 2017. GAO says attackers first got in through the flaw on March 10, 2017, only three days later, and began taking data on May 13, after the fix had been available for more than two months.
6. **A threat.** The attackers are the source of potential harm. The unpatched portal was the vulnerability, and their attack code was the exploit.
7. **Because the threat can't reach it.** With the laptop off and locked in a safe, no threat has a path to the vulnerability, so the likelihood of harm is very low.
8. **Because harm to people matters more than the multiplied score shows.** The score treats both risks as equal, but most organizations treat direct harm to people, such as missed pay, more seriously than a likely but moderate disruption. Scores support judgment; they don't replace it.
9. **Tell them the range and why.** For example: "Between 2 and 4. It's likely to be higher if this system is reachable from the internet, which we haven't confirmed yet." That's more useful and more honest than picking 3.

**Try it answers.**

1. **Availability** (files encrypted) and **confidentiality** (copies taken and threatened to be published).
2. **Availability.** Nothing was seen or changed; the site was just unreachable.
3. **Integrity.** The prices were changed improperly. (It also points to a process vulnerability: the former employee's access wasn't removed.)
4. **Confidentiality.** Someone who wasn't authorized saw the results. Nothing was changed or made unreachable, and there was no attacker.
5. **Integrity.** The balances were changed improperly, by accident. The site stayed available and nobody unauthorized saw anything. If you also wrote availability because customers can't see their true balance, that's a reasonable point, but the root failure is the improper change.
6. A sample for a school portal. Confidentiality: a teacher shares a screen in class with another student's grades visible (no attacker). Integrity: a student who guessed a teacher's password changes a grade. Availability: the portal is down for maintenance on the night coursework is due (no attacker). Most important property: integrity, because grades that can't be trusted make the whole system pointless. Yours will differ. It's correct if each example passes the seen, changed or unreachable test and at least one has no attacker.
7. **Threat:** the person on the internet searching for exposed systems. **Vulnerability:** the unchanged default password on the management page. **Exploit:** logging in with "admin."
8. **Threat:** the criminals who run the ransomware. **Vulnerability:** an old remote-access account protected only by a password, with no second check. **Exploit:** logging in with the stolen password and then running the ransomware. **Property:** availability, because the pipeline was shut down for several days. If you named the stolen password as the vulnerability, look again: the weakness Colonial could have fixed in advance was the account that needed nothing but a password.
9. **Threat:** an honest mistake by a staff member. **Vulnerability:** backups made only once a week. **Exploit:** none, because nobody deliberately used the weakness. This is the same pattern as the flood in check question 4.
10. A strong answer scores **likelihood 3 to 4** (drives fail, and there's no backup) and **impact 5** (ten years of irreplaceable data could end the lab's work), for a score of about 15 to 20. Unknown: the drive's age and health.
11. A strong answer scores **likelihood 2 to 3** (the kiosk is public and anyone can reach the USB port, but someone has to walk in and do it) and **impact 1 to 2** (the kiosk holds no research data and isn't connected to the research network), for about 2 to 6. Unknown: whether that separation has ever been checked.
12. A strong answer scores **likelihood 4 to 5** (frequent, realistic phishing and no recent training) and **impact 4** (stolen passwords can open internal systems), for about 16 to 20. Unknown: whether logins require a second check.

First ranking: 12 and 10 come first, close together, and 11 is last.

13. **Likelihood of risk 10 goes up**, to 5. An old drive that is already reporting errors is close to failing. Impact stays 5, so the score is 25.
14. **Impact of risk 12 goes down**, to about 2 to 3, because a stolen password alone no longer opens internal systems. Likelihood stays 4 to 5: staff will still be fooled as often as before. The score is about 8 to 15.
15. **Impact of risk 11 goes up**, to about 3 to 4, because harmful software on the kiosk could now reach research systems. Likelihood stays 2 to 3. The score is about 6 to 12. Notice that the unknown you wrote down in Part 4 is the one that turned out to matter.
16. New ranking: 10 first by a clear margin, then 12 and 11 close together. A sample note: "The top risk is the single storage drive holding our only copy of ten years of research data. I score it 25 out of 25: the drive is eight years old and already logging errors, and losing it would be unrecoverable. I don't yet know how long a full copy would take or whether any older partial copies exist." Your note is good if it names one risk, gives a score or range, gives a reason someone could argue with, and states an unknown.

## Sources and further reading

Sources and facts checked as of November 17, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST Computer Security Resource Center Glossary: [confidentiality](https://csrc.nist.gov/glossary/term/confidentiality), [integrity](https://csrc.nist.gov/glossary/term/integrity), [availability](https://csrc.nist.gov/glossary/term/availability) (definitions from FIPS 200, which cites 44 U.S.C. 3542; the current statute is 44 U.S.C. 3552(b)(3)), [threat](https://csrc.nist.gov/glossary/term/threat), [vulnerability](https://csrc.nist.gov/glossary/term/vulnerability) and [risk](https://csrc.nist.gov/glossary/term/risk) (definitions from NIST SP 800-30 Rev. 1).
- U.S. Government Accountability Office, [GAO-18-559: Data Protection: Actions Taken by Equifax and Federal Agencies in Response to the 2017 Breach](https://www.gao.gov/products/gao-18-559) (2018).
- U.S. House Committee on Oversight and Government Reform, [The Equifax Data Breach](https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf) (December 2018).
- Insurance Journal, [Hackers Only Needed a Single Password to Disrupt Colonial Pipeline, CEO Testifies](https://www.insurancejournal.com/news/national/2021/06/09/617870.htm) (June 9, 2021): the password-only detail, from the CEO's answers at the hearing.
- U.S. Senate Committee on Homeland Security and Governmental Affairs, [written testimony of Joseph A. Blount, Jr.](https://www.hsgac.senate.gov/wp-content/uploads/imo/media/doc/Testimony-Blount-2021-06-08.pdf) (June 8, 2021; read November 17, 2026): the attackers used a legacy VPN profile; all pipelines shut down on May 7 and back in service on May 12, 2021.
- Colonial Pipeline, [Our company](https://www.colpipe.com/about-us/our-company) (read November 17, 2026): the system runs from Houston to New York Harbor.
- Apache Struts, [2017 announcements](https://struts.apache.org/announce-2017) and security bulletin [S2-045](https://cwiki.apache.org/confluence/display/WW/S2-045) (read November 17, 2026): Struts 2.3.32 and 2.5.10.1, the fixed versions for CVE-2017-5638, released March 7, 2017.
- U.S. Department of Justice, [Chinese Military Personnel Charged with Computer Fraud, Economic Espionage and Wire Fraud for Hacking into Credit Reporting Agency Equifax](https://www.justice.gov/archives/opa/pr/chinese-military-personnel-charged-computer-fraud-economic-espionage-and-wire-fraud-hacking) (February 10, 2020; read November 12, 2026): four members of the People's Liberation Army charged.
- U.S. Federal Trade Commission, [Equifax Data Breach Settlement](https://www.ftc.gov/enforcement/refunds/equifax-data-breach-settlement) (read November 12, 2026): the 147 million figure.
- U.S. Department of Justice, [press release on the DarkSide ransom seizure](https://www.justice.gov/archives/opa/pr/department-justice-seizes-23-million-cryptocurrency-paid-ransomware-extortionists-darkside) (June 7, 2021): the 75-bitcoin ransom and the 63.7 bitcoins, about $2.3 million, recovered.
- Further reading: [NIST SP 800-30 Rev. 1, Guide for Conducting Risk Assessments](https://doi.org/10.6028/NIST.SP.800-30r1), sections 2.3 and 3.
- Donn B. Parker, [A New Framework for Information Security to Avoid Information Anarchy](https://doi.org/10.1007/978-0-387-34873-5_13), in *Information Security, the Next Decade* (IFIP, 1995), abstract read December 10, 2026: the 1991 paper calling confidentiality, integrity and availability "a dangerously oversimplified definition" of information security.
- Wikipedia, [Parkerian Hexad](https://en.wikipedia.org/wiki/Parkerian_Hexad) (read December 10, 2026): the six properties, Parker's 1998 book *Fighting Computer Crime* (p. 15), and the sealed-envelope and lost-key examples. A secondary source: the original chapter was not readable as text in this check.
- NIST Computer Security Resource Center Glossary, [authenticity](https://csrc.nist.gov/glossary/term/authenticity) (read December 10, 2026), and 44 U.S.C. 3552(b)(3) ([Legal Information Institute](https://www.law.cornell.edu/uscode/text/44/3552), read December 10, 2026): integrity "includes ensuring information nonrepudiation and authenticity."

---

[Module 1 overview](00_Module_overview.md)

Next: [Security roles and career paths](01-02_careers.md) (Lesson 1.2)
