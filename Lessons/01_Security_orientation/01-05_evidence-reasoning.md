# Lesson 1.5: Reasoning from evidence

Module 1: Security orientation · about 75 minutes · status: published · facts checked 2026-10-29

## Why this matters

At 9:40 on a Tuesday morning, a researcher at Northstar Research sends a message to the IT channel: "The portal is crawling. Are we being hacked?"

Within ten minutes, three people have answers. One is sure it's an attack, because a news site reported a wave of attacks on research labs that week. One is sure it's the new backup software. One restarts the web server, the portal gets faster, and everyone moves on.

None of them knew. The restart may have fixed a stuck process, or the slowdown may have ended on its own. If it was an attack, restarting the server may have destroyed evidence that exists only while the server is running, and the attacker may still be there. If it was the backups, it will happen again the next time the backup runs.

Security work is full of moments like this: an alert, a complaint, a strange log line, and pressure to say what it means right now. This lesson teaches the habits that turn a guess into a defensible conclusion: pinning down the question, reproducing the problem, testing explanations one at a time, and writing down what you know separately from what you think.

## Before you start

This lesson needs no tools beyond your own computer and its web browser. It reuses the Northstar Research setting from earlier lessons, and one idea carries over from [What security protects](01-01_cia-and-risk.md) (Lesson 1.1): every estimate is uncertain, so you show your reasoning and say what you don't know. Here you'll apply that habit to investigations instead of risk scores. Have a notebook ready for the Try it exercise.

## What you'll be able to do

- Turn a vague report into a scoped question with a who, what, where and when.
- Reproduce a reported problem, or explain why it can't be reproduced yet.
- List competing hypotheses and design a controlled test that tells them apart.
- Write a finding that separates observations from inferences and states its confidence.
- Record your work so another analyst can repeat it and get the same result.

## Scope and reproduction

### The problem

"The portal is crawling" is not something you can investigate. Slow for whom? Since when? Every page, or one? From the office, from home, or both? Without answers, you'll collect whatever data is nearest and try to make it fit. Most bad conclusions in security start with a question that was never pinned down.

### Scoping a question

**Scope** is the precise boundary of what you're investigating: which systems, which users, which time window and which symptom. Scoping turns a complaint into a question you can answer with evidence.

Four questions do most of the work:

- **Who** is affected? One user, one team, everyone?
- **What** exactly happens? "Slow" could mean pages take 30 seconds, uploads fail, or one report times out.
- **Where** does it happen? One building, one network, one browser?
- **When** did it start, and is it constant or periodic?

Scope also tells you what's *out* of bounds. If the question is "why is the portal slow for staff in the main office," the email server isn't in scope unless evidence points there. Writing the scope down keeps an investigation from drifting into everything at once.

Scope is a starting point, not a cage. If evidence shows the problem is wider than you thought, you change the scope deliberately and write down that you did, rather than letting it creep.

### Reproduction

To **reproduce** a problem means to make it happen again, on purpose, and see it yourself. A reproduced problem is far easier to study than a reported one, because you can watch it, measure it, and later check whether your fix worked.

Reproduction also tests the report itself. Users describe symptoms, not causes, and they're sometimes wrong about the symptom too. "The portal is down" can turn out to mean "my saved bookmark points to an old address."

When you try to reproduce, write down exactly what you did: the account, the device, the network, the page, the time. Then a problem that happens for you and not for the user, or the reverse, is itself evidence. It points at the difference between your setup and theirs.

Some problems won't reproduce. They happen once, or only at certain times. That's not a dead end. Note that you couldn't reproduce it, what you tried, and ask when it happens next so you can be watching.

### Worked example: scoping the slow portal

Back to Tuesday morning. Instead of guessing, the on-call analyst at Northstar asks four questions in the IT channel and checks one thing herself.

**Who?** Replies come in from five researchers in the main office. Two researchers working from home say the portal is fine.

**What?** Pages load, but each one takes 20 to 40 seconds instead of about one second. Downloads of data files are especially slow.

**Where?** Only people on the office network report it.

**When?** The first report was 9:40. One researcher says the same thing happened last Tuesday "around mid-morning."

**Reproduce.** The analyst opens the portal from her own laptop on the office network: a 31-second page load. She then disconnects the laptop from the office Wi-Fi and connects it to her phone's hotspot instead. A hotspot shares the phone's mobile data connection, so the laptop reaches the internet without using the office network at all. Same laptop, same page: about one second. She writes down both results with times.

Her scoped question is now: "Why do portal page loads from the office network take 20 to 40 seconds since 9:40 Tuesday, when loads from outside the office are normal?"

Notice what changed. "Are we being hacked?" has no starting point. The scoped question already rules a lot out. The portal server is answering normally for outside users, so a server that's completely down or broken is unlikely. Something about the path from the office is different. And "last Tuesday, mid-morning" is a clue worth checking.

### Check your understanding

1. A user reports "email is broken." Write three scoping questions you would ask first.
2. Why is it useful when a problem happens on your device but not the user's, or the reverse?
3. A user reported a problem once yesterday and you can't make it happen today. Explain to a colleague what your note should still say, and why that note is useful.

## Hypotheses and controlled tests

### The problem

Once a question is scoped, the temptation is to grab the first explanation that fits and look for evidence that supports it. That almost always works, because almost any explanation can find some supporting evidence. The analyst who's sure it's an attack will find something suspicious in the logs, the records that systems keep of what happened and when. A busy server's logs always show a connection from somewhere unfamiliar. What separates analysis from storytelling is testing explanations against each other.

### Hypotheses

A **hypothesis** is a specific, testable explanation for what you've observed. "Something is wrong with the network" isn't a hypothesis; it can't be tested because it doesn't predict anything. "The weekly backup job is saturating the office internet link" is one. The link is the office's connection to the internet, and it can carry only so much data at a time. It is saturated when something is using nearly all of that capacity, so everything else has to wait. This hypothesis predicts things you can check: the backup should be running right now, and the link should be near full.

Good practice is to write down **competing hypotheses**: every plausible explanation, not just your favorite. NIST's guide to forensics in incident response (SP 800-86) makes the same point: when information is incomplete, give each plausible explanation due consideration and test each one methodically to try to prove or disprove it.

For each hypothesis, ask: *if this were true, what else would I expect to see?* Those predictions are what you test.

### Controlled tests

A **controlled test** changes one thing while keeping everything else the same, so any difference in the result can be traced to that one change. The analyst's hotspot test in the worked example above was a controlled test: same laptop, same browser, same page, same minute, only the network changed.

Controlled tests matter because real systems change constantly. If you restart a server, apply a patch and change a firewall rule all at once, and the problem disappears, you've learned nothing about which one fixed it, and you can't be sure the problem won't return.

Two more rules make tests trustworthy:

- **Prefer tests that can prove you wrong.** A test that would come out the same whether your hypothesis is true or false tells you nothing. Choose the test whose result would differ.
- **Don't destroy evidence to run a test.** Restarting a machine, reinstalling software or deleting a file can erase exactly what you'd need if the problem turns out to be an attack. When an attack is one of your hypotheses, collect the evidence first, then test. You'll learn how to do that properly in the incident response and forensics modules.

### Worked example: testing the portal hypotheses

The analyst writes five competing hypotheses, each with what it predicts. Two of them involve an attacker. A denial-of-service attack is an attempt to make a service unusable, usually by sending it far more traffic than it can handle. The other attack worth considering here is an office computer that an attacker controls and is using to copy data out.

| Hypothesis | If true, we'd expect |
| --- | --- |
| H1: A denial-of-service attack is flooding the portal | Slow for outside users too; very high traffic to the portal server |
| H2: The portal server is overloaded or failing | Slow for outside users too; high load on the server |
| H3: The office internet link is saturated | Slow for office users only, for every website, not just the portal |
| H4: The backup job is saturating the office link | Like H3, plus the backup job running now, and on a weekly schedule |
| H5: An office computer is sending large amounts of data out without approval | Like H3, plus heavy traffic from a machine that has no reason to send it; the slowdown continues when the backup is paused |

**What the scoping already showed.** H1 and H2 both predict that outside users would be slow too, because an attack on the portal or a struggling server would slow everyone. The scoping showed the opposite: outside users get normal speed. Those two become unlikely, but she doesn't delete them; she notes why they're less likely. H3, H4 and H5 all still fit.

**Test 1: is it the portal or the whole link?** From an office machine she loads three unrelated public websites. All three are just as slow. That fits H3, H4 and H5 and is hard to explain with H1 or H2.

**Test 2: is the backup running?** She checks the backup schedule. The new backup software, installed two weeks ago, runs a full weekly copy of research data to an offsite service on Tuesdays at 9:30. It is running now, and the backup administrator confirms that the job and the service it sends data to are the ones IT set up. That matches H4, including "last Tuesday, mid-morning." It doesn't rule out H5 yet: an approved backup and an unapproved upload could both be running.

**Test 3: the controlled test.** She asks the backup administrator to pause the job for five minutes and changes nothing else. She loads the portal from the office: about one second. The job resumes; page loads go back to around 30 seconds. One variable changed, and the result changed with it, twice.

**Result.** H4 is strongly supported. H3 was true too, but H4 explains *why* the link is saturated. H5 predicted the slowdown would continue with the backup paused, and it didn't, so H5 is very unlikely to be the cause of this slowdown. H1 and H2 aren't proven impossible, but nothing points to them and the evidence that would be expected if they were true is absent.

### Check your understanding

4. Why is "the network is bad" not a useful hypothesis? Rewrite it as one that could be tested.
5. A colleague changed three things at once and the problem went away. Explain to them what they can and can't now claim about the cause, and why that matters if it comes back.
6. When might running a test be the wrong first step, even if the test would be informative?

## Evidence, uncertainty and reproducibility

### The problem

The analyst now has an answer, and she needs to tell people. If she writes "it was the backups," a reader can't tell what she saw, what she inferred, or how sure she is. If someone else hits the same problem next month, they can't follow her steps. A conclusion is only as useful as the record behind it.

### Observations and inferences

**Evidence** is any information that makes a hypothesis more or less likely: log entries, test results, timestamps, user reports, configuration files. Evidence varies in quality. A measured page-load time is stronger than "it feels slow." A system log is stronger than someone's memory of what they clicked.

Every finding mixes two kinds of statement:

- An **observation** is something you directly saw or measured: "Page loads from the office took 31 seconds at 9:52."
- An **inference** is a conclusion you drew from observations: "The backup job is causing the slowdown."

Both belong in a report, but they must be labeled differently, because readers trust them differently. Observations can be checked. Inferences can be wrong even when every observation is right. The U.S. intelligence community's analytic standards (Intelligence Community Directive 203) require analysts to properly distinguish underlying information from their own assumptions and judgments, and to incorporate analysis of alternatives. Those are the same two habits this lesson teaches.

### Saying how sure you are

**Confidence** is how strongly the evidence supports your conclusion, given its quality and how much is missing. "High confidence" means strong, consistent evidence with few gaps. "Low confidence" means you have a lead, not a finding.

Vague words cause trouble. "Possibly," "might" and "could" have no agreed meaning: one reader hears a small chance, another hears better than even. ICD 203 solves this with a fixed scale that maps words to probability ranges:

| Term | Probability |
| --- | --- |
| Almost no chance | 1 to 5 percent |
| Very unlikely | 5 to 20 percent |
| Unlikely | 20 to 45 percent |
| Roughly even chance | 45 to 55 percent |
| Likely | 55 to 80 percent |
| Very likely | 80 to 95 percent |
| Almost certain | 95 to 99 percent |

You don't have to use this exact scale, but a team should agree on one.

The scale measures likelihood, which is not the same thing as confidence. Likelihood is the idea you met in [What security protects](01-01_cia-and-risk.md) (Lesson 1.1), applied to an explanation instead of a risk: how probable is it that this explanation is true? Confidence is about the evidence behind that judgment: how much there is, how good it is and how much is missing. The two can differ. One researcher's memory that "it was slow last Tuesday too" might make the backup job the likely cause, but with low confidence, because a single unchecked report is thin evidence. A measured test that pauses the job and watches the speed return makes it very likely, with high confidence.

ICD 203 says not to combine a confidence level and a likelihood word in the same sentence, because the reader can't tell which word carries the claim. Give each its own sentence: "The backup job is very likely the cause. Confidence is high, because a controlled test showed it." Don't write "It is very likely, with high confidence, that the backup job is the cause."

### Reproducibility

**Reproducibility** means another person can follow your record and get the same result. It's what turns your finding from "trust me" into "check for yourself."

NIST SP 800-86 recommends keeping a detailed log of every collection step and the tools used, so other analysts can repeat the process later, and recording who did each action, when and where. For investigations, a reproducible record includes:

- the scoped question and when it changed,
- every test you ran, with the exact steps, time and result,
- where each piece of evidence came from,
- the hypotheses you rejected and why.

The last item is the one people skip. Writing down why an attack was ruled out is what lets the next analyst skip that work, or reopen it if new evidence appears.

The same idea applies to research. When you read a blog post, vendor report or forum answer that claims something, ask what evidence it shows and whether you could repeat it. A claim with steps you can rerun is worth more than a confident claim without them.

![The steps from a complaint to a finding: scope, reproduce, competing hypotheses, a controlled test, evidence with observations apart from inferences, and a finding with likelihood and confidence in separate sentences. Wider evidence loops back to a deliberate change of scope; an attack hypothesis means collecting evidence first; everything goes in a reproducible record.](assets/01-05-complaint-to-finding.svg)

### Worked example: the finding note

Here's the note the analyst writes for the IT channel and the ticket.

> **Recorded by:** on-call IT analyst, Tuesday. All times are office local time.
>
> **Question:** Why were portal page loads from the office network 20 to 40 seconds from 9:40 Tuesday, while loads from outside were normal?
>
> **Observations:**
> - 9:52: portal page load from office Wi-Fi took 31 seconds; the same page over a phone hotspot took about 1 second.
> - 9:58: three unrelated public websites were equally slow from the office.
> - The new backup software's full weekly job is scheduled Tuesdays at 9:30 and was running at 10:05.
> - 10:10 to 10:15: with the backup paused and nothing else changed, office page loads took about 1 second. When it resumed, loads returned to about 30 seconds.
> - A researcher reports similar slowness last Tuesday mid-morning (not yet verified in logs).
>
> **Finding:** The weekly backup job is very likely saturating the office internet link and causing the slowdown. Confidence is high, because in a controlled test load times dropped when only the backup was paused and rose again when it resumed.
>
> **Alternatives considered:** A denial-of-service attack or a failing portal server is very unlikely, because users outside the office saw normal speed. An office computer sending out data without approval is very unlikely to be the cause, because the slowdown stopped when only the backup was paused, and the backup's destination was confirmed as the approved service.
>
> **Gaps:** Last Tuesday's slowness is not yet confirmed from records of how busy the internet link was. Not yet checked whether the backup job can be limited to part of the link's capacity.
>
> **To reproduce:** Load any portal page from the office network while the Tuesday backup is running, then pause the job and reload.

Every statement is either an observation with a time, or an inference labeled as one with its confidence. The unverified report is marked as unverified. Anyone can rerun the test.

### Check your understanding

7. Label each as an observation or an inference: (a) "The login came from an IP address in another country." (b) "The account was compromised." (c) "The user's password was changed at 14:02."
8. A colleague thinks a finding note only needs the explanation that turned out to be right. Explain why the rejected hypotheses belong in it too.
9. A draft report says "It is likely, with high confidence, that the account was compromised." Explain to its author what's confusing about the sentence and how to fix it.

## Common mistakes

**Investigating before scoping.** Jumping into logs with "something is wrong" as the question produces a pile of data and no answer. Ask who, what, where and when first, and write the scoped question down.

**Falling in love with the first explanation.** The first hypothesis that fits feels right, and you'll always find some evidence for it. List competing hypotheses before you test, and look for the evidence each one predicts.

**Changing several things at once.** If the problem goes away after three changes, you don't know which one worked, and the problem may return. Change one variable, observe, then change the next.

**Fixing before preserving.** Restarting or reinstalling can erase the evidence of an attack. When an attack is a live hypothesis, preserve evidence before you test or fix.

**Writing conclusions as facts.** "The backup caused it" hides how you know and how sure you are. Separate observations from inferences, give your confidence, and record what you haven't checked.

## Try it

This exercise takes about 45 minutes. Parts 1 to 6 are a paper investigation that uses only what this lesson taught. Part 7 is a short real test on your own computer. Write everything in your notebook, and do the parts in order: each part gives you facts that the part before it asks you to work without.

Northstar's help desk receives this report on a Thursday: "I keep getting kicked out of the portal and having to log in again. It's been happening all week. Is someone stealing my account?"

**Part 1: scoping.** Before reading further, write the four scoping questions (who, what, where, when) you would ask about this report, in your own words. Then read what the analyst found out:

- Who: one researcher. Two colleagues in the same office say they are not affected.
- What: she is sent back to the login page while working. Nothing else looks wrong, and her password still works.
- Where: it happens in the office and at home. She uses a laptop and a tablet, and logs in to the portal on both.
- When: since Monday, several times an hour, on no schedule she has noticed.

Now write the scoped question in one sentence. Then name one thing that is out of scope for now, and say why.

**Part 2: reproduction.** The analyst logs in to the portal with her own account on her own laptop and works for 30 minutes. She is not logged out once.

1. Has she reproduced the problem? Answer yes or no, and say why.
2. Her result differs from the researcher's. List three differences between her setup and the researcher's that could matter.
3. Write the entry she should put in her notes: what she did, on what, when, and the result.
4. Describe a second attempt that would be closer to the researcher's setup.

**Part 3: hypotheses.** Write three competing hypotheses. One of them must involve an attacker. Draw a two-column table like the one in the worked example: the hypothesis, and what you would expect to see if it were true. Finish the table before you read the evidence below.

The analyst then collects this evidence. The portal keeps a record of every login and logout, with the time and the internet address it came from.

- A. The record shows the researcher's logins ending every few minutes. Each one ends at the same moment a new login to her account begins.
- B. Every login to her account in the last week came from Northstar's office network or from her home internet address.
- C. The portal's settings allow one active login per account. A new login ends the old one.
- D. The setting in C was switched on last Friday.
- E. Her tablet is set to check the portal for new results every ten minutes.

For each of your hypotheses, mark each item A to E as "fits", "contradicts" or "says nothing". Which hypothesis is left standing? Which single item did the most to separate them?

**Part 4: controlled test.** Design one controlled test that would tell your hypotheses apart. Write down:

1. the one thing you will change,
2. at least three things you will keep the same,
3. the result you expect if your leading hypothesis is true, and the result you expect if it is false,
4. whether the test could destroy any evidence, and what you would save first if it could.

**Part 5: observation or inference.** Label each statement as an observation or an inference. For each inference, name one observation that would support it.

1. "The login record shows 14 logouts for her account on Wednesday."
2. "The tablet is logging her laptop out."
3. "All logins came from two addresses."
4. "Nobody else has her password."
5. "The one-login setting was switched on last Friday."
6. "The problem started because of the setting change."

**Part 6: finding note.** Assume your test from Part 4 came out the way your leading hypothesis predicted. Write the finding note using the same headings as the worked example: Recorded by, Question, Observations, Finding, Alternatives considered, Gaps, To reproduce. Then check your note against this list and fix anything that fails:

- Every item under Observations is something that was seen or measured. None of them is a conclusion.
- The finding uses one likelihood word from the table, and the confidence level is in its own sentence with its reason.
- The attacker hypothesis is listed with the evidence against it, and is not called impossible.
- At least one gap is listed.
- A colleague who has never seen this case could follow "To reproduce" without asking you anything.

**Part 7: a real controlled test.** Pretend a user has told you "the internet is down on my PC." You will produce that symptom on your own computer on purpose, by changing one thing, and record it so someone else could repeat it. Nothing here changes a setting permanently.

1. Record the starting state, so you have something to compare against. Open your web browser and load a public website you have not visited today. Write down the time, the site, the browser and how the computer is connected (Wi-Fi or a network cable). Expected result: the page loads.
2. Change one variable. On Windows 11, click the network icon at the right end of the taskbar (or press the Windows key and A together) to open quick settings, then select Airplane mode so that it is switched on. Airplane mode switches off wireless connections only: on a computer plugged in with a network cable it changes nothing and the page will still load, so unplug the cable instead. On another system, turn Wi-Fi off from the network menu. Change nothing else.
3. Observe. In the same browser, load a different public website you have not visited today. Write down the time and exactly what the screen shows. Expected result: the page does not load, and the browser shows an error page saying the computer is not connected.
4. Reverse the change. Switch Airplane mode off (or plug the cable back in), wait until the computer shows it is connected again, and reload the page from step 3. Write down the time and the result. Expected result: the page loads.
5. Show the result was not chance. Repeat steps 2 to 4 once more and record the times and results.

If a page still appears while the connection is off, don't ignore it. A result that differs from your prediction is evidence. The browser may be showing a copy it saved earlier, or the computer may have a second connection (for example a cable as well as Wi-Fi). Write down which you think it is and why, then test that idea by loading a site you have never visited.

To finish, write three things: one sentence from your test that is an observation, one that is an inference, and a "To reproduce" line that a friend could follow on their own computer.

## Summary

- Scope a vague report into a precise question with who, what, where and when, and write it down.
- Reproduce a problem yourself before explaining it; a difference between your setup and the user's is evidence.
- List competing hypotheses, each with the evidence it predicts, before testing any of them.
- A controlled test changes one variable at a time, and the best tests are ones that could prove you wrong.
- Preserve evidence before running tests or fixes when an attack is a possibility.
- Separate observations from inferences, and state confidence with agreed words.
- Make your work reproducible: record steps, sources, rejected hypotheses and gaps.

### Key terms

- **Scope:** The precise boundary of an investigation: which systems, users, time window and symptom.
- **Reproduce:** To make a reported problem happen again on purpose and observe it yourself.
- **Hypothesis:** A specific, testable explanation for what you have observed.
- **Competing hypotheses:** All the plausible explanations for an observation, written down and tested against each other.
- **Controlled test:** A test that changes one thing while keeping everything else the same.
- **Evidence:** Any information that makes a hypothesis more or less likely.
- **Observation:** Something you directly saw or measured.
- **Inference:** A conclusion drawn from observations.
- **Confidence:** How strongly the evidence supports a conclusion, given its quality and gaps.
- **Reproducibility:** The property of a record that lets another person follow it and get the same result.

## Check your answers

1. **Any three of:** Who is affected (one person or everyone)? What exactly fails (can't send, can't receive, error message)? Where (desktop app, web, phone, office or home)? When did it start, and is it constant? Each narrows the question to something you can test.
2. **Because the difference is a clue.** If it works for you and not for them, the cause is likely in something that differs between your setups: account, device, network or location.
3. **What was reported, what you tried, and that you couldn't reproduce it.** Include the steps, time and setup you used, and ask the user to tell you immediately the next time it happens so you can observe it.
4. **It predicts nothing you can check.** A testable version: "The office Wi-Fi is dropping connections, so a computer in the same room that is plugged in with a network cable should work normally." That predicts a specific comparison you can go and make.
5. **You can conclude one of the three changes, or something else, fixed it. You can't say which.** Because three variables changed at once, the cause is unknown, so the problem may return and you won't know what to do.
6. **When an attack is a possible explanation and the test would destroy evidence.** Restarting or reinstalling can erase what investigators need. Preserve the evidence first.
7. **(a) Observation**, if read directly from a log. **(b) Inference**: a login from abroad could be a compromise, the user travelling, or a remote-access service (VPN) that makes the login appear to come from somewhere else. **(c) Observation**, if read from the account's audit log.
8. **So others don't repeat the work, and can reopen it if new evidence appears.** It also shows readers you considered alternatives, which makes the finding more trustworthy.
9. **It mixes a likelihood word and a confidence level in one sentence.** Readers can't tell whether "likely" or "high confidence" is the claim. Use one: "The account was likely compromised," or "We have high confidence the account was compromised," and explain the basis.

**Try it answers.**

**Part 1.** Good scoping questions: Who else is affected? What exactly happens when you are "kicked out" (an error, or the login page)? Where does it happen (which device, which network)? When did it start and how often? A strong scoped question: "Why has one researcher been sent back to the portal login page several times an hour since Monday, on both her laptop and tablet and from both office and home, when colleagues in the same office are unaffected?" Out of scope for now: the portal server as a whole, or other users' accounts, because only one account shows the symptom. That changes if a second user reports it.

**Part 2.** 1. No. She did not see the symptom, so the problem is not reproduced. That does not mean the report is false. 2. Any three of: a different account, a different device, one device instead of two, a different time, a different network. 3. A good entry: "Thursday, 10:15 to 10:45, own account, own laptop, office network, one device only, normal browsing in the portal: not logged out. Problem not reproduced." 4. Use the researcher's account, with her present and agreeing, or sit with her while she works, with both of her devices switched on. The useful clue is that the analyst used one device and the researcher uses two.

**Part 3.** Example hypotheses. **H1:** the one-login rule ends her login on one device whenever her other device logs in. It predicts every logout lines up with a new login from her own other device, and that the problem began when the rule did. **H2:** an attacker has her password and is logging in. It predicts logins from addresses or devices that are not hers. **H3:** a fault in her laptop or its browser. It predicts logouts with no matching new login, and logouts that continue with the tablet switched off. Scoring: A fits H1 and H2 and contradicts H3 (each logout has a matching login). B fits H1 and contradicts H2. C fits H1 and says nothing about H3. D fits H1 (the problem started the Monday after). E fits H1. H1 is left standing. Item B does the most work against the attacker, and item A against the fault. Note that A alone cannot separate H1 from H2: an attacker's login would also end hers.

**Part 4.** A strong test: she works on the laptop for one hour with the tablet switched off. Kept the same: her account, the laptop, the browser, the network, the kind of work. If H1 is true the logouts stop; if they continue, H1 is wrong and H2 or H3 needs a closer look. Switching the tablet back on and seeing the logouts return makes the result stronger. The test destroys nothing, but saving a copy of the week's login record first costs little and protects the evidence if H2 turns out to be true.

**Part 5.** 1. Observation. 2. Inference; supported by logout times in the record matching the tablet's login times. 3. Observation. 4. Inference; the login addresses support it but cannot prove it. 5. Observation, if read from the settings history. 6. Inference; supported by the dates in 5 and the first report on Monday.

**Part 6.** A strong note says who recorded it and when, and lists items A to E and the Part 4 test result as observations with times. Its finding reads something like: "The one-login rule is very likely ending her login on one device each time her other device logs in. Confidence is high, because the login record matches and the logouts stopped when the tablet was off." It says an attacker is very unlikely because every login came from her two known addresses, without calling it impossible. It lists gaps, such as whether she used the same password anywhere else and why her colleagues are unaffected (do they use one device?). Its reproduction steps: log in on one device, log in on a second, watch the first return to the login page.

**Part 7.** Your record should show five timed entries: loads, fails, loads, fails, loads. Example observation: "At 19:04, with Airplane mode on, the page did not load." Example inference: "The page failed because the computer had no network connection." Example reproduction line: "On a Windows 11 PC on Wi-Fi, open a browser, switch Airplane mode on, load a site not visited today, then switch it off and reload." If your result differed, your note should say so and give your tested explanation.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-86, Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final) (August 2006), sections 3.1.2 (documenting collection steps, data integrity) and 3.4 (considering and testing alternative explanations). [Full PDF](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-86.pdf).
- Office of the Director of National Intelligence, [Intelligence Community Directive 203: Analytic Standards](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf) (January 2, 2015), section D.6.e (analytic tradecraft standards, expressions of likelihood and confidence).
- Further reading: NIST, [SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025), which places investigation inside the wider incident response process covered in Module 16.

---

Previous: [Law, ethics and permission](01-04_law-and-ethics.md) (Lesson 1.4)

[Module 1 overview](00_Module_overview.md)

Next: [Writing up your work](01-06_technical-writing.md) (Lesson 1.6)
